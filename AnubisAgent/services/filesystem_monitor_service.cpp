#include "filesystem_monitor_service.h"
#include "service_manager.h"
#include "anti_malware_service.h"
#include "security_event_service.h"
#include "monitoring_event_service.h"
#include "commons.h"
#include "strings_utils.h"

#include <sstream>
#include <algorithm>
#include <cwctype>
#include <cctype>

namespace {

// Reference-counted scan context shared between the polling thread and the
// anti-malware callback. Both hold a reference; whoever drops the last one frees
// it. This is what makes a scan timeout safe: the polling thread can walk away
// while the scan is still queued, and the callback that fires later still has a
// live context to write into instead of a freed one.
struct SyncScanCtx {
    HANDLE       hEvent;
    volatile LONG verdict;   // TRUE = clean/allow
    volatile LONG refs;
};

void ReleaseSyncScanCtx(SyncScanCtx* c) {
    if (InterlockedDecrement(&c->refs) == 0) {
        if (c->hEvent) CloseHandle(c->hEvent);
        HeapFree(GetProcessHeap(), 0, c);
    }
}

std::wstring ToLowerW(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower((wint_t)c);
    return s;
}

// Case-insensitive glob match supporting '*' (any run, incl. path separators)
// and '?' (single char).
bool WildcardMatchCI(const wchar_t* text, const wchar_t* pat) {
    const wchar_t* star = nullptr;
    const wchar_t* ss = text;
    while (*text) {
        if (*pat == L'?' || towlower((wint_t)*pat) == towlower((wint_t)*text)) {
            ++text; ++pat;
        } else if (*pat == L'*') {
            star = pat++; ss = text;
        } else if (star) {
            pat = star + 1; text = ++ss;
        } else {
            return false;
        }
    }
    while (*pat == L'*') ++pat;
    return *pat == L'\0';
}

// A pattern with '*'/'?' is matched as a full glob; a plain pattern is matched as
// a case-insensitive substring (so "C:\Temp\test" matches any path under it).
bool PathMatches(const std::wstring& path, const std::wstring& pattern) {
    if (pattern.empty()) return false;
    if (pattern.find_first_of(L"*?") != std::wstring::npos)
        return WildcardMatchCI(path.c_str(), pattern.c_str());
    return ToLowerW(path).find(ToLowerW(pattern)) != std::wstring::npos;
}

std::vector<std::wstring> SplitCsvToWide(const std::string& csv) {
    std::vector<std::wstring> out;
    std::istringstream iss(csv);
    std::string item;
    while (std::getline(iss, item, ',')) {
        item.erase(0, item.find_first_not_of(" \t\r\n\f\v"));
        item.erase(item.find_last_not_of(" \t\r\n\f\v") + 1);
        if (item.empty()) continue;
        int wsize = MultiByteToWideChar(CP_ACP, 0, item.c_str(), -1, NULL, 0);
        if (wsize <= 0) continue;
        std::wstring w(wsize, 0);
        MultiByteToWideChar(CP_ACP, 0, item.c_str(), -1, &w[0], wsize);
        w.resize(wsize - 1);
        out.push_back(w);
    }
    return out;
}

} // namespace

FilesystemMonitorService::FilesystemMonitorService()
    : m_state(ServiceState::STOPPED),
      m_hDevice(INVALID_HANDLE_VALUE),
      m_shutdownEvent(NULL),
      m_isRunning(false),
      m_serviceManager(nullptr),
      m_logger(Logger::GetInstance()),
      m_monitorCreate(true),
      m_monitorWrite(true),
      m_monitorRename(true),
      m_monitorDelete(true),
      m_monitorSetInfo(false),
      m_scanOnWrite(true),
      m_enableBlocking(true),
      m_malwareActions(FS_ACTION_ALERT | FS_ACTION_QUARANTINE | FS_ACTION_BLOCK),
      m_defaultVerdict(true)
{
}

FilesystemMonitorService::~FilesystemMonitorService()
{
    Stop();
    if (m_hDevice != INVALID_HANDLE_VALUE) {
        CloseHandle(m_hDevice);
        m_hDevice = INVALID_HANDLE_VALUE;
    }
    if (m_shutdownEvent != NULL) {
        CloseHandle(m_shutdownEvent);
        m_shutdownEvent = NULL;
    }
}

bool FilesystemMonitorService::Initialize()
{
    m_logger.Info(m_name, "Initializing filesystem monitor service");

    m_hDevice = CreateFileW(
        L"\\\\.\\AnubisEdrDevice",
        GENERIC_READ | GENERIC_WRITE,
        0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (m_hDevice == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        m_logger.Error(m_name, "Failed to open minifilter device. Error: " + std::to_string(error));
        m_state = ServiceState::FAILED;
        return false;
    }

    m_logger.Info(m_name, "Successfully connected to the minifilter driver");

    // Manual-reset event used to abort in-flight scan waits the instant we stop.
    if (m_shutdownEvent == NULL) {
        m_shutdownEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    }

    if (!LoadRules()) {
        m_logger.Warning(m_name, "Failed to load rules, using default configuration");
    }

    m_state = ServiceState::STOPPED;
    return true;
}

bool FilesystemMonitorService::Start()
{
    if (m_state == ServiceState::RUNNING) {
        m_logger.Warning(m_name, "Service already running");
        return true;
    }

    m_logger.Info(m_name, "Starting filesystem monitor service");
    m_state = ServiceState::STARTING;

    // Clear any shutdown signal from a previous run before we start scanning.
    if (m_shutdownEvent != NULL) {
        ResetEvent(m_shutdownEvent);
    }

    DWORD bytesReturned = 0;
    BOOL success = DeviceIoControl(
        m_hDevice, IOCTL_START_FS_MONITORING,
        NULL, 0, NULL, 0, &bytesReturned, NULL);

    if (!success) {
        DWORD error = GetLastError();
        m_logger.Error(m_name, "Error starting filesystem monitoring, stopping service: " + std::to_string(error));
        Stop();
        return false;
    }

    m_isRunning = true;
    m_pollingThread = std::thread(&FilesystemMonitorService::PollingThreadProc, this);
    m_state = ServiceState::RUNNING;

    m_logger.Info(m_name, "Filesystem monitor service started");
    return true;
}

void FilesystemMonitorService::Stop()
{
    if (m_state != ServiceState::RUNNING) {
        return;
    }

    m_logger.Info(m_name, "Stopping filesystem monitor service");
    m_state = ServiceState::STOPPING;
    m_isRunning = false;

    // Prioritize the stop: signal the shutdown event first so any in-flight
    // scan-on-close wait aborts immediately instead of blocking the join for the
    // full scan timeout.
    if (m_shutdownEvent != NULL) {
        SetEvent(m_shutdownEvent);
    }

    // Tell the kernel to stop handing us events right away.
    DWORD bytesReturned = 0;
    BOOL success = DeviceIoControl(
        m_hDevice, IOCTL_STOP_FS_MONITORING,
        NULL, 0, NULL, 0, &bytesReturned, NULL);

    if (!success) {
        DWORD error = GetLastError();
        m_logger.Error(m_name, "Error stopping filesystem monitoring: " + std::to_string(error));
    }

    if (m_pollingThread.joinable()) {
        m_pollingThread.join();
    }

    m_state = ServiceState::STOPPED;
    m_logger.Info(m_name, "Filesystem monitor service stopped");
}

bool FilesystemMonitorService::Configure(const std::map<std::string, std::string>& config)
{
    std::lock_guard<std::mutex> lock(m_configMutex);
    m_logger.Info(m_name, "Configuring filesystem monitor service");
    m_config = config;
    return LoadRulesUnsafe();
}

bool FilesystemMonitorService::LoadRules()
{
    std::lock_guard<std::mutex> lock(m_configMutex);
    return LoadRulesUnsafe();
}

bool FilesystemMonitorService::LoadRulesUnsafe()
{
    auto boolOf = [](const std::string& v) {
        return v == "true" || v == "1" || v == "allow" || v == "yes";
    };

    auto it = m_config.find("DefaultVerdict");
    m_defaultVerdict = (it != m_config.end()) ? boolOf(it->second) : true;

    it = m_config.find("MonitorCreate");
    if (it != m_config.end()) m_monitorCreate = boolOf(it->second);
    it = m_config.find("MonitorWrite");
    if (it != m_config.end()) m_monitorWrite = boolOf(it->second);
    it = m_config.find("MonitorRename");
    if (it != m_config.end()) m_monitorRename = boolOf(it->second);
    it = m_config.find("MonitorDelete");
    if (it != m_config.end()) m_monitorDelete = boolOf(it->second);
    it = m_config.find("MonitorSetInfo");
    if (it != m_config.end()) m_monitorSetInfo = boolOf(it->second);

    it = m_config.find("ScanOnWrite");
    if (it != m_config.end()) m_scanOnWrite = boolOf(it->second);

    it = m_config.find("EnableBlocking");
    if (it != m_config.end()) m_enableBlocking = boolOf(it->second);

    it = m_config.find("OnMalwareActions");
    unsigned long actions = (it != m_config.end()) ? ParseMalwareActions(it->second) : FS_ACTION_NONE;
    if (actions == FS_ACTION_NONE) {
        actions = FS_ACTION_ALERT | FS_ACTION_QUARANTINE | FS_ACTION_BLOCK; // sane default
    }
    m_malwareActions = actions;

    m_monitoredPaths.clear();
    it = m_config.find("MonitoredPaths");
    if (it != m_config.end()) m_monitoredPaths = SplitCsvToWide(it->second);

    m_excludedPaths.clear();
    it = m_config.find("ExcludedPaths");
    if (it != m_config.end()) m_excludedPaths = SplitCsvToWide(it->second);

    m_excludedExtensions.clear();
    it = m_config.find("ExcludedExtensions");
    if (it != m_config.end()) m_excludedExtensions = SplitCsvToWide(it->second);

    m_protectedPaths.clear();
    it = m_config.find("ProtectedPaths");
    if (it != m_config.end()) m_protectedPaths = SplitCsvToWide(it->second);

    std::string actionStr;
    if (m_malwareActions & FS_ACTION_ALERT)      actionStr += "alert ";
    if (m_malwareActions & FS_ACTION_QUARANTINE) actionStr += "quarantine ";
    if (m_malwareActions & FS_ACTION_DELETE)     actionStr += "delete ";
    if (m_malwareActions & FS_ACTION_BLOCK)      actionStr += "block ";

    m_logger.Info(m_name, "Loaded rules: " +
        std::to_string(m_monitoredPaths.size()) + " monitored, " +
        std::to_string(m_excludedPaths.size()) + " excluded, " +
        std::to_string(m_excludedExtensions.size()) + " excluded ext, " +
        std::to_string(m_protectedPaths.size()) + " protected; " +
        "scanOnWrite=" + (m_scanOnWrite ? "yes" : "no") + ", " +
        "enforce=" + (m_enableBlocking ? "yes" : "no") + ", " +
        "onMalware=[" + actionStr + "]");

    return true;
}

unsigned long FilesystemMonitorService::ParseMalwareActions(const std::string& csv) const
{
    unsigned long actions = FS_ACTION_NONE;
    std::istringstream iss(csv);
    std::string tok;
    while (std::getline(iss, tok, ',')) {
        tok.erase(0, tok.find_first_not_of(" \t\r\n"));
        tok.erase(tok.find_last_not_of(" \t\r\n") + 1);
        std::transform(tok.begin(), tok.end(), tok.begin(),
                       [](unsigned char c) { return (char)std::tolower(c); });
        if (tok.empty()) continue;
        if (tok == "alert")           actions |= FS_ACTION_ALERT;
        else if (tok == "quarantine") actions |= FS_ACTION_QUARANTINE;
        else if (tok == "delete")     actions |= FS_ACTION_DELETE;
        else if (tok == "block")      actions |= FS_ACTION_BLOCK;
        else m_logger.Warning(m_name, "Unknown OnMalwareActions token ignored: " + tok);
    }
    return actions;
}

void FilesystemMonitorService::PollingThreadProc()
{
    m_logger.Info(m_name, "Polling thread started");

    while (m_isRunning)
    {
        AGENT_FS_EVENT fsEvent = { 0 };
        DWORD bytesReturned = 0;

        BOOL success = DeviceIoControl(
            m_hDevice, IOCTL_GET_FS_EVENT,
            NULL, 0, &fsEvent, sizeof(AGENT_FS_EVENT), &bytesReturned, NULL);

        if (!success) {
            DWORD error = GetLastError();
            if (error == ERROR_NO_MORE_ITEMS) { Sleep(100); continue; }
            m_logger.Error(m_name, "Error polling for filesystem events: " + std::to_string(error));
            Sleep(1000);
            continue;
        }
        if (bytesReturned == 0) {
            continue;
        }

        // System processes (PID 0/4): never interfere.
        if (fsEvent.ProcessId == 0 || fsEvent.ProcessId == 4) {
            if (fsEvent.NeedsVerdict) PostVerdict(fsEvent, true);
            continue;
        }

        std::wstring ntPath(fsEvent.FilePath);
        std::wstring dosPath = NtPathToDosPath(ntPath);

        // Visibility: log every FS event received from the kernel. This is how you
        // can watch filesystem activity in the main log, and it confirms whether a
        // given operation (e.g. a WRITE/close for a copy) actually reaches the agent.
        m_logger.Info(m_name, "FS event: " + FileOperationToString(fsEvent.Operation) +
            " | " + WideToAnsi(dosPath, m_name) +
            " | PID " + std::to_string(fsEvent.ProcessId));

        RecordTelemetry(fsEvent, dosPath);

        switch (fsEvent.Operation)
        {
        case FS_OPERATION_CREATE:
            // Telemetry only. Known-bad files are blocked on open in the kernel;
            // content scanning happens on write/close where the file has content.
            break;

        case FS_OPERATION_WRITE:
            // Scan-on-close: the write is already committed, so this cannot block
            // the write itself - it detects malware after the fact and enforces
            // via the configured actions (quarantine/delete/block/alert).
            if (m_scanOnWrite && m_monitorWrite) {
                HandleWriteClose(fsEvent, dosPath);
            }
            break;

        case FS_OPERATION_RENAME:
        case FS_OPERATION_DELETE:
        {
            // Only post when the kernel is actually blocked on us. A delete the
            // kernel didn't wait on (NeedsVerdict == FALSE) is telemetry only -
            // posting for it would target an event the kernel already freed.
            if (fsEvent.NeedsVerdict) {
                bool allow = true;
                if (IsOperationMonitored(fsEvent.Operation)) {
                    allow = EvaluateDeleteRename(fsEvent, dosPath);
                }
                PostVerdict(fsEvent, allow);
            }
            break;
        }

        default:
            if (fsEvent.NeedsVerdict) PostVerdict(fsEvent, true);
            break;
        }
    }

    m_logger.Info(m_name, "Polling thread exited");
}

void FilesystemMonitorService::PostVerdict(AGENT_FS_EVENT& fsEvent, bool allow)
{
    fsEvent.AllowOperation = allow ? TRUE : FALSE;
    DWORD bytesReturned = 0;
    BOOL ok = DeviceIoControl(
        m_hDevice, IOCTL_POST_FS_VERDICT,
        &fsEvent, sizeof(AGENT_FS_EVENT), NULL, 0, &bytesReturned, NULL);
    if (!ok) {
        m_logger.Error(m_name, "Failed to post FS verdict: " + std::to_string(GetLastError()));
    } else {
        m_logger.Info(m_name, "Verdict " + std::string(allow ? "ALLOW" : "BLOCK") +
            " for " + FileOperationToString(fsEvent.Operation) +
            " on " + WideToAnsi(NtPathToDosPath(std::wstring(fsEvent.FilePath)), m_name));
    }
}

void FilesystemMonitorService::RecordTelemetry(const AGENT_FS_EVENT& fsEvent, const std::wstring& dosPath)
{
    if (!IsOperationMonitored(fsEvent.Operation)) return;
    if (m_serviceManager == nullptr) return;

    auto monSvc = std::dynamic_pointer_cast<MonitoringEventService>(
        m_serviceManager->GetService("MonitoringEvents"));
    if (!monSvc) return;

    std::map<std::string, std::string> fields;
    fields["ProcessId"]   = std::to_string(fsEvent.ProcessId);
    fields["Operation"]   = FileOperationToString(fsEvent.Operation);
    fields["FilePath"]    = WideToAnsi(dosPath, m_name);
    if (fsEvent.NewFilePath[0] != L'\0') {
        fields["NewFilePath"] = WideToAnsi(NtPathToDosPath(std::wstring(fsEvent.NewFilePath)), m_name);
    }
    fields["FileSize"]    = std::to_string(fsEvent.FileSize);
    fields["IsDirectory"] = fsEvent.IsDirectory ? "true" : "false";

    monSvc->RecordEvent(m_name, FileOperationToString(fsEvent.Operation), fields);
}

bool FilesystemMonitorService::IsOperationMonitored(ULONG operation) const
{
    switch (operation) {
    case FS_OPERATION_CREATE:   return m_monitorCreate;
    case FS_OPERATION_WRITE:    return m_monitorWrite;
    case FS_OPERATION_RENAME:   return m_monitorRename;
    case FS_OPERATION_DELETE:   return m_monitorDelete;
    case FS_OPERATION_SET_INFO: return m_monitorSetInfo;
    default:                    return false;
    }
}

void FilesystemMonitorService::HandleWriteClose(const AGENT_FS_EVENT& fsEvent, const std::wstring& dosPath)
{
    if (!ShouldMonitorFile(dosPath)) {
        return;
    }

    std::string ansiPath = WideToAnsi(dosPath, m_name);
    m_logger.Info(m_name, "Scan-on-close: scanning finalized file " + ansiPath);

    // allowOnError=true: if we can't confirm a verdict (timeout/error), leave the
    // file alone - the write already happened and we don't quarantine on a guess.
    bool clean = ScanFileSync(ansiPath, /*allowOnError*/ true);
    if (clean) {
        m_logger.Info(m_name, "Scan-on-close CLEAN: " + ansiPath);
        return;
    }

    m_logger.Warning(m_name, "Scan-on-close INFECTED: " + ansiPath + " - enforcing");
    ApplyMalwareActions(fsEvent, dosPath);
}

void FilesystemMonitorService::ApplyMalwareActions(const AGENT_FS_EVENT& fsEvent, const std::wstring& dosPath)
{
    // Snapshot policy under the lock; the master switch collapses everything to
    // alert-only when enforcement is disabled.
    unsigned long act;
    {
        std::lock_guard<std::mutex> lock(m_configMutex);
        act = m_enableBlocking ? m_malwareActions : FS_ACTION_ALERT;
    }

    std::wstring ntPath(fsEvent.FilePath);
    std::string  ansiPath = WideToAnsi(dosPath, m_name);
    std::string  action = "DETECTED";
    bool removed = false;

    // Block-on-open is independent of removal and uses the NT path (kernel domain).
    if (act & FS_ACTION_BLOCK) {
        PushBlockedPath(ntPath, fsEvent.ProcessId);
    }

    // Quarantine wins over delete; delete is the fallback if the move fails.
    if (act & FS_ACTION_QUARANTINE) {
        std::wstring quarantinedTo;
        if (QuarantineFile(dosPath, quarantinedTo)) {
            action = "QUARANTINED";
            removed = true;
            m_logger.Info(m_name, "Quarantined " + ansiPath + " -> " +
                WideToAnsi(quarantinedTo, m_name));
        } else if (act & FS_ACTION_DELETE) {
            if (DeleteFileW(dosPath.c_str())) {
                action = "DELETED";
                removed = true;
                m_logger.Info(m_name, "Deleted infected file " + ansiPath);
            }
        }
    } else if (act & FS_ACTION_DELETE) {
        if (DeleteFileW(dosPath.c_str())) {
            action = "DELETED";
            removed = true;
            m_logger.Info(m_name, "Deleted infected file " + ansiPath);
        }
    }

    if (!removed) {
        if (act & (FS_ACTION_QUARANTINE | FS_ACTION_DELETE)) {
            action = (act & FS_ACTION_BLOCK) ? "BLOCKLIST_ONLY" : "REMOVE_FAILED";
            m_logger.Error(m_name, "Could not remove infected file " + ansiPath +
                " (err " + std::to_string(GetLastError()) + ")");
        } else if (act & FS_ACTION_BLOCK) {
            action = "BLOCKED";
        }
    }

    RaiseMalwareEvent(fsEvent, ansiPath, action, (act & FS_ACTION_ALERT) != 0);
}

bool FilesystemMonitorService::EvaluateDeleteRename(const AGENT_FS_EVENT& fsEvent, const std::wstring& dosPath)
{
    std::lock_guard<std::mutex> lock(m_configMutex);

    // Detection-only mode never blocks the operation.
    if (!m_enableBlocking) {
        return true;
    }

    for (const auto& protectedPath : m_protectedPaths) {
        if (PathMatches(dosPath, protectedPath)) {
            m_logger.Warning(m_name, FileOperationToString(fsEvent.Operation) +
                " BLOCKED - protected path: " + WideToAnsi(dosPath, m_name));
            return false;
        }
    }
    return true;
}

bool FilesystemMonitorService::ScanFileSync(const std::string& ansiPath, bool allowOnError)
{
    if (m_serviceManager == nullptr) return allowOnError;

    auto am = dynamic_cast<AntiMalwareService*>(
        m_serviceManager->GetService("AntiMalware").get());
    if (am == nullptr) {
        m_logger.Warning(m_name, "AntiMalware service not available for scan: " + ansiPath);
        return allowOnError;
    }

    SyncScanCtx* ctx = (SyncScanCtx*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(SyncScanCtx));
    if (ctx == nullptr) return allowOnError;

    ctx->hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (ctx->hEvent == NULL) {
        HeapFree(GetProcessHeap(), 0, ctx);
        return allowOnError;
    }
    ctx->verdict = TRUE;   // default clean
    ctx->refs = 2;         // this thread + the scan callback

    VerdictCallback cb = [](BOOL verdict, void* p) {
        SyncScanCtx* c = (SyncScanCtx*)p;
        InterlockedExchange(&c->verdict, verdict ? TRUE : FALSE);
        SetEvent(c->hEvent);
        ReleaseSyncScanCtx(c);
    };

    if (!am->ScanFile(ansiPath, cb, ctx)) {
        m_logger.Warning(m_name, "Failed to submit scan for " + ansiPath);
        ReleaseSyncScanCtx(ctx);   // callback ref (will never fire)
        ReleaseSyncScanCtx(ctx);   // our ref
        return allowOnError;
    }

    DWORD timeout = am->GetScanTimeout();
    if (timeout == 0) timeout = 10000;

    // Wait for the scan OR a shutdown signal, whichever comes first, so Stop()
    // never has to wait out the full scan timeout.
    HANDLE waits[2] = { ctx->hEvent, m_shutdownEvent };
    DWORD  waitCount = (m_shutdownEvent != NULL) ? 2 : 1;
    DWORD  wait = WaitForMultipleObjects(waitCount, waits, FALSE, timeout);

    bool result;
    if (wait == WAIT_OBJECT_0) {
        result = (ctx->verdict != FALSE);   // TRUE = clean/allow
    } else if (waitCount == 2 && wait == WAIT_OBJECT_0 + 1) {
        // Shutting down - abandon this scan, don't enforce.
        m_logger.Info(m_name, "Scan aborted (shutting down): " + ansiPath);
        result = allowOnError;
    } else {
        if (wait == WAIT_TIMEOUT)
            m_logger.Warning(m_name, "Scan timed out for " + ansiPath);
        else
            m_logger.Error(m_name, "Scan wait failed for " + ansiPath +
                " (err " + std::to_string(GetLastError()) + ")");
        result = allowOnError;
    }

    ReleaseSyncScanCtx(ctx);   // drop our ref; the callback frees it if still pending
    return result;
}

void FilesystemMonitorService::PushBlockedPath(const std::wstring& ntFilePath, ULONG processId)
{
    if (m_hDevice == INVALID_HANDLE_VALUE) return;

    AGENT_FS_EVENT block = {};
    block.ProcessId = processId;
    // Push the NT path so it matches what the minifilter sees at IRP_MJ_CREATE.
    wcsncpy_s(block.FilePath, _countof(block.FilePath), ntFilePath.c_str(), _TRUNCATE);

    DWORD bytesReturned = 0;
    BOOL ok = DeviceIoControl(
        m_hDevice, IOCTL_ADD_BLOCKED_PATH,
        &block, sizeof(AGENT_FS_EVENT), NULL, 0, &bytesReturned, NULL);
    if (!ok) {
        m_logger.Error(m_name, "IOCTL_ADD_BLOCKED_PATH failed: " + std::to_string(GetLastError()));
    }
}

bool FilesystemMonitorService::QuarantineFile(const std::wstring& srcDosPath, std::wstring& outQuarantined)
{
    const std::wstring baseDir = L"C:\\ProgramData\\Anubis";
    const std::wstring qDir = baseDir + L"\\Quarantine";

    CreateDirectoryW(baseDir.c_str(), NULL);
    CreateDirectoryW(qDir.c_str(), NULL);

    size_t slash = srcDosPath.find_last_of(L"\\/");
    std::wstring leaf = (slash == std::wstring::npos) ? srcDosPath : srcDosPath.substr(slash + 1);

    std::wstring dst = qDir + L"\\" + std::to_wstring(GetTickCount64()) + L"_" + leaf + L".quarantine";

    if (MoveFileExW(srcDosPath.c_str(), dst.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        outQuarantined = dst;
        return true;
    }

    m_logger.Warning(m_name, "Quarantine move failed (err " + std::to_string(GetLastError()) + ")");
    return false;
}

void FilesystemMonitorService::RaiseMalwareEvent(
    const AGENT_FS_EVENT& fsEvent, const std::string& ansiPath,
    const std::string& action, bool alert)
{
    if (m_serviceManager == nullptr) return;

    auto securityEventService = dynamic_cast<SecurityEventService*>(
        m_serviceManager->GetService("SecurityEvent").get());
    if (securityEventService == nullptr) return;

    std::map<std::string, std::string> metadata;
    metadata["operation"]  = "SCAN_ON_CLOSE";
    metadata["process_id"] = std::to_string(fsEvent.ProcessId);
    metadata["action"]     = action;
    metadata["verdict"]    = "INFECTED";

    securityEventService->CreateEvent(
        m_name,
        "FS_MALWARE_ON_WRITE",
        "Malware detected on file write/close",
        "Scan-on-close flagged " + ansiPath + " (" + action + ")",
        ansiPath,
        SecurityEventSeverity::CRITICAL,
        metadata,
        alert);
}

bool FilesystemMonitorService::ShouldMonitorFile(const std::wstring& dosPath)
{
    std::lock_guard<std::mutex> lock(m_configMutex);

    // Only ever scan real drive-letter file paths ("C:\..."). Raw disk / volume /
    // device handle opens surface as "\\?\GLOBALROOT\Device\HarddiskN\..." because
    // NtPathToDosPath can't map them to a drive - those are NOT user files, and
    // scanning them means reading the raw disk. Reject anything that isn't "X:\".
    if (dosPath.size() < 3 || !iswalpha((wint_t)dosPath[0]) ||
        dosPath[1] != L':' || dosPath[2] != L'\\') {
        return false;
    }

    // Exclusions win.
    if (IsExcludedExtension(dosPath)) {
        return false;
    }
    for (const auto& excluded : m_excludedPaths) {
        if (PathMatches(dosPath, excluded)) {
            return false;
        }
    }

    // If an inclusion allowlist is configured, the file must be on it.
    if (!m_monitoredPaths.empty()) {
        for (const auto& included : m_monitoredPaths) {
            if (PathMatches(dosPath, included)) {
                return true;
            }
        }
        return false;
    }

    // No allowlist => monitor everything that wasn't excluded.
    return true;
}

bool FilesystemMonitorService::IsExcludedExtension(const std::wstring& dosPath)
{
    // Caller holds m_configMutex.
    size_t dotPos = dosPath.find_last_of(L'.');
    if (dotPos == std::wstring::npos) return false;

    std::wstring extension = dosPath.substr(dotPos);
    for (const auto& excludedExt : m_excludedExtensions) {
        if (_wcsicmp(extension.c_str(), excludedExt.c_str()) == 0) {
            return true;
        }
    }
    return false;
}

std::wstring FilesystemMonitorService::NtPathToDosPath(const std::wstring& ntPath)
{
    if (ntPath.empty()) return ntPath;

    // Already a DOS path ("C:\...").
    if (ntPath.size() >= 2 && iswalpha((wint_t)ntPath[0]) && ntPath[1] == L':') {
        return ntPath;
    }
    // Object-manager DOS prefix ("\??\C:\...").
    if (ntPath.rfind(L"\\??\\", 0) == 0) {
        return ntPath.substr(4);
    }
    // Device path ("\Device\HarddiskVolumeN\...") -> map to its drive letter.
    if (ntPath.rfind(L"\\Device\\", 0) == 0) {
        wchar_t drives[256];
        DWORD n = GetLogicalDriveStringsW(_countof(drives), drives);
        if (n > 0 && n < _countof(drives)) {
            for (wchar_t* d = drives; *d; d += wcslen(d) + 1) {
                wchar_t letter[3] = { d[0], L':', L'\0' };
                wchar_t target[MAX_PATH];
                if (QueryDosDeviceW(letter, target, MAX_PATH)) {
                    size_t tl = wcslen(target);
                    if (ntPath.size() > tl &&
                        _wcsnicmp(ntPath.c_str(), target, tl) == 0 &&
                        ntPath[tl] == L'\\') {
                        return std::wstring(letter) + ntPath.substr(tl);
                    }
                }
            }
        }
    }
    // Fallback: GLOBALROOT lets Win32 file APIs consume a raw NT device path.
    return L"\\\\?\\GLOBALROOT" + ntPath;
}

std::string FilesystemMonitorService::FileOperationToString(ULONG operation)
{
    switch (operation) {
    case FS_OPERATION_CREATE:   return "CREATE";
    case FS_OPERATION_WRITE:    return "WRITE";
    case FS_OPERATION_RENAME:   return "RENAME";
    case FS_OPERATION_DELETE:   return "DELETE";
    case FS_OPERATION_SET_INFO: return "SET_INFO";
    default:                    return "UNKNOWN(" + std::to_string(operation) + ")";
    }
}
