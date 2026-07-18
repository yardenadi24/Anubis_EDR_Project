#pragma once
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <map>
#include <set>
#include <string>

#include "service_interface.h"
#include <Windows.h>
#include "logger.h"
#include "configuration_manager.h"
#include "commons.h"


class FilesystemMonitorService : public IService
{
public:
    // Response actions applied when a file is flagged as malware on write/copy.
    // Combinable bitmask driven by the "OnMalwareActions" config key.
    enum MalwareAction : unsigned long {
        FS_ACTION_NONE       = 0,
        FS_ACTION_ALERT      = 1ul << 0,   // raise a security event (+ user alert)
        FS_ACTION_QUARANTINE = 1ul << 1,   // move the file into the quarantine folder
        FS_ACTION_DELETE     = 1ul << 2,   // permanently delete the file
        FS_ACTION_BLOCK      = 1ul << 3,   // push the path to the kernel block-on-open list
    };

private:
    const std::string m_name = "FilesystemMonitor";
    ServiceState m_state;
    HANDLE m_hDevice;
    HANDLE m_shutdownEvent;   // signaled on Stop() to abort in-flight scan waits
    std::thread m_pollingThread;
    std::atomic<bool> m_isRunning;
    std::map<std::string, std::string> m_config;
    std::mutex m_configMutex;
    ServiceManager* m_serviceManager;
    Logger& m_logger;

    // Telemetry: which operation types to record (does not affect enforcement)
    bool m_monitorCreate;
    bool m_monitorWrite;
    bool m_monitorRename;
    bool m_monitorDelete;
    bool m_monitorSetInfo;

    // Content scanning happens on write/close (a created file has no content yet)
    bool m_scanOnWrite;

    // Master enforcement switch. false => detection-only (only alerts are raised).
    bool m_enableBlocking;

    // Response actions on a malware hit (bitmask of MalwareAction)
    unsigned long m_malwareActions;

    // Path rules (DOS paths, '*'/'?' wildcards supported)
    std::vector<std::wstring> m_monitoredPaths;     // inclusion allowlist; empty => all
    std::vector<std::wstring> m_excludedPaths;      // never scan
    std::vector<std::wstring> m_excludedExtensions; // never scan by extension
    std::vector<std::wstring> m_protectedPaths;     // may not be deleted/renamed

    // Verdict used when a scan times out or the pipeline can't decide
    bool m_defaultVerdict;

public:
    FilesystemMonitorService();
    ~FilesystemMonitorService();

    // IService interface implementation
    const std::string& GetName() const override { return m_name; }
    bool Initialize() override;
    bool Start() override;
    void Stop() override;
    bool Configure(const std::map<std::string, std::string>& config) override;
    ServiceState GetState() const override { return m_state; }
    void SetServiceManager(ServiceManager* manager) override { m_serviceManager = manager; }

private:
    // Event loop
    void PollingThreadProc();
    void PostVerdict(AGENT_FS_EVENT& fsEvent, bool allow);
    void RecordTelemetry(const AGENT_FS_EVENT& fsEvent, const std::wstring& dosPath);
    bool IsOperationMonitored(ULONG operation) const;

    // Write/close content scan + enforcement
    void HandleWriteClose(const AGENT_FS_EVENT& fsEvent, const std::wstring& dosPath);
    void ApplyMalwareActions(const AGENT_FS_EVENT& fsEvent, const std::wstring& dosPath);

    // Delete/rename policy (ProtectedPaths). Returns true to allow.
    bool EvaluateDeleteRename(const AGENT_FS_EVENT& fsEvent, const std::wstring& dosPath);

    // Anti-malware bridge: submit a synchronous scan. Returns true = clean/allow.
    bool ScanFileSync(const std::string& ansiPath, bool allowOnError);

    // Enforcement primitives
    void PushBlockedPath(const std::wstring& ntFilePath, ULONG processId);
    bool QuarantineFile(const std::wstring& srcDosPath, std::wstring& outQuarantined);
    void RaiseMalwareEvent(const AGENT_FS_EVENT& fsEvent, const std::string& ansiPath,
                           const std::string& action, bool alert);

    // Path helpers
    bool ShouldMonitorFile(const std::wstring& dosPath);
    bool IsExcludedExtension(const std::wstring& dosPath);
    static std::wstring NtPathToDosPath(const std::wstring& ntPath);

    // Config
    bool LoadRules();
    bool LoadRulesUnsafe();
    unsigned long ParseMalwareActions(const std::string& csv) const;
    std::string FileOperationToString(ULONG operation);
};
