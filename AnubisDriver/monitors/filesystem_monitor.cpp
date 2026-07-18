#include "filesystem_monitor.h"
#pragma warning(disable : 4996)
#pragma warning(disable : 4505)

PFILESYSTEM_MONITOR g_pFsMonitor = NULL;

// Frees the path stashed in a stream context when the filter manager tears it down.
VOID FsStreamContextCleanup(_In_ PFLT_CONTEXT Context, _In_ FLT_CONTEXT_TYPE ContextType);

// Post-create name stash (declared here so the registration below can reference it).
FLT_POSTOP_CALLBACK_STATUS
FsPostCreateCallback(
	_Inout_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_In_opt_ PVOID CompletionContext,
	_In_ FLT_POST_OPERATION_FLAGS Flags);

CONST FLT_CONTEXT_REGISTRATION g_FltContexts[] = {
	{ FLT_STREAM_CONTEXT, 0, FsStreamContextCleanup, FS_STREAM_CONTEXT_SIZE, FS_STREAM_CONTEXT_TAG },
	{ FLT_CONTEXT_END }
};

// Minifilter operation callbacks
CONST FLT_OPERATION_REGISTRATION g_FltCallbacks[] = {
	{ IRP_MJ_CREATE,          0, FsPreCreateCallback,        FsPostCreateCallback  },
	{ IRP_MJ_WRITE,           0, FsPreWriteCallback,         NULL                  },
	{ IRP_MJ_SET_INFORMATION, 0, FsPreSetInformationCallback, NULL                 },
	{ IRP_MJ_CLEANUP,         0, NULL,                       FsPostCleanupCallback },
	{ IRP_MJ_OPERATION_END }
};

// Minifilter registration structure
CONST FLT_REGISTRATION g_FltRegistration = {
	sizeof(FLT_REGISTRATION),           // Size
	FLT_REGISTRATION_VERSION,           // Version
	0,                                   // Flags
	g_FltContexts,                       // Context registration
	g_FltCallbacks,                      // Operation callbacks
	FsFilterUnload,                      // FilterUnload
	NULL,                                // InstanceSetup
	NULL,                                // InstanceQueryTeardown
	NULL,                                // InstanceTeardownStart
	NULL,                                // InstanceTeardownComplete
	NULL,                                // GenerateFileName
	NULL,                                // NormalizeNameComponent
	NULL                                 // NormalizeContextCleanup
};

PFILESYSTEM_MONITOR
InitializeFilesystemMonitor(
	_In_ PDRIVER_OBJECT DriverObject
)
{
	NTSTATUS Status = STATUS_SUCCESS;

	g_pFsMonitor = (PFILESYSTEM_MONITOR)ExAllocatePool2(POOL_FLAG_NON_PAGED,
		sizeof(FILESYSTEM_MONITOR),
		EDR_MEMORY_TAG);

	if (g_pFsMonitor == NULL)
	{
		DbgError("Failed to allocate filesystem monitor struct");
		return NULL;
	}

	RtlZeroMemory(g_pFsMonitor, sizeof(FILESYSTEM_MONITOR));

	g_pFsMonitor->g_AgentPID = INVALIDE_PROCESS_ID;
	g_pFsMonitor->g_Monitor = FALSE;
	g_pFsMonitor->g_FilterHandle = NULL;

	// Initialize list event head and spin lock
	InitializeListHead(&(g_pFsMonitor->g_FsMonList));
	KeInitializeSpinLock(&(g_pFsMonitor->g_FsMonLock));
	// Initialize blocked list event head and spin lock
	InitializeListHead(&g_pFsMonitor->g_BlockedList);
	KeInitializeSpinLock(&g_pFsMonitor->g_BlockedLock);

	// Register the minifilter
	Status = FltRegisterFilter(
		DriverObject,
		&g_FltRegistration,
		&g_pFsMonitor->g_FilterHandle);

	if (!NT_SUCCESS(Status))
	{
		DbgError("Failed to register minifilter, status: 0x%X", Status);
		ExFreePoolWithTag(g_pFsMonitor, EDR_MEMORY_TAG);
		g_pFsMonitor = NULL;
		return NULL;
	}

	// Start filtering
	Status = FltStartFiltering(g_pFsMonitor->g_FilterHandle);

	if (!NT_SUCCESS(Status))
	{
		DbgError("Failed to start filtering, status: 0x%X", Status);
		FltUnregisterFilter(g_pFsMonitor->g_FilterHandle);
		ExFreePoolWithTag(g_pFsMonitor, EDR_MEMORY_TAG);
		g_pFsMonitor = NULL;
		return NULL;
	}

	DbgInfo("Filesystem monitor initialized successfully");
	return g_pFsMonitor;
}

VOID
UnInitializeFilesystemMonitor()
{
	if (g_pFsMonitor == NULL)
	{
		return;
	}

	g_pFsMonitor->g_Monitor = FALSE;

	// Unregister the minifilter
	if (g_pFsMonitor->g_FilterHandle != NULL)
	{
		FltUnregisterFilter(g_pFsMonitor->g_FilterHandle);
		g_pFsMonitor->g_FilterHandle = NULL;
	}

	// Clean filesystem event queue
	KIRQL oldIrql;
	KeAcquireSpinLock(&g_pFsMonitor->g_FsMonLock, &oldIrql);
	while (!IsListEmpty(&g_pFsMonitor->g_FsMonList))
	{
		PLIST_ENTRY pEntry = RemoveHeadList(&g_pFsMonitor->g_FsMonList);
		PFS_EVENT pItem = CONTAINING_RECORD(pEntry, FS_EVENT, ListEntry);

		// Signal any waiting threads so they don't hang
		if (pItem->NeedsVerdict && pItem->EventState != FS_EVENT_PROCESSED)
		{
			pItem->AllowOperation = TRUE; // Allow on cleanup
			KeSetEvent(&pItem->Event, IO_NO_INCREMENT, FALSE);
		}

		ReleaseFsEvent(pItem);
	}
	KeReleaseSpinLock(&g_pFsMonitor->g_FsMonLock, oldIrql);


	KeAcquireSpinLock(&g_pFsMonitor->g_BlockedLock, &oldIrql);
	while (!IsListEmpty(&g_pFsMonitor->g_BlockedList))
	{
		PLIST_ENTRY pEntry = RemoveHeadList(&g_pFsMonitor->g_BlockedList);
		PFS_BLOCKED_PATH pItem = CONTAINING_RECORD(pEntry, FS_BLOCKED_PATH, ListEntry);
		ExFreePoolWithTag(pItem->pPath, EDR_MEMORY_TAG);
		ExFreePoolWithTag(pItem, EDR_MEMORY_TAG);
	}
	KeReleaseSpinLock(&g_pFsMonitor->g_BlockedLock, oldIrql);

	ExFreePoolWithTag(g_pFsMonitor, EDR_MEMORY_TAG);
	g_pFsMonitor = NULL;

	DbgInfo("Filesystem monitor uninitialized");
}

NTSTATUS
FsFilterUnload(
	_In_ FLT_FILTER_UNLOAD_FLAGS Flags
)
{
	UNREFERENCED_PARAMETER(Flags);
	DbgInfo("Minifilter unload requested");
	// Actual cleanup is done in UnInitializeFilesystemMonitor
	return STATUS_SUCCESS;
}

PFS_EVENT FindFsEventSafe(
	ULONG ProcessId,
	PWCHAR FilePath
)
{
	PFS_EVENT FoundEvent = NULL;
	KIRQL oldIrql;
	KeAcquireSpinLock(&g_pFsMonitor->g_FsMonLock, &oldIrql);
	FoundEvent = FindFsEventUnSafe(ProcessId, FilePath);
	KeReleaseSpinLock(&g_pFsMonitor->g_FsMonLock, oldIrql);

	return FoundEvent;
}

PFS_EVENT FindFsEventUnSafe(
	ULONG ProcessId,
	PWCHAR FilePath
)
{
	PLIST_ENTRY CurrentEntry;
	PFS_EVENT CurrentEvent;

	CurrentEntry = g_pFsMonitor->g_FsMonList.Flink;

	while (CurrentEntry != &g_pFsMonitor->g_FsMonList)
	{
		CurrentEvent = CONTAINING_RECORD(CurrentEntry, FS_EVENT, ListEntry);

		if (CurrentEvent->ProcessId == ProcessId &&
			CurrentEvent->pFilePath != NULL &&
			FilePath != NULL &&
			_wcsicmp(CurrentEvent->pFilePath, FilePath) == 0)
		{
			return CurrentEvent;
		}

		CurrentEntry = CurrentEntry->Flink;
	}

	return NULL;
}

VOID ReleaseFsEvent(
	PFS_EVENT pFsEvent
)
{
	if (pFsEvent != NULL)
	{
		if (pFsEvent->pFilePath != NULL)
		{
			ExFreePoolWithTag(pFsEvent->pFilePath, EDR_MEMORY_TAG);
		}
		if (pFsEvent->pNewFilePath != NULL)
		{
			ExFreePoolWithTag(pFsEvent->pNewFilePath, EDR_MEMORY_TAG);
		}
		ExFreePoolWithTag(pFsEvent, EDR_MEMORY_TAG);
	}
}

static BOOLEAN
ShouldSkipFile(
	_In_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects
)
{
	UNREFERENCED_PARAMETER(FltObjects);
	UNREFERENCED_PARAMETER(Data);

	if (g_pFsMonitor == NULL || g_pFsMonitor->g_Monitor == FALSE)
	{
		return TRUE;
	}

	// Deliberately do NOT skip on Data->RequestorMode == KernelMode. File copies
	// and any cached / memory-mapped write reach the filter in kernel mode (the
	// Cache Manager and memory manager move the bytes), so skipping kernel-mode
	// I/O blinds us to exactly the copy/write activity we need to scan. Recursion
	// and system noise are handled by the PID checks below.

	ULONG currentPid = HandleToULong(PsGetCurrentProcessId());

	// Skip the agent itself (prevents self-scan recursion / deadlock)
	if ((LONG)currentPid == g_pFsMonitor->g_AgentPID)
	{
		return TRUE;
	}

	// Skip System (PID 0 and 4): idle, lazy writer, modified page writer, etc.
	if (currentPid == 0 || currentPid == 4)
	{
		return TRUE;
	}

	return FALSE;
}

static NTSTATUS
GetFileName(
	_In_ PFLT_CALLBACK_DATA Data,
	_Out_ PFLT_FILE_NAME_INFORMATION* NameInfo
)
{
	NTSTATUS Status;

	Status = FltGetFileNameInformation(
		Data,
		FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
		NameInfo);

	if (!NT_SUCCESS(Status))
	{
		return Status;
	}

	Status = FltParseFileNameInformation(*NameInfo);
	if (!NT_SUCCESS(Status))
	{
		FltReleaseFileNameInformation(*NameInfo);
		*NameInfo = NULL;
		return Status;
	}

	return STATUS_SUCCESS;
}

static PWCHAR
AllocCopyWideString(
	_In_ PCUNICODE_STRING Source,
	_Out_ PULONG OutByteLength
)
{
	if (Source == NULL || Source->Length == 0 || Source->Buffer == NULL)
	{
		*OutByteLength = 0;
		return NULL;
	}

	ULONG allocSize = Source->Length + sizeof(WCHAR); // +null terminator
	PWCHAR pCopy = (PWCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, allocSize, EDR_MEMORY_TAG);

	if (pCopy == NULL)
	{
		*OutByteLength = 0;
		return NULL;
	}

	RtlCopyMemory(pCopy, Source->Buffer, Source->Length);
	pCopy[Source->Length / sizeof(WCHAR)] = L'\0';
	*OutByteLength = Source->Length;

	return pCopy;
}

// Case-insensitive substring test over a (non-null-terminated) UNICODE_STRING.
static BOOLEAN
PathContainsCI(_In_ PCUNICODE_STRING Name, _In_ PCWSTR Sub)
{
	if (Name == NULL || Name->Buffer == NULL)
		return FALSE;

	USHORT nChars = (USHORT)(Name->Length / sizeof(WCHAR));
	USHORT subChars = (USHORT)wcslen(Sub);
	if (subChars == 0 || nChars < subChars)
		return FALSE;

	for (USHORT i = 0; i + subChars <= nChars; i++)
	{
		USHORT j = 0;
		for (; j < subChars; j++)
		{
			if (RtlUpcaseUnicodeChar(Name->Buffer[i + j]) != RtlUpcaseUnicodeChar(Sub[j]))
				break;
		}
		if (j == subChars)
			return TRUE;
	}
	return FALSE;
}

// The OS's own filesystem churn (Windows dir, servicing, recycle bin, our own data)
// is where essentially all the system/kernel noise comes from. Skipping it here in
// the kernel stops those events at the source instead of flooding the agent.
static BOOLEAN
IsSystemNoisePath(_In_ PCUNICODE_STRING Name)
{
	return PathContainsCI(Name, L"\\Windows\\")
		|| PathContainsCI(Name, L"\\ProgramData\\Anubis")
		|| PathContainsCI(Name, L"\\$Recycle.Bin\\")
		|| PathContainsCI(Name, L"\\System Volume Information\\");
}

VOID
FsStreamContextCleanup(
	_In_ PFLT_CONTEXT Context,
	_In_ FLT_CONTEXT_TYPE ContextType)
{
	if (ContextType != FLT_STREAM_CONTEXT)
		return;

	PFS_STREAM_CONTEXT ctx = (PFS_STREAM_CONTEXT)Context;
	PWCHAR name = (PWCHAR)InterlockedExchangePointer((PVOID*)&ctx->pName, NULL);
	if (name != NULL)
		ExFreePoolWithTag(name, EDR_MEMORY_TAG);
}

// Resolve the file path now (reliable mid-operation) and stash it on the stream
// context so cleanup can queue a scan without re-resolving the name - which fails
// at IRP_MJ_CLEANUP. Idempotent: only the first writer's copy is kept.
static VOID
StashStreamName(
	_In_ PFLT_CALLBACK_DATA Data,
	_Inout_ PFS_STREAM_CONTEXT ctx)
{
	if (ctx->pName != NULL)
		return;   // already stashed
	if (KeGetCurrentIrql() > APC_LEVEL)
		return;   // name query needs <= APC_LEVEL

	PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
	if (!NT_SUCCESS(GetFileName(Data, &nameInfo)) || nameInfo == NULL)
		return;

	// Don't monitor OS churn - never stash a name for it, so it never scans on close.
	if (IsSystemNoisePath(&nameInfo->Name))
	{
		FltReleaseFileNameInformation(nameInfo);
		return;
	}

	USHORT cb = nameInfo->Name.Length;
	if (cb > 0)
	{
		PWCHAR copy = (PWCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, cb + sizeof(WCHAR), EDR_MEMORY_TAG);
		if (copy != NULL)
		{
			RtlCopyMemory(copy, nameInfo->Name.Buffer, cb);
			copy[cb / sizeof(WCHAR)] = L'\0';

			// Only publish if nobody else beat us to it.
			if (InterlockedCompareExchangePointer((PVOID*)&ctx->pName, copy, NULL) == NULL)
				ctx->cbName = cb;
			else
				ExFreePoolWithTag(copy, EDR_MEMORY_TAG);
		}
	}

	FltReleaseFileNameInformation(nameInfo);
}

// Get (or create+attach) the stream context for this file, resolve and stash the
// path on it, and optionally mark it dirty. Doing this at create/write time is
// what makes copies reliable: the destination is opened for write in the user's
// context with a resolvable name, even when the data itself is later moved by the
// Cache Manager and we never see an IRP_MJ_WRITE.
static VOID
StashNameForStream(
	_In_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_In_ BOOLEAN SetDirty)
{
	if (KeGetCurrentIrql() > APC_LEVEL)
		return;

	PFS_STREAM_CONTEXT ctx = NULL;
	NTSTATUS status = FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject,
		(PFLT_CONTEXT*)&ctx);

	if (status == STATUS_NOT_FOUND)
	{
		status = FltAllocateContext(g_pFsMonitor->g_FilterHandle, FLT_STREAM_CONTEXT,
			FS_STREAM_CONTEXT_SIZE, NonPagedPool, (PFLT_CONTEXT*)&ctx);
		if (NT_SUCCESS(status))
		{
			ctx->Dirty = 0;
			ctx->pName = NULL;
			ctx->cbName = 0;

			PFS_STREAM_CONTEXT old = NULL;
			NTSTATUS setStatus = FltSetStreamContext(FltObjects->Instance, FltObjects->FileObject,
				FLT_SET_CONTEXT_KEEP_IF_EXISTS, ctx, (PFLT_CONTEXT*)&old);
			if (setStatus == STATUS_FLT_CONTEXT_ALREADY_DEFINED && old != NULL)
			{
				FltReleaseContext(ctx);   // someone raced us; use the existing one
				ctx = old;
			}
			else if (!NT_SUCCESS(setStatus))
			{
				FltReleaseContext(ctx);
				ctx = NULL;
			}
		}
		else
		{
			ctx = NULL;
		}
	}
	else if (!NT_SUCCESS(status))
	{
		ctx = NULL;
	}

	if (ctx != NULL)
	{
		if (SetDirty)
			InterlockedExchange(&ctx->Dirty, 1);
		StashStreamName(Data, ctx);
		FltReleaseContext(ctx);
	}
}

static PFS_EVENT
QueueFsEvent(
	_In_ ULONG ProcessId,
	_In_ ULONG Operation,
	_In_ PUNICODE_STRING FilePath,
	_In_opt_ PUNICODE_STRING NewFilePath,
	_In_ BOOLEAN IsDirectory,
	_In_ BOOLEAN NeedsVerdict
)
{
	PFS_EVENT pFsEvent = (PFS_EVENT)ExAllocatePool2(
		POOL_FLAG_NON_PAGED,
		sizeof(FS_EVENT),
		EDR_MEMORY_TAG);

	if (pFsEvent == NULL)
	{
		DbgError("Failed to allocate FS event");
		return NULL;
	}

	RtlZeroMemory(pFsEvent, sizeof(FS_EVENT));

	pFsEvent->ProcessId = ProcessId;
	pFsEvent->Operation = Operation;
	pFsEvent->IsDirectory = IsDirectory;
	pFsEvent->NeedsVerdict = NeedsVerdict;
	pFsEvent->AllowOperation = TRUE; // Default allow
	pFsEvent->EventState = FS_EVENT_PENDING;
	pFsEvent->FileSize = 0;

	// Copy file path
	pFsEvent->pFilePath = AllocCopyWideString(FilePath, &pFsEvent->cbFilePath);
	if (pFsEvent->pFilePath == NULL && FilePath->Length > 0)
	{
		DbgError("Failed to allocate file path for FS event");
		ExFreePoolWithTag(pFsEvent, EDR_MEMORY_TAG);
		return NULL;
	}

	// Copy new file path (for rename)
	if (NewFilePath != NULL && NewFilePath->Length > 0)
	{
		pFsEvent->pNewFilePath = AllocCopyWideString(NewFilePath, &pFsEvent->cbNewFilePath);
	}

	// Initialize synchronization event (used only if NeedsVerdict)
	if (NeedsVerdict)
	{
		KeInitializeEvent(&pFsEvent->Event, NotificationEvent, FALSE);
	}

	// Insert into the list
	KIRQL oldIrql;
	KeAcquireSpinLock(&g_pFsMonitor->g_FsMonLock, &oldIrql);
	DbgInfo("Inserting FS event: Op=%lu, File=%ws, PID=%lu, NeedsVerdict=%d",
		Operation,
		pFsEvent->pFilePath ? pFsEvent->pFilePath : L"(null)",
		ProcessId,
		NeedsVerdict);
	InsertTailList(&g_pFsMonitor->g_FsMonList, &pFsEvent->ListEntry);
	KeReleaseSpinLock(&g_pFsMonitor->g_FsMonLock, oldIrql);

	return pFsEvent;
}

FLT_PREOP_CALLBACK_STATUS
FsPreWriteCallback(
	_Inout_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
	UNREFERENCED_PARAMETER(CompletionContext);

	if (ShouldSkipFile(Data, FltObjects))
		return FLT_PREOP_SUCCESS_NO_CALLBACK;

	// Skip paging I/O: it is the memory manager's own mechanism and can run at
	// raised IRQL where the stream-context calls below are unsafe.
	if (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO))
		return FLT_PREOP_SUCCESS_NO_CALLBACK;

	// Mark dirty and capture the path (the create-time stash usually did this
	// already, but a write with no prior create context still needs it).
	StashNameForStream(Data, FltObjects, /*SetDirty*/ TRUE);

	return FLT_PREOP_SUCCESS_NO_CALLBACK;   // never block writes
}

// Post-create: for any handle opened with write access, stash the resolved path on
// the stream context now. This is the reliable capture point for copies - the
// destination is opened writable in the user's context and the name resolves here,
// even when the bytes are later moved by the Cache Manager (no IRP_MJ_WRITE).
FLT_POSTOP_CALLBACK_STATUS
FsPostCreateCallback(
	_Inout_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_In_opt_ PVOID CompletionContext,
	_In_ FLT_POST_OPERATION_FLAGS Flags)
{
	UNREFERENCED_PARAMETER(CompletionContext);

	if (Flags & FLTFL_POST_OPERATION_DRAINING)
		return FLT_POSTOP_FINISHED_PROCESSING;

	if (ShouldSkipFile(Data, FltObjects))
		return FLT_POSTOP_FINISHED_PROCESSING;

	// Only successful, writable, non-directory opens are scan candidates.
	if (!NT_SUCCESS(Data->IoStatus.Status))
		return FLT_POSTOP_FINISHED_PROCESSING;
	if (FltObjects->FileObject == NULL || !FltObjects->FileObject->WriteAccess)
		return FLT_POSTOP_FINISHED_PROCESSING;

	StashNameForStream(Data, FltObjects, /*SetDirty*/ FALSE);

	return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS
FsPostCleanupCallback(
	_Inout_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_In_opt_ PVOID CompletionContext,
	_In_ FLT_POST_OPERATION_FLAGS Flags)
{
	UNREFERENCED_PARAMETER(CompletionContext);

	if (Flags & FLTFL_POST_OPERATION_DRAINING)
		return FLT_POSTOP_FINISHED_PROCESSING;

	if (ShouldSkipFile(Data, FltObjects))
		return FLT_POSTOP_FINISHED_PROCESSING;

	// A writable open on this stream stashes the resolved path (at create/write
	// time, where the name resolves reliably). We scan on close ONLY when such a
	// name was stashed - so system/OS churn, which we deliberately never stash,
	// can't reach the scanner even on a writable close. No unreliable cleanup-time
	// name query, and the stash is consumed so one write-session = one scan.
	WCHAR stashBuf[MAX_PATH_SIZE];
	UNICODE_STRING stashName = { 0 };
	PFS_STREAM_CONTEXT ctx = NULL;
	if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
		FltObjects->FileObject,
		(PFLT_CONTEXT*)&ctx)))
	{
		InterlockedExchange(&ctx->Dirty, 0);   // reset write marker
		if (ctx->pName != NULL && ctx->cbName > 0)
		{
			USHORT copyLen = min(ctx->cbName, (MAX_PATH_SIZE - 1) * sizeof(WCHAR));
			RtlCopyMemory(stashBuf, ctx->pName, copyLen);
			stashBuf[copyLen / sizeof(WCHAR)] = L'\0';
			stashName.Buffer = stashBuf;
			stashName.Length = copyLen;
			stashName.MaximumLength = sizeof(stashBuf);

			// Consume the stash so multiple handle-closes don't each re-scan.
			ctx->cbName = 0;
			PWCHAR toFree = (PWCHAR)InterlockedExchangePointer((PVOID*)&ctx->pName, NULL);
			if (toFree != NULL)
				ExFreePoolWithTag(toFree, EDR_MEMORY_TAG);
		}
		FltReleaseContext(ctx);
	}

	if (stashName.Length == 0)
		return FLT_POSTOP_FINISHED_PROCESSING;   // nothing stashed -> not a monitored write

	ULONG pid = HandleToULong(PsGetCurrentProcessId());
	DbgInfo("[TRACE][CLEANUP] QUEUEING (stashed): %wZ [PID: %lu]", &stashName, pid);
	QueueFsEvent(pid, FS_OPERATION_WRITE, &stashName, NULL,
		/*IsDirectory*/ FALSE, /*NeedsVerdict*/ FALSE);

	return FLT_POSTOP_FINISHED_PROCESSING;
}

// Wait for the agent's verdict on a blocking event (NeedsVerdict == TRUE), apply
// it to the IRP, then remove and free the event. Returns the callback status to
// hand back to the filter manager. Fail-open on timeout/error so a stalled agent
// never wedges the filesystem. Safe against the agent posting concurrently: the
// event is only ever removed/freed here under the queue lock, and the post path
// looks it up under the same lock, so one side always sees a consistent list.
static FLT_PREOP_CALLBACK_STATUS
WaitForVerdictAndComplete(
	_In_ PFS_EVENT pFsEvent,
	_Inout_ PFLT_CALLBACK_DATA Data)
{
	LARGE_INTEGER Timeout;
	Timeout.QuadPart = -10 * 1000 * 1000 * 10; // 10 seconds, relative

	NTSTATUS Status = KeWaitForSingleObject(
		&pFsEvent->Event, Executive, KernelMode, FALSE, &Timeout);

	if (Status == STATUS_TIMEOUT)
	{
		DbgError("FS verdict timed out: Op=%lu, PID=%lu", pFsEvent->Operation, pFsEvent->ProcessId);
		pFsEvent->AllowOperation = TRUE; // fail-open
	}
	else if (!NT_SUCCESS(Status))
	{
		DbgError("Failed to wait for FS verdict, status: 0x%X", Status);
		pFsEvent->AllowOperation = TRUE;
	}
	else if (pFsEvent->EventState != FS_EVENT_PROCESSED)
	{
		DbgError("FS event was not properly processed, Op=%lu", pFsEvent->Operation);
		pFsEvent->AllowOperation = TRUE;
	}

	FLT_PREOP_CALLBACK_STATUS callbackStatus;
	if (pFsEvent->AllowOperation)
	{
		callbackStatus = FLT_PREOP_SUCCESS_NO_CALLBACK;
	}
	else
	{
		Data->IoStatus.Status = STATUS_ACCESS_DENIED;
		Data->IoStatus.Information = 0;
		callbackStatus = FLT_PREOP_COMPLETE;
	}

	KIRQL oldIrql;
	KeAcquireSpinLock(&g_pFsMonitor->g_FsMonLock, &oldIrql);
	RemoveEntryList(&pFsEvent->ListEntry);
	KeReleaseSpinLock(&g_pFsMonitor->g_FsMonLock, oldIrql);
	ReleaseFsEvent(pFsEvent);

	return callbackStatus;
}

FLT_PREOP_CALLBACK_STATUS
FsPreCreateCallback(
	_Inout_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_Flt_CompletionContext_Outptr_ PVOID* CompletionContext
)
{
	UNREFERENCED_PARAMETER(CompletionContext);

	if (ShouldSkipFile(Data, FltObjects))
	{
		return FLT_PREOP_SUCCESS_NO_CALLBACK;
	}

	// Resolve the name once and reuse it for every decision below.
	PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
	if (!NT_SUCCESS(GetFileName(Data, &nameInfo)) || nameInfo == NULL)
	{
		return FLT_PREOP_SUCCESS_NO_CALLBACK;
	}

	// Block-on-open: synchronously refuse to open files the agent flagged as
	// malicious. This is the kernel's only hard enforcement on create and needs
	// no agent round-trip, so it stays fast.
	if (IsPathBlocked(nameInfo->Name.Buffer))
	{
		DbgInfo("Blocked open of infected file: %wZ", &nameInfo->Name);
		FltReleaseFileNameInformation(nameInfo);
		Data->IoStatus.Status = STATUS_VIRUS_INFECTED;
		Data->IoStatus.Information = 0;
		return FLT_PREOP_COMPLETE;
	}

	// Skip OS churn entirely: no telemetry, and NO_CALLBACK so the post-create stash
	// doesn't run either. (Block-on-open above still applies to every path.)
	if (IsSystemNoisePath(&nameInfo->Name))
	{
		FltReleaseFileNameInformation(nameInfo);
		return FLT_PREOP_SUCCESS_NO_CALLBACK;
	}

	ULONG pid = HandleToULong(PsGetCurrentProcessId());
	BOOLEAN isDir = BooleanFlagOn(Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE);

	// DELETE_ON_CLOSE is a delete dressed up as a create. Record it as telemetry
	// only (non-blocking) - see the note in FsPreSetInformationCallback on why we
	// no longer block deletes for a verdict.
	ULONG createOptions = Data->Iopb->Parameters.Create.Options & 0x00FFFFFF;
	if (createOptions & FILE_DELETE_ON_CLOSE)
	{
		DbgInfo("DELETE_ON_CLOSE detected: %wZ [PID: %lu]", &nameInfo->Name, pid);
		QueueFsEvent(pid, FS_OPERATION_DELETE, &nameInfo->Name, NULL, isDir, FALSE);
		FltReleaseFileNameInformation(nameInfo);
		return FLT_PREOP_SUCCESS_NO_CALLBACK;
	}

	// Record actual content-producing dispositions (create / overwrite / open-or-create).
	//   FILE_CREATE       - create new only (fail if exists)
	//   FILE_SUPERSEDE    - create or replace
	//   FILE_OVERWRITE_IF - open or create, overwrite if exists
	//   FILE_OPEN_IF      - open or create
	ULONG createDisposition = (Data->Iopb->Parameters.Create.Options >> 24) & 0xFF;
	if (createDisposition == FILE_CREATE ||
		createDisposition == FILE_SUPERSEDE ||
		createDisposition == FILE_OVERWRITE_IF ||
		createDisposition == FILE_OPEN_IF)
	{
		// Telemetry only - do NOT block. A file being created has no content yet,
		// so there is nothing to scan; malware detection happens on write/close.
		DbgInfo("File create: %wZ [PID: %lu, Disposition: 0x%X]",
			&nameInfo->Name, pid, createDisposition);
		QueueFsEvent(pid, FS_OPERATION_CREATE, &nameInfo->Name, NULL, isDir, FALSE);
	}

	FltReleaseFileNameInformation(nameInfo);
	// Return WITH_CALLBACK so FsPostCreateCallback runs and can stash the name for
	// writable opens (the reliable scan-on-close signal for copies).
	return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS
FsPreSetInformationCallback(
	_Inout_ PFLT_CALLBACK_DATA Data,
	_In_ PCFLT_RELATED_OBJECTS FltObjects,
	_Flt_CompletionContext_Outptr_ PVOID* CompletionContext
)
{
	UNREFERENCED_PARAMETER(CompletionContext);

	if (ShouldSkipFile(Data, FltObjects))
	{
		return FLT_PREOP_SUCCESS_NO_CALLBACK;
	}

	FILE_INFORMATION_CLASS fileInfoClass =
		Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

	ULONG operation = 0;

	// Determine operation type
	switch (fileInfoClass)
	{
	case FileRenameInformation:
	case FileRenameInformationEx:
		operation = FS_OPERATION_RENAME;
		break;

	case FileDispositionInformation:
	case FileDispositionInformationEx:
		operation = FS_OPERATION_DELETE;
		break;

	default:
		// Not an operation we care about
		return FLT_PREOP_SUCCESS_NO_CALLBACK;
	}

	// For delete via FileDispositionInformation, verify it's actually setting delete
	if (operation == FS_OPERATION_DELETE)
	{
		if (fileInfoClass == FileDispositionInformation)
		{
			PFILE_DISPOSITION_INFORMATION dispInfo =
				(PFILE_DISPOSITION_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

			if (dispInfo == NULL || !dispInfo->DeleteFile)
			{
				return FLT_PREOP_SUCCESS_NO_CALLBACK;
			}
		}
		else if (fileInfoClass == FileDispositionInformationEx)
		{
			PFILE_DISPOSITION_INFORMATION_EX dispInfoEx =
				(PFILE_DISPOSITION_INFORMATION_EX)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

			if (dispInfoEx == NULL ||
				!(dispInfoEx->Flags & FILE_DISPOSITION_DELETE))
			{
				return FLT_PREOP_SUCCESS_NO_CALLBACK;
			}
		}
	}

	// Get file name
	PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
	NTSTATUS Status = GetFileName(Data, &nameInfo);

	if (!NT_SUCCESS(Status) || nameInfo == NULL)
	{
		return FLT_PREOP_SUCCESS_NO_CALLBACK;
	}

	// Skip OS churn (Windows Update deletes/renames thousands of files under \Windows).
	if (IsSystemNoisePath(&nameInfo->Name))
	{
		FltReleaseFileNameInformation(nameInfo);
		return FLT_PREOP_SUCCESS_NO_CALLBACK;
	}

	ULONG pid = HandleToULong(PsGetCurrentProcessId());
	BOOLEAN isDir = FALSE;

	// Try to determine if target is a directory
	FILE_STANDARD_INFORMATION fileStdInfo;
	Status = FltQueryInformationFile(
		FltObjects->Instance,
		FltObjects->FileObject,
		&fileStdInfo,
		sizeof(FILE_STANDARD_INFORMATION),
		FileStandardInformation,
		NULL);

	if (NT_SUCCESS(Status))
	{
		isDir = fileStdInfo.Directory;
	}

	// Handle rename - extract new name
	UNICODE_STRING newName = { 0 };
	if (operation == FS_OPERATION_RENAME)
	{
		PFILE_RENAME_INFORMATION renameInfo =
			(PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;

		if (renameInfo != NULL && renameInfo->FileNameLength > 0)
		{
			newName.Buffer = renameInfo->FileName;
			newName.Length = (USHORT)renameInfo->FileNameLength;
			newName.MaximumLength = (USHORT)renameInfo->FileNameLength;
		}

		DbgInfo("File rename intercepted: %wZ -> %wZ [PID: %lu]",
			&nameInfo->Name, &newName, pid);
	}
	else
	{
		DbgInfo("File delete intercepted: %wZ [PID: %lu]",
			&nameInfo->Name, pid);
	}

	// Log-only (non-blocking). Blocking every delete/rename for a verdict turns any
	// bulk file churn (e.g. a background Windows Update) into a pipeline-wide stall
	// on the agent's single polling thread, and it is not needed for write/copy
	// malware detection. ProtectedPaths enforcement, if desired, should be gated by
	// a "protection active" flag pushed from the agent so only relevant deletes
	// block - not every delete on the system.
	QueueFsEvent(
		pid, operation, &nameInfo->Name,
		(operation == FS_OPERATION_RENAME) ? &newName : NULL,
		isDir,
		FALSE
	);

	FltReleaseFileNameInformation(nameInfo);
	return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

BOOLEAN IsPathBlocked(_In_ PCWCHAR Path)
{
	if (Path == NULL) return FALSE;

	BOOLEAN found = FALSE;
	KIRQL oldIrql;
	KeAcquireSpinLock(&g_pFsMonitor->g_BlockedLock, &oldIrql);

	for (PLIST_ENTRY e = g_pFsMonitor->g_BlockedList.Flink;
		e != &g_pFsMonitor->g_BlockedList; e = e->Flink) {
		PFS_BLOCKED_PATH b = CONTAINING_RECORD(e, FS_BLOCKED_PATH, ListEntry);
		if (b->pPath && _wcsicmp(b->pPath, Path) == 0) { found = TRUE; break; }
	}

	KeReleaseSpinLock(&g_pFsMonitor->g_BlockedLock, oldIrql);
	return found;
}

VOID AddBlockedPath(_In_ PCWCHAR Path)
{
	if (Path == NULL) return;

	SIZE_T cch = wcslen(Path);
	ULONG  cb = (ULONG)((cch + 1) * sizeof(WCHAR));

	PFS_BLOCKED_PATH b = (PFS_BLOCKED_PATH)ExAllocatePool2(
		POOL_FLAG_NON_PAGED, sizeof(FS_BLOCKED_PATH), EDR_MEMORY_TAG);
	if (b == NULL) return;

	b->pPath = (PWCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, cb, EDR_MEMORY_TAG);
	if (b->pPath == NULL) { ExFreePoolWithTag(b, EDR_MEMORY_TAG); return; }

	RtlCopyMemory(b->pPath, Path, cb);
	b->cbPath = cb;

	KIRQL oldIrql;
	KeAcquireSpinLock(&g_pFsMonitor->g_BlockedLock, &oldIrql);
	InsertTailList(&g_pFsMonitor->g_BlockedList, &b->ListEntry);
	KeReleaseSpinLock(&g_pFsMonitor->g_BlockedLock, oldIrql);

	DbgInfo("Blocklisted (scan-on-close verdict): %ws", Path);
}

