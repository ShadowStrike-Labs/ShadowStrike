/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
/**
 * ============================================================================
 * ShadowStrike NGAV - ENTERPRISE PRE-SET-INFORMATION CALLBACK ENGINE
 * ============================================================================
 *
 * @file PreSetInfo.c
 * @brief Enterprise-grade IRP_MJ_SET_INFORMATION pre-operation callback.
 *
 * Implements Enterprise-grade file set information monitoring with:
 * - Self-protection for AV files (delete/rename blocking)
 * - Ransomware detection via mass rename/delete patterns
 * - Data destruction prevention (mass deletion detection)
 * - File attribute manipulation monitoring
 * - Hard link creation monitoring (credential harvesting detection)
 * - Short name manipulation detection (8.3 name abuse)
 * - End-of-file truncation monitoring (data wiping)
 * - File disposition tracking (delete-on-close)
 * - Rename target validation (path traversal prevention)
 * - Per-process behavioral analysis
 * - Comprehensive telemetry and statistics
 *
 * FILE_INFORMATION_CLASS Coverage:
 * - FileDispositionInformation/Ex: Delete operations
 * - FileRenameInformation/Ex: Rename operations
 * - FileLinkInformation/Ex: Hard link creation
 * - FileShortNameInformation: 8.3 name changes
 * - FileEndOfFileInformation: Truncation/expansion
 * - FileAllocationInformation: Space allocation
 * - FileBasicInformation: Attribute/timestamp changes
 * - FileValidDataLengthInformation: Valid data changes
 *
 * MITRE ATT&CK Coverage:
 * - T1486: Data Encrypted for Impact (ransomware rename patterns)
 * - T1485: Data Destruction (mass deletion detection)
 * - T1070.004: File Deletion (evidence destruction)
 * - T1036: Masquerading (extension change detection)
 * - T1564.004: NTFS File Attributes (hidden attribute abuse)
 * - T1003.001: LSASS Memory (hard link to SAM/SECURITY)
 * - T1562.001: Impair Defenses (AV file tampering)
 *
 * Performance Characteristics:
 * - Early exit for kernel-mode and excluded processes
 * - O(1) PID lookup for exclusions
 * - Minimal string operations on hot paths
 * - Lock-free statistics using InterlockedXxx
 * - Configurable thresholds for detection
 *
 * Security Fixes (v2.1.0):
 * - Fixed reference counting race condition in context management
 * - Fixed unvalidated user-mode buffer access vulnerabilities
 * - Fixed initialization race condition
 * - Fixed shutdown race with outstanding operations
 * - Fixed TOCTOU in stale context cleanup
 * - Fixed non-atomic flag updates
 * - Implemented proper path matching for sensitive files
 * - Implemented telemetry event dispatch
 *
 * @author ShadowStrike Security Team
 * @version 2.1.0 (Enterprise Edition)
 * @copyright (c) 2026 ShadowStrike Security. All rights reserved.
 * ============================================================================
 */

//
// PostCreate.h FIRST. It and Shared/SharedDefs.h both define
// SHADOWSTRIKE_STREAM_CONTEXT under one guard, and the first definition wins;
// this file reads the full one PostCreate allocates (creator identity, signature).
// Every other user of the type includes it first for the same reason.
//
#include "PostCreate.h"
#include "PreSetInfo.h"
#include "FileSystemCallbacks.h"
#include "FileBackupEngine.h"
#include "../../Core/Globals.h"
#include "../../Core/DriverEntry.h"
#include "../../Shared/SharedDefs.h"
#include "../../SelfProtection/SelfProtect.h"
#include "../../Exclusions/ExclusionManager.h"
#include "../../Utilities/MemoryUtils.h"
#include "../../Utilities/FileUtils.h"
#include "../../Utilities/StringUtils.h"
#include "../../Communication/CommPort.h"
#include "../../Cache/ScanCache.h"
#include "../../Behavioral/BehaviorEngine.h"
#include "../../Shared/BehaviorTypes.h"
#include "../../ETW/TelemetryEvents.h"
#include "../../Performance/LookasideLists.h"
#include "USBDeviceControl.h"
#include "../../Utilities/ProcessUtils.h"
#include <ntstrsafe.h>

//
// The send API used by this file is ShadowStrikeSendNotification, declared in
// Communication/CommPort.h which is included above.
//
// A hand-copied forward declaration of ScanBridge's ShadowStrikeSendMessage used
// to sit here, with a comment explaining that ScanBridge.h could not be included
// because it conflicts with CommPort.h. That workaround is what allowed the
// defect below it: with no shared header in play, nothing checked that the buffer
// handed to the send API was actually a framed message, and it was not - the
// callback passed a bare payload struct with no SHADOWSTRIKE_MESSAGE_HEADER in
// front of it. Declaring another module's API by hand removes the one check that
// would have caught it.
//
// If a caller here ever needs an API that genuinely lives only in ScanBridge.h,
// fix the header conflict rather than copying the declaration.
//

// ============================================================================
// PRIVATE CONSTANTS
// ============================================================================

/**
 * @brief Pool tag for PreSetInfo allocations
 */
#define PSI_POOL_TAG                        'iSPS'

/**
 * @brief Maximum file path length for comparison (in bytes)
 */
#define PSI_MAX_PATH_BYTES                  (32768 * sizeof(WCHAR))

/**
 * @brief Maximum allowed buffer allocation for rename info
 */
#define PSI_MAX_RENAME_BUFFER_SIZE          (65535)

/**
 * @brief Ransomware detection: renames per second threshold
 */
#define PSI_RANSOMWARE_RENAME_THRESHOLD     30

/**
 * @brief Ransomware detection: deletes per second threshold
 */
#define PSI_RANSOMWARE_DELETE_THRESHOLD     50

/**
 * @brief Ransomware detection: extension changes threshold
 */
#define PSI_EXTENSION_CHANGE_THRESHOLD      20

/**
 * @brief Data destruction: deletes per minute threshold
 */
#define PSI_DESTRUCTION_DELETE_THRESHOLD    500

/**
 * @brief Credential access: sensitive file hard links threshold
 */
#define PSI_CREDENTIAL_HARDLINK_THRESHOLD   3

/**
 * @brief Time window for rate limiting (100ns units = 1 second)
 */
#define PSI_RATE_LIMIT_WINDOW               10000000LL

/**
 * @brief Suspicious truncation size (file reduced to near zero)
 */
#define PSI_SUSPICIOUS_TRUNCATION_SIZE      4096

/**
 * @brief Maximum tracked processes for behavioral analysis
 */
#define PSI_MAX_TRACKED_PROCESSES           2048

/**
 * @brief Process context expiry time (5 minutes in 100ns)
 */
#define PSI_CONTEXT_EXPIRY_TIME             (5LL * 60 * 10000000)

/**
 * @brief Shutdown wait timeout (10 seconds in 100ns)
 */
#define PSI_SHUTDOWN_WAIT_TIMEOUT           (10LL * 10000000)

/**
 * @brief Shutdown poll interval (10ms in 100ns)
 */
#define PSI_SHUTDOWN_POLL_INTERVAL          (10 * 10000)

// ============================================================================
// SENSITIVE FILE PATTERNS
// ============================================================================

/**
 * @brief Sensitive system file paths for protection matching.
 *
 * MatchMode:
 *   0 = suffix match (path ends with pattern, e.g., \config\SAM)
 *   1 = contains match (path contains pattern, e.g., \drivers\ anywhere in path)
 *
 * Contains-match is used for directory patterns instead of prefix-match because
 * normalized paths from FltGetFileNameInformation start with \Device\HarddiskVolumeN\,
 * so prefix matching against \Windows\ would NEVER succeed.
 */
typedef struct _PSI_SENSITIVE_PATH {
    PCWSTR Pattern;
    UCHAR MatchMode;        // 0 = suffix, 1 = contains
    BOOLEAN BlockDelete;
    BOOLEAN BlockRename;
    BOOLEAN BlockHardLink;
} PSI_SENSITIVE_PATH, *PPSI_SENSITIVE_PATH;

static const PSI_SENSITIVE_PATH g_SensitivePaths[] = {
    // Registry hives - suffix match
    { L"\\Windows\\System32\\config\\SAM",       0, TRUE, TRUE, TRUE },
    { L"\\Windows\\System32\\config\\SECURITY",  0, TRUE, TRUE, TRUE },
    { L"\\Windows\\System32\\config\\SYSTEM",    0, TRUE, TRUE, TRUE },
    { L"\\Windows\\System32\\config\\SOFTWARE",  0, TRUE, TRUE, TRUE },
    { L"\\Windows\\System32\\config\\DEFAULT",   0, TRUE, TRUE, TRUE },

    // Critical system executables - suffix match
    { L"\\Windows\\System32\\lsass.exe",         0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\csrss.exe",         0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\smss.exe",          0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\wininit.exe",       0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\winlogon.exe",      0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\services.exe",      0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\ntoskrnl.exe",      0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\hal.dll",           0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\ntdll.dll",         0, TRUE, TRUE, FALSE },
    { L"\\Windows\\System32\\kernel32.dll",      0, TRUE, TRUE, FALSE },

    // Driver directory - contains match (block any file within \drivers\)
    // Contains-match because normalized paths have device prefix that breaks prefix matching
    { L"\\Windows\\System32\\drivers\\",         1, TRUE, TRUE, FALSE },

    // Boot files - contains match
    { L"\\Windows\\Boot\\",                      1, TRUE, TRUE, FALSE },
    { L"\\EFI\\Microsoft\\Boot\\",               1, TRUE, TRUE, FALSE },

    // Boot manager - suffix match
    { L"\\bootmgr",                              0, TRUE, TRUE, FALSE },
    { L"\\BOOTMGR",                              0, TRUE, TRUE, FALSE },

    // NTFS metadata files - suffix match (case sensitive for NTFS internals)
    { L"\\$MFT",                                 0, TRUE, TRUE, FALSE },
    { L"\\$MFTMirr",                             0, TRUE, TRUE, FALSE },
    { L"\\$LogFile",                             0, TRUE, TRUE, FALSE },
    { L"\\$Volume",                              0, TRUE, TRUE, FALSE },
    { L"\\$AttrDef",                             0, TRUE, TRUE, FALSE },
    { L"\\$Bitmap",                              0, TRUE, TRUE, FALSE },
    { L"\\$Boot",                                0, TRUE, TRUE, FALSE },
    { L"\\$BadClus",                             0, TRUE, TRUE, FALSE },
    { L"\\$Secure",                              0, TRUE, TRUE, FALSE },
    { L"\\$UpCase",                              0, TRUE, TRUE, FALSE },
    { L"\\$Extend",                              0, TRUE, TRUE, FALSE },

    // Sentinel
    { NULL, 0, FALSE, FALSE, FALSE }
};

/**
 * @brief Ransomware extension patterns (commonly appended)
 */
static const PCWSTR g_RansomwareExtensions[] = {
    L".encrypted",
    L".locked",
    L".crypto",
    L".crypt",
    L".enc",
    L".locky",
    L".cerber",
    L".zepto",
    L".odin",
    L".thor",
    L".aesir",
    L".zzzzz",
    L".micro",
    L".crypted",
    L".crinf",
    L".r5a",
    L".WNCRY",
    L".wcry",
    L".wncrypt",
    L".wncryt",
    L".petya",
    L".mira",
    L".globe",
    L".purge",
    L".dharma",
    L".wallet",
    L".onion",
    L".ryuk",
    L".sodinokibi",
    L".revil",
    L".lockbit",
    L".conti",
    L".blackcat",
    L".alphv",
    NULL
};

// ============================================================================
// PRIVATE STRUCTURES
// ============================================================================

/**
 * @brief Per-process SetInfo operation tracking
 */
typedef struct _PSI_PROCESS_CONTEXT {
    LIST_ENTRY ListEntry;
    HANDLE ProcessId;

    //
    // Time-windowed counters (per second)
    //
    volatile LONG RecentRenames;
    volatile LONG RecentDeletes;
    volatile LONG RecentExtensionChanges;
    volatile LONG RecentTruncations;
    volatile LONG RecentHardLinks;
    volatile LONG RecentAttributeChanges;
    LARGE_INTEGER WindowStartTime;

    //
    // Total counters
    //
    volatile LONG64 TotalRenames;
    volatile LONG64 TotalDeletes;
    volatile LONG64 TotalExtensionChanges;
    volatile LONG64 TotalTruncations;
    volatile LONG64 TotalHardLinks;
    volatile LONG64 TotalAttributeChanges;

    //
    // Behavioral flags (use InterlockedOr for updates)
    //
    volatile LONG BehaviorFlags;
    volatile LONG SuspicionScore;
    volatile LONG IsRansomwareSuspect;
    volatile LONG IsDestructionSuspect;
    volatile LONG IsCredentialAccessSuspect;
    volatile LONG IsBlocked;

    //
    // Last activity
    //
    LARGE_INTEGER LastActivityTime;
    LARGE_INTEGER FirstActivityTime;

    //
    // Reference counting
    // RefCount includes: 1 for list membership + N for active users
    //
    volatile LONG RefCount;

} PSI_PROCESS_CONTEXT, *PPSI_PROCESS_CONTEXT;

/**
 * @brief Telemetry event structure for user-mode notification
 *
 * REMOVED. The payload contract now lives in Shared/MessageProtocol.h as
 * SHADOWSTRIKE_FILE_OPERATION_EVENT, because a structure that crosses the
 * kernel/user boundary cannot be declared privately in one .c file - the service
 * could not name the type, so it could not parse the message, and nothing on
 * either side could detect that the frame was malformed. See the commentary on
 * that structure for what it cost.
 */

/**
 * @brief Global PreSetInfo state
 */
typedef struct _PSI_GLOBAL_STATE {
    //
    // Initialization state (use interlocked access)
    //
    volatile LONG InitState;        // 0=uninit, 1=initializing, 2=initialized
    volatile LONG ShuttingDown;

    //
    // Outstanding operation tracking for safe shutdown
    //
    volatile LONG OutstandingOperations;

    //
    // Process context tracking
    //
    LIST_ENTRY ProcessContextList;
    EX_PUSH_LOCK ProcessContextLock;
    volatile LONG ProcessContextCount;

    //
    // Lookaside list for process contexts (centralized if available)
    //
    PLL_LOOKASIDE ProcessContextLookaside;
    NPAGED_LOOKASIDE_LIST ProcessContextLookasideFallback;
    BOOLEAN LookasideInitialized;
    BOOLEAN UseManagedLookaside;

    //
    // Statistics
    //
    struct {
        volatile LONG64 TotalCalls;
        volatile LONG64 DeleteOperations;
        volatile LONG64 RenameOperations;
        volatile LONG64 HardLinkOperations;
        volatile LONG64 TruncationOperations;
        volatile LONG64 AttributeOperations;
        volatile LONG64 ShortNameOperations;
        volatile LONG64 SelfProtectionBlocks;
        volatile LONG64 RansomwareBlocks;
        volatile LONG64 DestructionBlocks;
        volatile LONG64 OwnArtifactDeletes;       // Deletes of files the deleter created
        volatile LONG64 ServicingDeletesAllowed;  // Over-threshold OS servicing deletes allowed
        volatile LONG64 InstallerTransactionAllowed; // Over-threshold Windows Installer Config.Msi ops allowed
        volatile LONG64 CredentialAccessBlocks;
        volatile LONG64 SystemFileBlocks;
        volatile LONG64 ExclusionSkips;
        volatile LONG64 KernelModeSkips;
        volatile LONG64 TelemetryEventsSent;
        volatile LONG64 TelemetryEventsFailed;
        volatile LONG64 CacheInvalidations;
        LARGE_INTEGER StartTime;
    } Stats;

    //
    // Configuration (atomic reads, protected writes)
    //
    volatile LONG BlockRansomwareBehavior;
    volatile LONG BlockDataDestruction;
    volatile LONG BlockCredentialAccess;
    volatile LONG MonitorAttributeChanges;
    volatile LONG RansomwareRenameThreshold;
    volatile LONG RansomwareDeleteThreshold;
    volatile LONG DestructionDeleteThreshold;

} PSI_GLOBAL_STATE, *PPSI_GLOBAL_STATE;

// ============================================================================
// GLOBAL STATE
// ============================================================================

static PSI_GLOBAL_STATE g_PsiState = { 0 };

//
// Minimum length (WCHARs) for a registered install-tree prefix. A real device
// or DOS install prefix is far longer than this; the floor rejects a dangerously
// broad stub such as L"\\??\\" or L"\\Device\\" that, because it ends in a
// backslash, would otherwise prefix-match every path on the volume. Together
// with the leading- and trailing-backslash requirements in the setter it keeps
// the installer-transaction exemption anchored to a real product directory and
// never to a namespace root (task 384, detection integrity).
//
#define PSI_INSTALL_TREE_MIN_CHARS 16

//
// Product install-tree prefixes (task 384). Set once per boot session by the
// product's LocalSystem service through FilterMessageType_RegisterProtectedPath,
// read lock-free on the SetInformation path by PsipPathIsUnderProductInstallTree.
// Valid moves 0 -> 1 only after both buffers and their lengths are fully written
// (InterlockedExchange is a full fence), and is dropped to 0 for the brief
// rewrite window of a re-registration, so a concurrent reader observes either the
// complete previous value or the complete new one - never a torn prefix. A reader
// that catches Valid == 0 declines the exemption, and the operation is then
// judged by the ordinary behavioral rules (fail-safe toward detection).
//
typedef struct _PSI_PRODUCT_INSTALL_TREE {
    volatile LONG Valid;
    USHORT        DeviceFormLength;   // bytes, excluding the terminator
    USHORT        DosFormLength;      // bytes, excluding the terminator
    WCHAR         DeviceForm[SHADOWSTRIKE_INSTALL_TREE_MAX_CHARS];
    WCHAR         DosForm[SHADOWSTRIKE_INSTALL_TREE_MAX_CHARS];
} PSI_PRODUCT_INSTALL_TREE;

static PSI_PRODUCT_INSTALL_TREE g_ProductInstallTree = { 0 };

// ============================================================================
// FORWARD DECLARATIONS
// ============================================================================

static PPSI_PROCESS_CONTEXT
PsipLookupProcessContext(
    _In_ HANDLE ProcessId,
    _In_ BOOLEAN CreateIfNotFound
    );

static VOID
PsipReferenceProcessContext(
    _Inout_ PPSI_PROCESS_CONTEXT Context
    );

static VOID
PsipDereferenceProcessContext(
    _Inout_ PPSI_PROCESS_CONTEXT Context
    );

static VOID
PsipUpdateProcessMetrics(
    _In_ HANDLE ProcessId,
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _In_opt_ PCUNICODE_STRING FileName,
    _In_opt_ PCUNICODE_STRING NewFileName,
    _In_ BOOLEAN IsConfirmedDeletion,
    _In_ BOOLEAN IsOwnArtifact
    );

_IRQL_requires_max_(APC_LEVEL)
static BOOLEAN
PsipIsOwnArtifactDeletion(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    );

static BOOLEAN
PsipIsWindowsServicingDeletion(
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo
    );

static BOOLEAN
PsipPathHasVolumeRootConfigMsi(
    _In_ PCUNICODE_STRING Path
    );

static BOOLEAN
PsipPathIsUnderProductInstallTree(
    _In_opt_ PCUNICODE_STRING Path
    );

static BOOLEAN
PsipIsInstallerTransactionOperation(
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_opt_ PCUNICODE_STRING NewFileName
    );

static BOOLEAN
PsipDetectRansomwareBehavior(
    _In_ PPSI_PROCESS_CONTEXT Context
    );

static BOOLEAN
PsipDetectDataDestruction(
    _In_ PPSI_PROCESS_CONTEXT Context
    );

static BOOLEAN
PsipDetectCredentialAccess(
    _In_ PPSI_PROCESS_CONTEXT Context,
    _In_ PCUNICODE_STRING FileName
    );

static BOOLEAN
PsipIsSensitiveSystemFile(
    _In_ PCUNICODE_STRING FileName,
    _Out_opt_ PBOOLEAN BlockDelete,
    _Out_opt_ PBOOLEAN BlockRename,
    _Out_opt_ PBOOLEAN BlockHardLink
    );

static BOOLEAN
PsipIsRansomwareExtension(
    _In_ PCUNICODE_STRING NewFileName
    );

static BOOLEAN
PsipDetectExtensionChange(
    _In_ PCUNICODE_STRING OriginalName,
    _In_ PCUNICODE_STRING NewName
    );

_Must_inspect_result_
static NTSTATUS
PsipGetRenameDestination(
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ PUNICODE_STRING NewFileName
    );

static VOID
PsipSendTelemetryEvent(
    _In_ HANDLE ProcessId,
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _In_ PCUNICODE_STRING FileName,
    _In_ ULONG BlockReason,
    _In_ ULONG SuspicionScore,
    _In_ BOOLEAN WasBlocked
    );

static VOID
PsipResetTimeWindowedMetrics(
    _Inout_ PPSI_PROCESS_CONTEXT Context
    );

static VOID
PsipCleanupStaleContexts(
    VOID
    );

_IRQL_requires_max_(APC_LEVEL)
static BOOLEAN
PsipIsInitialized(
    VOID
    );

// ============================================================================
// INLINE HELPERS
// ============================================================================

/**
 * @brief Check if subsystem is fully initialized and not shutting down.
 */
FORCEINLINE
BOOLEAN
PsipIsInitialized(
    VOID
    )
{
    return (g_PsiState.InitState == 2) && (g_PsiState.ShuttingDown == 0);
}

/**
 * @brief Enter an operation (increment outstanding count).
 */
FORCEINLINE
BOOLEAN
PsipEnterOperation(
    VOID
    )
{
    if (!PsipIsInitialized()) {
        return FALSE;
    }
    InterlockedIncrement(&g_PsiState.OutstandingOperations);

    // Double-check after increment
    if (g_PsiState.ShuttingDown) {
        InterlockedDecrement(&g_PsiState.OutstandingOperations);
        return FALSE;
    }
    return TRUE;
}

/**
 * @brief Leave an operation (decrement outstanding count).
 */
FORCEINLINE
VOID
PsipLeaveOperation(
    VOID
    )
{
    InterlockedDecrement(&g_PsiState.OutstandingOperations);
}

// ============================================================================
// INITIALIZATION AND CLEANUP
// ============================================================================

/**
 * @brief Initialize PreSetInfo subsystem.
 *
 * @return STATUS_SUCCESS on success.
 *
 * @irql PASSIVE_LEVEL
 */
_IRQL_requires_(PASSIVE_LEVEL)
_Must_inspect_result_
NTSTATUS
ShadowStrikeInitializePreSetInfo(
    VOID
    )
{
    LONG prevState;

    PAGED_CODE();

    //
    // Atomically transition from uninitialized (0) to initializing (1)
    //
    prevState = InterlockedCompareExchange(&g_PsiState.InitState, 1, 0);

    if (prevState == 2) {
        // Already fully initialized
        return STATUS_ALREADY_REGISTERED;
    }

    if (prevState == 1) {
        // Another thread is currently initializing - wait for it
        while (g_PsiState.InitState == 1) {
            LARGE_INTEGER delay;
            delay.QuadPart = -10000; // 1ms
            KeDelayExecutionThread(KernelMode, FALSE, &delay);
        }
        return (g_PsiState.InitState == 2) ? STATUS_ALREADY_REGISTERED : STATUS_UNSUCCESSFUL;
    }

    //
    // We won the race - initialize
    //
    g_PsiState.ShuttingDown = 0;
    g_PsiState.OutstandingOperations = 0;
    g_PsiState.ProcessContextCount = 0;
    g_PsiState.LookasideInitialized = FALSE;

    //
    // Initialize process context list
    //
    InitializeListHead(&g_PsiState.ProcessContextList);
    ExInitializePushLock(&g_PsiState.ProcessContextLock);

    //
    // Initialize lookaside list (centralized manager preferred)
    //
    {
        PLL_MANAGER llMgr = ShadowStrikeGetLookasideManager();
        if (llMgr != NULL) {
            NTSTATUS llStatus = LlCreateLookaside(
                llMgr,
                "PreSetInfo",
                PSI_POOL_TAG,
                sizeof(PSI_PROCESS_CONTEXT),
                FALSE,
                &g_PsiState.ProcessContextLookaside
            );
            if (NT_SUCCESS(llStatus)) {
                g_PsiState.UseManagedLookaside = TRUE;
            } else {
                DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                           "[ShadowStrike] PreSetInfo: LlCreateLookaside failed 0x%08X, raw fallback\n",
                           llStatus);
                g_PsiState.ProcessContextLookaside = NULL;
                g_PsiState.UseManagedLookaside = FALSE;
            }
        } else {
            g_PsiState.ProcessContextLookaside = NULL;
            g_PsiState.UseManagedLookaside = FALSE;
        }

        if (!g_PsiState.UseManagedLookaside) {
            ExInitializeNPagedLookasideList(
                &g_PsiState.ProcessContextLookasideFallback,
                NULL, NULL, POOL_NX_ALLOCATION,
                sizeof(PSI_PROCESS_CONTEXT),
                PSI_POOL_TAG, 0
            );
        }
    }
    g_PsiState.LookasideInitialized = TRUE;

    //
    // Set default configuration
    //
    InterlockedExchange(&g_PsiState.BlockRansomwareBehavior, TRUE);
    InterlockedExchange(&g_PsiState.BlockDataDestruction, TRUE);
    InterlockedExchange(&g_PsiState.BlockCredentialAccess, TRUE);
    InterlockedExchange(&g_PsiState.MonitorAttributeChanges, TRUE);
    InterlockedExchange(&g_PsiState.RansomwareRenameThreshold, PSI_RANSOMWARE_RENAME_THRESHOLD);
    InterlockedExchange(&g_PsiState.RansomwareDeleteThreshold, PSI_RANSOMWARE_DELETE_THRESHOLD);
    InterlockedExchange(&g_PsiState.DestructionDeleteThreshold, PSI_DESTRUCTION_DELETE_THRESHOLD);

    //
    // Initialize statistics
    //
    RtlZeroMemory(&g_PsiState.Stats, sizeof(g_PsiState.Stats));
    KeQuerySystemTime(&g_PsiState.Stats.StartTime);

    //
    // Mark as fully initialized
    //
    MemoryBarrier();
    InterlockedExchange(&g_PsiState.InitState, 2);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "[ShadowStrike/PreSetInfo] Subsystem initialized (v2.1.0)\n");

    return STATUS_SUCCESS;
}

/**
 * @brief Cleanup PreSetInfo subsystem.
 *
 * @irql PASSIVE_LEVEL
 */
_IRQL_requires_(PASSIVE_LEVEL)
VOID
ShadowStrikeCleanupPreSetInfo(
    VOID
    )
{
    PLIST_ENTRY entry;
    PPSI_PROCESS_CONTEXT context;

    PAGED_CODE();

    //
    // Check if initialized
    //
    if (g_PsiState.InitState != 2) {
        return;
    }

    //
    // Signal shutdown â€” PsipEnterOperation will fail after this
    //
    InterlockedExchange(&g_PsiState.ShuttingDown, 1);
    MemoryBarrier();

    //
    // Wait for ALL outstanding operations to complete.
    // CRITICAL: Must use INFINITE wait here. A timed wait that expires and
    // proceeds to delete the lookaside while operations are still outstanding
    // will cause BSOD when those operations later free to the deleted lookaside.
    // PreSetInfo callback is synchronous (FLT_PREOP_SUCCESS_NO_CALLBACK / 
    // FLT_PREOP_COMPLETE â€” no post-op), so outstanding ops are actively running
    // on other CPUs and will complete in bounded time.
    //
    {
        ULONG spinCount = 0;
        LARGE_INTEGER pollInterval;
        pollInterval.QuadPart = -(10 * 10000); // 10ms

        while (g_PsiState.OutstandingOperations > 0) {
            KeDelayExecutionThread(KernelMode, FALSE, &pollInterval);
            spinCount++;

            //
            // Log periodically so we can diagnose hangs
            //
            if ((spinCount % 1000) == 0) {
                ULONG waitSeconds = (spinCount * 10) / 1000;
                ULONG waitFracMs = (spinCount * 10) % 1000;
                DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                           "[ShadowStrike/PreSetInfo] Shutdown waiting: %ld outstanding ops (%lu.%lus)\n",
                           g_PsiState.OutstandingOperations,
                           waitSeconds,
                           waitFracMs / 100);
            }
        }
    }

    //
    // Now mark as not initialized to prevent new lookups
    //
    InterlockedExchange(&g_PsiState.InitState, 0);
    MemoryBarrier();

    //
    // Free all process contexts
    //
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_PsiState.ProcessContextLock);

    while (!IsListEmpty(&g_PsiState.ProcessContextList)) {
        entry = RemoveHeadList(&g_PsiState.ProcessContextList);
        context = CONTAINING_RECORD(entry, PSI_PROCESS_CONTEXT, ListEntry);
        InitializeListHead(&context->ListEntry);
        if (g_PsiState.UseManagedLookaside && g_PsiState.ProcessContextLookaside != NULL) {
            LlFree(g_PsiState.ProcessContextLookaside, context);
        } else {
            ExFreeToNPagedLookasideList(&g_PsiState.ProcessContextLookasideFallback, context);
        }
    }
    g_PsiState.ProcessContextCount = 0;

    ExReleasePushLockExclusive(&g_PsiState.ProcessContextLock);
    KeLeaveCriticalRegion();

    //
    // Delete lookaside list
    //
    if (g_PsiState.LookasideInitialized) {
        if (g_PsiState.UseManagedLookaside && g_PsiState.ProcessContextLookaside != NULL) {
            PLL_MANAGER llMgr = ShadowStrikeGetLookasideManager();
            if (llMgr != NULL) {
                LlDestroyLookaside(llMgr, g_PsiState.ProcessContextLookaside);
            }
            g_PsiState.ProcessContextLookaside = NULL;
        } else {
            ExDeleteNPagedLookasideList(&g_PsiState.ProcessContextLookasideFallback);
        }
        g_PsiState.LookasideInitialized = FALSE;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "[ShadowStrike/PreSetInfo] Shutdown complete. Stats: "
               "Calls=%lld, Deletes=%lld, Renames=%lld, Blocked=%lld, Telemetry=%lld\n",
               g_PsiState.Stats.TotalCalls,
               g_PsiState.Stats.DeleteOperations,
               g_PsiState.Stats.RenameOperations,
               g_PsiState.Stats.SelfProtectionBlocks +
               g_PsiState.Stats.RansomwareBlocks +
               g_PsiState.Stats.DestructionBlocks,
               g_PsiState.Stats.TelemetryEventsSent);
}

// ============================================================================
// MAIN CALLBACK IMPLEMENTATION
// ============================================================================

/**
 * @brief Pre-operation callback for IRP_MJ_SET_INFORMATION.
 *
 * Enterprise-grade handler for file set information operations including:
 * - Self-protection (delete/rename of AV files)
 * - Ransomware detection (mass rename/delete patterns)
 * - Data destruction prevention
 * - Credential access detection (hard links to SAM/SECURITY)
 * - File attribute manipulation monitoring
 *
 * @param Data              Callback data from filter manager
 * @param FltObjects        Filter objects (volume, instance, file)
 * @param CompletionContext Not used (no post-op callback)
 *
 * @return FLT_PREOP_SUCCESS_NO_CALLBACK or FLT_PREOP_COMPLETE (blocked)
 *
 * @irql PASSIVE_LEVEL to APC_LEVEL
 */
_IRQL_requires_max_(APC_LEVEL)
FLT_PREOP_CALLBACK_STATUS
ShadowStrikePreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
    )
{
    NTSTATUS status;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    HANDLE requestorPid;
    FILE_INFORMATION_CLASS infoClass;
    BOOLEAN shouldBlock = FALSE;
    ULONG blockReason = 0;
    UNICODE_STRING newFileName = { 0 };
    BOOLEAN newFileNameAllocated = FALSE;
    PPSI_PROCESS_CONTEXT processContext = NULL;
    BOOLEAN operationEntered = FALSE;
    BOOLEAN isActualDeletion = FALSE;
    BOOLEAN blockDelete = FALSE;
    BOOLEAN blockRename = FALSE;
    BOOLEAN blockHardLink = FALSE;

    //
    // SAL: _Flt_CompletionContext_Outptr_ requires explicit write
    //
    *CompletionContext = NULL;

    SHADOW_FS_BOOT_TRACE("PreSetInfo", "enter");

    //
    // Fast path: Check if driver is ready
    //
    if (!SHADOWSTRIKE_IS_READY()) {
        SHADOW_FS_BOOT_TRACE("PreSetInfo", "skip-not-ready");
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // Fast path: Skip kernel-mode operations
    //
    if (Data->RequestorMode == KernelMode) {
        if (PsipIsInitialized()) {
            InterlockedIncrement64(&g_PsiState.Stats.KernelModeSkips);
        }
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // Fast path: Skip paging I/O. SetInformation paths used by the cache
    // manager (e.g. EOF updates during paging writes) must not be filtered
    // -- doing so deadlocks boot under memory pressure.
    //
    if (Data->Iopb != NULL &&
        (FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) ||
         FlagOn(Data->Iopb->IrpFlags, IRP_SYNCHRONOUS_PAGING_IO))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // ====================================================================
    // BOOT-PHASE HARDENING (winlogon grey-screen mitigation)
    // ====================================================================
    //
    // SetInformation during boot is dominated by trusted system-process
    // SetEndOfFile / SetBasicInformation calls. Heavy work below (process
    // context table, behavior engine, telemetry events, KTM tracking)
    // touches subsystems that may not be fully wired during boot. Skip
    // for the boot window; self-protection on opens (PreCreate) already
    // gates tampering before SetInformation can run.
    //
    if (ShadowFsIsBootPhase()) {
        SHADOW_FS_BOOT_TRACE("PreSetInfo", "skip-boot-phase");
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // Get information class
    //
    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;

    //
    // Fast path: Filter only interesting information classes
    //
    switch (infoClass) {
        case FileDispositionInformation:
        case FileDispositionInformationEx:
        case FileRenameInformation:
        case FileRenameInformationEx:
        case FileLinkInformation:
        case FileLinkInformationEx:
        case FileShortNameInformation:
        case FileEndOfFileInformation:
        case FileAllocationInformation:
        case FileBasicInformation:
        case FileValidDataLengthInformation:
            //
            // Proceed with analysis
            //
            break;

        default:
            //
            // Not interesting, skip
            //
            return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    //
    // Enter operation tracking (for safe shutdown)
    //
    if (!PsipEnterOperation()) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    operationEntered = TRUE;

    //
    // Update statistics
    //
    InterlockedIncrement64(&g_PsiState.Stats.TotalCalls);

    switch (infoClass) {
        case FileDispositionInformation:
        {
            //
            // FSC-3 (CRITICAL): Inspect DeleteFile flag before counting as deletion.
            // DeleteFile=FALSE means "clear deletion mark" (undelete), not delete.
            // Counting undeletes as deletions causes false ransomware alerts.
            //
            PFILE_DISPOSITION_INFORMATION dispInfo =
                (PFILE_DISPOSITION_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
            if (Data->Iopb->Parameters.SetFileInformation.Length >=
                sizeof(FILE_DISPOSITION_INFORMATION) &&
                dispInfo != NULL) {
                __try {
                    if (dispInfo->DeleteFile) {
                        InterlockedIncrement64(&g_PsiState.Stats.DeleteOperations);
                        isActualDeletion = TRUE;
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    // Buffer access failed â€” treat as non-deletion (fail-safe)
                }
            }
            break;
        }
        case FileDispositionInformationEx:
        {
            //
            // FSC-3: For Ex variant, check FILE_DISPOSITION_DELETE flag (bit 0).
            // Also detect POSIX semantics (bit 1).
            //
            PFILE_DISPOSITION_INFORMATION_EX dispInfoEx =
                (PFILE_DISPOSITION_INFORMATION_EX)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
            if (Data->Iopb->Parameters.SetFileInformation.Length >=
                sizeof(FILE_DISPOSITION_INFORMATION_EX) &&
                dispInfoEx != NULL) {
                __try {
                    if (dispInfoEx->Flags & FILE_DISPOSITION_DELETE) {
                        InterlockedIncrement64(&g_PsiState.Stats.DeleteOperations);
                        isActualDeletion = TRUE;
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    // Buffer access failed â€” treat as non-deletion (fail-safe)
                }
            }
            break;
        }
        case FileRenameInformation:
        case FileRenameInformationEx:
            InterlockedIncrement64(&g_PsiState.Stats.RenameOperations);
            break;
        case FileLinkInformation:
        case FileLinkInformationEx:
            InterlockedIncrement64(&g_PsiState.Stats.HardLinkOperations);
            break;
        case FileShortNameInformation:
            InterlockedIncrement64(&g_PsiState.Stats.ShortNameOperations);
            break;
        case FileEndOfFileInformation:
        case FileAllocationInformation:
        case FileValidDataLengthInformation:
            InterlockedIncrement64(&g_PsiState.Stats.TruncationOperations);
            break;
        case FileBasicInformation:
            InterlockedIncrement64(&g_PsiState.Stats.AttributeOperations);
            break;
        default:
            break;
    }

    requestorPid = PsGetCurrentProcessId();

    //
    // Check process exclusion
    //
    if (ShadowStrikeIsProcessTrusted(requestorPid) ||
        ShadowStrikeIsProcessExcluded(requestorPid, NULL)) {
        InterlockedIncrement64(&g_PsiState.Stats.ExclusionSkips);
        goto AllowOperation;
    }

    //
    // Get file name information
    //
    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
        );

    if (!NT_SUCCESS(status)) {
        goto AllowOperation;
    }

    status = FltParseFileNameInformation(nameInfo);
    if (!NT_SUCCESS(status)) {
        goto AllowOperation;
    }

    //
    // Check path exclusion
    //
    if (ShadowStrikeIsPathExcluded(&nameInfo->Name, NULL)) {
        InterlockedIncrement64(&g_PsiState.Stats.ExclusionSkips);
        goto AllowOperation;
    }

    //
    // USB Device Control: Block rename/delete on read-only removable volumes
    //
    if (UdcIsSetInfoBlocked(FltObjects)) {
        shouldBlock = TRUE;

        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_WARNING_LEVEL,
            "[ShadowStrike/PreSetInfo] BLOCKED: USB read-only policy denied set-info: %wZ (PID=%lu)\n",
            &nameInfo->Name,
            HandleToULong(requestorPid)
            );

        goto AllowOperation;
    }

    //
    // For rename/link operations, get the destination path
    //
    if (infoClass == FileRenameInformation ||
        infoClass == FileRenameInformationEx ||
        infoClass == FileLinkInformation ||
        infoClass == FileLinkInformationEx) {

        status = PsipGetRenameDestination(Data, &newFileName);
        if (NT_SUCCESS(status)) {
            newFileNameAllocated = TRUE;
        }
    }

    //
    // ========================================================================
    // SELF-PROTECTION CHECK
    // ========================================================================
    //
    if (g_DriverData.Config.SelfProtectionEnabled) {
        BOOLEAN isDeleteOrRename = FALSE;

        switch (infoClass) {
            case FileDispositionInformation:
            case FileDispositionInformationEx:
            case FileRenameInformation:
            case FileRenameInformationEx:
            case FileLinkInformation:
            case FileLinkInformationEx:
                isDeleteOrRename = TRUE;
                break;
            default:
                break;
        }

        if (isDeleteOrRename) {
            if (ShadowStrikeShouldBlockFileAccess(
                    &nameInfo->Name,
                    0,
                    requestorPid,
                    TRUE)) {

                shouldBlock = TRUE;
                blockReason = PSI_BEHAVIOR_AV_TAMPERING;
                InterlockedIncrement64(&g_PsiState.Stats.SelfProtectionBlocks);

                DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                           "[ShadowStrike/PreSetInfo] BLOCKED: Self-protection (source) "
                           "PID=%lu, File=%wZ, Class=%d\n",
                           HandleToULong(requestorPid),
                           &nameInfo->Name,
                           infoClass);

                goto CompleteOperation;
            }

            //
            // FP-C1 FIX: Also check DESTINATION path for rename/hardlink.
            // Without this, an attacker can overwrite a protected file by
            // renaming an unprotected file to the protected path.
            //
            if (newFileNameAllocated && newFileName.Buffer != NULL && newFileName.Length > 0) {
                if (ShadowStrikeShouldBlockFileAccess(
                        &newFileName,
                        0,
                        requestorPid,
                        TRUE)) {

                    shouldBlock = TRUE;
                    blockReason = PSI_BEHAVIOR_AV_TAMPERING;
                    InterlockedIncrement64(&g_PsiState.Stats.SelfProtectionBlocks);

                    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                               "[ShadowStrike/PreSetInfo] BLOCKED: Self-protection (dest) "
                               "PID=%lu, Source=%wZ, Dest=%wZ, Class=%d\n",
                               HandleToULong(requestorPid),
                               &nameInfo->Name,
                               &newFileName,
                               infoClass);

                    goto CompleteOperation;
                }
            }
        }
    }

    //
    // ========================================================================
    // SENSITIVE SYSTEM FILE CHECK
    // ========================================================================
    //
    if (PsipIsSensitiveSystemFile(&nameInfo->Name, &blockDelete, &blockRename, &blockHardLink)) {
        BOOLEAN shouldBlockThis = FALSE;

        switch (infoClass) {
            case FileDispositionInformation:
            case FileDispositionInformationEx:
                shouldBlockThis = blockDelete;
                break;
            case FileRenameInformation:
            case FileRenameInformationEx:
                shouldBlockThis = blockRename;
                break;
            case FileLinkInformation:
            case FileLinkInformationEx:
                shouldBlockThis = blockHardLink;
                break;
            default:
                break;
        }

        if (shouldBlockThis) {
            shouldBlock = TRUE;
            blockReason = PSI_BEHAVIOR_SYSTEM_FILE_ACCESS;
            InterlockedIncrement64(&g_PsiState.Stats.SystemFileBlocks);

            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                       "[ShadowStrike/PreSetInfo] BLOCKED: Sensitive file "
                       "PID=%lu, File=%wZ, Class=%d\n",
                       HandleToULong(requestorPid),
                       &nameInfo->Name,
                       infoClass);

            goto CompleteOperation;
        }
    }

    //
    // ========================================================================
    // CREDENTIAL ACCESS CHECK (HARD LINK TO SAM/SECURITY)
    // ========================================================================
    //
    if ((infoClass == FileLinkInformation || infoClass == FileLinkInformationEx) &&
        g_PsiState.BlockCredentialAccess) {

        //
        // Check if target is a credential file (already checked above, but re-check for hard link)
        //
        if (blockHardLink) {
            processContext = PsipLookupProcessContext(requestorPid, TRUE);
            if (processContext != NULL) {
                InterlockedIncrement(&processContext->RecentHardLinks);
                InterlockedIncrement64(&processContext->TotalHardLinks);

                if (PsipDetectCredentialAccess(processContext, &nameInfo->Name)) {
                    shouldBlock = TRUE;
                    blockReason = PSI_BEHAVIOR_CREDENTIAL_ACCESS;
                    InterlockedIncrement64(&g_PsiState.Stats.CredentialAccessBlocks);

                    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                               "[ShadowStrike/PreSetInfo] BLOCKED: Credential access "
                               "PID=%lu, File=%wZ\n",
                               HandleToULong(requestorPid),
                               &nameInfo->Name);
                }

                PsipDereferenceProcessContext(processContext);
                processContext = NULL;
            }

            if (shouldBlock) {
                goto CompleteOperation;
            }
        }
    }

    //
    // ========================================================================
    // RANSOMWARE ROLLBACK â€” Backup file before rename/delete
    // ========================================================================
    //
    if (infoClass == FileDispositionInformation ||
        infoClass == FileDispositionInformationEx ||
        infoClass == FileRenameInformation ||
        infoClass == FileRenameInformationEx) {

        FBE_OPERATION_TYPE fbeOpType;

        if (infoClass == FileRenameInformation || infoClass == FileRenameInformationEx) {
            fbeOpType = FbeOp_Rename;
        } else {
            fbeOpType = FbeOp_Delete;
        }

        FbePreSetInfoBackup(Data, FltObjects, &nameInfo->Name, fbeOpType);
    }

    //
    // ========================================================================
    // SCAN CACHE INVALIDATION
    // ========================================================================
    // Rename/delete/truncation changes file content or removes the file.
    // Stale cached scan verdicts must be evicted to prevent bypass.
    //
    if (FltObjects->FileObject != NULL) {
        SHADOWSTRIKE_CACHE_KEY cacheKey;
        NTSTATUS cacheStatus;

        cacheStatus = ShadowStrikeCacheBuildKey(FltObjects, &cacheKey);
        if (NT_SUCCESS(cacheStatus)) {
            if (ShadowStrikeCacheRemove(&cacheKey)) {
                InterlockedIncrement64(&g_PsiState.Stats.CacheInvalidations);
            }
        }
    }

    //
    // ========================================================================
    // BEHAVIORAL ANALYSIS
    // ========================================================================
    //
    if (PsipIsInitialized()) {
        //
        // Update process metrics
        //
        PsipUpdateProcessMetrics(
            requestorPid,
            infoClass,
            &nameInfo->Name,
            newFileNameAllocated ? &newFileName : NULL,
            isActualDeletion,
            isActualDeletion && PsipIsOwnArtifactDeletion(FltObjects)
            );

        //
        // Check for ransomware behavior
        //
        if (g_PsiState.BlockRansomwareBehavior) {
            processContext = PsipLookupProcessContext(requestorPid, FALSE);
            if (processContext != NULL) {
                if (PsipDetectRansomwareBehavior(processContext)) {
                    //
                    // Only block deletes and renames from ransomware suspects
                    //
                    if (infoClass == FileDispositionInformation ||
                        infoClass == FileDispositionInformationEx ||
                        infoClass == FileRenameInformation ||
                        infoClass == FileRenameInformationEx) {

                        //
                        // The Windows Installer engine removes a file by moving it
                        // into <volume>\Config.Msi\NNNNN.rbf (an extension-changing
                        // rename) and deletes those backups on commit. At the volume
                        // of a product uninstall that rename burst scores as
                        // ransomware, and the engine is then denied on the .rbf, so
                        // the product cannot be uninstalled (task 384, measured
                        // reason 0x3). A Windows-signed caller operating on
                        // \Config.Msi\ is the engine doing transaction bookkeeping,
                        // not ransomware: Config.Msi holds only transient rollback
                        // files, and a move there is not an in-place encryption
                        // rename of user data. The process stays flagged; only this
                        // operation is allowed. An unsigned process gets nothing.
                        //
                        if (PsipIsInstallerTransactionOperation(
                                nameInfo,
                                newFileNameAllocated ? &newFileName : NULL)) {
                            InterlockedIncrement64(&g_PsiState.Stats.InstallerTransactionAllowed);
                        } else {
                            shouldBlock = TRUE;
                            blockReason = PSI_BEHAVIOR_MASS_RENAME | PSI_BEHAVIOR_MASS_DELETE;
                            InterlockedIncrement64(&g_PsiState.Stats.RansomwareBlocks);

                            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                                       "[ShadowStrike/PreSetInfo] BLOCKED: Ransomware behavior "
                                       "PID=%lu, File=%wZ, Score=%ld\n",
                                       HandleToULong(requestorPid),
                                       &nameInfo->Name,
                                       processContext->SuspicionScore);
                        }
                    }
                }

                PsipDereferenceProcessContext(processContext);
                processContext = NULL;
            }
        }

        if (shouldBlock) {
            goto CompleteOperation;
        }

        //
        // Check for data destruction behavior
        //
        if (g_PsiState.BlockDataDestruction) {
            processContext = PsipLookupProcessContext(requestorPid, FALSE);
            if (processContext != NULL) {
                if (PsipDetectDataDestruction(processContext)) {
                    if ((infoClass == FileDispositionInformation ||
                         infoClass == FileDispositionInformationEx) &&
                        PsipIsWindowsServicingDeletion(nameInfo)) {
                        //
                        // Windows maintaining its own component stores. Counted,
                        // and the process stays marked as a destruction suspect,
                        // so nothing else about it is trusted.
                        //
                        InterlockedIncrement64(&g_PsiState.Stats.ServicingDeletesAllowed);
                    } else if ((infoClass == FileDispositionInformation ||
                                infoClass == FileDispositionInformationEx) &&
                               PsipIsInstallerTransactionOperation(nameInfo, NULL)) {
                        //
                        // The Windows Installer engine deleting its own rollback
                        // backups under \Config.Msi\ on transaction commit. Same
                        // Config.Msi + Windows-signer gate as the rename allow
                        // above; counted, allowed, and the process stays a suspect
                        // so its operations elsewhere are still judged (task 384).
                        //
                        InterlockedIncrement64(&g_PsiState.Stats.InstallerTransactionAllowed);
                    } else if (infoClass == FileDispositionInformation ||
                               infoClass == FileDispositionInformationEx) {

                        shouldBlock = TRUE;
                        blockReason = PSI_BEHAVIOR_MASS_DELETE;
                        InterlockedIncrement64(&g_PsiState.Stats.DestructionBlocks);

                        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                                   "[ShadowStrike/PreSetInfo] BLOCKED: Data destruction "
                                   "PID=%lu, File=%wZ, Deletes=%lld\n",
                                   HandleToULong(requestorPid),
                                   &nameInfo->Name,
                                   processContext->TotalDeletes);
                    }
                }

                PsipDereferenceProcessContext(processContext);
                processContext = NULL;
            }
        }

        if (shouldBlock) {
            goto CompleteOperation;
        }

        //
        // Check for ransomware extension on rename
        //
        if (newFileNameAllocated && newFileName.Length > 0) {
            if (PsipIsRansomwareExtension(&newFileName)) {
                processContext = PsipLookupProcessContext(requestorPid, TRUE);
                if (processContext != NULL) {
                    InterlockedOr(&processContext->BehaviorFlags, PSI_BEHAVIOR_EXTENSION_CHANGE);
                    InterlockedIncrement(&processContext->RecentExtensionChanges);
                    InterlockedIncrement64(&processContext->TotalExtensionChanges);

                    //
                    // High suspicion for ransomware extension
                    //
                    if (processContext->RecentExtensionChanges > 5) {
                        shouldBlock = TRUE;
                        blockReason = PSI_BEHAVIOR_EXTENSION_CHANGE;
                        InterlockedIncrement64(&g_PsiState.Stats.RansomwareBlocks);

                        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                                   "[ShadowStrike/PreSetInfo] BLOCKED: Ransomware extension "
                                   "PID=%lu, File=%wZ -> %wZ\n",
                                   HandleToULong(requestorPid),
                                   &nameInfo->Name,
                                   &newFileName);
                    }

                    PsipDereferenceProcessContext(processContext);
                    processContext = NULL;
                }
            }
        }
    }

CompleteOperation:
    //
    // Send telemetry for blocked or suspicious operations
    //
    if (shouldBlock || blockReason != 0) {
        ULONG score = 0;
        processContext = PsipLookupProcessContext(requestorPid, FALSE);
        if (processContext != NULL) {
            score = (ULONG)processContext->SuspicionScore;
            PsipDereferenceProcessContext(processContext);
        }

        BeEngineSubmitEvent(
            (blockReason & PSI_BEHAVIOR_EXTENSION_CHANGE)
                ? BehaviorEvent_RansomwareBehavior
                : (blockReason & PSI_BEHAVIOR_MASS_DELETE)
                    ? BehaviorEvent_DataDestruction
                    : BehaviorEvent_RansomwareBehavior,
            BehaviorCategory_Impact,
            HandleToULong(requestorPid),
            NULL, 0,
            score,
            shouldBlock,
            NULL
            );

        PsipSendTelemetryEvent(
            requestorPid,
            infoClass,
            &nameInfo->Name,
            blockReason,
            score,
            shouldBlock
            );

        {
            TE_EVENT_ID teEventId;
            PCWSTR teThreatName;
            UINT32 teVerdict = shouldBlock ? 1 : 0;
            UINT32 teOperation;

            if (blockReason & (PSI_BEHAVIOR_MASS_RENAME | PSI_BEHAVIOR_EXTENSION_CHANGE)) {
                teEventId = TeEvent_FileEncrypted;
                teThreatName = L"Ransomware.SetInfo";
            } else if (blockReason & PSI_BEHAVIOR_MASS_DELETE) {
                teEventId = TeEvent_FileDelete;
                teThreatName = L"DataDestruction.MassDelete";
            } else if (blockReason & PSI_BEHAVIOR_CREDENTIAL_ACCESS) {
                teEventId = TeEvent_FileBlocked;
                teThreatName = L"CredentialAccess.HardLink";
            } else {
                teEventId = TeEvent_FileBlocked;
                teThreatName = L"Suspicious.SetInfo";
            }

            if (infoClass == FileRenameInformation || infoClass == FileRenameInformationEx) {
                teOperation = TeEvent_FileRename;
            } else if (infoClass == FileDispositionInformation || infoClass == FileDispositionInformationEx) {
                teOperation = TeEvent_FileDelete;
            } else {
                teOperation = TeEvent_FileWrite;
            }

            TeLogFileEvent(
                teEventId,
                HandleToULong(requestorPid),
                &nameInfo->Name,
                teOperation,
                0,
                teVerdict,
                teThreatName,
                score
                );
        }
    }

AllowOperation:
    //
    // Cleanup
    //
    if (newFileNameAllocated && newFileName.Buffer != NULL) {
        ExFreePoolWithTag(newFileName.Buffer, PSI_POOL_TAG);
        newFileName.Buffer = NULL;
    }

    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    if (operationEntered) {
        PsipLeaveOperation();
    }

    //
    // Block or allow
    //
    if (shouldBlock) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        SHADOWSTRIKE_INC_STAT(FilesBlocked);
        return FLT_PREOP_COMPLETE;
    }

    //
    // For rename/delete operations that were NOT blocked, request post-op
    // callback to send user-mode notifications about the completed change.
    //
    if (infoClass == FileDispositionInformation ||
        infoClass == FileDispositionInformationEx ||
        infoClass == FileRenameInformation ||
        infoClass == FileRenameInformationEx) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// ============================================================================
// PROCESS CONTEXT MANAGEMENT
// ============================================================================

/**
 * @brief Lookup or create a process context.
 *
 * Thread-safe lookup with optional creation. Returns with reference held.
 *
 * @param ProcessId       Process ID to lookup.
 * @param CreateIfNotFound Create new context if not found.
 *
 * @return Context with reference held, or NULL.
 */
static PPSI_PROCESS_CONTEXT
PsipLookupProcessContext(
    _In_ HANDLE ProcessId,
    _In_ BOOLEAN CreateIfNotFound
    )
{
    PLIST_ENTRY entry;
    PPSI_PROCESS_CONTEXT context = NULL;
    PPSI_PROCESS_CONTEXT newContext = NULL;
    LARGE_INTEGER currentTime;

    if (!PsipIsInitialized()) {
        return NULL;
    }

    KeQuerySystemTime(&currentTime);

    //
    // Search existing contexts (shared lock)
    //
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&g_PsiState.ProcessContextLock);

    for (entry = g_PsiState.ProcessContextList.Flink;
         entry != &g_PsiState.ProcessContextList;
         entry = entry->Flink) {

        context = CONTAINING_RECORD(entry, PSI_PROCESS_CONTEXT, ListEntry);

        if (context->ProcessId == ProcessId) {
            //
            // Found - add reference while still under lock
            //
            InterlockedIncrement(&context->RefCount);

            //
            // Check if time window needs reset
            //
            if ((currentTime.QuadPart - context->WindowStartTime.QuadPart) > PSI_RATE_LIMIT_WINDOW) {
                PsipResetTimeWindowedMetrics(context);
            }

            ExReleasePushLockShared(&g_PsiState.ProcessContextLock);
            KeLeaveCriticalRegion();
            return context;
        }
    }

    ExReleasePushLockShared(&g_PsiState.ProcessContextLock);
    KeLeaveCriticalRegion();

    if (!CreateIfNotFound) {
        return NULL;
    }

    //
    // Check max tracked processes
    //
    if (g_PsiState.ProcessContextCount >= PSI_MAX_TRACKED_PROCESSES) {
        PsipCleanupStaleContexts();
    }

    //
    // Pre-allocate new context outside the lock
    //
    if (g_PsiState.UseManagedLookaside && g_PsiState.ProcessContextLookaside != NULL) {
        newContext = (PPSI_PROCESS_CONTEXT)LlAllocate(g_PsiState.ProcessContextLookaside);
    } else {
        newContext = (PPSI_PROCESS_CONTEXT)ExAllocateFromNPagedLookasideList(
            &g_PsiState.ProcessContextLookasideFallback
        );
    }

    if (newContext == NULL) {
        return NULL;
    }

    RtlZeroMemory(newContext, sizeof(PSI_PROCESS_CONTEXT));
    newContext->ProcessId = ProcessId;
    newContext->RefCount = 2;  // 1 for list + 1 for caller
    newContext->WindowStartTime = currentTime;
    newContext->FirstActivityTime = currentTime;
    newContext->LastActivityTime = currentTime;
    InitializeListHead(&newContext->ListEntry);

    //
    // Insert into list (exclusive lock)
    //
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_PsiState.ProcessContextLock);

    //
    // Re-check for race condition - another thread may have created it
    //
    for (entry = g_PsiState.ProcessContextList.Flink;
         entry != &g_PsiState.ProcessContextList;
         entry = entry->Flink) {

        context = CONTAINING_RECORD(entry, PSI_PROCESS_CONTEXT, ListEntry);

        if (context->ProcessId == ProcessId) {
            //
            // Found - someone else created it, use theirs
            //
            InterlockedIncrement(&context->RefCount);
            ExReleasePushLockExclusive(&g_PsiState.ProcessContextLock);
            KeLeaveCriticalRegion();

            // Free our pre-allocated context
            if (g_PsiState.UseManagedLookaside && g_PsiState.ProcessContextLookaside != NULL) {
                LlFree(g_PsiState.ProcessContextLookaside, newContext);
            } else {
                ExFreeToNPagedLookasideList(&g_PsiState.ProcessContextLookasideFallback, newContext);
            }
            return context;
        }
    }

    //
    // Insert our new context
    //
    InsertTailList(&g_PsiState.ProcessContextList, &newContext->ListEntry);
    InterlockedIncrement(&g_PsiState.ProcessContextCount);

    ExReleasePushLockExclusive(&g_PsiState.ProcessContextLock);
    KeLeaveCriticalRegion();

    return newContext;
}

/**
 * @brief Add a reference to a process context.
 */
static VOID
PsipReferenceProcessContext(
    _Inout_ PPSI_PROCESS_CONTEXT Context
    )
{
    InterlockedIncrement(&Context->RefCount);
}

/**
 * @brief Release a reference to a process context.
 *
 * FIXED: Two-phase approach â€” interlocked decrement first (fast path),
 * only acquire exclusive lock if refcount reaches zero (slow path).
 * This avoids serializing all derefs through a single exclusive lock.
 */
static VOID
PsipDereferenceProcessContext(
    _Inout_ PPSI_PROCESS_CONTEXT Context
    )
{
    LONG newRefCount;
    BOOLEAN shouldFree = FALSE;

    //
    // Fast path: decrement without lock. If result > 0, we're done.
    //
    newRefCount = InterlockedDecrement(&Context->RefCount);

    if (newRefCount > 0) {
        return;
    }

    if (newRefCount < 0) {
        //
        // BUG: Over-release detected â€” attempt recovery
        //
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "[ShadowStrike/PreSetInfo] BUG: RefCount went negative for PID=%lu\n",
                   HandleToULong(Context->ProcessId));
        InterlockedExchange(&Context->RefCount, 0);
        return;
    }

    //
    // Slow path: RefCount reached 0. Take exclusive lock and verify
    // no one incremented it back while we were acquiring the lock.
    //
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_PsiState.ProcessContextLock);

    if (Context->RefCount == 0) {
        //
        // Still zero under lock â€” safe to remove from list
        //
        if (!IsListEmpty(&Context->ListEntry)) {
            RemoveEntryList(&Context->ListEntry);
            InitializeListHead(&Context->ListEntry);
            InterlockedDecrement(&g_PsiState.ProcessContextCount);
        }
        shouldFree = TRUE;
    }
    // else: someone re-referenced it while we waited for the lock â€” leave it

    ExReleasePushLockExclusive(&g_PsiState.ProcessContextLock);
    KeLeaveCriticalRegion();

    if (shouldFree) {
        if (g_PsiState.UseManagedLookaside && g_PsiState.ProcessContextLookaside != NULL) {
            LlFree(g_PsiState.ProcessContextLookaside, Context);
        } else {
            ExFreeToNPagedLookasideList(&g_PsiState.ProcessContextLookasideFallback, Context);
        }
    }
}

/**
 * @brief Reset time-windowed metrics when window expires.
 */
static VOID
PsipResetTimeWindowedMetrics(
    _Inout_ PPSI_PROCESS_CONTEXT Context
    )
{
    LARGE_INTEGER currentTime;

    KeQuerySystemTime(&currentTime);

    InterlockedExchange(&Context->RecentRenames, 0);
    InterlockedExchange(&Context->RecentDeletes, 0);
    InterlockedExchange(&Context->RecentExtensionChanges, 0);
    InterlockedExchange(&Context->RecentTruncations, 0);
    InterlockedExchange(&Context->RecentHardLinks, 0);
    InterlockedExchange(&Context->RecentAttributeChanges, 0);
    Context->WindowStartTime = currentTime;
}

/**
 * @brief Cleanup stale process contexts.
 *
 * FIXED: Uses InterlockedCompareExchange to atomically claim contexts
 * for removal, preventing TOCTOU race conditions.
 */
static VOID
PsipCleanupStaleContexts(
    VOID
    )
{
    PLIST_ENTRY entry, next;
    PPSI_PROCESS_CONTEXT context;
    LARGE_INTEGER currentTime;
    LARGE_INTEGER expiryThreshold;
    LIST_ENTRY staleList;
    LONG prevRefCount;

    InitializeListHead(&staleList);

    KeQuerySystemTime(&currentTime);
    expiryThreshold.QuadPart = currentTime.QuadPart - PSI_CONTEXT_EXPIRY_TIME;

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_PsiState.ProcessContextLock);

    for (entry = g_PsiState.ProcessContextList.Flink;
         entry != &g_PsiState.ProcessContextList;
         entry = next) {

        next = entry->Flink;
        context = CONTAINING_RECORD(entry, PSI_PROCESS_CONTEXT, ListEntry);

        //
        // Check if context is stale
        //
        if (context->LastActivityTime.QuadPart < expiryThreshold.QuadPart) {
            //
            // FIXED: Atomically try to claim the context for removal.
            // Only remove if RefCount is exactly 1 (list reference only).
            //
            prevRefCount = InterlockedCompareExchange(&context->RefCount, 0, 1);

            if (prevRefCount == 1) {
                // Successfully claimed - remove from list
                RemoveEntryList(&context->ListEntry);
                InitializeListHead(&context->ListEntry);
                InterlockedDecrement(&g_PsiState.ProcessContextCount);
                InsertTailList(&staleList, &context->ListEntry);
            }
            // If prevRefCount != 1, someone else has a reference, skip it
        }
    }

    ExReleasePushLockExclusive(&g_PsiState.ProcessContextLock);
    KeLeaveCriticalRegion();

    //
    // Free stale contexts outside lock
    //
    while (!IsListEmpty(&staleList)) {
        entry = RemoveHeadList(&staleList);
        context = CONTAINING_RECORD(entry, PSI_PROCESS_CONTEXT, ListEntry);
        if (g_PsiState.UseManagedLookaside && g_PsiState.ProcessContextLookaside != NULL) {
            LlFree(g_PsiState.ProcessContextLookaside, context);
        } else {
            ExFreeToNPagedLookasideList(&g_PsiState.ProcessContextLookasideFallback, context);
        }
    }
}

// ============================================================================
// BEHAVIORAL ANALYSIS
// ============================================================================

static VOID
PsipUpdateProcessMetrics(
    _In_ HANDLE ProcessId,
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _In_opt_ PCUNICODE_STRING FileName,
    _In_opt_ PCUNICODE_STRING NewFileName,
    _In_ BOOLEAN IsConfirmedDeletion,
    _In_ BOOLEAN IsOwnArtifact
    )
{
    PPSI_PROCESS_CONTEXT context;
    LARGE_INTEGER currentTime;

    context = PsipLookupProcessContext(ProcessId, TRUE);
    if (context == NULL) {
        return;
    }

    KeQuerySystemTime(&currentTime);
    context->LastActivityTime = currentTime;

    //
    // Update counters based on operation type
    //
    switch (InfoClass) {
        case FileDispositionInformation:
        case FileDispositionInformationEx:
            //
            // FSC-3: Only count confirmed deletions (DeleteFile=TRUE / FILE_DISPOSITION_DELETE).
            // Undelete operations (clearing delete flag) must NOT inflate ransomware counters.
            //
            //
            // A DELETION IS EVIDENCE OF DESTRUCTION ONLY IF SOMETHING THAT
            // EXISTED BEFORE THE DELETER IS LOST. A process removing a file it
            // created itself - a SQLite journal, a download staging file, a
            // build intermediate - destroys nothing. Counting those made every
            // long-running process that uses temporary files cross the lifetime
            // threshold and lose the ability to delete anything: the Update
            // Orchestrator's store.db-journal was refused this way in the field.
            //
            // The attacker cases still count in full: ransomware deletes the
            // ORIGINAL it read, a wiper deletes files it did not make, and the
            // creator identity cannot be forged from user mode because PostCreate
            // records it in the kernel at FILE_CREATED.
            //
            if (IsConfirmedDeletion) {
                if (IsOwnArtifact) {
                    InterlockedIncrement64(&g_PsiState.Stats.OwnArtifactDeletes);
                } else {
                    InterlockedIncrement(&context->RecentDeletes);
                    InterlockedIncrement64(&context->TotalDeletes);
                }
            }
            break;

        case FileRenameInformation:
        case FileRenameInformationEx:
            InterlockedIncrement(&context->RecentRenames);
            InterlockedIncrement64(&context->TotalRenames);

            //
            // Check for extension change
            //
            if (FileName != NULL && NewFileName != NULL) {
                if (PsipDetectExtensionChange(FileName, NewFileName)) {
                    InterlockedIncrement(&context->RecentExtensionChanges);
                    InterlockedIncrement64(&context->TotalExtensionChanges);
                    InterlockedOr(&context->BehaviorFlags, PSI_BEHAVIOR_EXTENSION_CHANGE);
                }
            }
            break;

        case FileLinkInformation:
        case FileLinkInformationEx:
            InterlockedIncrement(&context->RecentHardLinks);
            InterlockedIncrement64(&context->TotalHardLinks);
            break;

        case FileEndOfFileInformation:
        case FileAllocationInformation:
        case FileValidDataLengthInformation:
            InterlockedIncrement(&context->RecentTruncations);
            InterlockedIncrement64(&context->TotalTruncations);
            break;

        case FileBasicInformation:
            InterlockedIncrement(&context->RecentAttributeChanges);
            InterlockedIncrement64(&context->TotalAttributeChanges);
            break;

        default:
            break;
    }

    PsipDereferenceProcessContext(context);
}


// ============================================================================
// DATA-DESTRUCTION PRECISION (task 329)
// ============================================================================

//
// The wire names the SetInfo reasons; these must stay the same bits.
//
C_ASSERT(PSI_BEHAVIOR_MASS_RENAME        == SS_SETINFO_BLOCK_MASS_RENAME);
C_ASSERT(PSI_BEHAVIOR_MASS_DELETE        == SS_SETINFO_BLOCK_MASS_DELETE);
C_ASSERT(PSI_BEHAVIOR_EXTENSION_CHANGE   == SS_SETINFO_BLOCK_EXTENSION_CHANGE);
C_ASSERT(PSI_BEHAVIOR_CREDENTIAL_ACCESS  == SS_SETINFO_BLOCK_CREDENTIAL_ACCESS);
C_ASSERT(PSI_BEHAVIOR_SYSTEM_FILE_ACCESS == SS_SETINFO_BLOCK_SYSTEM_FILE_ACCESS);
C_ASSERT(PSI_BEHAVIOR_AV_TAMPERING       == SS_SETINFO_BLOCK_AV_TAMPERING);

/**
 * @brief TRUE if the file being deleted was created by the deleting process.
 *
 * Reads the creator identity PostCreate recorded at FILE_CREATED. The fields are
 * written once, before FltSetStreamContext publishes the context, and never
 * change afterwards, so no context lock is needed to read them.
 *
 * Fails toward COUNTING the delete: no context, an invalid context, a context
 * created by another open path, or any mismatch returns FALSE, which is the
 * behaviour this rule had before the distinction existed.
 */
_IRQL_requires_max_(APC_LEVEL)
static BOOLEAN
PsipIsOwnArtifactDeletion(
    _In_ PCFLT_RELATED_OBJECTS FltObjects
    )
{
    PSHADOWSTRIKE_STREAM_CONTEXT streamContext = NULL;
    BOOLEAN own = FALSE;

    if (FltObjects->Instance == NULL || FltObjects->FileObject == NULL) {
        return FALSE;
    }

    if (!NT_SUCCESS(FltGetStreamContext(FltObjects->Instance,
                                        FltObjects->FileObject,
                                        (PFLT_CONTEXT*)&streamContext))) {
        return FALSE;
    }

    if (PocIsValidStreamContext(streamContext) &&
        streamContext->CreatorProcessId != 0 &&
        streamContext->CreatorProcessId == HandleToULong(PsGetCurrentProcessId()) &&
        streamContext->CreatorProcessCreateTime.QuadPart ==
            PsGetProcessCreateTimeQuadPart(PsGetCurrentProcess())) {
        own = TRUE;
    }

    FltReleaseContext(streamContext);
    return own;
}

/**
 * @brief TRUE for a delete that is Windows maintaining a Windows component store.
 *
 * BOTH conditions are required; neither is sufficient alone.
 *
 *   Location - the file is under a store owned by the OS servicing stack:
 *     \Program Files\WindowsApps\     AppX packages (AppXSvc removes uninstalled
 *                                     and superseded packages from \Deleted)
 *     \ProgramData\USOPrivate\        Update Orchestrator state
 *     \Windows\SoftwareDistribution\  Windows Update downloads
 *     \Windows\WinSxS\                component store cleanup (TiWorker)
 *     \Windows\servicing\             CBS servicing state; TiWorker clears
 *                                     Sessions\*.xml during store maintenance
 *     \Windows\CbsTemp\               CBS scratch files written by TiWorker
 *   Matched volume-relative, at the start of the path, so a directory of the
 *   same name elsewhere does not qualify.
 *
 *   Identity - the deleting process image carries a Windows or Microsoft Code
 *   Integrity signing level (ShadowStrikeValidateProcessSignature). A file
 *   location alone never exempts anything; an attacker can create a folder
 *   called WindowsApps but cannot make its process Windows-signed.
 *
 * Only consulted once the process has already crossed the destruction
 * threshold, and the path is tested before the signature, so ordinary deletes
 * never pay for a signature lookup. Not PASSIVE_LEVEL means FALSE: the
 * signature query cannot run, and the delete is judged exactly as before.
 */
static BOOLEAN
PsipIsWindowsServicingDeletion(
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo
    )
{
    static const PCWSTR kServicingRoots[] = {
        L"\\Program Files\\WindowsApps\\",
        L"\\ProgramData\\USOPrivate\\",
        L"\\Windows\\SoftwareDistribution\\",
        L"\\Windows\\WinSxS\\",
        L"\\Windows\\servicing\\",
        L"\\Windows\\CbsTemp\\",
        // Per-user AppX package registration at interactive logon (task 396).
        // StateRepository/AppReadiness rebuild the machine-wide package stores -
        // which ARE the modern shell (Start, ShellExperienceHost, the WinUI
        // framework) - by replacing many files at once, which crosses the
        // mass-delete threshold. Without these two roots the shell's own package
        // registration was blocked as data destruction and the desktop came up
        // blank. Machine-wide stores only; the per-user profile (AppData\Local\
        // Packages) is deliberately NOT exempt, so user-data wipers stay covered.
        L"\\ProgramData\\Microsoft\\Windows\\AppRepository\\",
        L"\\ProgramData\\Microsoft\\Windows\\AppReadiness\\",
    };
    UNICODE_STRING relative;
    BOOLEAN inStore = FALSE;
    BOOLEAN isSigned = FALSE;
    SHADOW_SIGNER_TYPE signer = ShadowSignerNone;
    ULONG i;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || NameInfo == NULL) {
        return FALSE;
    }

    //
    // FltParseFileNameInformation has run, so Volume is the device prefix of
    // Name. Anything else is not a path this check can anchor.
    //
    if (NameInfo->Volume.Length == 0 ||
        NameInfo->Name.Length <= NameInfo->Volume.Length ||
        NameInfo->Name.Buffer != NameInfo->Volume.Buffer) {
        return FALSE;
    }

    relative.Buffer = (PWCH)((PUCHAR)NameInfo->Name.Buffer + NameInfo->Volume.Length);
    relative.Length = (USHORT)(NameInfo->Name.Length - NameInfo->Volume.Length);
    relative.MaximumLength = relative.Length;

    for (i = 0; i < RTL_NUMBER_OF(kServicingRoots); i++) {
        UNICODE_STRING root;
        RtlInitUnicodeString(&root, kServicingRoots[i]);
        if (RtlPrefixUnicodeString(&root, &relative, TRUE)) {
            inStore = TRUE;
            break;
        }
    }

    if (!inStore) {
        return FALSE;
    }

    if (!NT_SUCCESS(ShadowStrikeValidateProcessSignature(PsGetCurrentProcessId(),
                                                        &isSigned,
                                                        &signer)) ||
        !isSigned) {
        return FALSE;
    }

    return (signer == ShadowSignerWindows ||
            signer == ShadowSignerWinTcb ||
            signer == ShadowSignerWinSystem);
}

/**
 * @brief TRUE if Path is at or below a registered install-tree prefix: any file
 *        or subdirectory within the tree, OR the tree's own root directory node.
 *
 * The registered prefix is a directory prefix ending in a backslash (the setter
 * requires it), e.g. \??\C:\...\Phantom\ . RtlPrefixUnicodeString recognizes
 * every descendant of that - \??\C:\...\Phantom\Drivers, ...\Phantom\foo.exe -
 * but NOT the root itself: a delete or rename of the directory names it WITHOUT
 * a trailing backslash (\??\C:\...\Phantom), one WCHAR shorter than the prefix,
 * so the descendant test alone leaves the product's own install root outside the
 * match. That gap denied the uninstaller the one directory it could never
 * remove: the self-protect path blocked RemoveDirectory on the install root with
 * ACCESS_DENIED while every file and subdirectory under it was removed (task 322,
 * VM-measured: 42x error 5 on ...\Phantom\, the lone empty folder left behind;
 * the parent ...\ShadowStrike then survived only because it still held Phantom).
 *
 * The exact-root test closes that boundary: compare Path for equality against the
 * prefix with its single trailing separator removed. Equality, not a prefix, so
 * only the root node is added and a sibling such as ...\PhantomData does not
 * match. Pure structural string compares (RtlPrefixUnicodeString /
 * RtlEqualUnicodeString) over the non-paged global prefix, so callable at any
 * IRQL. Case-insensitive, like every path compare here.
 */
static BOOLEAN
PsipPathMatchesInstallTreePrefix(
    _In_ PCUNICODE_STRING Prefix,
    _In_ PCUNICODE_STRING Path
    )
{
    UNICODE_STRING root;

    if (Prefix->Length < sizeof(WCHAR)) {
        return FALSE;
    }

    //
    // Descendant: a path at or below the prefix (any file or subdirectory).
    //
    if (RtlPrefixUnicodeString(Prefix, Path, TRUE)) {
        return TRUE;
    }

    //
    // Exact root node: the prefix ends in a backslash; the root directory names
    // itself without one, so match Path against the prefix minus that separator.
    //
    if (Prefix->Buffer[Prefix->Length / sizeof(WCHAR) - 1] == L'\\') {
        root.Buffer        = Prefix->Buffer;
        root.Length        = (USHORT)(Prefix->Length - sizeof(WCHAR));
        root.MaximumLength = root.Length;
        if (root.Length > 0 && RtlEqualUnicodeString(&root, Path, TRUE)) {
            return TRUE;
        }
    }

    return FALSE;
}

/**
 * @brief TRUE if Path is at or below the product's own registered install tree -
 *        any file or subdirectory within it, or the tree's own root directory.
 *
 * The product's LocalSystem service registers the tree once per boot
 * (ShadowStrikeRegisterProductInstallTree) in the two forms a SetInformation
 * operation carries: the device form of a source handle name
 * (\Device\HarddiskVolumeN\...\) and the Win32 form of a rename destination
 * (\??\C:\...\), each a directory prefix ending in a backslash. A match means
 * the operation is inside the product's own folder; combined with the
 * Windows-signer gate in PsipIsInstallerTransactionOperation that is the
 * product's own msiexec servicing its own files (it renames each in place to a
 * TBD*.tmp during uninstall), not ransomware touching user data. The per-prefix
 * test is PsipPathMatchesInstallTreePrefix, which matches every descendant AND
 * the exact root node, so the uninstaller can remove the install root directory
 * itself and not only its contents (task 322). Lock-free: a tree
 * mid-re-registration (Valid == 0) declines here and the operation is judged by
 * the ordinary rules. Case-insensitive, like every path compare here.
 */
static BOOLEAN
PsipPathIsUnderProductInstallTree(
    _In_opt_ PCUNICODE_STRING Path
    )
{
    UNICODE_STRING prefix;

    if (Path == NULL || Path->Buffer == NULL || Path->Length == 0) {
        return FALSE;
    }

    //
    // Read the publication flag first. The 0 -> 1 transition in the setter is an
    // InterlockedExchange (full fence) performed only after both buffers and
    // lengths are written, so observing Valid != 0 guarantees the fields read
    // below are the complete, matching set.
    //
    if (g_ProductInstallTree.Valid == 0) {
        return FALSE;
    }

    if (g_ProductInstallTree.DeviceFormLength > 0) {
        prefix.Buffer        = (PWCH)g_ProductInstallTree.DeviceForm;
        prefix.Length        = g_ProductInstallTree.DeviceFormLength;
        prefix.MaximumLength = g_ProductInstallTree.DeviceFormLength;
        if (PsipPathMatchesInstallTreePrefix(&prefix, Path)) {
            return TRUE;
        }
    }

    if (g_ProductInstallTree.DosFormLength > 0) {
        prefix.Buffer        = (PWCH)g_ProductInstallTree.DosForm;
        prefix.Length        = g_ProductInstallTree.DosFormLength;
        prefix.MaximumLength = g_ProductInstallTree.DosFormLength;
        if (PsipPathMatchesInstallTreePrefix(&prefix, Path)) {
            return TRUE;
        }
    }

    return FALSE;
}

//
// Task 360: read-only, exported accessor over the one authoritative install-tree
// matcher above. SelfProtect.c's ShadowStrikeIsPathProtected calls this so the
// file self-protection gate treats the product's own registered install tree as
// a protected location, sharing the single source of truth (g_ProductInstallTree,
// registered once via FilterMessageType_RegisterProtectedPath in both device and
// \??\ DOS form) rather than keeping a second copy of the tree in the SelfProtect
// path table. Same lock-free, dual-form, case-insensitive contract as the
// internal matcher. The file gate's installer/servicing allow
// (ShadowStrikeIsInstallerServicingOwnTree) still lets the product's own signed
// uninstall remove the tree, so activating protection does not re-break uninstall.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
ShadowStrikeIsPathUnderProductInstallTree(
    _In_opt_ PCUNICODE_STRING Path
    )
{
    return PsipPathIsUnderProductInstallTree(Path);
}

/**
 * @brief TRUE if Path names a Config.Msi directory at a volume root.
 *
 * The Windows Installer engine's transaction/rollback directory is always
 * <volume>\Config.Msi\. Two forms reach this check: the normalized device form
 * of a source handle (\Device\HarddiskVolumeN\Config.Msi\...) and the Win32 form
 * a rename destination carries (\??\C:\Config.Msi\...). In both, the directory is
 * at the volume root exactly when the character before "\Config.Msi\" ends a
 * volume specifier - a drive colon, or the trailing digit of HarddiskVolumeN. A
 * nested ...\x\Config.Msi\ is deliberately not matched. Case-insensitive.
 */
static BOOLEAN
PsipPathHasVolumeRootConfigMsi(
    _In_ PCUNICODE_STRING Path
    )
{
    UNICODE_STRING tag = RTL_CONSTANT_STRING(L"\\Config.Msi\\");
    USHORT tagChars, pathChars, i;

    if (Path == NULL || Path->Buffer == NULL) {
        return FALSE;
    }

    tagChars  = (USHORT)(tag.Length / sizeof(WCHAR));
    pathChars = (USHORT)(Path->Length / sizeof(WCHAR));

    //
    // At least one character must precede the tag (the volume specifier).
    //
    if (pathChars <= tagChars) {
        return FALSE;
    }

    for (i = 1; (USHORT)(i + tagChars) <= pathChars; i++) {
        UNICODE_STRING window;
        window.Buffer        = &Path->Buffer[i];
        window.Length        = tag.Length;
        window.MaximumLength = tag.Length;
        if (RtlEqualUnicodeString(&window, &tag, TRUE)) {
            WCHAR prev = Path->Buffer[i - 1];
            if (prev == L':' || (prev >= L'0' && prev <= L'9')) {
                return TRUE;
            }
        }
    }

    return FALSE;
}

/**
 * @brief TRUE for a rename/delete that is the Windows Installer engine operating
 *        on its own transaction files, which must not score as ransomware.
 *
 * Gate, both required:
 *   Location - the source (delete target) or the rename destination is either a
 *              volume-root Config.Msi path OR inside the product's own registered
 *              install tree. Config.Msi holds only transient .rbf/.rbs rollback
 *              files the engine writes during a transaction; the install tree is
 *              the product's own folder, serviced in place during uninstall
 *              (each file renamed to a TBD*.tmp before removal). Neither is where
 *              ransomware or a wiper operates - that is user data elsewhere.
 *   Identity - the requesting process carries a Windows Code Integrity signing
 *              level (ShadowStrikeValidateProcessSignature), i.e. msiexec/msiserver.
 *
 * Only an allow: the process stays counted as a suspect, and any operation it
 * makes outside these locations is judged exactly as before. An unsigned process,
 * or a signed one operating on user data, gets nothing. Not PASSIVE_LEVEL means
 * FALSE, as the signature query cannot run.
 */
static BOOLEAN
PsipIsInstallerTransactionOperation(
    _In_ PFLT_FILE_NAME_INFORMATION NameInfo,
    _In_opt_ PCUNICODE_STRING NewFileName
    )
{
    BOOLEAN inConfigMsi = FALSE;
    BOOLEAN inInstallTree = FALSE;
    BOOLEAN inInstallerLocation;
    BOOLEAN isSigned = FALSE;
    SHADOW_SIGNER_TYPE signer = ShadowSignerNone;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    //
    // Location (1): the volume-root Config.Msi transaction directory, matched
    // structurally and present on every machine. The source handle name carries
    // the device form; a rename destination carries the Win32 form; the matcher
    // recognizes Config.Msi in either.
    //
    if (NameInfo != NULL && PsipPathHasVolumeRootConfigMsi(&NameInfo->Name)) {
        inConfigMsi = TRUE;
    }
    if (!inConfigMsi && NewFileName != NULL && NewFileName->Length > 0 &&
        PsipPathHasVolumeRootConfigMsi(NewFileName)) {
        inConfigMsi = TRUE;
    }

    //
    // Location (2): the product's own install tree, registered by the LocalSystem
    // service at startup. During uninstall msiexec renames each file in place to
    // a TBD*.tmp here before moving it into Config.Msi; without this that in-tree
    // rename burst is still scored as ransomware (task 384, VM-measured 0x3).
    // Checked in both forms against both registered prefixes.
    //
    if (NameInfo != NULL && PsipPathIsUnderProductInstallTree(&NameInfo->Name)) {
        inInstallTree = TRUE;
    }
    if (!inInstallTree && NewFileName != NULL && NewFileName->Length > 0 &&
        PsipPathIsUnderProductInstallTree(NewFileName)) {
        inInstallTree = TRUE;
    }

    inInstallerLocation = (inConfigMsi || inInstallTree);
    if (!inInstallerLocation) {
        return FALSE;
    }

    if (!NT_SUCCESS(ShadowStrikeValidateProcessSignature(PsGetCurrentProcessId(),
                                                        &isSigned,
                                                        &signer)) ||
        !isSigned) {
        return FALSE;
    }

    return (signer == ShadowSignerWindows ||
            signer == ShadowSignerWinTcb ||
            signer == ShadowSignerWinSystem);
}

//
// Public counterpart for the self-protection file-deny path (SelfProtect.c,
// ShadowStrikeShouldBlockFileAccess). task 322.
//
// That path blocks writes/deletes of protected product files by any process
// that is not a registered protected process. It correctly stops tampering, but
// it also blocked the product's OWN uninstall: msiexec's RemoveFiles deletes the
// installed files and every delete was denied, so the MSI failed 0x80070005 and
// the product could not be removed. This is the same gate
// PsipIsInstallerTransactionOperation applies on the mass-operation path (task
// 384), reduced to the install-tree location only - Config.Msi sits at a volume
// root and is never a protected product path, so it cannot reach the self-protect
// block and does not belong here. Both conditions are required: a Windows Code
// Integrity signer (msiexec / the OS servicing stack) AND a path inside the
// product's own registered install tree. It is only ever an ALLOW, and only for
// the product's own folder; a third-party-signed or unsigned caller, or any path
// outside the tree, still blocks. PASSIVE_LEVEL only (the signature query cannot
// run higher); a higher IRQL, an unregistered tree, or an unsigned caller all
// decline and leave the block in force, so the narrowing fails safe toward
// self-protection.
//
_IRQL_requires_max_(DISPATCH_LEVEL)
BOOLEAN
ShadowStrikeIsInstallerServicingOwnTree(
    _In_opt_ PCUNICODE_STRING Path,
    _In_ HANDLE RequestorPid
    )
{
    BOOLEAN isSigned = FALSE;
    SHADOW_SIGNER_TYPE signer = ShadowSignerNone;

    //
    // The signature query runs only at PASSIVE_LEVEL. Declining above it leaves
    // the self-protect block in force, which is the safe direction.
    //
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return FALSE;
    }

    if (!PsipPathIsUnderProductInstallTree(Path)) {
        return FALSE;
    }

    if (!NT_SUCCESS(ShadowStrikeValidateProcessSignature(RequestorPid,
                                                         &isSigned,
                                                         &signer)) ||
        !isSigned) {
        return FALSE;
    }

    return (signer == ShadowSignerWindows ||
            signer == ShadowSignerWinTcb ||
            signer == ShadowSignerWinSystem);
}

//
// Record the product's own install-tree prefix(es). Declared in PreSetInfo.h and
// called by the MessageHandler dispatch for FilterMessageType_RegisterProtectedPath
// (task 384). See the header for the full contract.
//
_Use_decl_annotations_
NTSTATUS
ShadowStrikeRegisterProductInstallTree(
    PCWSTR DeviceForm,
    USHORT DeviceFormChars,
    PCWSTR DosForm,
    USHORT DosFormChars
    )
{
    BOOLEAN haveDevice = FALSE;
    BOOLEAN haveDos = FALSE;

    PAGED_CODE();

    //
    // A form is accepted only if it is a plausible absolute directory prefix:
    // long enough (PSI_INSTALL_TREE_MIN_CHARS), within the fixed buffer, and
    // bounded by a backslash at both ends. The trailing backslash makes it a
    // directory boundary (so \Device\HarddiskVolume1\ cannot match
    // HarddiskVolume11); the length floor rejects a namespace-root stub. A form
    // that fails is treated as absent; if NEITHER survives, nothing is recorded
    // and the caller is told, rather than publishing a partial or broad tree.
    //
    if (DeviceForm != NULL &&
        DeviceFormChars >= PSI_INSTALL_TREE_MIN_CHARS &&
        DeviceFormChars < SHADOWSTRIKE_INSTALL_TREE_MAX_CHARS &&
        DeviceForm[0] == L'\\' &&
        DeviceForm[DeviceFormChars - 1] == L'\\') {
        haveDevice = TRUE;
    }

    if (DosForm != NULL &&
        DosFormChars >= PSI_INSTALL_TREE_MIN_CHARS &&
        DosFormChars < SHADOWSTRIKE_INSTALL_TREE_MAX_CHARS &&
        DosForm[0] == L'\\' &&
        DosForm[DosFormChars - 1] == L'\\') {
        haveDos = TRUE;
    }

    if (!haveDevice && !haveDos) {
        return STATUS_INVALID_PARAMETER;
    }

    //
    // Drop the publication flag, rewrite, then republish. A concurrent lock-free
    // reader sees Valid == 0 during this window and declines the exemption
    // (fail-safe), and otherwise a fully written, self-consistent prefix set.
    //
    InterlockedExchange(&g_ProductInstallTree.Valid, 0);

    if (haveDevice) {
        RtlCopyMemory(g_ProductInstallTree.DeviceForm, DeviceForm,
                      (SIZE_T)DeviceFormChars * sizeof(WCHAR));
        g_ProductInstallTree.DeviceForm[DeviceFormChars] = L'\0';
        g_ProductInstallTree.DeviceFormLength = (USHORT)(DeviceFormChars * sizeof(WCHAR));
    } else {
        g_ProductInstallTree.DeviceFormLength = 0;
    }

    if (haveDos) {
        RtlCopyMemory(g_ProductInstallTree.DosForm, DosForm,
                      (SIZE_T)DosFormChars * sizeof(WCHAR));
        g_ProductInstallTree.DosForm[DosFormChars] = L'\0';
        g_ProductInstallTree.DosFormLength = (USHORT)(DosFormChars * sizeof(WCHAR));
    } else {
        g_ProductInstallTree.DosFormLength = 0;
    }

    InterlockedExchange(&g_ProductInstallTree.Valid, 1);

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL,
               "[ShadowStrike/PreSetInfo] Product install tree registered "
               "(device=%u chars, dos=%u chars)\n",
               haveDevice ? DeviceFormChars : 0,
               haveDos ? DosFormChars : 0);

    return STATUS_SUCCESS;
}

static BOOLEAN
PsipDetectRansomwareBehavior(
    _In_ PPSI_PROCESS_CONTEXT Context
    )
{
    LONG score = 0;
    LONG renameThreshold = g_PsiState.RansomwareRenameThreshold;
    LONG deleteThreshold = g_PsiState.RansomwareDeleteThreshold;

    //
    // Check for mass rename pattern
    //
    if (Context->RecentRenames > renameThreshold) {
        score += 40;
        InterlockedOr(&Context->BehaviorFlags, PSI_BEHAVIOR_MASS_RENAME);
    }

    //
    // Check for mass delete pattern
    //
    if (Context->RecentDeletes > deleteThreshold) {
        score += 35;
        InterlockedOr(&Context->BehaviorFlags, PSI_BEHAVIOR_MASS_DELETE);
    }

    //
    // Check for extension changes
    //
    if (Context->RecentExtensionChanges > PSI_EXTENSION_CHANGE_THRESHOLD) {
        score += 30;
        InterlockedOr(&Context->BehaviorFlags, PSI_BEHAVIOR_EXTENSION_CHANGE);
    }

    //
    // Historical patterns add to score
    //
    if (Context->TotalRenames > 1000) {
        score += 15;
    }

    if (Context->TotalExtensionChanges > 100) {
        score += 20;
    }

    //
    // Combined rename + extension change is very suspicious
    //
    if ((Context->BehaviorFlags & PSI_BEHAVIOR_MASS_RENAME) &&
        (Context->BehaviorFlags & PSI_BEHAVIOR_EXTENSION_CHANGE)) {
        score += 25;
    }

    InterlockedExchange(&Context->SuspicionScore, score);

    if (score >= 70) {
        InterlockedExchange(&Context->IsRansomwareSuspect, TRUE);
        return TRUE;
    }

    return FALSE;
}

static BOOLEAN
PsipDetectDataDestruction(
    _In_ PPSI_PROCESS_CONTEXT Context
    )
{
    LONG threshold = g_PsiState.DestructionDeleteThreshold;

    //
    // Mass deletion pattern
    //
    if (Context->TotalDeletes > threshold) {
        InterlockedExchange(&Context->IsDestructionSuspect, TRUE);
        InterlockedOr(&Context->BehaviorFlags, PSI_BEHAVIOR_MASS_DELETE);
        return TRUE;
    }

    //
    // High rate of deletion in time window
    //
    if (Context->RecentDeletes > (threshold / 10)) {
        InterlockedExchange(&Context->IsDestructionSuspect, TRUE);
        InterlockedOr(&Context->BehaviorFlags, PSI_BEHAVIOR_MASS_DELETE);
        return TRUE;
    }

    return FALSE;
}

static BOOLEAN
PsipDetectCredentialAccess(
    _In_ PPSI_PROCESS_CONTEXT Context,
    _In_ PCUNICODE_STRING FileName
    )
{
    UNREFERENCED_PARAMETER(FileName);

    //
    // Multiple hard links to sensitive files
    //
    if (Context->TotalHardLinks >= PSI_CREDENTIAL_HARDLINK_THRESHOLD) {
        InterlockedExchange(&Context->IsCredentialAccessSuspect, TRUE);
        InterlockedOr(&Context->BehaviorFlags, PSI_BEHAVIOR_CREDENTIAL_ACCESS);
        return TRUE;
    }

    return FALSE;
}

// ============================================================================
// PATTERN DETECTION HELPERS
// ============================================================================

/**
 * @brief Check if a file path matches sensitive system files.
 *
 * FIXED: Replaced broken prefix-match with contains-match for directory
 * patterns. Normalized paths start with \Device\HarddiskVolumeN\ so
 * prefix matching against \Windows\ never succeeded â€” leaving drivers,
 * boot files, and EFI partition completely unprotected.
 *
 * MatchMode 0 (suffix): path ENDS with pattern (boundary-validated)
 * MatchMode 1 (contains): pattern appears ANYWHERE in path (case-insensitive)
 */
static BOOLEAN
PsipIsSensitiveSystemFile(
    _In_ PCUNICODE_STRING FileName,
    _Out_opt_ PBOOLEAN BlockDelete,
    _Out_opt_ PBOOLEAN BlockRename,
    _Out_opt_ PBOOLEAN BlockHardLink
    )
{
    ULONG i;
    UNICODE_STRING pattern;
    USHORT patternChars;
    USHORT fileChars;
    PWCHAR fileStart;
    LONG compareResult;

    if (BlockDelete) *BlockDelete = FALSE;
    if (BlockRename) *BlockRename = FALSE;
    if (BlockHardLink) *BlockHardLink = FALSE;

    if (FileName == NULL || FileName->Length == 0 || FileName->Buffer == NULL) {
        return FALSE;
    }

    fileChars = FileName->Length / sizeof(WCHAR);

    for (i = 0; g_SensitivePaths[i].Pattern != NULL; i++) {
        RtlInitUnicodeString(&pattern, g_SensitivePaths[i].Pattern);
        patternChars = pattern.Length / sizeof(WCHAR);

        if (patternChars > fileChars) {
            continue;
        }

        if (g_SensitivePaths[i].MatchMode == 1) {
            //
            // Contains match: scan for pattern anywhere within the path.
            // Slide a window of pattern.Length across FileName and compare
            // case-insensitively at each path-separator boundary.
            //
            USHORT maxOffset = fileChars - patternChars;
            USHORT offset;
            BOOLEAN found = FALSE;

            for (offset = 0; offset <= maxOffset; offset++) {
                //
                // Only compare at path-separator boundaries to prevent
                // false positives (e.g., "C:\notWindows\System32\drivers\")
                //
                if (offset > 0 && FileName->Buffer[offset - 1] != L'\\' &&
                    FileName->Buffer[offset - 1] != L':') {
                    continue;
                }

                UNICODE_STRING candidate;
                candidate.Buffer = FileName->Buffer + offset;
                candidate.Length = pattern.Length;
                candidate.MaximumLength = pattern.Length;

                if (RtlCompareUnicodeString(&candidate, &pattern, TRUE) == 0) {
                    found = TRUE;
                    break;
                }
            }

            if (found) {
                if (BlockDelete) *BlockDelete = g_SensitivePaths[i].BlockDelete;
                if (BlockRename) *BlockRename = g_SensitivePaths[i].BlockRename;
                if (BlockHardLink) *BlockHardLink = g_SensitivePaths[i].BlockHardLink;
                return TRUE;
            }
        }
        else {
            //
            // Suffix match: check if file path ENDS with pattern
            // This handles exact file patterns like "\Windows\System32\config\SAM"
            //
            fileStart = FileName->Buffer + (fileChars - patternChars);

            UNICODE_STRING fileSuffix;
            fileSuffix.Buffer = fileStart;
            fileSuffix.Length = pattern.Length;
            fileSuffix.MaximumLength = pattern.Length;

            compareResult = RtlCompareUnicodeString(&fileSuffix, &pattern, TRUE);
            if (compareResult == 0) {
                //
                // Boundary validation: ensure the match is at a path boundary.
                // If the pattern starts with '\', the leading backslash IS the
                // boundary marker â€” no further check needed. Otherwise, the
                // character before the match must be '\' or ':' (or start of path).
                //
                BOOLEAN isBoundary = FALSE;

                if (fileStart == FileName->Buffer) {
                    isBoundary = TRUE;
                } else if (pattern.Buffer[0] == L'\\') {
                    isBoundary = TRUE;
                } else if (*(fileStart - 1) == L'\\' || *(fileStart - 1) == L':') {
                    isBoundary = TRUE;
                }

                if (isBoundary) {
                    if (BlockDelete) *BlockDelete = g_SensitivePaths[i].BlockDelete;
                    if (BlockRename) *BlockRename = g_SensitivePaths[i].BlockRename;
                    if (BlockHardLink) *BlockHardLink = g_SensitivePaths[i].BlockHardLink;
                    return TRUE;
                }
            }
        }
    }

    return FALSE;
}

static BOOLEAN
PsipIsRansomwareExtension(
    _In_ PCUNICODE_STRING NewFileName
    )
{
    ULONG i;
    UNICODE_STRING extension;
    UNICODE_STRING fileExt;
    USHORT j;

    if (NewFileName == NULL || NewFileName->Length == 0 || NewFileName->Buffer == NULL) {
        return FALSE;
    }

    //
    // Extract extension from new file name
    //
    fileExt.Buffer = NULL;
    fileExt.Length = 0;
    fileExt.MaximumLength = 0;

    for (j = NewFileName->Length / sizeof(WCHAR); j > 0; j--) {
        if (NewFileName->Buffer[j - 1] == L'.') {
            fileExt.Buffer = &NewFileName->Buffer[j - 1];
            fileExt.Length = NewFileName->Length - ((j - 1) * sizeof(WCHAR));
            fileExt.MaximumLength = fileExt.Length;
            break;
        }
        if (NewFileName->Buffer[j - 1] == L'\\') {
            break;  // No extension found
        }
    }

    if (fileExt.Length == 0) {
        return FALSE;
    }

    //
    // Check against known ransomware extensions
    //
    for (i = 0; g_RansomwareExtensions[i] != NULL; i++) {
        RtlInitUnicodeString(&extension, g_RansomwareExtensions[i]);

        if (RtlEqualUnicodeString(&fileExt, &extension, TRUE)) {
            return TRUE;
        }
    }

    return FALSE;
}

static BOOLEAN
PsipDetectExtensionChange(
    _In_ PCUNICODE_STRING OriginalName,
    _In_ PCUNICODE_STRING NewName
    )
{
    UNICODE_STRING origExt = { 0 };
    UNICODE_STRING newExt = { 0 };
    USHORT i;

    if (OriginalName == NULL || NewName == NULL ||
        OriginalName->Buffer == NULL || NewName->Buffer == NULL) {
        return FALSE;
    }

    //
    // Extract original extension
    //
    for (i = OriginalName->Length / sizeof(WCHAR); i > 0; i--) {
        if (OriginalName->Buffer[i - 1] == L'.') {
            origExt.Buffer = &OriginalName->Buffer[i - 1];
            origExt.Length = OriginalName->Length - ((i - 1) * sizeof(WCHAR));
            origExt.MaximumLength = origExt.Length;
            break;
        }
        if (OriginalName->Buffer[i - 1] == L'\\') {
            break;
        }
    }

    //
    // Extract new extension
    //
    for (i = NewName->Length / sizeof(WCHAR); i > 0; i--) {
        if (NewName->Buffer[i - 1] == L'.') {
            newExt.Buffer = &NewName->Buffer[i - 1];
            newExt.Length = NewName->Length - ((i - 1) * sizeof(WCHAR));
            newExt.MaximumLength = newExt.Length;
            break;
        }
        if (NewName->Buffer[i - 1] == L'\\') {
            break;
        }
    }

    //
    // Extension added (no original, has new)
    //
    if (origExt.Length == 0 && newExt.Length > 0) {
        return TRUE;
    }

    //
    // Extension changed
    //
    if (origExt.Length > 0 && newExt.Length > 0) {
        if (!RtlEqualUnicodeString(&origExt, &newExt, TRUE)) {
            return TRUE;
        }
    }

    return FALSE;
}

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

/**
 * @brief Extract rename/link destination from SetInformation buffer.
 *
 * FIXED: Proper user buffer validation with:
 * - Buffer length validation
 * - Integer overflow protection
 * - try/except for user buffer access
 * - USHORT truncation protection
 */
_Must_inspect_result_
static NTSTATUS
PsipGetRenameDestination(
    _In_ PFLT_CALLBACK_DATA Data,
    _Out_ PUNICODE_STRING NewFileName
    )
{
    PFILE_RENAME_INFORMATION renameInfo;
    ULONG infoBufferLength;
    ULONG fileNameLength;
    ULONG bufferLength;
    ULONG maxFileNameLength;
    PWCHAR buffer = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    RtlZeroMemory(NewFileName, sizeof(UNICODE_STRING));

    //
    // Get the info buffer and its length
    //
    renameInfo = (PFILE_RENAME_INFORMATION)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    infoBufferLength = Data->Iopb->Parameters.SetFileInformation.Length;

    //
    // Basic validation
    //
    if (renameInfo == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (infoBufferLength < sizeof(FILE_RENAME_INFORMATION)) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    //
    // Calculate maximum valid file name length based on buffer size
    // FILE_RENAME_INFORMATION has FileName[1] at the end, so:
    // MaxFileNameLength = infoBufferLength - FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)
    //
    maxFileNameLength = infoBufferLength - FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName);

    __try {
        //
        // Read FileNameLength from potentially user-mode buffer
        //
        fileNameLength = renameInfo->FileNameLength;

        //
        // Validate FileNameLength
        //
        if (fileNameLength == 0) {
            return STATUS_INVALID_PARAMETER;
        }

        if (fileNameLength > maxFileNameLength) {
            return STATUS_BUFFER_OVERFLOW;
        }

        //
        // Prevent excessive allocation (DoS protection)
        //
        if (fileNameLength > PSI_MAX_RENAME_BUFFER_SIZE) {
            return STATUS_NAME_TOO_LONG;
        }

        //
        // USHORT truncation protection for UNICODE_STRING.
        // We must guarantee bufferLength = fileNameLength + sizeof(WCHAR)
        // fits in USHORT so MaximumLength below is not silently truncated.
        // A previous check of `> MAXUSHORT` allowed fileNameLength == MAXUSHORT
        // which yielded bufferLength == MAXUSHORT + 2, truncated to 1.
        // Tightening the bound prevents a corrupt UNICODE_STRING that any
        // downstream UNICODE_STRING manipulator could turn into an OOB.
        //
        if (fileNameLength > (ULONG)(MAXUSHORT - sizeof(WCHAR))) {
            return STATUS_NAME_TOO_LONG;
        }

        //
        // Calculate allocation size with overflow check
        //
        bufferLength = fileNameLength + sizeof(WCHAR);  // +1 for null terminator
        if (bufferLength < fileNameLength) {
            // Overflow
            return STATUS_INTEGER_OVERFLOW;
        }

        //
        // Allocate buffer (paged â€” callback runs at PASSIVE_LEVEL to APC_LEVEL)
        //
        buffer = (PWCHAR)ExAllocatePool2(
            POOL_FLAG_PAGED,
            bufferLength,
            PSI_POOL_TAG
            );

        if (buffer == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        //
        // Copy file name from potentially user-mode buffer
        //
        RtlCopyMemory(buffer, renameInfo->FileName, fileNameLength);
        buffer[fileNameLength / sizeof(WCHAR)] = L'\0';

        //
        // Set up the output UNICODE_STRING
        //
        NewFileName->Buffer = buffer;
        NewFileName->Length = (USHORT)fileNameLength;
        NewFileName->MaximumLength = (USHORT)bufferLength;

        buffer = NULL;  // Transfer ownership to caller
        status = STATUS_SUCCESS;

    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                   "[ShadowStrike/PreSetInfo] Exception 0x%08X accessing rename buffer\n",
                   status);
    }

    //
    // Cleanup on failure
    //
    if (buffer != NULL) {
        ExFreePoolWithTag(buffer, PSI_POOL_TAG);
    }

    return status;
}

/**
 * @brief Send telemetry event to user-mode service.
 *
 * IMPLEMENTED: Actually sends events via communication port.
 */
static VOID
PsipSendTelemetryEvent(
    _In_ HANDLE ProcessId,
    _In_ FILE_INFORMATION_CLASS InfoClass,
    _In_ PCUNICODE_STRING FileName,
    _In_ ULONG BlockReason,
    _In_ ULONG SuspicionScore,
    _In_ BOOLEAN WasBlocked
    )
{
    NTSTATUS status;

    if (!PsipIsInitialized()) {
        return;
    }

    //
    // THE FRAME IS BUILT IN ONE PLACE, NOT TWO.
    //
    // This function used to build the SHADOWSTRIKE_FILE_OPERATION_EVENT frame
    // itself - header, payload, name, terminator and the send - and PreCreate
    // needed exactly the same frame for a refused create. A second builder for one
    // wire structure is how this codebase's two YARA metadata builders and its two
    // on-disk trie producers drifted apart, with the worse one being the one that
    // ran, so the framing moved to ScanBridge beside the other notification
    // senders and this is now a thin wrapper.
    //
    // What stays here is the accounting, because these counters belong to
    // PreSetInformation's own statistics and mean nothing to ScanBridge.
    //
    status = ShadowStrikeSendFileOperationEvent(
        ProcessId,
        (ULONG)InfoClass,
        FileName,
        BlockReason,
        SuspicionScore,
        WasBlocked
        );

    if (NT_SUCCESS(status)) {
        InterlockedIncrement64(&g_PsiState.Stats.TelemetryEventsSent);
    } else {
        InterlockedIncrement64(&g_PsiState.Stats.TelemetryEventsFailed);

        // Don't spam logs for expected failures (port not connected)
        if (status != STATUS_PORT_DISCONNECTED && status != STATUS_CONNECTION_INVALID) {
            DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
                       "[ShadowStrike/PreSetInfo] Telemetry send failed: 0x%08X\n",
                       status);
        }
    }
}

// ============================================================================
// PUBLIC STATISTICS API
// ============================================================================

/**
 * @brief Get PreSetInfo statistics.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
NTSTATUS
ShadowStrikeGetPreSetInfoStats(
    _Out_opt_ PULONG64 TotalCalls,
    _Out_opt_ PULONG64 DeleteOperations,
    _Out_opt_ PULONG64 RenameOperations,
    _Out_opt_ PULONG64 BlockedOperations
    )
{
    if (g_PsiState.InitState != 2) {
        return STATUS_NOT_FOUND;
    }

    if (TotalCalls != NULL) {
        *TotalCalls = (ULONG64)g_PsiState.Stats.TotalCalls;
    }

    if (DeleteOperations != NULL) {
        *DeleteOperations = (ULONG64)g_PsiState.Stats.DeleteOperations;
    }

    if (RenameOperations != NULL) {
        *RenameOperations = (ULONG64)g_PsiState.Stats.RenameOperations;
    }

    if (BlockedOperations != NULL) {
        *BlockedOperations = (ULONG64)(
            g_PsiState.Stats.SelfProtectionBlocks +
            g_PsiState.Stats.RansomwareBlocks +
            g_PsiState.Stats.DestructionBlocks +
            g_PsiState.Stats.CredentialAccessBlocks +
            g_PsiState.Stats.SystemFileBlocks
            );
    }

    return STATUS_SUCCESS;
}

/**
 * @brief Query process behavioral context.
 */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
ShadowStrikeQueryPreSetInfoProcessContext(
    _In_ HANDLE ProcessId,
    _Out_opt_ PBOOLEAN IsRansomwareSuspect,
    _Out_opt_ PBOOLEAN IsDestructionSuspect,
    _Out_opt_ PULONG SuspicionScore,
    _Out_opt_ PULONG BehaviorFlags
    )
{
    PPSI_PROCESS_CONTEXT context;

    PAGED_CODE();

    if (g_PsiState.InitState != 2) {
        return STATUS_NOT_FOUND;
    }

    context = PsipLookupProcessContext(ProcessId, FALSE);
    if (context == NULL) {
        return STATUS_NOT_FOUND;
    }

    if (IsRansomwareSuspect != NULL) {
        *IsRansomwareSuspect = (BOOLEAN)context->IsRansomwareSuspect;
    }

    if (IsDestructionSuspect != NULL) {
        *IsDestructionSuspect = (BOOLEAN)context->IsDestructionSuspect;
    }

    if (SuspicionScore != NULL) {
        *SuspicionScore = (ULONG)context->SuspicionScore;
    }

    if (BehaviorFlags != NULL) {
        *BehaviorFlags = (ULONG)context->BehaviorFlags;
    }

    PsipDereferenceProcessContext(context);

    return STATUS_SUCCESS;
}

/**
 * @brief Configure PreSetInfo behavioral thresholds.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
NTSTATUS
ShadowStrikeConfigurePreSetInfoThresholds(
    _In_ ULONG RansomwareRenameThreshold,
    _In_ ULONG RansomwareDeleteThreshold,
    _In_ ULONG DestructionDeleteThreshold
    )
{
    if (g_PsiState.InitState != 2) {
        return STATUS_NOT_FOUND;
    }

    if (RansomwareRenameThreshold > 0) {
        InterlockedExchange(&g_PsiState.RansomwareRenameThreshold, (LONG)RansomwareRenameThreshold);
    }

    if (RansomwareDeleteThreshold > 0) {
        InterlockedExchange(&g_PsiState.RansomwareDeleteThreshold, (LONG)RansomwareDeleteThreshold);
    }

    if (DestructionDeleteThreshold > 0) {
        InterlockedExchange(&g_PsiState.DestructionDeleteThreshold, (LONG)DestructionDeleteThreshold);
    }

    return STATUS_SUCCESS;
}

/**
 * @brief Configure PreSetInfo protection features.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
_Must_inspect_result_
NTSTATUS
ShadowStrikeConfigurePreSetInfoProtection(
    _In_ BOOLEAN BlockRansomware,
    _In_ BOOLEAN BlockDestruction,
    _In_ BOOLEAN BlockCredentialAccess,
    _In_ BOOLEAN MonitorAttributes
    )
{
    if (g_PsiState.InitState != 2) {
        return STATUS_NOT_FOUND;
    }

    InterlockedExchange(&g_PsiState.BlockRansomwareBehavior, BlockRansomware);
    InterlockedExchange(&g_PsiState.BlockDataDestruction, BlockDestruction);
    InterlockedExchange(&g_PsiState.BlockCredentialAccess, BlockCredentialAccess);
    InterlockedExchange(&g_PsiState.MonitorAttributeChanges, MonitorAttributes);

    return STATUS_SUCCESS;
}

/**
 * @brief Clear behavioral tracking for a specific process.
 */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
NTSTATUS
ShadowStrikeClearPreSetInfoProcessContext(
    _In_ HANDLE ProcessId
    )
{
    PPSI_PROCESS_CONTEXT context;

    PAGED_CODE();

    if (g_PsiState.InitState != 2) {
        return STATUS_NOT_FOUND;
    }

    context = PsipLookupProcessContext(ProcessId, FALSE);
    if (context == NULL) {
        return STATUS_NOT_FOUND;
    }

    //
    // Reset all counters and flags
    //
    InterlockedExchange(&context->RecentRenames, 0);
    InterlockedExchange(&context->RecentDeletes, 0);
    InterlockedExchange(&context->RecentExtensionChanges, 0);
    InterlockedExchange(&context->RecentTruncations, 0);
    InterlockedExchange(&context->RecentHardLinks, 0);
    InterlockedExchange(&context->RecentAttributeChanges, 0);
    InterlockedExchange64(&context->TotalRenames, 0);
    InterlockedExchange64(&context->TotalDeletes, 0);
    InterlockedExchange64(&context->TotalExtensionChanges, 0);
    InterlockedExchange64(&context->TotalTruncations, 0);
    InterlockedExchange64(&context->TotalHardLinks, 0);
    InterlockedExchange64(&context->TotalAttributeChanges, 0);
    InterlockedExchange(&context->BehaviorFlags, 0);
    InterlockedExchange(&context->SuspicionScore, 0);
    InterlockedExchange(&context->IsRansomwareSuspect, FALSE);
    InterlockedExchange(&context->IsDestructionSuspect, FALSE);
    InterlockedExchange(&context->IsCredentialAccessSuspect, FALSE);
    InterlockedExchange(&context->IsBlocked, FALSE);

    LARGE_INTEGER currentTime;
    KeQuerySystemTime(&currentTime);
    context->WindowStartTime = currentTime;

    PsipDereferenceProcessContext(context);

    return STATUS_SUCCESS;
}

/**
 * @brief Remove process context on process termination.
 *
 * Drops the list reference for the specified process. The context will
 * be freed once all in-flight operations release their references.
 * This prevents stale behavioral scores persisting after PID recycle.
 */
_IRQL_requires_max_(APC_LEVEL)
VOID
ShadowStrikeRemovePreSetInfoProcessContext(
    _In_ HANDLE ProcessId
    )
{
    PLIST_ENTRY entry;
    PPSI_PROCESS_CONTEXT context = NULL;

    if (g_PsiState.InitState != 2) {
        return;
    }

    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_PsiState.ProcessContextLock);

    for (entry = g_PsiState.ProcessContextList.Flink;
         entry != &g_PsiState.ProcessContextList;
         entry = entry->Flink) {

        PPSI_PROCESS_CONTEXT candidate = CONTAINING_RECORD(entry, PSI_PROCESS_CONTEXT, ListEntry);
        if (candidate->ProcessId == ProcessId) {
            context = candidate;
            break;
        }
    }

    if (context != NULL) {
        //
        // Remove from list and drop list reference.
        // The context may still have in-flight operation references;
        // it will be freed when the last PsipDereferenceProcessContext
        // drops the refcount to zero (the re-check under lock in deref
        // will see it already removed from the list).
        //
        RemoveEntryList(&context->ListEntry);
        InitializeListHead(&context->ListEntry);
        InterlockedDecrement(&g_PsiState.ProcessContextCount);
    }

    ExReleasePushLockExclusive(&g_PsiState.ProcessContextLock);
    KeLeaveCriticalRegion();

    if (context != NULL) {
        //
        // Drop the list reference (RefCount was initialized to 2: 1 for list + 1 for caller).
        // If no in-flight operations hold a reference, this will free the context.
        //
        PsipDereferenceProcessContext(context);
    }
}
