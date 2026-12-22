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
 * @file ProcessEvasionDetector.cpp
 * @brief Enterprise-grade detection of process-based evasion techniques
 *
 * ShadowStrike AntiEvasion - Process Evasion Detection Module
 * Copyright (c) 2026 ShadowStrike Security Suite. All rights reserved.
 *
 * This module provides comprehensive detection of malware using process manipulation
 * and injection techniques to evade detection and analysis.
 *
 * Implementation follows enterprise C++20 standards:
 * - PIMPL pattern for ABI stability
 * - Thread-safe with std::shared_mutex
 * - Exception-safe with comprehensive error handling
 * - Statistics tracking for all operations
 * - Memory-safe with smart pointers only
 * - Infrastructure reuse (Utils/, PatternStore, PEParser)
 * - PhantomDisassembler for advanced code analysis
 */

#include "pch.h"
#include "ProcessEvasionDetector.hpp"

// ============================================================================
// STANDARD LIBRARY INCLUDES
// ============================================================================

#include <algorithm>
#include <cmath>
#include <execution>
#include <numeric>
#include <queue>
#include <sstream>
#include <format>
#include <charconv>
#include <cstring>

// ============================================================================
// WINDOWS SDK INCLUDES
// ============================================================================

#include <psapi.h>
#pragma comment(lib, "psapi.lib")

#include <tlhelp32.h>
#include <wintrust.h>
#include <softpub.h>
#pragma comment(lib, "wintrust.lib")

// ============================================================================
// PHANTOMDISASSEMBLER
// ============================================================================

#include <PhantomDisassembler/PhantomDisasm.hpp>

// ============================================================================
// SHADOWSTRIKE INTERNAL INCLUDES
// ============================================================================

#include "../Utils/StringUtils.hpp"
#include "../Utils/Logger.hpp"
#include "../Utils/ProcessUtils.hpp"
#include "../Utils/SystemUtils.hpp"
#include "../Utils/FileUtils.hpp"
#include "../Utils/MemoryUtils.hpp"
#include "../PatternStore/PatternStore.hpp"
#include "../PEParser/PEParser.hpp"

// ============================================================================
// INTERNAL DEFINITIONS
// ============================================================================

#ifndef ThreadQuerySetWin32StartAddress
#define ThreadQuerySetWin32StartAddress 9
#endif

#ifndef ProcessDebugPort
#define ProcessDebugPort 7
#endif

#ifndef ProcessDebugObjectHandle
#define ProcessDebugObjectHandle 30
#endif

#ifndef ProcessDebugFlags
#define ProcessDebugFlags 31
#endif

typedef NTSTATUS(WINAPI* NtQueryInformationThreadPtr)(
    HANDLE ThreadHandle,
    THREADINFOCLASS ThreadInformationClass,
    PVOID ThreadInformation,
    ULONG ThreadInformationLength,
    PULONG ReturnLength
);

typedef NTSTATUS(WINAPI* NtQueryInformationProcessPtr)(
    HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength
);

namespace ShadowStrike::AntiEvasion {

    // ========================================================================
    // LOGGING CATEGORY
    // ========================================================================

    static constexpr const wchar_t* LOG_CATEGORY = L"ProcessEvasion";

    // ========================================================================
    // INTERNAL CONSTANTS
    // ========================================================================

    namespace {
        /// Bytes of each probed export compared with its module file (task 418)
        constexpr size_t PROLOGUE_COMPARE_BYTES = 32;

        /// Bytes compared in front of each probed export, so that a short jump back into
        /// the hot-patch area before a function is followed instead of missed
        constexpr size_t PROLOGUE_LEAD_BYTES = 8;

        /// Bytes read from the file on both sides of the compared ones, so that every base
        /// relocation touching them lies wholly inside what was read
        constexpr size_t PROLOGUE_RELOCATION_MARGIN = 8;

        /// Instructions a patched prologue is followed for, and jumps followed inside it
        constexpr int PATCH_WALK_STEPS = 6;
        constexpr int PATCH_WALK_HOPS = 3;

        /// Instructions looked at for the jump of a forwarding stub (hot-patch preamble included)
        constexpr int STUB_WALK_INSTRUCTIONS = 6;

        /// Forwarders followed from one import, API-set contracts included (task 421)
        constexpr int MAX_FORWARDER_HOPS = 8;

        /// Main-image import tables kept, and API-set resolutions (task 421)
        constexpr size_t MAX_IMPORT_TABLES = 64;
        constexpr size_t MAX_API_SET_RESOLUTIONS = 4096;

        /// Bounds on an export table read from a target (task 421)
        constexpr uint32_t MAX_EXPORT_DIRECTORY_BYTES = 16u * 1024u * 1024u;
        constexpr uint32_t MAX_EXPORTED_FUNCTIONS = 65536;
        constexpr size_t MAX_EXPORT_NAME_BYTES = 512;

        /// Module files kept as comparison references (ntdll and kernel32, both architectures)
        constexpr size_t MAX_MODULE_REFERENCES = 16;

        /// Exports compared with their module file, per module (task 418)
        const std::vector<std::pair<std::wstring, std::vector<std::string>>> HOOK_PROBES = {
            {L"ntdll.dll", {"NtQueryInformationProcess", "NtCreateThreadEx", "NtAllocateVirtualMemory",
                            "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtReadVirtualMemory",
                            "NtOpenProcess", "NtClose", "NtQuerySystemInformation"}},
            {L"kernel32.dll", {"VirtualAlloc", "VirtualProtect", "CreateRemoteThread",
                               "WriteProcessMemory", "ReadProcessMemory", "OpenProcess",
                               "IsDebuggerPresent", "GetTickCount"}},
        };

        /// Maximum instructions to disassemble per function
        constexpr size_t MAX_INSTRUCTIONS_PER_FUNCTION = 32;

        /// Memory scan buffer size
        constexpr size_t MEMORY_SCAN_BUFFER_SIZE = 4096;

        /// Maximum modules to enumerate
        constexpr size_t MAX_MODULES = 2048;

        /// Suspicious API patterns for anti-debug detection
        const std::vector<std::string> ANTI_DEBUG_APIS = {
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "NtSetInformationThread",
            "NtQuerySystemInformation",
            "OutputDebugStringA",
            "OutputDebugStringW",
            "GetTickCount",
            "GetTickCount64",
            "QueryPerformanceCounter",
            "rdtsc"
        };

        /// Suspicious API patterns for injection detection
        const std::vector<std::string> INJECTION_APIS = {
            "VirtualAllocEx",
            "VirtualProtectEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "CreateRemoteThreadEx",
            "NtCreateThreadEx",
            "RtlCreateUserThread",
            "QueueUserAPC",
            "NtQueueApcThread",
            "SetThreadContext",
            "NtSetContextThread",
            "NtMapViewOfSection",
            "NtUnmapViewOfSection"
        };

        /// Suspicious API patterns for privilege escalation
        const std::vector<std::string> PRIVILEGE_APIS = {
            "AdjustTokenPrivileges",
            "LookupPrivilegeValueW",
            "OpenProcessToken",
            "DuplicateTokenEx",
            "ImpersonateLoggedOnUser",
            "SetTokenInformation",
            "CreateProcessAsUserW",
            "CreateProcessWithTokenW"
        };

        /// RAII guard for Windows HANDLE — exception-safe cleanup
        struct HandleGuard {
            HANDLE h = nullptr;
            explicit HandleGuard(HANDLE handle) noexcept : h(handle) {}
            ~HandleGuard() noexcept { if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h); }
            HandleGuard(const HandleGuard&) = delete;
            HandleGuard& operator=(const HandleGuard&) = delete;
            explicit operator bool() const noexcept { return h && h != INVALID_HANDLE_VALUE; }
            HANDLE get() const noexcept { return h; }
            HANDLE release() noexcept { HANDLE tmp = h; h = nullptr; return tmp; }
        };

        /// Known shellcode byte patterns (common prologues)
        const std::vector<std::vector<uint8_t>> SHELLCODE_PATTERNS = {
            // GetPC via CALL $+5
            {0xE8, 0x00, 0x00, 0x00, 0x00, 0x58},           // call $+5; pop eax
            {0xE8, 0x00, 0x00, 0x00, 0x00, 0x5B},           // call $+5; pop ebx
            // Windows API hash resolution pattern
            {0x60, 0xFC, 0x31, 0xD2, 0x64, 0x8B},           // pushad; cld; xor edx,edx; mov ... fs:[...]
            // Metasploit-style patterns
            {0xFC, 0xE8, 0x82, 0x00, 0x00, 0x00},           // cld; call $+0x87
            {0xFC, 0xE8, 0x89, 0x00, 0x00, 0x00},           // cld; call $+0x8e
            // Cobalt Strike beacon patterns
            {0x4D, 0x5A, 0x41, 0x52, 0x55, 0x48},           // MZ header in memory (reflective)
        };
    }

    // ========================================================================
    // HELPER FUNCTIONS
    // ========================================================================

    /**
     * @brief Get display name for evasion technique
     */
    [[nodiscard]] const wchar_t* ProcessEvasionTechniqueToString(ProcessEvasionTechnique technique) noexcept {
        switch (technique) {
            // Injection
        case ProcessEvasionTechnique::INJ_ClassicDLLInjection: return L"Classic DLL Injection";
        case ProcessEvasionTechnique::INJ_ReflectiveDLLInjection: return L"Reflective DLL Injection";
        case ProcessEvasionTechnique::INJ_ProcessHollowing: return L"Process Hollowing";
        case ProcessEvasionTechnique::INJ_ThreadHijacking: return L"Thread Hijacking";
        case ProcessEvasionTechnique::INJ_APCInjection: return L"APC Injection";
        case ProcessEvasionTechnique::INJ_AtomBombing: return L"AtomBombing";
        case ProcessEvasionTechnique::INJ_ProcessDoppelganging: return L"Process Doppelganging";
        case ProcessEvasionTechnique::INJ_ProcessHerpaderping: return L"Process Herpaderping";
        case ProcessEvasionTechnique::INJ_EarlyBirdInjection: return L"Early Bird Injection";
        case ProcessEvasionTechnique::INJ_ExtraWindowMemory: return L"Extra Window Memory Injection";

            // Code Injection Detection
        case ProcessEvasionTechnique::CODE_SuspiciousMemoryAlloc: return L"Suspicious Memory Allocation (RWX)";
        case ProcessEvasionTechnique::CODE_CrossProcessWrite: return L"Cross-Process Memory Write";
        case ProcessEvasionTechnique::CODE_RemoteThreadCreation: return L"Remote Thread Creation";
        case ProcessEvasionTechnique::CODE_ShellcodePattern: return L"Shellcode Pattern Detected";
        case ProcessEvasionTechnique::CODE_IATHooking: return L"IAT Hooking";
        case ProcessEvasionTechnique::CODE_InlineHooking: return L"Inline Hooking";
        case ProcessEvasionTechnique::CODE_VEHHooking: return L"VEH Hooking";
        case ProcessEvasionTechnique::CODE_TrampolineHook: return L"Trampoline Hook";

            // Masquerading
        case ProcessEvasionTechnique::MASK_LegitProcessNameAbuse: return L"Legitimate Process Name Abuse";
        case ProcessEvasionTechnique::MASK_ParentProcessSpoofing: return L"Parent Process Spoofing";
        case ProcessEvasionTechnique::MASK_PathAnomaly: return L"Process Path Anomaly";
        case ProcessEvasionTechnique::MASK_CommandLineInconsistency: return L"Command Line Inconsistency";
        case ProcessEvasionTechnique::MASK_SignatureValidationFailure: return L"Signature Validation Failure";
        case ProcessEvasionTechnique::MASK_DoubleExtension: return L"Double Extension";
        case ProcessEvasionTechnique::MASK_IconMismatch: return L"Icon Mismatch";

            // Anti-Debugging
        case ProcessEvasionTechnique::ANTI_IsDebuggerPresent: return L"IsDebuggerPresent Check";
        case ProcessEvasionTechnique::ANTI_CheckRemoteDebugger: return L"CheckRemoteDebuggerPresent";
        case ProcessEvasionTechnique::ANTI_NtQueryInformationProcess: return L"NtQueryInformationProcess (Debug Port)";
        case ProcessEvasionTechnique::ANTI_DebugObjectDetection: return L"Debug Object Detection";
        case ProcessEvasionTechnique::ANTI_HardwareBreakpointDetection: return L"Hardware Breakpoint Detection";
        case ProcessEvasionTechnique::ANTI_SoftwareBreakpointDetection: return L"Software Breakpoint Detection";
        case ProcessEvasionTechnique::ANTI_TimingBasedDebuggerDetection: return L"Timing-Based Debugger Detection";
        case ProcessEvasionTechnique::ANTI_ParentProcessDebugger: return L"Parent Process Debugger Check";
        case ProcessEvasionTechnique::ANTI_SEHAntiDebug: return L"SEH Anti-Debug";
        case ProcessEvasionTechnique::ANTI_OutputDebugString: return L"OutputDebugString Anti-Debug";

            // Privilege Escalation
        case ProcessEvasionTechnique::PRIV_SeDebugPrivilege: return L"SeDebugPrivilege Acquisition";
        case ProcessEvasionTechnique::PRIV_TokenManipulation: return L"Token Manipulation";
        case ProcessEvasionTechnique::PRIV_UACBypass: return L"UAC Bypass";
        case ProcessEvasionTechnique::PRIV_IntegrityLevelAnomaly: return L"Integrity Level Anomaly";
        case ProcessEvasionTechnique::PRIV_ImpersonationToken: return L"Impersonation Token";

            // Enumeration Evasion
        case ProcessEvasionTechnique::ENUM_HiddenProcess: return L"Hidden Process";
        case ProcessEvasionTechnique::ENUM_DKOM: return L"DKOM (Direct Kernel Object Manipulation)";
        case ProcessEvasionTechnique::ENUM_PEBManipulation: return L"PEB Manipulation";
        case ProcessEvasionTechnique::ENUM_ProcessNameRandomization: return L"Process Name Randomization";
        case ProcessEvasionTechnique::ENUM_TemporaryProcessCreation: return L"Temporary Process Creation";

        default: return L"Unknown";
        }
    }

    /**
     * @brief Get display name for injection method
     */
    [[nodiscard]] const wchar_t* InjectionMethodToString(InjectionMethod method) noexcept {
        switch (method) {
        case InjectionMethod::ClassicDLL: return L"Classic DLL Injection";
        case InjectionMethod::ReflectiveDLL: return L"Reflective DLL Injection";
        case InjectionMethod::ProcessHollowing: return L"Process Hollowing";
        case InjectionMethod::ThreadHijacking: return L"Thread Hijacking";
        case InjectionMethod::APC: return L"APC Injection";
        case InjectionMethod::AtomBombing: return L"AtomBombing";
        case InjectionMethod::Doppelganging: return L"Process Doppelganging";
        case InjectionMethod::Herpaderping: return L"Process Herpaderping";
        default: return L"Unknown";
        }
    }

    /**
     * @brief Get MITRE ATT&CK ID for technique
     */
    [[nodiscard]] const char* ProcessEvasionTechniqueToMitre(ProcessEvasionTechnique technique) noexcept {
        switch (technique) {
        case ProcessEvasionTechnique::INJ_ClassicDLLInjection:
        case ProcessEvasionTechnique::INJ_ReflectiveDLLInjection:
            return "T1055.001";  // DLL Injection
        case ProcessEvasionTechnique::INJ_ProcessHollowing:
            return "T1055.012";  // Process Hollowing
        case ProcessEvasionTechnique::INJ_ThreadHijacking:
            return "T1055.003";  // Thread Execution Hijacking
        case ProcessEvasionTechnique::INJ_APCInjection:
            return "T1055.004";  // Asynchronous Procedure Call
        case ProcessEvasionTechnique::INJ_AtomBombing:
            return "T1055";      // Process Injection
        case ProcessEvasionTechnique::INJ_ProcessDoppelganging:
            return "T1055.013";  // Process Doppelganging
        case ProcessEvasionTechnique::INJ_ProcessHerpaderping:
            return "T1055";      // Process Injection
        case ProcessEvasionTechnique::MASK_LegitProcessNameAbuse:
        case ProcessEvasionTechnique::MASK_PathAnomaly:
            return "T1036.005";  // Masquerading: Match Legitimate Name
        case ProcessEvasionTechnique::MASK_ParentProcessSpoofing:
            return "T1134.004";  // Parent PID Spoofing
        case ProcessEvasionTechnique::ANTI_IsDebuggerPresent:
        case ProcessEvasionTechnique::ANTI_CheckRemoteDebugger:
        case ProcessEvasionTechnique::ANTI_NtQueryInformationProcess:
        case ProcessEvasionTechnique::ANTI_HardwareBreakpointDetection:
        case ProcessEvasionTechnique::ANTI_SoftwareBreakpointDetection:
        case ProcessEvasionTechnique::ANTI_TimingBasedDebuggerDetection:
            return "T1622";      // Debugger Evasion
        case ProcessEvasionTechnique::PRIV_SeDebugPrivilege:
        case ProcessEvasionTechnique::PRIV_TokenManipulation:
        case ProcessEvasionTechnique::PRIV_ImpersonationToken:
            return "T1134";      // Access Token Manipulation
        case ProcessEvasionTechnique::PRIV_UACBypass:
            return "T1548.002";  // Bypass User Account Control
        default:
            return "T1055";      // Process Injection (generic)
        }
    }

    // ========================================================================
    // PIMPL IMPLEMENTATION CLASS
    // ========================================================================

    class ProcessEvasionDetector::Impl {
    public:
        // ====================================================================
        // MEMBERS
        // ====================================================================

        /// Thread synchronization
        mutable std::shared_mutex m_mutex;

        /// Initialization state
        std::atomic<bool> m_initialized{ false };

        /// Detection callback
        ProcessDetectionCallback m_detectionCallback;

        /// Statistics
        ProcessEvasionDetector::Statistics m_stats;

        /// Result cache
        struct CacheEntry {
            ProcessEvasionResult result;
            std::chrono::steady_clock::time_point timestamp;
        };
        std::unordered_map<uint32_t, CacheEntry> m_resultCache;

        /// Pattern Store for shellcode detection
        std::shared_ptr<ShadowStrike::PatternStore::PatternStore> m_patternStore;

        /// PhantomDisassembler decoder for 64-bit code
        Phantom::Disasm::Decoder m_decoder64{};

        /// PhantomDisassembler decoder for 32-bit code
        Phantom::Disasm::Decoder m_decoder32{};

        /// PhantomDisassembler formatter
        Phantom::Disasm::Formatter m_formatter{};

        /// PhantomDisassembler initialized flag
        bool m_disasmInitialized = false;

        /// NtQueryInformationProcess function pointer
        NtQueryInformationProcessPtr m_pNtQueryInformationProcess = nullptr;

        /// NtQueryInformationThread function pointer
        NtQueryInformationThreadPtr m_pNtQueryInformationThread = nullptr;

        /// What the inline-hook check compares a target against: per module file, the probed
        /// exports' file bytes, and the import slots its forwarding stubs jump through
        struct ModuleReference {
            struct Probe {
                std::string name;                          ///< Export name
                uint32_t rva = 0;                          ///< Export RVA in this file
                std::vector<uint8_t> bytes;                ///< File bytes from rva - lead - margin
                std::vector<ImageRelocation> relocations;  ///< Base relocations touching them
            };
            struct ImportSlot {
                std::string importedFrom;                  ///< DLL or API-set contract, lower case
                std::string name;                          ///< Imported function name
                uint64_t fileValue = 0;                    ///< The slot's value in the file, unbound
            };
            ImageIdentity identity;
            uint64_t preferredBase = 0;
            std::vector<Probe> probes;
            std::unordered_map<uint32_t, ImportSlot> importSlots;   ///< IAT slot RVA -> import
        };

        /// Module references by file path and architecture, and stub hosts by contract.
        /// A reference describes a file and is kept for the service's lifetime: a target
        /// maps the same file until the next restart, and ReadImageIdentity rejects a
        /// target whose mapped image is not the file at that path.
        mutable std::mutex m_referenceMutex;
        mutable std::unordered_map<std::wstring, std::shared_ptr<const ModuleReference>> m_moduleReferences;
        mutable std::unordered_map<std::string, std::wstring> m_stubHosts;

        /// The import table of a main image, from its file (task 421)
        struct ImportTable {
            struct Import {
                std::string dll;              ///< As the image names it
                std::string function;         ///< Empty when imported by ordinal
                uint32_t ordinal = 0;
                bool byOrdinal = false;
                uint32_t slotRva = 0;
                uint64_t fileValue = 0;       ///< The slot as the file holds it, before binding
            };
            ImageIdentity identity;
            std::vector<Import> imports;
            std::vector<std::wstring> dllNames;   ///< The DLLs the image names, lower case
        };

        /// Main-image import tables by file path and architecture, the API-set schema and
        /// its resolutions by contract and importer; under m_referenceMutex (task 421)
        mutable std::unordered_map<std::wstring, std::shared_ptr<const ImportTable>> m_importTables;
        mutable std::vector<uint8_t> m_apiSetSchema;
        mutable bool m_apiSetSchemaLoaded = false;
        mutable std::unordered_map<std::wstring, std::optional<std::wstring>> m_apiSetHosts;

        /// The last SeDebugPrivilege sample of each process, keyed by pid and checked against
        /// the process creation time, so an enablement between two analyses of one process
        /// is told apart from the state it was created with (task 418)
        struct PrivilegeBaseline {
            uint64_t creationTime = 0;
            PrivilegeSample sample;
            std::chrono::steady_clock::time_point recorded;
        };
        std::mutex m_privilegeMutex;
        std::unordered_map<uint32_t, PrivilegeBaseline> m_privilegeBaselines;

        /// Known legitimate process paths (for masquerading detection)
        std::unordered_map<std::wstring, std::wstring> m_legitimateProcessPaths = {
            {L"svchost.exe", L"C:\\Windows\\System32\\svchost.exe"},
            {L"explorer.exe", L"C:\\Windows\\explorer.exe"},
            {L"lsass.exe", L"C:\\Windows\\System32\\lsass.exe"},
            {L"csrss.exe", L"C:\\Windows\\System32\\csrss.exe"},
            {L"winlogon.exe", L"C:\\Windows\\System32\\winlogon.exe"},
            {L"services.exe", L"C:\\Windows\\System32\\services.exe"},
            {L"smss.exe", L"C:\\Windows\\System32\\smss.exe"},
            {L"wininit.exe", L"C:\\Windows\\System32\\wininit.exe"},
            {L"spoolsv.exe", L"C:\\Windows\\System32\\spoolsv.exe"},
            {L"lsm.exe", L"C:\\Windows\\System32\\lsm.exe"},
            {L"conhost.exe", L"C:\\Windows\\System32\\conhost.exe"},
            {L"taskhost.exe", L"C:\\Windows\\System32\\taskhost.exe"},
            {L"taskhostw.exe", L"C:\\Windows\\System32\\taskhostw.exe"},
            {L"dwm.exe", L"C:\\Windows\\System32\\dwm.exe"},
            {L"RuntimeBroker.exe", L"C:\\Windows\\System32\\RuntimeBroker.exe"},
        };

        /// Expected parent processes (for parent spoofing detection)
        /// CRITICAL FIX (Issue #8): Added legitimate edge cases to reduce false positives
        /// - sihost.exe: Shell Infrastructure Host on Windows 10/11
        /// - taskmgr.exe: When user clicks "Restart Explorer" in Task Manager
        /// - explorer.exe: When Explorer restarts itself
        std::unordered_map<std::wstring, std::vector<std::wstring>> m_expectedParents = {
            {L"services.exe", {L"wininit.exe"}},
            {L"svchost.exe", {L"services.exe"}},
            {L"lsass.exe", {L"wininit.exe"}},
            {L"csrss.exe", {L"smss.exe"}},
            {L"winlogon.exe", {L"smss.exe"}},
            {L"wininit.exe", {L"smss.exe"}},
            {L"smss.exe", {L"System"}},
            // Explorer can be started by multiple legitimate parents:
            // - userinit.exe: Normal logon
            // - winlogon.exe: Session 0 scenarios
            // - sihost.exe: Shell Infrastructure Host (Windows 10/11 fast user switching)
            // - taskmgr.exe: "Restart Explorer" from Task Manager
            // - explorer.exe: Self-restart
            // - dllhost.exe: COM activation scenarios
            {L"explorer.exe", {L"userinit.exe", L"winlogon.exe", L"sihost.exe", 
                              L"taskmgr.exe", L"explorer.exe", L"dllhost.exe"}},
            {L"taskhost.exe", {L"svchost.exe"}},
            {L"taskhostw.exe", {L"svchost.exe"}},
            {L"RuntimeBroker.exe", {L"svchost.exe"}},
            // Windows Defender can spawn from multiple service hosts
            {L"msmpeng.exe", {L"services.exe", L"svchost.exe"}},
            // Windows Update
            {L"trustedinstaller.exe", {L"services.exe", L"svchost.exe"}},
        };

        // ====================================================================
        // METHODS
        // ====================================================================

        Impl() = default;
        ~Impl() = default;

        [[nodiscard]] bool Initialize(ProcessEvasionError* err) noexcept;
        void Shutdown() noexcept;
        [[nodiscard]] bool InitializeDisassembler() noexcept;
        void InitializeNtFunctions() noexcept;

        // Process information helpers
        [[nodiscard]] std::wstring GetProcessName(uint32_t processId) const noexcept;
        [[nodiscard]] std::wstring GetProcessPath(uint32_t processId) const noexcept;
        [[nodiscard]] uint32_t GetParentProcessId(uint32_t processId) const noexcept;
        [[nodiscard]] bool IsProcess64Bit(HANDLE hProcess) const noexcept;

        // Memory scanning
        [[nodiscard]] bool ScanProcessMemory(HANDLE hProcess, std::vector<ProcessMemoryRegionInfo>& regions) const noexcept;
        [[nodiscard]] bool IsMemoryRegionSuspicious(const MEMORY_BASIC_INFORMATION& mbi) const noexcept;
        [[nodiscard]] bool DetectShellcodePatterns(const uint8_t* data, size_t size, std::wstring& patternName) const noexcept;

        // Injection detection helpers
        [[nodiscard]] bool HasRemoteThreads(HANDLE hProcess, uint32_t& threadCount, std::vector<std::wstring>& details) const noexcept;
        [[nodiscard]] bool HasSuspiciousDLLs(HANDLE hProcess, std::vector<std::wstring>& suspiciousDLLs) const noexcept;
        [[nodiscard]] bool DetectProcessHollowing(HANDLE hProcess, uint32_t processId) const noexcept;
        [[nodiscard]] bool DetectReflectiveDLLInjection(HANDLE hProcess, std::vector<ProcessMemoryRegionInfo>& regions) const noexcept;

        // Inline-hook detection: the target's bytes compared with the module file (task 418)
        void DetectInlineHooks(HANDLE hProcess, bool is64Bit, InlineHookScan& out) const noexcept;
        [[nodiscard]] std::shared_ptr<const ModuleReference> GetModuleReference(const std::wstring& path, bool is64Bit) const noexcept;
        [[nodiscard]] std::wstring ResolveStubHost(const std::string& importedFrom) const noexcept;
        // Import-slot detection: the main image's slots against the exports they bind to (task 421)
        void DetectIATHooks(HANDLE hProcess, bool is64Bit, ImportSlotScan& out) const noexcept;
        [[nodiscard]] std::shared_ptr<const ImportTable> GetImportTable(const std::wstring& path, bool is64Bit) const noexcept;
        [[nodiscard]] std::optional<std::wstring> ApiSetHost(const std::wstring& contract, const std::wstring& importer) const noexcept;

        // Anti-debug detection using PhantomDisassembler
        [[nodiscard]] bool DetectAntiDebugInstructions(HANDLE hProcess, const std::wstring& modulePath, std::vector<std::wstring>& techniques) const noexcept;
        [[nodiscard]] bool HasAntiDebugAPIs(const std::wstring& modulePath, std::vector<std::wstring>& apis) const noexcept;

        // Import analysis using PEParser
        [[nodiscard]] bool AnalyzeSuspiciousImports(const std::wstring& modulePath, std::vector<std::wstring>& suspiciousImports) const noexcept;

        // Masquerading detection helpers
        [[nodiscard]] bool IsPathAnomaly(std::wstring_view processName, std::wstring_view actualPath) const noexcept;
        [[nodiscard]] bool IsParentSpoofed(std::wstring_view processName, std::wstring_view actualParent) const noexcept;
        [[nodiscard]] bool IsSignatureValid(const std::wstring& filePath) const noexcept;

        // Anti-debugging detection helpers
        [[nodiscard]] bool CheckDebuggerPresent(HANDLE hProcess) const noexcept;
        [[nodiscard]] bool CheckHardwareBreakpoints(HANDLE hProcess) const noexcept;
        [[nodiscard]] bool CheckDebugPort(HANDLE hProcess) const noexcept;
        [[nodiscard]] bool CheckDebugFlags(HANDLE hProcess) const noexcept;

        // Privilege analysis
        [[nodiscard]] std::optional<PrivilegeSample> SampleSeDebugPrivilege(HANDLE hProcess) const noexcept;
        [[nodiscard]] std::optional<PrivilegeSample> RecordPrivilegeSample(
            uint32_t processId, uint64_t creationTime, const PrivilegeSample& sample) noexcept;
        [[nodiscard]] bool CheckTokenIntegrity(HANDLE hProcess, std::wstring& integrityLevel) const noexcept;

        // PhantomDisassembler decoder access
        [[nodiscard]] Phantom::Disasm::Decoder& GetDecoder(bool is64Bit) noexcept {
            return is64Bit ? m_decoder64 : m_decoder32;
        }
    };

    // ========================================================================
    // IMPL: INITIALIZATION
    // ========================================================================

    bool ProcessEvasionDetector::Impl::Initialize(ProcessEvasionError* err) noexcept {
        try {
            // Fast path — already initialized
            if (m_initialized.load(std::memory_order_acquire)) {
                return true;
            }

            // Serialize concurrent initialization attempts
            std::unique_lock lock(m_mutex);

            // Re-check under lock — another thread may have completed init
            if (m_initialized.load(std::memory_order_relaxed)) {
                return true;
            }

            SS_LOG_INFO(LOG_CATEGORY, L"ProcessEvasionDetector: Initializing...");

            // Initialize PhantomDisassembler — propagate failure: PhantomDisassembler
            // is required for inline-hook and anti-debug instruction detection.
            if (!InitializeDisassembler()) {
                if (err) {
                    err->win32Code = ERROR_INVALID_FUNCTION;
                    err->message = L"Failed to initialize PhantomDisassembler";
                }
                return false;
            }

            // Initialize NT function pointers
            InitializeNtFunctions();

            // Initialize PatternStore for shellcode detection
            m_patternStore = std::make_shared<ShadowStrike::PatternStore::PatternStore>();

            // Enterprise: Attempt to load signature database if present
            std::wstring sigPath = L"signatures.db";
            if (ShadowStrike::Utils::FileUtils::Exists(sigPath)) {
                (void)m_patternStore->Initialize(sigPath);
                SS_LOG_INFO(LOG_CATEGORY, L"Loaded shellcode signatures from %ls", sigPath.c_str());
            }
            else {
                SS_LOG_WARN(LOG_CATEGORY, L"Signature database %ls not found, running with heuristics only", sigPath.c_str());
            }

            // Mark initialized AFTER all setup completes — prevents use of half-init state
            m_initialized.store(true, std::memory_order_release);
            SS_LOG_INFO(LOG_CATEGORY, L"ProcessEvasionDetector: Initialized successfully");
            return true;

        }
        catch (const std::exception& e) {
            SS_LOG_ERROR(LOG_CATEGORY, L"ProcessEvasionDetector initialization failed: %hs", e.what());

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Initialization failed";
                err->context = Utils::StringUtils::ToWide(e.what());
            }

            // m_initialized stays false — retry is possible
            return false;
        }
        catch (...) {
            SS_LOG_FATAL(LOG_CATEGORY, L"ProcessEvasionDetector: Unknown initialization error");

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Unknown initialization error";
            }

            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::InitializeDisassembler() noexcept {
        if (m_disasmInitialized) return true;

        // SECURITY FIX: Decoder/Formatter::Init are [[nodiscard]] - must propagate failure.
        // Using a partially-initialized decoder yields undefined disassembly results,
        // which would silently degrade inline-hook and anti-debug detection coverage.

        // Initialize 64-bit decoder (primary platform)
        if (m_decoder64.Init(Phantom::Disasm::MachineMode::Long64) != Phantom::Disasm::Status::Success) {
            SS_LOG_ERROR(LOG_CATEGORY, L"PhantomDisassembler: 64-bit decoder Init failed");
            return false;
        }

        // Initialize 32-bit decoder (for WoW64 processes)
        if (m_decoder32.Init(Phantom::Disasm::MachineMode::Legacy32) != Phantom::Disasm::Status::Success) {
            SS_LOG_ERROR(LOG_CATEGORY, L"PhantomDisassembler: 32-bit decoder Init failed");
            return false;
        }

        // Initialize formatter for disassembly output
        if (m_formatter.Init(Phantom::Disasm::FormatterStyle::Intel) != Phantom::Disasm::Status::Success) {
            SS_LOG_ERROR(LOG_CATEGORY, L"PhantomDisassembler: formatter Init failed");
            return false;
        }

        m_disasmInitialized = true;
        SS_LOG_DEBUG(LOG_CATEGORY, L"PhantomDisassembler initialized (64-bit and 32-bit modes)");
        return true;
    }

    void ProcessEvasionDetector::Impl::InitializeNtFunctions() noexcept {
        HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
        if (hNtdll) {
            m_pNtQueryInformationProcess = reinterpret_cast<NtQueryInformationProcessPtr>(
                GetProcAddress(hNtdll, "NtQueryInformationProcess"));

            m_pNtQueryInformationThread = reinterpret_cast<NtQueryInformationThreadPtr>(
                GetProcAddress(hNtdll, "NtQueryInformationThread"));

            SS_LOG_DEBUG(LOG_CATEGORY, L"NT functions resolved: NtQueryInformationProcess=%p, NtQueryInformationThread=%p",
                m_pNtQueryInformationProcess, m_pNtQueryInformationThread);
        }
    }

    void ProcessEvasionDetector::Impl::Shutdown() noexcept {
        try {
            std::unique_lock lock(m_mutex);

            if (!m_initialized.exchange(false)) {
                return; // Already shutdown
            }

            SS_LOG_INFO(LOG_CATEGORY, L"ProcessEvasionDetector: Shutting down...");

            // Clear caches
            m_resultCache.clear();

            // Clear callback
            m_detectionCallback = nullptr;

            // Clear pattern store
            m_patternStore.reset();

            SS_LOG_INFO(LOG_CATEGORY, L"ProcessEvasionDetector: Shutdown complete");
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"ProcessEvasionDetector: Exception during shutdown");
        }
    }

    // ========================================================================
    // IMPL: PROCESS INFORMATION HELPERS
    // ========================================================================

    std::wstring ProcessEvasionDetector::Impl::GetProcessName(uint32_t processId) const noexcept {
        try {
            HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
            if (!hProcess) {
                return L"";
            }
            HandleGuard processGuard(hProcess);

            wchar_t processName[MAX_PATH] = {};
            DWORD size = MAX_PATH;
            if (QueryFullProcessImageNameW(hProcess, 0, processName, &size)) {
                std::wstring fullPath(processName);
                const size_t lastSlash = fullPath.find_last_of(L"\\/");
                if (lastSlash != std::wstring::npos) {
                    return fullPath.substr(lastSlash + 1);
                }
                return fullPath;
            }

            return L"";
        }
        catch (...) {
            return L"";
        }
    }

    std::wstring ProcessEvasionDetector::Impl::GetProcessPath(uint32_t processId) const noexcept {
        try {
            HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
            if (!hProcess) {
                return L"";
            }
            HandleGuard processGuard(hProcess);

            wchar_t processPath[MAX_PATH] = {};
            DWORD size = MAX_PATH;
            if (QueryFullProcessImageNameW(hProcess, 0, processPath, &size)) {
                return std::wstring(processPath);
            }

            return L"";
        }
        catch (...) {
            return L"";
        }
    }

    uint32_t ProcessEvasionDetector::Impl::GetParentProcessId(uint32_t processId) const noexcept {
        try {
            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (hSnapshot == INVALID_HANDLE_VALUE) {
                return 0;
            }
            HandleGuard snapshotGuard(hSnapshot);

            PROCESSENTRY32W pe32 = {};
            pe32.dwSize = sizeof(pe32);

            if (Process32FirstW(hSnapshot, &pe32)) {
                do {
                    if (pe32.th32ProcessID == processId) {
                        return pe32.th32ParentProcessID;
                    }
                } while (Process32NextW(hSnapshot, &pe32));
            }

            return 0;
        }
        catch (...) {
            return 0;
        }
    }

    bool ProcessEvasionDetector::Impl::IsProcess64Bit(HANDLE hProcess) const noexcept {
        BOOL isWow64 = FALSE;
        if (IsWow64Process(hProcess, &isWow64)) {
            // If running as WoW64, it's a 32-bit process on 64-bit Windows
            return !isWow64;
        }
        // Default to matching our architecture
#ifdef _WIN64
        return true;
#else
        return false;
#endif
    }

    // ========================================================================
    // IMPL: MEMORY SCANNING
    // ========================================================================

    bool ProcessEvasionDetector::Impl::ScanProcessMemory(
        HANDLE hProcess,
        std::vector<ProcessMemoryRegionInfo>& regions
    ) const noexcept {
        try {
            regions.clear();

            MEMORY_BASIC_INFORMATION mbi = {};
            uint8_t* address = nullptr;

            // Buffer for memory content scanning
            std::vector<uint8_t> buffer(MEMORY_SCAN_BUFFER_SIZE);

            // Enterprise-grade limits to prevent DoS and resource exhaustion
            constexpr size_t MAX_SCAN_ITERATIONS = 500000;    // Cap iterations (128TB / 256KB average)
            constexpr uint64_t MAX_TOTAL_SCAN_SIZE = 16ULL * 1024 * 1024 * 1024; // 16 GB cap
            constexpr size_t MAX_SUSPICIOUS_REGIONS = 10000;  // Cap suspicious region count
            
            size_t iterations = 0;
            uint64_t totalScannedSize = 0;

            while (VirtualQueryEx(hProcess, address, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                // Check iteration limit to prevent infinite loops
                if (++iterations > MAX_SCAN_ITERATIONS) {
                    SS_LOG_WARN(LOG_CATEGORY, L"Memory scan iteration limit reached (%zu)", MAX_SCAN_ITERATIONS);
                    break;
                }

                // Check total scanned size limit
                if (totalScannedSize > MAX_TOTAL_SCAN_SIZE) {
                    SS_LOG_WARN(LOG_CATEGORY, L"Memory scan size limit reached (%.2f GB)", 
                        static_cast<double>(totalScannedSize) / (1024.0 * 1024.0 * 1024.0));
                    break;
                }

                // Check suspicious regions limit
                if (regions.size() >= MAX_SUSPICIOUS_REGIONS) {
                    SS_LOG_WARN(LOG_CATEGORY, L"Suspicious region limit reached (%zu)", MAX_SUSPICIOUS_REGIONS);
                    break;
                }

                if (mbi.State == MEM_COMMIT) {
                    totalScannedSize += mbi.RegionSize;

                    ProcessMemoryRegionInfo region;
                    region.baseAddress = reinterpret_cast<uint64_t>(mbi.BaseAddress);
                    region.size = mbi.RegionSize;
                    region.protection = mbi.Protect;
                    region.type = mbi.Type;

                    region.isExecutable = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
                    region.isWritable = (mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY |
                        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
                    region.isReadable = (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                        PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

                    region.isSuspicious = IsMemoryRegionSuspicious(mbi);

                    // If region is suspicious, scan content
                    if (region.isSuspicious) {
                        if (region.isExecutable && region.isWritable) {
                            region.description = L"RWX memory (Write + Execute) - highly suspicious";
                        }
                        else if (mbi.Type == MEM_PRIVATE && region.isExecutable) {
                            region.description = L"Private executable memory - potential shellcode";
                        }

                        // Content Scan
                        SIZE_T bytesRead = 0;
                        size_t scanSize = std::min(static_cast<size_t>(mbi.RegionSize), MEMORY_SCAN_BUFFER_SIZE);
                        if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer.data(), scanSize, &bytesRead)) {
                            // 1. Check PatternStore
                            if (m_patternStore) {
                                std::span<const uint8_t> data(buffer.data(), bytesRead);
                                auto matches = m_patternStore->Scan(data);
                                if (!matches.empty()) {
                                    region.description += L" [MALWARE SIGNATURE: ";
                                    for (size_t k = 0; k < matches.size() && k < 3; ++k) {
                                        region.description += Utils::StringUtils::ToWide(matches[k].signatureName);
                                        if (k < matches.size() - 1 && k < 2) region.description += L", ";
                                    }
                                    region.description += L"]";
                                }
                            }

                            // 2. Check for shellcode patterns
                            std::wstring patternName;
                            if (DetectShellcodePatterns(buffer.data(), bytesRead, patternName)) {
                                region.description += L" [" + patternName + L"]";
                            }

                            // 3. Check for MZ header (Reflective DLL/floating PE)
                            if (bytesRead > 2 && buffer[0] == 'M' && buffer[1] == 'Z') {
                                region.description += L" [Floating PE Header Detected]";
                            }

                            // 4. NOP Sled detection
                            int nopCount = 0;
                            int maxNopRun = 0;
                            for (size_t i = 0; i < bytesRead; ++i) {
                                if (buffer[i] == 0x90) {
                                    nopCount++;
                                }
                                else {
                                    maxNopRun = std::max(maxNopRun, nopCount);
                                    nopCount = 0;
                                }
                            }
                            maxNopRun = std::max(maxNopRun, nopCount);

                            if (maxNopRun > 16) {
                                region.description += L" [NOP Sled Detected]";
                            }
                        }
                    }

                    regions.push_back(region);
                }

                // CRITICAL FIX: Check for pointer arithmetic overflow before advancing
                // This prevents infinite loops when BaseAddress + RegionSize wraps around
                uintptr_t baseAddr = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                if (mbi.RegionSize > UINTPTR_MAX - baseAddr) {
                    // Would overflow - we've reached the end of address space
                    SS_LOG_DEBUG(LOG_CATEGORY, L"Address space boundary reached at 0x%p", mbi.BaseAddress);
                    break;
                }
                address = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
                
                // Additional safety: if address wrapped to zero or went backwards, stop
                if (address <= static_cast<uint8_t*>(mbi.BaseAddress)) {
                    SS_LOG_DEBUG(LOG_CATEGORY, L"Address wraparound detected, stopping scan");
                    break;
                }
            }

            return true;
        }
        catch (const std::exception& e) {
            SS_LOG_ERROR(LOG_CATEGORY, L"ScanProcessMemory failed: %hs", e.what());
            return false;
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"ScanProcessMemory: Unknown error");
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::IsMemoryRegionSuspicious(const MEMORY_BASIC_INFORMATION& mbi) const noexcept {
        // RWX (Read-Write-Execute) memory is very suspicious
        if ((mbi.Protect & PAGE_EXECUTE_READWRITE) != 0) {
            return true;
        }

        // Private executable memory (not backed by a file) is suspicious
        if (mbi.Type == MEM_PRIVATE && (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE)) != 0) {
            return true;
        }

        return false;
    }

    bool ProcessEvasionDetector::Impl::DetectShellcodePatterns(
        const uint8_t* data,
        size_t size,
        std::wstring& patternName
    ) const noexcept {
        for (const auto& pattern : SHELLCODE_PATTERNS) {
            if (size >= pattern.size()) {
                for (size_t i = 0; i <= size - pattern.size(); ++i) {
                    bool match = true;
                    for (size_t j = 0; j < pattern.size(); ++j) {
                        if (data[i + j] != pattern[j]) {
                            match = false;
                            break;
                        }
                    }
                    if (match) {
                        // Determine pattern type
                        if (pattern[0] == 0xE8 && pattern[1] == 0x00) {
                            patternName = L"GetPC via CALL $+5";
                        }
                        else if (pattern[0] == 0x60 && pattern[1] == 0xFC) {
                            patternName = L"Windows API Hash Resolution";
                        }
                        else if (pattern[0] == 0xFC && pattern[1] == 0xE8) {
                            patternName = L"Metasploit Shellcode Pattern";
                        }
                        else if (pattern[0] == 0x4D && pattern[1] == 0x5A) {
                            patternName = L"Reflective PE/DLL Pattern";
                        }
                        else {
                            patternName = L"Known Shellcode Pattern";
                        }
                        return true;
                    }
                }
            }
        }
        return false;
    }

    // ========================================================================
    // IMPL: INJECTION DETECTION HELPERS
    // ========================================================================

    bool ProcessEvasionDetector::Impl::HasRemoteThreads(
        HANDLE hProcess,
        uint32_t& threadCount,
        std::vector<std::wstring>& details
    ) const noexcept {
        try {
            threadCount = 0;
            details.clear();
            uint32_t suspiciousThreads = 0;

            const DWORD processId = GetProcessId(hProcess);
            if (processId == 0) {
                return false;
            }

            if (!m_pNtQueryInformationThread) return false;

            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (hSnapshot == INVALID_HANDLE_VALUE) {
                return false;
            }
            HandleGuard snapshotGuard(hSnapshot);

            THREADENTRY32 te32 = {};
            te32.dwSize = sizeof(te32);

            // Resolve LoadLibrary addresses from target process (not EDR) for cross-arch safety
            // On Windows, same-arch system DLLs share per-boot ASLR base, but WoW64 has
            // different kernel32.dll. Use target's module list to be robust.
            FARPROC pLoadLibraryA = nullptr;
            FARPROC pLoadLibraryW = nullptr;

            bool targetIs64 = IsProcess64Bit(hProcess);
#ifdef _WIN64
            constexpr bool edrIs64 = true;
#else
            constexpr bool edrIs64 = false;
#endif
            if (targetIs64 == edrIs64) {
                // Same architecture — kernel32 base is identical (per-boot ASLR)
                HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
                pLoadLibraryA = hKernel32 ? GetProcAddress(hKernel32, "LoadLibraryA") : nullptr;
                pLoadLibraryW = hKernel32 ? GetProcAddress(hKernel32, "LoadLibraryW") : nullptr;
            }
            // For cross-arch (WoW64), skip LoadLibrary comparison — RWX thread start still detected

            if (Thread32First(hSnapshot, &te32)) {
                do {
                    if (te32.th32OwnerProcessID == processId) {
                        HANDLE hThread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te32.th32ThreadID);
                        if (hThread) {
                            HandleGuard threadGuard(hThread);
                            PVOID startAddress = nullptr;
                            ULONG returnLength = 0;

                            NTSTATUS status = m_pNtQueryInformationThread(
                                hThread,
                                (THREADINFOCLASS)ThreadQuerySetWin32StartAddress,
                                &startAddress,
                                sizeof(startAddress),
                                &returnLength
                            );

                            if (status >= 0 && startAddress) {
                                MEMORY_BASIC_INFORMATION mbi = {};
                                if (VirtualQueryEx(hProcess, startAddress, &mbi, sizeof(mbi))) {
                                    // Thread starting in private RWX memory is suspicious
                                    if (mbi.Type == MEM_PRIVATE && (mbi.Protect & PAGE_EXECUTE_READWRITE)) {
                                        suspiciousThreads++;
                                        details.push_back(std::format(L"Thread {} starts in private RWX memory at 0x{:X}",
                                            te32.th32ThreadID, reinterpret_cast<uintptr_t>(startAddress)));
                                    }

                                    // Thread starting at LoadLibrary indicates DLL injection
                                    if ((pLoadLibraryA && startAddress == (PVOID)pLoadLibraryA) ||
                                        (pLoadLibraryW && startAddress == (PVOID)pLoadLibraryW)) {
                                        suspiciousThreads++;
                                        details.push_back(std::format(L"Thread {} starts at LoadLibrary (DLL injection indicator)",
                                            te32.th32ThreadID));
                                    }
                                }
                            }
                        }
                        threadCount++;
                    }
                } while (Thread32Next(hSnapshot, &te32));
            }

            // Output the suspicious thread count, not total (caller assigns to injectedThreadCount)
            threadCount = suspiciousThreads;
            return (suspiciousThreads > 0);
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::HasSuspiciousDLLs(
        HANDLE hProcess,
        std::vector<std::wstring>& suspiciousDLLs
    ) const noexcept {
        try {
            suspiciousDLLs.clear();

            HMODULE hModules[MAX_MODULES] = {};
            DWORD cbNeeded = 0;

            if (!EnumProcessModules(hProcess, hModules, sizeof(hModules), &cbNeeded)) {
                return false;
            }

            const DWORD moduleCount = cbNeeded / sizeof(HMODULE);

            for (DWORD i = 0; i < moduleCount && i < MAX_MODULES; ++i) {
                wchar_t modulePath[MAX_PATH] = {};
                if (GetModuleFileNameExW(hProcess, hModules[i], modulePath, MAX_PATH) > 0) {
                    std::wstring modulePathStr(modulePath);
                    std::wstring lowerPath = modulePathStr;
                    std::transform(lowerPath.begin(), lowerPath.end(), lowerPath.begin(), ::towlower);

                    // DLLs loaded from temp directories are suspicious
                    if (lowerPath.find(L"\\temp\\") != std::wstring::npos ||
                        lowerPath.find(L"\\tmp\\") != std::wstring::npos ||
                        lowerPath.find(L"\\appdata\\local\\temp\\") != std::wstring::npos) {
                        suspiciousDLLs.push_back(modulePathStr + L" [Loaded from temp directory]");
                    }

                    // CRITICAL FIX (Issue #7): Whitelist legitimate user directory paths
                    // Many legitimate applications install plugins/extensions to user directories
                    // This reduces false positives for: Python, Node.js, Electron apps, Java, etc.
                    static const std::vector<std::wstring> LEGITIMATE_USER_PATHS = {
                        L"\\appdata\\local\\programs\\",       // Electron apps (VS Code, Discord, Slack)
                        L"\\appdata\\roaming\\npm\\",          // Node.js native modules
                        L"\\appdata\\local\\npm\\",            // Node.js (alternate location)
                        L"\\appdata\\local\\python",           // Python packages (.pyd files)
                        L"\\appdata\\roaming\\python",         // Python packages (alternate)
                        L"\\.m2\\repository\\",                // Maven Java dependencies
                        L"\\.gradle\\",                        // Gradle Java dependencies
                        L"\\.nuget\\",                         // NuGet .NET packages
                        L"\\appdata\\local\\jetbrains\\",      // JetBrains IDE plugins
                        L"\\appdata\\roaming\\code\\",         // VS Code extensions
                        L"\\programdata\\",                    // Shared application data
                        L"\\appdata\\local\\microsoft\\",      // Microsoft apps
                        L"\\appdata\\roaming\\microsoft\\",    // Microsoft apps
                        L"\\appdata\\local\\google\\",         // Chrome, etc.
                        L"\\appdata\\local\\mozilla\\",        // Firefox
                        L"\\.vscode\\",                        // VS Code extensions
                        L"\\.docker\\",                        // Docker components
                        L"\\appdata\\local\\docker\\",         // Docker Desktop
                    };

                    // Check if path is in a known legitimate location
                    bool isWhitelistedPath = false;
                    for (const auto& legitPath : LEGITIMATE_USER_PATHS) {
                        if (lowerPath.find(legitPath) != std::wstring::npos) {
                            isWhitelistedPath = true;
                            break;
                        }
                    }

                    // DLLs with unusual paths - only flag if NOT in whitelisted directories
                    if (!isWhitelistedPath &&
                        lowerPath.find(L"\\windows\\") == std::wstring::npos &&
                        lowerPath.find(L"\\program files") == std::wstring::npos &&
                        lowerPath.find(L"\\winsxs\\") == std::wstring::npos) {
                        // Check if it's an unsigned DLL from user directory
                        if (lowerPath.find(L"\\users\\") != std::wstring::npos) {
                            if (!IsSignatureValid(modulePathStr)) {
                                // Additional check: only flag if extension is .dll, not common plugin formats
                                bool isPluginExtension = 
                                    lowerPath.ends_with(L".pyd") ||    // Python
                                    lowerPath.ends_with(L".node") ||   // Node.js native addon
                                    lowerPath.ends_with(L".vsix") ||   // VS Code extension
                                    lowerPath.ends_with(L".jar");      // Java (shouldn't load as DLL but safety)
                                
                                if (!isPluginExtension) {
                                    suspiciousDLLs.push_back(modulePathStr + L" [Unsigned DLL from user directory]");
                                }
                            }
                        }
                    }
                }
            }

            return !suspiciousDLLs.empty();
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::DetectProcessHollowing(HANDLE hProcess, uint32_t processId) const noexcept {
        try {
            // Get the main module's base address
            HMODULE hModules[1] = {};
            DWORD cbNeeded = 0;

            if (!EnumProcessModules(hProcess, hModules, sizeof(hModules), &cbNeeded) || cbNeeded == 0) {
                return false;
            }

            // Read the PE header from memory
            constexpr size_t HEADER_BUFFER_SIZE = 4096;
            uint8_t headerBuffer[HEADER_BUFFER_SIZE] = {};
            SIZE_T bytesRead = 0;

            if (!ReadProcessMemory(hProcess, hModules[0], headerBuffer, sizeof(headerBuffer), &bytesRead)) {
                return false;
            }

            if (bytesRead < sizeof(PEParser::DosHeader)) {
                return false;
            }

            // Validate DOS header
            const auto* dosHeader = reinterpret_cast<const PEParser::DosHeader*>(headerBuffer);
            if (dosHeader->e_magic != 0x5A4D) { // "MZ"
                // No MZ header - could be hollowed
                return true;
            }

            // CRITICAL FIX (Issue #4): Validate e_lfanew is within our buffer bounds
            // e_lfanew is attacker-controlled from process memory - must validate
            constexpr size_t MIN_PE_HEADER_SPACE = sizeof(uint32_t) + sizeof(PEParser::FileHeader) + 256;
            if (dosHeader->e_lfanew < sizeof(PEParser::DosHeader) ||
                dosHeader->e_lfanew >= HEADER_BUFFER_SIZE - MIN_PE_HEADER_SPACE) {
                SS_LOG_WARN(LOG_CATEGORY, L"Invalid e_lfanew value: 0x%lX (buffer size: %zu)",
                    static_cast<unsigned long>(dosHeader->e_lfanew), HEADER_BUFFER_SIZE);
                // Invalid e_lfanew could indicate corruption or hollowing
                return true;
            }

            // Additional bounds check: ensure we read enough bytes
            if (bytesRead <= static_cast<size_t>(dosHeader->e_lfanew) + MIN_PE_HEADER_SPACE) {
                return false; // Not enough data read
            }

            // CRITICAL FIX (Issue #2): TOCTOU mitigation for disk file comparison
            // Open file handle FIRST, then read from it - prevents file replacement attacks
            std::wstring processPath = GetProcessPath(processId);
            if (processPath.empty()) {
                return false;
            }

            // Open file with exclusive read to prevent modification during analysis
            HANDLE hFile = CreateFileW(
                processPath.c_str(),
                GENERIC_READ,
                FILE_SHARE_READ,  // Allow other readers but no writers
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                nullptr
            );

            if (hFile == INVALID_HANDLE_VALUE) {
                // Cannot open file - might be locked or deleted
                SS_LOG_DEBUG(LOG_CATEGORY, L"Cannot open process file for hollowing check: %ls", processPath.c_str());
                return false;
            }

            // RAII guard for file handle
            auto fileGuard = [](HANDLE h) { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); };
            std::unique_ptr<void, decltype(fileGuard)> fileHandleGuard(hFile, fileGuard);

            // Read disk file PE headers directly from handle (not path - prevents TOCTOU)
            uint8_t diskHeaderBuffer[HEADER_BUFFER_SIZE] = {};
            DWORD diskBytesRead = 0;

            if (!ReadFile(hFile, diskHeaderBuffer, sizeof(diskHeaderBuffer), &diskBytesRead, nullptr) ||
                diskBytesRead < sizeof(PEParser::DosHeader)) {
                return false;
            }

            const auto* diskDosHeader = reinterpret_cast<const PEParser::DosHeader*>(diskHeaderBuffer);
            if (diskDosHeader->e_magic != 0x5A4D) {
                return false; // Disk file is not a valid PE
            }

            // Validate disk e_lfanew
            if (diskDosHeader->e_lfanew < sizeof(PEParser::DosHeader) ||
                diskDosHeader->e_lfanew >= diskBytesRead - MIN_PE_HEADER_SPACE) {
                return false;
            }

            // Compare PE signatures
            const auto* memPeSignature = reinterpret_cast<const uint32_t*>(headerBuffer + dosHeader->e_lfanew);
            const auto* diskPeSignature = reinterpret_cast<const uint32_t*>(diskHeaderBuffer + diskDosHeader->e_lfanew);

            if (*memPeSignature != 0x00004550) { // "PE\0\0"
                // Invalid PE signature in memory - hollowed
                return true;
            }

            if (*diskPeSignature != 0x00004550) {
                return false; // Disk file invalid
            }

            // Parse optional headers to get entry points
            const auto* memFileHeader = reinterpret_cast<const PEParser::FileHeader*>(
                headerBuffer + dosHeader->e_lfanew + 4);
            const auto* diskFileHeader = reinterpret_cast<const PEParser::FileHeader*>(
                diskHeaderBuffer + diskDosHeader->e_lfanew + 4);

            const auto* memOptMagic = reinterpret_cast<const uint16_t*>(
                headerBuffer + dosHeader->e_lfanew + 4 + sizeof(PEParser::FileHeader));
            const auto* diskOptMagic = reinterpret_cast<const uint16_t*>(
                diskHeaderBuffer + diskDosHeader->e_lfanew + 4 + sizeof(PEParser::FileHeader));

            uint32_t memoryEntryPoint = 0;
            uint32_t diskEntryPoint = 0;

            // Extract memory entry point
            if (*memOptMagic == 0x20B) { // PE32+
                const auto* opt64 = reinterpret_cast<const PEParser::OptionalHeader64*>(memOptMagic);
                memoryEntryPoint = opt64->AddressOfEntryPoint;
            }
            else if (*memOptMagic == 0x10B) { // PE32
                const auto* opt32 = reinterpret_cast<const PEParser::OptionalHeader32*>(memOptMagic);
                memoryEntryPoint = opt32->AddressOfEntryPoint;
            }

            // Extract disk entry point
            if (*diskOptMagic == 0x20B) { // PE32+
                const auto* opt64 = reinterpret_cast<const PEParser::OptionalHeader64*>(diskOptMagic);
                diskEntryPoint = opt64->AddressOfEntryPoint;
            }
            else if (*diskOptMagic == 0x10B) { // PE32
                const auto* opt32 = reinterpret_cast<const PEParser::OptionalHeader32*>(diskOptMagic);
                diskEntryPoint = opt32->AddressOfEntryPoint;
            }

            // Compare entry points - mismatch indicates hollowing
            if (memoryEntryPoint != 0 && diskEntryPoint != 0 && memoryEntryPoint != diskEntryPoint) {
                SS_LOG_WARN(LOG_CATEGORY, L"Process hollowing detected: Entry point mismatch (memory: 0x%X, disk: 0x%X)",
                    memoryEntryPoint, diskEntryPoint);
                return true;
            }

            // Compare section counts - significant difference indicates hollowing
            if (memFileHeader->NumberOfSections != diskFileHeader->NumberOfSections) {
                SS_LOG_WARN(LOG_CATEGORY, L"Process hollowing detected: Section count mismatch (memory: %u, disk: %u)",
                    memFileHeader->NumberOfSections, diskFileHeader->NumberOfSections);
                return true;
            }

            return false;
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::DetectReflectiveDLLInjection(
        HANDLE hProcess,
        std::vector<ProcessMemoryRegionInfo>& regions
    ) const noexcept {
        // Already detected in ScanProcessMemory - check for floating PE headers
        for (const auto& region : regions) {
            if (region.description.find(L"Floating PE Header") != std::wstring::npos) {
                return true;
            }
        }
        return false;
    }

    // ========================================================================
    // IMPL: INLINE-HOOK DETECTION (task 418)
    // ========================================================================
    //
    // A HOOK IS A DIFFERENCE FROM THE FILE. This check used to call the first
    // instruction of a probed export a hook whenever it was a JMP, and never looked at
    // the module's own bytes. On x64, six of the eight probed kernel32 exports ARE a
    // jump: VirtualAlloc, VirtualProtect, WriteProcessMemory, ReadProcessMemory,
    // OpenProcess and IsDebuggerPresent are 7-byte `jmp [rip+X]` stubs through
    // kernel32's own import slots into KERNELBASE.dll, identical on disk and in every
    // process. Every process analysed after its loader ran scored six High detections
    // (6 x 42.5 -> 100), and the same flag armed the Critical command-line rule in
    // AnalyzeProcessInternal. For a WoW64 target the export offsets came from this
    // 64-bit service's kernel32 and were read inside the target's 32-bit one.
    //
    // Each probed export is now resolved in the file the TARGET mapped, for the target's
    // architecture, and its bytes are compared with that file at the same RVA, base
    // relocations applied. Equal bytes are not a hook, and an unmodified stub's import
    // slot must point into the module its import resolves to. Different bytes are
    // decoded the way the CPU would run them (ClassifyPrologue). Every patch the old
    // rule convicted - E9/EB/FF 25 jumps, calls, push/ret, mov reg/jmp reg, INT3 and
    // INT 2D - still differs from the file and is still decoded; mid-prologue patches,
    // early returns and redirected stub slots are new coverage.

    namespace {
        /// Lower-case copy of a module name or path (ASCII range; Windows names are)
        std::wstring LowerAscii(std::wstring_view text) {
            std::wstring out(text);
            for (auto& ch : out) {
                if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch - L'A' + L'a');
            }
            return out;
        }

        std::string LowerAscii(std::string_view text) {
            std::string out(text);
            for (auto& ch : out) {
                if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
            }
            return out;
        }

        std::wstring FileNameOf(std::wstring_view path) {
            const size_t slash = path.find_last_of(L"\\/");
            return std::wstring(slash == std::wstring_view::npos ? path : path.substr(slash + 1));
        }

        /// The file behind an image mapping, as a DOS path. GetModuleFileNameExW is not used:
        /// for a WoW64 target it reports the 32-bit loader's System32 name of a module the
        /// kernel mapped from SysWOW64 (measured, build\inv418bc\live_r2_harness.out.txt).
        std::wstring MappedImagePath(HANDLE hProcess, const void* base) {
            wchar_t device[MAX_PATH * 2] = {};
            const DWORD length = GetMappedFileNameW(hProcess, const_cast<void*>(base), device,
                static_cast<DWORD>(std::size(device)));
            if (length == 0 || length >= std::size(device)) {
                return {};
            }
            return Utils::FileUtils::DevicePathToDosPath(std::wstring_view(device, length));
        }

        /// File bytes as the loader maps them at an RVA: header bytes, section raw data,
        /// and zeros where no raw data lies (past a section's raw size, or between sections)
        void ReadMappedImage(const PEParser::PEParser& parser, const PEParser::PEInfo& info,
                             uint32_t rva, std::span<uint8_t> out) noexcept {
            std::fill(out.begin(), out.end(), uint8_t{ 0 });
            const auto* reader = parser.GetReader();
            if (!reader) {
                return;
            }
            for (size_t i = 0; i < out.size(); ++i) {
                const uint64_t at = static_cast<uint64_t>(rva) + i;
                std::optional<uint64_t> fileOffset;
                if (at < info.sizeOfHeaders) {
                    fileOffset = at;
                }
                else {
                    for (const auto& section : info.sections) {
                        if (at >= section.virtualAddress && at - section.virtualAddress < section.rawSize) {
                            fileOffset = static_cast<uint64_t>(section.rawAddress) + (at - section.virtualAddress);
                            break;
                        }
                    }
                }
                uint8_t value = 0;
                if (fileOffset && reader->ReadByte(static_cast<size_t>(*fileOffset), value)) {
                    out[i] = value;
                }
            }
        }

        // ---------------------------------------------------------------------
        // ADDRESSING READ FROM THE INSTRUCTION BYTES
        // ---------------------------------------------------------------------
        // PhantomDisassembler gives the length, mnemonic, relative-branch displacement
        // and immediates reliably, but leaves the memory displacement at zero for FF /2
        // and /4 (`call`/`jmp [mem]`), the group-1 and F6/F7 forms with an immediate and
        // C6/C7, reports `jmp rax` as EAX, and gives the moffs forms A0-A3 no operands
        // (measured, build\inv418bc\disasm_probe.cpp). The predicates here need exactly
        // those encodings, so they read the addressing from the bytes themselves.
        struct RawAccess {
            uint8_t opcode = 0;
            uint8_t opcodeMap = 0;      ///< 0 one-byte, 1 0F, 2 0F38, 3 0F3A
            bool rexW = false;
            bool rexB = false;
            uint8_t modrmDigit = 0;     ///< ModRM.reg without REX: the /digit of group opcodes
            int modrmRegister = -1;     ///< ModRM.reg with REX.R (0..15 = rax..r15)
            int registerOperand = -1;   ///< mod == 3: the r/m register (0..15)
            bool memory = false;        ///< The instruction has a memory operand
            bool ripRelative = false;   ///< [rip + disp32]
            bool absolute = false;      ///< No base and no index: [disp32] or a moffs address
            int baseRegister = -1;      ///< 0..15 when a base register is used
            bool hasIndex = false;
            int64_t displacement = 0;   ///< Sign-extended displacement, or the moffs address
        };

        RawAccess ReadRawAccess(const uint8_t* code, size_t available,
                                const Phantom::Disasm::DecodedInstruction& ins, bool is64Bit) noexcept {
            RawAccess access;
            const size_t length = std::min<size_t>(ins.length, available);
            if (ins.encoding.has_vex || ins.encoding.has_evex) {
                return access;
            }
            size_t pos = 0;
            bool addressOverride = false;
            while (pos < length) {
                const uint8_t b = code[pos];
                if (b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65 ||
                    b == 0x66 || b == 0x67 || b == 0xF0 || b == 0xF2 || b == 0xF3) {
                    addressOverride = addressOverride || (b == 0x67);
                    ++pos;
                    continue;
                }
                break;
            }
            uint8_t rex = 0;
            if (is64Bit && pos < length && (code[pos] & 0xF0) == 0x40) {
                rex = code[pos++];
            }
            if (pos >= length) {
                return access;
            }
            if (code[pos] == 0x0F) {
                ++pos;
                if (pos < length && (code[pos] == 0x38 || code[pos] == 0x3A)) {
                    access.opcodeMap = (code[pos] == 0x38) ? 2 : 3;
                    ++pos;
                }
                else {
                    access.opcodeMap = 1;
                }
            }
            if (pos >= length) {
                return access;
            }
            access.opcode = code[pos++];
            access.rexW = (rex & 0x8) != 0;
            access.rexB = (rex & 0x1) != 0;

            if (access.opcodeMap == 0 && access.opcode >= 0xA0 && access.opcode <= 0xA3) {
                const size_t width = is64Bit ? (addressOverride ? 4 : 8) : (addressOverride ? 2 : 4);
                if (pos + width > length) {
                    return access;
                }
                uint64_t address = 0;
                for (size_t i = 0; i < width; ++i) {
                    address |= static_cast<uint64_t>(code[pos + i]) << (8 * i);
                }
                access.memory = true;
                access.absolute = true;
                access.displacement = static_cast<int64_t>(address);
                access.modrmRegister = 0;   // the accumulator
                return access;
            }
            if (!ins.has_modrm || pos >= length) {
                return access;
            }
            const uint8_t modrm = code[pos++];
            const uint8_t mod = static_cast<uint8_t>(modrm >> 6);
            const uint8_t rm = static_cast<uint8_t>(modrm & 7);
            access.modrmDigit = static_cast<uint8_t>((modrm >> 3) & 7);
            access.modrmRegister = access.modrmDigit | ((rex & 0x4) ? 8 : 0);
            if (mod == 3) {
                access.registerOperand = rm | ((rex & 0x1) ? 8 : 0);
                return access;
            }
            if (addressOverride && !is64Bit) {
                return access;   // 16-bit addressing is not decoded here
            }
            size_t displacementSize = (mod == 1) ? 1 : (mod == 2) ? 4 : 0;
            if (rm == 4) {
                if (pos >= length) {
                    return access;
                }
                const uint8_t sib = code[pos++];
                const int index = ((sib >> 3) & 7) | ((rex & 0x2) ? 8 : 0);
                const int base = sib & 7;
                access.hasIndex = (index != 4);
                if (base == 5 && mod == 0) {
                    displacementSize = 4;
                }
                else {
                    access.baseRegister = base | ((rex & 0x1) ? 8 : 0);
                }
                access.absolute = (access.baseRegister < 0 && !access.hasIndex);
            }
            else if (rm == 5 && mod == 0) {
                displacementSize = 4;
                access.ripRelative = is64Bit;
                access.absolute = !is64Bit;
            }
            else {
                access.baseRegister = rm | ((rex & 0x1) ? 8 : 0);
            }
            if (pos + displacementSize > length) {
                return access;
            }
            if (displacementSize == 1) {
                access.displacement = static_cast<int8_t>(code[pos]);
            }
            else if (displacementSize == 4) {
                int32_t value = 0;
                std::memcpy(&value, code + pos, sizeof(value));
                access.displacement = value;
            }
            access.memory = true;
            return access;
        }

        bool IsControlTransfer(Phantom::Disasm::Mnemonic mnemonic) noexcept {
            using M = Phantom::Disasm::Mnemonic;
            switch (mnemonic) {
            case M::JMP: case M::CALL: case M::RET: case M::RETF:
            case M::LOOP: case M::LOOPE: case M::LOOPNE:
            case M::JZ: case M::JNZ: case M::JO: case M::JNO: case M::JP: case M::JNP:
            case M::JS: case M::JNS: case M::JB: case M::JBE: case M::JL: case M::JLE:
            case M::JNB: case M::JNBE: case M::JNL: case M::JNLE:
            case M::JCXZ: case M::JECXZ: case M::JRCXZ:
            case M::INT: case M::INT1: case M::INT3: case M::INTO:
            case M::IRET: case M::IRETD: case M::IRETQ:
            case M::SYSCALL: case M::SYSENTER: case M::SYSEXIT: case M::SYSRET:
            case M::HLT: case M::UD0: case M::UD1: case M::UD2:
                return true;
            default:
                return false;
            }
        }

        /// INT3, INT 3, INT 2D, INT1 (ICEBP) and UD2: the traps a breakpoint hook plants
        bool IsTrapInstruction(const Phantom::Disasm::DecodedInstruction& ins,
                               const Phantom::Disasm::DecodedOperand* ops) noexcept {
            using M = Phantom::Disasm::Mnemonic;
            if (ins.mnemonic == M::INT3 || ins.mnemonic == M::INT1 || ins.mnemonic == M::UD2) {
                return true;
            }
            return ins.mnemonic == M::INT && ins.operand_count > 0 &&
                   ops[0].type == Phantom::Disasm::OperandType::IMMEDIATE &&
                   (ops[0].imm.value.u == 0x03 || ops[0].imm.value.u == 0x2D);
        }

        std::wstring DescribePatch(const PrologueVerdict& verdict, std::wstring_view moduleName) {
            switch (verdict.patch) {
            case ProloguePatch::Detour:
                return verdict.destinationKnown
                    ? std::format(L"patched at +{}: control transfer to 0x{:X}, outside {}",
                        verdict.firstDifference, verdict.destination, moduleName)
                    : std::format(L"patched at +{}: control transfer to an address that cannot be read",
                        verdict.firstDifference);
            case ProloguePatch::Breakpoint:
                return std::format(L"patched at +{}: trap instruction (breakpoint hook)", verdict.firstDifference);
            case ProloguePatch::EarlyReturn:
                return std::format(L"patched at +{}: returns before the function runs", verdict.firstDifference);
            case ProloguePatch::Modified:
                return verdict.destinationKnown
                    ? std::format(L"patched at +{}: differs from the file, transfers to 0x{:X} inside {}",
                        verdict.firstDifference, verdict.destination, moduleName)
                    : std::format(L"patched at +{}: differs from the file, no control transfer leaves {}",
                        verdict.firstDifference, moduleName);
            default:
                return {};
            }
        }
    }

    std::optional<PrologueVerdict> ProcessEvasionDetector::ClassifyPrologue(
        const PrologueWindow& window,
        bool is64Bit,
        uint64_t moduleBase,
        uint64_t moduleSize,
        const TargetPointerReader& readPointer
    ) noexcept {
        try {
            const std::span<const uint8_t> memory = window.memory;
            const std::span<const uint8_t> disk = window.disk;
            if (memory.size() != disk.size() || window.entryOffset >= memory.size()) {
                return std::nullopt;
            }

            PrologueVerdict verdict;
            size_t firstDifference = memory.size();
            for (size_t i = window.entryOffset; i < memory.size(); ++i) {
                if (memory[i] != disk[i]) {
                    firstDifference = i;
                    break;
                }
            }
            if (firstDifference == memory.size()) {
                return verdict;   // the file's own bytes
            }
            verdict.patch = ProloguePatch::Modified;
            verdict.firstDifference = firstDifference - window.entryOffset;

            using M = Phantom::Disasm::Mnemonic;
            using OT = Phantom::Disasm::OperandType;
            Phantom::Disasm::Decoder decoder;
            if (decoder.Init(is64Bit ? Phantom::Disasm::MachineMode::Long64
                                     : Phantom::Disasm::MachineMode::Legacy32) != Phantom::Disasm::Status::Success) {
                return std::nullopt;
            }
            const uint64_t addressMask = is64Bit ? ~0ULL : 0xFFFFFFFFULL;
            const size_t pointerSize = is64Bit ? 8 : 4;
            Phantom::Disasm::DecodedInstruction ins;
            Phantom::Disasm::DecodedOperand ops[Phantom::Disasm::MAX_OPERANDS];
            const auto decodeAt = [&](size_t offset) {
                return offset < memory.size() &&
                       Phantom::Disasm::IsSuccess(decoder.DecodeFull(memory.data() + offset,
                           memory.size() - offset, ins, ops));
            };
            const auto patchedAt = [&](size_t offset, size_t length) {
                for (size_t i = offset; i < offset + length && i < memory.size(); ++i) {
                    if (memory[i] != disk[i]) return true;
                }
                return false;
            };
            const auto windowOffset = [&](uint64_t address, size_t length) -> std::optional<size_t> {
                if (address < window.windowAddress) return std::nullopt;
                const uint64_t offset = address - window.windowAddress;
                if (offset > memory.size() || memory.size() - offset < length) return std::nullopt;
                return static_cast<size_t>(offset);
            };
            const auto transferTo = [&](uint64_t destination) {
                verdict.destinationKnown = true;
                verdict.destination = destination;
                const bool insideModule = destination >= moduleBase && destination - moduleBase < moduleSize;
                verdict.patch = insideModule ? ProloguePatch::Modified : ProloguePatch::Detour;
                return verdict;
            };

            // The instruction holding the first differing byte; everything before it is
            // the file's own code, decoded on the same boundaries.
            size_t pos = window.entryOffset;
            for (;;) {
                if (!decodeAt(pos)) return verdict;
                if (pos + ins.length > firstDifference) break;
                pos += ins.length;
            }

            // Follow the patched code. Every instruction looked at is one the patch wrote,
            // or the file's own instruction that consumes a value the patch loaded or pushed
            // (mov rax, imm64 / jmp rax; push imm / ret). Reaching any other instruction of
            // the file means the patch itself transferred nowhere: the file's own jumps, such
            // as a stub's jmp [slot] after a changed preamble, are not the patch's.
            struct Setup {
                bool active = false;
                bool pushed = false;
                int reg = -1;
                uint64_t value = 0;
            } setup;
            int hops = 0;
            for (int step = 0; step < PATCH_WALK_STEPS; ++step) {
                if (!decodeAt(pos)) return verdict;
                const size_t length = ins.length;
                const RawAccess raw = ReadRawAccess(memory.data() + pos, memory.size() - pos, ins, is64Bit);
                const uint64_t next = (window.windowAddress + pos + length) & addressMask;
                const bool consumesSetup = setup.active && (
                    ((ins.mnemonic == M::RET || ins.mnemonic == M::RETF) && setup.pushed) ||
                    ((ins.mnemonic == M::JMP || ins.mnemonic == M::CALL) && !setup.pushed &&
                     raw.registerOperand >= 0 && raw.registerOperand == setup.reg) ||
                    (ins.mnemonic == M::PUSH && !setup.pushed && raw.opcodeMap == 0 &&
                     raw.opcode >= 0x50 && raw.opcode <= 0x57 &&
                     ((raw.opcode & 7) | (raw.rexB ? 8 : 0)) == setup.reg) ||
                    (ins.mnemonic == M::MOV && setup.pushed && is64Bit && raw.opcodeMap == 0 &&
                     raw.opcode == 0xC7 && raw.modrmDigit == 0 && raw.memory && raw.baseRegister == 4 &&
                     !raw.hasIndex && raw.displacement == 4));
                if (!patchedAt(pos, length) && !consumesSetup) {
                    return verdict;   // past the patch without a transfer of its own: Modified
                }

                if (IsTrapInstruction(ins, ops)) {
                    verdict.patch = ProloguePatch::Breakpoint;
                    return verdict;
                }
                if (ins.mnemonic == M::RET || ins.mnemonic == M::RETF) {
                    if (setup.active && setup.pushed) {
                        return transferTo(setup.value);
                    }
                    verdict.patch = ProloguePatch::EarlyReturn;
                    return verdict;
                }
                if (ins.mnemonic == M::JMP || ins.mnemonic == M::CALL) {
                    std::optional<uint64_t> destination;
                    if (ins.operand_count > 0 && ops[0].type == OT::RELATIVE_OFFSET) {
                        destination = (next + static_cast<uint64_t>(ops[0].imm.value.s)) & addressMask;
                    }
                    else if (raw.memory && (raw.ripRelative || raw.absolute)) {
                        const uint64_t slot = raw.ripRelative
                            ? (next + static_cast<uint64_t>(raw.displacement)) & addressMask
                            : static_cast<uint64_t>(raw.displacement) & addressMask;
                        if (const auto inside = windowOffset(slot, pointerSize)) {
                            uint64_t value = 0;
                            std::memcpy(&value, memory.data() + *inside, pointerSize);
                            destination = value;
                        }
                        else if (readPointer) {
                            destination = readPointer(slot);
                        }
                    }
                    else if (raw.registerOperand >= 0 && setup.active && !setup.pushed &&
                             setup.reg == raw.registerOperand) {
                        destination = setup.value;
                    }
                    if (!destination) {
                        verdict.patch = ProloguePatch::Detour;   // patched in, destination unreadable
                        verdict.destinationKnown = false;
                        return verdict;
                    }
                    if (ins.mnemonic == M::JMP) {
                        if (const auto target = windowOffset(*destination, 1)) {
                            // A jump inside the window, such as the hot-patch `jmp $-5`; what it
                            // lands on must itself be patched to carry on (checked above)
                            if (++hops > PATCH_WALK_HOPS) return verdict;
                            pos = *target;
                            setup = Setup{};
                            continue;
                        }
                    }
                    return transferTo(*destination);
                }
                if (ins.mnemonic == M::PUSH) {
                    if (ins.operand_count > 0 && ops[0].type == OT::IMMEDIATE) {
                        const uint64_t value = is64Bit ? static_cast<uint64_t>(ops[0].imm.value.s)
                                                       : (ops[0].imm.value.u & 0xFFFFFFFFULL);
                        setup = Setup{ true, true, -1, value };
                    }
                    else if (raw.opcodeMap == 0 && raw.opcode >= 0x50 && raw.opcode <= 0x57) {
                        const int reg = (raw.opcode & 7) | (raw.rexB ? 8 : 0);
                        if (setup.active && !setup.pushed && setup.reg == reg) {
                            setup.pushed = true;
                        }
                    }
                    pos += length;
                    continue;
                }
                if (ins.mnemonic == M::MOV && raw.opcodeMap == 0 && ins.operand_count > 1) {
                    if (raw.opcode >= 0xB8 && raw.opcode <= 0xBF) {
                        const int reg = (raw.opcode & 7) | (raw.rexB ? 8 : 0);
                        const uint64_t value = raw.rexW ? ops[1].imm.value.u
                                                        : (ops[1].imm.value.u & 0xFFFFFFFFULL);
                        setup = Setup{ true, false, reg, value };
                        pos += length;
                        continue;
                    }
                    if (raw.opcode == 0xC7 && raw.modrmDigit == 0) {
                        const uint64_t imm32 = ops[1].imm.value.u & 0xFFFFFFFFULL;
                        if (raw.registerOperand >= 0) {
                            const uint64_t value = raw.rexW
                                ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(static_cast<uint32_t>(imm32))))
                                : imm32;
                            setup = Setup{ true, false, raw.registerOperand, value };
                        }
                        else if (is64Bit && setup.active && setup.pushed && raw.memory &&
                                 raw.baseRegister == 4 && !raw.hasIndex && raw.displacement == 4) {
                            // push lo32; mov dword ptr [rsp+4], hi32; ret - the 14-byte absolute jump
                            setup.value = (setup.value & 0xFFFFFFFFULL) | (imm32 << 32);
                        }
                        pos += length;
                        continue;
                    }
                }
                if (IsControlTransfer(ins.mnemonic)) {
                    return verdict;   // a conditional branch or a system call: Modified
                }
                pos += length;
            }
            return verdict;
        }
        catch (...) {
            return std::nullopt;
        }
    }

    std::optional<uint64_t> ProcessEvasionDetector::FindStubSlot(
        std::span<const uint8_t> code,
        bool is64Bit,
        uint64_t functionAddress
    ) noexcept {
        try {
            Phantom::Disasm::Decoder decoder;
            if (decoder.Init(is64Bit ? Phantom::Disasm::MachineMode::Long64
                                     : Phantom::Disasm::MachineMode::Legacy32) != Phantom::Disasm::Status::Success) {
                return std::nullopt;
            }
            const uint64_t addressMask = is64Bit ? ~0ULL : 0xFFFFFFFFULL;
            Phantom::Disasm::DecodedInstruction ins;
            Phantom::Disasm::DecodedOperand ops[Phantom::Disasm::MAX_OPERANDS];
            size_t pos = 0;
            for (int i = 0; i < STUB_WALK_INSTRUCTIONS && pos < code.size(); ++i) {
                if (!Phantom::Disasm::IsSuccess(decoder.DecodeFull(code.data() + pos, code.size() - pos, ins, ops))) {
                    return std::nullopt;
                }
                if (!IsControlTransfer(ins.mnemonic)) {
                    pos += ins.length;
                    continue;
                }
                if (ins.mnemonic != Phantom::Disasm::Mnemonic::JMP) {
                    return std::nullopt;
                }
                const RawAccess raw = ReadRawAccess(code.data() + pos, code.size() - pos, ins, is64Bit);
                if (is64Bit && raw.memory && raw.ripRelative) {
                    return (functionAddress + pos + ins.length + static_cast<uint64_t>(raw.displacement)) & addressMask;
                }
                if (!is64Bit && raw.memory && raw.absolute) {
                    return static_cast<uint64_t>(raw.displacement) & addressMask;
                }
                return std::nullopt;
            }
            return std::nullopt;
        }
        catch (...) {
            return std::nullopt;
        }
    }

    StubSlotState ProcessEvasionDetector::ClassifyStubSlot(
        uint64_t slotValue,
        uint64_t fileValue,
        uint64_t hostBase,
        uint64_t hostSize
    ) noexcept {
        if (slotValue == fileValue) {
            return StubSlotState::NotYetBound;
        }
        if (hostSize != 0 && slotValue >= hostBase && slotValue - hostBase < hostSize) {
            return StubSlotState::Expected;
        }
        return StubSlotState::Redirected;
    }

    bool ProcessEvasionDetector::ApplyBaseRelocations(
        std::span<uint8_t> bytes,
        uint32_t bytesRva,
        std::span<const ImageRelocation> relocations,
        int64_t delta
    ) noexcept {
        constexpr uint16_t RELOC_ABSOLUTE = 0;
        constexpr uint16_t RELOC_HIGHLOW = 3;
        constexpr uint16_t RELOC_DIR64 = 10;
        const uint64_t begin = bytesRva;
        const uint64_t end = begin + bytes.size();
        for (const auto& relocation : relocations) {
            if (relocation.type == RELOC_ABSOLUTE) {
                continue;   // padding entry
            }
            const size_t width = (relocation.type == RELOC_HIGHLOW) ? 4 : (relocation.type == RELOC_DIR64) ? 8 : 0;
            const uint64_t at = relocation.rva;
            const uint64_t reach = (width != 0) ? width : 8;
            if (at + reach <= begin || at >= end) {
                continue;   // does not touch these bytes
            }
            if (width == 0) {
                return false;   // a relocation type this comparison does not reproduce
            }
            if (at < begin || at + width > end) {
                continue;   // crosses an edge, so it lies outside what callers compare
            }
            const size_t offset = static_cast<size_t>(at - begin);
            if (width == 4) {
                uint32_t value = 0;
                std::memcpy(&value, bytes.data() + offset, sizeof(value));
                value += static_cast<uint32_t>(static_cast<uint64_t>(delta));
                std::memcpy(bytes.data() + offset, &value, sizeof(value));
            }
            else {
                uint64_t value = 0;
                std::memcpy(&value, bytes.data() + offset, sizeof(value));
                value += static_cast<uint64_t>(delta);
                std::memcpy(bytes.data() + offset, &value, sizeof(value));
            }
        }
        return true;
    }

    std::optional<ImageIdentity> ProcessEvasionDetector::ReadImageIdentity(
        std::span<const uint8_t> headers
    ) noexcept {
        const auto read16 = [&](size_t offset) -> std::optional<uint16_t> {
            if (offset > headers.size() || headers.size() - offset < sizeof(uint16_t)) return std::nullopt;
            uint16_t value = 0;
            std::memcpy(&value, headers.data() + offset, sizeof(value));
            return value;
        };
        const auto read32 = [&](size_t offset) -> std::optional<uint32_t> {
            if (offset > headers.size() || headers.size() - offset < sizeof(uint32_t)) return std::nullopt;
            uint32_t value = 0;
            std::memcpy(&value, headers.data() + offset, sizeof(value));
            return value;
        };
        const auto dosMagic = read16(0);
        const auto ntOffset = read32(0x3C);
        if (!dosMagic || *dosMagic != 0x5A4D || !ntOffset) {
            return std::nullopt;
        }
        const size_t nt = *ntOffset;
        const auto signature = read32(nt);
        const auto machine = read16(nt + 4);
        const auto timeDateStamp = read32(nt + 8);
        const auto optionalMagic = read16(nt + 24);
        const auto sizeOfImage = read32(nt + 24 + 56);
        const auto checkSum = read32(nt + 24 + 64);
        if (!signature || *signature != 0x00004550 || !machine || !timeDateStamp || !optionalMagic ||
            (*optionalMagic != 0x10B && *optionalMagic != 0x20B) || !sizeOfImage || !checkSum) {
            return std::nullopt;
        }
        return ImageIdentity{ *machine, *timeDateStamp, *sizeOfImage, *checkSum };
    }

    std::shared_ptr<const ProcessEvasionDetector::Impl::ModuleReference>
    ProcessEvasionDetector::Impl::GetModuleReference(const std::wstring& path, bool is64Bit) const noexcept {
        try {
            const std::wstring key = LowerAscii(path) + (is64Bit ? L"|64" : L"|32");
            {
                std::lock_guard lock(m_referenceMutex);
                const auto it = m_moduleReferences.find(key);
                if (it != m_moduleReferences.end()) {
                    return it->second;
                }
            }

            PEParser::PEParser parser;
            PEParser::PEInfo info;
            if (!parser.ParseFile(path, info, nullptr)) {
                return nullptr;
            }
            const uint16_t expectedMachine = is64Bit ? 0x8664 : 0x014C;
            if (info.is64Bit != is64Bit || info.machine != expectedMachine) {
                return nullptr;
            }

            auto reference = std::make_shared<ModuleReference>();
            reference->identity = ImageIdentity{ info.machine, info.timeDateStamp, info.sizeOfImage, info.checksum };
            reference->preferredBase = info.imageBase;

            std::vector<PEParser::ImportInfo> imports;
            if (parser.ParseImports(imports, nullptr)) {
                const size_t pointerSize = is64Bit ? 8 : 4;
                for (const auto& dll : imports) {
                    const std::string importedFrom = LowerAscii(Utils::StringUtils::ToNarrow(dll.dllName));
                    for (const auto& function : dll.functions) {
                        if (function.byOrdinal || function.name.empty()) {
                            continue;
                        }
                        std::array<uint8_t, 8> raw{};
                        ReadMappedImage(parser, info, static_cast<uint32_t>(function.iatRva),
                                        std::span<uint8_t>(raw.data(), pointerSize));
                        uint64_t fileValue = 0;
                        std::memcpy(&fileValue, raw.data(), pointerSize);
                        reference->importSlots[static_cast<uint32_t>(function.iatRva)] =
                            ModuleReference::ImportSlot{ importedFrom, function.name, fileValue };
                    }
                }
            }

            const std::wstring fileName = LowerAscii(FileNameOf(path));
            const std::vector<std::string>* probed = nullptr;
            for (const auto& [moduleName, exports] : HOOK_PROBES) {
                if (moduleName == fileName) {
                    probed = &exports;
                }
            }
            if (probed) {
                PEParser::ExportDirectoryInfo exportDirectory;
                std::vector<PEParser::RelocationBlock> relocationBlocks;
                if (!parser.ParseExports(exportDirectory, nullptr) ||
                    !parser.ParseRelocations(relocationBlocks, nullptr)) {
                    return nullptr;
                }
                constexpr size_t lead = PROLOGUE_LEAD_BYTES + PROLOGUE_RELOCATION_MARGIN;
                constexpr size_t probeBytes = PROLOGUE_LEAD_BYTES + PROLOGUE_COMPARE_BYTES + 2 * PROLOGUE_RELOCATION_MARGIN;
                for (const auto& name : *probed) {
                    const auto exported = std::find_if(exportDirectory.exports.begin(), exportDirectory.exports.end(),
                        [&](const PEParser::ExportInfo& e) { return e.name == name; });
                    if (exported == exportDirectory.exports.end() || exported->isForwarder || exported->rva < lead) {
                        continue;   // no code of its own in this build of the module
                    }
                    ModuleReference::Probe probe;
                    probe.name = name;
                    probe.rva = exported->rva;
                    probe.bytes.resize(probeBytes);
                    const uint32_t start = exported->rva - static_cast<uint32_t>(lead);
                    ReadMappedImage(parser, info, start, probe.bytes);
                    for (const auto& block : relocationBlocks) {
                        for (const auto& entry : block.entries) {
                            if (static_cast<uint64_t>(entry.rva) + 8 > start && entry.rva < static_cast<uint64_t>(start) + probeBytes) {
                                probe.relocations.push_back(ImageRelocation{ entry.rva, entry.type });
                            }
                        }
                    }
                    reference->probes.push_back(std::move(probe));
                }
            }

            std::lock_guard lock(m_referenceMutex);
            const auto existing = m_moduleReferences.find(key);
            if (existing != m_moduleReferences.end()) {
                return existing->second;
            }
            if (m_moduleReferences.size() < MAX_MODULE_REFERENCES) {
                m_moduleReferences.emplace(key, reference);
            }
            return reference;
        }
        catch (...) {
            return nullptr;
        }
    }

    std::wstring ProcessEvasionDetector::Impl::ResolveStubHost(const std::string& importedFrom) const noexcept {
        try {
            {
                std::lock_guard lock(m_referenceMutex);
                const auto it = m_stubHosts.find(importedFrom);
                if (it != m_stubHosts.end()) {
                    return it->second;
                }
            }

            // THE LOADER'S OWN BINDING, NOT AN ASSUMED ONE. kernel32.dll imports the stubbed
            // functions from API-set contracts, and the host a contract resolves to depends on
            // the importing module: GetModuleHandleW resolves
            // api-ms-win-core-processthreads-l1-1-1.dll to kernel32.dll, while kernel32.dll's
            // own import of it is bound to kernelbase.dll. So the host is read from this
            // process's kernel32 import slots. The schema is one per system and serves the
            // 32-bit loader too; a WoW64 ping.exe's kernel32 slots point into its 32-bit
            // kernelbase.dll for 6/6 stubs (build\inv418bc\live_r2_harness.out.txt).
            const HMODULE ownKernel32 = GetModuleHandleW(L"kernel32.dll");
            if (!ownKernel32) {
                return {};
            }
            const auto reference = GetModuleReference(MappedImagePath(GetCurrentProcess(), ownKernel32),
                                                      sizeof(void*) == 8);
            if (!reference) {
                return {};
            }
            const auto identity = ReadImageIdentity(std::span<const uint8_t>(
                reinterpret_cast<const uint8_t*>(ownKernel32), 0x1000));
            if (!identity || *identity != reference->identity) {
                return {};
            }
            for (const auto& [slotRva, slot] : reference->importSlots) {
                if (slot.importedFrom != importedFrom ||
                    static_cast<uint64_t>(slotRva) + sizeof(uintptr_t) > reference->identity.sizeOfImage) {
                    continue;
                }
                uintptr_t target = 0;
                std::memcpy(&target, reinterpret_cast<const uint8_t*>(ownKernel32) + slotRva, sizeof(target));
                HMODULE host = nullptr;
                if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                        reinterpret_cast<LPCWSTR>(target), &host)) {
                    return {};
                }
                wchar_t hostPath[MAX_PATH] = {};
                const DWORD length = GetModuleFileNameW(host, hostPath, MAX_PATH);
                if (length == 0 || length >= MAX_PATH) {
                    return {};
                }
                const std::wstring hostName = LowerAscii(FileNameOf(std::wstring_view(hostPath, length)));
                std::lock_guard lock(m_referenceMutex);
                m_stubHosts.emplace(importedFrom, hostName);
                return hostName;
            }
            return {};
        }
        catch (...) {
            return {};
        }
    }

    void ProcessEvasionDetector::Impl::DetectInlineHooks(
        HANDLE hProcess,
        bool is64Bit,
        InlineHookScan& out
    ) const noexcept {
        try {
            out = InlineHookScan{};

            // THE TARGET'S OWN MODULES, OF ITS OWN ARCHITECTURE. A WoW64 process maps a
            // 32-bit ntdll.dll and kernel32.dll next to the 64-bit ntdll.dll; its code calls
            // the 32-bit ones, so those are compared, decoded as 32-bit code.
            std::vector<HMODULE> modules(MAX_MODULES);
            DWORD needed = 0;
            if (!EnumProcessModulesEx(hProcess, modules.data(), static_cast<DWORD>(modules.size() * sizeof(HMODULE)),
                                      &needed, is64Bit ? LIST_MODULES_64BIT : LIST_MODULES_32BIT)) {
                // A process frozen inside its creation callback has no loader data yet
                // (ERROR_PARTIAL_COPY). Not evaluated is not the same as clean.
                out.notEvaluated.push_back(std::format(L"module list unavailable (error {})", GetLastError()));
                return;
            }

            struct LoadedModule {
                std::wstring name;
                uint64_t base = 0;
                uint64_t size = 0;
            };
            std::vector<LoadedModule> loaded;
            const size_t count = std::min<size_t>(needed / sizeof(HMODULE), modules.size());
            loaded.reserve(count);
            for (size_t i = 0; i < count; ++i) {
                wchar_t name[MAX_PATH] = {};
                MODULEINFO info = {};
                if (GetModuleBaseNameW(hProcess, modules[i], name, MAX_PATH) &&
                    GetModuleInformation(hProcess, modules[i], &info, sizeof(info))) {
                    loaded.push_back(LoadedModule{ LowerAscii(name), reinterpret_cast<uint64_t>(info.lpBaseOfDll),
                                                   info.SizeOfImage });
                }
            }
            const auto findModule = [&](std::wstring_view name) -> const LoadedModule* {
                for (const auto& module : loaded) {
                    if (module.name == name) return &module;
                }
                return nullptr;
            };
            const auto readTarget = [&](uint64_t address, void* buffer, size_t size) {
                SIZE_T got = 0;
                return ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(address), buffer, size, &got) && got == size;
            };
            const size_t pointerSize = is64Bit ? 8 : 4;
            const TargetPointerReader readPointer = [&](uint64_t address) -> std::optional<uint64_t> {
                uint64_t value = 0;
                if (!readTarget(address, &value, pointerSize)) return std::nullopt;
                return value;
            };

            for (const auto& [moduleName, probedExports] : HOOK_PROBES) {
                const LoadedModule* module = findModule(moduleName);
                if (!module) {
                    out.notEvaluated.push_back(moduleName + L": not loaded");
                    continue;
                }
                const std::wstring path = MappedImagePath(hProcess, reinterpret_cast<const void*>(module->base));
                std::shared_ptr<const ModuleReference> reference;
                if (!path.empty()) {
                    reference = GetModuleReference(path, is64Bit);
                }
                if (!reference) {
                    out.notEvaluated.push_back(std::format(L"{}: mapped file '{}' could not be read", moduleName, path));
                    continue;
                }
                std::vector<uint8_t> header(0x1000);
                std::optional<ImageIdentity> identity;
                if (readTarget(module->base, header.data(), header.size())) {
                    identity = ReadImageIdentity(header);
                }
                if (!identity || *identity != reference->identity) {
                    // The file at the mapped path is not the image this process mapped
                    // (replaced since, or the header was altered): comparing the two would
                    // report every difference between two builds as a hook.
                    out.notEvaluated.push_back(std::format(L"{}: image differs from '{}'", moduleName, path));
                    continue;
                }

                const int64_t delta = static_cast<int64_t>(module->base - reference->preferredBase);
                for (const auto& probe : reference->probes) {
                    const std::wstring function = std::format(L"{}!{}", moduleName, Utils::StringUtils::ToWide(probe.name));
                    const uint64_t windowAddress = module->base + probe.rva - PROLOGUE_LEAD_BYTES;
                    std::array<uint8_t, PROLOGUE_LEAD_BYTES + PROLOGUE_COMPARE_BYTES> memory{};
                    if (!readTarget(windowAddress, memory.data(), memory.size())) {
                        out.notEvaluated.push_back(function + L": unreadable");
                        continue;
                    }
                    std::vector<uint8_t> disk = probe.bytes;
                    if (!ApplyBaseRelocations(disk, probe.rva - static_cast<uint32_t>(PROLOGUE_LEAD_BYTES + PROLOGUE_RELOCATION_MARGIN),
                                              probe.relocations, delta)) {
                        out.notEvaluated.push_back(function + L": relocation type not reproduced");
                        continue;
                    }
                    PrologueWindow window;
                    window.memory = memory;
                    window.disk = std::span<const uint8_t>(disk).subspan(PROLOGUE_RELOCATION_MARGIN,
                                                                         PROLOGUE_LEAD_BYTES + PROLOGUE_COMPARE_BYTES);
                    window.entryOffset = PROLOGUE_LEAD_BYTES;
                    window.windowAddress = windowAddress;
                    const auto verdict = ClassifyPrologue(window, is64Bit, module->base, module->size, readPointer);
                    if (!verdict) {
                        out.notEvaluated.push_back(function + L": not compared");
                        continue;
                    }
                    ++out.exportsCompared;

                    if (verdict->patch != ProloguePatch::Unmodified) {
                        InlineHookFinding finding;
                        finding.function = function;
                        finding.patch = verdict->patch;
                        finding.destinationKnown = verdict->destinationKnown;
                        finding.destination = verdict->destination;
                        finding.details = DescribePatch(*verdict, moduleName);
                        out.findings.push_back(std::move(finding));
                        continue;
                    }

                    // The file's own bytes. If they are a forwarding stub, the slot it jumps
                    // through must still point where the loader bound it.
                    const auto slot = FindStubSlot(std::span<const uint8_t>(memory).subspan(PROLOGUE_LEAD_BYTES),
                                                   is64Bit, module->base + probe.rva);
                    if (!slot) {
                        continue;
                    }
                    const auto import = (*slot >= module->base && *slot - module->base < module->size)
                        ? reference->importSlots.find(static_cast<uint32_t>(*slot - module->base))
                        : reference->importSlots.end();
                    if (import == reference->importSlots.end()) {
                        out.notEvaluated.push_back(function + L": stub slot is not an import entry");
                        continue;
                    }
                    const std::wstring hostName = ResolveStubHost(import->second.importedFrom);
                    const LoadedModule* host = hostName.empty() ? nullptr : findModule(hostName);
                    const auto slotValue = readPointer(*slot);
                    if (!host || !slotValue) {
                        out.notEvaluated.push_back(function + L": stub slot not verified");
                        continue;
                    }
                    const StubSlotState state = ClassifyStubSlot(*slotValue, import->second.fileValue,
                                                                 host->base, host->size);
                    if (state == StubSlotState::NotYetBound) {
                        out.notEvaluated.push_back(function + L": imports not bound yet");
                        continue;
                    }
                    if (state == StubSlotState::Redirected) {
                        InlineHookFinding finding;
                        finding.function = function;
                        finding.slotRedirected = true;
                        finding.destinationKnown = true;
                        finding.destination = *slotValue;
                        finding.details = std::format(L"forwarding stub slot ({}!{}) points to 0x{:X}, outside {}",
                            Utils::StringUtils::ToWide(import->second.importedFrom),
                            Utils::StringUtils::ToWide(import->second.name), *slotValue, hostName);
                        out.findings.push_back(std::move(finding));
                    }
                }
            }
        }
        catch (...) {
            out.notEvaluated.push_back(L"inline-hook check failed");
        }
    }

    // ========================================================================
    // IMPL: IMPORT-SLOT DETECTION (task 421)
    // ========================================================================
    //
    // A SLOT IS JUDGED AGAINST WHAT THE LOADER BINDS IT TO. The check written here first
    // called a slot hooked when it pointed outside the DLL the import names, and nothing
    // called it: kernel32.dll forwards much of its surface to kernelbase.dll and ntdll.dll,
    // so on 72 x64 host processes it convicted 885 main-image slots, all but five holding
    // exactly what the loader binds, and it skipped every API-set import
    // (build\inv418\iat421_live.main.out.txt). Each import of
    // the main image is now resolved the way the loader resolves it - an API-set contract to
    // its host for this importer, then forwarders - against the export tables the process
    // has mapped, and the slot must hold exactly that export. The main image's import table
    // comes from its file, so a slot cannot be hidden by rewriting the names it is looked up
    // by. Export tables are read where the loader read them, in the process: an export table
    // changed in memory (the Chromium sandbox redirects kernel32!GetModuleFileNameW in its
    // children that way) binds every later import through it and is not an import-slot hook.
    // Only the main image is checked: across every module of the same processes, a security
    // product's UI and an OEM tool redirect system DLLs' imports into their own code.

    namespace {
        /// A module's export table as the target's memory holds it
        struct MemoryExportTable {
            uint32_t directoryRva = 0;
            uint32_t directorySize = 0;
            uint32_t ordinalBase = 0;
            std::vector<uint32_t> functions;                         ///< RVA per function index
            std::unordered_map<std::string, uint32_t> indexByName;
            std::vector<uint8_t> directory;                          ///< [directoryRva, +directorySize)

            /// The forwarder string of a function whose RVA lies inside the export directory
            [[nodiscard]] std::optional<std::string> Forwarder(uint32_t index) const {
                const uint32_t rva = functions[index];
                if (rva < directoryRva || rva - directoryRva >= directory.size()) {
                    return std::nullopt;
                }
                const auto* text = reinterpret_cast<const char*>(directory.data() + (rva - directoryRva));
                return std::string(text, strnlen(text, directory.size() - (rva - directoryRva)));
            }
        };

        using TargetReader = std::function<bool(uint64_t address, void* buffer, size_t size)>;

        std::optional<MemoryExportTable> ReadMemoryExportTable(const TargetReader& read, uint64_t base, uint64_t size) {
            std::array<uint8_t, 0x1000> header{};
            if (size < header.size() || !read(base, header.data(), header.size())) {
                return std::nullopt;
            }
            uint32_t ntOffset = 0;
            std::memcpy(&ntOffset, header.data() + 0x3C, sizeof(ntOffset));
            if (header[0] != 'M' || header[1] != 'Z' || ntOffset > header.size() - 0x108 ||
                std::memcmp(header.data() + ntOffset, "PE\0\0", 4) != 0) {
                return std::nullopt;
            }
            const uint8_t* optional = header.data() + ntOffset + 24;
            uint16_t magic = 0;
            std::memcpy(&magic, optional, sizeof(magic));
            if (magic != 0x10B && magic != 0x20B) {
                return std::nullopt;
            }
            uint32_t directoryCount = 0;
            std::memcpy(&directoryCount, optional + (magic == 0x20B ? 108 : 92), sizeof(directoryCount));
            MemoryExportTable table;
            if (directoryCount == 0) {
                return table;   // exports nothing
            }
            std::memcpy(&table.directoryRva, optional + (magic == 0x20B ? 112 : 96), sizeof(uint32_t));
            std::memcpy(&table.directorySize, optional + (magic == 0x20B ? 116 : 100), sizeof(uint32_t));
            if (table.directoryRva == 0 || table.directorySize < 40) {
                return table;
            }
            if (table.directorySize > MAX_EXPORT_DIRECTORY_BYTES || table.directoryRva >= size ||
                size - table.directoryRva < table.directorySize) {
                return std::nullopt;
            }
            table.directory.resize(table.directorySize);
            if (!read(base + table.directoryRva, table.directory.data(), table.directory.size())) {
                return std::nullopt;
            }
            const auto field = [&](size_t offset) {
                uint32_t value = 0;
                std::memcpy(&value, table.directory.data() + offset, sizeof(value));
                return value;
            };
            table.ordinalBase = field(0x10);
            const uint32_t functionCount = field(0x14);
            const uint32_t nameCount = field(0x18);
            if (functionCount > MAX_EXPORTED_FUNCTIONS || nameCount > MAX_EXPORTED_FUNCTIONS) {
                return std::nullopt;
            }
            // The arrays lie inside the export directory in every image linked by MSVC; read
            // them from the target when another linker put them elsewhere
            const auto copy = [&](uint32_t rva, size_t bytes, void* out) {
                if (bytes == 0) return true;
                if (rva >= table.directoryRva && rva - table.directoryRva <= table.directory.size() &&
                    table.directory.size() - (rva - table.directoryRva) >= bytes) {
                    std::memcpy(out, table.directory.data() + (rva - table.directoryRva), bytes);
                    return true;
                }
                return rva < size && size - rva >= bytes && read(base + rva, out, bytes);
            };
            table.functions.resize(functionCount);
            std::vector<uint32_t> names(nameCount);
            std::vector<uint16_t> nameOrdinals(nameCount);
            if (!copy(field(0x1C), sizeof(uint32_t) * functionCount, table.functions.data()) ||
                !copy(field(0x20), sizeof(uint32_t) * nameCount, names.data()) ||
                !copy(field(0x24), sizeof(uint16_t) * nameCount, nameOrdinals.data())) {
                return std::nullopt;
            }
            table.indexByName.reserve(nameCount);
            for (uint32_t i = 0; i < nameCount; ++i) {
                if (nameOrdinals[i] >= functionCount) continue;
                const uint32_t rva = names[i];
                std::string name;
                if (rva >= table.directoryRva && rva - table.directoryRva < table.directory.size()) {
                    const auto* text = reinterpret_cast<const char*>(table.directory.data() + (rva - table.directoryRva));
                    name.assign(text, strnlen(text, std::min(MAX_EXPORT_NAME_BYTES, table.directory.size() - (rva - table.directoryRva))));
                }
                else {
                    std::array<char, MAX_EXPORT_NAME_BYTES> text{};
                    const size_t length = (rva < size) ? static_cast<size_t>(std::min<uint64_t>(text.size() - 1, size - rva)) : 0;
                    if (length == 0 || !read(base + rva, text.data(), length)) continue;
                    name.assign(text.data(), strnlen(text.data(), length));
                }
                table.indexByName.emplace(std::move(name), nameOrdinals[i]);
            }
            return table;
        }

        std::wstring WithTrailingSlash(std::wstring path) {
            if (!path.empty() && path.back() != L'\\') path += L'\\';
            return path;
        }
    }

    ImportSlotState ProcessEvasionDetector::ClassifyImportSlot(
        uint64_t value,
        uint64_t fileValue,
        uint64_t boundTo
    ) noexcept {
        if (value == boundTo) {
            return ImportSlotState::Bound;
        }
        if (value == fileValue) {
            return ImportSlotState::NotYetBound;
        }
        return ImportSlotState::Redirected;
    }

    std::optional<std::wstring> ProcessEvasionDetector::ResolveApiSetHost(
        std::span<const uint8_t> schema,
        std::wstring_view contract,
        std::wstring_view importer
    ) noexcept {
        try {
            std::wstring name = LowerAscii(contract);
            if (name.size() > 4 && name.ends_with(L".dll")) {
                name.resize(name.size() - 4);
            }
            if (!name.starts_with(L"api-") && !name.starts_with(L"ext-")) {
                return std::nullopt;
            }
            // The loader matches a contract without its version suffix: up to the last hyphen
            const size_t hyphen = name.rfind(L'-');
            const std::wstring_view key(name.data(), hyphen);
            const auto read32 = [&](size_t offset) -> std::optional<uint32_t> {
                if (offset > schema.size() || schema.size() - offset < sizeof(uint32_t)) return std::nullopt;
                uint32_t value = 0;
                std::memcpy(&value, schema.data() + offset, sizeof(value));
                return value;
            };
            const auto text = [&](std::optional<uint32_t> offset, std::optional<uint32_t> bytes) -> std::optional<std::wstring> {
                if (!offset || !bytes || *bytes % 2 != 0 || *offset > schema.size() || schema.size() - *offset < *bytes) {
                    return std::nullopt;
                }
                std::wstring value(*bytes / 2, L'\0');
                std::memcpy(value.data(), schema.data() + *offset, *bytes);
                return LowerAscii(value);
            };
            const auto version = read32(0);
            const auto count = read32(12);
            const auto entries = read32(16);
            if (!version || *version != 6 || !count || !entries) {
                return std::wstring();   // not a schema this resolver reads
            }
            const std::wstring importerName = LowerAscii(importer);
            for (uint32_t i = 0; i < *count; ++i) {
                const size_t entry = static_cast<size_t>(*entries) + 24ull * i;
                const auto hashed = text(read32(entry + 4), read32(entry + 12));
                if (!hashed) {
                    return std::wstring();
                }
                if (*hashed != key) continue;
                const auto values = read32(entry + 16);
                const auto valueCount = read32(entry + 20);
                if (!values || !valueCount || *valueCount == 0) {
                    return std::wstring();
                }
                // The first value is the default host; the rest name the importers that get
                // another one
                std::optional<std::wstring> host = text(read32(*values + 12), read32(*values + 16));
                for (uint32_t j = 1; j < *valueCount; ++j) {
                    const size_t value = static_cast<size_t>(*values) + 20ull * j;
                    if (text(read32(value + 4), read32(value + 8)) == importerName) {
                        host = text(read32(value + 12), read32(value + 16));
                        break;
                    }
                }
                return host.value_or(std::wstring());
            }
            return std::wstring();
        }
        catch (...) {
            return std::wstring();
        }
    }

    bool ProcessEvasionDetector::IsApplicationOwnModule(
        std::wstring_view imagePath,
        std::wstring_view modulePath,
        std::span<const std::wstring> importedDllNames,
        std::wstring_view windowsDirectory
    ) noexcept {
        try {
            const std::wstring image = LowerAscii(imagePath);
            const std::wstring module = LowerAscii(modulePath);
            const size_t slash = image.find_last_of(L'\\');
            if (slash == std::wstring::npos) {
                return false;
            }
            const std::wstring directory = image.substr(0, slash + 1);
            if (module.size() <= directory.size() || !module.starts_with(directory) ||
                module.find(L'\\', directory.size()) != std::wstring::npos) {
                return false;   // not in the image's own directory
            }
            const std::wstring windows = WithTrailingSlash(LowerAscii(windowsDirectory));
            if (windows.size() <= 1 || directory.starts_with(windows)) {
                return false;   // every system binary shares its directory with the system DLLs
            }
            const std::wstring fileName = module.substr(directory.size());
            return std::any_of(importedDllNames.begin(), importedDllNames.end(),
                [&](const std::wstring& name) { return LowerAscii(name) == fileName; });
        }
        catch (...) {
            return false;
        }
    }

    std::shared_ptr<const ProcessEvasionDetector::Impl::ImportTable>
    ProcessEvasionDetector::Impl::GetImportTable(const std::wstring& path, bool is64Bit) const noexcept {
        try {
            const std::wstring key = LowerAscii(path) + (is64Bit ? L"|64" : L"|32");
            {
                std::lock_guard lock(m_referenceMutex);
                const auto it = m_importTables.find(key);
                if (it != m_importTables.end()) {
                    return it->second;
                }
            }
            PEParser::PEParser parser;
            PEParser::PEInfo info;
            std::vector<PEParser::ImportInfo> imports;
            if (!parser.ParseFile(path, info, nullptr) || info.is64Bit != is64Bit || !parser.ParseImports(imports, nullptr)) {
                return nullptr;
            }
            auto table = std::make_shared<ImportTable>();
            table->identity = ImageIdentity{ info.machine, info.timeDateStamp, info.sizeOfImage, info.checksum };
            const size_t pointerSize = is64Bit ? 8 : 4;
            for (const auto& dll : imports) {
                if (dll.isDelayLoad) continue;
                const std::string dllName = Utils::StringUtils::ToNarrow(dll.dllName);
                table->dllNames.push_back(LowerAscii(dll.dllName));
                for (const auto& function : dll.functions) {
                    ImportTable::Import entry;
                    entry.dll = dllName;
                    entry.function = function.byOrdinal ? std::string() : function.name;
                    entry.ordinal = function.ordinal;
                    entry.byOrdinal = function.byOrdinal;
                    entry.slotRva = static_cast<uint32_t>(function.iatRva);
                    std::array<uint8_t, 8> raw{};
                    ReadMappedImage(parser, info, entry.slotRva, std::span<uint8_t>(raw.data(), pointerSize));
                    std::memcpy(&entry.fileValue, raw.data(), pointerSize);
                    table->imports.push_back(std::move(entry));
                }
            }
            std::lock_guard lock(m_referenceMutex);
            if (m_importTables.size() >= MAX_IMPORT_TABLES) {
                m_importTables.clear();
            }
            m_importTables.emplace(key, table);
            return table;
        }
        catch (...) {
            return nullptr;
        }
    }

    std::optional<std::wstring> ProcessEvasionDetector::Impl::ApiSetHost(
        const std::wstring& contract,
        const std::wstring& importer
    ) const noexcept {
        try {
            if (!contract.starts_with(L"api-") && !contract.starts_with(L"ext-")) {
                return std::nullopt;
            }
            std::lock_guard lock(m_referenceMutex);
            if (!m_apiSetSchemaLoaded) {
                // The schema the kernel maps into every process, 32-bit ones included
                m_apiSetSchemaLoaded = true;
                wchar_t system[MAX_PATH] = {};
                const UINT length = GetSystemDirectoryW(system, MAX_PATH);
                PEParser::PEParser parser;
                PEParser::PEInfo info;
                if (length != 0 && length < MAX_PATH &&
                    parser.ParseFile(std::wstring(system, length) + L"\\apisetschema.dll", info, nullptr)) {
                    for (const auto& section : info.sections) {
                        if (section.name == ".apiset" && section.rawSize != 0) {
                            m_apiSetSchema.resize(section.rawSize);
                            ReadMappedImage(parser, info, section.virtualAddress, m_apiSetSchema);
                        }
                    }
                }
            }
            const std::wstring key = contract + L"|" + importer;
            if (const auto it = m_apiSetHosts.find(key); it != m_apiSetHosts.end()) {
                return it->second;
            }
            const auto host = ResolveApiSetHost(m_apiSetSchema, contract, importer);
            if (m_apiSetHosts.size() >= MAX_API_SET_RESOLUTIONS) {
                m_apiSetHosts.clear();
            }
            m_apiSetHosts.emplace(key, host);
            return host;
        }
        catch (...) {
            return std::wstring();
        }
    }

    void ProcessEvasionDetector::Impl::DetectIATHooks(
        HANDLE hProcess,
        bool is64Bit,
        ImportSlotScan& out
    ) const noexcept {
        try {
            out = ImportSlotScan{};
            std::vector<HMODULE> modules(MAX_MODULES);
            DWORD needed = 0;
            if (!EnumProcessModulesEx(hProcess, modules.data(), static_cast<DWORD>(modules.size() * sizeof(HMODULE)),
                                      &needed, is64Bit ? LIST_MODULES_64BIT : LIST_MODULES_32BIT)) {
                // A process frozen inside its creation callback has no loader data yet
                out.notEvaluated.push_back(std::format(L"module list unavailable (error {})", GetLastError()));
                return;
            }
            struct LoadedModule {
                std::wstring name;
                uint64_t base = 0;
                uint64_t size = 0;
            };
            std::vector<LoadedModule> loaded;
            const size_t count = std::min<size_t>(needed / sizeof(HMODULE), modules.size());
            for (size_t i = 0; i < count; ++i) {
                wchar_t name[MAX_PATH] = {};
                MODULEINFO info = {};
                if (GetModuleBaseNameW(hProcess, modules[i], name, MAX_PATH) &&
                    GetModuleInformation(hProcess, modules[i], &info, sizeof(info))) {
                    loaded.push_back(LoadedModule{ LowerAscii(name), reinterpret_cast<uint64_t>(info.lpBaseOfDll),
                                                   info.SizeOfImage });
                }
            }
            if (loaded.empty()) {
                out.notEvaluated.push_back(L"module list empty");
                return;
            }
            const TargetReader readTarget = [&](uint64_t address, void* buffer, size_t size) {
                SIZE_T got = 0;
                return ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(address), buffer, size, &got) && got == size;
            };

            // The main image: the loader lists the executable first
            const LoadedModule& image = loaded.front();
            const std::wstring imagePath = MappedImagePath(hProcess, reinterpret_cast<const void*>(image.base));
            const auto table = imagePath.empty() ? nullptr : GetImportTable(imagePath, is64Bit);
            if (!table) {
                out.notEvaluated.push_back(std::format(L"{}: import table of '{}' could not be read", image.name, imagePath));
                return;
            }
            std::vector<uint8_t> header(0x1000);
            const auto identity = readTarget(image.base, header.data(), header.size())
                ? ReadImageIdentity(header) : std::nullopt;
            if (!identity || *identity != table->identity) {
                out.notEvaluated.push_back(std::format(L"{}: image differs from '{}'", image.name, imagePath));
                return;
            }

            std::unordered_map<uint64_t, std::optional<MemoryExportTable>> exportTables;
            const auto exportsOf = [&](const LoadedModule& module) -> const MemoryExportTable* {
                auto it = exportTables.find(module.base);
                if (it == exportTables.end()) {
                    it = exportTables.emplace(module.base, ReadMemoryExportTable(readTarget, module.base, module.size)).first;
                }
                return it->second ? &*it->second : nullptr;
            };
            const uint64_t addressMask = is64Bit ? ~0ULL : 0xFFFFFFFFULL;

            // Where the loader binds an import found in module: its export, forwarders
            // followed, each forwarder's API-set contract resolved for the forwarding module
            const auto bindFrom = [&](const LoadedModule* module, std::string function, uint32_t ordinal,
                                      bool byOrdinal) -> std::optional<uint64_t> {
                for (int hop = 0; hop <= MAX_FORWARDER_HOPS && module != nullptr; ++hop) {
                    const MemoryExportTable* exports = exportsOf(*module);
                    if (!exports) return std::nullopt;
                    std::optional<uint32_t> index;
                    if (byOrdinal) {
                        if (ordinal >= exports->ordinalBase) index = ordinal - exports->ordinalBase;
                    }
                    else if (const auto it = exports->indexByName.find(function); it != exports->indexByName.end()) {
                        index = it->second;
                    }
                    if (!index || *index >= exports->functions.size() || exports->functions[*index] == 0) {
                        return std::nullopt;
                    }
                    const auto forwarder = exports->Forwarder(*index);
                    if (!forwarder) {
                        return (module->base + exports->functions[*index]) & addressMask;
                    }
                    const size_t dot = forwarder->rfind('.');
                    if (dot == std::string::npos || dot == 0 || dot + 1 >= forwarder->size()) {
                        return std::nullopt;
                    }
                    const std::string target = forwarder->substr(dot + 1);
                    byOrdinal = (target.front() == '#');
                    if (byOrdinal) {
                        const auto digits = std::string_view(target).substr(1);
                        uint32_t parsed = 0;
                        if (std::from_chars(digits.data(), digits.data() + digits.size(), parsed).ec != std::errc{}) {
                            return std::nullopt;
                        }
                        ordinal = parsed;
                        function.clear();
                    }
                    else {
                        function = target;
                    }
                    std::wstring next = LowerAscii(Utils::StringUtils::ToWide(forwarder->substr(0, dot)));
                    if (next.find(L'.') == std::wstring::npos) next += L".dll";
                    if (const auto host = ApiSetHost(next, module->name)) {
                        if (host->empty()) return std::nullopt;
                        next = *host;
                    }
                    module = nullptr;
                    for (const auto& candidate : loaded) {
                        if (candidate.name == next) {
                            module = &candidate;
                            break;
                        }
                    }
                }
                return std::nullopt;
            };

            const size_t pointerSize = is64Bit ? 8 : 4;
            std::wstring windows(MAX_PATH, L'\0');
            const UINT windowsLength = GetSystemWindowsDirectoryW(windows.data(), MAX_PATH);
            windows.resize(windowsLength < MAX_PATH ? windowsLength : 0);
            uint32_t notBound = 0;
            uint32_t unresolved = 0;
            std::wstring firstUnresolved;
            for (const auto& import : table->imports) {
                std::wstring dll = LowerAscii(Utils::StringUtils::ToWide(import.dll));
                if (dll.find(L'.') == std::wstring::npos) dll += L".dll";
                if (const auto host = ApiSetHost(dll, image.name)) {
                    dll = host->empty() ? std::wstring() : *host;
                }
                uint64_t value = 0;
                if (!readTarget(image.base + import.slotRva, &value, pointerSize)) {
                    ++unresolved;
                    continue;
                }
                // A module name can be mapped twice (side-by-side comctl32.dll); the slot is
                // bound when it holds the export of either
                std::optional<uint64_t> boundTo;
                for (const auto& candidate : loaded) {
                    if (dll.empty() || candidate.name != dll) continue;
                    const auto bound = bindFrom(&candidate, import.function, import.ordinal, import.byOrdinal);
                    if (bound && (!boundTo || *bound == value)) boundTo = bound;
                }
                const std::wstring name = Utils::StringUtils::ToWide(import.dll) + L"!" + (import.byOrdinal
                    ? std::format(L"#{}", import.ordinal) : Utils::StringUtils::ToWide(import.function));
                if (!boundTo) {
                    if (value == import.fileValue) {
                        ++notBound;
                    }
                    else {
                        if (unresolved++ == 0) firstUnresolved = name;
                    }
                    continue;
                }
                const ImportSlotState state = ClassifyImportSlot(value, import.fileValue, *boundTo);
                if (state == ImportSlotState::NotYetBound) {
                    ++notBound;
                    continue;
                }
                ++out.slotsCompared;
                if (state == ImportSlotState::Bound) {
                    continue;
                }
                ImportSlotFinding finding;
                finding.import = name;
                finding.value = value;
                finding.expected = *boundTo;
                for (const auto& module : loaded) {
                    if (value >= module.base && value - module.base < module.size) {
                        finding.destinationModule = module.name;
                        finding.intoOwnModule = IsApplicationOwnModule(imagePath,
                            MappedImagePath(hProcess, reinterpret_cast<const void*>(module.base)),
                            table->dllNames, windows);
                        break;
                    }
                }
                out.findings.push_back(std::move(finding));
            }
            if (notBound != 0) {
                out.notEvaluated.push_back(std::format(L"{}: {} import slots not bound yet", image.name, notBound));
            }
            if (unresolved != 0) {
                out.notEvaluated.push_back(std::format(L"{}: {} imports not resolved, first {}", image.name, unresolved,
                    firstUnresolved.empty() ? std::wstring(L"an unreadable slot") : firstUnresolved));
            }
        }
        catch (...) {
            out.notEvaluated.push_back(L"import-slot check failed");
        }
    }

    // ========================================================================
    // IMPL: ANTI-DEBUG DETECTION USING PHANTOMDISASSEMBLER
    // ========================================================================

    bool ProcessEvasionDetector::Impl::DetectAntiDebugInstructions(
        HANDLE hProcess,
        const std::wstring& modulePath,
        std::vector<std::wstring>& techniques
    ) const noexcept {
        try {
            techniques.clear();

            if (!m_disasmInitialized) {
                return false;
            }

            // Parse PE to find code sections
            PEParser::PEParser parser;
            PEParser::PEInfo peInfo;

            if (!parser.ParseFile(modulePath, peInfo, nullptr)) {
                return false;
            }

            // Get module base in target process — must match modulePath, not just hModules[0]
            constexpr DWORD MAX_ENUM_MODS = 256;
            HMODULE hModules[MAX_ENUM_MODS] = {};
            DWORD cbNeeded = 0;

            if (!EnumProcessModulesEx(hProcess, hModules, sizeof(hModules), &cbNeeded, LIST_MODULES_ALL) || cbNeeded == 0) {
                return false;
            }

            HMODULE hTargetModule = nullptr;
            const DWORD moduleCount = static_cast<DWORD>(std::min<size_t>(cbNeeded / sizeof(HMODULE), MAX_ENUM_MODS));
            for (DWORD i = 0; i < moduleCount; ++i) {
                wchar_t modPath[MAX_PATH] = {};
                if (GetModuleFileNameExW(hProcess, hModules[i], modPath, MAX_PATH)) {
                    if (_wcsicmp(modPath, modulePath.c_str()) == 0) {
                        hTargetModule = hModules[i];
                        break;
                    }
                }
            }
            if (!hTargetModule) {
                return false;
            }

            // Scan code sections for anti-debug instructions
            for (const auto& section : peInfo.sections) {
                if (!section.hasCode) continue;

                size_t scanSize = std::min(section.rawSize, static_cast<uint32_t>(1024 * 1024)); // Max 1MB
                std::vector<uint8_t> codeBuffer(scanSize);
                SIZE_T bytesRead = 0;

                void* sectionAddress = reinterpret_cast<void*>(
                    reinterpret_cast<uintptr_t>(hTargetModule) + section.virtualAddress);

                if (!ReadProcessMemory(hProcess, sectionAddress, codeBuffer.data(), scanSize, &bytesRead)) {
                    continue;
                }

                // Use PhantomDisassembler to scan for suspicious instructions
                Phantom::Disasm::Decoder& decoder = peInfo.is64Bit ?
                    const_cast<Phantom::Disasm::Decoder&>(m_decoder64) :
                    const_cast<Phantom::Disasm::Decoder&>(m_decoder32);

                Phantom::Disasm::DecodedInstruction instruction;
                Phantom::Disasm::DecodedOperand operands[Phantom::Disasm::MAX_OPERANDS];
                size_t offset = 0;
                size_t instructionCount = 0;
                constexpr size_t MAX_INSTRUCTIONS = 100000;

                uint32_t rdtscCount = 0;
                uint32_t int2dCount = 0;
                uint32_t int3Count = 0;

                while (offset < bytesRead && instructionCount < MAX_INSTRUCTIONS) {
                    if (!Phantom::Disasm::IsSuccess(decoder.DecodeFull(
                        codeBuffer.data() + offset, bytesRead - offset,
                        instruction, operands))) {
                        ++offset;
                        continue;
                    }

                    switch (instruction.mnemonic) {
                    case Phantom::Disasm::Mnemonic::RDTSC:
                    case Phantom::Disasm::Mnemonic::RDTSCP:
                        ++rdtscCount;
                        break;

                    case Phantom::Disasm::Mnemonic::INT3:
                        ++int3Count;
                        break;

                    case Phantom::Disasm::Mnemonic::INT:
                        if (instruction.operand_count > 0 &&
                            operands[0].type == Phantom::Disasm::OperandType::IMMEDIATE) {
                            if (operands[0].imm.value.u == 0x2D) {
                                ++int2dCount;
                            }
                        }
                        break;

                    default:
                        break;
                    }

                    offset += instruction.length;
                    ++instructionCount;
                }

                // Report findings - CRITICAL FIX (Issue #6): Raised thresholds to reduce false positives
                // RDTSC is commonly used by: browsers (performance.now), games, profilers, databases
                // Only flag when count is extremely high AND combined with other indicators
                constexpr uint32_t RDTSC_WARNING_THRESHOLD = 50;   // Informational
                constexpr uint32_t RDTSC_SUSPICIOUS_THRESHOLD = 200; // Suspicious when combined
                
                if (rdtscCount > RDTSC_SUSPICIOUS_THRESHOLD && (int2dCount > 0 || int3Count > 5)) {
                    // High RDTSC WITH other anti-debug indicators = suspicious
                    techniques.push_back(std::format(L"RDTSC/RDTSCP with anti-debug: {} occurrences + {} INT2D + {} INT3",
                        rdtscCount, int2dCount, int3Count));
                }
                else if (rdtscCount > RDTSC_WARNING_THRESHOLD && rdtscCount <= RDTSC_SUSPICIOUS_THRESHOLD) {
                    // Moderate RDTSC count - only log, don't flag as technique
                    SS_LOG_DEBUG(LOG_CATEGORY, L"Process has %u RDTSC instructions (below suspicious threshold)", rdtscCount);
                }
                
                // INT 2D is always suspicious - used almost exclusively for anti-debugging
                if (int2dCount > 0) {
                    techniques.push_back(std::format(L"INT 2D instructions detected: {} occurrences (debugger detection)",
                        int2dCount));
                }
                
                // INT3 threshold raised - debuggers and instrumentation use many breakpoints
                constexpr uint32_t INT3_THRESHOLD = 50;
                if (int3Count > INT3_THRESHOLD) {
                    techniques.push_back(std::format(L"Excessive INT3 instructions: {} occurrences (possible anti-debug or obfuscation)",
                        int3Count));
                }
            }

            return !techniques.empty();
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::HasAntiDebugAPIs(
        const std::wstring& modulePath,
        std::vector<std::wstring>& apis
    ) const noexcept {
        try {
            apis.clear();

            PEParser::PEParser parser;
            PEParser::PEInfo peInfo;

            if (!parser.ParseFile(modulePath, peInfo, nullptr)) {
                return false;
            }

            std::vector<PEParser::ImportInfo> imports;
            if (!parser.ParseImports(imports, nullptr)) {
                return false;
            }

            for (const auto& dll : imports) {
                for (const auto& func : dll.functions) {
                    for (const auto& antiDbgApi : ANTI_DEBUG_APIS) {
                        if (func.name == antiDbgApi) {
                            apis.push_back(std::format(L"{}!{}",
                                dll.dllName,
                                Utils::StringUtils::ToWide(func.name)));
                        }
                    }
                }
            }

            return !apis.empty();
        }
        catch (...) {
            return false;
        }
    }

    // ========================================================================
    // TLS CALLBACK ANALYSIS (task 418)
    // ========================================================================
    //
    // A TLS CALLBACK IS NOT EVIDENCE BY BEING THERE. The rule here convicted every image
    // with a non-empty callback array: 122 of 1,851 benign corpus files, msedgewebview2.exe
    // with six among them, and the MSVC CRT registers callbacks for thread_local variables.
    // What the check names is anti-debug code run from a callback, before the entry point,
    // so the callback code is now decoded from the file and only that code convicts
    // (FindTlsCallbackAntiDebug). Reading the file works for a process frozen at creation,
    // as the presence test did.
    //
    // A trap is anti-debug only when an exception handler resumes after it. INT3 or UD2
    // directly after a CALL is how MSVC marks a call that does not return (__fastfail,
    // noreturn functions); counting traps before the first RET instead convicted 36 benign
    // corpus files (build\inv418\report.md, 4.4).

    namespace {
        constexpr size_t TLS_CALLBACKS_EXAMINED = 8;
        constexpr uint32_t TLS_BODY_BYTES = 512;
        constexpr uint32_t TLS_CALLEE_BYTES = 256;
        constexpr size_t TLS_WALK_INSTRUCTIONS = 600;
        constexpr size_t PEB_FIELD_WINDOW = 6;      ///< Instructions from the PEB load to the field read
        constexpr uint32_t MAX_SCOPE_RECORDS = 64;
        constexpr int MAX_UNWIND_CHAIN = 8;

        /// Imports whose use in a TLS callback asks whether a debugger is present
        const std::unordered_set<std::string> DEBUGGER_QUERY_APIS = {
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess", "ZwQueryInformationProcess",
            "NtSetInformationThread", "ZwSetInformationThread",
            "NtQueryObject", "ZwQueryObject",
            "NtQuerySystemInformation", "ZwQuerySystemInformation",
            "DbgUiRemoteBreakin", "DebugActiveProcess",
        };

        /// The section's file bytes at an RVA, stopping at its raw end (headers when the RVA
        /// precedes every section); returns the count copied
        size_t ReadFileBytes(const PEParser::PEParser& parser, const PEParser::PEInfo& info,
                             uint32_t rva, uint8_t* out, size_t size) noexcept {
            const auto* reader = parser.GetReader();
            if (!reader || size == 0) {
                return 0;
            }
            for (const auto& section : info.sections) {
                const uint64_t extent = std::max(section.virtualSize, section.rawSize);
                if (rva >= section.virtualAddress && rva - section.virtualAddress < extent) {
                    const uint64_t offset = rva - section.virtualAddress;
                    if (offset >= section.rawSize) {
                        return 0;
                    }
                    const size_t count = static_cast<size_t>(std::min<uint64_t>(size, section.rawSize - offset));
                    return reader->ReadBytes(static_cast<size_t>(section.rawAddress + offset), out, count) ? count : 0;
                }
            }
            if (rva < info.sizeOfHeaders) {
                const size_t count = std::min<size_t>(size, info.sizeOfHeaders - rva);
                return reader->ReadBytes(rva, out, count) ? count : 0;
            }
            return 0;
        }

        /// 0..15 for rax..r15 in any width, -1 for anything else
        int RegisterFamily(Phantom::Disasm::Register reg) noexcept {
            using R = Phantom::Disasm::Register;
            const auto v = static_cast<int>(reg);
            const auto in = [v](R first, R last) {
                return v >= static_cast<int>(first) && v <= static_cast<int>(last);
            };
            if (in(R::RAX, R::R15)) return v - static_cast<int>(R::RAX);
            if (in(R::EAX, R::R15D)) return v - static_cast<int>(R::EAX);
            if (in(R::AX, R::R15W)) return v - static_cast<int>(R::AX);
            if (in(R::AL, R::BL)) return v - static_cast<int>(R::AL);
            if (in(R::AH, R::BH)) return v - static_cast<int>(R::AH);
            if (in(R::SPL, R::DIL)) return 4 + (v - static_cast<int>(R::SPL));
            if (in(R::R8B, R::R15B)) return 8 + (v - static_cast<int>(R::R8B));
            return -1;
        }

        bool IsConditionalBranch(Phantom::Disasm::Mnemonic mnemonic) noexcept {
            using M = Phantom::Disasm::Mnemonic;
            switch (mnemonic) {
            case M::JZ: case M::JNZ: case M::JO: case M::JNO: case M::JP: case M::JNP:
            case M::JS: case M::JNS: case M::JB: case M::JBE: case M::JL: case M::JLE:
            case M::JNB: case M::JNBE: case M::JNL: case M::JNLE:
            case M::JCXZ: case M::JECXZ: case M::JRCXZ:
            case M::LOOP: case M::LOOPE: case M::LOOPNE:
                return true;
            default:
                return false;
            }
        }

        struct WalkedInstruction {
            uint32_t rva = 0;
            Phantom::Disasm::Mnemonic mnemonic = Phantom::Disasm::Mnemonic::UNKNOWN;
            uint8_t length = 0;
            Phantom::Disasm::Register segment = Phantom::Disasm::Register::NONE;
            bool hasImmediate = false;      ///< ops[0] is an immediate (INT n)
            int64_t immediate = 0;
            bool relative = false;          ///< ops[0] is a relative branch target
            int64_t displacement = 0;
            int firstRegister = -1;         ///< family of ops[0] when it is a register
            RawAccess raw;
        };

        /// Bounded recursive-descent walk of one function: branches inside [start, start +
        /// limit) are followed, a path ends at RET, an unconditional jump, INT3 or UD2, and
        /// INT3 or UD2 straight after a CALL ends it without being recorded.
        std::vector<WalkedInstruction> WalkFunction(const ImageCodeView& image, uint32_t start, uint32_t limit) {
            using M = Phantom::Disasm::Mnemonic;
            using OT = Phantom::Disasm::OperandType;
            std::vector<WalkedInstruction> walked;
            Phantom::Disasm::Decoder decoder;
            if (decoder.Init(image.is64Bit ? Phantom::Disasm::MachineMode::Long64
                                           : Phantom::Disasm::MachineMode::Legacy32) != Phantom::Disasm::Status::Success) {
                return walked;
            }
            const uint64_t end = static_cast<uint64_t>(start) + limit;
            std::unordered_set<uint32_t> seen;
            std::vector<std::pair<uint32_t, bool>> work{ { start, false } };
            while (!work.empty() && walked.size() < TLS_WALK_INSTRUCTIONS) {
                auto [rva, afterCall] = work.back();
                work.pop_back();
                if (seen.count(rva) != 0 || rva < start || rva >= end) {
                    continue;
                }
                while (walked.size() < TLS_WALK_INSTRUCTIONS && seen.count(rva) == 0 && rva < end) {
                    uint8_t bytes[Phantom::Disasm::MAX_INSTRUCTION_LENGTH] = {};
                    const size_t available = image.read(rva, bytes, sizeof(bytes));
                    Phantom::Disasm::DecodedInstruction ins;
                    Phantom::Disasm::DecodedOperand ops[Phantom::Disasm::MAX_OPERANDS];
                    if (available == 0 ||
                        !Phantom::Disasm::IsSuccess(decoder.DecodeFull(bytes, available, ins, ops))) {
                        break;
                    }
                    seen.insert(rva);
                    const M mnemonic = ins.mnemonic;
                    if ((mnemonic == M::INT3 || mnemonic == M::UD2) && afterCall) {
                        break;   // the compiler's no-return marker: unreachable
                    }
                    WalkedInstruction step;
                    step.rva = rva;
                    step.mnemonic = mnemonic;
                    step.length = ins.length;
                    step.segment = ins.segment_override;
                    step.raw = ReadRawAccess(bytes, available, ins, image.is64Bit);
                    if (ins.operand_count > 0) {
                        if (ops[0].type == OT::IMMEDIATE) {
                            step.hasImmediate = true;
                            step.immediate = ops[0].imm.value.s;
                        }
                        else if (ops[0].type == OT::RELATIVE_OFFSET) {
                            step.relative = true;
                            step.displacement = ops[0].imm.value.s;
                        }
                        else if (ops[0].type == OT::REGISTER) {
                            step.firstRegister = RegisterFamily(ops[0].reg.value);
                        }
                    }
                    walked.push_back(step);
                    afterCall = (mnemonic == M::CALL);

                    const int64_t next = static_cast<int64_t>(rva) + ins.length;
                    const int64_t target = next + step.displacement;
                    const bool targetValid = step.relative && target >= 0 && target <= UINT32_MAX;
                    if (mnemonic == M::RET || mnemonic == M::RETF || mnemonic == M::INT3 || mnemonic == M::UD2) {
                        break;
                    }
                    if (mnemonic == M::JMP) {
                        if (targetValid) {
                            work.emplace_back(static_cast<uint32_t>(target), false);
                        }
                        break;
                    }
                    if (IsConditionalBranch(mnemonic) && targetValid) {
                        work.emplace_back(static_cast<uint32_t>(target), false);
                    }
                    if (next > UINT32_MAX) {
                        break;
                    }
                    rva = static_cast<uint32_t>(next);
                }
            }
            return walked;
        }

        /// x64: is rva inside an __except scope (C_SCOPE_TABLE record with a JumpTarget) of the
        /// function whose RUNTIME_FUNCTION covers it? Chained unwind entries are followed.
        bool SehExceptCovers(const ImageCodeView& image, uint32_t rva) {
            const auto read32 = [&](uint64_t at, uint32_t& value) {
                if (at > UINT32_MAX) return false;
                uint8_t raw[4] = {};
                if (image.read(static_cast<uint32_t>(at), raw, sizeof(raw)) != sizeof(raw)) return false;
                std::memcpy(&value, raw, sizeof(value));
                return true;
            };
            constexpr uint32_t entrySize = 12;
            if (image.exceptionDirectoryRva == 0 || image.exceptionDirectorySize < entrySize) {
                return false;
            }
            const uint32_t count = image.exceptionDirectorySize / entrySize;
            uint32_t begin = 0, endRva = 0, unwind = 0;
            bool found = false;
            int64_t lo = 0, hi = static_cast<int64_t>(count) - 1;
            while (lo <= hi) {
                const int64_t mid = (lo + hi) / 2;
                const uint64_t at = image.exceptionDirectoryRva + static_cast<uint64_t>(mid) * entrySize;
                if (!read32(at, begin) || !read32(at + 4, endRva) || !read32(at + 8, unwind)) return false;
                if (rva < begin) hi = mid - 1;
                else if (rva >= endRva) lo = mid + 1;
                else { found = true; break; }
            }
            if (!found) {
                return false;
            }
            for (int link = 0; link < MAX_UNWIND_CHAIN; ++link) {
                const uint32_t info = unwind & ~1u;
                uint8_t header[4] = {};
                if (image.read(info, header, sizeof(header)) != sizeof(header)) return false;
                const uint8_t flags = static_cast<uint8_t>(header[0] >> 3);
                const uint32_t codes = header[2];
                const uint64_t tail = static_cast<uint64_t>(info) + 4 + 2ULL * (codes + (codes & 1));
                if ((flags & 0x4) != 0) {   // UNW_FLAG_CHAININFO: the parent's RUNTIME_FUNCTION follows
                    if (!read32(tail, begin) || !read32(tail + 4, endRva) || !read32(tail + 8, unwind)) return false;
                    continue;
                }
                if ((flags & 0x3) == 0) {   // neither UNW_FLAG_EHANDLER nor UNW_FLAG_UHANDLER
                    return false;
                }
                uint32_t records = 0;
                if (!read32(tail + 4, records) || records == 0 || records > MAX_SCOPE_RECORDS) return false;
                for (uint32_t i = 0; i < records; ++i) {
                    uint32_t scopeBegin = 0, scopeEnd = 0, handler = 0, jumpTarget = 0;
                    const uint64_t record = tail + 8 + 16ULL * i;
                    if (!read32(record, scopeBegin) || !read32(record + 4, scopeEnd) ||
                        !read32(record + 8, handler) || !read32(record + 12, jumpTarget)) return false;
                    if (scopeBegin <= rva && rva < scopeEnd && jumpTarget != 0) {
                        return true;   // __except; a __finally record has no JumpTarget
                    }
                }
                return false;
            }
            return false;
        }

        /// The import a call, jump or load goes through, when its operand is an IAT slot
        const std::string* ImportUsed(const ImageCodeView& image, const WalkedInstruction& step) {
            if (!step.raw.memory) return nullptr;
            uint64_t slot = 0;
            if (image.is64Bit && step.raw.ripRelative) {
                slot = static_cast<uint64_t>(step.rva) + step.length + static_cast<uint64_t>(step.raw.displacement);
            }
            else if (!image.is64Bit && step.raw.absolute && !step.raw.hasIndex) {
                slot = (static_cast<uint64_t>(step.raw.displacement) & 0xFFFFFFFFULL) - (image.imageBase & 0xFFFFFFFFULL);
            }
            else {
                return nullptr;
            }
            if (slot > UINT32_MAX) return nullptr;
            const auto it = image.importSlots.find(static_cast<uint32_t>(slot));
            return it == image.importSlots.end() ? nullptr : &it->second;
        }

        /// x86: `mov fs:[0], reg` - an SEH frame installed by hand
        bool StoresToFsZero(const WalkedInstruction& step) noexcept {
            if (step.mnemonic != Phantom::Disasm::Mnemonic::MOV || !step.raw.memory ||
                step.segment != Phantom::Disasm::Register::FS || !step.raw.absolute ||
                step.raw.hasIndex || step.raw.displacement != 0 || step.raw.opcodeMap != 0) {
                return false;
            }
            const uint8_t op = step.raw.opcode;
            return op == 0x88 || op == 0x89 || op == 0xC6 || op == 0xC7 || op == 0xA2 || op == 0xA3;
        }

        void FindAntiDebugIn(const ImageCodeView& image, const std::vector<WalkedInstruction>& walked,
                             std::wstring_view where, std::vector<std::wstring>& evidence) {
            using M = Phantom::Disasm::Mnemonic;
            using R = Phantom::Disasm::Register;
            const bool x64 = image.is64Bit;
            const bool sehFrame = !x64 && std::any_of(walked.begin(), walked.end(), StoresToFsZero);
            std::unordered_map<int, size_t> pebRegisters;   // register family -> index of the PEB load
            for (size_t k = 0; k < walked.size(); ++k) {
                const WalkedInstruction& step = walked[k];
                const M m = step.mnemonic;
                const bool interrupt = (m == M::INT && step.hasImmediate);
                if (m == M::INT1 || (interrupt && (step.immediate == 0x2D || step.immediate == 0x01))) {
                    evidence.push_back(std::format(L"{}: {} at RVA 0x{:X}", where,
                        (interrupt && step.immediate == 0x2D) ? L"INT 2D" : L"ICEBP", step.rva));
                }
                else if (m == M::INT3 || m == M::UD2 || (interrupt && step.immediate == 0x03)) {
                    if (x64 && SehExceptCovers(image, step.rva)) {
                        evidence.push_back(std::format(L"{}: trap inside an __except scope at RVA 0x{:X}", where, step.rva));
                    }
                    else if (!x64 && sehFrame) {
                        evidence.push_back(std::format(L"{}: trap after an fs:[0] handler install at RVA 0x{:X}", where, step.rva));
                    }
                }
                if (m == M::CALL || m == M::JMP || m == M::MOV) {
                    const std::string* name = ImportUsed(image, step);
                    if (name && DEBUGGER_QUERY_APIS.count(*name) != 0) {
                        evidence.push_back(std::format(L"{}: uses the import slot of {} at RVA 0x{:X}", where,
                            Utils::StringUtils::ToWide(*name), step.rva));
                    }
                }
                if (!step.raw.memory || step.mnemonic == M::LEA) {
                    continue;
                }
                const bool noBase = step.raw.baseRegister < 0 && !step.raw.ripRelative;
                const bool pebLoad = noBase &&
                    ((x64 && step.segment == R::GS && step.raw.displacement == 0x60) ||
                     (!x64 && step.segment == R::FS && step.raw.displacement == 0x30));
                if (pebLoad) {
                    const bool moffsLoad = step.raw.opcodeMap == 0 && (step.raw.opcode == 0xA0 || step.raw.opcode == 0xA1);
                    const int destination = moffsLoad ? 0 : step.firstRegister;
                    if (destination >= 0) {
                        pebRegisters[destination] = k;
                    }
                }
                else if (step.raw.baseRegister >= 0) {
                    const auto loaded = pebRegisters.find(step.raw.baseRegister);
                    const int64_t ntGlobalFlag = x64 ? 0xBC : 0x68;
                    if (loaded != pebRegisters.end() && k - loaded->second <= PEB_FIELD_WINDOW &&
                        (step.raw.displacement == 2 || step.raw.displacement == ntGlobalFlag)) {
                        evidence.push_back(std::format(L"{}: reads PEB+0x{:X} ({}) at RVA 0x{:X}", where,
                            step.raw.displacement, step.raw.displacement == 2 ? L"BeingDebugged" : L"NtGlobalFlag", step.rva));
                    }
                }
            }
        }
    }

    std::vector<std::wstring> ProcessEvasionDetector::FindTlsCallbackAntiDebug(
        const ImageCodeView& image,
        std::span<const uint64_t> callbackAddresses
    ) noexcept {
        std::vector<std::wstring> evidence;
        try {
            if (!image.read) {
                return evidence;
            }
            const size_t count = std::min(callbackAddresses.size(), TLS_CALLBACKS_EXAMINED);
            for (size_t i = 0; i < count; ++i) {
                const uint64_t address = callbackAddresses[i];
                if (address < image.imageBase || address - image.imageBase >= image.sizeOfImage) {
                    continue;
                }
                const auto rva = static_cast<uint32_t>(address - image.imageBase);
                const std::wstring where = std::format(L"TLS callback 0x{:X}", address);
                const auto body = WalkFunction(image, rva, TLS_BODY_BYTES);
                FindAntiDebugIn(image, body, where, evidence);
                for (const auto& step : body) {   // one level of direct callees
                    if (step.mnemonic != Phantom::Disasm::Mnemonic::CALL || !step.relative) {
                        continue;
                    }
                    const int64_t callee = static_cast<int64_t>(step.rva) + step.length + step.displacement;
                    if (callee > 0 && callee < static_cast<int64_t>(image.sizeOfImage)) {
                        FindAntiDebugIn(image, WalkFunction(image, static_cast<uint32_t>(callee), TLS_CALLEE_BYTES),
                            std::format(L"{} (callee RVA 0x{:X})", where, callee), evidence);
                    }
                }
            }
        }
        catch (...) {
            // Partial evidence is still evidence; an exception only ends the walk early
        }
        return evidence;
    }

    std::optional<size_t> ProcessEvasionDetector::FindTlsCallbackAntiDebugInFile(
        const std::wstring& path,
        std::vector<std::wstring>& evidence
    ) noexcept {
        try {
            evidence.clear();
            PEParser::PEParser parser;
            PEParser::PEInfo info;
            if (!parser.ParseFile(path, info, nullptr)) {
                return std::nullopt;
            }
            PEParser::TLSInfo tls;
            if (!parser.ParseTLS(tls, nullptr)) {
                return std::nullopt;
            }
            if (tls.callbacks.empty()) {
                return size_t{ 0 };
            }

            ImageCodeView view;
            view.is64Bit = info.is64Bit;
            view.imageBase = info.imageBase;
            view.sizeOfImage = info.sizeOfImage;
            const auto& exceptions = info.dataDirectories[PEParser::DataDirectory::EXCEPTION];
            if (exceptions.present) {
                view.exceptionDirectoryRva = exceptions.rva;
                view.exceptionDirectorySize = exceptions.size;
            }
            std::vector<PEParser::ImportInfo> imports;
            if (parser.ParseImports(imports, nullptr)) {
                for (const auto& dll : imports) {
                    for (const auto& function : dll.functions) {
                        if (!function.byOrdinal && !function.name.empty()) {
                            view.importSlots[static_cast<uint32_t>(function.iatRva)] = function.name;
                        }
                    }
                }
            }
            std::vector<PEParser::DelayImportInfo> delayImports;
            if (parser.ParseDelayImports(delayImports, nullptr)) {
                const uint32_t pointerSize = info.is64Bit ? 8 : 4;
                for (const auto& dll : delayImports) {
                    for (size_t i = 0; i < dll.functions.size(); ++i) {
                        if (!dll.functions[i].byOrdinal && !dll.functions[i].name.empty()) {
                            view.importSlots[dll.iatRva + static_cast<uint32_t>(i) * pointerSize] = dll.functions[i].name;
                        }
                    }
                }
            }
            view.read = [&parser, &info](uint32_t rva, uint8_t* out, size_t size) {
                return ReadFileBytes(parser, info, rva, out, size);
            };
            evidence = FindTlsCallbackAntiDebug(view, tls.callbacks);
            return tls.callbacks.size();
        }
        catch (...) {
            return std::nullopt;
        }
    }

    bool ProcessEvasionDetector::IsRuntimePrivilegeEnablement(
        const std::optional<PrivilegeSample>& earlier,
        const PrivilegeSample& now
    ) noexcept {
        const auto enabled = [](const PrivilegeSample& sample) {
            return sample.present && (sample.attributes & SE_PRIVILEGE_ENABLED) != 0;
        };
        return earlier.has_value() && !enabled(*earlier) && enabled(now);
    }

    // ========================================================================
    // IMPL: IMPORT ANALYSIS
    // ========================================================================

    bool ProcessEvasionDetector::Impl::AnalyzeSuspiciousImports(
        const std::wstring& modulePath,
        std::vector<std::wstring>& suspiciousImports
    ) const noexcept {
        try {
            suspiciousImports.clear();

            PEParser::PEParser parser;
            PEParser::PEInfo peInfo;

            if (!parser.ParseFile(modulePath, peInfo, nullptr)) {
                return false;
            }

            std::vector<PEParser::ImportInfo> imports;
            if (!parser.ParseImports(imports, nullptr)) {
                return false;
            }

            uint32_t injectionApiCount = 0;
            uint32_t antiDebugApiCount = 0;
            uint32_t privilegeApiCount = 0;

            for (const auto& dll : imports) {
                for (const auto& func : dll.functions) {
                    // Check injection APIs
                    for (const auto& injApi : INJECTION_APIS) {
                        if (func.name == injApi) {
                            suspiciousImports.push_back(std::format(L"[INJECTION] {}!{}",
                                dll.dllName, Utils::StringUtils::ToWide(func.name)));
                            ++injectionApiCount;
                        }
                    }

                    // Check anti-debug APIs
                    for (const auto& antiApi : ANTI_DEBUG_APIS) {
                        if (func.name == antiApi) {
                            suspiciousImports.push_back(std::format(L"[ANTI-DEBUG] {}!{}",
                                dll.dllName, Utils::StringUtils::ToWide(func.name)));
                            ++antiDebugApiCount;
                        }
                    }

                    // Check privilege APIs
                    for (const auto& privApi : PRIVILEGE_APIS) {
                        if (func.name == privApi) {
                            suspiciousImports.push_back(std::format(L"[PRIVILEGE] {}!{}",
                                dll.dllName, Utils::StringUtils::ToWide(func.name)));
                            ++privilegeApiCount;
                        }
                    }
                }
            }

            // High counts indicate potential malware
            if (injectionApiCount >= 3) {
                suspiciousImports.insert(suspiciousImports.begin(),
                    std::format(L"[WARNING] {} injection-related APIs detected", injectionApiCount));
            }
            if (antiDebugApiCount >= 2) {
                suspiciousImports.insert(suspiciousImports.begin(),
                    std::format(L"[WARNING] {} anti-debug APIs detected", antiDebugApiCount));
            }

            return !suspiciousImports.empty();
        }
        catch (...) {
            return false;
        }
    }

    // ========================================================================
    // IMPL: MASQUERADING DETECTION HELPERS
    // ========================================================================

    bool ProcessEvasionDetector::Impl::IsPathAnomaly(
        std::wstring_view processName,
        std::wstring_view actualPath
    ) const noexcept {
        try {
            std::wstring lowerName(processName);
            std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);

            std::wstring lowerPath(actualPath);
            std::transform(lowerPath.begin(), lowerPath.end(), lowerPath.begin(), ::towlower);

            // Check against known legitimate paths
            auto it = m_legitimateProcessPaths.find(lowerName);
            if (it != m_legitimateProcessPaths.end()) {
                std::wstring expectedPath = it->second;
                std::transform(expectedPath.begin(), expectedPath.end(), expectedPath.begin(), ::towlower);

                if (lowerPath != expectedPath) {
                    return true; // Path anomaly detected
                }
            }

            return false;
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::IsParentSpoofed(
        std::wstring_view processName,
        std::wstring_view actualParent
    ) const noexcept {
        try {
            std::wstring lowerName(processName);
            std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);

            std::wstring lowerParent(actualParent);
            std::transform(lowerParent.begin(), lowerParent.end(), lowerParent.begin(), ::towlower);

            // Check against expected parents
            auto it = m_expectedParents.find(lowerName);
            if (it != m_expectedParents.end()) {
                const auto& expectedParents = it->second;
                bool found = false;
                for (const auto& expected : expectedParents) {
                    std::wstring lowerExpected = expected;
                    std::transform(lowerExpected.begin(), lowerExpected.end(), lowerExpected.begin(), ::towlower);
                    if (lowerParent == lowerExpected) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    return true; // Parent spoofing detected
                }
            }

            return false;
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::IsSignatureValid(const std::wstring& filePath) const noexcept {
        try {
            if (filePath.empty()) return false;

            WINTRUST_FILE_INFO fileInfo = {};
            fileInfo.cbStruct = sizeof(fileInfo);
            fileInfo.pcwszFilePath = filePath.c_str();
            fileInfo.hFile = NULL;
            fileInfo.pgKnownSubject = NULL;

            GUID policyGUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;

            WINTRUST_DATA trustData = {};
            trustData.cbStruct = sizeof(trustData);
            trustData.pPolicyCallbackData = NULL;
            trustData.pSIPClientData = NULL;
            trustData.dwUIChoice = WTD_UI_NONE;
            trustData.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
            trustData.dwUnionChoice = WTD_CHOICE_FILE;
            trustData.dwStateAction = WTD_STATEACTION_VERIFY;
            trustData.hWVTStateData = NULL;
            trustData.pwszURLReference = NULL;
            // WTD_CACHE_ONLY_URL_RETRIEVAL is not optional here.
            //
            // This had WTD_SAFER_FLAG alone, which is the exact configuration that
            // wedged a test machine for 180 seconds and was fixed under the same
            // reasoning in ExecutableAnalyzer (commit a8cc39f6). WTD_REVOKE_WHOLECHAIN
            // asks for revocation across the whole chain, and without the cache-only
            // flag the provider is free to go to the network for CRL/OCSP responses
            // AND for missing intermediates via the Authority Information Access
            // extension. On an offline or slow-DNS host each of those is a multi-second
            // wait inside a detector, and this detector is reached from process
            // analysis, so the cost lands wherever that analysis runs.
            //
            // NO DETECTION IS LOST. Revocation checking stays ON and is evaluated
            // against the local CRL cache, so a certificate already known to be
            // revoked is still rejected. What changes is only where the data may come
            // from: cache and local stores rather than a synchronous fetch. An
            // unavailable intermediate reports an incomplete chain, which this
            // function already treats as not-valid - the safe direction, and the
            // caller then applies more scrutiny rather than less.
            //
            // The rule this follows is the project-wide one: not "never the network",
            // but "never the network on a path that owes someone an answer". Update
            // and certificate-pinning paths deliberately still fetch.
            trustData.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;
            trustData.dwUIContext = 0;
            trustData.pFile = &fileInfo;

            LONG status = WinVerifyTrust(NULL, &policyGUID, &trustData);

            trustData.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(NULL, &policyGUID, &trustData);

            return (status == ERROR_SUCCESS);
        }
        catch (...) {
            return false;
        }
    }

    // ========================================================================
    // IMPL: ANTI-DEBUGGING DETECTION HELPERS
    // ========================================================================

    bool ProcessEvasionDetector::Impl::CheckDebuggerPresent(HANDLE hProcess) const noexcept {
        try {
            BOOL isBeingDebugged = FALSE;
            if (CheckRemoteDebuggerPresent(hProcess, &isBeingDebugged)) {
                return isBeingDebugged != FALSE;
            }
            return false;
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::CheckDebugPort(HANDLE hProcess) const noexcept {
        if (!m_pNtQueryInformationProcess) {
            return false;
        }

        try {
            DWORD_PTR debugPort = 0;
            ULONG returnLength = 0;

            NTSTATUS status = m_pNtQueryInformationProcess(
                hProcess,
                (PROCESSINFOCLASS)ProcessDebugPort,
                &debugPort,
                sizeof(debugPort),
                &returnLength
            );

            if (status >= 0 && debugPort != 0) {
                return true; // Debug port is set
            }

            return false;
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::CheckDebugFlags(HANDLE hProcess) const noexcept {
        if (!m_pNtQueryInformationProcess) {
            return false;
        }

        try {
            DWORD debugFlags = 0;
            ULONG returnLength = 0;

            NTSTATUS status = m_pNtQueryInformationProcess(
                hProcess,
                (PROCESSINFOCLASS)ProcessDebugFlags,
                &debugFlags,
                sizeof(debugFlags),
                &returnLength
            );

            if (status >= 0 && debugFlags == 0) {
                return true; // NoDebugInherit flag is cleared (being debugged)
            }

            return false;
        }
        catch (...) {
            return false;
        }
    }

    bool ProcessEvasionDetector::Impl::CheckHardwareBreakpoints(HANDLE hProcess) const noexcept {
        try {
            DWORD processId = GetProcessId(hProcess);
            if (processId == 0) return false;

            HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (hSnapshot == INVALID_HANDLE_VALUE) return false;

            // RAII guard for snapshot handle - ensures cleanup on all exit paths
            auto snapshotGuard = [](HANDLE h) { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); };
            std::unique_ptr<void, decltype(snapshotGuard)> snapshotCleanup(hSnapshot, snapshotGuard);

            THREADENTRY32 te32 = {};
            te32.dwSize = sizeof(te32);

            bool detected = false;
            size_t threadsChecked = 0;
            constexpr size_t MAX_THREADS_TO_CHECK = 1000; // Prevent excessive thread enumeration

            if (Thread32First(hSnapshot, &te32)) {
                do {
                    if (te32.th32OwnerProcessID == processId) {
                        // Limit threads checked to prevent DoS
                        if (++threadsChecked > MAX_THREADS_TO_CHECK) {
                            SS_LOG_WARN(LOG_CATEGORY, L"Thread enumeration limit reached for PID %lu", processId);
                            break;
                        }

                        HANDLE hThread = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, te32.th32ThreadID);
                        if (hThread != nullptr) {
                            // RAII guard for thread handle - CRITICAL FIX (Issue #3)
                            // Ensures handle is closed regardless of SuspendThread success
                            auto threadGuard = [](HANDLE h) { if (h) CloseHandle(h); };
                            std::unique_ptr<void, decltype(threadGuard)> threadCleanup(hThread, threadGuard);

                            DWORD suspendResult = SuspendThread(hThread);
                            if (suspendResult != static_cast<DWORD>(-1)) {
                                CONTEXT ctx = {};
                                ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

                                if (GetThreadContext(hThread, &ctx)) {
                                    // Check if any debug registers are set
                                    if (ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0) {
                                        detected = true;
                                    }
                                    // Also check DR7 for enabled breakpoints
                                    if ((ctx.Dr7 & 0xFF) != 0) {
                                        detected = true;
                                    }
                                }
                                ResumeThread(hThread);
                            }
                            // Thread handle automatically closed by RAII guard
                        }
                    }
                } while (!detected && Thread32Next(hSnapshot, &te32));
            }

            // Snapshot handle automatically closed by RAII guard
            return detected;
        }
        catch (...) {
            return false;
        }
    }

    std::optional<PrivilegeSample> ProcessEvasionDetector::Impl::SampleSeDebugPrivilege(HANDLE hProcess) const noexcept {
        try {
            HANDLE hToken = nullptr;
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, &hToken)) {
                return std::nullopt;
            }
            HandleGuard tokenGuard(hToken);

            DWORD returnLength = 0;
            GetTokenInformation(hToken, TokenPrivileges, nullptr, 0, &returnLength);

            if (returnLength == 0) {
                return std::nullopt;
            }

            std::vector<uint8_t> buffer(returnLength);
            TOKEN_PRIVILEGES* privileges = reinterpret_cast<TOKEN_PRIVILEGES*>(buffer.data());

            if (!GetTokenInformation(hToken, TokenPrivileges, privileges, returnLength, &returnLength)) {
                return std::nullopt;
            }

            LUID luid;
            if (!LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid)) {
                return std::nullopt;
            }

            PrivilegeSample sample;
            for (DWORD i = 0; i < privileges->PrivilegeCount; i++) {
                if (privileges->Privileges[i].Luid.LowPart == luid.LowPart &&
                    privileges->Privileges[i].Luid.HighPart == luid.HighPart) {
                    sample.present = true;
                    sample.attributes = privileges->Privileges[i].Attributes;
                    break;
                }
            }
            return sample;
        }
        catch (...) {
            return std::nullopt;
        }
    }

    std::optional<PrivilegeSample> ProcessEvasionDetector::Impl::RecordPrivilegeSample(
        uint32_t processId,
        uint64_t creationTime,
        const PrivilegeSample& sample
    ) noexcept {
        try {
            std::lock_guard lock(m_privilegeMutex);
            std::optional<PrivilegeSample> earlier;
            auto it = m_privilegeBaselines.find(processId);
            if (it != m_privilegeBaselines.end() && it->second.creationTime == creationTime) {
                earlier = it->second.sample;   // the same process: a pid reused since does not match
            }
            if (it == m_privilegeBaselines.end() &&
                m_privilegeBaselines.size() >= ProcessEvasionConstants::MAX_TRACKED_PROCESSES) {
                const auto oldest = std::min_element(m_privilegeBaselines.begin(), m_privilegeBaselines.end(),
                    [](const auto& a, const auto& b) { return a.second.recorded < b.second.recorded; });
                m_privilegeBaselines.erase(oldest);
            }
            m_privilegeBaselines[processId] = PrivilegeBaseline{ creationTime, sample, std::chrono::steady_clock::now() };
            return earlier;
        }
        catch (...) {
            return std::nullopt;
        }
    }

    bool ProcessEvasionDetector::Impl::CheckTokenIntegrity(HANDLE hProcess, std::wstring& integrityLevel) const noexcept {
        try {
            HANDLE hToken = nullptr;
            if (!OpenProcessToken(hProcess, TOKEN_QUERY, &hToken)) {
                return false;
            }
            HandleGuard tokenGuard(hToken);

            DWORD returnLength = 0;
            GetTokenInformation(hToken, TokenIntegrityLevel, nullptr, 0, &returnLength);

            if (returnLength == 0) {
                return false;
            }

            std::vector<uint8_t> buffer(returnLength);
            TOKEN_MANDATORY_LABEL* tml = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer.data());

            if (!GetTokenInformation(hToken, TokenIntegrityLevel, tml, returnLength, &returnLength)) {
                return false;
            }

            // Guard against malformed SID with zero sub-authority count
            PUCHAR pSubAuthCount = GetSidSubAuthorityCount(tml->Label.Sid);
            if (!pSubAuthCount || *pSubAuthCount == 0) {
                return false;
            }

            DWORD integrityLevelValue = *GetSidSubAuthority(tml->Label.Sid,
                static_cast<DWORD>(*pSubAuthCount - 1));

            if (integrityLevelValue >= SECURITY_MANDATORY_SYSTEM_RID) {
                integrityLevel = L"System";
            }
            else if (integrityLevelValue >= SECURITY_MANDATORY_HIGH_RID) {
                integrityLevel = L"High";
            }
            else if (integrityLevelValue >= SECURITY_MANDATORY_MEDIUM_RID) {
                integrityLevel = L"Medium";
            }
            else if (integrityLevelValue >= SECURITY_MANDATORY_LOW_RID) {
                integrityLevel = L"Low";
            }
            else {
                integrityLevel = L"Untrusted";
            }

            return true;
        }
        catch (...) {
            return false;
        }
    }

    // ========================================================================
    // PUBLIC API IMPLEMENTATION
    // ========================================================================

    ProcessEvasionDetector::ProcessEvasionDetector() noexcept
        : m_impl(std::make_unique<Impl>()) {
    }

    ProcessEvasionDetector::~ProcessEvasionDetector() {
        if (m_impl) {
            m_impl->Shutdown();
        }
    }

    ProcessEvasionDetector::ProcessEvasionDetector(ProcessEvasionDetector&&) noexcept = default;
    ProcessEvasionDetector& ProcessEvasionDetector::operator=(ProcessEvasionDetector&&) noexcept = default;

    bool ProcessEvasionDetector::Initialize(ProcessEvasionError* err) noexcept {
        if (!m_impl) {
            if (err) {
                err->win32Code = ERROR_INVALID_HANDLE;
                err->message = L"Invalid detector instance";
            }
            return false;
        }
        return m_impl->Initialize(err);
    }

    void ProcessEvasionDetector::Shutdown() noexcept {
        if (m_impl) {
            m_impl->Shutdown();
        }
    }

    bool ProcessEvasionDetector::IsInitialized() const noexcept {
        return m_impl && m_impl->m_initialized.load();
    }

    // ========================================================================
    // PROCESS ANALYSIS
    // ========================================================================

    ProcessEvasionResult ProcessEvasionDetector::AnalyzeProcess(
        uint32_t processId,
        const ProcessEvasionAnalysisConfig& config,
        ProcessEvasionError* err
    ) noexcept {
        ProcessEvasionResult result;
        result.processId = processId;
        result.config = config;

        try {
            if (!IsInitialized()) {
                if (err) {
                    err->win32Code = ERROR_NOT_READY;
                    err->message = L"Detector not initialized";
                }
                return result;
            }

            const auto startTime = std::chrono::high_resolution_clock::now();
            result.analysisStartTime = std::chrono::system_clock::now();

            // Check cache first
            if (HasFlag(config.flags, ProcessAnalysisFlags::EnableCaching)) {
                std::shared_lock lock(m_impl->m_mutex);
                auto it = m_impl->m_resultCache.find(processId);

                if (it != m_impl->m_resultCache.end()) {
                    const auto age = std::chrono::steady_clock::now() - it->second.timestamp;
                    const auto maxAge = std::chrono::seconds(config.cacheTtlSeconds);

                    if (age < maxAge) {
                        m_impl->m_stats.cacheHits++;
                        result = it->second.result;
                        result.fromCache = true;
                        return result;
                    }
                }
                m_impl->m_stats.cacheMisses++;
            }

            // Open process handle (RAII-guarded)
            HandleGuard hProcess(OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                FALSE,
                processId
            ));

            if (!hProcess) {
                if (err) {
                    err->win32Code = GetLastError();
                    err->message = L"Failed to open process";
                }
                m_impl->m_stats.analysisErrors++;
                return result;
            }

            // Gather process information
            result.processName = m_impl->GetProcessName(processId);
            result.processPath = m_impl->GetProcessPath(processId);
            result.parentProcessId = m_impl->GetParentProcessId(processId);
            result.parentProcessName = m_impl->GetProcessName(result.parentProcessId);

            // Perform analysis
            AnalyzeProcessInternal(hProcess.get(), processId, config, result);

            const auto endTime = std::chrono::high_resolution_clock::now();
            const auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime);

            result.analysisDurationMs = duration.count();
            result.analysisEndTime = std::chrono::system_clock::now();
            // DERIVED, NOT ASSERTED (task 420): a pass the deadline cut short examined only
            // part of the process
            result.analysisComplete = !result.analysisTruncated;

            m_impl->m_stats.totalAnalyses++;
            m_impl->m_stats.totalAnalysisTimeUs += std::chrono::duration_cast<std::chrono::microseconds>(duration).count();

            if (result.isEvasive) {
                m_impl->m_stats.evasiveProcesses++;
            }

            // A TRUNCATED RESULT IS NEVER CACHED (task 420). The cache answers by pid for the
            // whole TTL, so a cached partial pass would be returned as the final verdict to
            // every later analysis of this process, and nothing would examine the stages the
            // deadline skipped.
            if (HasFlag(config.flags, ProcessAnalysisFlags::EnableCaching) && !result.analysisTruncated) {
                UpdateCache(processId, result);
            }

            return result;
        }
        catch (const std::exception& e) {
            SS_LOG_ERROR(LOG_CATEGORY, L"AnalyzeProcess failed: %hs", e.what());

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Analysis failed";
                err->context = Utils::StringUtils::ToWide(e.what());
            }

            m_impl->m_stats.analysisErrors++;
            return result;
        }
        catch (...) {
            SS_LOG_FATAL(LOG_CATEGORY, L"AnalyzeProcess: Unknown error");

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Unknown analysis error";
            }

            m_impl->m_stats.analysisErrors++;
            return result;
        }
    }

    ProcessEvasionResult ProcessEvasionDetector::AnalyzeProcess(
        HANDLE hProcess,
        const ProcessEvasionAnalysisConfig& config,
        ProcessEvasionError* err
    ) noexcept {
        ProcessEvasionResult result;
        result.config = config;

        try {
            if (!IsInitialized()) {
                if (err) {
                    err->win32Code = ERROR_NOT_READY;
                    err->message = L"Detector not initialized";
                }
                return result;
            }

            const uint32_t processId = GetProcessId(hProcess);
            if (processId == 0) {
                if (err) {
                    err->win32Code = ERROR_INVALID_HANDLE;
                    err->message = L"Invalid process handle";
                }
                return result;
            }

            result.processId = processId;

            const auto startTime = std::chrono::high_resolution_clock::now();
            result.analysisStartTime = std::chrono::system_clock::now();

            // Gather process information
            result.processName = m_impl->GetProcessName(processId);
            result.processPath = m_impl->GetProcessPath(processId);
            result.parentProcessId = m_impl->GetParentProcessId(processId);
            result.parentProcessName = m_impl->GetProcessName(result.parentProcessId);

            // Perform analysis
            AnalyzeProcessInternal(hProcess, processId, config, result);

            const auto endTime = std::chrono::high_resolution_clock::now();
            const auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(endTime - startTime);

            result.analysisDurationMs = duration.count();
            result.analysisEndTime = std::chrono::system_clock::now();
            result.analysisComplete = !result.analysisTruncated;   // derived, as by pid (task 420)

            m_impl->m_stats.totalAnalyses++;
            m_impl->m_stats.totalAnalysisTimeUs += std::chrono::duration_cast<std::chrono::microseconds>(duration).count();

            if (result.isEvasive) {
                m_impl->m_stats.evasiveProcesses++;
            }

            return result;
        }
        catch (const std::exception& e) {
            SS_LOG_ERROR(LOG_CATEGORY, L"AnalyzeProcess (by handle) failed: %hs", e.what());

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Analysis failed";
            }

            m_impl->m_stats.analysisErrors++;
            return result;
        }
        catch (...) {
            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Unknown error";
            }
            m_impl->m_stats.analysisErrors++;
            return result;
        }
    }

    std::vector<ProcessEvasionResult> ProcessEvasionDetector::AnalyzeProcesses(
        const std::vector<uint32_t>& processIds,
        const ProcessEvasionAnalysisConfig& config,
        ProcessEvasionError* err
    ) noexcept {
        std::vector<ProcessEvasionResult> results;
        results.reserve(processIds.size());

        for (const auto processId : processIds) {
            auto result = AnalyzeProcess(processId, config, err);
            results.push_back(std::move(result));
        }

        return results;
    }

    // ========================================================================
    // SPECIFIC DETECTION METHODS
    // ========================================================================

    bool ProcessEvasionDetector::DetectInjection(
        uint32_t processId,
        ProcessInjectionInfo& outInfo,
        ProcessEvasionError* err
    ) noexcept {
        try {
            outInfo = ProcessInjectionInfo{};

            HandleGuard hProcess(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId));
            if (!hProcess) {
                if (err) {
                    err->win32Code = GetLastError();
                    err->message = L"Failed to open process";
                }
                return false;
            }

            DetectInjectionCore(hProcess.get(), processId, outInfo);

            return outInfo.hasInjection;
        }
        catch (const std::exception& e) {
            SS_LOG_ERROR(LOG_CATEGORY, L"DetectInjection failed: %hs", e.what());

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Injection detection failed";
            }
            return false;
        }
        catch (...) {
            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Unknown error";
            }
            return false;
        }
    }

    bool ProcessEvasionDetector::DetectMasquerading(
        uint32_t processId,
        ProcessMasqueradingInfo& outInfo,
        ProcessEvasionError* err
    ) noexcept {
        try {
            outInfo = ProcessMasqueradingInfo{};

            const std::wstring processName = m_impl->GetProcessName(processId);
            const std::wstring processPath = m_impl->GetProcessPath(processId);
            const uint32_t parentPid = m_impl->GetParentProcessId(processId);
            const std::wstring parentName = m_impl->GetProcessName(parentPid);

            outInfo.actualPath = processPath;
            outInfo.actualParent = parentName;

            // Check for path anomaly
            if (m_impl->IsPathAnomaly(processName, processPath)) {
                outInfo.isMasquerading = true;
                outInfo.hasPathAnomaly = true;

                std::wstring lowerName = processName;
                std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);
                auto it = m_impl->m_legitimateProcessPaths.find(lowerName);
                if (it != m_impl->m_legitimateProcessPaths.end()) {
                    outInfo.expectedPath = it->second;
                }
            }

            // Check for parent spoofing
            if (m_impl->IsParentSpoofed(processName, parentName)) {
                outInfo.isMasquerading = true;
                outInfo.hasParentSpoof = true;

                std::wstring lowerName = processName;
                std::transform(lowerName.begin(), lowerName.end(), lowerName.begin(), ::towlower);
                auto it = m_impl->m_expectedParents.find(lowerName);
                if (it != m_impl->m_expectedParents.end() && !it->second.empty()) {
                    outInfo.expectedParent = it->second[0];
                }
            }

            // Check digital signature
            if (!m_impl->IsSignatureValid(processPath)) {
                outInfo.hasSignatureFailure = true;

                // If masquerading as system process but unsigned
                if (outInfo.hasPathAnomaly || outInfo.hasParentSpoof) {
                    outInfo.isMasquerading = true;
                }
            }

            outInfo.valid = true;

            if (outInfo.isMasquerading) {
                m_impl->m_stats.masqueradingDetected++;
            }

            return outInfo.isMasquerading;
        }
        catch (const std::exception& e) {
            SS_LOG_ERROR(LOG_CATEGORY, L"DetectMasquerading failed: %hs", e.what());

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Masquerading detection failed";
            }
            return false;
        }
        catch (...) {
            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Unknown error";
            }
            return false;
        }
    }

    bool ProcessEvasionDetector::DetectAntiDebug(
        uint32_t processId,
        AntiDebugInfo& outInfo,
        ProcessEvasionError* err
    ) noexcept {
        try {
            outInfo = AntiDebugInfo{};

            HandleGuard hProcess(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId));
            if (!hProcess) {
                if (err) {
                    err->win32Code = GetLastError();
                    err->message = L"Failed to open process";
                }
                return false;
            }

            DetectAntiDebugCore(hProcess.get(), processId, outInfo);

            return outInfo.hasAntiDebug;
        }
        catch (const std::exception& e) {
            SS_LOG_ERROR(LOG_CATEGORY, L"DetectAntiDebug failed: %hs", e.what());

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Anti-debug detection failed";
            }
            return false;
        }
        catch (...) {
            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Unknown error";
            }
            return false;
        }
    }

    bool ProcessEvasionDetector::DetectInlineHooks(
        uint32_t processId,
        InlineHookScan& outScan,
        ProcessEvasionError* err
    ) noexcept {
        try {
            outScan = InlineHookScan{};

            HandleGuard hProcess(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId));
            if (!hProcess) {
                if (err) {
                    err->win32Code = GetLastError();
                    err->message = L"Failed to open process";
                }
                return false;
            }

            m_impl->DetectInlineHooks(hProcess.get(), m_impl->IsProcess64Bit(hProcess.get()), outScan);
            return outScan.HasHook();
        }
        catch (...) {
            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Inline-hook detection failed";
            }
            return false;
        }
    }

    bool ProcessEvasionDetector::DetectIATHooks(
        uint32_t processId,
        ImportSlotScan& outScan,
        ProcessEvasionError* err
    ) noexcept {
        try {
            outScan = ImportSlotScan{};

            HandleGuard hProcess(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId));
            if (!hProcess) {
                if (err) {
                    err->win32Code = GetLastError();
                    err->message = L"Failed to open process";
                }
                return false;
            }

            m_impl->DetectIATHooks(hProcess.get(), m_impl->IsProcess64Bit(hProcess.get()), outScan);
            return outScan.HasHook();
        }
        catch (...) {
            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Import-slot detection failed";
            }
            return false;
        }
    }

    bool ProcessEvasionDetector::ScanMemory(
        uint32_t processId,
        std::vector<ProcessMemoryRegionInfo>& outRegions,
        ProcessEvasionError* err
    ) noexcept {
        try {
            outRegions.clear();

            HandleGuard hProcess(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processId));
            if (!hProcess) {
                if (err) {
                    err->win32Code = GetLastError();
                    err->message = L"Failed to open process";
                }
                return false;
            }

            return m_impl->ScanProcessMemory(hProcess.get(), outRegions);
        }
        catch (const std::exception& e) {
            SS_LOG_ERROR(LOG_CATEGORY, L"ScanMemory failed: %hs", e.what());

            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Memory scan failed";
            }
            return false;
        }
        catch (...) {
            if (err) {
                err->win32Code = ERROR_INTERNAL_ERROR;
                err->message = L"Unknown error";
            }
            return false;
        }
    }

    // ========================================================================
    // CALLBACKS
    // ========================================================================

    void ProcessEvasionDetector::SetDetectionCallback(ProcessDetectionCallback callback) noexcept {
        std::unique_lock lock(m_impl->m_mutex);
        m_impl->m_detectionCallback = std::move(callback);
    }

    void ProcessEvasionDetector::ClearDetectionCallback() noexcept {
        std::unique_lock lock(m_impl->m_mutex);
        m_impl->m_detectionCallback = nullptr;
    }

    // ========================================================================
    // CACHING
    // ========================================================================

    std::optional<ProcessEvasionResult> ProcessEvasionDetector::GetCachedResult(uint32_t processId) const noexcept {
        std::shared_lock lock(m_impl->m_mutex);

        auto it = m_impl->m_resultCache.find(processId);
        if (it != m_impl->m_resultCache.end()) {
            return it->second.result;
        }

        return std::nullopt;
    }

    void ProcessEvasionDetector::InvalidateCache(uint32_t processId) noexcept {
        std::unique_lock lock(m_impl->m_mutex);
        m_impl->m_resultCache.erase(processId);
    }

    void ProcessEvasionDetector::ClearCache() noexcept {
        std::unique_lock lock(m_impl->m_mutex);
        m_impl->m_resultCache.clear();
    }

    size_t ProcessEvasionDetector::GetCacheSize() const noexcept {
        std::shared_lock lock(m_impl->m_mutex);
        return m_impl->m_resultCache.size();
    }

    // ========================================================================
    // STATISTICS
    // ========================================================================

    const ProcessEvasionDetector::Statistics& ProcessEvasionDetector::GetStatistics() const noexcept {
        return m_impl->m_stats;
    }

    void ProcessEvasionDetector::ResetStatistics() noexcept {
        m_impl->m_stats.Reset();
    }

    // ========================================================================
    // INTERNAL CORE METHODS (accept HANDLE — no redundant OpenProcess)
    // ========================================================================

    void ProcessEvasionDetector::DetectInjectionCore(
        HANDLE hProcess,
        uint32_t processId,
        ProcessInjectionInfo& outInfo
    ) noexcept {
        try {
            bool is64Bit = m_impl->IsProcess64Bit(hProcess);

            // Check for remote threads
            uint32_t threadCount = 0;
            std::vector<std::wstring> threadDetails;
            if (m_impl->HasRemoteThreads(hProcess, threadCount, threadDetails)) {
                outInfo.hasInjection = true;
                outInfo.injectedThreadCount = threadCount;
                outInfo.hasRemoteThreads = true;
            }

            // Scan memory for suspicious regions
            std::vector<ProcessMemoryRegionInfo> regions;
            if (m_impl->ScanProcessMemory(hProcess, regions)) {
                for (const auto& region : regions) {
                    if (region.isSuspicious) {
                        outInfo.suspiciousMemoryRegions++;
                        if (region.isExecutable && region.isWritable) {
                            outInfo.rwxMemoryAddresses.push_back(region.baseAddress);
                        }
                    }
                }

                if (outInfo.suspiciousMemoryRegions > 0) {
                    outInfo.hasInjection = true;
                }

                // Check for reflective DLL injection
                if (m_impl->DetectReflectiveDLLInjection(hProcess, regions)) {
                    outInfo.hasInjection = true;
                    outInfo.method = InjectionMethod::ReflectiveDLL;
                }
            }

            // Check for suspicious DLLs
            if (m_impl->HasSuspiciousDLLs(hProcess, outInfo.injectedDLLs)) {
                outInfo.hasInjection = true;
            }

            // Check for process hollowing
            if (m_impl->DetectProcessHollowing(hProcess, processId)) {
                outInfo.hasInjection = true;
                outInfo.hasHollowedImage = true;
                outInfo.method = InjectionMethod::ProcessHollowing;
            }

            // Check for inline hooks. Only a patched prologue or a redirected stub slot is
            // evidence; an unmodified forwarding stub is the file's own code (task 418)
            InlineHookScan hookScan;
            m_impl->DetectInlineHooks(hProcess, is64Bit, hookScan);
            if (hookScan.HasHook()) {
                outInfo.hasInjection = true;
            }

            outInfo.valid = true;

            if (outInfo.hasInjection) {
                m_impl->m_stats.injectionsDetected++;
            }
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"DetectInjectionCore: Exception");
        }
    }

    void ProcessEvasionDetector::DetectAntiDebugCore(
        HANDLE hProcess,
        uint32_t processId,
        AntiDebugInfo& outInfo
    ) noexcept {
        try {
            // Check for debugger presence
            if (m_impl->CheckDebuggerPresent(hProcess)) {
                outInfo.hasAntiDebug = true;
                outInfo.isDebuggerPresent = true;
                outInfo.detectedTechniques.push_back(L"Debugger detected via CheckRemoteDebuggerPresent");
            }

            // Check debug port
            if (m_impl->CheckDebugPort(hProcess)) {
                outInfo.hasAntiDebug = true;
                outInfo.detectedTechniques.push_back(L"Debug port detected via NtQueryInformationProcess");
            }

            // Check debug flags
            if (m_impl->CheckDebugFlags(hProcess)) {
                outInfo.hasAntiDebug = true;
                outInfo.detectedTechniques.push_back(L"Debug flags indicate debugging via NtQueryInformationProcess");
            }

            // SeDebugPrivilege. The token's STATE is context: a process gets its token from its
            // creator, and LocalSystem holds SeDebugPrivilege enabled by default, so testing the
            // state convicted WMIADAP, wermgr and taskhostw started as SYSTEM (task 418). What
            // the check names, acquisition, is an enablement between two samples of the same
            // process; the first sample is its baseline. Between analyses, a runtime enablement
            // is also recorded by PrivilegeEscalationDetector's token monitor, which
            // RealTimeProtection starts with monitorTokenChanges (PrivilegeEnabled changes,
            // PrivilegeEscalationDetector.cpp DetectTokenManipulation).
            if (const auto now = m_impl->SampleSeDebugPrivilege(hProcess)) {
                if (now->present && (now->attributes & SE_PRIVILEGE_ENABLED) != 0) {
                    outInfo.hasDebugPrivilege = true;
                    outInfo.detectedTechniques.push_back(L"SeDebugPrivilege enabled");
                }
                FILETIME creation = {};
                FILETIME exited = {};
                FILETIME kernelTime = {};
                FILETIME userTime = {};
                if (GetProcessTimes(hProcess, &creation, &exited, &kernelTime, &userTime)) {
                    const uint64_t creationTime =
                        (static_cast<uint64_t>(creation.dwHighDateTime) << 32) | creation.dwLowDateTime;
                    const auto earlier = m_impl->RecordPrivilegeSample(processId, creationTime, *now);
                    if (IsRuntimePrivilegeEnablement(earlier, *now)) {
                        outInfo.debugPrivilegeEnabledAtRuntime = true;
                        outInfo.detectedTechniques.push_back(L"SeDebugPrivilege enabled at run time");
                    }
                }
            }

            // Check for hardware breakpoints
            if (m_impl->CheckHardwareBreakpoints(hProcess)) {
                outInfo.hasAntiDebug = true;
                outInfo.hasHardwareBreakpoints = true;
                outInfo.detectedTechniques.push_back(L"Hardware breakpoints detected");
            }

            // Check for anti-debug APIs in imports
            std::wstring processPath = m_impl->GetProcessPath(processId);
            if (!processPath.empty()) {
                // Context, not a gate (task 418). The CRT start-up and fast-fail paths import
                // QueryPerformanceCounter, GetTickCount and IsDebuggerPresent in 1,483 of
                // 1,851 benign corpus files; as the anti-debug gate this only ever let the
                // token state above convict. Every other input of CheckAntiDebugTechniques
                // sets hasAntiDebug itself.
                std::vector<std::wstring> antiDebugApis;
                if (m_impl->HasAntiDebugAPIs(processPath, antiDebugApis)) {
                    for (const auto& api : antiDebugApis) {
                        outInfo.detectedTechniques.push_back(L"Anti-debug API imported: " + api);
                    }
                }

                // Check for anti-debug instructions
                std::vector<std::wstring> asmTechniques;
                if (m_impl->DetectAntiDebugInstructions(hProcess, processPath, asmTechniques)) {
                    outInfo.hasAntiDebug = true;
                    for (const auto& tech : asmTechniques) {
                        outInfo.detectedTechniques.push_back(tech);
                    }
                }

                // TLS callbacks: only anti-debug code in them is evidence (task 418)
                std::vector<std::wstring> tlsEvidence;
                const auto tlsCallbacks = FindTlsCallbackAntiDebugInFile(processPath, tlsEvidence);
                if (!tlsEvidence.empty()) {
                    outInfo.hasAntiDebug = true;
                    outInfo.detectedTechniques.push_back(std::format(
                        L"TLS callback anti-debug: {} finding(s) in {} callback(s)",
                        tlsEvidence.size(), tlsCallbacks.value_or(0)));
                    outInfo.tlsCallbackAntiDebug = std::move(tlsEvidence);
                }
            }

            outInfo.valid = true;

            if (outInfo.hasAntiDebug) {
                m_impl->m_stats.antiDebugDetected++;
            }
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"DetectAntiDebugCore: Exception");
        }
    }

    // ========================================================================
    // INTERNAL ANALYSIS METHODS
    // ========================================================================

    void ProcessEvasionDetector::AnalyzeProcessInternal(
        HANDLE hProcess,
        uint32_t processId,
        const ProcessEvasionAnalysisConfig& config,
        ProcessEvasionResult& result
    ) noexcept {
        try {
            bool is64Bit = m_impl->IsProcess64Bit(hProcess);

            // ================================================================
            // THE ANALYSIS DEADLINE
            // ================================================================
            //
            // This routine runs on RealTimeProtection's process-creation path, which is
            // the callback the kernel blocks CreateProcess on. Four of the five evasion
            // detectors on that path already took a remaining-budget timeout; this one
            // took none, because the config had no field for it.
            //
            // The deadline is an ABSOLUTE time point captured once. It is deliberately
            // not a remaining-milliseconds counter that each stage decrements: zero
            // means unlimited in this config family, so a recomputed remainder that
            // reaches zero would silently turn the bound off at exactly the moment it
            // was needed. Comparing against a fixed point cannot do that.
            //
            // IT IS CHECKED BETWEEN STAGES AND NEVER INSIDE ONE. A stage that has begun
            // always finishes and everything it found is kept, so the bound defers
            // coverage instead of discarding it. The kernel-context stage at the end is
            // deliberately NOT gated: it only compares values the caller already handed
            // us, so it costs no syscalls, and skipping free work would lose detection
            // for nothing.
            const std::optional<std::chrono::steady_clock::time_point> analysisDeadline =
                (config.timeoutMs == 0u)
                    ? std::nullopt
                    : std::optional<std::chrono::steady_clock::time_point>(
                          std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(config.timeoutMs));

            const auto outOfTime = [&](const wchar_t* nextStage) -> bool {
                if (!analysisDeadline.has_value()) {
                    return false;
                }
                if (std::chrono::steady_clock::now() < *analysisDeadline) {
                    return false;
                }
                if (!result.analysisTruncated) {
                    result.analysisTruncated = true;
                    SS_LOG_WARN(LOG_CATEGORY,
                        L"AnalyzeProcessInternal: PID %u hit its %u ms deadline before %ls; "
                        L"findings so far are kept and the process is NOT cleared",
                        processId, config.timeoutMs, nextStage);
                }
                return true;
            };

            // Injection detection — use Core to avoid redundant OpenProcess
            if (HasFlag(config.flags, ProcessAnalysisFlags::CheckInjection)) {
                DetectInjectionCore(hProcess, processId, result.injectionInfo);
                if (result.injectionInfo.hasInjection) {
                    CheckInjectionTechniques(hProcess, result);
                }
            }

            // Masquerading detection (no handle needed — uses snapshot APIs)
            if (HasFlag(config.flags, ProcessAnalysisFlags::CheckMasquerading) &&
                !outOfTime(L"masquerading detection")) {
                if (DetectMasquerading(processId, result.masqueradingInfo, nullptr)) {
                    CheckMasqueradingTechniques(hProcess, processId, result);
                }
            }

            // Anti-debugging detection — use Core to avoid redundant OpenProcess
            if (HasFlag(config.flags, ProcessAnalysisFlags::CheckAntiDebug) &&
                !outOfTime(L"anti-debug detection")) {
                DetectAntiDebugCore(hProcess, processId, result.antiDebugInfo);
                if (result.antiDebugInfo.hasAntiDebug || result.antiDebugInfo.debugPrivilegeEnabledAtRuntime) {
                    CheckAntiDebugTechniques(hProcess, result);
                }
            }

            // Memory scanning — use Impl directly to avoid redundant OpenProcess
            if (HasFlag(config.flags, ProcessAnalysisFlags::CheckMemory) &&
                !outOfTime(L"memory scanning")) {
                (void)m_impl->ScanProcessMemory(hProcess, result.suspiciousMemoryRegions);
            }

            // Deep analysis - additional checks
            if ((config.enableDeepScan ||
                 HasFlag(config.flags, ProcessAnalysisFlags::DeepAnalysis)) &&
                !outOfTime(L"deep analysis (hooks and suspicious imports)")) {
                // Check for inline hooks: the target's bytes against the module file (task 418)
                InlineHookScan hookScan;
                m_impl->DetectInlineHooks(hProcess, is64Bit, hookScan);
                for (const auto& finding : hookScan.findings) {
                    ProcessDetectedTechnique detection(finding.slotRedirected
                        ? ProcessEvasionTechnique::CODE_IATHooking
                        : ProcessEvasionTechnique::CODE_InlineHooking);
                    if (finding.IsHook()) {
                        detection.severity = ProcessEvasionSeverity::High;
                        detection.confidence = 0.85;
                        detection.description = finding.slotRedirected
                            ? L"Forwarding stub import slot redirected"
                            : L"Inline hook detected";
                    }
                    else {
                        // Patched, but nothing leaves the module: an integrity finding
                        detection.severity = ProcessEvasionSeverity::Medium;
                        detection.confidence = 0.6;
                        detection.description = L"System export code differs from its file";
                    }
                    detection.technicalDetails = finding.function + L" - " + finding.details;
                    AddDetection(result, std::move(detection));
                }
                if (!hookScan.notEvaluated.empty()) {
                    SS_LOG_DEBUG(LOG_CATEGORY,
                        L"Inline-hook check for PID %u: %u exports compared, not evaluated: %ls",
                        processId, hookScan.exportsCompared, hookScan.notEvaluated.front().c_str());
                }

                // Import slots of the main image, each against the export the loader binds it
                // to (task 421). Here, behind the deadline, rather than in the injection stage:
                // it reads the export table of every module the image imports from. A slot
                // the application's own module took over (IsApplicationOwnModule) is context.
                ImportSlotScan slotScan;
                m_impl->DetectIATHooks(hProcess, is64Bit, slotScan);
                for (const auto& finding : slotScan.findings) {
                    if (!finding.IsHook()) {
                        SS_LOG_DEBUG(LOG_CATEGORY, L"PID %u: %ls redirected into its own module %ls",
                            processId, finding.import.c_str(), finding.destinationModule.c_str());
                        continue;
                    }
                    ProcessDetectedTechnique detection(ProcessEvasionTechnique::CODE_IATHooking);
                    detection.severity = ProcessEvasionSeverity::High;
                    detection.confidence = 0.85;
                    detection.description = L"Import slot redirected";
                    detection.technicalDetails = std::format(L"{} holds 0x{:X} ({}), bound to 0x{:X}",
                        finding.import, finding.value,
                        finding.destinationModule.empty() ? std::wstring(L"no module") : finding.destinationModule,
                        finding.expected);
                    AddDetection(result, std::move(detection));
                    result.injectionInfo.hasInjection = true;   // another module's code took the call over
                }
                if (!slotScan.notEvaluated.empty()) {
                    SS_LOG_DEBUG(LOG_CATEGORY,
                        L"Import-slot check for PID %u: %u slots compared, not evaluated: %ls",
                        processId, slotScan.slotsCompared, slotScan.notEvaluated.front().c_str());
                }

                // Injection-related imports: capability context, never evidence (task 418).
                // Each was a Medium detection; msedgewebview2.exe imports four, and 109 of
                // 1,851 benign corpus files at least one (Chromium-based browsers, game
                // launchers and overlays, mavinject.exe). An import is what a process could
                // do; at creation it has done none of it. What injection DOES is seen where it
                // happens: the driver scores every remote thread's start address
                // (ThreadNotify.c, PsSetCreateThreadNotifyRoutine) and RealTimeProtection
                // raises a High or Critical "Thread Injection" alert naming the injector
                // (FilterMessageType_ThreadNotify, Detail::EvaluateThreadInjection);
                // DebuggerEvasionDetector::AnalyzeHandles reports a foreign process holding
                // a write-capable handle to a new process (IsForeignWriteHolder, task 418);
                // and this detector's own checks look at the injected process - remote
                // threads, RWX and private executable regions, floating PE headers,
                // hollowing, inline hooks. ProcessInjectionDetector is not cited: nothing in
                // the service initialises or starts it.
                if (!result.processPath.empty()) {
                    std::vector<std::wstring> suspiciousImports;
                    if (m_impl->AnalyzeSuspiciousImports(result.processPath, suspiciousImports)) {
                        for (const auto& imp : suspiciousImports) {
                            if (imp.find(L"[INJECTION]") != std::wstring::npos) {
                                result.injectionCapableImports.push_back(imp);
                            }
                        }
                    }
                }
            }

            // ====================================================================
            // KERNEL-ENRICHED PROCESS EVASION DETECTION
            // Uses tamper-proof data from kernel PsSetCreateProcessNotifyRoutineEx
            // ====================================================================
            if (config.kernelContext.has_value() && config.kernelContext->hasKernelData()) {
                const auto& kctx = *config.kernelContext;

                // T1134.004: Kernel-verified PPID spoofing — creating PID != parent PID
                // This is the DEFINITIVE PPID spoof check: kernel sees the actual creator
                if (kctx.creatingProcessId != 0 &&
                    kctx.parentProcessId != 0 &&
                    kctx.creatingProcessId != kctx.parentProcessId) {

                    ProcessDetectedTechnique detection(ProcessEvasionTechnique::MASK_ParentProcessSpoofing);
                    detection.severity = ProcessEvasionSeverity::Critical;
                    detection.confidence = 0.98;
                    detection.description = L"Kernel-verified PPID spoofing detected";
                    detection.technicalDetails = std::format(
                        L"Kernel: parentPid={} creatingPid={} image={} - "
                        L"creating process differs from declared parent (definitive spoof)",
                        kctx.parentProcessId, kctx.creatingProcessId,
                        kctx.imagePath.substr(0, 120));
                    AddDetection(result, std::move(detection));
                }

                // T1036.005: Path masquerading — kernel path vs expected path
                // Kernel image path is immune to user-mode PEB manipulation
                if (!kctx.imagePath.empty()) {
                    std::wstring lowerKernelPath;
                    lowerKernelPath.reserve(kctx.imagePath.size());
                    for (wchar_t ch : kctx.imagePath) {
                        lowerKernelPath += static_cast<wchar_t>(towlower(ch));
                    }

                    // Check kernel-verified path against known legitimate paths
                    if (m_impl->IsPathAnomaly(result.processName, lowerKernelPath)) {
                        // Only add if user-mode masquerading check didn't already catch it
                        if (!result.masqueradingInfo.hasPathAnomaly) {
                            ProcessDetectedTechnique detection(ProcessEvasionTechnique::MASK_PathAnomaly);
                            detection.severity = ProcessEvasionSeverity::High;
                            detection.confidence = 0.95;
                            detection.description = L"Kernel-verified path anomaly";
                            detection.technicalDetails = std::format(
                                L"Kernel path={} process={} - kernel confirms masquerading",
                                kctx.imagePath.substr(0, 100),
                                result.processName.substr(0, 60));
                            AddDetection(result, std::move(detection));
                        }
                    }
                }

                // T1059: Suspicious command-line patterns from kernel
                if (!kctx.commandLine.empty() && result.injectionInfo.hasInjection) {
                    // An injection-capable process started with an OBFUSCATED command line,
                    // the rule's own description below: an encoded command or an inline
                    // base64 decode, read the way the PowerShell hosts read their parameters
                    // (ReadPowerShellCommandLine, task 435). -NoProfile (task 418) and a
                    // hidden window hide nothing about what runs; the injection evidence
                    // includes a JIT's private executable memory, so either one convicted
                    // every PowerShell analysed after its runtime started. A hidden window
                    // is named in the details when it comes with an obfuscated command. The
                    // injection evidence itself is scored by CheckInjectionTechniques and the
                    // inline-hook detections whatever the command line says.
                    const PowerShellCommandLine shell = ReadPowerShellCommandLine(kctx.imagePath, kctx.commandLine);
                    if (shell.IsObfuscated()) {
                        ProcessDetectedTechnique detection(ProcessEvasionTechnique::MASK_CommandLineInconsistency);
                        detection.severity = ProcessEvasionSeverity::Critical;
                        detection.confidence = 0.92;
                        detection.description = L"Injection-capable process with obfuscated command line";
                        detection.technicalDetails = std::format(
                            L"cmd={} - {}{}{} - process has {} injected DLLs, {} suspicious memory regions",
                            kctx.commandLine.substr(0, 150),
                            shell.encodedCommand ? L"encoded command" : L"inline base64 decode",
                            (shell.encodedCommand && shell.base64Decode) ? L", inline base64 decode" : L"",
                            shell.hiddenWindow ? L", hidden window" : L"",
                            result.injectionInfo.injectedDLLs.size(),
                            result.injectionInfo.suspiciousMemoryRegions);
                        AddDetection(result, std::move(detection));
                    }
                }
            }

            // Calculate final evasion score
            CalculateEvasionScore(result);
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"AnalyzeProcessInternal: Exception");
        }
    }

    // ========================================================================
    // COMMAND-LINE EVIDENCE (task 435)
    // ========================================================================
    //
    // READ THE WAY THE HOSTS READ THEIR OWN PARAMETERS. The rule matched substrings: "-enc"
    // also matched -Encoding, a cmdlet's parameter inside the command text, and missed -e,
    // -ec and /e, which both hosts read as -EncodedCommand; "-w hidden" convicted a hidden
    // window on its own. powershell.exe and pwsh.exe read their arguments in order. A
    // parameter starts with '-', '/' or a Unicode dash and may be cut to any prefix that no
    // parameter tested before it claims (-e is -EncodedCommand, -ex -ExecutionPolicy).
    // Everything from -Command or -File on, or from the first argument that is no
    // parameter, belongs to the command or the script, not to the host. Each table lists one
    // host's parameters in the order its parser tests them; the rules were measured against
    // both hosts (build\ped1220\ps_params_probe.out.txt, ps_params_probe2.out.txt).

    namespace {
        enum class HostParameterKind : uint8_t {
            Switch,            ///< Takes no value
            Value,             ///< Takes the next argument
            WindowStyle,       ///< Takes the next argument: a window style
            EncodedCommand,    ///< Takes the next argument: the command in base64; parsing goes on
            Command,           ///< The rest of the line is the command
            CommandWithArgs,   ///< The next argument is the command, the rest are its arguments
            File,              ///< The rest of the line is the script and its arguments
            Stop,              ///< -Help, and pwsh's -Version: the host runs nothing
        };

        struct HostParameter {
            std::wstring_view name;       ///< Full name, lower case
            std::wstring_view shortest;   ///< Shortest abbreviation the host accepts
            HostParameterKind kind;
        };

        /// powershell.exe (Windows PowerShell 5.1). Its native host also reads -Version and
        /// -PSConsoleFile, from the first argument only (ReadPowerShellCommandLine).
        constexpr HostParameter WINDOWS_POWERSHELL_PARAMETERS[] = {
            { L"help", L"h", HostParameterKind::Stop },
            { L"?", L"?", HostParameterKind::Stop },
            { L"noexit", L"noe", HostParameterKind::Switch },
            { L"importsystemmodules", L"imp", HostParameterKind::Switch },
            { L"noprofile", L"nop", HostParameterKind::Switch },
            { L"nologo", L"nol", HostParameterKind::Switch },
            { L"noninteractive", L"noni", HostParameterKind::Switch },
            { L"servermode", L"s", HostParameterKind::Switch },
            { L"namedpipeservermode", L"nam", HostParameterKind::Switch },
            { L"configurationname", L"config", HostParameterKind::Value },
            { L"command", L"c", HostParameterKind::Command },
            { L"windowstyle", L"w", HostParameterKind::WindowStyle },
            { L"file", L"f", HostParameterKind::File },
            { L"outputformat", L"o", HostParameterKind::Value },
            { L"of", L"o", HostParameterKind::Value },
            { L"inputformat", L"i", HostParameterKind::Value },
            { L"if", L"i", HostParameterKind::Value },
            { L"executionpolicy", L"ex", HostParameterKind::Value },
            { L"ep", L"ep", HostParameterKind::Value },
            { L"encodedcommand", L"e", HostParameterKind::EncodedCommand },
            { L"ec", L"e", HostParameterKind::EncodedCommand },
            { L"encodedarguments", L"encodeda", HostParameterKind::Value },
            { L"ea", L"ea", HostParameterKind::Value },
            { L"sta", L"s", HostParameterKind::Switch },
            { L"mta", L"mta", HostParameterKind::Switch },
            { L"workingdirectory", L"wo", HostParameterKind::Value },
            { L"wd", L"wd", HostParameterKind::Value },
        };

        /// pwsh.exe (PowerShell 7)
        constexpr HostParameter POWERSHELL_7_PARAMETERS[] = {
            { L"version", L"v", HostParameterKind::Stop },
            { L"help", L"h", HostParameterKind::Stop },
            { L"?", L"?", HostParameterKind::Stop },
            { L"login", L"l", HostParameterKind::Switch },
            { L"noexit", L"noe", HostParameterKind::Switch },
            { L"noprofile", L"nop", HostParameterKind::Switch },
            { L"nologo", L"nol", HostParameterKind::Switch },
            { L"noninteractive", L"noni", HostParameterKind::Switch },
            { L"socketservermode", L"so", HostParameterKind::Switch },
            { L"v2socketservermode", L"v2so", HostParameterKind::Switch },
            { L"servermode", L"s", HostParameterKind::Switch },
            { L"namedpipeservermode", L"nam", HostParameterKind::Switch },
            { L"sshservermode", L"sshs", HostParameterKind::Switch },
            { L"noprofileloadtime", L"noprofileloadtime", HostParameterKind::Switch },
            { L"interactive", L"i", HostParameterKind::Switch },
            { L"configurationfile", L"configurationfile", HostParameterKind::Value },
            { L"configurationname", L"config", HostParameterKind::Value },
            { L"custompipename", L"cus", HostParameterKind::Value },
            { L"commandwithargs", L"commandwithargs", HostParameterKind::CommandWithArgs },
            { L"cwa", L"cwa", HostParameterKind::CommandWithArgs },
            { L"command", L"c", HostParameterKind::Command },
            { L"windowstyle", L"w", HostParameterKind::WindowStyle },
            { L"file", L"f", HostParameterKind::File },
            { L"outputformat", L"o", HostParameterKind::Value },
            { L"of", L"o", HostParameterKind::Value },
            { L"inputformat", L"inp", HostParameterKind::Value },
            { L"if", L"if", HostParameterKind::Value },
            { L"executionpolicy", L"ex", HostParameterKind::Value },
            { L"ep", L"ep", HostParameterKind::Value },
            { L"encodedcommand", L"e", HostParameterKind::EncodedCommand },
            { L"ec", L"e", HostParameterKind::EncodedCommand },
            { L"encodedarguments", L"encodeda", HostParameterKind::Value },
            { L"ea", L"ea", HostParameterKind::Value },
            { L"settingsfile", L"settings", HostParameterKind::Value },
            { L"sta", L"sta", HostParameterKind::Switch },
            { L"mta", L"mta", HostParameterKind::Switch },
            { L"workingdirectory", L"wo", HostParameterKind::Value },
            { L"wd", L"wd", HostParameterKind::Value },
            { L"removeworkingdirectorytrailingcharacter", L"removeworkingdirectorytrailingcharacter",
              HostParameterKind::Switch },
            { L"token", L"to", HostParameterKind::Value },
            { L"utctimestamp", L"utc", HostParameterKind::Value },
        };

        wchar_t FoldAscii(wchar_t ch) noexcept {
            return (ch >= L'A' && ch <= L'Z') ? static_cast<wchar_t>(ch - L'A' + L'a') : ch;
        }

        bool IsParameterDash(wchar_t ch) noexcept {
            return ch == L'-' || ch == L'\u2013' || ch == L'\u2014' || ch == L'\u2015';
        }

        std::wstring_view TrimBlanks(std::wstring_view text) noexcept {
            while (!text.empty() && (text.front() == L' ' || text.front() == L'\t')) text.remove_prefix(1);
            while (!text.empty() && (text.back() == L' ' || text.back() == L'\t')) text.remove_suffix(1);
            return text;
        }

        /// The name in an argument that is a parameter, without its '-', '/' or Unicode dash.
        /// pwsh also drops a second dash of the same kind ("--e"); Windows PowerShell does not.
        std::optional<std::wstring_view> ParameterKey(std::wstring_view argument, bool secondDash) noexcept {
            if (argument.empty() || (!IsParameterDash(argument.front()) && argument.front() != L'/')) {
                return std::nullopt;
            }
            const wchar_t first = argument.front();
            std::wstring_view key = argument.substr(1);
            if (secondDash && IsParameterDash(first) && !key.empty() && key.front() == first) {
                key.remove_prefix(1);
            }
            return key;
        }

        /// The hosts' own rule: the key is a prefix of the name, letters compared without
        /// case, at least as long as the shortest abbreviation
        bool MatchesParameter(std::wstring_view key, std::wstring_view name, std::wstring_view shortest) noexcept {
            if (key.size() < shortest.size() || key.size() > name.size()) {
                return false;
            }
            for (size_t i = 0; i < key.size(); ++i) {
                if (FoldAscii(key[i]) != name[i]) return false;
            }
            return true;
        }

        const HostParameter* FindHostParameter(std::span<const HostParameter> table, std::wstring_view key) noexcept {
            for (const auto& parameter : table) {
                if (MatchesParameter(key, parameter.name, parameter.shortest)) return &parameter;
            }
            return nullptr;
        }

        bool IsEncodedCommandKey(std::wstring_view key) noexcept {
            return MatchesParameter(key, L"encodedcommand", L"e") || MatchesParameter(key, L"ec", L"e");
        }

        bool ContainsFolded(std::wstring_view text, std::wstring_view lowerNeedle) noexcept {
            for (size_t at = 0; at + lowerNeedle.size() <= text.size(); ++at) {
                size_t i = 0;
                while (i < lowerNeedle.size() && FoldAscii(text[at + i]) == lowerNeedle[i]) ++i;
                if (i == lowerNeedle.size()) return true;
            }
            return false;
        }

        /// Arguments as the C runtime splits a command line: the program name up to its
        /// closing quote or the first blank; then blank-separated arguments in which quotes
        /// group, 2n backslashes before a quote are n backslashes and the quote groups,
        /// 2n+1 are n and a literal quote, and "" inside quotes is a literal quote
        std::vector<std::wstring> SplitArguments(std::wstring_view line) {
            const auto blank = [](wchar_t ch) { return ch == L' ' || ch == L'\t'; };
            std::vector<std::wstring> arguments;
            size_t pos = 0;
            std::wstring program;
            if (pos < line.size() && line[pos] == L'"') {
                ++pos;
                while (pos < line.size() && line[pos] != L'"') program += line[pos++];
                if (pos < line.size()) ++pos;
            }
            else {
                while (pos < line.size() && !blank(line[pos])) program += line[pos++];
            }
            arguments.push_back(std::move(program));
            for (;;) {
                while (pos < line.size() && blank(line[pos])) ++pos;
                if (pos >= line.size()) break;
                std::wstring argument;
                bool quoted = false;
                while (pos < line.size() && (quoted || !blank(line[pos]))) {
                    size_t backslashes = 0;
                    while (pos < line.size() && line[pos] == L'\\') {
                        ++backslashes;
                        ++pos;
                    }
                    if (pos < line.size() && line[pos] == L'"') {
                        argument.append(backslashes / 2, L'\\');
                        if (backslashes % 2 == 1) {
                            argument += L'"';
                            ++pos;
                        }
                        else if (quoted && pos + 1 < line.size() && line[pos + 1] == L'"') {
                            argument += L'"';
                            pos += 2;
                        }
                        else {
                            quoted = !quoted;
                            ++pos;
                        }
                    }
                    else {
                        argument.append(backslashes, L'\\');
                        if (pos < line.size() && (quoted || !blank(line[pos]))) argument += line[pos++];
                    }
                }
                arguments.push_back(std::move(argument));
            }
            return arguments;
        }

        std::wstring JoinArguments(const std::vector<std::wstring>& arguments, size_t from) {
            std::wstring joined;
            for (size_t i = from; i < arguments.size(); ++i) {
                if (i > from) joined += L' ';
                joined += arguments[i];
            }
            return joined;
        }

        /// Base64 as the hosts decode -EncodedCommand (Convert.FromBase64String): white space
        /// ignored, the 64 symbols, '=' only as final padding, 4n symbols in all
        std::optional<std::vector<uint8_t>> DecodeBase64(std::wstring_view text) {
            std::vector<uint8_t> bytes;
            uint32_t accumulator = 0;
            int bits = 0;
            size_t symbols = 0;
            size_t padding = 0;
            for (const wchar_t ch : text) {
                if (ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n') continue;
                int value = -1;
                if (ch >= L'A' && ch <= L'Z') value = ch - L'A';
                else if (ch >= L'a' && ch <= L'z') value = ch - L'a' + 26;
                else if (ch >= L'0' && ch <= L'9') value = ch - L'0' + 52;
                else if (ch == L'+') value = 62;
                else if (ch == L'/') value = 63;
                else if (ch == L'=') {
                    ++padding;
                    ++symbols;
                    continue;
                }
                else return std::nullopt;
                if (padding != 0) return std::nullopt;   // data after the padding
                ++symbols;
                accumulator = (accumulator << 6) | static_cast<uint32_t>(value);
                bits += 6;
                if (bits >= 8) {
                    bits -= 8;
                    bytes.push_back(static_cast<uint8_t>((accumulator >> bits) & 0xFFu));
                    accumulator &= (1u << bits) - 1u;
                }
            }
            if (symbols == 0 || symbols % 4 != 0 || padding > 2) {
                return std::nullopt;
            }
            return bytes;
        }

        /// The hosts run the decoded value as UTF-16LE script text. Another program's
        /// "-e <value>" argument does not decode to that: more than half of its code units
        /// would have to be printable ASCII.
        bool IsUtf16Text(const std::vector<uint8_t>& bytes) noexcept {
            if (bytes.size() < 2 || bytes.size() % 2 != 0) {
                return false;
            }
            size_t text = 0;
            for (size_t i = 0; i + 1 < bytes.size(); i += 2) {
                const unsigned unit = bytes[i] | (static_cast<unsigned>(bytes[i + 1]) << 8);
                if ((unit >= 0x20 && unit <= 0x7E) || (unit >= 0x09 && unit <= 0x0D)) ++text;
            }
            return text * 2 > bytes.size() / 2;
        }

        /// -WindowStyle's value as the hosts convert it: Hidden, any prefix of it, or 1
        bool IsHiddenWindowStyle(std::wstring_view value) noexcept {
            value = TrimBlanks(value);
            if (!value.empty() && value.find_first_not_of(L"0123456789") == std::wstring_view::npos) {
                const size_t first = value.find_first_not_of(L'0');
                return first != std::wstring_view::npos && value.substr(first) == L"1";
            }
            return MatchesParameter(value, L"hidden", L"h");
        }

        /// An argument PowerShell reads as -EncodedCommand, followed by base64 of UTF-16LE
        /// text, anywhere in the text: how a wrapper (cmd /c, schtasks /tr, Start-Process in
        /// a command) or a renamed copy of a host passes an encoded command on. Quotes,
        /// brackets and command separators split arguments here as blanks do.
        bool PassesOnEncodedCommand(std::wstring_view text) {
            const auto separator = [](wchar_t ch) {
                return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n' || ch == L'"' || ch == L'\'' ||
                       ch == L'(' || ch == L')' || ch == L',' || ch == L';' || ch == L'`' || ch == L'[' ||
                       ch == L']' || ch == L'{' || ch == L'}' || ch == L'|' || ch == L'&' || ch == L'<' ||
                       ch == L'>';
            };
            std::vector<std::wstring_view> tokens;
            for (size_t pos = 0; pos < text.size();) {
                while (pos < text.size() && separator(text[pos])) ++pos;
                const size_t start = pos;
                while (pos < text.size() && !separator(text[pos])) ++pos;
                if (pos > start) tokens.push_back(text.substr(start, pos - start));
            }
            for (size_t i = 0; i + 1 < tokens.size(); ++i) {
                const auto key = ParameterKey(tokens[i], true);
                if (!key || !IsEncodedCommandKey(*key)) continue;
                const auto bytes = DecodeBase64(tokens[i + 1]);
                if (bytes && IsUtf16Text(*bytes)) return true;
            }
            return false;
        }
    }

    PowerShellCommandLine ProcessEvasionDetector::ReadPowerShellCommandLine(
        std::wstring_view imagePath,
        std::wstring_view commandLine
    ) noexcept {
        PowerShellCommandLine read;
        try {
            read.base64Decode = ContainsFolded(commandLine, L"frombase64");
            const std::vector<std::wstring> arguments = SplitArguments(commandLine);
            const std::wstring host = LowerAscii(FileNameOf(imagePath.empty() ? std::wstring_view(arguments.front()) : imagePath));
            const bool windowsPowerShell = (host == L"powershell.exe" || host == L"powershell");
            const bool powerShell7 = (host == L"pwsh.exe" || host == L"pwsh");
            if (!windowsPowerShell && !powerShell7) {
                read.encodedCommand = PassesOnEncodedCommand(commandLine);
                return read;
            }

            const std::span<const HostParameter> table = windowsPowerShell
                ? std::span<const HostParameter>(WINDOWS_POWERSHELL_PARAMETERS)
                : std::span<const HostParameter>(POWERSHELL_7_PARAMETERS);
            std::wstring commandText;
            bool done = false;
            for (size_t i = 1; i < arguments.size() && !done; ++i) {
                const std::wstring_view argument = TrimBlanks(arguments[i]);
                if (argument.empty()) {
                    continue;   // both hosts skip an empty argument
                }
                const auto key = ParameterKey(argument, powerShell7);
                if (windowsPowerShell && i == 1 && key &&
                    (MatchesParameter(*key, L"version", L"v") || MatchesParameter(*key, L"psconsolefile", L"psc"))) {
                    ++i;   // read with its value by the native host, from the first argument only
                    continue;
                }
                const HostParameter* parameter = key ? FindHostParameter(table, *key) : nullptr;
                if (!parameter) {
                    // Not one of the host's parameters: Windows PowerShell runs the rest of the
                    // line as the command; pwsh takes it as the script file and runs no command
                    if (windowsPowerShell) commandText = JoinArguments(arguments, i);
                    break;
                }
                switch (parameter->kind) {
                case HostParameterKind::Switch:
                    break;
                case HostParameterKind::Value:
                    ++i;
                    break;
                case HostParameterKind::WindowStyle:
                    if (i + 1 < arguments.size() && IsHiddenWindowStyle(arguments[i + 1])) read.hiddenWindow = true;
                    ++i;
                    break;
                case HostParameterKind::EncodedCommand:
                    if (i + 1 < arguments.size() && DecodeBase64(arguments[i + 1])) read.encodedCommand = true;
                    ++i;
                    break;
                case HostParameterKind::Command:
                    commandText = JoinArguments(arguments, i + 1);
                    done = true;
                    break;
                case HostParameterKind::CommandWithArgs:
                    if (i + 1 < arguments.size()) commandText = arguments[i + 1];
                    done = true;
                    break;
                case HostParameterKind::File:
                case HostParameterKind::Stop:
                    done = true;
                    break;
                }
            }
            if (!read.encodedCommand && !commandText.empty()) {
                read.encodedCommand = PassesOnEncodedCommand(commandText);
            }
        }
        catch (...) {
            // What was read before an allocation failure is kept
        }
        return read;
    }

    void ProcessEvasionDetector::CheckInjectionTechniques(
        HANDLE hProcess,
        ProcessEvasionResult& result
    ) noexcept {
        try {
            // Classic DLL injection
            if (result.injectionInfo.hasRemoteThreads && !result.injectionInfo.injectedDLLs.empty()) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::INJ_ClassicDLLInjection);
                detection.severity = ProcessEvasionSeverity::High;
                detection.confidence = 0.85;
                detection.description = L"Classic DLL injection detected";
                detection.technicalDetails = std::format(L"{} remote threads, {} suspicious DLLs",
                    result.injectionInfo.injectedThreadCount,
                    result.injectionInfo.injectedDLLs.size());

                AddDetection(result, std::move(detection));
            }

            // RWX memory regions (shellcode)
            if (!result.injectionInfo.rwxMemoryAddresses.empty()) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::CODE_SuspiciousMemoryAlloc);
                detection.severity = ProcessEvasionSeverity::Critical;
                detection.confidence = 0.95;
                detection.description = L"RWX memory regions detected (potential shellcode)";
                detection.technicalDetails = std::format(L"{} RWX regions found",
                    result.injectionInfo.rwxMemoryAddresses.size());

                AddDetection(result, std::move(detection));
            }

            // Process hollowing
            if (result.injectionInfo.hasHollowedImage) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::INJ_ProcessHollowing);
                detection.severity = ProcessEvasionSeverity::Critical;
                detection.confidence = 0.9;
                detection.description = L"Process hollowing detected";
                detection.technicalDetails = L"Process image appears to be replaced";

                AddDetection(result, std::move(detection));
            }

            // Reflective DLL injection
            if (result.injectionInfo.method == InjectionMethod::ReflectiveDLL) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::INJ_ReflectiveDLLInjection);
                detection.severity = ProcessEvasionSeverity::Critical;
                detection.confidence = 0.9;
                detection.description = L"Reflective DLL injection detected";
                detection.technicalDetails = L"Floating PE header found in private memory";

                AddDetection(result, std::move(detection));
            }
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"CheckInjectionTechniques: Exception");
        }
    }

    void ProcessEvasionDetector::CheckMasqueradingTechniques(
        HANDLE hProcess,
        uint32_t processId,
        ProcessEvasionResult& result
    ) noexcept {
        try {
            // Path anomaly
            if (result.masqueradingInfo.hasPathAnomaly) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::MASK_PathAnomaly);
                detection.severity = ProcessEvasionSeverity::High;
                detection.confidence = 0.9;
                detection.description = L"Process path anomaly detected";
                detection.technicalDetails = std::format(L"Expected: {}, Actual: {}",
                    result.masqueradingInfo.expectedPath,
                    result.masqueradingInfo.actualPath);

                AddDetection(result, std::move(detection));
            }

            // Parent spoofing
            if (result.masqueradingInfo.hasParentSpoof) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::MASK_ParentProcessSpoofing);
                detection.severity = ProcessEvasionSeverity::High;
                detection.confidence = 0.85;
                detection.description = L"Parent process spoofing detected";
                detection.technicalDetails = std::format(L"Expected parent: {}, Actual: {}",
                    result.masqueradingInfo.expectedParent,
                    result.masqueradingInfo.actualParent);

                AddDetection(result, std::move(detection));
            }

            // Signature failure
            if (result.masqueradingInfo.hasSignatureFailure) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::MASK_SignatureValidationFailure);
                detection.severity = ProcessEvasionSeverity::Medium;
                detection.confidence = 0.7;
                detection.description = L"Digital signature validation failed";

                AddDetection(result, std::move(detection));
            }
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"CheckMasqueradingTechniques: Exception");
        }
    }

    void ProcessEvasionDetector::CheckAntiDebugTechniques(
        HANDLE hProcess,
        ProcessEvasionResult& result
    ) noexcept {
        try {
            // Debugger present
            if (result.antiDebugInfo.isDebuggerPresent) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::ANTI_CheckRemoteDebugger);
                detection.severity = ProcessEvasionSeverity::Medium;
                detection.confidence = 0.8;
                detection.description = L"Debugger presence check detected";

                AddDetection(result, std::move(detection));
            }

            // Hardware breakpoints
            if (result.antiDebugInfo.hasHardwareBreakpoints) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::ANTI_HardwareBreakpointDetection);
                detection.severity = ProcessEvasionSeverity::Medium;
                detection.confidence = 0.75;
                detection.description = L"Hardware breakpoint detection";

                AddDetection(result, std::move(detection));
            }

            // Debug privilege: enabled at run time, not merely held (task 418)
            if (result.antiDebugInfo.debugPrivilegeEnabledAtRuntime) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::PRIV_SeDebugPrivilege);
                detection.severity = ProcessEvasionSeverity::High;
                detection.confidence = 0.8;
                detection.description = L"SeDebugPrivilege enabled at run time";
                detection.technicalDetails =
                    L"disabled or absent in an earlier sample of this process, enabled now";

                AddDetection(result, std::move(detection));
            }

            // TLS callbacks that run an anti-debug check (task 418)
            if (!result.antiDebugInfo.tlsCallbackAntiDebug.empty()) {
                ProcessDetectedTechnique detection(ProcessEvasionTechnique::ANTI_TLSCallbackAntiDebug);
                detection.severity = ProcessEvasionSeverity::Medium;
                detection.confidence = 0.7;
                detection.description = L"TLS callback runs an anti-debug check";
                for (const auto& finding : result.antiDebugInfo.tlsCallbackAntiDebug) {
                    if (!detection.technicalDetails.empty()) detection.technicalDetails += L"; ";
                    detection.technicalDetails += finding;
                }
                AddDetection(result, std::move(detection));
            }

            // Add detected techniques from deep analysis
            for (const auto& tech : result.antiDebugInfo.detectedTechniques) {
                if (tech.find(L"RDTSC") != std::wstring::npos) {
                    ProcessDetectedTechnique detection(ProcessEvasionTechnique::ANTI_TimingBasedDebuggerDetection);
                    detection.severity = ProcessEvasionSeverity::High;
                    detection.confidence = 0.8;
                    detection.description = L"Timing-based debugger detection";
                    detection.technicalDetails = tech;
                    AddDetection(result, std::move(detection));
                }
            }
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"CheckAntiDebugTechniques: Exception");
        }
    }

    void ProcessEvasionDetector::CalculateEvasionScore(ProcessEvasionResult& result) noexcept {
        try {
            float score = 0.0f;

            // Weight by technique severity
            for (const auto& detection : result.detectedTechniques) {
                float severityWeight = 1.0f;
                switch (detection.severity) {
                case ProcessEvasionSeverity::Low: severityWeight = 10.0f; break;
                case ProcessEvasionSeverity::Medium: severityWeight = 25.0f; break;
                case ProcessEvasionSeverity::High: severityWeight = 50.0f; break;
                case ProcessEvasionSeverity::Critical: severityWeight = 75.0f; break;
                default: severityWeight = 15.0f; break;
                }

                score += (severityWeight * static_cast<float>(detection.confidence));
            }

            result.evasionScore = std::min(score, 100.0f);
            result.isEvasive = (result.evasionScore >= ProcessEvasionConstants::MIN_EVASION_SCORE);
            result.totalDetections = static_cast<uint32_t>(result.detectedTechniques.size());

            // Determine max severity
            for (const auto& detection : result.detectedTechniques) {
                if (detection.severity > result.maxSeverity) {
                    result.maxSeverity = detection.severity;
                }
            }

            // Determine confidence level
            if (result.evasionScore >= ProcessEvasionConstants::HIGH_CONFIDENCE_THRESHOLD) {
                result.confidenceLevel = L"High";
            }
            else if (result.evasionScore >= ProcessEvasionConstants::MIN_EVASION_SCORE) {
                result.confidenceLevel = L"Medium";
            }
            else if (result.evasionScore >= 30.0f) {
                result.confidenceLevel = L"Low";
            }
            else {
                result.confidenceLevel = L"Very Low";
            }
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"CalculateEvasionScore: Exception");
        }
    }

    void ProcessEvasionDetector::AddDetection(
        ProcessEvasionResult& result,
        ProcessDetectedTechnique detection
    ) noexcept {
        try {
            // Set category bit
            const auto techIdx = static_cast<uint32_t>(detection.technique);
            if (techIdx < 256) {
                result.detectedCategories |= (1u << (techIdx / 50)); // Category index
            }

            // Update statistics
            m_impl->m_stats.totalDetections++;

            const auto catIdx = (techIdx / 50) % 8;
            m_impl->m_stats.categoryDetections[catIdx]++;

            // Snapshot callback under lock to prevent data race with Set/ClearDetectionCallback
            ProcessDetectionCallback callbackCopy;
            {
                std::shared_lock lock(m_impl->m_mutex);
                callbackCopy = m_impl->m_detectionCallback;
            }

            if (callbackCopy) {
                try {
                    callbackCopy(result.processId, detection);
                }
                catch (...) {
                    // Swallow callback exceptions
                }
            }

            result.detectedTechniques.push_back(std::move(detection));
        }
        catch (...) {
            SS_LOG_ERROR(LOG_CATEGORY, L"AddDetection: Exception");
        }
    }

    void ProcessEvasionDetector::UpdateCache(
        uint32_t processId,
        const ProcessEvasionResult& result
    ) noexcept {
        try {
            std::unique_lock lock(m_impl->m_mutex);

            // Enforce cache size limit
            if (m_impl->m_resultCache.size() >= ProcessEvasionConstants::MAX_TRACKED_PROCESSES) {
                // Remove oldest entry
                auto oldest = m_impl->m_resultCache.begin();
                for (auto it = m_impl->m_resultCache.begin(); it != m_impl->m_resultCache.end(); ++it) {
                    if (it->second.timestamp < oldest->second.timestamp) {
                        oldest = it;
                    }
                }
                m_impl->m_resultCache.erase(oldest);
            }

            Impl::CacheEntry entry;
            entry.result = result;
            entry.timestamp = std::chrono::steady_clock::now();

            m_impl->m_resultCache[processId] = std::move(entry);
        }
        catch (...) {
            // Cache update failure is non-fatal
        }
    }

} // namespace ShadowStrike::AntiEvasion
