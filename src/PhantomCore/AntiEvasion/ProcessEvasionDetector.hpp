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
 * @file ProcessEvasionDetector.hpp
 * @brief Enterprise-grade detection of process-based evasion techniques
 *
 * ShadowStrike AntiEvasion - Process Evasion Detection Module
 * Copyright (c) 2026 ShadowStrike Security Suite. All rights reserved.
 *
 * This module provides comprehensive detection of malware using process manipulation
 * and injection techniques to evade detection and analysis.
 *
 * =============================================================================
 * DETECTED TECHNIQUES (MITRE ATT&CK T1055 - Process Injection)
 * =============================================================================
 *
 * 1. PROCESS INJECTION:
 *    - Classic DLL injection (CreateRemoteThread + LoadLibrary)
 *    - Reflective DLL injection (manual PE loading)
 *    - Process hollowing (RunPE technique)
 *    - Thread hijacking (SuspendThread + SetThreadContext)
 *    - APC injection (QueueUserAPC)
 *    - AtomBombing (NtQueueApcThread + GlobalAddAtom)
 *    - Process Doppelganging (NTFS transactions)
 *    - Process Herpaderping (obscure file mapping)
 *
 * 2. CODE INJECTION DETECTION:
 *    - Suspicious memory allocations (VirtualAllocEx with RWX)
 *    - Cross-process memory writes (WriteProcessMemory)
 *    - Remote thread creation (CreateRemoteThread, NtCreateThreadEx)
 *    - Shellcode pattern detection in process memory
 *    - Hook detection in system DLLs
 *    - IAT (Import Address Table) hooking
 *    - Inline hooking (function prologue modification)
 *
 * 3. PROCESS MASQUERADING:
 *    - Legitimate process name abuse (svchost.exe, explorer.exe)
 *    - Parent process spoofing (wrong parent PID)
 *    - Process path anomalies (svchost.exe not in System32)
 *    - Command line inconsistencies
 *    - Digital signature validation failures
 *
 * 4. ANTI-DEBUGGING:
 *    - IsDebuggerPresent checks
 *    - CheckRemoteDebuggerPresent usage
 *    - NtQueryInformationProcess (ProcessDebugPort)
 *    - Debug object detection (NtQueryObject)
 *    - Hardware breakpoint detection (debug registers DR0-DR7)
 *    - Software breakpoint detection (0xCC opcode scanning)
 *    - Timing-based debugger detection
 *    - Parent process debugger check
 *
 * 5. PROCESS ENUMERATION EVASION:
 *    - Hidden processes (rootkit techniques)
 *    - DKOM (Direct Kernel Object Manipulation)
 *    - PEB (Process Environment Block) manipulation
 *    - Process name randomization
 *    - Temporary process creation/deletion
 *
 * 6. PRIVILEGE ESCALATION:
 *    - SeDebugPrivilege acquisition
 *    - Token manipulation (impersonation)
 *    - UAC bypass techniques
 *    - Process integrity level anomalies
 *    - SYSTEM process impersonation
 *
 * =============================================================================
 * ARCHITECTURE
 * =============================================================================
 *
 * ┌─────────────────────────────────────────────────────────────────────────┐
 * │                     ProcessEvasionDetector                              │
 * ├─────────────────────────────────────────────────────────────────────────┤
 * │  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐         │
 * │  │ Injection       │  │ Masquerading    │  │ Anti-Debug      │         │
 * │  │ - DLL inject    │  │ - Name abuse    │  │ - Debugger chk  │         │
 * │  │ - Hollowing     │  │ - Parent spoof  │  │ - Breakpoints   │         │
 * │  │ - APC/Atom      │  │ - Path anomaly  │  │ - Timing        │         │
 * │  └─────────────────┘  └─────────────────┘  └─────────────────┘         │
 * │           │                   │                   │                     │
 * │  ┌─────────────────┐  ┌─────────────────┐  ┌─────────────────┐         │
 * │  │ Code Injection  │  │ Privilege Esc   │  │ Enumeration     │         │
 * │  │ - RWX memory    │  │ - SeDebug       │  │ - Hidden proc   │         │
 * │  │ - Remote thread │  │ - Token manip   │  │ - PEB manip     │         │
 * │  │ - Hooks (IAT)   │  │ - UAC bypass    │  │ - DKOM          │         │
 * │  └─────────────────┘  └─────────────────┘  └─────────────────┘         │
 * │           │                   │                   │                     │
 * │           └───────────────────┼───────────────────┘                     │
 * │                               ▼                                         │
 * │                    ┌─────────────────────┐                              │
 * │                    │   Scoring Engine    │                              │
 * │                    │  - Weight system    │                              │
 * │                    │  - Correlation      │                              │
 * │                    │  - Threshold calc   │                              │
 * │                    └─────────────────────┘                              │
 * │                               │                                         │
 * │                               ▼                                         │
 * │                    ┌─────────────────────┐                              │
 * │                    │  Result Aggregator  │                              │
 * │                    │  - MITRE mapping    │                              │
 * │                    │  - Severity         │                              │
 * │                    └─────────────────────┘                              │
 * └─────────────────────────────────────────────────────────────────────────┘
 *
 * @note Thread-safe for all public methods.
 * @note Requires administrator privileges for full detection capabilities.
 *
 * @author ShadowStrike Security Team
 * @copyright (c) 2026 ShadowStrike Security Suite. All rights reserved.
 */

#pragma once

// ============================================================================
// INFRASTRUCTURE INCLUDES
// ============================================================================
#include "../Utils/ProcessUtils.hpp"
#include "../Utils/SystemUtils.hpp"
#include "../Utils/FileUtils.hpp"

// ============================================================================
// STANDARD LIBRARY INCLUDES
// ============================================================================
#include <atomic>
#include <array>
#include <bitset>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifdef _WIN32
#  ifndef NOMINMAX
#    define NOMINMAX
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <Windows.h>
#endif

namespace ShadowStrike::AntiEvasion {

    // ========================================================================
    // FORWARD DECLARATIONS
    // ========================================================================

    class ProcessEvasionDetector;
    struct ProcessEvasionResult;
    struct ProcessInjectionInfo;

    // ========================================================================
    // CONSTANTS
    // ========================================================================

    namespace ProcessEvasionConstants {
        /// @brief Maximum processes to track
        inline constexpr size_t MAX_TRACKED_PROCESSES = 10000;

        /// @brief Maximum detections per process
        inline constexpr size_t MAX_DETECTIONS_PER_PROCESS = 100;

        /// @brief Cache TTL (seconds)
        inline constexpr uint32_t CACHE_TTL_SECONDS = 300;

        /**
         * @brief Default wall-clock ceiling for one AnalyzeProcess call, in ms.
         *
         * GENEROUS ON PURPOSE, because this is the on-demand default. The caller that
         * runs on the kernel's process-creation callback must pass its own remaining
         * slice instead of relying on this - see the note on
         * ProcessEvasionAnalysisConfig::timeoutMs.
         */
        inline constexpr uint32_t DEFAULT_ANALYSIS_TIMEOUT_MS = 30000;

        /// @brief Minimum evasion score for detection
        inline constexpr float MIN_EVASION_SCORE = 50.0f;

        /// @brief High confidence threshold
        inline constexpr float HIGH_CONFIDENCE_THRESHOLD = 80.0f;
    }

    // ========================================================================
    // ENUMERATIONS
    // ========================================================================

    /**
     * @brief Process evasion technique categories
     */
    enum class ProcessEvasionTechnique : uint16_t {
        Unknown = 0,

        // Injection (1-50)
        INJ_ClassicDLLInjection = 1,
        INJ_ReflectiveDLLInjection = 2,
        INJ_ProcessHollowing = 3,
        INJ_ThreadHijacking = 4,
        INJ_APCInjection = 5,
        INJ_AtomBombing = 6,
        INJ_ProcessDoppelganging = 7,
        INJ_ProcessHerpaderping = 8,
        INJ_EarlyBirdInjection = 9,
        INJ_ExtraWindowMemory = 10,

        // Code Injection Detection (51-100)
        CODE_SuspiciousMemoryAlloc = 51,
        CODE_CrossProcessWrite = 52,
        CODE_RemoteThreadCreation = 53,
        CODE_ShellcodePattern = 54,
        CODE_IATHooking = 55,
        CODE_InlineHooking = 56,
        CODE_VEHHooking = 57,
        CODE_TrampolineHook = 58,

        // Masquerading (101-150)
        MASK_LegitProcessNameAbuse = 101,
        MASK_ParentProcessSpoofing = 102,
        MASK_PathAnomaly = 103,
        MASK_CommandLineInconsistency = 104,
        MASK_SignatureValidationFailure = 105,
        MASK_DoubleExtension = 106,
        MASK_IconMismatch = 107,

        // Anti-Debugging (151-200)
        ANTI_IsDebuggerPresent = 151,
        ANTI_CheckRemoteDebugger = 152,
        ANTI_NtQueryInformationProcess = 153,
        ANTI_DebugObjectDetection = 154,
        ANTI_HardwareBreakpointDetection = 155,
        ANTI_SoftwareBreakpointDetection = 156,
        ANTI_TimingBasedDebuggerDetection = 157,
        ANTI_ParentProcessDebugger = 158,
        ANTI_SEHAntiDebug = 159,
        ANTI_OutputDebugString = 160,
        ANTI_TLSCallbackAntiDebug = 161,

        // Privilege Escalation (201-250)
        PRIV_SeDebugPrivilege = 201,
        PRIV_TokenManipulation = 202,
        PRIV_UACBypass = 203,
        PRIV_IntegrityLevelAnomaly = 204,
        PRIV_ImpersonationToken = 205,

        // Enumeration Evasion (251-300)
        ENUM_HiddenProcess = 251,
        ENUM_DKOM = 252,
        ENUM_PEBManipulation = 253,
        ENUM_ProcessNameRandomization = 254,
        ENUM_TemporaryProcessCreation = 255,
    };

    /**
     * @brief Injection method types
     */
    enum class InjectionMethod : uint8_t {
        Unknown = 0,
        ClassicDLL = 1,
        ReflectiveDLL = 2,
        ProcessHollowing = 3,
        ThreadHijacking = 4,
        APC = 5,
        AtomBombing = 6,
        Doppelganging = 7,
        Herpaderping = 8,
    };

    /**
     * @brief Process evasion severity
     */
    enum class ProcessEvasionSeverity : uint8_t {
        Low = 0,
        Medium = 1,
        High = 2,
        Critical = 3,
    };

    /**
     * @brief Analysis configuration flags
     */
    enum class ProcessAnalysisFlags : uint32_t {
        None = 0,
        CheckInjection = 1 << 0,
        CheckMasquerading = 1 << 1,
        CheckAntiDebug = 1 << 2,
        CheckPrivilegeEscalation = 1 << 3,
        CheckEnumeration = 1 << 4,
        CheckMemory = 1 << 5,
        CheckThreads = 1 << 6,
        CheckModules = 1 << 7,
        EnableCaching = 1 << 8,
        DeepAnalysis = 1 << 9,

        All = 0xFFFFFFFF,
        Default = CheckInjection | CheckMasquerading | CheckAntiDebug | EnableCaching,
    };

    // Bitwise operations for flags
    [[nodiscard]] constexpr ProcessAnalysisFlags operator|(ProcessAnalysisFlags a, ProcessAnalysisFlags b) noexcept {
        return static_cast<ProcessAnalysisFlags>(static_cast<uint32_t>(a) | static_cast<uint32_t>(b));
    }

    [[nodiscard]] constexpr ProcessAnalysisFlags operator&(ProcessAnalysisFlags a, ProcessAnalysisFlags b) noexcept {
        return static_cast<ProcessAnalysisFlags>(static_cast<uint32_t>(a) & static_cast<uint32_t>(b));
    }

    [[nodiscard]] constexpr bool HasFlag(ProcessAnalysisFlags flags, ProcessAnalysisFlags flag) noexcept {
        return (flags & flag) == flag;
    }

    // ========================================================================
    // STRUCTURES
    // ========================================================================

    /**
     * @brief Error information for process evasion operations
     */
    struct ProcessEvasionError {
        DWORD win32Code = 0;
        std::wstring message;
        std::wstring context;

        [[nodiscard]] bool IsError() const noexcept {
            return win32Code != 0 || !message.empty();
        }

        void Reset() noexcept {
            win32Code = 0;
            message.clear();
            context.clear();
        }
    };

    /**
     * @brief Detected evasion technique
     */
    struct ProcessDetectedTechnique {
        ProcessEvasionTechnique technique = ProcessEvasionTechnique::Unknown;
        ProcessEvasionSeverity severity = ProcessEvasionSeverity::Low;
        double confidence = 0.0;
        std::wstring description;
        std::wstring technicalDetails;
        std::chrono::system_clock::time_point timestamp;

        ProcessDetectedTechnique() = default;
        explicit ProcessDetectedTechnique(ProcessEvasionTechnique tech) : technique(tech) {
            timestamp = std::chrono::system_clock::now();
        }
    };

    /**
     * @brief Process injection detection information
     */
    struct ProcessInjectionInfo {
        bool hasInjection = false;
        InjectionMethod method = InjectionMethod::Unknown;
        uint32_t injectedThreadCount = 0;
        uint64_t suspiciousMemoryRegions = 0;
        std::vector<uint64_t> rwxMemoryAddresses;
        std::vector<std::wstring> injectedDLLs;
        bool hasRemoteThreads = false;
        bool hasHollowedImage = false;
        bool valid = false;
    };

    /**
     * @brief Process masquerading information
     */
    struct ProcessMasqueradingInfo {
        bool isMasquerading = false;
        std::wstring expectedPath;
        std::wstring actualPath;
        std::wstring expectedParent;
        std::wstring actualParent;
        bool hasPathAnomaly = false;
        bool hasParentSpoof = false;
        bool hasSignatureFailure = false;
        bool valid = false;
    };

    /**
     * @brief Anti-debugging detection information
     */
    struct AntiDebugInfo {
        bool hasAntiDebug = false;
        bool isDebuggerPresent = false;
        bool hasDebugPrivilege = false;
        bool hasHardwareBreakpoints = false;

        /// @brief NEVER WRITTEN AND NEVER READ - not merely unread, measured both ways.
        ///        Its sibling hasHardwareBreakpoints is produced and consumed; this one is
        ///        vocabulary only. Detecting a software breakpoint means finding a planted
        ///        0xCC in the target's code, which needs a cross-process code scan this
        ///        module does not perform. Kept as the named slot for that capability.
        bool hasSoftwareBreakpoints = false;
        std::vector<std::wstring> detectedTechniques;

        /// @brief Anti-debug code found in the image's TLS callbacks (task 418). A callback
        ///        is not evidence by being there: the MSVC CRT registers them for
        ///        thread_local variables, and msedgewebview2.exe has six. Only what
        ///        FindTlsCallbackAntiDebug finds in their code is.
        std::vector<std::wstring> tlsCallbackAntiDebug;

        /// @brief SeDebugPrivilege was not enabled in an earlier sample of this process and
        ///        is now (task 418). hasDebugPrivilege is only the token's state, which a
        ///        process receives from its creator: LocalSystem holds it enabled by default.
        bool debugPrivilegeEnabledAtRuntime = false;

        bool valid = false;
    };

    /**
     * @brief Memory region information
     */
    struct ProcessMemoryRegionInfo {
        uint64_t baseAddress = 0;
        uint64_t size = 0;
        uint32_t protection = 0;
        uint32_t type = 0;
        bool isExecutable = false;
        bool isWritable = false;
        bool isReadable = false;
        bool isSuspicious = false;
        std::wstring description;
    };

    /**
     * @brief Kernel-verified process context for enhanced evasion detection
     *
     * Populated from kernel PsSetCreateProcessNotifyRoutineEx callback —
     * tamper-proof data immune to user-mode API hooking.
     */
    struct ProcessKernelContext {
        /// @brief Kernel-verified image path
        std::wstring imagePath;

        /// @brief Kernel-verified command line
        std::wstring commandLine;

        /// @brief Kernel-reported parent PID (tamper-proof)
        uint32_t parentProcessId = 0;

        /// @brief Actual creating process ID (may differ from parent if PPID spoofed)
        uint32_t creatingProcessId = 0;

        /// @brief Creating thread ID
        uint32_t creatingThreadId = 0;

        /// @brief Whether kernel data is populated
        [[nodiscard]] bool hasKernelData() const noexcept {
            return !imagePath.empty() || parentProcessId != 0;
        }
    };

    /**
     * @brief Analysis configuration
     */
    struct ProcessEvasionAnalysisConfig {
        ProcessAnalysisFlags flags = ProcessAnalysisFlags::Default;
        uint32_t cacheTtlSeconds = ProcessEvasionConstants::CACHE_TTL_SECONDS;
        bool enableDeepScan = false;

        /**
         * @brief Wall-clock ceiling for one analysis, in milliseconds. 0 MEANS NO LIMIT.
         *
         * ZERO MEANS UNLIMITED, which is the convention this config family already uses -
         * MetamorphicAnalysisConfig, PackerConfig and the VM, Debugger, Network and
         * Environment evasion configs all read it that way. A caller that COMPUTES this
         * value from a remaining budget must therefore clamp it to at least 1, because a
         * computed zero inverts the bound into no bound at all. RealTimeProtection does
         * that with std::max<uint64_t>(1ULL, ...) for its siblings and now for this one.
         *
         * WHY THIS EXISTS. AnalyzeProcess had no deadline of any kind, while four of the
         * five evasion detectors on RealTimeProtection's process-creation path already
         * took one. That path is the callback the kernel blocks CreateProcess on; it
         * carries kProcessNotifyBudgetMs = 250 and the driver abandons the reply after
         * PN_VERDICT_REPLY_TIMEOUT_MS = 500. A single call can take three whole-system
         * snapshots, enumerate threads and modules, issue six cross-process reads, walk
         * the address space, and perform two WinVerifyTrust signature verifications that
         * can hit disk - and its caller asks for the deepest mode explicitly.
         *
         * The deadline is checked BETWEEN stages, never inside one, so a stage that has
         * started always completes and every finding it produced is kept. Coverage is
         * deferred rather than discarded, and result.analysisTruncated records that it
         * happened so no reader mistakes a bounded pass for a clean one.
         */
        uint32_t timeoutMs = ProcessEvasionConstants::DEFAULT_ANALYSIS_TIMEOUT_MS;

        /**
         * @brief RESERVED - DECLARED BUT READ BY NOTHING. Measured, not assumed.
         *
         * Neither field has a single reader anywhere in src or tests, comment-stripped and
         * member-qualified. They were evidently intended to bound the thread and module
         * walks this module performs, and they default to the EXPENSIVE setting, so the
         * walks always run in full.
         *
         * They are kept rather than deleted because an operator switch that narrows an
         * unbounded walk is real capability, and because the walks they would gate live in
         * file-scope helpers that do not receive this config - wiring them is a signature
         * change, not a flag read. The deadline above is what actually bounds the cost
         * today. Do NOT wire these to default false: that would reduce coverage rather
         * than bound latency, which is the one trade this project does not make.
         */
        bool checkAllThreads = true;
        bool checkAllModules = true;

        /// @brief Kernel-verified process context for enhanced masquerading/PPID detection
        std::optional<ProcessKernelContext> kernelContext;
    };

    /**
     * @brief Process evasion analysis result
     */
    struct ProcessEvasionResult {
        // Process information
        uint32_t processId = 0;
        std::wstring processName;
        std::wstring processPath;
        uint32_t parentProcessId = 0;

        /// @brief Parent image name. WRITTEN TWICE IN THIS MODULE AND READ BY NOTHING -
        ///        measured member-qualified across src and tests. Kept because parent
        ///        attribution belongs in an alert and the value is already resolved here;
        ///        it needs a consumer, not deletion.
        std::wstring parentProcessName;

        // Detection results
        bool isEvasive = false;
        float evasionScore = 0.0f;
        ProcessEvasionSeverity maxSeverity = ProcessEvasionSeverity::Low;

        /// @brief Human-readable confidence band. ASSIGNED TWELVE TIMES IN THIS MODULE AND
        ///        READ BY NOTHING in production - the only qualified read anywhere is a
        ///        same-named field in a VM detector test. RealTimeProtection consumes
        ///        isEvasive, evasionScore, maxSeverity, totalDetections and
        ///        detectedTechniques, and never this. Kept because a rendered band is what
        ///        an alert should show; it needs a consumer.
        std::wstring confidenceLevel;

        // Specific detection info
        ProcessInjectionInfo injectionInfo;
        ProcessMasqueradingInfo masqueradingInfo;
        AntiDebugInfo antiDebugInfo;
        std::vector<ProcessMemoryRegionInfo> suspiciousMemoryRegions;

        /// @brief Injection-related functions the image imports. CONTEXT, NOT EVIDENCE, and
        ///        scored by nothing (task 418): an import is a capability that browsers'
        ///        sandbox brokers, launchers and Microsoft's mavinject.exe share with
        ///        malware, and a process inspected at creation has used none of it.
        std::vector<std::wstring> injectionCapableImports;

        // Detected techniques
        std::vector<ProcessDetectedTechnique> detectedTechniques;
        uint32_t totalDetections = 0;
        uint32_t detectedCategories = 0; // Bitmask

        // Analysis metadata
        ProcessEvasionAnalysisConfig config;
        std::chrono::system_clock::time_point analysisStartTime;
        std::chrono::system_clock::time_point analysisEndTime;
        uint64_t analysisDurationMs = 0;
        bool analysisComplete = false;
        bool fromCache = false;

        /**
         * @brief True when config.timeoutMs stopped the analysis before every enabled
         *        stage ran.
         *
         * When this is true the findings present are real and were kept, but their ABSENCE
         * proves nothing - the file or process was not cleared, it was only partly
         * examined. So analysisComplete is derived from this flag, never asserted, and a
         * truncated result is never cached (task 420): the cache is keyed by pid with a
         * TTL, and a cached partial answer is returned as final to every later analysis of
         * that pid until it expires. DebuggerEvasionDetector follows the same rule.
         */
        bool analysisTruncated = false;

        /**
         * @brief Get technique with highest confidence
         */
        [[nodiscard]] const ProcessDetectedTechnique* GetHighestConfidence() const noexcept {
            if (detectedTechniques.empty()) return nullptr;

            const auto* best = &detectedTechniques[0];
            for (const auto& tech : detectedTechniques) {
                if (tech.confidence > best->confidence) {
                    best = &tech;
                }
            }
            return best;
        }
    };

    // ========================================================================
    // INLINE-HOOK EVIDENCE (task 418)
    // ========================================================================

    /**
     * @brief What the bytes of one probed system export in a target say about it.
     *
     * Decided by comparing the target's bytes with the module's own file at the same RVA,
     * base relocations applied, never by the shape of the first instruction: on x64,
     * kernel32.dll implements VirtualAlloc, VirtualProtect, WriteProcessMemory,
     * ReadProcessMemory, OpenProcess and IsDebuggerPresent as `jmp [rip+X]` forwarding
     * stubs into KERNELBASE.dll, byte-for-byte the same on disk and in every process.
     */
    enum class ProloguePatch : uint8_t {
        Unmodified = 0,   ///< Equal to the file
        Detour,           ///< Patched to a control transfer that leaves the module
        Breakpoint,       ///< Patched to a trap: INT3, INT 3, INT 2D, INT1 or UD2
        EarlyReturn,      ///< Patched to return before the function does its work
        Modified,         ///< Patched otherwise: a code-integrity finding, not a hook
    };

    /**
     * @brief Verdict on one probed export.
     */
    struct PrologueVerdict {
        ProloguePatch patch = ProloguePatch::Unmodified;
        size_t firstDifference = 0;    ///< Offset from the export of the first differing byte
        bool destinationKnown = false;
        uint64_t destination = 0;      ///< Where the patched code transfers to, when resolved

        [[nodiscard]] bool IsHook() const noexcept {
            return patch == ProloguePatch::Detour || patch == ProloguePatch::Breakpoint ||
                   patch == ProloguePatch::EarlyReturn;
        }
    };

    /**
     * @brief The bytes of one probed export in the target and in its module file.
     *
     * Both spans cover the same RVAs and start entryOffset bytes before the export, so a
     * short jump back into the hot-patch area in front of a function stays inside them.
     */
    struct PrologueWindow {
        std::span<const uint8_t> memory;   ///< The target's bytes
        std::span<const uint8_t> disk;     ///< The file's bytes, base relocations applied
        size_t entryOffset = 0;            ///< Index of the export's first byte in both spans
        uint64_t windowAddress = 0;        ///< Target address of memory[0]
    };

    /// @brief Reads one pointer of the target's width at an address; nullopt when unreadable.
    using TargetPointerReader = std::function<std::optional<uint64_t>(uint64_t address)>;

    /**
     * @brief Where the import slot of an unmodified forwarding stub points.
     */
    enum class StubSlotState : uint8_t {
        Expected = 0,   ///< Into the host module its import resolves to
        NotYetBound,    ///< Still the file's own thunk value: the loader has not bound it yet
        Redirected,     ///< Anywhere else: the slot was rewritten
    };

    /**
     * @brief One base relocation entry of a module file.
     */
    struct ImageRelocation {
        uint32_t rva = 0;
        uint16_t type = 0;   ///< IMAGE_REL_BASED_* (3 HIGHLOW, 10 DIR64)
    };

    /**
     * @brief Header fields that tell which file a mapped image was loaded from.
     */
    struct ImageIdentity {
        uint16_t machine = 0;
        uint32_t timeDateStamp = 0;
        uint32_t sizeOfImage = 0;
        uint32_t checkSum = 0;

        [[nodiscard]] bool operator==(const ImageIdentity&) const noexcept = default;
    };

    /**
     * @brief One inline-hook finding on a probed export.
     */
    struct InlineHookFinding {
        std::wstring function;               ///< e.g. "kernel32.dll!VirtualAlloc"
        ProloguePatch patch = ProloguePatch::Unmodified;
        bool slotRedirected = false;         ///< Unmodified forwarding stub whose import slot points elsewhere
        bool destinationKnown = false;
        uint64_t destination = 0;
        std::wstring details;

        [[nodiscard]] bool IsHook() const noexcept {
            return slotRedirected || patch == ProloguePatch::Detour ||
                   patch == ProloguePatch::Breakpoint || patch == ProloguePatch::EarlyReturn;
        }
    };

    /**
     * @brief Result of one inline-hook check of a process.
     *
     * An empty findings list means clean only for the exports counted in exportsCompared.
     * A process frozen inside its creation callback has no module list yet; it is reported
     * in notEvaluated, never as clean.
     */
    struct InlineHookScan {
        std::vector<InlineHookFinding> findings;
        uint32_t exportsCompared = 0;            ///< Probed exports compared with their file
        std::vector<std::wstring> notEvaluated;  ///< What could not be compared, and why

        [[nodiscard]] bool HasHook() const noexcept {
            for (const auto& finding : findings) {
                if (finding.IsHook()) return true;
            }
            return false;
        }
    };

    // ========================================================================
    // IMPORT-SLOT EVIDENCE (task 421)
    // ========================================================================

    /**
     * @brief What one import slot of a module holds, against what the loader binds it to.
     */
    enum class ImportSlotState : uint8_t {
        Bound = 0,     ///< The export the loader binds the import to
        NotYetBound,   ///< Still the file's own thunk: the loader has not bound it yet
        Redirected,    ///< Anything else: the slot was rewritten after binding
    };

    /**
     * @brief One rewritten import slot of a process's main image.
     */
    struct ImportSlotFinding {
        std::wstring import;              ///< e.g. "KERNEL32.dll!CreateFileW", as the image names it
        uint64_t value = 0;               ///< What the slot holds
        uint64_t expected = 0;            ///< The export the loader binds it to
        std::wstring destinationModule;   ///< The module holding value; empty when no image does
        /// value lies in a DLL the image imports by name from its own directory, outside the
        /// Windows directory: the application redirecting its own import (Chromium's
        /// msedge_elf.dll pins SetUnhandledExceptionFilter of msedgewebview2.exe this way)
        bool intoOwnModule = false;

        [[nodiscard]] bool IsHook() const noexcept { return !intoOwnModule; }
    };

    /**
     * @brief Result of one import-slot check of a process.
     *
     * An empty findings list means clean only for the slotsCompared slots. A process frozen
     * inside its creation callback has no module list yet; it is reported in notEvaluated.
     */
    struct ImportSlotScan {
        std::vector<ImportSlotFinding> findings;   ///< Redirected slots
        uint32_t slotsCompared = 0;                ///< Bound slots compared with their export
        std::vector<std::wstring> notEvaluated;    ///< What could not be compared, and why

        [[nodiscard]] bool HasHook() const noexcept {
            for (const auto& finding : findings) {
                if (finding.IsHook()) return true;
            }
            return false;
        }
    };

    // ========================================================================
    // TLS CALLBACK AND TOKEN EVIDENCE (task 418)
    // ========================================================================

    /**
     * @brief An image file to decode TLS callbacks from: bytes by RVA as the file holds them.
     */
    struct ImageCodeView {
        bool is64Bit = true;
        uint64_t imageBase = 0;                  ///< Preferred base: callback addresses are VAs from it
        uint32_t sizeOfImage = 0;
        uint32_t exceptionDirectoryRva = 0;      ///< x64 RUNTIME_FUNCTION table (.pdata)
        uint32_t exceptionDirectorySize = 0;
        std::unordered_map<uint32_t, std::string> importSlots;   ///< IAT slot RVA -> function name
        /// Copies up to size file bytes of the section holding rva, stopping at its raw end;
        /// returns the count copied.
        std::function<size_t(uint32_t rva, uint8_t* out, size_t size)> read;
    };

    /**
     * @brief SeDebugPrivilege as one sample of a token saw it.
     */
    struct PrivilegeSample {
        bool present = false;      ///< The token holds the privilege at all
        uint32_t attributes = 0;   ///< SE_PRIVILEGE_* attributes when present
    };

    // ========================================================================
    // COMMAND-LINE EVIDENCE (task 435)
    // ========================================================================

    /**
     * @brief What a command line asks PowerShell to run (ReadPowerShellCommandLine).
     */
    struct PowerShellCommandLine {
        bool encodedCommand = false;   ///< An -EncodedCommand a host decodes and runs, or one passed on
        bool base64Decode = false;     ///< FromBase64String: the command decodes base64 inline
        bool hiddenWindow = false;     ///< -WindowStyle Hidden: hides that a command runs, not what it runs

        /// @brief The command line hides what it runs. A hidden window alone does not.
        [[nodiscard]] bool IsObfuscated() const noexcept { return encodedCommand || base64Decode; }
    };

    // ========================================================================
    // CALLBACKS
    // ========================================================================

    using ProcessDetectionCallback = std::function<void(uint32_t processId, const ProcessDetectedTechnique& technique)>;

    // ========================================================================
    // MAIN DETECTOR CLASS
    // ========================================================================

    /**
     * @brief Enterprise-grade process evasion detector
     *
     * Thread-safe detector for process-based evasion techniques including
     * injection, masquerading, anti-debugging, and privilege escalation.
     */
    class ProcessEvasionDetector final {
    public:
        // ====================================================================
        // CONSTRUCTION / DESTRUCTION
        // ====================================================================

        ProcessEvasionDetector() noexcept;
        ~ProcessEvasionDetector();

        // Non-copyable, movable
        ProcessEvasionDetector(const ProcessEvasionDetector&) = delete;
        ProcessEvasionDetector& operator=(const ProcessEvasionDetector&) = delete;
        ProcessEvasionDetector(ProcessEvasionDetector&&) noexcept;
        ProcessEvasionDetector& operator=(ProcessEvasionDetector&&) noexcept;

        // ====================================================================
        // INITIALIZATION
        // ====================================================================

        /**
         * @brief Initialize detector
         */
        [[nodiscard]] bool Initialize(ProcessEvasionError* err = nullptr) noexcept;

        /**
         * @brief Shutdown detector
         */
        void Shutdown() noexcept;

        /**
         * @brief Check if initialized
         */
        [[nodiscard]] bool IsInitialized() const noexcept;

        // ====================================================================
        // PROCESS ANALYSIS
        // ====================================================================

        /**
         * @brief Analyze process for evasion techniques
         */
        [[nodiscard]] ProcessEvasionResult AnalyzeProcess(
            uint32_t processId,
            const ProcessEvasionAnalysisConfig& config = ProcessEvasionAnalysisConfig{},
            ProcessEvasionError* err = nullptr
        ) noexcept;

        /**
         * @brief Analyze process by handle
         */
        [[nodiscard]] ProcessEvasionResult AnalyzeProcess(
            HANDLE hProcess,
            const ProcessEvasionAnalysisConfig& config = ProcessEvasionAnalysisConfig{},
            ProcessEvasionError* err = nullptr
        ) noexcept;

        /**
         * @brief Analyze multiple processes
         */
        [[nodiscard]] std::vector<ProcessEvasionResult> AnalyzeProcesses(
            const std::vector<uint32_t>& processIds,
            const ProcessEvasionAnalysisConfig& config = ProcessEvasionAnalysisConfig{},
            ProcessEvasionError* err = nullptr
        ) noexcept;

        // ====================================================================
        // SPECIFIC DETECTION METHODS
        // ====================================================================

        /**
         * @brief Detect process injection
         */
        [[nodiscard]] bool DetectInjection(
            uint32_t processId,
            ProcessInjectionInfo& outInfo,
            ProcessEvasionError* err = nullptr
        ) noexcept;

        /**
         * @brief Detect process masquerading
         */
        [[nodiscard]] bool DetectMasquerading(
            uint32_t processId,
            ProcessMasqueradingInfo& outInfo,
            ProcessEvasionError* err = nullptr
        ) noexcept;

        /**
         * @brief Detect anti-debugging techniques
         */
        [[nodiscard]] bool DetectAntiDebug(
            uint32_t processId,
            AntiDebugInfo& outInfo,
            ProcessEvasionError* err = nullptr
        ) noexcept;

        /**
         * @brief Scan process memory for suspicious regions
         */
        [[nodiscard]] bool ScanMemory(
            uint32_t processId,
            std::vector<ProcessMemoryRegionInfo>& outRegions,
            ProcessEvasionError* err = nullptr
        ) noexcept;

        /**
         * @brief Compare the probed ntdll.dll and kernel32.dll exports of a process with
         *        their module files (task 418). Returns true when a hook was found.
         */
        [[nodiscard]] bool DetectInlineHooks(
            uint32_t processId,
            InlineHookScan& outScan,
            ProcessEvasionError* err = nullptr
        ) noexcept;

        /**
         * @brief Compare each import slot of a process's main image with the export the
         *        loader binds it to (task 421). Returns true when a slot was rewritten.
         *
         * The import table is read from the image's file; each import is resolved the way
         * the loader resolves it - an API-set contract to its host for this importer, a
         * forwarder to its target - against the export tables the process has mapped.
         */
        [[nodiscard]] bool DetectIATHooks(
            uint32_t processId,
            ImportSlotScan& outScan,
            ProcessEvasionError* err = nullptr
        ) noexcept;

        // ====================================================================
        // EVIDENCE PREDICATES (pure and deterministic; task 418)
        // ====================================================================

        /**
         * @brief Classify the target's bytes of one export against its file.
         *
         * Equal bytes are not a hook. Different bytes are decoded the way the CPU would run
         * them, from the instruction holding the first difference: a control transfer that
         * leaves [moduleBase, moduleBase + moduleSize) - or whose destination cannot be
         * resolved - is a Detour, a trap is a Breakpoint, a return is an EarlyReturn, and
         * anything else is Modified. A jump into the window is followed (hot-patch pairs).
         * readPointer resolves an indirect transfer through a slot outside the window.
         * nullopt when the window is malformed.
         */
        [[nodiscard]] static std::optional<PrologueVerdict> ClassifyPrologue(
            const PrologueWindow& window,
            bool is64Bit,
            uint64_t moduleBase,
            uint64_t moduleSize,
            const TargetPointerReader& readPointer
        ) noexcept;

        /**
         * @brief The slot an unmodified forwarding stub jumps through, if it is one.
         *
         * The first control transfer of the straight-line code at the export must be
         * `jmp [rip+X]` (x64) or `jmp [abs32]` (x86); a hot-patch preamble before it
         * (`mov edi, edi; push ebp; mov ebp, esp; pop ebp`) is allowed.
         */
        [[nodiscard]] static std::optional<uint64_t> FindStubSlot(
            std::span<const uint8_t> code,
            bool is64Bit,
            uint64_t functionAddress
        ) noexcept;

        /**
         * @brief Classify the value of a stub's import slot.
         *
         * fileValue is what the module file holds in that slot. A slot that still holds it
         * has not been bound by the loader yet - a process analysed during its own loader
         * initialisation - and proves nothing either way.
         */
        [[nodiscard]] static StubSlotState ClassifyStubSlot(
            uint64_t slotValue,
            uint64_t fileValue,
            uint64_t hostBase,
            uint64_t hostSize
        ) noexcept;

        /**
         * @brief Apply a file's base relocations to bytes read from it at bytesRva.
         *
         * HIGHLOW and DIR64 entries lying wholly inside the bytes are applied with delta;
         * an entry crossing an edge is left alone, so callers read a margin of at least 8
         * bytes around what they compare. False when another type touches the bytes.
         */
        [[nodiscard]] static bool ApplyBaseRelocations(
            std::span<uint8_t> bytes,
            uint32_t bytesRva,
            std::span<const ImageRelocation> relocations,
            int64_t delta
        ) noexcept;

        /**
         * @brief Machine, TimeDateStamp, SizeOfImage and CheckSum from PE headers.
         */
        [[nodiscard]] static std::optional<ImageIdentity> ReadImageIdentity(
            std::span<const uint8_t> headers
        ) noexcept;

        /**
         * @brief What a command line asks PowerShell to run (task 435).
         *
         * For powershell.exe and pwsh.exe (imagePath, or the program name when it is empty)
         * the host's own parameters are read the way the host reads them: -EncodedCommand in
         * any spelling it accepts, with a base64 value; -WindowStyle; and the command text,
         * which is searched for an encoded command it passes on. A script named by -File,
         * and its arguments, are not the host's. Any other command line - cmd /c, schtasks
         * /tr, a renamed host - passes an encoded command on when an argument PowerShell
         * reads as -EncodedCommand is followed by base64 of UTF-16LE text. FromBase64String
         * anywhere is an inline decode.
         */
        [[nodiscard]] static PowerShellCommandLine ReadPowerShellCommandLine(
            std::wstring_view imagePath,
            std::wstring_view commandLine
        ) noexcept;

        /**
         * @brief Anti-debug checks in the code of TLS callbacks, decoded from the file.
         *
         * Each of the first eight callbacks is walked (512 bytes, branches followed) with
         * one level of its direct callees (256 bytes). Evidence: a PEB.BeingDebugged or
         * NtGlobalFlag read through gs:[60h] / fs:[30h]; a call, jump or load through the
         * import slot of a debugger-query API; INT 2D or ICEBP; INT3, INT 3 or UD2 inside
         * an x64 __except scope or after an x86 fs:[0] handler install. INT3 or UD2
         * straight after a CALL is the compiler's no-return marker and ends the path.
         * Returns one line per finding; empty when the callbacks do none of this.
         */
        [[nodiscard]] static std::vector<std::wstring> FindTlsCallbackAntiDebug(
            const ImageCodeView& image,
            std::span<const uint64_t> callbackAddresses
        ) noexcept;

        /**
         * @brief FindTlsCallbackAntiDebug over an image file. Returns the number of TLS
         *        callbacks the file registers, nullopt when it cannot be parsed.
         */
        [[nodiscard]] static std::optional<size_t> FindTlsCallbackAntiDebugInFile(
            const std::wstring& path,
            std::vector<std::wstring>& evidence
        ) noexcept;

        /**
         * @brief True when SeDebugPrivilege was not enabled in an earlier sample of the same
         *        process and is enabled now: an enablement at run time. A first sample is a
         *        baseline and never one.
         */
        [[nodiscard]] static bool IsRuntimePrivilegeEnablement(
            const std::optional<PrivilegeSample>& earlier,
            const PrivilegeSample& now
        ) noexcept;

        /**
         * @brief Classify the value of one import slot (task 421).
         *
         * fileValue is what the image file holds in the slot. A slot that still holds it has
         * not been bound yet - a process analysed during its own loader initialisation - and
         * proves nothing either way. boundTo is the export the loader binds the import to.
         */
        [[nodiscard]] static ImportSlotState ClassifyImportSlot(
            uint64_t value,
            uint64_t fileValue,
            uint64_t boundTo
        ) noexcept;

        /**
         * @brief The DLL an API-set contract resolves to for an importing module (task 421).
         *
         * schema is the API-set schema (version 6), the .apiset section of apisetschema.dll
         * that the kernel maps into every process. The contract is matched without its
         * version suffix, as the loader matches it; an importer named in the contract's
         * exception list gets its own host. nullopt when contract is no API-set name, an
         * empty string when the schema gives it no host.
         */
        [[nodiscard]] static std::optional<std::wstring> ResolveApiSetHost(
            std::span<const uint8_t> schema,
            std::wstring_view contract,
            std::wstring_view importer
        ) noexcept;

        /**
         * @brief True when modulePath is the importing image's own module: a DLL the image
         *        imports by name (importedDllNames), mapped from the image's own directory,
         *        which lies outside windowsDirectory (task 421).
         */
        [[nodiscard]] static bool IsApplicationOwnModule(
            std::wstring_view imagePath,
            std::wstring_view modulePath,
            std::span<const std::wstring> importedDllNames,
            std::wstring_view windowsDirectory
        ) noexcept;

        // ====================================================================
        // CALLBACKS
        // ====================================================================

        void SetDetectionCallback(ProcessDetectionCallback callback) noexcept;
        void ClearDetectionCallback() noexcept;

        // ====================================================================
        // CACHING
        // ====================================================================

        [[nodiscard]] std::optional<ProcessEvasionResult> GetCachedResult(uint32_t processId) const noexcept;
        void InvalidateCache(uint32_t processId) noexcept;
        void ClearCache() noexcept;
        [[nodiscard]] size_t GetCacheSize() const noexcept;

        // ====================================================================
        // STATISTICS
        // ====================================================================

        struct Statistics {
            std::atomic<uint64_t> totalAnalyses{ 0 };
            std::atomic<uint64_t> evasiveProcesses{ 0 };
            std::atomic<uint64_t> injectionsDetected{ 0 };
            std::atomic<uint64_t> masqueradingDetected{ 0 };
            std::atomic<uint64_t> antiDebugDetected{ 0 };
            std::atomic<uint64_t> totalDetections{ 0 };
            std::atomic<uint64_t> cacheHits{ 0 };
            std::atomic<uint64_t> cacheMisses{ 0 };
            std::atomic<uint64_t> analysisErrors{ 0 };
            std::atomic<uint64_t> totalAnalysisTimeUs{ 0 };
            std::array<std::atomic<uint64_t>, 8> categoryDetections{};

            void Reset() noexcept {
                totalAnalyses = 0;
                evasiveProcesses = 0;
                injectionsDetected = 0;
                masqueradingDetected = 0;
                antiDebugDetected = 0;
                totalDetections = 0;
                cacheHits = 0;
                cacheMisses = 0;
                analysisErrors = 0;
                totalAnalysisTimeUs = 0;
                for (auto& cat : categoryDetections) cat = 0;
            }

            [[nodiscard]] double GetAverageAnalysisTimeMs() const noexcept {
                const uint64_t total = totalAnalyses.load();
                if (total == 0) return 0.0;
                return static_cast<double>(totalAnalysisTimeUs.load()) / (total * 1000.0);
            }
        };

        [[nodiscard]] const Statistics& GetStatistics() const noexcept;
        void ResetStatistics() noexcept;

    private:
        // ====================================================================
        // PIMPL
        // ====================================================================

        class Impl;
        std::unique_ptr<Impl> m_impl;

        // Internal core methods (accept HANDLE — avoid redundant OpenProcess)
        void DetectInjectionCore(
            HANDLE hProcess,
            uint32_t processId,
            ProcessInjectionInfo& outInfo
        ) noexcept;

        void DetectAntiDebugCore(
            HANDLE hProcess,
            uint32_t processId,
            AntiDebugInfo& outInfo
        ) noexcept;

        // Internal methods
        void AnalyzeProcessInternal(
            HANDLE hProcess,
            uint32_t processId,
            const ProcessEvasionAnalysisConfig& config,
            ProcessEvasionResult& result
        ) noexcept;

        void CheckInjectionTechniques(
            HANDLE hProcess,
            ProcessEvasionResult& result
        ) noexcept;

        void CheckMasqueradingTechniques(
            HANDLE hProcess,
            uint32_t processId,
            ProcessEvasionResult& result
        ) noexcept;

        void CheckAntiDebugTechniques(
            HANDLE hProcess,
            ProcessEvasionResult& result
        ) noexcept;

        void CalculateEvasionScore(ProcessEvasionResult& result) noexcept;

        void AddDetection(
            ProcessEvasionResult& result,
            ProcessDetectedTechnique detection
        ) noexcept;

        void UpdateCache(
            uint32_t processId,
            const ProcessEvasionResult& result
        ) noexcept;
    };

} // namespace ShadowStrike::AntiEvasion
