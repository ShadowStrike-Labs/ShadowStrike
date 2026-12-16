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
 * @file VMEvasionDetector.cpp
 * @brief Behavioral detection of anti-VM evasion in target processes
 *
 * ShadowStrike AntiEvasion - VM Evasion Detection Module
 * Copyright (c) 2026 ShadowStrike Security Suite. All rights reserved.
 *
 * DESIGN PHILOSOPHY — DEFENDER PERSPECTIVE:
 *
 * This module detects MALWARE that attempts to evade analysis by probing
 * for VM/hypervisor indicators. The detector does NOT probe the host
 * environment itself — that would be acting like malware.
 *
 * PRIMARY DETECTION (behavioral analysis of target process):
 *  - Memory scanning for anti-VM instruction patterns
 *  - PE import/section analysis for evasion-related API clusters
 *  - Code pattern recognition (Red Pill, No Pill, Scoopy Doo)
 *
 * HOST CONTEXT (for scoring calibration — NOT detection):
 *  - CPUID/registry/network context → adjusts confidence on VM vs bare metal
 *
 * Thread-safe with shared_mutex. PIMPL pattern for ABI stability.
 * Assembly integration for low-level CPU checks (context only).
 */
#include"pch.h"
#include "VMEvasionDetector.hpp"
#include "../Utils/CpuFeatures.hpp"
#include "../Utils/StringUtils.hpp"
#include "../Utils/FileUtils.hpp"
#include "../Utils/MemoryUtils.hpp"
#include "../ThreatIntel/ThreatIntelStore.hpp"
#include "../SignatureStore/SignatureStore.hpp"
#include "../Utils/Logger.hpp"
#include "../Utils/ProcessUtils.hpp"
#include "../Utils/SystemUtils.hpp"
#include "../Utils/NetworkUtils.hpp"
#include "../Utils/RegistryUtils.hpp"
#include "../PEParser/PEParser.hpp"

// PhantomDisassembler Integration
#include <PhantomDisassembler/PhantomDisasm.hpp>

#include <algorithm>
#include <numeric>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <wbemidl.h>
#include <comdef.h>
#include <SetupAPI.h>
#include <devguid.h>
#include <cfgmgr32.h>
#include <psapi.h>

#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "SetupAPI.lib")
#pragma comment(lib, "cfgmgr32.lib")

// External assembly functions (implemented in VMEvasionDetector_x64.asm)
extern "C" {
    /// @brief Checks CPUID hypervisor bit (ECX bit 31 of leaf 0x1)
    bool CheckCPUIDHypervisorBit() noexcept;

    /// @brief Retrieves CPUID vendor string from leaf 0x40000000
    void GetCPUIDVendorString(char* buffer, size_t bufferSize) noexcept;

    /// @brief Measures RDTSC timing delta for VM detection
    uint64_t MeasureRDTSCTimingDelta(uint32_t iterations) noexcept;

    /// @brief Retrieves SIDT (Interrupt Descriptor Table) base address
    uint64_t GetIDTBase() noexcept;

    /// @brief Retrieves SGDT (Global Descriptor Table) base address
    uint64_t GetGDTBase() noexcept;

    /// @brief Retrieves SLDT (Local Descriptor Table) selector
    uint16_t GetLDTSelector() noexcept;

    /// @brief Checks VMware backdoor port 0x5658 (implemented in ASM)
    /// @note SUBJECT IS THIS MACHINE (task 209, measured): this routine IS called,
    ///       at three sites in this file, and all six exports of
    ///       VMEvasionDetector_x64.asm are live -- the only module in the layer
    ///       with no dark export.
    ///       What it may produce is therefore the constraint, not whether it runs.
    ///       It writes to I/O port 0x5658 and reports how the host answers, so its
    ///       product is CONTEXT about the endpoint we are defending. It can never
    ///       be a verdict about a scanned sample: on a VMware guest it reads
    ///       positive every time, and a confidence built from that convicts the
    ///       machine rather than the file. Note the layer already answers "is a
    ///       hypervisor present" from an EXACT fact -- the CPUID hypervisor bit
    ///       read by EnvironmentEvasionDetector's CheckCPUIDHypervisorBit -- so
    ///       prefer that as the calibration input and treat this as corroboration.
    ///       Pinned live by AssemblyExportCensusContractTests.
    void CheckVMwareBackdoor(uint32_t* rax, uint32_t* rbx, uint32_t* rcx, uint32_t* rdx) noexcept;

    // ========================================================================
    // Enterprise Enhancement Assembly Functions
    // ========================================================================

    /// @brief Retrieves Task Register selector via STR instruction (SWIZZ test)
    uint16_t GetTRSelector() noexcept;

    /// @brief Measures CPUID instruction timing for VM exit detection
    uint64_t MeasureCPUIDTiming(uint32_t iterations) noexcept;

    /// @brief Checks for Hyper-V specific interface signature
    uint32_t CheckHyperVBackdoor() noexcept;

    /// @brief Extended CPUID query with all output registers
    bool GetExtendedCPUIDInfo(uint32_t leaf, uint32_t subleaf,
                               uint32_t* eax, uint32_t* ebx,
                               uint32_t* ecx, uint32_t* edx) noexcept;

    /// @brief Checks segment descriptor limits for VM detection
    bool CheckSegmentLimits(uint32_t* csLimit, uint32_t* dsLimit, uint32_t* ssLimit) noexcept;

    // MeasureInstructionTiming is deliberately NOT declared in this translation unit.
    //
    // The assembly implementation in EnvironmentEvasionDetector_x64.asm takes exactly
    // ONE argument: it reads only ECX (test ecx,ecx / cmp ecx,10000h / mov esi,ecx) and
    // times a FIXED "mov rax,rax / xor rbx,rbx / add rcx,0 / sub rdx,0 / nop / nop"
    // sequence. It has no instruction-type selector, and neither does the 1-argument
    // fallback that EnvironmentEvasionDetector.cpp binds to it via
    // #pragma comment(linker, "/alternatename:MeasureInstructionTiming=...").
    //
    // This file previously declared the same extern "C" symbol with a second
    // `uint32_t instructionType` parameter. Because extern "C" suppresses mangling the
    // linker cannot see such a disagreement, so the selector was passed in EDX and
    // silently discarded: on the USE_ASM_FUNCTIONS path every instruction class
    // measured the same fixed sequence, while the fallback path honoured the selector.
    // That is precisely the build-switch-dependent divergence the contract note on
    // Fallback_MeasureCPUIDTiming says must never happen.
    //
    // Typed measurement is provided by Fallback_MeasureInstructionTiming below, which is
    // the only implementation that honours the selector. Callers use
    // Safe_MeasureInstructionTiming, which routes there unconditionally.

    /// @brief Intel VT-x hypercall detection (causes #UD on non-VM)
    bool DetectVMCALL() noexcept;

    /// @brief AMD-V hypercall detection (causes #UD on non-VM)
    bool DetectVMMCALL() noexcept;

    /// @brief Validates hypervisor CPUID leaf range
    uint32_t CheckCPUIDLeafRange() noexcept;

    /// @brief Retrieves both IDT and GDT information in single call
    bool GetIDTAndGDTInfo(uint64_t* idtBase, uint16_t* idtLimit,
                          uint64_t* gdtBase, uint16_t* gdtLimit) noexcept;

    /// @brief Measures RDTSCP timing (serializing version)
    uint64_t MeasureRDTSCPTiming(uint32_t iterations) noexcept;
}

// ============================================================================
// C++ FALLBACK IMPLEMENTATIONS FOR ASSEMBLY FUNCTIONS
// ============================================================================
// These fallback functions provide functionality when:
// - Assembly module is not linked
// - Running on platforms where assembly isn't supported
// - Testing/debugging without assembly
//
// The fallbacks use MSVC intrinsics where possible, providing near-native
// performance while maintaining portability.
// ============================================================================

namespace {
    /// @brief Configuration flag to prefer fallbacks (for testing/debugging)
    constexpr bool USE_ASM_FUNCTIONS = true;

    // ------------------------------------------------------------------------
    // CPUID Fallbacks (using MSVC __cpuid intrinsic)
    // ------------------------------------------------------------------------

    /// @brief Fallback: Check CPUID hypervisor bit using intrinsics
    [[nodiscard]] bool Fallback_CheckCPUIDHypervisorBit() noexcept {
        int cpuInfo[4] = { 0 };
        __cpuid(cpuInfo, 1);  // Leaf 1 contains feature flags
        // ECX bit 31 indicates hypervisor present (unsigned literal avoids
        // shift-into-sign-bit undefined behavior diagnosed by /W4 + UBSAN).
        return (static_cast<uint32_t>(cpuInfo[2]) & (1u << 31)) != 0;
    }

    /// @brief Fallback: Get CPUID vendor string using intrinsics
    void Fallback_GetCPUIDVendorString(char* buffer, size_t bufferSize) noexcept {
        if (!buffer || bufferSize < 13) return;

        int cpuInfo[4] = { 0 };
        __cpuid(cpuInfo, 0x40000000);  // Hypervisor vendor leaf

        // Check if hypervisor is present first
        int featureInfo[4] = { 0 };
        __cpuid(featureInfo, 1);
        if ((static_cast<uint32_t>(featureInfo[2]) & (1u << 31)) == 0) {
            buffer[0] = '\0';
            return;
        }

        // Vendor string is in EBX, ECX, EDX (12 chars total)
        memcpy(buffer, &cpuInfo[1], 4);      // EBX
        memcpy(buffer + 4, &cpuInfo[2], 4);  // ECX
        memcpy(buffer + 8, &cpuInfo[3], 4);  // EDX
        buffer[12] = '\0';
    }

    /// @brief Fallback: Measure RDTSC timing delta using intrinsics
    [[nodiscard]] uint64_t Fallback_MeasureRDTSCTimingDelta(uint32_t iterations) noexcept {
        if (iterations == 0) return 0;

        uint64_t totalDelta = 0;
        unsigned int aux = 0;

        for (uint32_t i = 0; i < iterations; ++i) {
            // Serialize with CPUID, then measure RDTSC
            int cpuInfo[4] = { 0 };
            __cpuid(cpuInfo, 0);  // Serializing instruction

            uint64_t start = __rdtsc();

            // Execute a simple operation that may trigger VM exit
            __cpuid(cpuInfo, 1);

            uint64_t end = __rdtsc();

            totalDelta += (end - start);
        }

        return totalDelta;  // Return accumulated total (NOT averaged) — consistent with assembly
    }

    // ------------------------------------------------------------------------
    // Descriptor Table Fallbacks (using inline assembly via intrinsics)
    // ------------------------------------------------------------------------

    /// @brief Fallback: Get IDT base address
    /// @note On x64 Windows, user-mode cannot directly execute SIDT
    /// Returns 0 as a fallback - assembly version handles this properly
    [[nodiscard]] uint64_t Fallback_GetIDTBase() noexcept {
        // SIDT requires special handling on x64
        // Use the SGDT/SIDT intrinsics if available, otherwise return sentinel
        uint8_t idtr[10] = { 0 };
        
        // MSVC doesn't have __sidt intrinsic for x64, use assembly or return 0
        // The ASM version handles this - fallback indicates "not available"
        #if defined(_M_X64)
            // On x64, we can't reliably get IDT from user mode without ASM
            // Return a sentinel value that won't trigger false positives
            return 0xFFFFFFFF'FFFFFFFF;
        #else
            return 0;
        #endif
    }

    /// @brief Fallback: Get GDT base address
    [[nodiscard]] uint64_t Fallback_GetGDTBase() noexcept {
        #if defined(_M_X64)
            // Same limitation as IDT
            return 0xFFFFFFFF'FFFFFFFF;
        #else
            return 0;
        #endif
    }

    /// @brief Fallback: Get LDT selector
    [[nodiscard]] uint16_t Fallback_GetLDTSelector() noexcept {
        // SLDT not available via intrinsics
        // Return 0 (typical value, won't trigger false positives)
        return 0;
    }

    /// @brief Fallback: Get TR selector
    [[nodiscard]] uint16_t Fallback_GetTRSelector() noexcept {
        // STR instruction not available via intrinsics
        // Return typical Windows value to avoid false positives
        return 0x40;  // Typical TR selector on Windows
    }

    // ------------------------------------------------------------------------
    // VMware Backdoor Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Check VMware backdoor
    /// @note This is a no-op fallback - real detection requires ASM
    void Fallback_CheckVMwareBackdoor(uint32_t* rax, uint32_t* rbx, 
                                       uint32_t* rcx, uint32_t* rdx) noexcept {
        // VMware backdoor requires privileged I/O port access
        // Cannot be done reliably without assembly
        if (rax) *rax = 0;
        if (rbx) *rbx = 0;
        if (rcx) *rcx = 0;
        if (rdx) *rdx = 0;
    }

    // ------------------------------------------------------------------------
    // CPUID Timing Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Measure CPUID timing
    [[nodiscard]] uint64_t Fallback_MeasureCPUIDTiming(uint32_t iterations) noexcept {
        if (iterations == 0) return 0;

        uint64_t totalCycles = 0;

        for (uint32_t i = 0; i < iterations; ++i) {
            int cpuInfo[4] = { 0 };
            
            // Serialize
            __cpuid(cpuInfo, 0);
            
            uint64_t start = __rdtsc();
            
            // Measure CPUID leaf 0 (causes VM exit on hypervisors)
            __cpuid(cpuInfo, 0);
            
            uint64_t end = __rdtsc();
            
            totalCycles += (end - start);
        }

        // Contract: returns TOTAL accumulated cycles across all iterations
        // to mirror the assembly implementation in EnvironmentEvasionDetector_x64.asm
        // (MeasureCPUIDTiming). Callers that need the per-iteration average must
        // divide by `iterations` themselves. Returning an average here would
        // silently shift detection thresholds whenever USE_ASM_FUNCTIONS toggles.
        return totalCycles;
    }

    // ------------------------------------------------------------------------
    // Hyper-V Detection Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Check Hyper-V backdoor
    [[nodiscard]] uint32_t Fallback_CheckHyperVBackdoor() noexcept {
        // Check for Hyper-V signature via CPUID
        int cpuInfo[4] = { 0 };
        __cpuid(cpuInfo, 0x40000000);

        // Check max leaf value (Hyper-V returns at least 0x40000005)
        if (cpuInfo[0] >= 0x40000005) {
            // Verify "Microsoft Hv" signature
            char vendor[13] = { 0 };
            memcpy(vendor, &cpuInfo[1], 4);
            memcpy(vendor + 4, &cpuInfo[2], 4);
            memcpy(vendor + 8, &cpuInfo[3], 4);
            
            if (strncmp(vendor, "Microsoft Hv", 12) == 0) {
                return cpuInfo[0];  // Return max leaf as indicator
            }
        }
        return 0;
    }

    // ------------------------------------------------------------------------
    // Extended CPUID Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Get extended CPUID info
    [[nodiscard]] bool Fallback_GetExtendedCPUIDInfo(uint32_t leaf, uint32_t subleaf,
                                                      uint32_t* eax, uint32_t* ebx,
                                                      uint32_t* ecx, uint32_t* edx) noexcept {
        int cpuInfo[4] = { 0 };
        __cpuidex(cpuInfo, static_cast<int>(leaf), static_cast<int>(subleaf));

        if (eax) *eax = static_cast<uint32_t>(cpuInfo[0]);
        if (ebx) *ebx = static_cast<uint32_t>(cpuInfo[1]);
        if (ecx) *ecx = static_cast<uint32_t>(cpuInfo[2]);
        if (edx) *edx = static_cast<uint32_t>(cpuInfo[3]);

        return true;
    }

    // ------------------------------------------------------------------------
    // Segment Limits Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Check segment limits
    /// @note Cannot get actual segment limits without assembly
    [[nodiscard]] bool Fallback_CheckSegmentLimits(uint32_t* csLimit, uint32_t* dsLimit, 
                                                    uint32_t* ssLimit) noexcept {
        // On x64 flat model, segment limits are 0xFFFFFFFF
        // Return typical values to avoid false positives
        if (csLimit) *csLimit = 0xFFFFFFFF;
        if (dsLimit) *dsLimit = 0xFFFFFFFF;
        if (ssLimit) *ssLimit = 0xFFFFFFFF;
        return true;
    }

    // ------------------------------------------------------------------------
    // Instruction Timing Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Measure generic instruction timing
    [[nodiscard]] uint64_t Fallback_MeasureInstructionTiming(uint32_t iterations, 
                                                              uint32_t instructionType) noexcept {
        if (iterations == 0) return 0;

        uint64_t totalCycles = 0;
        int cpuInfo[4] = { 0 };

        for (uint32_t i = 0; i < iterations; ++i) {
            // Serialize
            __cpuid(cpuInfo, 0);
            uint64_t start = __rdtsc();

            // Execute instruction based on type
            switch (instructionType) {
                case 0:  // CPUID
                    __cpuid(cpuInfo, 0);
                    break;
                case 1:  // RDTSC (already doing it)
                    (void)__rdtsc();
                    break;
                case 2:  // Memory fence
                    _mm_mfence();
                    break;
                default:
                    __cpuid(cpuInfo, 0);
                    break;
            }

            uint64_t end = __rdtsc();
            totalCycles += (end - start);
        }

        // Contract: returns TOTAL accumulated cycles to match the assembly
        // implementation (MeasureInstructionTiming in EnvironmentEvasionDetector_x64.asm).
        // See note on Fallback_MeasureCPUIDTiming for rationale.
        return totalCycles;
    }

    // ------------------------------------------------------------------------
    // VMCALL/VMMCALL Fallbacks
    // ------------------------------------------------------------------------

    /// @brief Fallback: Detect VMCALL (Intel VT-x)
    /// @note Cannot safely execute VMCALL without ASM/SEH
    [[nodiscard]] bool Fallback_DetectVMCALL() noexcept {
        // VMCALL would cause #UD on bare metal
        // Fallback cannot safely test this - return false
        return false;
    }

    /// @brief Fallback: Detect VMMCALL (AMD-V)
    [[nodiscard]] bool Fallback_DetectVMMCALL() noexcept {
        // VMMCALL would cause #UD on bare metal
        // Fallback cannot safely test this - return false
        return false;
    }

    // ------------------------------------------------------------------------
    // CPUID Leaf Range Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Check CPUID leaf range
    [[nodiscard]] uint32_t Fallback_CheckCPUIDLeafRange() noexcept {
        int cpuInfo[4] = { 0 };
        
        // Check if hypervisor is present
        __cpuid(cpuInfo, 1);
        if ((static_cast<uint32_t>(cpuInfo[2]) & (1u << 31)) == 0) {
            return 0;  // No hypervisor
        }

        // Get hypervisor leaf range
        __cpuid(cpuInfo, 0x40000000);
        return static_cast<uint32_t>(cpuInfo[0]);  // Max leaf value
    }

    // ------------------------------------------------------------------------
    // IDT/GDT Combined Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Get IDT and GDT info
    [[nodiscard]] bool Fallback_GetIDTAndGDTInfo(uint64_t* idtBase, uint16_t* idtLimit,
                                                  uint64_t* gdtBase, uint16_t* gdtLimit) noexcept {
        // Cannot get this info without ASM
        // Return sentinel values that won't trigger false positives
        if (idtBase) *idtBase = 0xFFFFFFFF'FFFFFFFF;
        if (idtLimit) *idtLimit = 0xFFF;  // Typical limit
        if (gdtBase) *gdtBase = 0xFFFFFFFF'FFFFFFFF;
        if (gdtLimit) *gdtLimit = 0x7F;   // Typical limit
        return true;
    }

    // ------------------------------------------------------------------------
    // RDTSCP Timing Fallback
    // ------------------------------------------------------------------------

    /// @brief Fallback: Measure RDTSCP timing
    [[nodiscard]] uint64_t Fallback_MeasureRDTSCPTiming(uint32_t iterations) noexcept {
        if (iterations == 0) return 0;

        uint64_t totalCycles = 0;
        unsigned int aux = 0;

        for (uint32_t i = 0; i < iterations; ++i) {
            // RDTSCP is serializing, no need for CPUID fence
            uint64_t start = ::ShadowStrike::Utils::CpuFeatures::ReadSerializedTsc(&aux);
            
            // Execute something that causes VM exit
            int cpuInfo[4] = { 0 };
            __cpuid(cpuInfo, 0);
            
            uint64_t end = ::ShadowStrike::Utils::CpuFeatures::ReadSerializedTsc(&aux);
            
            totalCycles += (end - start);
        }

        return totalCycles / iterations;
    }

} // anonymous namespace

// ============================================================================
// WRAPPER FUNCTIONS - Select ASM or Fallback
// ============================================================================
// These inline wrappers allow easy switching between ASM and fallback
// implementations. In production, USE_ASM_FUNCTIONS should be true.
// For testing/debugging, set to false to use intrinsic-based fallbacks.
// ============================================================================

namespace {
    /// @brief Wrapper for CPUID hypervisor bit check
    [[nodiscard]] inline bool Safe_CheckCPUIDHypervisorBit() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return CheckCPUIDHypervisorBit();
        } else {
            return Fallback_CheckCPUIDHypervisorBit();
        }
    }

    /// @brief Wrapper for CPUID vendor string
    inline void Safe_GetCPUIDVendorString(char* buffer, size_t bufferSize) noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            GetCPUIDVendorString(buffer, bufferSize);
        } else {
            Fallback_GetCPUIDVendorString(buffer, bufferSize);
        }
    }

    /// @brief Wrapper for RDTSC timing
    [[nodiscard]] inline uint64_t Safe_MeasureRDTSCTimingDelta(uint32_t iterations) noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return MeasureRDTSCTimingDelta(iterations);
        } else {
            return Fallback_MeasureRDTSCTimingDelta(iterations);
        }
    }

    /// @brief Wrapper for IDT base
    [[nodiscard]] inline uint64_t Safe_GetIDTBase() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return GetIDTBase();
        } else {
            return Fallback_GetIDTBase();
        }
    }

    /// @brief Wrapper for GDT base
    [[nodiscard]] inline uint64_t Safe_GetGDTBase() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return GetGDTBase();
        } else {
            return Fallback_GetGDTBase();
        }
    }

    /// @brief Wrapper for LDT selector
    [[nodiscard]] inline uint16_t Safe_GetLDTSelector() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return GetLDTSelector();
        } else {
            return Fallback_GetLDTSelector();
        }
    }

    /// @brief Wrapper for TR selector
    [[nodiscard]] inline uint16_t Safe_GetTRSelector() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return GetTRSelector();
        } else {
            return Fallback_GetTRSelector();
        }
    }

    /// @brief Wrapper for VMware backdoor
    inline void Safe_CheckVMwareBackdoor(uint32_t* rax, uint32_t* rbx, 
                                          uint32_t* rcx, uint32_t* rdx) noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            CheckVMwareBackdoor(rax, rbx, rcx, rdx);
        } else {
            Fallback_CheckVMwareBackdoor(rax, rbx, rcx, rdx);
        }
    }

    /// @brief Wrapper for CPUID timing
    [[nodiscard]] inline uint64_t Safe_MeasureCPUIDTiming(uint32_t iterations) noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return MeasureCPUIDTiming(iterations);
        } else {
            return Fallback_MeasureCPUIDTiming(iterations);
        }
    }

    /// @brief Wrapper for Hyper-V backdoor
    [[nodiscard]] inline uint32_t Safe_CheckHyperVBackdoor() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return CheckHyperVBackdoor();
        } else {
            return Fallback_CheckHyperVBackdoor();
        }
    }

    /// @brief Wrapper for extended CPUID
    [[nodiscard]] inline bool Safe_GetExtendedCPUIDInfo(uint32_t leaf, uint32_t subleaf,
                                                         uint32_t* eax, uint32_t* ebx,
                                                         uint32_t* ecx, uint32_t* edx) noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return GetExtendedCPUIDInfo(leaf, subleaf, eax, ebx, ecx, edx);
        } else {
            return Fallback_GetExtendedCPUIDInfo(leaf, subleaf, eax, ebx, ecx, edx);
        }
    }

    /// @brief Wrapper for segment limits
    [[nodiscard]] inline bool Safe_CheckSegmentLimits(uint32_t* csLimit, uint32_t* dsLimit, 
                                                       uint32_t* ssLimit) noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return CheckSegmentLimits(csLimit, dsLimit, ssLimit);
        } else {
            return Fallback_CheckSegmentLimits(csLimit, dsLimit, ssLimit);
        }
    }

    /// @brief Wrapper for typed instruction timing.
    /// @note Deliberately NOT gated on USE_ASM_FUNCTIONS. The assembly routine of this
    ///       name accepts only an iteration count and times a fixed instruction
    ///       sequence (see the note where its declaration used to sit), so routing here
    ///       would discard `instructionType` and make the measured quantity depend on a
    ///       build switch. Only the C++ implementation honours the selector, so it is
    ///       used in both configurations - which is what keeps this wrapper's meaning
    ///       identical however USE_ASM_FUNCTIONS is set.
    [[nodiscard]] inline uint64_t Safe_MeasureInstructionTiming(uint32_t iterations,
                                                                 uint32_t instructionType) noexcept {
        return Fallback_MeasureInstructionTiming(iterations, instructionType);
    }

    /// @brief Wrapper for VMCALL detection
    [[nodiscard]] inline bool Safe_DetectVMCALL() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return DetectVMCALL();
        } else {
            return Fallback_DetectVMCALL();
        }
    }

    /// @brief Wrapper for VMMCALL detection
    [[nodiscard]] inline bool Safe_DetectVMMCALL() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return DetectVMMCALL();
        } else {
            return Fallback_DetectVMMCALL();
        }
    }

    /// @brief Wrapper for CPUID leaf range
    [[nodiscard]] inline uint32_t Safe_CheckCPUIDLeafRange() noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return CheckCPUIDLeafRange();
        } else {
            return Fallback_CheckCPUIDLeafRange();
        }
    }

    /// @brief Wrapper for IDT/GDT info
    [[nodiscard]] inline bool Safe_GetIDTAndGDTInfo(uint64_t* idtBase, uint16_t* idtLimit,
                                                     uint64_t* gdtBase, uint16_t* gdtLimit) noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            return GetIDTAndGDTInfo(idtBase, idtLimit, gdtBase, gdtLimit);
        } else {
            return Fallback_GetIDTAndGDTInfo(idtBase, idtLimit, gdtBase, gdtLimit);
        }
    }

    /// @brief Wrapper for RDTSCP timing.
    /// @note The RDTSCP check is NOT redundant with USE_ASM_FUNCTIONS, and the two guards
    ///       answer different questions. USE_ASM_FUNCTIONS asks whether this build links
    ///       the assembly; HasRDTSCP asks whether this PROCESSOR implements the
    ///       instruction. RDTSCP is not baseline x64 - it arrived with Nehalem/Barcelona
    ///       and is reported by CPUID.80000001h:EDX[27] - and the assembly executes it
    ///       unconditionally, so calling it on a processor without that bit raises #UD.
    ///       The fallback reaches RDTSCP only through CpuFeatures::ReadSerializedTsc,
    ///       which substitutes a serializing CPUID plus RDTSC when the instruction is
    ///       absent, so it is safe everywhere and is the correct destination here.
    [[nodiscard]] inline uint64_t Safe_MeasureRDTSCPTiming(uint32_t iterations) noexcept {
        if constexpr (USE_ASM_FUNCTIONS) {
            if (::ShadowStrike::Utils::CpuFeatures::HasRDTSCP()) {
                return MeasureRDTSCPTiming(iterations);
            }
        }
        return Fallback_MeasureRDTSCPTiming(iterations);
    }

} // anonymous namespace

namespace ShadowStrike {
namespace AntiEvasion {

// ============================================================================
// Internal Helpers
// ============================================================================

namespace {
    struct WindowSearchContext {
        std::vector<std::pair<std::wstring, std::wstring>> matches;
    };

    BOOL CALLBACK EnumWindowsProc(HWND hwnd, LPARAM lParam) {
        WindowSearchContext* context = reinterpret_cast<WindowSearchContext*>(lParam);

        // Get class name
        wchar_t className[256] = { 0 };
        if (GetClassNameW(hwnd, className, ARRAYSIZE(className)) == 0) {
            return TRUE;
        }

        std::wstring classStr(className);

        // Check against known VM window classes
        for (const auto& knownClass : VMConstants::KNOWN_VM_WINDOW_CLASSES) {
            if (classStr == knownClass) {
                // Get window title for context (optional but useful)
                wchar_t windowTitle[256] = { 0 };
                GetWindowTextW(hwnd, windowTitle, ARRAYSIZE(windowTitle));

                context->matches.emplace_back(classStr, std::wstring(windowTitle));
                break; // Found a match, stop checking other classes for this window
            }
        }

        return TRUE;
    }

    // =========================================================================
    // ENTERPRISE FALSE POSITIVE REDUCTION - Cloud Environment Detection
    // =========================================================================
    // Detect legitimate cloud environments (AWS EC2, Azure, GCP) to avoid
    // flagging enterprise production workloads as "malware evasion".
    //
    // Cloud VMs are LEGITIMATE - only flag as suspicious if combined with
    // actual malware evasion indicators (sandbox tools, analysis artifacts).
    // =========================================================================

    struct CloudEnvironmentInfo {
        bool isCloud = false;
        std::wstring provider;
        std::wstring instanceId;
        std::wstring region;
    };

    /// @brief Detect AWS EC2 environment via SMBIOS/DMI data
    [[nodiscard]] bool DetectAWSEC2(CloudEnvironmentInfo& info) {
        // AWS EC2 instances have specific SMBIOS entries
        // Check system manufacturer and product name in registry
        HKEY key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"HARDWARE\\DESCRIPTION\\System\\BIOS",
            0, KEY_READ, &key) == ERROR_SUCCESS) {
            
            wchar_t manufacturer[256] = {};
            wchar_t product[256] = {};
            DWORD size = sizeof(manufacturer);
            
            RegQueryValueExW(key, L"SystemManufacturer", nullptr, nullptr,
                            reinterpret_cast<LPBYTE>(manufacturer), &size);
            
            size = sizeof(product);
            RegQueryValueExW(key, L"SystemProductName", nullptr, nullptr,
                            reinterpret_cast<LPBYTE>(product), &size);
            
            RegCloseKey(key);
            
            std::wstring mfr(manufacturer);
            std::wstring prod(product);
            
            // AWS EC2 instances report "Amazon EC2" or "Xen" as manufacturer
            if (mfr.find(L"Amazon") != std::wstring::npos ||
                prod.find(L"EC2") != std::wstring::npos ||
                (mfr.find(L"Xen") != std::wstring::npos && prod.find(L"HVM") != std::wstring::npos)) {
                info.isCloud = true;
                info.provider = L"Amazon Web Services (EC2)";
                return true;
            }
        }
        return false;
    }

    /// @brief Detect Microsoft Azure environment
    [[nodiscard]] bool DetectAzure(CloudEnvironmentInfo& info) {
        // Azure VMs have specific SMBIOS entries and Hyper-V indicators
        HKEY key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"HARDWARE\\DESCRIPTION\\System\\BIOS",
            0, KEY_READ, &key) == ERROR_SUCCESS) {
            
            wchar_t manufacturer[256] = {};
            wchar_t product[256] = {};
            DWORD size = sizeof(manufacturer);
            
            RegQueryValueExW(key, L"SystemManufacturer", nullptr, nullptr,
                            reinterpret_cast<LPBYTE>(manufacturer), &size);
            
            size = sizeof(product);
            RegQueryValueExW(key, L"SystemProductName", nullptr, nullptr,
                            reinterpret_cast<LPBYTE>(product), &size);
            
            RegCloseKey(key);
            
            std::wstring mfr(manufacturer);
            std::wstring prod(product);
            
            // Azure VMs report "Microsoft Corporation" and "Virtual Machine"
            if (mfr.find(L"Microsoft") != std::wstring::npos &&
                prod.find(L"Virtual Machine") != std::wstring::npos) {
                info.isCloud = true;
                info.provider = L"Microsoft Azure";
                return true;
            }
        }
        
        // Also check for Azure-specific registry key
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows Azure",
            0, KEY_READ, &key) == ERROR_SUCCESS) {
            RegCloseKey(key);
            info.isCloud = true;
            info.provider = L"Microsoft Azure";
            return true;
        }
        
        return false;
    }

    /// @brief Detect Google Cloud Platform environment
    [[nodiscard]] bool DetectGCP(CloudEnvironmentInfo& info) {
        HKEY key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"HARDWARE\\DESCRIPTION\\System\\BIOS",
            0, KEY_READ, &key) == ERROR_SUCCESS) {
            
            wchar_t manufacturer[256] = {};
            wchar_t product[256] = {};
            DWORD size = sizeof(manufacturer);
            
            RegQueryValueExW(key, L"SystemManufacturer", nullptr, nullptr,
                            reinterpret_cast<LPBYTE>(manufacturer), &size);
            
            size = sizeof(product);
            RegQueryValueExW(key, L"SystemProductName", nullptr, nullptr,
                            reinterpret_cast<LPBYTE>(product), &size);
            
            RegCloseKey(key);
            
            std::wstring mfr(manufacturer);
            std::wstring prod(product);
            
            // GCP VMs report "Google" as manufacturer
            if (mfr.find(L"Google") != std::wstring::npos) {
                info.isCloud = true;
                info.provider = L"Google Cloud Platform";
                return true;
            }
        }
        return false;
    }

    /// @brief Detect enterprise VMware vSphere environment
    [[nodiscard]] bool DetectEnterpriseVMware(CloudEnvironmentInfo& info) {
        // Check if this is enterprise VMware (vSphere/ESXi) vs desktop VMware
        // Enterprise deployments typically have:
        // - Domain membership
        // - VMware Tools with enterprise features
        // - Corporate network indicators
        
        // Check for VMware Tools with enterprise configuration
        HKEY key;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\VMware, Inc.\\VMware Tools",
            0, KEY_READ, &key) == ERROR_SUCCESS) {
            
            // Check if machine is domain-joined (indicates enterprise).
            // GetComputerNameExW expects `lpnSize` in WCHARs (not bytes); using
            // sizeof(domain) would overstate capacity by a factor of two and could
            // permit the API to write up to 1024 bytes into a 512-byte buffer.
            wchar_t domain[256] = {};
            DWORD size = ARRAYSIZE(domain);

            if (GetComputerNameExW(ComputerNameDnsDomain, domain, &size) && wcslen(domain) > 0) {
                // Domain-joined VMware = likely enterprise vSphere
                RegCloseKey(key);
                info.isCloud = true;  // Treat enterprise VMware as "legitimate cloud"
                info.provider = L"VMware vSphere (Enterprise)";
                return true;
            }
            
            RegCloseKey(key);
        }
        return false;
    }

    /// @brief Master cloud/enterprise environment detection
    [[nodiscard]] CloudEnvironmentInfo DetectCloudEnvironment() {
        CloudEnvironmentInfo info;
        
        // Check in order of likelihood for enterprise deployments
        if (DetectAWSEC2(info)) return info;
        if (DetectAzure(info)) return info;
        if (DetectGCP(info)) return info;
        if (DetectEnterpriseVMware(info)) return info;
        
        return info;
    }

    /// @brief Check if VM type is a known legitimate cloud provider
    [[nodiscard]] bool IsLegitimateCloudVMType(VMType type) {
        switch (type) {
            case VMType::AmazonEC2:
            case VMType::AzureVM:
            case VMType::GoogleCloud:
            case VMType::HyperV:  // Could be Azure or enterprise Hyper-V
                return true;
            default:
                return false;
        }
    }

    // =========================================================================
    // SEH ISOLATION HELPERS
    // =========================================================================
    // C2712 Error: "__try cannot be used in functions that require object unwinding"
    // 
    // SEH (__try/__except) cannot coexist with C++ objects that have destructors
    // in the same function. These helper functions isolate the SEH code so that
    // the main functions can safely use std::wstring, std::vector, etc.
    // =========================================================================

    /// @brief Structure to hold I/O port probe results (POD type - no destructors)
    struct IOPortProbeResult {
        bool vmwareDetected;
        uint32_t vmwareResponse;
        bool vboxDetected;
        uint16_t vboxResponse;
    };

    /// @brief Isolated SEH function for VMware backdoor probe
    /// @note This function has NO C++ objects - only POD types for SEH compatibility
    [[nodiscard]] bool ProbeVMwareBackdoor_SEH(uint32_t* outResponse) noexcept {
        __try {
            // TryVMwareBackdoor is declared noexcept and uses only POD
            uint32_t response = 0;
            
            // VMware backdoor uses port 0x5658 with magic value 0x564D5868 ('VMXh')
            // We need to call the external function that does the actual probe
            uint32_t rax = 0, rbx = 0, rcx = 0, rdx = 0;
            CheckVMwareBackdoor(&rax, &rbx, &rcx, &rdx);
            
            // VMware returns magic value in EBX if backdoor is present
            if (rbx == 0x564D5868) {  // 'VMXh' magic
                if (outResponse) *outResponse = rbx;
                return true;
            }
            return false;
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            // Exception means we're not in VMware (normal on bare metal)
            return false;
        }
    }

    /// @brief Isolated SEH function for VirtualBox I/O port probe
    /// @note This function has NO C++ objects - only POD types for SEH compatibility
    [[nodiscard]] bool ProbeVirtualBoxPort_SEH(uint16_t* outValue) noexcept {
        __try {
            // Attempt to read VirtualBox I/O port
            // This will cause #GP exception on non-VirtualBox systems
            uint16_t val = __inword(0x4042);  // VirtualBox port
            if (outValue) *outValue = val;
            return true;  // If we reach here, we're in VirtualBox
        }
        __except (EXCEPTION_EXECUTE_HANDLER) {
            // Exception means we're not in VirtualBox (normal on bare metal)
            return false;
        }
    }

    /// @brief Combined I/O port probing with SEH isolation
    [[nodiscard]] IOPortProbeResult ProbeAllIOPorts_SEH() noexcept {
        IOPortProbeResult result = {};
        result.vmwareDetected = ProbeVMwareBackdoor_SEH(&result.vmwareResponse);
        result.vboxDetected = ProbeVirtualBoxPort_SEH(&result.vboxResponse);
        return result;
    }
}

// ============================================================================
// VMEvasionResult Implementation
// ============================================================================

std::wstring VMEvasionResult::GetSummary() const {
    std::wstringstream ss;

    if (isVM) {
        ss << L"VM Detected: " << VMEvasionDetector::VMTypeToString(detectedType);
        if (secondaryType != VMType::None) {
            ss << L" (Nested: " << VMEvasionDetector::VMTypeToString(secondaryType) << L")";
        }
        ss << L" - Confidence: " << std::fixed << std::setprecision(1) << confidenceScore << L"%";
        ss << L" - Artifacts: " << artifacts.size();
        ss << L" - Categories: " << GetCategoryCount();
    } else {
        ss << L"No VM Detected (Bare Metal) - Confidence: "
           << std::fixed << std::setprecision(1) << (100.0f - confidenceScore) << L"%";
    }

    if (timedOut) {
        ss << L" [TIMED OUT]";
    }

    return ss.str();
}

std::vector<VMArtifact> VMEvasionResult::GetArtifactsByCategory(VMDetectionCategory category) const {
    std::vector<VMArtifact> filtered;
    filtered.reserve(artifacts.size());

    for (const auto& artifact : artifacts) {
        if (artifact.category == category) {
            filtered.push_back(artifact);
        }
    }

    return filtered;
}

std::vector<VMArtifact> VMEvasionResult::GetArtifactsByVMType(VMType type) const {
    std::vector<VMArtifact> filtered;
    filtered.reserve(artifacts.size());

    for (const auto& artifact : artifacts) {
        if (artifact.associatedVMType == type) {
            filtered.push_back(artifact);
        }
    }

    return filtered;
}

size_t VMEvasionResult::GetCategoryCount() const noexcept {
    size_t count = 0;
    uint16_t flags = static_cast<uint16_t>(triggeredCategories);

    // Count set bits
    while (flags) {
        count += (flags & 1);
        flags >>= 1;
    }

    return count;
}

void VMEvasionResult::Clear() noexcept {
    isVM = false;
    detectedType = VMType::None;
    secondaryType = VMType::None;
    confidenceScore = 0.0f;
    confidenceLevel = VMConfidenceLevel::None;
    triggeredCategories = VMDetectionCategory::None;

    cpuidInfo.Clear();
    firmwareInfo.Clear();
    timingInfo = {};
    networkIndicators.clear();
    artifacts.clear();
    categoryScores.clear();

    detectionTime = {};
    detectionDuration = {};
    completed = false;
    timedOut = false;
    errorMessage.clear();
    isLegitimateCloudEnvironment = false;
    isEnterpriseVirtualization = false;
    isSuspiciousEvasion = false;
    cloudProvider.clear();
    cloudInstanceId.clear();
    cloudRegion.clear();
}

// ============================================================================
// VMEvasionDetector::Impl - PIMPL Implementation
// ============================================================================

struct VMEvasionDetector::Impl {
    // Thread synchronization
    mutable std::shared_mutex m_mutex;

    // Configuration
    VMDetectionConfig m_config;

    // External integrations
    std::shared_ptr<ThreatIntel::ThreatIntelStore> m_threatIntel;
    std::shared_ptr<SignatureStore::SignatureStore> m_signatureStore;

    // Cache management
    std::optional<VMEvasionResult> m_cachedResult;
    std::chrono::system_clock::time_point m_cacheTimestamp;
    mutable std::mutex m_cacheMutex;

    // Statistics
    VMDetectionStatistics m_statistics;

    // Callbacks
    ArtifactCallback m_artifactCallback;
    ProgressCallback m_progressCallback;

    // Known VM artifacts (pre-populated for fast lookup)
    std::unordered_set<std::wstring> m_knownVMProcesses;
    std::unordered_set<std::wstring> m_knownVMServices;
    std::vector<std::wstring> m_knownVMRegKeys;
    std::vector<std::wstring> m_knownVMFiles;
    std::vector<std::wstring> m_knownVMDeviceIDs;

    // Initialization flag
    std::atomic<bool> m_initialized{false};

    // Cancellation flag for long-running batch scans
    std::atomic<bool> m_cancelled{false};

    // Constructor
    Impl(std::shared_ptr<ThreatIntel::ThreatIntelStore> threatIntel,
         std::shared_ptr<SignatureStore::SignatureStore> signatureStore,
         const VMDetectionConfig& config)
        : m_config(config)
        , m_threatIntel(std::move(threatIntel))
        , m_signatureStore(std::move(signatureStore))
    {
        InitializeKnownArtifacts();
    }

    void InitializeKnownArtifacts() {
        // Populate known VM processes
        for (const auto& proc : VMConstants::KNOWN_VM_PROCESSES) {
            m_knownVMProcesses.insert(std::wstring(proc));
        }

        // Populate known VM services
        for (const auto& svc : VMConstants::KNOWN_VM_SERVICES) {
            m_knownVMServices.insert(std::wstring(svc));
        }

        // Populate known VM registry keys
        for (const auto& key : VMConstants::KNOWN_VM_REGISTRY_KEYS) {
            m_knownVMRegKeys.push_back(std::wstring(key));
        }

        // Populate known VM files
        for (const auto& file : VMConstants::KNOWN_VM_FILES) {
            m_knownVMFiles.push_back(std::wstring(file));
        }

        // Populate known VM device IDs
        for (const auto& dev : VMConstants::KNOWN_VM_DEVICE_IDS) {
            m_knownVMDeviceIDs.push_back(std::wstring(dev));
        }

        m_initialized.store(true, std::memory_order_release);
    }

    [[nodiscard]] bool IsCacheValid() const {
        if (!m_cachedResult.has_value()) {
            return false;
        }

        const auto now = std::chrono::system_clock::now();
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            now - m_cacheTimestamp
        ).count();

        return elapsed < VMConstants::RESULT_CACHE_TTL_SECONDS;
    }

    void InvalidateCache() {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        m_cachedResult.reset();
    }

    [[nodiscard]] std::optional<VMEvasionResult> GetCachedResult() const {
        std::lock_guard<std::mutex> lock(m_cacheMutex);

        if (!IsCacheValid()) {
            return std::nullopt;
        }

        return m_cachedResult;
    }

    void UpdateCache(const VMEvasionResult& result) {
        if (!m_config.enableCaching) {
            return;
        }

        std::lock_guard<std::mutex> lock(m_cacheMutex);
        m_cachedResult = result;
        m_cacheTimestamp = std::chrono::system_clock::now();
    }

    // ====================================================================
    // HOST CONTEXT COLLECTION — for behavioral score calibration.
    //
    // These Check* methods probe the HOST environment to determine if
    // we are on a VM/hypervisor. This information is NOT used as a
    // detection source — it CALIBRATES behavioral per-process scores.
    //
    // On a VM host: processes probing for VM artifacts → LOWER confidence
    // On bare metal: processes probing for VM artifacts → HIGHER confidence
    //
    // Primary detection is via ScanAllProcesses / AnalyzeProcessAntiVMBehavior
    // which scan TARGET PROCESS code and memory for anti-VM patterns.
    // ====================================================================
    void RunDetectionChecks(VMEvasionDetector& outer, VMEvasionResult& result) {
        const auto& config = m_config;

        if (config.IsCategoryEnabled(VMDetectionCategory::CPUID)) {
            outer.CheckCPUID(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::Registry)) {
            outer.CheckRegistryArtifacts(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::FileSystem)) {
            outer.CheckFileArtifacts(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::Network)) {
            outer.CheckNetworkAdapters(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::Firmware)) {
            outer.CheckFirmwareTables(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::Process) && config.enableProcessEnumeration) {
            outer.CheckRunningProcesses(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::Timing) && config.enableTimingChecks) {
            outer.CheckTiming(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::IOPort) && config.enableIOPortProbing) {
            outer.CheckIOPorts(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::Memory) && config.enableMemoryScanning) {
            outer.CheckMemoryArtifacts(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::Device)) {
            outer.CheckDevices(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::WMI) && config.enableWMIQueries) {
            outer.CheckWMI(result);
        }
        if (config.IsCategoryEnabled(VMDetectionCategory::Window)) {
            outer.CheckWindows(result);
        }

        outer.CalculateFinalScore(result);
        outer.DetermineVMType(result);
    }
};

// ============================================================================
// VMEvasionDetector - Public API Implementation
// ============================================================================

VMEvasionDetector::VMEvasionDetector(
    std::shared_ptr<ThreatIntel::ThreatIntelStore> threatStore,
    const VMDetectionConfig& config
)
    : m_impl(std::make_unique<Impl>(std::move(threatStore), nullptr, config))
{
    Initialize();
    SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector initialized with default configuration");
}

VMEvasionDetector::VMEvasionDetector(
    std::shared_ptr<ThreatIntel::ThreatIntelStore> threatStore,
    std::shared_ptr<SignatureStore::SignatureStore> signatureStore,
    const VMDetectionConfig& config
)
    : m_impl(std::make_unique<Impl>(std::move(threatStore), std::move(signatureStore), config))
{
    Initialize();
    SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector initialized with ThreatIntel and SignatureStore");
}

VMEvasionDetector::~VMEvasionDetector() {
    SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector shutting down");
}

VMEvasionDetector::VMEvasionDetector(VMEvasionDetector&&) noexcept = default;
VMEvasionDetector& VMEvasionDetector::operator=(VMEvasionDetector&&) noexcept = default;

void VMEvasionDetector::Initialize() {
    // Initialization already done in Impl constructor
    SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Artifact database loaded - %zu processes, %zu services, %zu registry keys",
                        m_impl->m_knownVMProcesses.size(),
                        m_impl->m_knownVMServices.size(),
                        m_impl->m_knownVMRegKeys.size());
}

// ============================================================================
// Primary Detection API
// ============================================================================

VMEvasionResult VMEvasionDetector::DetectEnvironment() {
    const auto startTime = std::chrono::high_resolution_clock::now();

    m_impl->m_statistics.totalDetections.fetch_add(1, std::memory_order_relaxed);

    // Check cache first
    if (m_impl->m_config.enableCaching) {
        if (auto cached = m_impl->GetCachedResult()) {
            m_impl->m_statistics.cacheHits.fetch_add(1, std::memory_order_relaxed);
            SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Returning cached result (VM: %d)", cached->isVM);
            return *cached;
        }
        m_impl->m_statistics.cacheMisses.fetch_add(1, std::memory_order_relaxed);
    }

    VMEvasionResult result;
    result.detectionTime = std::chrono::system_clock::now();

    try {
        // --- Phase 1: Collect host context for behavioral score calibration ---
        // This determines if we ARE on a VM so behavioral scores can be adjusted.
        // These Check* methods are context providers, not primary detection sources.
        {
            std::shared_lock<std::shared_mutex> lock(m_impl->m_mutex);
            m_impl->RunDetectionChecks(*this, result);
        }

        // --- Phase 2: Behavioral scan of all running processes ---
        // This is the PRIMARY detection: scan each process for anti-VM code patterns.
        //
        // THE COUNT IS CHECKED BECAUSE IT REPORTS ANALYSIS SUCCESS, NOT DETECTIONS.
        //
        // Measured through both layers: ScanAllProcesses forwards AnalyzeProcessesBatch
        // unchanged, that increments only when AnalyzeProcessAntiVMBehavior returns true,
        // and that function is documented "true if analysis completed successfully" and
        // ends `return result.completed`. So zero does not mean a clean machine - it means
        // NOT ONE PROCESS COULD BE ANALYSED, typically because every OpenProcess was
        // refused, on the phase the line above calls the PRIMARY detection. Total silence
        // from the primary detector is worth a line in the log.
        std::unordered_map<Utils::ProcessUtils::ProcessId, ProcessVMEvasionResult> processResults;
        const size_t analyzedProcesses = ScanAllProcesses(processResults);
        if (analyzedProcesses == 0) {
            SS_LOG_WARN(L"AntiEvasion",
                L"Behavioral anti-VM scan analysed 0 processes; the primary per-process "
                L"detection contributed nothing to this result");
        }

        // --- Phase 3: Merge behavioral results with context calibration ---
        // Adjust process behavioral scores based on host context.
        const bool hostIsVirtualized = result.isVM;
        for (auto& [pid, procResult] : processResults) {
            if (procResult.hasAntiVMBehavior) {
                // On a real VM, reduce behavioral score (anti-VM checks are
                // less suspicious because VM artifacts genuinely exist).
                if (hostIsVirtualized && procResult.evasionScore > 20.0f) {
                    procResult.evasionScore *= 0.6f;
                }

                // Add to the main result's artifact list for forensic traceability
                AddArtifact(
                    result,
                    VMDetectionCategory::BehaviorAnalysis,
                    result.detectedType,
                    procResult.evasionScore,
                    L"Process exhibits anti-VM behavior: " + procResult.processName,
                    L"PID: " + std::to_wstring(pid),
                    L"Behavioral Analysis"
                );
            }
        }

        result.completed = true;

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"VMEvasionDetector: Detection failed - %hs", e.what());
        result.completed = false;
        result.errorMessage = Utils::StringUtils::ToWide(e.what());
    }

    const auto endTime = std::chrono::high_resolution_clock::now();
    result.detectionDuration = std::chrono::duration_cast<std::chrono::nanoseconds>(endTime - startTime);

    // Update statistics
    UpdateStatistics(result, result.detectionDuration);

    // Update cache
    m_impl->UpdateCache(result);

    if (result.isVM) {
        SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Host context - VM detected (%ls, confidence: %.1f%%). "
                          L"Behavioral scores calibrated for VM environment.",
                          VMTypeToString(result.detectedType).c_str(), result.confidenceScore);
    } else {
        SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Host context - bare metal (duration: %lldms)",
                          result.detectionDuration.count() / 1000000);
    }

    return result;
}

VMEvasionResult VMEvasionDetector::DetectEnvironment(const VMDetectionConfig& config) {
    const auto startTime = std::chrono::high_resolution_clock::now();
    m_impl->m_statistics.totalDetections.fetch_add(1, std::memory_order_relaxed);

    VMEvasionResult result;
    result.detectionTime = std::chrono::system_clock::now();

    try {
        // Phase 1: Collect host context with custom config
        {
            std::unique_lock<std::shared_mutex> lock(m_impl->m_mutex);
            const auto originalConfig = m_impl->m_config;
            m_impl->m_config = config;
            m_impl->m_config.enableCaching = false;

            try {
                m_impl->RunDetectionChecks(*this, result);
            } catch (...) {
                m_impl->m_config = originalConfig;
                throw;
            }
            m_impl->m_config = originalConfig;
        }

        // Phase 2: Behavioral scan of all running processes
        //
        // Zero means nothing could be analysed rather than nothing was found; the reasoning
        // is recorded in full at the first of the three identical calls in this file.
        std::unordered_map<Utils::ProcessUtils::ProcessId, ProcessVMEvasionResult> processResults;
        const size_t analyzedProcesses = ScanAllProcesses(processResults);
        if (analyzedProcesses == 0) {
            SS_LOG_WARN(L"AntiEvasion",
                L"Behavioral anti-VM scan analysed 0 processes; the primary per-process "
                L"detection contributed nothing to this result");
        }

        // Phase 3: Merge with context calibration
        const bool hostIsVirtualized = result.isVM;
        for (auto& [pid, procResult] : processResults) {
            if (procResult.hasAntiVMBehavior) {
                if (hostIsVirtualized && procResult.evasionScore > 20.0f) {
                    procResult.evasionScore *= 0.6f;
                }
                AddArtifact(result, VMDetectionCategory::BehaviorAnalysis,
                    result.detectedType, procResult.evasionScore,
                    L"Process exhibits anti-VM behavior: " + procResult.processName,
                    L"PID: " + std::to_wstring(pid), L"Behavioral Analysis");
            }
        }

        result.completed = true;

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"VMEvasionDetector: Custom-config detection failed - %hs", e.what());
        result.completed = false;
        result.errorMessage = Utils::StringUtils::ToWide(e.what());
    }

    const auto endTime = std::chrono::high_resolution_clock::now();
    result.detectionDuration = std::chrono::duration_cast<std::chrono::nanoseconds>(endTime - startTime);
    UpdateStatistics(result, result.detectionDuration);

    if (result.isVM) {
        SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Host context (custom config) - VM detected (%ls, confidence: %.1f%%)",
                           VMTypeToString(result.detectedType).c_str(), result.confidenceScore);
    }

    return result;
}

VMEvasionResult VMEvasionDetector::DetectEnvironmentWithProgress(ProgressCallback callback) {
    const auto startTime = std::chrono::high_resolution_clock::now();
    m_impl->m_statistics.totalDetections.fetch_add(1, std::memory_order_relaxed);

    VMEvasionResult result;
    result.detectionTime = std::chrono::system_clock::now();

    try {
        // Phase 1: Collect host context with progress reporting
        {
            std::unique_lock<std::shared_mutex> lock(m_impl->m_mutex);
            m_impl->m_progressCallback = std::move(callback);

            try {
                m_impl->RunDetectionChecks(*this, result);
            } catch (...) {
                m_impl->m_progressCallback = nullptr;
                throw;
            }
            m_impl->m_progressCallback = nullptr;
        }

        // Phase 2: Behavioral scan of all running processes
        //
        // Zero means nothing could be analysed rather than nothing was found; the reasoning
        // is recorded in full at the first of the three identical calls in this file.
        std::unordered_map<Utils::ProcessUtils::ProcessId, ProcessVMEvasionResult> processResults;
        const size_t analyzedProcesses = ScanAllProcesses(processResults);
        if (analyzedProcesses == 0) {
            SS_LOG_WARN(L"AntiEvasion",
                L"Behavioral anti-VM scan analysed 0 processes; the primary per-process "
                L"detection contributed nothing to this result");
        }

        // Phase 3: Merge with context calibration
        const bool hostIsVirtualized = result.isVM;
        for (auto& [pid, procResult] : processResults) {
            if (procResult.hasAntiVMBehavior) {
                if (hostIsVirtualized && procResult.evasionScore > 20.0f) {
                    procResult.evasionScore *= 0.6f;
                }
                AddArtifact(result, VMDetectionCategory::BehaviorAnalysis,
                    result.detectedType, procResult.evasionScore,
                    L"Process exhibits anti-VM behavior: " + procResult.processName,
                    L"PID: " + std::to_wstring(pid), L"Behavioral Analysis");
            }
        }

        result.completed = true;

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"VMEvasionDetector: Detection with progress failed - %hs", e.what());
        result.completed = false;
        result.errorMessage = Utils::StringUtils::ToWide(e.what());
    }

    const auto endTime = std::chrono::high_resolution_clock::now();
    result.detectionDuration = std::chrono::duration_cast<std::chrono::nanoseconds>(endTime - startTime);
    UpdateStatistics(result, result.detectionDuration);
    m_impl->UpdateCache(result);

    if (result.isVM) {
        SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Host context - VM detected (%ls, confidence: %.1f%%)",
                           VMTypeToString(result.detectedType).c_str(), result.confidenceScore);
    }

    return result;
}

CPUIDInfo VMEvasionDetector::QuickDetectCPUID() {
    CPUIDInfo info;

    try {
        // Check hypervisor bit using assembly function (with fallback)
        info.hypervisorPresent = Safe_CheckCPUIDHypervisorBit();

        if (info.hypervisorPresent) {
            // Get vendor string from CPUID leaf 0x40000000
            char vendorBuffer[13] = {0};
            Safe_GetCPUIDVendorString(vendorBuffer, sizeof(vendorBuffer));
            info.vendorString = std::string(vendorBuffer, 12);

            // Parse vendor string to determine VM type
            info.detectedType = ParseHypervisorVendor(info.vendorString);
            info.isReliable = (info.detectedType != VMType::Unknown && info.detectedType != VMType::None);

            SS_LOG_INFO(L"AntiEvasion", L"QuickDetectCPUID: Hypervisor detected - Vendor: %ls, Type: %ls",
                              Utils::StringUtils::ToWide(info.vendorString).c_str(),
                              VMTypeToString(info.detectedType).c_str());
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"QuickDetectCPUID failed: %hs", e.what());
        info.Clear();
    }

    return info;
}

bool VMEvasionDetector::IsRunningInVM() {
    // Check cache first
    if (auto cached = m_impl->GetCachedResult()) {
        return cached->isVM;
    }

    // Quick CPUID check
    auto cpuidInfo = QuickDetectCPUID();
    return cpuidInfo.hypervisorPresent;
}

// ============================================================================
// Individual Detection Methods
// ============================================================================

void VMEvasionDetector::CheckCPUID(VMEvasionResult& result) {
    try {
        result.cpuidInfo = QuickDetectCPUID();

        if (result.cpuidInfo.hypervisorPresent) {
            AddArtifact(
                result,
                VMDetectionCategory::CPUID,
                result.cpuidInfo.detectedType,
                95.0f,  // Very high confidence
                L"CPUID hypervisor bit set (leaf 0x1, ECX bit 31)",
                Utils::StringUtils::ToWide(result.cpuidInfo.vendorString),
                L"CPUID.0x1.ECX[31]"
            );

            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::CPUID;
            result.categoryScores[VMDetectionCategory::CPUID] = 95.0f;

            m_impl->m_statistics.categoryTriggerCounts[0].fetch_add(1, std::memory_order_relaxed);
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckCPUID failed: %hs", e.what());
    }
}

void VMEvasionDetector::CheckRegistryArtifacts(VMEvasionResult& result) {
    try {
        float categoryScore = 0.0f;
        size_t foundCount = 0;

        for (const auto& keyPath : m_impl->m_knownVMRegKeys) {
            try {
                // Try both HKLM and HKCU
                if (Utils::RegistryUtils::KeyExists(HKEY_LOCAL_MACHINE, keyPath)) {
                    foundCount++;

                    // Determine VM type from registry key
                    VMType vmType = VMType::Unknown;
                    float confidence = 80.0f;

                    if (keyPath.find(L"VMware") != std::wstring::npos) {
                        vmType = VMType::VMware;
                        confidence = 90.0f;
                    } else if (keyPath.find(L"VirtualBox") != std::wstring::npos || keyPath.find(L"VBox") != std::wstring::npos) {
                        vmType = VMType::VirtualBox;
                        confidence = 90.0f;
                    } else if (keyPath.find(L"Virtual Machine") != std::wstring::npos) {
                        vmType = VMType::HyperV;
                        confidence = 85.0f;
                    } else if (keyPath.find(L"Parallels") != std::wstring::npos) {
                        vmType = VMType::Parallels;
                        confidence = 90.0f;
                    }

                    AddArtifact(
                        result,
                        VMDetectionCategory::Registry,
                        vmType,
                        confidence,
                        L"VM-specific registry key found",
                        keyPath,
                        L"HKEY_LOCAL_MACHINE\\" + keyPath
                    );

                    categoryScore = std::max(categoryScore, confidence);
                }
            } catch (...) {
                // Key doesn't exist or access denied - continue
            }
        }

        if (foundCount > 0) {
            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::Registry;
            result.categoryScores[VMDetectionCategory::Registry] = categoryScore;
            m_impl->m_statistics.categoryTriggerCounts[1].fetch_add(1, std::memory_order_relaxed);

            SS_LOG_INFO(L"AntiEvasion", L"CheckRegistryArtifacts: Found %zu VM registry keys", foundCount);
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckRegistryArtifacts failed: %hs", e.what());
    }
}

void VMEvasionDetector::CheckFileArtifacts(VMEvasionResult& result) {
    try {
        float categoryScore = 0.0f;
        size_t foundCount = 0;

        for (const auto& filePath : m_impl->m_knownVMFiles) {
            if (Utils::FileUtils::Exists(filePath)) {
                foundCount++;

                // Determine VM type from file path
                VMType vmType = VMType::Unknown;
                float confidence = 75.0f;

                if (filePath.find(L"vmware") != std::wstring::npos || filePath.find(L"VMware") != std::wstring::npos) {
                    vmType = VMType::VMware;
                    confidence = 85.0f;
                } else if (filePath.find(L"VBox") != std::wstring::npos) {
                    vmType = VMType::VirtualBox;
                    confidence = 85.0f;
                } else if (filePath.find(L"prl") != std::wstring::npos || filePath.find(L"Parallels") != std::wstring::npos) {
                    vmType = VMType::Parallels;
                    confidence = 85.0f;
                } else if (filePath.find(L"xen") != std::wstring::npos) {
                    vmType = VMType::Xen;
                    confidence = 85.0f;
                }

                AddArtifact(
                    result,
                    VMDetectionCategory::FileSystem,
                    vmType,
                    confidence,
                    L"VM-specific driver or tool file found",
                    filePath,
                    filePath
                );

                categoryScore = std::max(categoryScore, confidence);
            }
        }

        if (foundCount > 0) {
            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::FileSystem;
            result.categoryScores[VMDetectionCategory::FileSystem] = categoryScore;
            m_impl->m_statistics.categoryTriggerCounts[2].fetch_add(1, std::memory_order_relaxed);

            SS_LOG_INFO(L"AntiEvasion", L"CheckFileArtifacts: Found %zu VM files", foundCount);
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckFileArtifacts failed: %hs", e.what());
    }
}

void VMEvasionDetector::CheckNetworkAdapters(VMEvasionResult& result) {
    try {
        std::vector<Utils::NetworkUtils::NetworkAdapterInfo> adapters;
        Utils::NetworkUtils::GetNetworkAdapters(adapters);
        float categoryScore = 0.0f;

        for (const auto& adapter : adapters) {
            auto mac = adapter.macAddress;
            VMType vmType = CheckMACAddress(mac);

            if (vmType != VMType::None) {
                VMNetworkInfo netInfo;
                netInfo.macAddress = mac;
                netInfo.adapterName = adapter.friendlyName;
                netInfo.associatedVMType = vmType;
                
                // =========================================================
                // FALSE POSITIVE FIX: Reduce confidence for cloud VMs
                // =========================================================
                // Cloud providers use VM MAC addresses legitimately.
                // Lower confidence for known cloud VM types to prevent
                // flagging AWS EC2, Azure, and GCP instances as suspicious.
                // =========================================================
                float confidence = 80.0f;
                if (IsLegitimateCloudVMType(vmType)) {
                    confidence = 30.0f;  // Lower confidence for cloud VMs
                    netInfo.confidence = confidence;
                } else if (vmType == VMType::VMware) {
                    // VMware could be desktop or enterprise vSphere
                    // Use moderate confidence until other checks confirm
                    confidence = 50.0f;
                    netInfo.confidence = confidence;
                } else {
                    netInfo.confidence = confidence;
                }
                
                netInfo.isVirtualAdapter = true;

                result.networkIndicators.push_back(netInfo);

                std::wstringstream macStr;
                macStr << std::hex << std::setfill(L'0') << std::uppercase;
                for (size_t i = 0; i < mac.bytes.size(); ++i) {
                    if (i > 0) macStr << L":";
                    macStr << std::setw(2) << static_cast<int>(mac.bytes[i]);
                }

                AddArtifact(
                    result,
                    VMDetectionCategory::Network,
                    vmType,
                    confidence,
                    L"VM-specific MAC OUI detected",
                    macStr.str(),
                    adapter.friendlyName
                );

                categoryScore = std::max(categoryScore, 80.0f);
            }
        }

        if (!result.networkIndicators.empty()) {
            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::Network;
            result.categoryScores[VMDetectionCategory::Network] = categoryScore;
            m_impl->m_statistics.categoryTriggerCounts[3].fetch_add(1, std::memory_order_relaxed);

            SS_LOG_INFO(L"AntiEvasion", L"CheckNetworkAdapters: Found %zu VM network adapters", result.networkIndicators.size());
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckNetworkAdapters failed: %hs", e.what());
    }
}

void VMEvasionDetector::CheckFirmwareTables(VMEvasionResult& result) {
    try {
        // Query BIOS info from Registry as a fallback since SystemUtils doesn't provide direct SMBIOS access
        std::wstring biosVendor, biosVersion, systemManufacturer, systemModel;

        (void)Utils::RegistryUtils::QuickReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVendor", biosVendor);
        (void)Utils::RegistryUtils::QuickReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVersion", biosVersion);
        (void)Utils::RegistryUtils::QuickReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer", systemManufacturer);
        (void)Utils::RegistryUtils::QuickReadString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName", systemModel);

        result.firmwareInfo.biosVendor = biosVendor;
        result.firmwareInfo.biosVersion = biosVersion;
        result.firmwareInfo.systemManufacturer = systemManufacturer;
        result.firmwareInfo.systemProductName = systemModel;

        float categoryScore = 0.0f;
        VMType detectedType = VMType::None;

        // Check for known firmware strings
        for (const auto& vmString : VMConstants::KNOWN_FIRMWARE_STRINGS) {
            bool found = false;

            if (biosVendor.find(vmString) != std::wstring::npos ||
                biosVersion.find(vmString) != std::wstring::npos ||
                systemManufacturer.find(vmString) != std::wstring::npos ||
                systemModel.find(vmString) != std::wstring::npos) {
                found = true;
            }

            if (found) {
                // Determine VM type
                if (vmString.find(L"VMware") != std::wstring::npos || vmString.find(L"VMWARE") != std::wstring::npos) {
                    detectedType = VMType::VMware;
                    categoryScore = 95.0f;
                } else if (vmString.find(L"VirtualBox") != std::wstring::npos || vmString.find(L"VBOX") != std::wstring::npos || vmString.find(L"innotek") != std::wstring::npos) {
                    detectedType = VMType::VirtualBox;
                    categoryScore = 95.0f;
                } else if (vmString.find(L"Hyper-V") != std::wstring::npos || vmString.find(L"Microsoft Corporation") != std::wstring::npos) {
                    detectedType = VMType::HyperV;
                    categoryScore = 90.0f;
                } else if (vmString.find(L"QEMU") != std::wstring::npos || vmString.find(L"Bochs") != std::wstring::npos || vmString.find(L"SeaBIOS") != std::wstring::npos) {
                    detectedType = VMType::QEMU;
                    categoryScore = 90.0f;
                } else if (vmString.find(L"Xen") != std::wstring::npos || vmString.find(L"XEN") != std::wstring::npos) {
                    detectedType = VMType::Xen;
                    categoryScore = 90.0f;
                } else if (vmString.find(L"Parallels") != std::wstring::npos) {
                    detectedType = VMType::Parallels;
                    categoryScore = 90.0f;
                } else if (vmString.find(L"KVM") != std::wstring::npos) {
                    detectedType = VMType::KVM;
                    categoryScore = 85.0f;
                } else if (vmString.find(L"Amazon") != std::wstring::npos) {
                    detectedType = VMType::AmazonEC2;
                    categoryScore = 85.0f;
                } else if (vmString.find(L"Google") != std::wstring::npos) {
                    detectedType = VMType::GoogleCloud;
                    categoryScore = 85.0f;
                } else {
                    detectedType = VMType::GenericHypervisor;
                    categoryScore = 70.0f;
                }

                AddArtifact(
                    result,
                    VMDetectionCategory::Firmware,
                    detectedType,
                    categoryScore,
                    L"VM signature in firmware/SMBIOS tables",
                    vmString,
                    L"SMBIOS"
                );
            }
        }

        if (categoryScore > 0.0f) {
            result.firmwareInfo.detectedType = detectedType;
            result.firmwareInfo.confidence = categoryScore;
            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::Firmware;
            result.categoryScores[VMDetectionCategory::Firmware] = categoryScore;
            m_impl->m_statistics.categoryTriggerCounts[4].fetch_add(1, std::memory_order_relaxed);

            SS_LOG_INFO(L"AntiEvasion", L"CheckFirmwareTables: VM firmware detected - %ls", VMTypeToString(detectedType).c_str());
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckFirmwareTables failed: %hs", e.what());
    }
}

void VMEvasionDetector::CheckRunningProcesses(VMEvasionResult& result) {
    try {
        std::vector<Utils::ProcessUtils::ProcessBasicInfo> processes;
        Utils::ProcessUtils::EnumerateProcesses(processes);
        float categoryScore = 0.0f;
        size_t foundCount = 0;

        for (const auto& proc : processes) {
            std::wstring procNameLower = Utils::StringUtils::ToLowerCopy(proc.name);

            if (m_impl->m_knownVMProcesses.count(procNameLower) > 0) {
                foundCount++;

                // Determine VM type from process name
                VMType vmType = VMType::Unknown;
                float confidence = 70.0f;

                if (procNameLower.find(L"vmware") != std::wstring::npos || procNameLower.find(L"vmtoolsd") != std::wstring::npos) {
                    vmType = VMType::VMware;
                    confidence = 85.0f;
                } else if (procNameLower.find(L"vbox") != std::wstring::npos) {
                    vmType = VMType::VirtualBox;
                    confidence = 85.0f;
                } else if (procNameLower.find(L"vmms") != std::wstring::npos || procNameLower.find(L"vmwp") != std::wstring::npos) {
                    vmType = VMType::HyperV;
                    confidence = 85.0f;
                } else if (procNameLower.find(L"qemu") != std::wstring::npos) {
                    vmType = VMType::QEMU;
                    confidence = 85.0f;
                } else if (procNameLower.find(L"xen") != std::wstring::npos) {
                    vmType = VMType::Xen;
                    confidence = 85.0f;
                } else if (procNameLower.find(L"prl_") != std::wstring::npos) {
                    vmType = VMType::Parallels;
                    confidence = 85.0f;
                } else if (procNameLower.find(L"sbie") != std::wstring::npos) {
                    vmType = VMType::Sandboxie;
                    confidence = 80.0f;
                } else if (procNameLower.find(L"wine") != std::wstring::npos) {
                    vmType = VMType::Wine;
                    confidence = 75.0f;
                }

                AddArtifact(
                    result,
                    VMDetectionCategory::Process,
                    vmType,
                    confidence,
                    L"VM-specific process detected",
                    proc.name,
                    L"PID: " + std::to_wstring(proc.pid)
                );

                categoryScore = std::max(categoryScore, confidence);
            }
        }

        if (foundCount > 0) {
            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::Process;
            result.categoryScores[VMDetectionCategory::Process] = categoryScore;
            m_impl->m_statistics.categoryTriggerCounts[5].fetch_add(1, std::memory_order_relaxed);

            SS_LOG_INFO(L"AntiEvasion", L"CheckRunningProcesses: Found %zu VM processes", foundCount);
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckRunningProcesses failed: %hs", e.what());
    }
}

void VMEvasionDetector::CheckTiming(VMEvasionResult& result) {
    try {
        // Use assembly function to measure RDTSC timing (with fallback)
        const uint32_t iterations = 1000;
        uint64_t delta = Safe_MeasureRDTSCTimingDelta(iterations);

        result.timingInfo.rdtscDelta = delta;
        result.timingInfo.sampleCount = iterations;
        result.timingInfo.averageDelta = delta / iterations;

        // Threshold for VM detection (VMs typically have higher RDTSC variance)
        constexpr uint64_t VM_THRESHOLD = 1000;  // Cycles

        if (result.timingInfo.averageDelta > VM_THRESHOLD) {
            result.timingInfo.timingAnomalyDetected = true;
            result.timingInfo.confidence = 60.0f;  // Medium confidence (can be noisy)

            AddArtifact(
                result,
                VMDetectionCategory::Timing,
                VMType::GenericHypervisor,
                60.0f,
                L"RDTSC timing anomaly detected (VM overhead)",
                std::to_wstring(result.timingInfo.averageDelta) + L" cycles",
                L"RDTSC"
            );

            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::Timing;
            result.categoryScores[VMDetectionCategory::Timing] = 60.0f;
            m_impl->m_statistics.categoryTriggerCounts[6].fetch_add(1, std::memory_order_relaxed);

            SS_LOG_INFO(L"AntiEvasion", L"CheckTiming: Timing anomaly detected - avg %llu cycles", result.timingInfo.averageDelta);
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckTiming failed: %hs", e.what());
    }
}

void VMEvasionDetector::CheckIOPorts(VMEvasionResult& result) {
    // =========================================================================
    // I/O PORT VM DETECTION
    // =========================================================================
    // Uses SEH-isolated helper functions to avoid C2712 error.
    // SEH (__try/__except) cannot be used in functions with C++ objects
    // that have destructors (std::wstring, etc.), so we isolate the
    // privileged I/O operations in separate POD-only functions.
    // =========================================================================

    // Probe all I/O ports using SEH-isolated helper
    IOPortProbeResult probeResult = ProbeAllIOPorts_SEH();

    // -------------------------------------------------------------------------
    // 1. VMware Backdoor Detection
    // -------------------------------------------------------------------------
    if (probeResult.vmwareDetected) {
        AddArtifact(result, VMDetectionCategory::IOPort, VMType::VMware, 95.0f,
                   L"VMware Backdoor port communication successful",
                   L"Magic: 0x" + std::to_wstring(probeResult.vmwareResponse), 
                   L"I/O Port Probe");
        
        result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::IOPort;
        result.categoryScores[VMDetectionCategory::IOPort] = 95.0f;
        m_impl->m_statistics.categoryTriggerCounts[7].fetch_add(1, std::memory_order_relaxed);
        
        SS_LOG_INFO(L"AntiEvasion", L"CheckIOPorts: VMware backdoor detected");
    }

    // -------------------------------------------------------------------------
    // 2. VirtualBox I/O Port Detection
    // -------------------------------------------------------------------------
    if (probeResult.vboxDetected) {
        AddArtifact(result, VMDetectionCategory::IOPort, VMType::VirtualBox, 90.0f,
                   L"VirtualBox I/O Port (0x4042) accessed without exception",
                   L"Value: 0x" + std::to_wstring(probeResult.vboxResponse), 
                   L"I/O Port Probe");

        result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::IOPort;
        result.categoryScores[VMDetectionCategory::IOPort] = 
            std::max(result.categoryScores[VMDetectionCategory::IOPort], 90.0f);
        m_impl->m_statistics.categoryTriggerCounts[7].fetch_add(1, std::memory_order_relaxed);
        
        SS_LOG_INFO(L"AntiEvasion", L"CheckIOPorts: VirtualBox I/O port detected");
    }
}

void VMEvasionDetector::CheckMemoryArtifacts(VMEvasionResult& result) {
    try {
        // Check descriptor tables (IDT, GDT, LDT) using assembly functions (with fallback)
        uint64_t idtBase = Safe_GetIDTBase();

        // On bare metal, IDT/GDT are typically in low memory
        // In VMs, they're often relocated to higher addresses
        // Note: Fallback returns 0xFFFFFFFF'FFFFFFFF as sentinel (skip check)
        constexpr uint64_t TYPICAL_IDT_THRESHOLD = 0xFFFFFF;  // ~16MB
        constexpr uint64_t SENTINEL_VALUE = 0xFFFFFFFF'FFFFFFFF;

        if (idtBase != SENTINEL_VALUE && idtBase > TYPICAL_IDT_THRESHOLD) {
            AddArtifact(
                result,
                VMDetectionCategory::Memory,
                VMType::GenericHypervisor,
                55.0f,
                L"IDT base address anomaly (typical of VM)",
                L"0x" + Utils::StringUtils::Format(L"%llX", idtBase),
                L"SIDT"
            );

            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::Memory;
            result.categoryScores[VMDetectionCategory::Memory] = 55.0f;
            m_impl->m_statistics.categoryTriggerCounts[8].fetch_add(1, std::memory_order_relaxed);
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckMemoryArtifacts failed: %hs", e.what());
    }
}

void VMEvasionDetector::CheckDevices(VMEvasionResult& result) {
    SS_LOG_INFO(L"AntiEvasion", L"CheckDevices: Starting device enumeration");

    HDEVINFO hDevInfo = SetupDiGetClassDevsW(
        nullptr,                    // No specific enumerator
        nullptr,                    // No specific device instance ID
        nullptr,                    // No specific window
        DIGCF_ALLCLASSES | DIGCF_PRESENT // All classes, present devices only
    );

    if (hDevInfo == INVALID_HANDLE_VALUE) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckDevices: SetupDiGetClassDevsW failed with error %lu", GetLastError());
        return;
    }

    try {
        SP_DEVINFO_DATA devInfoData = { 0 };
        devInfoData.cbSize = sizeof(SP_DEVINFO_DATA);

        float categoryScore = 0.0f;
        size_t foundCount = 0;
        std::vector<wchar_t> buffer;
        const DWORD INITIAL_BUFFER_SIZE = 1024;
        buffer.resize(INITIAL_BUFFER_SIZE);

        for (DWORD i = 0; SetupDiEnumDeviceInfo(hDevInfo, i, &devInfoData); i++) {
            DWORD dataType = 0;
            DWORD requiredSize = 0;

            // Get Hardware ID property
            BOOL success = SetupDiGetDeviceRegistryPropertyW(
                hDevInfo,
                &devInfoData,
                SPDRP_HARDWAREID,
                &dataType,
                reinterpret_cast<PBYTE>(buffer.data()),
                static_cast<DWORD>(buffer.size() * sizeof(wchar_t)),
                &requiredSize
            );

            if (!success && GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                // Resize buffer and try again
                buffer.resize((requiredSize / sizeof(wchar_t)) + 2); // +2 for safety
                success = SetupDiGetDeviceRegistryPropertyW(
                    hDevInfo,
                    &devInfoData,
                    SPDRP_HARDWAREID,
                    &dataType,
                    reinterpret_cast<PBYTE>(buffer.data()),
                    static_cast<DWORD>(buffer.size() * sizeof(wchar_t)),
                    &requiredSize
                );
            }

            if (success) {
                // Hardware IDs are REG_MULTI_SZ (list of null-terminated strings, double-null
                // terminated). Treat the registry payload as untrusted: bound traversal by the
                // returned `requiredSize` (in WCHARs) so a malformed value missing its terminating
                // double-NUL cannot drive wcslen / pointer arithmetic past the buffer.
                wchar_t* currentId = buffer.data();
                const size_t bufferWchars = (requiredSize / sizeof(wchar_t));
                wchar_t* const bufferEnd = buffer.data() + bufferWchars;
                bool deviceMatch = false;

                while (currentId < bufferEnd && *currentId && !deviceMatch) {
                    std::wstring idStr(currentId);
                    // Normalize to lower case for comparison (ToUpper not available, checking against ToUpper constants requires adjustment)
                    // Note: We'll compare lower-to-lower since ToUpper isn't in Utils
                    std::wstring idStrLower = Utils::StringUtils::ToLowerCopy(idStr);

                    // Check against known VM device IDs
                    for (const auto& knownId : m_impl->m_knownVMDeviceIDs) {
                        std::wstring knownIdLower = Utils::StringUtils::ToLowerCopy(knownId);

                        if (idStrLower.find(knownIdLower) != std::wstring::npos) {
                            foundCount++;
                            deviceMatch = true;

                            // Determine VM type based on vendor IDs - checking against lower case
                            VMType vmType = VMType::Unknown;
                            if (idStrLower.find(L"ven_15ad") != std::wstring::npos) vmType = VMType::VMware;
                            else if (idStrLower.find(L"ven_80ee") != std::wstring::npos) vmType = VMType::VirtualBox;
                            else if (idStrLower.find(L"ven_1414") != std::wstring::npos || idStrLower.find(L"vmbus") != std::wstring::npos) vmType = VMType::HyperV;
                            else if (idStrLower.find(L"ven_1af4") != std::wstring::npos) vmType = VMType::KVM; // Red Hat VirtIO
                            else if (idStrLower.find(L"ven_1234") != std::wstring::npos) vmType = VMType::QEMU;
                            else vmType = VMType::GenericHypervisor;

                            AddArtifact(
                                result,
                                VMDetectionCategory::Device,
                                vmType,
                                85.0f, // High confidence for hardware ID match
                                L"VM-specific hardware device detected",
                                idStr,
                                L"SetupAPI: " + idStr
                            );

                            categoryScore = std::max(categoryScore, 85.0f);
                            break;
                        }
                    }

                    // Move to next string in MULTI_SZ, using a bounded length so
                    // a missing NUL terminator cannot read past `bufferEnd`.
                    const size_t remaining = static_cast<size_t>(bufferEnd - currentId);
                    const size_t segLen = wcsnlen(currentId, remaining);
                    if (segLen >= remaining) {
                        // Unterminated segment — abort traversal of this property.
                        break;
                    }
                    currentId += segLen + 1;
                }
            }
        }

        if (foundCount > 0) {
            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::Device;
            result.categoryScores[VMDetectionCategory::Device] = categoryScore;
            m_impl->m_statistics.categoryTriggerCounts[9].fetch_add(1, std::memory_order_relaxed); // Index 9 is Device

            SS_LOG_INFO(L"AntiEvasion", L"CheckDevices: Found %zu VM devices", foundCount);
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckDevices failed with exception: %hs", e.what());
    }

    SetupDiDestroyDeviceInfoList(hDevInfo);
}

void VMEvasionDetector::CheckWMI(VMEvasionResult& result) {
    HRESULT hres;

    // Initialize COM
    hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    bool coInitialized = SUCCEEDED(hres);

    if (FAILED(hres) && hres != RPC_E_CHANGED_MODE) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckWMI: Failed to initialize COM library. Error code = 0x%X", static_cast<uint32_t>(hres));
        return;
    }

    IWbemLocator* pLoc = nullptr;
    IWbemServices* pSvc = nullptr;

    try {
        // Obtain the initial locator to WMI
        hres = CoCreateInstance(
            CLSID_WbemLocator,
            0,
            CLSCTX_INPROC_SERVER,
            IID_IWbemLocator, (LPVOID*)&pLoc);

        if (FAILED(hres)) {
            throw std::runtime_error("Failed to create IWbemLocator object");
        }

        // Connect to WMI through the IWbemLocator::ConnectServer method
        hres = pLoc->ConnectServer(
             _bstr_t(L"ROOT\\CIMV2"), // Object path of WMI namespace
             NULL,                    // User name. NULL = current user
             NULL,                    // User password. NULL = current
             0,                       // Locale. NULL indicates current
             NULL,                    // Security flags.
             0,                       // Authority (for example, Kerberos)
             0,                       // Context object
             &pSvc                    // pointer to IWbemServices proxy
        );

        if (FAILED(hres)) {
            throw std::runtime_error("Could not connect to WMI server");
        }

        // Set security levels on the proxy
        hres = CoSetProxyBlanket(
           pSvc,                        // Indicates the proxy to set
           RPC_C_AUTHN_WINNT,           // RPC_C_AUTHN_xxx
           RPC_C_AUTHZ_NONE,            // RPC_C_AUTHZ_xxx
           NULL,                        // Server principal name
           RPC_C_AUTHN_LEVEL_CALL,      // RPC_C_AUTHN_LEVEL_xxx
           RPC_C_IMP_LEVEL_IMPERSONATE, // RPC_C_IMP_LEVEL_xxx
           NULL,                        // client identity
           EOAC_NONE                    // proxy capabilities
        );

        if (FAILED(hres)) {
            throw std::runtime_error("Could not set proxy blanket");
        }

        // Helper lambda to query and check properties
        auto CheckWMIClass = [&](const wchar_t* query, const wchar_t* className) {
             IEnumWbemClassObject* pEnum = nullptr;
             hres = pSvc->ExecQuery(
                bstr_t("WQL"),
                bstr_t(query),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                NULL,
                &pEnum);

             if (FAILED(hres)) return;

             IWbemClassObject* pclsObj = nullptr;
             ULONG uReturn = 0;

             while (pEnum) {
                HRESULT hr = pEnum->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
                if (0 == uReturn) break;

                VARIANT vtProp;

                // Check Manufacturer
                if (SUCCEEDED(pclsObj->Get(L"Manufacturer", 0, &vtProp, 0, 0))) {
                    if (vtProp.vt == VT_BSTR) {
                         std::wstring manufacturer(vtProp.bstrVal, SysStringLen(vtProp.bstrVal));

                         for (const auto& known : VMConstants::KNOWN_FIRMWARE_STRINGS) {
                             // Case insensitive check
                             std::wstring mfgLower = Utils::StringUtils::ToLowerCopy(manufacturer);
                             std::wstring knownLower = Utils::StringUtils::ToLowerCopy(std::wstring(known));

                             if (mfgLower.find(knownLower) != std::wstring::npos) {
                                  VMType type = VMType::GenericHypervisor;
                                  if (mfgLower.find(L"vmware") != std::wstring::npos) type = VMType::VMware;
                                  else if (mfgLower.find(L"virtualbox") != std::wstring::npos || mfgLower.find(L"vbox") != std::wstring::npos) type = VMType::VirtualBox;
                                  else if (mfgLower.find(L"hyper-v") != std::wstring::npos) type = VMType::HyperV;
                                  else if (mfgLower.find(L"xen") != std::wstring::npos) type = VMType::Xen;
                                  else if (mfgLower.find(L"qemu") != std::wstring::npos) type = VMType::QEMU;

                                  AddArtifact(result, VMDetectionCategory::WMI, type, 85.0f,
                                      L"WMI Manufacturer string indicates VM", manufacturer, className);

                                  result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::WMI;
                                  result.categoryScores[VMDetectionCategory::WMI] = std::max(result.categoryScores[VMDetectionCategory::WMI], 85.0f);
                                  m_impl->m_statistics.categoryTriggerCounts[10].fetch_add(1, std::memory_order_relaxed);
                             }
                         }
                    }
                    VariantClear(&vtProp);
                }

                // Check Model
                if (SUCCEEDED(pclsObj->Get(L"Model", 0, &vtProp, 0, 0))) {
                     if (vtProp.vt == VT_BSTR) {
                         std::wstring model(vtProp.bstrVal, SysStringLen(vtProp.bstrVal));

                         for (const auto& known : VMConstants::KNOWN_FIRMWARE_STRINGS) {
                             std::wstring modelLower = Utils::StringUtils::ToLowerCopy(model);
                             std::wstring knownLower = Utils::StringUtils::ToLowerCopy(std::wstring(known));

                             if (modelLower.find(knownLower) != std::wstring::npos) {
                                  AddArtifact(result, VMDetectionCategory::WMI, VMType::GenericHypervisor, 85.0f,
                                      L"WMI Model string indicates VM", model, className);
                                  result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::WMI;
                                  result.categoryScores[VMDetectionCategory::WMI] = std::max(result.categoryScores[VMDetectionCategory::WMI], 85.0f);
                                  m_impl->m_statistics.categoryTriggerCounts[10].fetch_add(1, std::memory_order_relaxed);
                             }
                         }
                     }
                     VariantClear(&vtProp);
                }

                pclsObj->Release();
             }
             if (pEnum) pEnum->Release();
        };

        CheckWMIClass(L"SELECT * FROM Win32_ComputerSystem", L"Win32_ComputerSystem");
        CheckWMIClass(L"SELECT * FROM Win32_BaseBoard", L"Win32_BaseBoard");

    } catch (const std::exception& e) {
         SS_LOG_ERROR(L"AntiEvasion", L"CheckWMI failed: %hs", e.what());
    }

    if (pSvc) pSvc->Release();
    if (pLoc) pLoc->Release();
    if (coInitialized) CoUninitialize();
}

void VMEvasionDetector::CheckWindows(VMEvasionResult& result) {
    try {
        WindowSearchContext context;

        // Enumerate all top-level windows
        if (!EnumWindows(EnumWindowsProc, reinterpret_cast<LPARAM>(&context))) {
            SS_LOG_WARN(L"AntiEvasion", L"CheckWindows: EnumWindows returned false (last error: %lu)", GetLastError());
            // Continue processing any found windows anyway
        }

        if (!context.matches.empty()) {
            float categoryScore = 0.0f;

            for (const auto& match : context.matches) {
                const std::wstring& className = match.first;
                const std::wstring& windowTitle = match.second;

                // Determine VM type based on class name
                VMType vmType = VMType::Unknown;
                if (className.find(L"VMware") != std::wstring::npos || className == L"VMSwitchUserControlClass") vmType = VMType::VMware;
                else if (className.find(L"VBox") != std::wstring::npos) vmType = VMType::VirtualBox;
                else if (className.find(L"Parallels") != std::wstring::npos || className.find(L"Prl") != std::wstring::npos) vmType = VMType::Parallels;
                else if (className.find(L"Hyper-V") != std::wstring::npos || className == L"VMBusHidWindow") vmType = VMType::HyperV;
                else if (className.find(L"Sandboxie") != std::wstring::npos) vmType = VMType::Sandboxie;

                AddArtifact(
                    result,
                    VMDetectionCategory::Window,
                    vmType,
                    75.0f, // Good confidence but windows can be spoofed
                    L"VM-specific window class detected",
                    className,
                    windowTitle.empty() ? className : (className + L" (" + windowTitle + L")")
                );

                categoryScore = std::max(categoryScore, 75.0f);
            }

            result.triggeredCategories = result.triggeredCategories | VMDetectionCategory::Window;
            result.categoryScores[VMDetectionCategory::Window] = categoryScore;
            m_impl->m_statistics.categoryTriggerCounts[12].fetch_add(1, std::memory_order_relaxed); // Index 12 is Window

            SS_LOG_INFO(L"AntiEvasion", L"CheckWindows: Found %zu VM windows", context.matches.size());
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"CheckWindows failed: %hs", e.what());
    }
}

// ============================================================================
// Process Analysis API
// ============================================================================

bool VMEvasionDetector::IsAntiVMEvasion(const CodeAnalysisResult& code) noexcept {
    // A technique the code implements - never mnemonic frequency, and never the supporting
    // TSC pair on its own. See "CODE EVIDENCE" above AnalyzeCodeBuffer.
    return code.hasVmwareBackdoor || code.hasHypervisorCpuidLeaf ||
           code.hasVmExitTiming || code.hasDescriptorTableProbe;
}

bool VMEvasionDetector::AnalyzeProcessAntiVMBehavior(
    Utils::ProcessUtils::ProcessId processId,
    ProcessVMEvasionResult& result,
    const ProcessAnalysisConfig& config
) {
    const auto startTime = std::chrono::high_resolution_clock::now();
    result.processId = processId;
    result.completed = false;
    result.hasAntiVMBehavior = false;
    result.evasionScore = 0.0f;
    result.detectedTechniques = AntiVMTechnique::None;

    // THE DECLARED TIMEOUT IS ENFORCED AT EACH REGION BOUNDARY. ProcessAnalysisConfig::
    // timeoutMs defaulted to 10,000 ms and was read by nothing, so this scan was unbounded
    // on RealTimeProtection's process-creation path - the callback the kernel blocks
    // CreateProcess on and abandons after PN_VERDICT_REPLY_TIMEOUT_MS = 500. The caller now
    // derives it from the remaining process-notify budget. 0 MEANS NO LIMIT, matching
    // MetamorphicAnalysisConfig and PackerConfig so there is no third convention.
    //
    // THE WORK IS A FULL ADDRESS-SPACE WALK - VirtualQueryEx from the minimum to the
    // maximum application address - and for every committed executable MEM_IMAGE region it
    // decodes the instruction stream with AnalyzeCodeBuffer, bounded per region by
    // ExtendedAnalysisConfig::maxInstructionsPerRegion. The boundary check below stops
    // starting new regions once the deadline passes; a single region is bounded by the
    // instruction cap, so the worst-case overrun is one capped decode, not an open scan.
    const bool vmDeadlineEnabled = (config.timeoutMs > 0);
    const auto vmDeadline = std::chrono::steady_clock::now() +
                            std::chrono::milliseconds(config.timeoutMs);
    const auto vmPastDeadline = [&]() noexcept -> bool {
        return vmDeadlineEnabled && std::chrono::steady_clock::now() >= vmDeadline;
    };
    bool vmTruncated = false;

    try {
        // 1. Get process info
        Utils::ProcessUtils::ProcessInfo procInfo;
        if (Utils::ProcessUtils::GetProcessInfo(processId, procInfo)) {
            result.processName = procInfo.basic.name;
            result.executablePath = procInfo.basic.executablePath;
        }

        // Increment stats
        if (m_impl) {
            m_impl->m_statistics.totalProcessesAnalyzed.fetch_add(1, std::memory_order_relaxed);
        }

        // 2. Open Process with VM_READ permissions
        HANDLE rawHandle = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, processId);
        if (!rawHandle) {
            result.errorMessage = L"Access Denied: Cannot open process for scanning";
            return false;
        }

        // RAII closer
        std::shared_ptr<void> hProcess(rawHandle, [](void* h) { CloseHandle((HANDLE)h); });

        // Decode as the target's bitness. A wrong mode turns valid code into garbage
        // instructions and can manufacture anti-VM mnemonics that are not there, so a failed
        // IsWow64Process query defaults to host bitness (this binary is x64) and is logged
        // rather than guessed silently - the same handling AnalyzeProcessExtended uses.
        BOOL isWow64 = FALSE;
        if (!IsWow64Process(static_cast<HANDLE>(hProcess.get()), &isWow64)) {
            SS_LOG_WARN(L"AntiEvasion",
                L"AnalyzeProcessAntiVMBehavior: IsWow64Process failed for PID %lu (error %lu); "
                L"defaulting target architecture to host (x64)",
                processId, GetLastError());
            isWow64 = FALSE;
        }
        const bool targetIs64Bit = !isWow64;

        // WHY THE REAL DISASSEMBLER AND NOT A BYTE SCAN. This path used to slide a 3-byte
        // comparison across raw memory looking for 0F 01 0D (SIDT), 0F 00 00 (SLDT) and
        // 0F A2 (CPUID), then hardcode evasionScore = 100 on any hit. Those byte sequences
        // occur constantly INSIDE other instructions - as displacements, immediates and
        // ModRM/SIB bytes - so a code-heavy process matched hundreds of them: measured,
        // ngen.exe scored 100 with 400 "techniques" and cmd.exe 100 with 381, and
        // RealTimeProtection convicts a process creation on that score. AnalyzeCodeBuffer
        // decodes the instruction stream, so 0F 00 00 counts as SLDT only when it really is
        // an SLDT at an instruction boundary, and the score is graded, not pinned. This is
        // the same decoder AnalyzeProcessExtended already runs over this same region walk.
        // Decoding is necessary but was not sufficient: a decoded mnemonic is a finding only
        // when it implements a technique - see CODE EVIDENCE above AnalyzeCodeBuffer.
        ExtendedAnalysisConfig codeConfig;
        codeConfig.detectCpuidProbes = true;
        codeConfig.detectTimingProbes = true;
        codeConfig.cancelFlag = config.cancelFlag;

        // Aggregate the per-region decode results. The process score is the MAX across
        // regions, not the sum: a real evasion routine concentrates its checks in one
        // region, and summing would let unrelated images mapped into the process add up.
        CodeAnalysisResult agg;

        // 3. Scan Memory Regions - MEM_COMMIT, PAGE_EXECUTE_*, MEM_IMAGE (code sections)
        SYSTEM_INFO sysInfo;
        GetSystemInfo(&sysInfo);

        uint8_t* pAddr = (uint8_t*)sysInfo.lpMinimumApplicationAddress;
        uint8_t* pMax = (uint8_t*)sysInfo.lpMaximumApplicationAddress;

        const size_t MAX_SCAN_SIZE = config.maxMemoryToScan > 0 ? config.maxMemoryToScan : 64 * 1024 * 1024;
        size_t totalScanned = 0;

        MEMORY_BASIC_INFORMATION mbi = { 0 };

        while (pAddr < pMax && totalScanned < MAX_SCAN_SIZE) {
            // Region boundary is the deadline checkpoint. A single region is bounded by
            // maxInstructionsPerRegion inside AnalyzeCodeBuffer, so it cannot overrun the
            // budget the way the old 16 MB byte scan could - the within-region time check
            // task 36 required is replaced by the instruction cap.
            if (vmPastDeadline()) {
                vmTruncated = true;
                break;
            }
            if (VirtualQueryEx((HANDLE)hProcess.get(), pAddr, &mbi, sizeof(mbi)) == 0) {
                pAddr += sysInfo.dwPageSize; // Skip if query fails
                continue;
            }

            const bool isExecutable = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

            // Only scan committed, executable image pages (code sections)
            if (mbi.State == MEM_COMMIT && isExecutable && mbi.Type == MEM_IMAGE) {
                // AnalyzeCodeBuffer stops at maxInstructionsPerRegion (10,000) instructions,
                // which at the x86-64 maximum of 15 bytes each spans at most ~150 KB. A
                // 256 KB read and a 16 MB read therefore decode the SAME first 10,000
                // instructions - the larger read only copies bytes the decode never reaches -
                // so the read is capped just above the reachable decode window instead of at
                // the old 16 MB. The remainder of a larger region is deferred with the file.
                constexpr size_t MAX_REGION_READ = 256 * 1024; // 256KB covers the instruction cap
                const size_t regionReadSize = std::min<size_t>(mbi.RegionSize, MAX_REGION_READ);

                std::vector<uint8_t> buffer(regionReadSize);
                SIZE_T bytesRead = 0;

                if (ReadProcessMemory((HANDLE)hProcess.get(), mbi.BaseAddress,
                                      buffer.data(), regionReadSize, &bytesRead) &&
                    bytesRead > 0) {

                    const auto bufferSpan = std::span<const uint8_t>(buffer.data(), bytesRead);
                    const uint64_t regionBase = reinterpret_cast<uint64_t>(mbi.BaseAddress);

                    CodeAnalysisResult regionResult;
                    if (AnalyzeCodeBuffer(bufferSpan, regionBase, targetIs64Bit,
                                          regionResult, codeConfig)) {
                        agg.cpuidCount             += regionResult.cpuidCount;
                        agg.rdtscCount             += regionResult.rdtscCount;
                        agg.sidtCount              += regionResult.sidtCount;
                        agg.sgdtCount              += regionResult.sgdtCount;
                        agg.sldtCount              += regionResult.sldtCount;
                        agg.strCount               += regionResult.strCount;
                        agg.ioPortAccessCount      += regionResult.ioPortAccessCount;
                        agg.vmInstructionCount     += regionResult.vmInstructionCount;
                        agg.timingInstructionCount += regionResult.timingInstructionCount;
                        agg.totalInstructionsAnalyzed += regionResult.totalInstructionsAnalyzed;
                        agg.hasVmwareBackdoor      = agg.hasVmwareBackdoor      || regionResult.hasVmwareBackdoor;
                        agg.hasHypervisorCpuidLeaf = agg.hasHypervisorCpuidLeaf || regionResult.hasHypervisorCpuidLeaf;
                        agg.hasVmExitTiming        = agg.hasVmExitTiming        || regionResult.hasVmExitTiming;
                        agg.hasDescriptorTableProbe =
                            agg.hasDescriptorTableProbe || regionResult.hasDescriptorTableProbe;
                        agg.hasTscDeltaProbe       = agg.hasTscDeltaProbe       || regionResult.hasTscDeltaProbe;
                        agg.systemInstructionsWithoutTechnique +=
                            regionResult.systemInstructionsWithoutTechnique;
                        agg.evasionScore = std::max(agg.evasionScore, regionResult.evasionScore);

                        // One technique detail per evidencing site, for the SOC. The bitmask
                        // records every technique; the detail vector is capped so a hostile
                        // region cannot flood telemetry (the flags and score above are
                        // unaffected by the cap).
                        constexpr size_t kMaxTechniqueDetails = 256;
                        for (const auto& instr : regionResult.antiVMInstructions) {
                            result.detectedTechniques =
                                result.detectedTechniques | instr.associatedTechnique;
                            if (result.techniqueDetails.size() >= kMaxTechniqueDetails) {
                                continue;
                            }
                            DetectedAntiVMTechnique tech;
                            tech.technique = instr.associatedTechnique;
                            tech.category = VMDetectionCategory::BehaviorAnalysis;
                            tech.description = instr.fullText.empty()
                                ? Utils::StringUtils::ToWide(instr.mnemonic)
                                : Utils::StringUtils::ToWide(instr.fullText);
                            tech.address = instr.address;
                            tech.severity = instr.evidenceScore;
                            tech.isActive = true;
                            const size_t rawLen = std::min<size_t>(instr.length, instr.rawBytes.size());
                            tech.codePattern.assign(instr.rawBytes.begin(),
                                                    instr.rawBytes.begin() + rawLen);
                            result.techniqueDetails.push_back(std::move(tech));
                        }
                    }

                    totalScanned += bytesRead;
                }
            }

            pAddr += mbi.RegionSize ? mbi.RegionSize : sysInfo.dwPageSize;
        }

        // SEMANTIC VERDICT, GRADED SCORE. Convict only on a technique the decoded code
        // implements (IsAntiVMEvasion) - never on mnemonic presence or byte frequency - and
        // report the graded 0-100 score AnalyzeCodeBuffer computed, not a hardcoded 100.
        result.evasionScore = agg.evasionScore;
        result.hasAntiVMBehavior = IsAntiVMEvasion(agg);
        if (result.hasAntiVMBehavior && m_impl) {
            m_impl->m_statistics.antiVMBehaviorDetected.fetch_add(1, std::memory_order_relaxed);
        }

        // completed stays TRUE for a truncated run and that is deliberate, not sloppy.
        // This function ends with eturn result.completed, and RealTimeProtection calls it
        // inside a short-circuit condition, so returning false would DISCARD every technique
        // already found instead of deferring the remainder - losing detection to gain
        // latency, which is exactly what a bound must never do. truncated carries the
        // completeness fact separately, and the caller requeues on it.
        result.completed = true;
        result.truncated = vmTruncated;
        if (vmTruncated) {
            SS_LOG_WARN(L"AntiEvasion",
                L"AnalyzeProcessAntiVMBehavior hit its %u ms deadline for PID %u after "
                L"%zu byte(s); %zu technique(s) kept, remainder deferred",
                config.timeoutMs, processId, totalScanned, result.techniqueDetails.size());
        }

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"AnalyzeProcessAntiVMBehavior failed for PID %u: %hs",
                            processId, e.what());
        result.errorMessage = Utils::StringUtils::ToWide(e.what());
        return false;
    }

    const auto endTime = std::chrono::high_resolution_clock::now();
    result.analysisTime = std::chrono::duration_cast<std::chrono::nanoseconds>(endTime - startTime);

    return result.completed;
}

size_t VMEvasionDetector::AnalyzeProcessesBatch(
    std::span<const Utils::ProcessUtils::ProcessId> processIds,
    std::unordered_map<Utils::ProcessUtils::ProcessId, ProcessVMEvasionResult>& results,
    const ProcessAnalysisConfig& config
) {
    size_t successCount = 0;

    for (auto pid : processIds) {
        ProcessVMEvasionResult result;
        if (AnalyzeProcessAntiVMBehavior(pid, result, config)) {
            results[pid] = std::move(result);
            successCount++;
        }
    }

    return successCount;
}

size_t VMEvasionDetector::ScanAllProcesses(
    std::unordered_map<Utils::ProcessUtils::ProcessId, ProcessVMEvasionResult>& results,
    const ProcessAnalysisConfig& config
) {
    std::vector<Utils::ProcessUtils::ProcessBasicInfo> processes;
    Utils::ProcessUtils::EnumerateProcesses(processes);
    std::vector<Utils::ProcessUtils::ProcessId> pids;
    pids.reserve(processes.size());

    for (const auto& proc : processes) {
        pids.push_back(proc.pid);
    }

    return AnalyzeProcessesBatch(pids, results, config);
}

// ============================================================================
// Configuration API
// ============================================================================

VMDetectionConfig VMEvasionDetector::GetConfig() const {
    std::shared_lock<std::shared_mutex> lock(m_impl->m_mutex);
    return m_impl->m_config;
}

void VMEvasionDetector::SetConfig(const VMDetectionConfig& config) {
    std::unique_lock<std::shared_mutex> lock(m_impl->m_mutex);
    m_impl->m_config = config;
    m_impl->InvalidateCache();

    SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Configuration updated");
}

void VMEvasionDetector::SetCategoryWeight(VMDetectionCategory category, float weight) {
    std::unique_lock<std::shared_mutex> lock(m_impl->m_mutex);
    m_impl->m_config.categoryWeights[category] = weight;
    m_impl->InvalidateCache();
}

void VMEvasionDetector::SetCategoryEnabled(VMDetectionCategory category, bool enabled) {
    std::unique_lock<std::shared_mutex> lock(m_impl->m_mutex);

    if (enabled) {
        m_impl->m_config.enabledCategories = m_impl->m_config.enabledCategories | category;
    } else {
        auto inverted = static_cast<VMDetectionCategory>(~static_cast<uint16_t>(category));
        m_impl->m_config.enabledCategories = m_impl->m_config.enabledCategories & inverted;
    }

    m_impl->InvalidateCache();
}

// ============================================================================
// Cache Management
// ============================================================================

void VMEvasionDetector::InvalidateCache() {
    m_impl->InvalidateCache();
    SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Cache invalidated");
}

std::optional<VMEvasionResult> VMEvasionDetector::GetCachedResult() const {
    return m_impl->GetCachedResult();
}

bool VMEvasionDetector::IsCacheValid() const {
    return m_impl->IsCacheValid();
}

// ============================================================================
// Statistics API
// ============================================================================

const VMDetectionStatistics& VMEvasionDetector::GetStatistics() const {
    return m_impl->m_statistics;
}

void VMEvasionDetector::ResetStatistics() {
    m_impl->m_statistics.Reset();
    SS_LOG_INFO(L"AntiEvasion", L"VMEvasionDetector: Statistics reset");
}

// ============================================================================
// Utility Methods
// ============================================================================

std::wstring VMEvasionDetector::VMTypeToString(VMType type) {
    switch (type) {
        case VMType::None: return L"None (Bare Metal)";
        case VMType::VMware: return L"VMware";
        case VMType::VirtualBox: return L"VirtualBox";
        case VMType::HyperV: return L"Microsoft Hyper-V";
        case VMType::QEMU: return L"QEMU";
        case VMType::KVM: return L"KVM";
        case VMType::Xen: return L"Xen";
        case VMType::Parallels: return L"Parallels";
        case VMType::Bochs: return L"Bochs";
        case VMType::Wine: return L"Wine";
        case VMType::Sandboxie: return L"Sandboxie";
        case VMType::DockerContainer: return L"Docker Container";
        case VMType::WSL: return L"Windows Subsystem for Linux";
        case VMType::AmazonEC2: return L"Amazon EC2";
        case VMType::GoogleCloud: return L"Google Cloud Platform";
        case VMType::AzureVM: return L"Microsoft Azure";
        case VMType::Bhyve: return L"FreeBSD bhyve";
        case VMType::ACRN: return L"ACRN Hypervisor";
        case VMType::AppleVirt: return L"Apple Virtualization Framework";
        case VMType::GenericHypervisor: return L"Generic Hypervisor";
        case VMType::Unknown: return L"Unknown";
        default: return L"Invalid";
    }
}

std::wstring VMEvasionDetector::CategoryToString(VMDetectionCategory category) {
    switch (category) {
        case VMDetectionCategory::None: return L"None";
        case VMDetectionCategory::CPUID: return L"CPUID";
        case VMDetectionCategory::Registry: return L"Registry";
        case VMDetectionCategory::FileSystem: return L"File System";
        case VMDetectionCategory::Network: return L"Network";
        case VMDetectionCategory::Firmware: return L"Firmware/SMBIOS";
        case VMDetectionCategory::Process: return L"Process";
        case VMDetectionCategory::Timing: return L"Timing";
        case VMDetectionCategory::IOPort: return L"I/O Port";
        case VMDetectionCategory::Memory: return L"Memory";
        case VMDetectionCategory::Device: return L"Device";
        case VMDetectionCategory::WMI: return L"WMI";
        case VMDetectionCategory::Window: return L"Window";
        case VMDetectionCategory::BehaviorAnalysis: return L"Behavior Analysis";
        case VMDetectionCategory::All: return L"All Categories";
        default: return L"Unknown Category";
    }
}

std::wstring VMEvasionDetector::TechniqueToString(AntiVMTechnique technique) {
    // Return description based on technique enum
    uint32_t value = static_cast<uint32_t>(technique);

    if (value == 0) return L"None";

    // CPUID-based
    if ((value & 0xFF000000) == 0x01000000) return L"CPUID-based Detection";
    if ((value & 0xFF000000) == 0x02000000) return L"Registry-based Detection";
    if ((value & 0xFF000000) == 0x03000000) return L"File System Detection";
    if ((value & 0xFF000000) == 0x04000000) return L"Network Detection";
    if ((value & 0xFF000000) == 0x05000000) return L"Firmware Detection";
    if ((value & 0xFF000000) == 0x06000000) return L"Process/Service Detection";
    if ((value & 0xFF000000) == 0x07000000) return L"Timing-based Detection";
    if ((value & 0xFF000000) == 0x08000000) return L"I/O Port Detection";
    if ((value & 0xFF000000) == 0x09000000) return L"Memory Artifact Detection";
    if ((value & 0xFF000000) == 0x0A000000) return L"Device Detection";
    if ((value & 0xFF000000) == 0x0B000000) return L"WMI Detection";
    if ((value & 0xFF000000) == 0x0C000000) return L"Advanced Detection";

    return L"Multiple Techniques";
}

std::wstring VMEvasionDetector::ConfidenceLevelToString(VMConfidenceLevel level) {
    switch (level) {
        case VMConfidenceLevel::None: return L"None";
        case VMConfidenceLevel::VeryLow: return L"Very Low";
        case VMConfidenceLevel::Low: return L"Low";
        case VMConfidenceLevel::Medium: return L"Medium";
        case VMConfidenceLevel::High: return L"High";
        case VMConfidenceLevel::VeryHigh: return L"Very High";
        case VMConfidenceLevel::Definitive: return L"Definitive";
        default: return L"Unknown";
    }
}

VMType VMEvasionDetector::ParseHypervisorVendor(std::string_view vendorString) {
    if (vendorString == VMConstants::VENDOR_VMWARE) return VMType::VMware;
    if (vendorString == VMConstants::VENDOR_HYPERV) return VMType::HyperV;
    if (vendorString == VMConstants::VENDOR_VBOX) return VMType::VirtualBox;
    if (vendorString == VMConstants::VENDOR_XEN) return VMType::Xen;
    if (vendorString == VMConstants::VENDOR_KVM) return VMType::KVM;
    if (vendorString == VMConstants::VENDOR_QEMU) return VMType::QEMU;
    if (vendorString == VMConstants::VENDOR_PARALLELS) return VMType::Parallels;
    if (vendorString == VMConstants::VENDOR_BHYVE) return VMType::Bhyve;
    if (vendorString == VMConstants::VENDOR_ACRN) return VMType::ACRN;
    if (vendorString == VMConstants::VENDOR_QNX) return VMType::GenericHypervisor;

    return VMType::Unknown;
}

VMType VMEvasionDetector::CheckMACAddress(const Utils::NetworkUtils::MacAddress& mac) {
    // Check VMware OUIs
    for (const auto& oui : VMConstants::VMWARE_MAC_OUIS) {
        if (std::equal(oui.begin(), oui.end(), mac.bytes.begin())) {
            return VMType::VMware;
        }
    }

    // Check VirtualBox OUI
    if (std::equal(VMConstants::VBOX_MAC_OUI.begin(), VMConstants::VBOX_MAC_OUI.end(), mac.bytes.begin())) {
        return VMType::VirtualBox;
    }

    // Check Hyper-V OUI
    if (std::equal(VMConstants::HYPERV_MAC_OUI.begin(), VMConstants::HYPERV_MAC_OUI.end(), mac.bytes.begin())) {
        return VMType::HyperV;
    }

    // Check Parallels OUI
    if (std::equal(VMConstants::PARALLELS_MAC_OUI.begin(), VMConstants::PARALLELS_MAC_OUI.end(), mac.bytes.begin())) {
        return VMType::Parallels;
    }

    // Check Xen OUI
    if (std::equal(VMConstants::XEN_MAC_OUI.begin(), VMConstants::XEN_MAC_OUI.end(), mac.bytes.begin())) {
        return VMType::Xen;
    }

    // Check QEMU/KVM OUI
    if (std::equal(VMConstants::QEMU_MAC_OUI.begin(), VMConstants::QEMU_MAC_OUI.end(), mac.bytes.begin())) {
        return VMType::QEMU;
    }

    return VMType::None;
}

std::span<const std::wstring_view> VMEvasionDetector::GetKnownVMProcesses() {
    return VMConstants::KNOWN_VM_PROCESSES;
}

std::span<const std::wstring_view> VMEvasionDetector::GetKnownVMRegistryKeys() {
    return VMConstants::KNOWN_VM_REGISTRY_KEYS;
}

std::span<const std::wstring_view> VMEvasionDetector::GetKnownVMFiles() {
    return VMConstants::KNOWN_VM_FILES;
}

// ============================================================================
// Internal Helper Methods
// ============================================================================

void VMEvasionDetector::AddArtifact(
    VMEvasionResult& result,
    VMDetectionCategory category,
    VMType vmType,
    float confidence,
    std::wstring_view description,
    std::wstring_view rawValue,
    std::wstring_view location
) {
    VMArtifact artifact;
    artifact.category = category;
    artifact.associatedVMType = vmType;
    artifact.confidence = confidence;
    artifact.description = std::wstring(description);
    artifact.rawValue = std::wstring(rawValue);
    artifact.location = std::wstring(location);
    artifact.detectionTime = std::chrono::system_clock::now();

    result.artifacts.push_back(std::move(artifact));
    m_impl->m_statistics.totalArtifactsFound.fetch_add(1, std::memory_order_relaxed);
}

void VMEvasionDetector::CalculateFinalScore(VMEvasionResult& result) {
    if (result.categoryScores.empty()) {
        result.confidenceScore = 0.0f;
        result.isVM = false;
        return;
    }

    float weightedSum = 0.0f;
    float totalWeight = 0.0f;

    for (const auto& [category, score] : result.categoryScores) {
        auto it = m_impl->m_config.categoryWeights.find(category);
        float weight = (it != m_impl->m_config.categoryWeights.end()) ? it->second : 1.0f;

        weightedSum += score * weight;
        totalWeight += weight;
    }

    result.confidenceScore = (totalWeight > 0.0f) ? (weightedSum / totalWeight) : 0.0f;
    
    // =========================================================================
    // ENTERPRISE FALSE POSITIVE REDUCTION: Context-Aware Scoring
    // =========================================================================
    // Check if we're in a legitimate cloud environment BEFORE marking as VM.
    // Cloud VMs (AWS EC2, Azure, GCP) are LEGITIMATE enterprise infrastructure,
    // not malware evasion. We should:
    // 1. Detect and flag VM presence (informational)
    // 2. NOT flag as "suspicious evasion" unless combined with sandbox indicators
    // =========================================================================
    
    CloudEnvironmentInfo cloudInfo = DetectCloudEnvironment();
    
    if (cloudInfo.isCloud) {
        result.isLegitimateCloudEnvironment = true;
        result.cloudProvider = cloudInfo.provider;
        result.cloudInstanceId = cloudInfo.instanceId;
        result.cloudRegion = cloudInfo.region;
        
        // For legitimate cloud environments, we still detect VM but don't flag as evasion
        // unless there are specific malware evasion indicators (sandbox tools, analysis artifacts)
        result.isVM = true;  // It IS a VM
        result.isSuspiciousEvasion = false;  // But NOT suspicious evasion
        
        SS_LOG_INFO(L"AntiEvasion", 
            L"CalculateFinalScore: Legitimate cloud environment detected (%ls) - not flagging as evasion",
            cloudInfo.provider.c_str());
    } else {
        // Not a cloud environment - use standard threshold
        result.isVM = (result.confidenceScore >= m_impl->m_config.minimumConfidenceThreshold);
        
        // For non-cloud VMs, check if this looks like malware evasion
        // Suspicious evasion requires BOTH:
        // 1. VM presence indicators
        // 2. Additional suspicious indicators (sandbox artifacts, analysis tools, etc.)
        if (result.isVM) {
            // Count suspicious (non-cloud) indicators
            size_t suspiciousIndicators = 0;
            for (const auto& artifact : result.artifacts) {
                // VirtualBox, QEMU, Sandboxie, Wine are more likely to be analysis environments
                if (artifact.associatedVMType == VMType::VirtualBox ||
                    artifact.associatedVMType == VMType::QEMU ||
                    artifact.associatedVMType == VMType::Sandboxie ||
                    artifact.associatedVMType == VMType::Wine ||
                    artifact.associatedVMType == VMType::Bochs) {
                    suspiciousIndicators++;
                }
                
                // Process/service artifacts indicating analysis environment
                if (artifact.category == VMDetectionCategory::Process &&
                    artifact.confidence >= 70.0f) {
                    suspiciousIndicators++;
                }
            }
            
            // Require multiple suspicious indicators to flag as evasion
            result.isSuspiciousEvasion = (suspiciousIndicators >= 3);
            
            // Check for enterprise VMware (domain-joined) - not suspicious.
            // GetComputerNameExW's `lpnSize` is in WCHARs, not bytes.
            if (result.detectedType == VMType::VMware || result.detectedType == VMType::HyperV) {
                wchar_t domain[256] = {};
                DWORD size = ARRAYSIZE(domain);
                if (GetComputerNameExW(ComputerNameDnsDomain, domain, &size) && wcslen(domain) > 0) {
                    result.isEnterpriseVirtualization = true;
                    result.isSuspiciousEvasion = false;  // Domain-joined = enterprise
                    SS_LOG_INFO(L"AntiEvasion",
                        L"CalculateFinalScore: Domain-joined VM detected - enterprise environment");
                }
            }
        }
    }

    // Set confidence level
    if (result.confidenceScore >= 95.0f) result.confidenceLevel = VMConfidenceLevel::Definitive;
    else if (result.confidenceScore >= 80.0f) result.confidenceLevel = VMConfidenceLevel::VeryHigh;
    else if (result.confidenceScore >= 60.0f) result.confidenceLevel = VMConfidenceLevel::High;
    else if (result.confidenceScore >= 40.0f) result.confidenceLevel = VMConfidenceLevel::Medium;
    else if (result.confidenceScore >= 20.0f) result.confidenceLevel = VMConfidenceLevel::Low;
    else if (result.confidenceScore > 0.0f) result.confidenceLevel = VMConfidenceLevel::VeryLow;
    else result.confidenceLevel = VMConfidenceLevel::None;
}

void VMEvasionDetector::DetermineVMType(VMEvasionResult& result) {
    if (!result.isVM) {
        result.detectedType = VMType::None;
        return;
    }

    // Count votes for each VM type from artifacts
    std::unordered_map<VMType, size_t> votes;
    std::unordered_map<VMType, float> confidenceSum;

    for (const auto& artifact : result.artifacts) {
        if (artifact.associatedVMType != VMType::None && artifact.associatedVMType != VMType::Unknown) {
            votes[artifact.associatedVMType]++;
            confidenceSum[artifact.associatedVMType] += artifact.confidence;
        }
    }

    // Find VM type with highest votes and confidence
    VMType primaryType = VMType::Unknown;
    size_t maxVotes = 0;
    float maxConfidence = 0.0f;

    for (const auto& [type, voteCount] : votes) {
        float avgConfidence = confidenceSum[type] / static_cast<float>(voteCount);

        if (voteCount > maxVotes || (voteCount == maxVotes && avgConfidence > maxConfidence)) {
            maxVotes = voteCount;
            maxConfidence = avgConfidence;
            primaryType = type;
        }
    }

    result.detectedType = primaryType;

    // Check for secondary type (nested virtualization)
    votes.erase(primaryType);
    if (!votes.empty()) {
        auto secondBest = std::max_element(votes.begin(), votes.end(),
            [](const auto& a, const auto& b) { return a.second < b.second; });

        if (secondBest->second >= 2) {  // At least 2 artifacts
            result.secondaryType = secondBest->first;
        }
    }
}

void VMEvasionDetector::UpdateStatistics(const VMEvasionResult& result, std::chrono::nanoseconds duration) {
    auto durationNs = static_cast<uint64_t>(duration.count());

    m_impl->m_statistics.totalDetectionTimeNs.fetch_add(durationNs, std::memory_order_relaxed);

    // Update min time
    uint64_t currentMin = m_impl->m_statistics.minDetectionTimeNs.load(std::memory_order_relaxed);
    while (durationNs < currentMin) {
        if (m_impl->m_statistics.minDetectionTimeNs.compare_exchange_weak(currentMin, durationNs, std::memory_order_relaxed)) {
            break;
        }
    }

    // Update max time
    uint64_t currentMax = m_impl->m_statistics.maxDetectionTimeNs.load(std::memory_order_relaxed);
    while (durationNs > currentMax) {
        if (m_impl->m_statistics.maxDetectionTimeNs.compare_exchange_weak(currentMax, durationNs, std::memory_order_relaxed)) {
            break;
        }
    }
}

// ============================================================================
// Private Helper Implementations
// ============================================================================

bool VMEvasionDetector::IsKnownVMArtifact(const std::wstring& name, const std::wstring& type) {
    if (m_impl && m_impl->m_threatIntel) {
        // Convert to narrow string for ThreatIntel API
        std::string nameUtf8 = Utils::StringUtils::ToNarrow(name);

        // Map string type to IOCType
        ThreatIntel::IOCType iocType = ThreatIntel::IOCType::ProcessName; // Default
        bool typeSupported = false;

        if (type == L"Process") {
            iocType = ThreatIntel::IOCType::ProcessName;
            typeSupported = true;
        }
        else if (type == L"Registry") {
            iocType = ThreatIntel::IOCType::RegistryKey;
            typeSupported = true;
        }
        else if (type == L"Mutex") {
            iocType = ThreatIntel::IOCType::MutexName;
            typeSupported = true;
        }
        else if (type == L"NamedPipe") {
            iocType = ThreatIntel::IOCType::NamedPipe;
            typeSupported = true;
        }

        if (typeSupported) {
            auto result = m_impl->m_threatIntel->LookupIOC(iocType, nameUtf8);
            return result.IsMalicious();
        }
    }
    return false;
}

bool VMEvasionDetector::SafeCPUID(uint32_t leaf, uint32_t subleaf, int32_t* regs) {
    if (!regs) return false;

    // Initialize regs to 0
    memset(regs, 0, 4 * sizeof(int32_t));

    bool success = false;
    __try {
        __cpuidex(regs, leaf, subleaf);
        success = true;
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // Catch Illegal Instruction or Privileged Instruction if restricted
        SS_LOG_WARN(L"AntiEvasion", L"SafeCPUID: Exception executing CPUID(0x%08X, 0x%08X)", leaf, subleaf);
        success = false;
    }
    return success;
}

bool VMEvasionDetector::TryVMwareBackdoor(uint32_t& response) {
    // VMware Backdoor Check
    // I/O Port: 0x5658 ("VX")
    // Magic: 0x564D5868 ("VMXh")

    bool detected = false;
    response = 0;

    __try {
        uint32_t rax = VMConstants::VMWARE_MAGIC; // Magic
        uint32_t rbx = 0;                         // Output buffer
        uint32_t rcx = 0x0A;                      // Command: Get Version
        uint32_t rdx = VMConstants::VMWARE_IO_PORT; // Port

        // Execute the I/O instruction via external ASM helper
        CheckVMwareBackdoor(&rax, &rbx, &rcx, &rdx);

        // Check if magic matches in RBX (successful backdoor communication)
        // or if we got a valid version response
        if (rbx == VMConstants::VMWARE_MAGIC) {
            response = rax; // Version usually in RAX or related
            detected = true;
        }
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        // Exception expected on non-VMware systems (Privileged Instruction)
        // This is safe to ignore
        detected = false;
    }

    return detected;
}

uint64_t VMEvasionDetector::MeasureRDTSCDelta(uint32_t iterations) {
    // Call the optimized assembly implementation (with fallback)
    return Safe_MeasureRDTSCTimingDelta(iterations);
}

// ============================================================================
// Extended Analysis API — IsCancelled, ClassifyImport, GetInstructionEvasionScore,
// AnalyzeCodeBuffer, AnalyzePEFile, AnalyzeProcessExtended, AnalyzePEFilesBatch
// ============================================================================

bool VMEvasionDetector::IsCancelled() const {
    if (m_impl->m_cancelled.load(std::memory_order_acquire)) {
        return true;
    }
    const auto* extFlag = m_impl->m_config.cancelFlag;
    return extFlag && extFlag->load(std::memory_order_acquire);
}

AntiVMTechnique VMEvasionDetector::ClassifyImport(
    std::string_view dllName,
    std::string_view functionName
) {
    // Case-insensitive comparison helper
    auto ciEqual = [](std::string_view a, std::string_view b) -> bool {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); ++i) {
            if (std::tolower(static_cast<unsigned char>(a[i])) !=
                std::tolower(static_cast<unsigned char>(b[i])))
                return false;
        }
        return true;
    };

    auto ciContains = [&](std::string_view haystack, std::string_view needle) -> bool {
        if (needle.size() > haystack.size()) return false;
        for (size_t i = 0; i <= haystack.size() - needle.size(); ++i) {
            if (ciEqual(haystack.substr(i, needle.size()), needle))
                return true;
        }
        return false;
    };

    if (dllName.empty() || functionName.empty()) {
        return AntiVMTechnique::None;
    }

    // kernel32.dll
    if (ciEqual(dllName, "kernel32.dll") || ciEqual(dllName, "kernel32")) {
        if (ciEqual(functionName, "IsDebuggerPresent"))
            return AntiVMTechnique::None; // Wrong detector — this is anti-debug
        if (ciEqual(functionName, "GetTickCount") || ciEqual(functionName, "GetTickCount64"))
            return AntiVMTechnique::GetTickCountTiming;
        if (ciEqual(functionName, "QueryPerformanceCounter") ||
            ciEqual(functionName, "QueryPerformanceFrequency"))
            return AntiVMTechnique::QPCTiming;
        if (ciEqual(functionName, "GetSystemFirmwareTable") ||
            ciEqual(functionName, "EnumSystemFirmwareTables"))
            return AntiVMTechnique::FirmwareTableQuery;
        if (ciEqual(functionName, "CreateToolhelp32Snapshot"))
            return AntiVMTechnique::ProcessEnumeration;
        if (ciEqual(functionName, "GetModuleHandleA") || ciEqual(functionName, "GetModuleHandleW") ||
            ciEqual(functionName, "LoadLibraryA") || ciEqual(functionName, "LoadLibraryW") ||
            ciEqual(functionName, "LoadLibraryExA") || ciEqual(functionName, "LoadLibraryExW"))
            return AntiVMTechnique::ModuleEnumeration;
    }

    // ntdll.dll
    if (ciEqual(dllName, "ntdll.dll") || ciEqual(dllName, "ntdll")) {
        if (ciEqual(functionName, "NtQuerySystemInformation") ||
            ciEqual(functionName, "ZwQuerySystemInformation"))
            return AntiVMTechnique::ProcessEnumeration;
        if (ciEqual(functionName, "NtQueryVirtualMemory") ||
            ciEqual(functionName, "ZwQueryVirtualMemory"))
            return AntiVMTechnique::MemoryArtifactScan;
        if (ciContains(functionName, "__cpuid") || ciContains(functionName, "__cpuidex"))
            return AntiVMTechnique::CPUIDHypervisorCheck;
    }

    // advapi32.dll
    if (ciEqual(dllName, "advapi32.dll") || ciEqual(dllName, "advapi32")) {
        if (ciEqual(functionName, "RegOpenKeyExA") || ciEqual(functionName, "RegOpenKeyExW") ||
            ciEqual(functionName, "RegQueryValueExA") || ciEqual(functionName, "RegQueryValueExW") ||
            ciEqual(functionName, "RegGetValueA") || ciEqual(functionName, "RegGetValueW"))
            return AntiVMTechnique::RegistryKeyCheck;
        if (ciEqual(functionName, "OpenSCManagerA") || ciEqual(functionName, "OpenSCManagerW") ||
            ciEqual(functionName, "EnumServicesStatusA") || ciEqual(functionName, "EnumServicesStatusW") ||
            ciEqual(functionName, "EnumServicesStatusExA") || ciEqual(functionName, "EnumServicesStatusExW"))
            return AntiVMTechnique::ServiceEnumeration;
    }

    // WMI-related DLLs
    if (ciContains(dllName, "wbem") || ciContains(dllName, "ole32") || ciContains(dllName, "oleaut32")) {
        if (ciContains(functionName, "IWbemLocator") || ciContains(functionName, "IWbemServices") ||
            ciContains(functionName, "CoCreateInstance") || ciContains(functionName, "ExecQuery"))
            return AntiVMTechnique::WMIQuery;
    }

    // setupapi.dll
    if (ciEqual(dllName, "setupapi.dll") || ciEqual(dllName, "setupapi")) {
        if (ciContains(functionName, "SetupDi"))
            return AntiVMTechnique::DeviceEnumeration;
    }

    // iphlpapi.dll
    if (ciEqual(dllName, "iphlpapi.dll") || ciEqual(dllName, "iphlpapi")) {
        if (ciEqual(functionName, "GetAdaptersInfo") ||
            ciEqual(functionName, "GetAdaptersAddresses"))
            return AntiVMTechnique::MACAddressCheck;
    }

    // user32.dll
    if (ciEqual(dllName, "user32.dll") || ciEqual(dllName, "user32")) {
        if (ciEqual(functionName, "FindWindowA") || ciEqual(functionName, "FindWindowW") ||
            ciEqual(functionName, "FindWindowExA") || ciEqual(functionName, "FindWindowExW") ||
            ciEqual(functionName, "EnumWindows") || ciEqual(functionName, "EnumChildWindows"))
            return AntiVMTechnique::WindowEnumeration;
    }

    return AntiVMTechnique::None;
}

float VMEvasionDetector::GetInstructionEvasionScore(std::string_view mnemonic) {
    if (mnemonic.empty()) return 0.0f;

    // Build a lowercase copy for comparison
    std::string lower(mnemonic.size(), '\0');
    std::transform(mnemonic.begin(), mnemonic.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    if (lower == "cpuid")     return 30.0f;
    if (lower == "rdtsc")     return 40.0f;
    if (lower == "rdtscp")    return 40.0f;
    if (lower == "sidt")      return 85.0f;
    if (lower == "sgdt")      return 80.0f;
    if (lower == "sldt")      return 75.0f;
    if (lower == "str")       return 70.0f;
    if (lower == "in")        return 60.0f;
    if (lower == "out")       return 60.0f;
    if (lower == "vmcall")    return 95.0f;
    if (lower == "vmmcall")   return 95.0f;
    if (lower == "vmread")    return 90.0f;
    if (lower == "vmwrite")   return 90.0f;
    if (lower == "vmlaunch")  return 90.0f;
    if (lower == "vmresume")  return 90.0f;
    if (lower == "vmxoff")    return 90.0f;
    if (lower == "vmxon")     return 90.0f;
    if (lower == "invd")      return 50.0f;
    if (lower == "wbinvd")    return 50.0f;
    if (lower == "rdmsr")     return 65.0f;
    if (lower == "wrmsr")     return 65.0f;
    if (lower == "smsw")      return 55.0f;
    if (lower == "lmsw")      return 55.0f;
    if (lower == "int")       return 15.0f;

    return 0.0f;
}

// ============================================================================
// CODE EVIDENCE - which decoded code is an anti-VM technique (task 395)
// ============================================================================
//
// A FINDING IS A TECHNIQUE THE CODE IMPLEMENTS, NOT A MNEMONIC IT CONTAINS.
//
// The previous verdict fired on any privileged mnemonic, on two CPUIDs within 50
// instructions, or on two RDTSCs within 200. Replayed over the first 10,000 instructions of
// every executable region of 1,882 benign executables (System32, SysWOW64, Program Files and
// the product's own staging, decoded with dumpbin), those predicates convicted 877 (47%):
//   - CPUID pairs, 421 files: CPU feature detection. The MSVC CRT's __isa_available_init
//     asks leaves 0, 1 and 7 back to back, so every MSVC-built image carries the pattern -
//     svchost.exe, dllhost.exe and SearchProtocolHost.exe were convicted on exactly that.
//   - privileged mnemonics, 499 files: data decoded as code. The product tray's
//     `in eax, 6Fh` at RVA 0x7310 is entry 0x00006FE5 of a switch jump table; .NET IL,
//     import tables and encrypted sections decode into the same artefacts.
//   - RDTSC pairs, 23 files: mostly OpenSSL's bus-instrumentation entropy routine
//     (rdtsc; clflush; lock add; rdtsc), linked into Steam, Defender ATP and others.
// Under the rules below the same corpus convicts one file: hvsievaluator.exe, Microsoft's
// Hyper-V evaluator, which really does query hypervisor CPUID leaf 0x40000003.
//
// Each technique is recognised from its operands and the instructions around it:
//   - VMware backdoor: port I/O on DX (or VMCALL) with the protocol's magic in EAX or its
//     port in DX - tracked through straight-line constants - or the magic as an immediate
//     within kMagicWindow instructions (the EBX response check). User-mode port I/O has no
//     other hypervisor meaning: every other port faults at CPL 3.
//   - Hypervisor CPUID leaf: CPUID with EAX known to lie in 0x40000000-0x4FFFFFFF.
//   - VM-exit timing: RDTSC .. CPUID .. RDTSC in straight-line code; CPUID forces a VM exit.
//   - Descriptor-table probe (Red Pill, No Pill, SWIZZ, SMSW): the stored value is read
//     again within kConsumeWindow instructions, into a local or a global, in a decoded
//     neighbourhood free of data markers. A probe is useless unless its result is inspected.
//   - A plain TSC pair is SUPPORTING evidence only: it raises the score but never convicts,
//     because benign timing and entropy code does exactly the same. Plain RDTSC timing is
//     the province of TimeBasedEvasionDetector, which RealTimeProtection runs on the same
//     process-creation path (AnalyzeRDTSC: RDTSC frequency and RDTSC+CPUID combinations).
//
// CPUID and RDTSC frequency, INT n, ring-0-only instructions and IN/OUT on an 8-bit port
// are never findings. The last two are DATA MARKERS: they fault in user mode, have no
// hypervisor meaning there, and appear constantly when the sweep decodes non-code bytes.
//
// The score is a noisy-OR over the distinct technique classes found, so it grades the
// strength of the evidence and cannot be inflated by repetition.

namespace {

namespace Disasm = Phantom::Disasm;

// VMware backdoor protocol (open-vm-tools backdoor_def.h): EAX carries the magic, DX the
// port; the hypervisor answers by writing the magic into EBX. The high-bandwidth port
// carries REP INS/OUTS transfers.
constexpr uint32_t kVmwareBackdoorMagic  = 0x564D5868u;   // 'VMXh'
constexpr uint32_t kVmwareBackdoorPort   = 0x5658u;       // 'VX'
constexpr uint32_t kVmwareBackdoorHbPort = 0x5659u;       // 'VY'

// Intel and AMD reserve CPUID leaves 0x40000000-0x4FFFFFFF for hypervisors; a bare-metal
// CPU has nothing there, so issuing one asks whether a hypervisor is present.
constexpr uint32_t kHypervisorLeafFirst = 0x40000000u;
constexpr uint32_t kHypervisorLeafLast  = 0x4FFFFFFFu;

constexpr size_t kNeighbourhood     = 8;    // decoded instructions either side of a probe
constexpr size_t kConsumeWindow     = 16;   // instructions in which a probe result is read
constexpr size_t kMagicWindow       = 16;   // instructions either side searched for 'VMXh'
constexpr size_t kTrapTimingWindow  = 32;   // RDTSC .. CPUID .. RDTSC
constexpr size_t kTscPairWindow     = 16;   // RDTSC .. RDTSC
constexpr size_t kMaxEvidenceSites  = 256;  // detail entries kept per region

constexpr float kWeightVmwareBackdoor  = 0.95f;
constexpr float kWeightVmExitTiming    = 0.85f;
constexpr float kWeightHypervisorLeaf  = 0.80f;
constexpr float kWeightTscDeltaProbe   = 0.40f;   // supporting: scored, never convicts

constexpr int kRax = 0;
constexpr int kRcx = 1;
constexpr int kRdx = 2;
constexpr int kRbx = 3;
constexpr int kRsp = 4;
constexpr int kRbp = 5;
constexpr int kRsi = 6;
constexpr int kRdi = 7;

constexpr uint8_t kFlagMarker = 0x01;   // the decode at this index looks like data
constexpr uint8_t kFlagMagic  = 0x02;   // an immediate operand equals the backdoor magic

/// The bits of a general register's low 32 that an operand names. AH-BH are bits 8-15.
struct GprLane {
    int family = -1;        // 0..15 = RAX..R15, -1 = not a general register
    uint32_t mask = 0;
    unsigned shift = 0;
};

[[nodiscard]] GprLane LaneOf(Disasm::Register reg) noexcept {
    using R = Disasm::Register;
    const int v = static_cast<int>(reg);
    const auto within = [v](R first, R last) noexcept {
        return v >= static_cast<int>(first) && v <= static_cast<int>(last);
    };
    if (within(R::RAX, R::R15))  return { v - static_cast<int>(R::RAX), 0xFFFFFFFFu, 0 };
    if (within(R::EAX, R::R15D)) return { v - static_cast<int>(R::EAX), 0xFFFFFFFFu, 0 };
    if (within(R::AX, R::R15W))  return { v - static_cast<int>(R::AX), 0x0000FFFFu, 0 };
    if (within(R::AL, R::BL))    return { v - static_cast<int>(R::AL), 0x000000FFu, 0 };
    if (within(R::AH, R::BH))    return { v - static_cast<int>(R::AH), 0x0000FF00u, 8 };
    if (within(R::SPL, R::DIL))  return { kRsp + (v - static_cast<int>(R::SPL)), 0x000000FFu, 0 };
    if (within(R::R8B, R::R15B)) return { 8 + (v - static_cast<int>(R::R8B)), 0x000000FFu, 0 };
    return {};
}

[[nodiscard]] bool LeavesStraightLine(Disasm::Mnemonic m) noexcept {
    using M = Disasm::Mnemonic;
    switch (m) {
        case M::JMP: case M::CALL: case M::RET: case M::RETF:
        case M::IRET: case M::IRETD: case M::IRETQ:
        case M::INT: case M::INT1: case M::INT3: case M::INTO:
        case M::SYSCALL: case M::SYSENTER: case M::SYSEXIT: case M::SYSRET:
        case M::HLT: case M::UD0: case M::UD1: case M::UD2:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] bool IsConditionalBranch(Disasm::Mnemonic m) noexcept {
    using M = Disasm::Mnemonic;
    switch (m) {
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

/// Mnemonics whose first operand is written without being read.
[[nodiscard]] bool OverwritesFirstOperand(Disasm::Mnemonic m) noexcept {
    using M = Disasm::Mnemonic;
    switch (m) {
        case M::MOV: case M::MOVZX: case M::MOVSX: case M::MOVSXD: case M::LEA: case M::POP:
        case M::SETZ: case M::SETNZ: case M::SETB: case M::SETNB: case M::SETBE: case M::SETNBE:
        case M::SETL: case M::SETNL: case M::SETLE: case M::SETNLE:
        case M::SETO: case M::SETNO: case M::SETS: case M::SETNS: case M::SETP: case M::SETNP:
            return true;
        default:
            return false;
    }
}

/// Constants that straight-line code has placed in each general register, bit by bit.
/// Anything the tracker cannot evaluate becomes unknown; it never guesses, so a stale value
/// can only come from a write it does not model, and the reset at every transfer bounds that.
class ConstantTracker {
public:
    void Reset() noexcept { m_known.fill(0); }

    void Forget(int family) noexcept {
        if (family >= 0) {
            m_known[static_cast<size_t>(family)] = 0;
        }
    }

    [[nodiscard]] std::optional<uint32_t> Lane(const GprLane& lane) const noexcept {
        if (lane.family < 0) {
            return std::nullopt;
        }
        const auto f = static_cast<size_t>(lane.family);
        if ((m_known[f] & lane.mask) != lane.mask) {
            return std::nullopt;
        }
        return (m_value[f] & lane.mask) >> lane.shift;
    }

    [[nodiscard]] std::optional<uint32_t> Full(int family) const noexcept {
        return Lane(GprLane{ family, 0xFFFFFFFFu, 0 });
    }

    [[nodiscard]] std::optional<uint32_t> Low16(int family) const noexcept {
        return Lane(GprLane{ family, 0x0000FFFFu, 0 });
    }

    void Apply(const Disasm::DecodedInstruction& ins, const Disasm::DecodedOperand* ops) noexcept {
        using M = Disasm::Mnemonic;
        if (LeavesStraightLine(ins.mnemonic) ||
            ins.mnemonic == M::POPA || ins.mnemonic == M::POPAD) {
            Reset();
            return;
        }
        switch (ins.mnemonic) {
            case M::LOOP: case M::LOOPE: case M::LOOPNE:
                Forget(kRcx);
                return;
            case M::CPUID:
            case M::IN_INST:   // the VMware backdoor answers in EAX, EBX, ECX and EDX,
            case M::VMCALL:    // over either transport
                Forget(kRax); Forget(kRbx); Forget(kRcx); Forget(kRdx);
                return;
            case M::RDTSCP:
                Forget(kRcx);
                [[fallthrough]];
            case M::RDTSC: case M::RDPMC: case M::RDMSR: case M::XGETBV:
            case M::MUL: case M::DIV: case M::IDIV:
            case M::CMPXCHG8B: case M::CMPXCHG16B:
                Forget(kRax); Forget(kRdx);
                return;
            case M::CWD: case M::CDQ: case M::CQO:
                Forget(kRdx);
                return;
            case M::CBW: case M::CWDE: case M::CDQE: case M::LAHF:
                Forget(kRax);
                return;
            case M::LODSB: case M::LODSW: case M::LODSD: case M::LODSQ:
                Forget(kRax);
                [[fallthrough]];
            case M::MOVSB: case M::MOVSW: case M::MOVSD_STR: case M::MOVSQ:
            case M::STOSB: case M::STOSW: case M::STOSD: case M::STOSQ:
            case M::SCASB: case M::SCASW: case M::SCASD: case M::SCASQ:
            case M::CMPSB: case M::CMPSW: case M::CMPSD_STR: case M::CMPSQ:
            case M::INS_INST: case M::OUTS_INST:
                Forget(kRsi); Forget(kRdi);
                if (ins.HasRep()) {
                    Forget(kRcx);
                }
                return;
            case M::IMUL:
                if (ins.operand_count_visible <= 1) {
                    Forget(kRax); Forget(kRdx);
                    return;
                }
                break;
            case M::XCHG: case M::XADD: case M::CMPXCHG:
                if (ins.mnemonic == M::CMPXCHG) {
                    Forget(kRax);
                }
                for (uint8_t k = 0; k < ins.operand_count_visible && k < 2; ++k) {
                    if (ops[k].IsRegister()) {
                        Forget(LaneOf(ops[k].reg.value).family);
                    }
                }
                return;
            case M::OUT_INST: case M::CMP: case M::TEST: case M::BT: case M::PUSH:
            case M::PUSHF: case M::PUSHFQ: case M::PUSHFD: case M::PUSHA: case M::PUSHAD:
                return;
            default:
                if (IsConditionalBranch(ins.mnemonic)) {
                    return;
                }
                break;
        }

        if (ins.operand_count_visible == 0 || !ops[0].IsRegister()) {
            return;
        }
        if (ins.opcode_map != 0) {
            // Two- and three-byte opcodes never produce a constant this tracker models, and
            // the decoder's generic ModRM path lists their operands reg-first whatever the
            // instruction's direction (BTS, SHLD, CMPXCHG...), so forget every general
            // register they name rather than trust the position.
            for (uint8_t k = 0; k < ins.operand_count_visible && k < 2; ++k) {
                if (ops[k].IsRegister()) {
                    Forget(LaneOf(ops[k].reg.value).family);
                }
            }
            return;
        }
        const GprLane dst = LaneOf(ops[0].reg.value);
        if (dst.family < 0) {
            return;
        }
        const bool hasSource = ins.operand_count_visible >= 2;
        const std::optional<uint32_t> immediate = (hasSource && ops[1].IsImmediate())
            ? std::optional<uint32_t>(static_cast<uint32_t>(ops[1].imm.value.u))
            : std::nullopt;

        switch (ins.mnemonic) {
            case M::MOV:
                if (immediate) {
                    Set(dst, *immediate);
                    return;
                }
                if (hasSource && ops[1].IsRegister()) {
                    if (const auto v = Lane(LaneOf(ops[1].reg.value))) {
                        Set(dst, *v);
                        return;
                    }
                }
                break;
            case M::XOR: case M::SUB:
                if (hasSource && ops[1].IsRegister() && ops[1].reg.value == ops[0].reg.value) {
                    Set(dst, 0);
                    return;
                }
                [[fallthrough]];
            case M::ADD: case M::OR: case M::AND: {
                const auto current = Lane(dst);
                if (immediate && current) {
                    uint32_t r = 0;
                    switch (ins.mnemonic) {
                        case M::ADD: r = *current + *immediate; break;
                        case M::SUB: r = *current - *immediate; break;
                        case M::OR:  r = *current | *immediate; break;
                        case M::AND: r = *current & *immediate; break;
                        default:     r = *current ^ *immediate; break;
                    }
                    Set(dst, r);
                    return;
                }
                break;
            }
            case M::INC: case M::DEC:
                if (const auto current = Lane(dst)) {
                    Set(dst, ins.mnemonic == M::INC ? *current + 1u : *current - 1u);
                    return;
                }
                break;
            case M::LEA:
                if (hasSource && ops[1].IsMemory() && dst.mask == 0xFFFFFFFFu &&
                    ops[1].mem.index == Disasm::Register::NONE &&
                    ops[1].mem.base != Disasm::Register::RIP) {
                    const auto disp = static_cast<uint32_t>(ops[1].mem.disp.value);
                    if (ops[1].mem.base == Disasm::Register::NONE) {
                        Set(dst, disp);
                        return;
                    }
                    const GprLane base = LaneOf(ops[1].mem.base);
                    if (base.mask == 0xFFFFFFFFu) {
                        if (const auto b = Lane(base)) {
                            Set(dst, *b + disp);
                            return;
                        }
                    }
                }
                break;
            default:
                break;
        }
        Forget(dst.family);
    }

private:
    void Set(const GprLane& lane, uint32_t laneValue) noexcept {
        const auto f = static_cast<size_t>(lane.family);
        m_value[f] = (m_value[f] & ~lane.mask) | ((laneValue << lane.shift) & lane.mask);
        m_known[f] |= lane.mask;
    }

    std::array<uint32_t, 16> m_value{};
    std::array<uint32_t, 16> m_known{};
};

/// Instructions that user-mode code a compiler or a person wrote does not contain, but that
/// appear constantly when the linear sweep decodes data: tables, IL, compressed or
/// encrypted bytes. None of them is an anti-VM technique in user mode.
[[nodiscard]] bool IsDataMarker(const Disasm::DecodedInstruction& ins,
                                const Disasm::DecodedOperand* ops, bool is64Bit) noexcept {
    using M = Disasm::Mnemonic;
    switch (ins.mnemonic) {
        // Ring-0 only: each faults at CPL 3 and none has a hypervisor meaning there.
        case M::HLT: case M::CLI: case M::STI: case M::CLTS:
        case M::INVD: case M::WBINVD: case M::INVLPG: case M::SWAPGS:
        case M::RDMSR: case M::WRMSR:
        case M::LGDT: case M::LIDT: case M::LLDT: case M::LTR: case M::LMSW:
        case M::SYSRET: case M::SYSEXIT:
        case M::IRET: case M::IRETD: case M::IRETQ:
        case M::VMLAUNCH: case M::VMRESUME: case M::VMXOFF: case M::VMXON:
        case M::VMREAD: case M::VMWRITE: case M::VMPTRLD: case M::VMPTRST: case M::VMCLEAR:
        case M::INVEPT: case M::INVVPID:
            return true;
        // No hypervisor interface lives on ports 0-255, and the backdoor's string transfers
        // carry REP; an 8-bit port or a bare INS/OUTS is decoded data.
        case M::IN_INST: case M::OUT_INST:
            return ins.opcode_map == 0 && ins.opcode >= 0xE4 && ins.opcode <= 0xE7;
        case M::INS_INST: case M::OUTS_INST:
            return !ins.HasRep();
        // Windows code issues INT 3, 29h (fast fail), 2Ch (assertion), 2Dh (debug service)
        // and 2Eh (the legacy system-call gate in ntdll's stubs); any other vector is data.
        case M::INT: {
            if (ins.operand_count_visible == 0 || !ops[0].IsImmediate()) {
                return true;
            }
            const auto vector = static_cast<uint8_t>(ops[0].imm.value.u);
            return !(vector == 0x03 || vector == 0x29 || vector == 0x2C ||
                     vector == 0x2D || vector == 0x2E);
        }
        default:
            break;
    }
    // MOV to or from a control or debug register.
    if (ins.opcode_map == 1 && ins.opcode >= 0x20 && ins.opcode <= 0x23) {
        return true;
    }
    // ADD r/m8, r8 with ModRM 00 is what a zero word decodes as.
    if (ins.opcode_map == 0 && ins.opcode == 0x00 && ins.has_modrm && ins.modrm == 0x00) {
        return true;
    }
    // 32-bit-only opcodes compilers do not emit. In 64-bit mode they do not decode at all,
    // which marks them already.
    if (!is64Bit && ins.opcode_map == 0) {
        switch (ins.opcode) {
            case 0x06: case 0x07: case 0x0E: case 0x16: case 0x17: case 0x1E: case 0x1F:
            case 0x27: case 0x2F: case 0x37: case 0x3F:     // BCD adjust
            case 0x62: case 0x63:                           // BOUND, ARPL
            case 0x9A: case 0xEA:                           // far CALL, far JMP
            case 0xC4: case 0xC5:                           // LES, LDS
            case 0xCA: case 0xCB: case 0xCE:                // RETF, INTO
            case 0xD4: case 0xD5: case 0xD6: case 0xD7:     // AAM, AAD, SALC, XLAT
                return true;
            default:
                break;
        }
    }
    return false;
}

[[nodiscard]] bool HasBackdoorMagicImmediate(const Disasm::DecodedInstruction& ins,
                                             const Disasm::DecodedOperand* ops) noexcept {
    for (uint8_t k = 0; k < ins.operand_count_visible && k < Disasm::MAX_OPERANDS; ++k) {
        if (ops[k].IsImmediate() &&
            static_cast<uint32_t>(ops[k].imm.value.u) == kVmwareBackdoorMagic) {
            return true;
        }
    }
    return false;
}

/// Where a descriptor-table probe stored its result.
struct ProbeTarget {
    enum class Kind : uint8_t { Register, StackSlot, Global } kind = Kind::Register;
    int family = -1;              // Register: the destination; StackSlot: RSP or RBP
    int64_t offset = 0;           // StackSlot: displacement; Global: absolute address
};

/// Resolve a memory operand to a stack slot or a global. Any other base is a store through
/// an arbitrary pointer, which is what decoded data looks like and what a probe that keeps
/// its own result does not need.
[[nodiscard]] std::optional<ProbeTarget> ResolveSlot(const Disasm::DecodedOperandMem& mem,
                                                     uint64_t nextInstructionVa) noexcept {
    if (mem.index != Disasm::Register::NONE) {
        return std::nullopt;
    }
    ProbeTarget t;
    if (mem.base == Disasm::Register::RIP) {
        t.kind = ProbeTarget::Kind::Global;
        t.offset = static_cast<int64_t>(nextInstructionVa) + mem.disp.value;
        return t;
    }
    if (mem.base == Disasm::Register::NONE) {
        t.kind = ProbeTarget::Kind::Global;
        t.offset = mem.disp.value;
        return t;
    }
    const GprLane base = LaneOf(mem.base);
    if (base.mask != 0xFFFFFFFFu || (base.family != kRsp && base.family != kRbp)) {
        return std::nullopt;
    }
    t.kind = ProbeTarget::Kind::StackSlot;
    t.family = base.family;
    t.offset = mem.disp.value;
    return t;
}

/// The descriptor-table register a probe instruction reads, and the technique it serves.
[[nodiscard]] bool DescriptorProbeTechnique(Disasm::Mnemonic m, AntiVMTechnique& technique) noexcept {
    using M = Disasm::Mnemonic;
    switch (m) {
        case M::SIDT: technique = AntiVMTechnique::RedPillTest;        return true;
        case M::SGDT: technique = AntiVMTechnique::NoPillTest;         return true;
        case M::SLDT: technique = AntiVMTechnique::LDTCheck;           return true;
        case M::STR:  technique = AntiVMTechnique::SWIZZTest;          return true;
        case M::SMSW: technique = AntiVMTechnique::MemoryArtifactScan; return true;
        default:      return false;
    }
}

/// The operand a descriptor-table instruction writes. PhantomDisassembler builds groups 6
/// and 7 (0F 00, 0F 01) through its generic ModRM path, which lists the ModRM.reg field -
/// here an opcode extension, not a register - as operand 0 and the real r/m operand as
/// operand 1. A single-operand decode is taken as the r/m operand itself.
[[nodiscard]] const Disasm::DecodedOperand* DescriptorOperand(
    const Disasm::DecodedInstruction& ins, const Disasm::DecodedOperand* ops) noexcept {
    if (ins.operand_count_visible >= 2) {
        return &ops[1];
    }
    if (ins.operand_count_visible == 1) {
        return &ops[0];
    }
    return nullptr;
}

/// One linear-sweep pass over a code region, turning decoded instructions into technique
/// evidence. Owned by AnalyzeCodeBuffer for the duration of one call.
class CodeEvidenceScan {
public:
    CodeEvidenceScan(std::span<const uint8_t> buffer, uint64_t baseVa, bool is64Bit,
                     const ExtendedAnalysisConfig& config, const Disasm::Formatter& formatter,
                     CodeAnalysisResult& result)
        : m_buffer(buffer), m_baseVa(baseVa), m_is64Bit(is64Bit), m_config(config),
          m_formatter(formatter), m_result(result) {
        m_flags.reserve(std::min<size_t>(config.maxInstructionsPerRegion, buffer.size()));
    }

    void Run(const Disasm::Decoder& decoder) {
        Disasm::DecodedInstruction ins;
        Disasm::DecodedOperand ops[Disasm::MAX_OPERANDS];
        size_t offset = 0;
        size_t index = 0;
        while (offset < m_buffer.size() && index < m_config.maxInstructionsPerRegion) {
            if (m_config.cancelFlag && (index & 0xFFF) == 0 &&
                m_config.cancelFlag->load(std::memory_order_relaxed)) {
                break;
            }
            if (!Disasm::IsSuccess(decoder.DecodeFull(m_buffer.data() + offset,
                                                      m_buffer.size() - offset, ins, ops))) {
                OnUndecodable();
                ++offset;
            } else {
                OnInstruction(index, offset, ins, ops);
                offset += ins.length;
            }
            ++index;
        }
        m_result.totalInstructionsAnalyzed = index;
    }

    void Finish() {
        // A probe still waiting when the sweep ends never had its result read.
        AbandonOpenProbes();

        for (auto& candidate : m_pending) {
            const bool data = MarkerNear(candidate.index);
            const bool magic = !candidate.needsMagic || MagicNear(candidate.index);
            if (data || !magic) {
                ++m_result.systemInstructionsWithoutTechnique;
                continue;
            }
            Record(std::move(candidate.instr), candidate.technique, candidate.weight);
            if (candidate.technique == AntiVMTechnique::VMwareBackdoor) {
                m_result.hasVmwareBackdoor = true;
            } else {
                m_result.hasDescriptorTableProbe = true;
            }
        }
        m_pending.clear();

        std::sort(m_result.antiVMInstructions.begin(), m_result.antiVMInstructions.end(),
                  [](const DisassembledInstruction& a, const DisassembledInstruction& b) {
                      return a.address < b.address;
                  });

        double clean = 1.0;
        for (const auto& [technique, weight] : m_best) {
            (void)technique;
            clean *= 1.0 - static_cast<double>(weight);
        }
        m_result.evasionScore = static_cast<float>(100.0 * (1.0 - clean));
    }

private:
    struct Candidate {
        size_t index = 0;
        DisassembledInstruction instr;
        AntiVMTechnique technique = AntiVMTechnique::None;
        float weight = 0.0f;
        bool needsMagic = false;
    };

    struct OpenProbe {
        Candidate candidate;
        ProbeTarget target;
        size_t lastIndex = 0;       // last instruction index allowed to consume the result
        int64_t stackDelta = 0;     // net RSP movement since the probe, for RSP slots
    };

    enum class ProbeStep : uint8_t { Open, Consumed, Abandoned };

    void OnUndecodable() {
        m_flags.push_back(kFlagMarker);
        AbandonOpenProbes();
        m_regs.Reset();
        m_tscOpen.reset();
    }

    void OnInstruction(size_t index, size_t offset, const Disasm::DecodedInstruction& ins,
                       const Disasm::DecodedOperand* ops) {
        using M = Disasm::Mnemonic;
        const uint64_t va = m_baseVa + offset;
        const bool marker = IsDataMarker(ins, ops, m_is64Bit);
        m_flags.push_back(static_cast<uint8_t>((marker ? kFlagMarker : 0) |
                                               (HasBackdoorMagicImmediate(ins, ops) ? kFlagMagic : 0)));
        CountDecoded(ins.mnemonic);

        if (marker) {
            AbandonOpenProbes();
            m_regs.Reset();
            m_tscOpen.reset();
            return;
        }
        AdvanceOpenProbes(index, va, ins, ops);

        switch (ins.mnemonic) {
            case M::CPUID:
                OnCpuid(offset, ins, ops);
                break;
            case M::RDTSC: case M::RDTSCP:
                OnTimestamp(index, offset, ins, ops);
                break;
            case M::IN_INST: case M::OUT_INST: case M::INS_INST: case M::OUTS_INST:
                OnPortIo(index, offset, ins, ops);
                break;
            case M::VMCALL:
                OnHypercall(index, offset, ins, ops);
                break;
            default: {
                AntiVMTechnique technique = AntiVMTechnique::None;
                if (DescriptorProbeTechnique(ins.mnemonic, technique)) {
                    OnDescriptorProbe(index, offset, ins, ops, technique);
                }
                break;
            }
        }
        if (LeavesStraightLine(ins.mnemonic) || IsConditionalBranch(ins.mnemonic) ||
            ins.mnemonic == M::UNKNOWN) {
            m_tscOpen.reset();
        }
        if (ins.mnemonic == M::UNKNOWN) {
            m_regs.Reset();
        } else {
            m_regs.Apply(ins, ops);
        }
    }

    void CountDecoded(Disasm::Mnemonic m) noexcept {
        using M = Disasm::Mnemonic;
        switch (m) {
            case M::CPUID: ++m_result.cpuidCount; break;
            case M::RDTSC: case M::RDTSCP:
                ++m_result.rdtscCount;
                ++m_result.timingInstructionCount;
                break;
            case M::SIDT: ++m_result.sidtCount; break;
            case M::SGDT: ++m_result.sgdtCount; break;
            case M::SLDT: ++m_result.sldtCount; break;
            case M::STR:  ++m_result.strCount;  break;
            case M::IN_INST: case M::OUT_INST: ++m_result.ioPortAccessCount; break;
            case M::VMCALL: case M::VMLAUNCH: case M::VMRESUME: case M::VMXOFF: case M::VMXON:
            case M::VMREAD: case M::VMWRITE:
                ++m_result.vmInstructionCount;
                break;
            default: break;
        }
    }

    void OnCpuid(size_t offset, const Disasm::DecodedInstruction& ins,
                 const Disasm::DecodedOperand* ops) {
        if (m_tscOpen) {
            m_cpuidSinceTsc = true;
        }
        if (!m_config.detectCpuidProbes) {
            return;
        }
        // Leaves 0, 1, 7, 0xD and 0x80000000+ are feature detection - the CRT asks them in
        // every MSVC-built image - and an unknown leaf proves nothing either way.
        const auto leaf = m_regs.Full(kRax);
        if (leaf && *leaf >= kHypervisorLeafFirst && *leaf <= kHypervisorLeafLast) {
            Record(Describe(offset, ins, ops, AntiVMTechnique::CPUIDVendorString,
                            kWeightHypervisorLeaf),
                   AntiVMTechnique::CPUIDVendorString, kWeightHypervisorLeaf);
            m_result.hasHypervisorCpuidLeaf = true;
        }
    }

    void OnTimestamp(size_t index, size_t offset, const Disasm::DecodedInstruction& ins,
                     const Disasm::DecodedOperand* ops) {
        if (m_config.detectTimingProbes && m_tscOpen) {
            const size_t distance = index - *m_tscOpen;
            if (m_cpuidSinceTsc && distance <= kTrapTimingWindow) {
                Record(Describe(offset, ins, ops, AntiVMTechnique::InstructionTiming,
                                kWeightVmExitTiming),
                       AntiVMTechnique::InstructionTiming, kWeightVmExitTiming);
                m_result.hasVmExitTiming = true;
            } else if (!m_cpuidSinceTsc && distance <= kTscPairWindow) {
                Record(Describe(offset, ins, ops, AntiVMTechnique::RDTSCTiming,
                                kWeightTscDeltaProbe),
                       AntiVMTechnique::RDTSCTiming, kWeightTscDeltaProbe);
                m_result.hasTscDeltaProbe = true;
            }
        }
        m_tscOpen = index;
        m_cpuidSinceTsc = false;
    }

    void OnPortIo(size_t index, size_t offset, const Disasm::DecodedInstruction& ins,
                  const Disasm::DecodedOperand* ops) {
        // Only the DX-port forms reach here: 8-bit ports and bare INS/OUTS are markers.
        const auto eax = m_regs.Full(kRax);
        const auto dx = m_regs.Low16(kRdx);
        const bool protocol = (eax && *eax == kVmwareBackdoorMagic) ||
                              (dx && (*dx == kVmwareBackdoorPort || *dx == kVmwareBackdoorHbPort));
        BackdoorCandidate(index, offset, ins, ops, protocol);
    }

    void OnHypercall(size_t index, size_t offset, const Disasm::DecodedInstruction& ins,
                     const Disasm::DecodedOperand* ops) {
        // VMware also accepts its backdoor commands over VMCALL (the transport open-vm-tools
        // uses where port I/O is unavailable); without the magic, a user-mode VMCALL is an
        // ordinary #UD.
        const auto eax = m_regs.Full(kRax);
        BackdoorCandidate(index, offset, ins, ops, eax && *eax == kVmwareBackdoorMagic);
    }

    void BackdoorCandidate(size_t index, size_t offset, const Disasm::DecodedInstruction& ins,
                           const Disasm::DecodedOperand* ops, bool protocolEstablished) {
        if (protocolEstablished) {
            Record(Describe(offset, ins, ops, AntiVMTechnique::VMwareBackdoor,
                            kWeightVmwareBackdoor),
                   AntiVMTechnique::VMwareBackdoor, kWeightVmwareBackdoor);
            m_result.hasVmwareBackdoor = true;
            return;
        }
        Candidate c;
        c.index = index;
        c.instr = Describe(offset, ins, ops, AntiVMTechnique::VMwareBackdoor, kWeightVmwareBackdoor);
        c.technique = AntiVMTechnique::VMwareBackdoor;
        c.weight = kWeightVmwareBackdoor;
        c.needsMagic = true;
        m_pending.push_back(std::move(c));
    }

    void OnDescriptorProbe(size_t index, size_t offset, const Disasm::DecodedInstruction& ins,
                           const Disasm::DecodedOperand* ops, AntiVMTechnique technique) {
        const Disasm::DecodedOperand* dst = DescriptorOperand(ins, ops);
        std::optional<ProbeTarget> target;
        if (dst != nullptr && dst->IsRegister()) {
            const int family = LaneOf(dst->reg.value).family;
            if (family >= 0) {
                target = ProbeTarget{ ProbeTarget::Kind::Register, family, 0 };
            }
        } else if (dst != nullptr && dst->IsMemory()) {
            target = ResolveSlot(dst->mem, m_baseVa + offset + ins.length);
        }
        if (!target) {
            ++m_result.systemInstructionsWithoutTechnique;
            return;
        }
        const float weight = VMEvasionDetector::GetInstructionEvasionScore(
                                 Disasm::MnemonicToString(ins.mnemonic)) / 100.0f;
        OpenProbe probe;
        probe.candidate.index = index;
        probe.candidate.instr = Describe(offset, ins, ops, technique, weight);
        probe.candidate.technique = technique;
        probe.candidate.weight = weight;
        probe.target = *target;
        probe.lastIndex = index + kConsumeWindow;
        m_openProbes.push_back(std::move(probe));
    }

    /// Feed one decoded instruction to every probe still waiting for its result to be read.
    void AdvanceOpenProbes(size_t index, uint64_t va, const Disasm::DecodedInstruction& ins,
                           const Disasm::DecodedOperand* ops) {
        for (size_t i = 0; i < m_openProbes.size();) {
            OpenProbe& probe = m_openProbes[i];
            ProbeStep step = ProbeStep::Abandoned;
            if (index <= probe.lastIndex) {
                step = probe.target.kind == ProbeTarget::Kind::Register
                           ? RegisterProbeStep(probe, ins, ops)
                           : SlotProbeStep(probe, va, ins, ops);
            }
            if (step == ProbeStep::Open) {
                ++i;
                continue;
            }
            if (step == ProbeStep::Consumed) {
                Candidate c = std::move(probe.candidate);
                c.needsMagic = false;
                m_pending.push_back(std::move(c));
            } else {
                ++m_result.systemInstructionsWithoutTechnique;
            }
            m_openProbes.erase(m_openProbes.begin() + static_cast<std::ptrdiff_t>(i));
        }
    }

    [[nodiscard]] static ProbeStep RegisterProbeStep(const OpenProbe& probe,
                                                     const Disasm::DecodedInstruction& ins,
                                                     const Disasm::DecodedOperand* ops) noexcept {
        const int family = probe.target.family;
        bool readsElsewhere = false;
        for (uint8_t k = 0; k < ins.operand_count_visible && k < Disasm::MAX_OPERANDS; ++k) {
            const auto& op = ops[k];
            if (op.IsMemory() && (LaneOf(op.mem.base).family == family ||
                                  LaneOf(op.mem.index).family == family)) {
                return ProbeStep::Consumed;
            }
            if (k >= 1 && op.IsRegister() && LaneOf(op.reg.value).family == family) {
                readsElsewhere = true;
            }
        }
        if (readsElsewhere) {
            return ProbeStep::Consumed;
        }
        const bool firstIsTarget = ins.operand_count_visible >= 1 && ops[0].IsRegister() &&
                                   LaneOf(ops[0].reg.value).family == family;
        if (firstIsTarget) {
            // XOR/SUB of a register with itself is the zeroing idiom: a write, not a read.
            const bool zeroing = (ins.mnemonic == Disasm::Mnemonic::XOR ||
                                  ins.mnemonic == Disasm::Mnemonic::SUB) &&
                                 ins.operand_count_visible >= 2 && ops[1].IsRegister() &&
                                 ops[1].reg.value == ops[0].reg.value;
            return (zeroing || OverwritesFirstOperand(ins.mnemonic)) ? ProbeStep::Abandoned
                                                                     : ProbeStep::Consumed;
        }
        return LeavesStraightLine(ins.mnemonic) ? ProbeStep::Abandoned : ProbeStep::Open;
    }

    [[nodiscard]] ProbeStep SlotProbeStep(OpenProbe& probe, uint64_t va,
                                          const Disasm::DecodedInstruction& ins,
                                          const Disasm::DecodedOperand* ops) const noexcept {
        using M = Disasm::Mnemonic;
        for (uint8_t k = 0; k < ins.operand_count_visible && k < Disasm::MAX_OPERANDS; ++k) {
            if (!ops[k].IsMemory()) {
                continue;
            }
            const auto slot = ResolveSlot(ops[k].mem, va + ins.length);
            if (!slot || slot->kind != probe.target.kind || slot->family != probe.target.family) {
                continue;
            }
            const int64_t expected = probe.target.kind == ProbeTarget::Kind::StackSlot &&
                                             probe.target.family == kRsp
                                         ? probe.target.offset - probe.stackDelta
                                         : probe.target.offset;
            if (slot->offset < expected || slot->offset >= expected + 10) {
                continue;
            }
            // A plain store over the result before anything read it is not a use.
            return (k == 0 && OverwritesFirstOperand(ins.mnemonic)) ? ProbeStep::Abandoned
                                                                   : ProbeStep::Consumed;
        }
        if (ins.mnemonic == M::RET || ins.mnemonic == M::RETF || ins.mnemonic == M::JMP) {
            return ProbeStep::Abandoned;
        }
        TrackStackDelta(probe, ins, ops);
        return ProbeStep::Open;
    }

    /// RSP-relative slots move with every PUSH, POP and immediate RSP adjustment.
    void TrackStackDelta(OpenProbe& probe, const Disasm::DecodedInstruction& ins,
                         const Disasm::DecodedOperand* ops) const noexcept {
        using M = Disasm::Mnemonic;
        if (probe.target.kind != ProbeTarget::Kind::StackSlot || probe.target.family != kRsp) {
            return;
        }
        const int64_t width = ins.HasAttribute(Disasm::ATTRIB_HAS_OPERAND_SIZE)
                                  ? 2 : (m_is64Bit ? 8 : 4);
        if (ins.mnemonic == M::PUSH) {
            probe.stackDelta -= width;
        } else if (ins.mnemonic == M::POP) {
            probe.stackDelta += width;
        } else if ((ins.mnemonic == M::SUB || ins.mnemonic == M::ADD) &&
                   ins.operand_count_visible >= 2 && ops[0].IsRegister() &&
                   LaneOf(ops[0].reg.value).family == kRsp && ops[1].IsImmediate()) {
            const auto amount = ops[1].imm.value.s;
            probe.stackDelta += ins.mnemonic == M::SUB ? -amount : amount;
        }
    }

    void AbandonOpenProbes() noexcept {
        m_result.systemInstructionsWithoutTechnique += m_openProbes.size();
        m_openProbes.clear();
    }

    [[nodiscard]] bool MarkerNear(size_t index) const noexcept {
        const size_t first = index > kNeighbourhood ? index - kNeighbourhood : 0;
        const size_t last = std::min(m_flags.size(), index + kNeighbourhood + 1);
        for (size_t i = first; i < last; ++i) {
            if (i != index && (m_flags[i] & kFlagMarker) != 0) {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] bool MagicNear(size_t index) const noexcept {
        const size_t first = index > kMagicWindow ? index - kMagicWindow : 0;
        const size_t last = std::min(m_flags.size(), index + kMagicWindow + 1);
        for (size_t i = first; i < last; ++i) {
            if ((m_flags[i] & kFlagMagic) != 0) {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] DisassembledInstruction Describe(size_t offset,
                                                   const Disasm::DecodedInstruction& ins,
                                                   const Disasm::DecodedOperand* ops,
                                                   AntiVMTechnique technique,
                                                   float weight) const {
        DisassembledInstruction d;
        d.address = m_baseVa + offset;
        d.length = ins.length;
        d.mnemonic = std::string(Disasm::MnemonicToString(ins.mnemonic));
        // A formatting failure leaves the zero-initialised buffer empty, which costs the
        // description text and nothing else - the finding is recorded either way.
        char text[256] = { 0 };
        (void)m_formatter.FormatInstruction(ins, ops, ins.operand_count_visible, text,
                                            sizeof(text), d.address);
        d.fullText = text;
        const auto space = d.fullText.find(' ');
        if (space != std::string::npos) {
            d.operands = d.fullText.substr(space + 1);
        }
        const size_t copyLen = std::min<size_t>(ins.length, d.rawBytes.size());
        std::memcpy(d.rawBytes.data(), m_buffer.data() + offset, copyLen);
        d.isAntiVM = true;
        d.associatedTechnique = technique;
        d.evidenceScore = weight * 100.0f;
        return d;
    }

    void Record(DisassembledInstruction&& instr, AntiVMTechnique technique, float weight) {
        auto it = std::find_if(m_best.begin(), m_best.end(),
                               [technique](const auto& entry) { return entry.first == technique; });
        if (it == m_best.end()) {
            m_best.emplace_back(technique, weight);
        } else {
            it->second = std::max(it->second, weight);
        }
        if (m_result.antiVMInstructions.size() < kMaxEvidenceSites) {
            m_result.antiVMInstructions.push_back(std::move(instr));
        }
    }

    std::span<const uint8_t> m_buffer;
    uint64_t m_baseVa;
    bool m_is64Bit;
    const ExtendedAnalysisConfig& m_config;
    const Disasm::Formatter& m_formatter;
    CodeAnalysisResult& m_result;

    ConstantTracker m_regs;
    std::vector<uint8_t> m_flags;
    std::vector<OpenProbe> m_openProbes;
    std::vector<Candidate> m_pending;
    std::vector<std::pair<AntiVMTechnique, float>> m_best;
    std::optional<size_t> m_tscOpen;
    bool m_cpuidSinceTsc = false;
};

} // namespace

bool VMEvasionDetector::AnalyzeCodeBuffer(
    std::span<const uint8_t> buffer,
    uint64_t virtualAddress,
    bool is64Bit,
    CodeAnalysisResult& result,
    const ExtendedAnalysisConfig& config
) {
    const auto startTime = std::chrono::high_resolution_clock::now();

    result = CodeAnalysisResult{};

    if (buffer.empty()) {
        return false;
    }

    try {
        Phantom::Disasm::Decoder decoder;
        auto status = decoder.Init(is64Bit ? Phantom::Disasm::MachineMode::Long64 : Phantom::Disasm::MachineMode::LongCompat32);
        if (!Phantom::Disasm::IsSuccess(status)) {
            SS_LOG_ERROR(L"AntiEvasion", L"AnalyzeCodeBuffer: Decoder::Init failed (0x%08X)",
                         static_cast<uint32_t>(status));
            return false;
        }

        Phantom::Disasm::Formatter formatter;
        status = formatter.Init(Phantom::Disasm::FormatterStyle::Intel);
        if (!Phantom::Disasm::IsSuccess(status)) {
            SS_LOG_ERROR(L"AntiEvasion", L"AnalyzeCodeBuffer: Formatter::Init failed (0x%08X)",
                         static_cast<uint32_t>(status));
            return false;
        }

        CodeEvidenceScan scan(buffer, virtualAddress, is64Bit, config, formatter, result);
        scan.Run(decoder);
        scan.Finish();

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"AnalyzeCodeBuffer failed: %hs", e.what());
        return false;
    }

    const auto endTime = std::chrono::high_resolution_clock::now();
    result.analysisTime = std::chrono::duration_cast<std::chrono::nanoseconds>(endTime - startTime);
    return true;
}

bool VMEvasionDetector::AnalyzePEFile(
    const std::wstring& filePath,
    PEAnalysisResult& result,
    const ExtendedAnalysisConfig& config
) {
    const auto startTime = std::chrono::high_resolution_clock::now();

    result = PEAnalysisResult{};

    if (filePath.empty()) {
        SS_LOG_ERROR(L"AntiEvasion", L"AnalyzePEFile: empty file path");
        return false;
    }

    try {
        PEParser::PEParser parser;
        PEParser::PEInfo peInfo;
        PEParser::PEError peErr;

        if (!parser.ParseFile(filePath, peInfo, &peErr)) {
            SS_LOG_ERROR(L"AntiEvasion", L"AnalyzePEFile: ParseFile failed for '%s': %s",
                         filePath.c_str(), peErr.message.c_str());
            return false;
        }

        // Basic PE info
        result.isPE         = peInfo.valid;
        result.is64Bit      = peInfo.is64Bit;
        result.isDotNet     = peInfo.isDotNet;
        result.isSigned     = peInfo.isSigned;
        result.entryPointRva = peInfo.entryPointRva;

        // ----------------------------------------------------------------
        // Import analysis
        // ----------------------------------------------------------------
        if (config.analyzeImports) {
            std::vector<PEParser::ImportInfo> imports;
            PEParser::PEError importErr;

            if (parser.ParseImports(imports, &importErr)) {
                for (const auto& imp : imports) {
                    const std::string dllNameNarrow = Utils::StringUtils::ToNarrow(imp.dllName);

                    for (const auto& func : imp.functions) {
                        ++result.totalImportedFunctions;

                        if (func.byOrdinal || func.name.empty()) continue;

                        AntiVMTechnique technique = ClassifyImport(dllNameNarrow, func.name);
                        if (technique != AntiVMTechnique::None) {
                            SuspiciousImport si;
                            si.dllName            = dllNameNarrow;
                            si.functionName       = func.name;
                            si.ordinal            = func.ordinal;
                            si.associatedTechnique = technique;
                            si.suspicionScore     = GetInstructionEvasionScore("cpuid"); // baseline
                            si.reason             = L"Import classified as anti-VM: " +
                                                    Utils::StringUtils::ToWide(func.name);

                            result.suspiciousImports.push_back(std::move(si));
                            ++result.antiVMImportCount;
                        }
                    }
                }
            }
        }

        // ----------------------------------------------------------------
        // Section analysis
        // ----------------------------------------------------------------
        if (config.analyzeSections) {
            for (size_t i = 0; i < peInfo.sections.size(); ++i) {
                const auto& sec = peInfo.sections[i];

                if (sec.isExecutable) ++result.executableSectionCount;

                if (sec.isWritable && sec.isExecutable) {
                    ++result.writableExecutableSections;
                }

                if (config.analyzeEntropy) {
                    if (sec.entropy > result.highestSectionEntropy) {
                        result.highestSectionEntropy = sec.entropy;
                        result.highEntropySection = Utils::StringUtils::ToWide(sec.name);
                    }
                }

                // Check if entry point is in a writable section
                if (peInfo.entryPointSectionIndex.has_value() &&
                    peInfo.entryPointSectionIndex.value() == i) {
                    if (sec.isWritable) {
                        result.entryPointInWritableSection = true;
                    }
                    if (sec.name != ".text" && sec.name != "CODE") {
                        result.entryPointOutsideCode = true;
                    }
                }
            }

            // Packing heuristic based on entropy
            if (result.highestSectionEntropy >= config.entropyThreshold) {
                result.isPacked = true;
            }
        }

        // ----------------------------------------------------------------
        // TLS callbacks
        // ----------------------------------------------------------------
        if (config.analyzeTLS) {
            PEParser::TLSInfo tlsInfo;
            PEParser::PEError tlsErr;

            if (parser.ParseTLS(tlsInfo, &tlsErr)) {
                result.tlsCallbackCount    = tlsInfo.callbacks.size();
                result.tlsCallbackAddresses = tlsInfo.callbacks;
            }
        }

        // ----------------------------------------------------------------
        // PE Anomaly detection
        // ----------------------------------------------------------------
        if (config.detectAnomalies) {
            if (peInfo.timeDateStamp == 0) {
                result.anomalies.push_back(L"Zero compilation timestamp");
            }
            if (peInfo.sections.size() > 16) {
                result.anomalies.push_back(L"Unusually high number of sections: " +
                    std::to_wstring(peInfo.sections.size()));
            }
            if (result.writableExecutableSections > 0) {
                result.anomalies.push_back(L"Writable+Executable section(s) detected");
            }
            if (result.entryPointInWritableSection) {
                result.anomalies.push_back(L"Entry point resides in a writable section");
            }
            if (result.entryPointOutsideCode) {
                result.anomalies.push_back(L"Entry point is outside .text section");
            }
            if (result.isPacked) {
                result.anomalies.push_back(L"High entropy section detected (likely packed/encrypted): " +
                    result.highEntropySection);
            }
            if (result.tlsCallbackCount > 0) {
                result.anomalies.push_back(L"TLS callbacks present (" +
                    std::to_wstring(result.tlsCallbackCount) + L")");
            }
            if (peInfo.checksum == 0 && !peInfo.isDLL) {
                result.anomalies.push_back(L"PE checksum is zero");
            }
            for (const auto& sec : peInfo.sections) {
                const std::string_view sn(sec.name);
                if (sn == ".UPX0" || sn == ".UPX1" || sn == ".aspack" ||
                    sn == ".adata" || sn == ".nsp0" || sn == ".nsp1") {
                    result.anomalies.push_back(L"Known packer section name: " +
                        Utils::StringUtils::ToWide(sec.name));
                }
            }
        }

        // ----------------------------------------------------------------
        // Overall suspicion score
        // ----------------------------------------------------------------
        float score = 0.0f;

        // Import-based scoring
        if (result.antiVMImportCount >= config.minSuspiciousImports) {
            score += 20.0f + static_cast<float>(result.antiVMImportCount) * 2.0f;
        }

        // Section anomalies
        score += static_cast<float>(result.writableExecutableSections) * 10.0f;
        if (result.entryPointInWritableSection) score += 15.0f;
        if (result.entryPointOutsideCode)       score += 10.0f;
        if (result.isPacked)                    score += 20.0f;

        // TLS callbacks
        if (result.tlsCallbackCount > 0) {
            score += 10.0f + static_cast<float>(result.tlsCallbackCount) * 5.0f;
        }

        // Anomaly count bonus
        score += static_cast<float>(result.anomalies.size()) * 3.0f;

        result.overallSuspicionScore = std::min(score, 100.0f);

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"AnalyzePEFile failed for '%s': %hs",
                     filePath.c_str(), e.what());
        return false;
    }

    const auto endTime = std::chrono::high_resolution_clock::now();
    result.analysisTime = std::chrono::duration_cast<std::chrono::nanoseconds>(endTime - startTime);
    return true;
}

bool VMEvasionDetector::AnalyzeProcessExtended(
    Utils::ProcessUtils::ProcessId processId,
    ExtendedProcessAnalysis& result,
    const ExtendedAnalysisConfig& config
) {
    const auto startTime = std::chrono::high_resolution_clock::now();

    result = ExtendedProcessAnalysis{};
    result.processId = processId;

    try {
        // 1. Retrieve basic process info
        Utils::ProcessUtils::ProcessInfo procInfo;
        if (Utils::ProcessUtils::GetProcessInfo(processId, procInfo)) {
            result.processName    = procInfo.basic.name;
            result.executablePath = procInfo.basic.executablePath;
        }

        if (m_impl) {
            m_impl->m_statistics.totalProcessesAnalyzed.fetch_add(1, std::memory_order_relaxed);
        }

        // 2. PE analysis (file-level)
        if (config.enablePEAnalysis && !result.executablePath.empty()) {
            (void)AnalyzePEFile(result.executablePath, result.peAnalysis, config);
        }

        // 3. Code analysis (memory-level via PhantomDisassembler)
        if (config.enableDisassembly) {
            HANDLE rawHandle = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, processId);
            if (!rawHandle) {
                result.errorMessage = L"Access Denied: Cannot open process for extended scanning";
                // PE analysis may still have succeeded, continue with partial results
            } else {
                std::shared_ptr<void> hProcess(rawHandle, [](void* h) { CloseHandle(static_cast<HANDLE>(h)); });

                // Determine if target is 64-bit. If IsWow64Process fails we cannot
                // trust `isWow64`; default to host bitness (this binary is x64) and
                // log the failure so the operator can investigate token/permission
                // issues rather than silently mis-classifying scan candidates.
                BOOL isWow64 = FALSE;
                if (!IsWow64Process(static_cast<HANDLE>(hProcess.get()), &isWow64)) {
                    SS_LOG_WARN(L"AntiEvasion",
                        L"AnalyzeProcessForAntiVMBehavior: IsWow64Process failed for PID %lu (error %lu); "
                        L"defaulting target architecture to host (x64)",
                        processId, GetLastError());
                    isWow64 = FALSE;
                }
                const bool targetIs64Bit = !isWow64;

                SYSTEM_INFO sysInfo{};
                GetSystemInfo(&sysInfo);

                auto pAddr = static_cast<uint8_t*>(sysInfo.lpMinimumApplicationAddress);
                auto pMax  = static_cast<uint8_t*>(sysInfo.lpMaximumApplicationAddress);

                const size_t maxScanBytes   = config.maxMemoryToScan > 0 ? config.maxMemoryToScan
                                                                         : 128ULL * 1024 * 1024;
                const size_t maxRegions     = config.maxRegionsToAnalyze > 0 ? config.maxRegionsToAnalyze : 64;
                size_t totalScanned = 0;
                size_t regionsScanned = 0;

                MEMORY_BASIC_INFORMATION mbi{};

                while (pAddr < pMax && totalScanned < maxScanBytes && regionsScanned < maxRegions) {
                    // Check cancellation
                    if (config.cancelFlag && config.cancelFlag->load(std::memory_order_relaxed)) {
                        break;
                    }

                    if (VirtualQueryEx(static_cast<HANDLE>(hProcess.get()), pAddr, &mbi, sizeof(mbi)) == 0) {
                        pAddr += sysInfo.dwPageSize;
                        continue;
                    }

                    const bool isExecutable = (mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                        PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;

                    if (mbi.State == MEM_COMMIT && isExecutable && mbi.Type == MEM_IMAGE) {
                        constexpr size_t MAX_REGION_SCAN = 16ULL * 1024 * 1024;
                        const size_t regionScanSize = std::min<size_t>(mbi.RegionSize, MAX_REGION_SCAN);

                        std::vector<uint8_t> buffer(regionScanSize);
                        SIZE_T bytesRead = 0;

                        if (ReadProcessMemory(static_cast<HANDLE>(hProcess.get()),
                                              mbi.BaseAddress, buffer.data(), regionScanSize, &bytesRead) &&
                            bytesRead > 0) {

                            auto bufferSpan = std::span<const uint8_t>(buffer.data(), bytesRead);
                            const uint64_t regionBase = reinterpret_cast<uint64_t>(mbi.BaseAddress);

                            (void)AnalyzeCodeBuffer(bufferSpan, regionBase, targetIs64Bit,
                                              result.codeAnalysis, config);

                            totalScanned += bytesRead;
                            ++regionsScanned;
                        }
                    }

                    pAddr += mbi.RegionSize ? mbi.RegionSize : sysInfo.dwPageSize;
                }

                result.totalBytesScanned           = totalScanned;
                result.executableRegionsScanned    = regionsScanned;
            }
        }

        // 4. Combine scores
        const float codeWeight = 0.6f;
        const float peWeight   = 0.4f;

        result.combinedEvasionScore =
            (result.codeAnalysis.evasionScore * codeWeight) +
            (result.peAnalysis.overallSuspicionScore * peWeight);

        result.combinedEvasionScore = std::min(result.combinedEvasionScore, 100.0f);

        result.hasAntiVMBehavior =
            (result.combinedEvasionScore >= config.minEvasionScoreToReport);

        // Merge detected techniques from code analysis
        for (const auto& instr : result.codeAnalysis.antiVMInstructions) {
            if (instr.associatedTechnique != AntiVMTechnique::None) {
                result.detectedTechniques = result.detectedTechniques | instr.associatedTechnique;
            }
        }

        // Merge detected techniques from import analysis
        for (const auto& imp : result.peAnalysis.suspiciousImports) {
            if (imp.associatedTechnique != AntiVMTechnique::None) {
                result.detectedTechniques = result.detectedTechniques | imp.associatedTechnique;
            }
        }

        result.completed = true;

    } catch (const std::exception& e) {
        SS_LOG_ERROR(L"AntiEvasion", L"AnalyzeProcessExtended failed for PID %u: %hs",
                     processId, e.what());
        result.errorMessage = Utils::StringUtils::ToWide(e.what());
        return false;
    }

    const auto endTime = std::chrono::high_resolution_clock::now();
    result.totalAnalysisTime = std::chrono::duration_cast<std::chrono::nanoseconds>(endTime - startTime);
    return result.completed;
}

size_t VMEvasionDetector::AnalyzePEFilesBatch(
    std::span<const std::wstring> filePaths,
    std::unordered_map<std::wstring, PEAnalysisResult>& results,
    const ExtendedAnalysisConfig& config
) {
    size_t successCount = 0;

    for (const auto& filePath : filePaths) {
        // Check cancellation
        if (config.cancelFlag && config.cancelFlag->load(std::memory_order_relaxed)) {
            break;
        }

        PEAnalysisResult fileResult;
        if (AnalyzePEFile(filePath, fileResult, config)) {
            ++successCount;
        }
        results[filePath] = std::move(fileResult);
    }

    return successCount;
}

// ============================================================================
// Free Functions
// ============================================================================

bool IsVirtualMachine() {
    VMEvasionDetector detector;
    return detector.IsRunningInVM();
}

VMEvasionResult QuickVMDetection() {
    VMEvasionDetector detector(nullptr, VMDetectionConfig::CreateQuickScan());
    return detector.DetectEnvironment();
}

VMEvasionResult FullVMDetection() {
    VMEvasionDetector detector(nullptr, VMDetectionConfig::CreateDeepAnalysis());
    return detector.DetectEnvironment();
}

}  // namespace AntiEvasion
}  // namespace ShadowStrike
