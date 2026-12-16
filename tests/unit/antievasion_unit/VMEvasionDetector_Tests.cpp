/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 */

#include "pch.h"

#include <algorithm>
#include <gtest/gtest.h>

#include "AntiEvasion_TestUtils.hpp"
#include "../../../src/PhantomCore/AntiEvasion/VMEvasionDetector.hpp"

namespace ShadowStrike::AntiEvasion::Tests {

TEST(VMEvasionDetector_Helpers, StringHelpersReturnStableLabels) {
    EXPECT_EQ(L"VMware", VMEvasionDetector::VMTypeToString(VMType::VMware));
    EXPECT_EQ(L"Microsoft Hyper-V", VMEvasionDetector::VMTypeToString(VMType::HyperV));
    EXPECT_EQ(L"Unknown", VMEvasionDetector::VMTypeToString(VMType::Unknown));

    EXPECT_EQ(L"CPUID", VMEvasionDetector::CategoryToString(VMDetectionCategory::CPUID));
    EXPECT_EQ(L"Behavior Analysis", VMEvasionDetector::CategoryToString(VMDetectionCategory::BehaviorAnalysis));

    EXPECT_EQ(L"CPUID-based Detection", VMEvasionDetector::TechniqueToString(AntiVMTechnique::CPUIDHypervisorCheck));
    EXPECT_EQ(L"Registry-based Detection", VMEvasionDetector::TechniqueToString(AntiVMTechnique::RegistryKeyCheck));
    EXPECT_EQ(L"Definitive", VMEvasionDetector::ConfidenceLevelToString(VMConfidenceLevel::Definitive));
}

TEST(VMEvasionDetector_Classification, ImportClassificationMapsRepresentativeAPIs) {
    EXPECT_EQ(AntiVMTechnique::GetTickCountTiming,
        VMEvasionDetector::ClassifyImport("kernel32.dll", "GetTickCount64"));
    EXPECT_EQ(AntiVMTechnique::QPCTiming,
        VMEvasionDetector::ClassifyImport("kernel32", "QueryPerformanceCounter"));
    EXPECT_EQ(AntiVMTechnique::CPUIDHypervisorCheck,
        VMEvasionDetector::ClassifyImport("ntdll.dll", "__cpuidex"));
    EXPECT_EQ(AntiVMTechnique::RegistryKeyCheck,
        VMEvasionDetector::ClassifyImport("advapi32.dll", "RegOpenKeyExW"));
    EXPECT_EQ(AntiVMTechnique::WMIQuery,
        VMEvasionDetector::ClassifyImport("ole32.dll", "CoCreateInstance"));
    EXPECT_EQ(AntiVMTechnique::MACAddressCheck,
        VMEvasionDetector::ClassifyImport("iphlpapi.dll", "GetAdaptersAddresses"));
    EXPECT_EQ(AntiVMTechnique::None,
        VMEvasionDetector::ClassifyImport("kernel32.dll", "IsDebuggerPresent"));
    EXPECT_EQ(AntiVMTechnique::None,
        VMEvasionDetector::ClassifyImport("unknown.dll", "UnknownExport"));
}

TEST(VMEvasionDetector_Heuristics, InstructionScoringAndContextUtilitiesBehavePredictably) {
    EXPECT_FLOAT_EQ(30.0f, VMEvasionDetector::GetInstructionEvasionScore("cpuid"));
    EXPECT_FLOAT_EQ(40.0f, VMEvasionDetector::GetInstructionEvasionScore("RDTSC"));
    EXPECT_FLOAT_EQ(95.0f, VMEvasionDetector::GetInstructionEvasionScore("vmcall"));
    EXPECT_FLOAT_EQ(0.0f, VMEvasionDetector::GetInstructionEvasionScore("mov"));

    const VMDetectionConfig defaultConfig = VMDetectionConfig::CreateDefault();
    EXPECT_TRUE(defaultConfig.IsCategoryEnabled(VMDetectionCategory::CPUID));
    EXPECT_TRUE(defaultConfig.IsCategoryEnabled(VMDetectionCategory::Registry));

    const VMDetectionConfig quickScan = VMDetectionConfig::CreateQuickScan();
    EXPECT_TRUE(quickScan.IsCategoryEnabled(VMDetectionCategory::CPUID));
    EXPECT_TRUE(quickScan.IsCategoryEnabled(VMDetectionCategory::Registry));
    EXPECT_FALSE(quickScan.IsCategoryEnabled(VMDetectionCategory::WMI));
    EXPECT_FALSE(quickScan.enableWMIQueries);
    EXPECT_FALSE(quickScan.enableProcessEnumeration);

    const VMDetectionConfig deepAnalysis = VMDetectionConfig::CreateDeepAnalysis();
    EXPECT_TRUE(deepAnalysis.deepAnalysis);
    EXPECT_TRUE(deepAnalysis.enableTimingChecks);
    EXPECT_TRUE(deepAnalysis.enableMemoryScanning);
    EXPECT_FLOAT_EQ(10.0f, deepAnalysis.minimumConfidenceThreshold);

    VMKernelContext emptyContext;
    EXPECT_FALSE(emptyContext.hasKernelData());

    VMKernelContext populatedContext;
    populatedContext.imagePath = L"C:\\Windows\\System32\\vmtoolsd.exe";
    EXPECT_TRUE(populatedContext.hasKernelData());
}

TEST(VMEvasionDetector_Utilities, VendorMacAndStatisticsHelpersRecognizeKnownSignals) {
    EXPECT_EQ(VMType::VMware, VMEvasionDetector::ParseHypervisorVendor(VMConstants::VENDOR_VMWARE));
    EXPECT_EQ(VMType::HyperV, VMEvasionDetector::ParseHypervisorVendor(VMConstants::VENDOR_HYPERV));
    EXPECT_EQ(VMType::VirtualBox, VMEvasionDetector::ParseHypervisorVendor(VMConstants::VENDOR_VBOX));
    EXPECT_EQ(VMType::Unknown, VMEvasionDetector::ParseHypervisorVendor("NotAHypervisor"));

    EXPECT_EQ(VMType::VMware, VMEvasionDetector::CheckMACAddress(MakeMac({ 0x00, 0x05, 0x69, 0x12, 0x34, 0x56 })));
    EXPECT_EQ(VMType::VirtualBox, VMEvasionDetector::CheckMACAddress(MakeMac({ 0x08, 0x00, 0x27, 0x12, 0x34, 0x56 })));
    EXPECT_EQ(VMType::HyperV, VMEvasionDetector::CheckMACAddress(MakeMac({ 0x00, 0x15, 0x5D, 0x12, 0x34, 0x56 })));
    EXPECT_EQ(VMType::None, VMEvasionDetector::CheckMACAddress(MakeMac({ 0xDE, 0xAD, 0xBE, 0x12, 0x34, 0x56 })));

    VMDetectionStatistics stats;
    stats.totalDetections = 4;
    stats.totalDetectionTimeNs = 800;
    stats.cacheHits = 3;
    stats.cacheMisses = 1;
    stats.vmDetectedCount = 2;
    stats.categoryTriggerCounts[static_cast<size_t>(VMDetectionCategory::CPUID)] = 1;

    EXPECT_EQ(200u, stats.GetAverageDetectionTimeNs());
    EXPECT_DOUBLE_EQ(0.75, stats.GetCacheHitRate());

    stats.Reset();

    EXPECT_EQ(0u, stats.totalDetections.load());
    EXPECT_EQ(0u, stats.vmDetectedCount.load());
    EXPECT_EQ(0u, stats.cacheHits.load());
    EXPECT_EQ(0u, stats.cacheMisses.load());
    EXPECT_EQ(0u, stats.totalDetectionTimeNs.load());
    EXPECT_EQ(UINT64_MAX, stats.minDetectionTimeNs.load());
    EXPECT_EQ(0u, stats.maxDetectionTimeNs.load());
    EXPECT_DOUBLE_EQ(0.0, stats.GetCacheHitRate());
}

TEST(VMEvasionDetector_ResultHelpers, ArtifactFilteringSummaryAndClearResetEnterpriseContext) {
    VMEvasionResult result;
    result.isVM = true;
    result.detectedType = VMType::VMware;
    result.secondaryType = VMType::HyperV;
    result.confidenceScore = 87.5f;
    result.confidenceLevel = VMConfidenceLevel::VeryHigh;
    result.triggeredCategories = VMDetectionCategory::CPUID | VMDetectionCategory::Registry;
    result.artifacts = {
        VMArtifact{
            .category = VMDetectionCategory::CPUID,
            .associatedVMType = VMType::VMware,
            .confidence = 92.0f,
            .description = L"Hypervisor CPUID leaf present"
        },
        VMArtifact{
            .category = VMDetectionCategory::Registry,
            .associatedVMType = VMType::HyperV,
            .confidence = 75.0f,
            .description = L"Hyper-V registry artifact"
        }
    };
    result.categoryScores = {
        { VMDetectionCategory::CPUID, 60.0f },
        { VMDetectionCategory::Registry, 27.5f }
    };
    result.isLegitimateCloudEnvironment = true;
    result.isEnterpriseVirtualization = true;
    result.isSuspiciousEvasion = true;
    result.cloudProvider = L"Azure";
    result.cloudInstanceId = L"vm-123";
    result.cloudRegion = L"westeurope";
    result.completed = true;
    result.timedOut = true;
    result.errorMessage = L"stale";

    const std::wstring summary = result.GetSummary();
    EXPECT_NE(std::wstring::npos, summary.find(L"VM Detected: VMware"));
    EXPECT_NE(std::wstring::npos, summary.find(L"Nested: Microsoft Hyper-V"));
    EXPECT_NE(std::wstring::npos, summary.find(L"Artifacts: 2"));
    EXPECT_NE(std::wstring::npos, summary.find(L"Categories: 2"));
    EXPECT_NE(std::wstring::npos, summary.find(L"[TIMED OUT]"));

    const auto cpuidArtifacts = result.GetArtifactsByCategory(VMDetectionCategory::CPUID);
    ASSERT_EQ(1u, cpuidArtifacts.size());
    EXPECT_EQ(VMType::VMware, cpuidArtifacts.front().associatedVMType);

    const auto hyperVArtifacts = result.GetArtifactsByVMType(VMType::HyperV);
    ASSERT_EQ(1u, hyperVArtifacts.size());
    EXPECT_EQ(VMDetectionCategory::Registry, hyperVArtifacts.front().category);

    EXPECT_TRUE(result.HasCategory(VMDetectionCategory::CPUID));
    EXPECT_TRUE(result.HasCategory(VMDetectionCategory::Registry));
    EXPECT_FALSE(result.HasCategory(VMDetectionCategory::WMI));
    EXPECT_EQ(2u, result.GetCategoryCount());

    result.Clear();

    EXPECT_FALSE(result.isVM);
    EXPECT_EQ(VMType::None, result.detectedType);
    EXPECT_EQ(VMType::None, result.secondaryType);
    EXPECT_FLOAT_EQ(0.0f, result.confidenceScore);
    EXPECT_EQ(VMConfidenceLevel::None, result.confidenceLevel);
    EXPECT_EQ(VMDetectionCategory::None, result.triggeredCategories);
    EXPECT_TRUE(result.artifacts.empty());
    EXPECT_TRUE(result.categoryScores.empty());
    EXPECT_FALSE(result.isLegitimateCloudEnvironment);
    EXPECT_FALSE(result.isEnterpriseVirtualization);
    EXPECT_FALSE(result.isSuspiciousEvasion);
    EXPECT_TRUE(result.cloudProvider.empty());
    EXPECT_TRUE(result.cloudInstanceId.empty());
    EXPECT_TRUE(result.cloudRegion.empty());
    EXPECT_FALSE(result.completed);
    EXPECT_FALSE(result.timedOut);
    EXPECT_TRUE(result.errorMessage.empty());
}

TEST(VMEvasionDetector_ResultHelpers, ArtifactConfidenceLevelsUseDocumentedThresholds) {
    VMArtifact artifact;
    EXPECT_EQ(VMConfidenceLevel::None, artifact.GetConfidenceLevel());

    artifact.confidence = 10.0f;
    EXPECT_EQ(VMConfidenceLevel::VeryLow, artifact.GetConfidenceLevel());

    artifact.confidence = 20.0f;
    EXPECT_EQ(VMConfidenceLevel::Low, artifact.GetConfidenceLevel());

    artifact.confidence = 40.0f;
    EXPECT_EQ(VMConfidenceLevel::Medium, artifact.GetConfidenceLevel());

    artifact.confidence = 60.0f;
    EXPECT_EQ(VMConfidenceLevel::High, artifact.GetConfidenceLevel());

    artifact.confidence = 80.0f;
    EXPECT_EQ(VMConfidenceLevel::VeryHigh, artifact.GetConfidenceLevel());

    artifact.confidence = 95.0f;
    EXPECT_EQ(VMConfidenceLevel::Definitive, artifact.GetConfidenceLevel());
}

// ============================================================================
// MITRE ATT&CK attribution
//
// VMEvasionDetector was previously the only anti-evasion module shipping
// detections with no technique id at all, so anti-VM findings could not be
// correlated in a SOC or counted toward the product's ATT&CK coverage.
// ============================================================================

TEST(VMEvasionDetector_Mitre, EnvironmentProbingMapsToSystemChecks) {
    // T1497.001 System Checks: the sample inspects the environment for VM artifacts.
    EXPECT_STREQ("T1497.001", VMTechniqueToMitreId(AntiVMTechnique::CPUIDHypervisorCheck));
    EXPECT_STREQ("T1497.001", VMTechniqueToMitreId(AntiVMTechnique::RegistryKeyCheck));
    EXPECT_STREQ("T1497.001", VMTechniqueToMitreId(AntiVMTechnique::MACAddressCheck));
    EXPECT_STREQ("T1497.001", VMTechniqueToMitreId(AntiVMTechnique::SMBIOSCheck));
    EXPECT_STREQ("T1497.001", VMTechniqueToMitreId(AntiVMTechnique::VMwareBackdoor));
    EXPECT_STREQ("T1497.001", VMTechniqueToMitreId(AntiVMTechnique::RedPillTest));
}

TEST(VMEvasionDetector_Mitre, TimeMeasurementMapsToTimeBasedEvasion) {
    // T1497.003 is a DIFFERENT sub-technique, and keeping them apart is the point of
    // attribution: a SOC filtering for time-based evasion must not also match every
    // registry probe.
    EXPECT_STREQ("T1497.003", VMTechniqueToMitreId(AntiVMTechnique::RDTSCTiming));
    EXPECT_STREQ("T1497.003", VMTechniqueToMitreId(AntiVMTechnique::QPCTiming));
    EXPECT_STREQ("T1497.003", VMTechniqueToMitreId(AntiVMTechnique::GetTickCountTiming));
    EXPECT_STREQ("T1497.003", VMTechniqueToMitreId(AntiVMTechnique::InstructionTiming));
}

TEST(VMEvasionDetector_Mitre, NoTechniqueYieldsNoAttributionAndMultipleYieldsTheParent) {
    // An empty id for None matters: a detection carrying a fabricated id would look
    // attributed while pointing at behaviour that was never observed.
    EXPECT_STREQ("", VMTechniqueToMitreId(AntiVMTechnique::None));
    EXPECT_STREQ("T1497", VMTechniqueToMitreId(AntiVMTechnique::MultipleCategories));
}

TEST(VMEvasionDetector_Mitre, DetectionDerivesItsIdFromItsTechnique) {
    // Derived rather than stored, so a detection cannot carry an id that disagrees with
    // the technique it reports.
    DetectedAntiVMTechnique detection;
    EXPECT_STREQ("", detection.MitreId()) << "a default detection has no technique yet";

    detection.technique = AntiVMTechnique::RDTSCTiming;
    EXPECT_STREQ("T1497.003", detection.MitreId());

    detection.technique = AntiVMTechnique::NoPillTest;
    EXPECT_STREQ("T1497.001", detection.MitreId())
        << "changing the technique must change the id with it";
}

// ============================================================================
// Anti-VM code evidence (task 395)
//
// AnalyzeCodeBuffer used to convict on any decoded privileged mnemonic, on two CPUIDs
// within 50 instructions and on two RDTSCs within 200. Replayed over 1,882 benign
// executables those predicates convicted 877: the MSVC CRT's CPU feature detection
// (svchost.exe, dllhost.exe, SearchProtocolHost.exe in the VM run), data decoded as code
// (the product tray's switch-table entry 0x00006FE5 decodes as `in eax, 6Fh`) and
// OpenSSL's TSC entropy loop. A finding is now a technique the decoded code implements.
// These tests pin both directions: real techniques are still found, artefacts are not.
// ============================================================================

namespace {

CodeAnalysisResult AnalyzeCode(const std::vector<uint8_t>& code, bool is64Bit = true,
                               uint64_t va = 0x140001000ULL) {
    VMEvasionDetector detector;
    CodeAnalysisResult result;
    EXPECT_TRUE(detector.AnalyzeCodeBuffer(
        std::span<const uint8_t>(code.data(), code.size()), va, is64Bit, result));
    return result;
}

bool HasEvidence(const CodeAnalysisResult& result, AntiVMTechnique technique) {
    return std::any_of(result.antiVMInstructions.begin(), result.antiVMInstructions.end(),
                       [technique](const DisassembledInstruction& site) {
                           return site.associatedTechnique == technique;
                       });
}

} // namespace

TEST(VMEvasionDetector_EvasionGate, TechniquesConvictPresenceAndSupportingTimingDoNot) {
    using CAR = CodeAnalysisResult;

    CAR backdoor;
    backdoor.hasVmwareBackdoor = true;
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(backdoor));

    CAR leaf;
    leaf.hasHypervisorCpuidLeaf = true;
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(leaf));

    CAR timing;
    timing.hasVmExitTiming = true;
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(timing));

    CAR probe;
    probe.hasDescriptorTableProbe = true;
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(probe));

    // A plain TSC pair is what benign timing and entropy code does; it is scored, never
    // convicting on its own.
    CAR tscPair;
    tscPair.hasTscDeltaProbe = true;
    tscPair.rdtscCount = 2;
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(tscPair));

    // Decoded counts are not findings: they include CRT feature detection and decoded data.
    CAR counts;
    counts.cpuidCount = 3;
    counts.rdtscCount = 9;
    counts.timingInstructionCount = 9;
    counts.ioPortAccessCount = 4;
    counts.sldtCount = 2;
    counts.systemInstructionsWithoutTechnique = 6;
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(counts));

    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(CAR{}));
}

TEST(VMEvasionDetector_CodeDecode, IncidentalRedPillBytesInsideOperandsAreNotDetected) {
    // The bytes 0F 00 00 - the old heuristic's "SLDT" signature - appear here three times,
    // but only ever inside the 32-bit immediate of `mov eax, 0xF00` (B8 00 0F 00 00), never
    // at an instruction boundary. The decoder steps over the whole MOV and never decodes
    // at the 0F, so no SLDT is seen.
    const std::vector<uint8_t> benign = {
        0xB8, 0x00, 0x0F, 0x00, 0x00,   // mov eax, 0xF00   (immediate contains 0F 00 00)
        0xB8, 0x00, 0x0F, 0x00, 0x00,   // mov eax, 0xF00
        0xB8, 0x00, 0x0F, 0x00, 0x00,   // mov eax, 0xF00
        0x90,                           // nop
        0xC3                            // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(benign);

    EXPECT_EQ(0u, result.sldtCount);
    EXPECT_EQ(0u, result.sidtCount);
    EXPECT_TRUE(result.antiVMInstructions.empty());
    EXPECT_FLOAT_EQ(0.0f, result.evasionScore);
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

TEST(VMEvasionDetector_CodeDecode, CrtCpuFeatureDetectionIsNotEvasion) {
    // The shape of MSVC's __isa_available_init, measured in svchost.exe at +0x5897,
    // +0x58BE and +0x594E: CPUID leaf 0, leaf 1 (EAX built as r11 + 1) and leaf 7 within
    // 45 instructions. The old "two CPUIDs within 50" rule convicted every MSVC image on it.
    const std::vector<uint8_t> crt = {
        0x48, 0x89, 0x5C, 0x24, 0x10,               // mov [rsp+10h], rbx
        0x57,                                       // push rdi
        0x48, 0x83, 0xEC, 0x10,                     // sub rsp, 10h
        0x33, 0xC0,                                 // xor eax, eax
        0x33, 0xC9,                                 // xor ecx, ecx
        0x0F, 0xA2,                                 // cpuid                (leaf 0)
        0x44, 0x8B, 0xC1,                           // mov r8d, ecx
        0x45, 0x33, 0xDB,                           // xor r11d, r11d
        0x44, 0x8B, 0xD2,                           // mov r10d, edx
        0x41, 0x81, 0xF0, 0x6E, 0x74, 0x65, 0x6C,   // xor r8d, 'ntel'
        0x41, 0x81, 0xF2, 0x69, 0x6E, 0x65, 0x49,   // xor r10d, 'ineI'
        0x44, 0x8B, 0xCB,                           // mov r9d, ebx
        0x8B, 0xF0,                                 // mov esi, eax
        0x33, 0xC9,                                 // xor ecx, ecx
        0x41, 0x8D, 0x43, 0x01,                     // lea eax, [r11+1]
        0x45, 0x0B, 0xD0,                           // or r10d, r8d
        0x0F, 0xA2,                                 // cpuid                (leaf 1)
        0x41, 0x81, 0xF1, 0x47, 0x65, 0x6E, 0x75,   // xor r9d, 'Genu'
        0x89, 0x04, 0x24,                           // mov [rsp], eax
        0x45, 0x0B, 0xD1,                           // or r10d, r9d
        0x89, 0x5C, 0x24, 0x04,                     // mov [rsp+4], ebx
        0x8B, 0xF9,                                 // mov edi, ecx
        0x89, 0x4C, 0x24, 0x08,                     // mov [rsp+8], ecx
        0x89, 0x54, 0x24, 0x0C,                     // mov [rsp+0Ch], edx
        0xB8, 0x07, 0x00, 0x00, 0x00,               // mov eax, 7
        0x33, 0xC9,                                 // xor ecx, ecx
        0x0F, 0xA2,                                 // cpuid                (leaf 7)
        0x89, 0x04, 0x24,                           // mov [rsp], eax
        0x48, 0x83, 0xC4, 0x10,                     // add rsp, 10h
        0x5F,                                       // pop rdi
        0xC3                                        // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(crt);

    EXPECT_EQ(3u, result.cpuidCount);
    EXPECT_FALSE(result.hasHypervisorCpuidLeaf);
    EXPECT_TRUE(result.antiVMInstructions.empty());
    EXPECT_FLOAT_EQ(0.0f, result.evasionScore);
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

TEST(VMEvasionDetector_CodeDecode, LoneCpuidDecodesButIsNotEvasion) {
    const std::vector<uint8_t> single = {
        0x0F, 0xA2,   // cpuid (leaf unknown)
        0x90,         // nop
        0xC3          // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(single);

    EXPECT_EQ(1u, result.cpuidCount);
    EXPECT_TRUE(result.antiVMInstructions.empty());
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

TEST(VMEvasionDetector_CodeDecode, HypervisorCpuidLeafIsDetected) {
    const std::vector<uint8_t> probe = {
        0x53,                           // push rbx
        0xB8, 0x00, 0x00, 0x00, 0x40,   // mov eax, 40000000h
        0x31, 0xC9,                     // xor ecx, ecx
        0x0F, 0xA2,                     // cpuid
        0x89, 0x1F,                     // mov [rdi], ebx   (vendor signature)
        0x5B,                           // pop rbx
        0xC3                            // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(probe);

    EXPECT_TRUE(result.hasHypervisorCpuidLeaf);
    EXPECT_TRUE(HasEvidence(result, AntiVMTechnique::CPUIDVendorString));
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(result));
    EXPECT_NEAR(80.0f, result.evasionScore, 0.01f);
}

TEST(VMEvasionDetector_CodeDecode, HypervisorLeafIsTrackedThroughRegisterArithmetic) {
    // The leaf reaches EAX through a zeroed R11 and an LEA, the way the CRT builds leaf 1.
    const std::vector<uint8_t> probe = {
        0x45, 0x31, 0xDB,                               // xor r11d, r11d
        0x41, 0x8D, 0x83, 0x01, 0x00, 0x00, 0x40,       // lea eax, [r11+40000001h]
        0x0F, 0xA2,                                     // cpuid
        0xC3                                            // ret
    };
    EXPECT_TRUE(AnalyzeCode(probe).hasHypervisorCpuidLeaf);
}

TEST(VMEvasionDetector_CodeDecode, ConstantsDoNotSurviveACall) {
    // After a call EAX and EDX hold whatever the callee left; a leaf or a port loaded
    // before it says nothing about the instruction after it.
    const std::vector<uint8_t> leafThenCall = {
        0xB8, 0x00, 0x00, 0x00, 0x40,   // mov eax, 40000000h
        0xE8, 0x00, 0x00, 0x00, 0x00,   // call $+5
        0x0F, 0xA2,                     // cpuid
        0xC3                            // ret
    };
    EXPECT_FALSE(AnalyzeCode(leafThenCall).hasHypervisorCpuidLeaf);

    const std::vector<uint8_t> portThenCall = {
        0xBA, 0x58, 0x56, 0x00, 0x00,   // mov edx, 5658h
        0xE8, 0x00, 0x00, 0x00, 0x00,   // call $+5
        0xED,                           // in eax, dx
        0xC3                            // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(portThenCall);
    EXPECT_FALSE(result.hasVmwareBackdoor);
    EXPECT_EQ(1u, result.systemInstructionsWithoutTechnique);
}

TEST(VMEvasionDetector_CodeDecode, VmwareBackdoorIsDetected) {
    const std::vector<uint8_t> backdoor = {
        0x53,                                   // push rbx
        0xB8, 0x68, 0x58, 0x4D, 0x56,           // mov eax, 'VMXh'
        0xBB, 0x00, 0x00, 0x00, 0x00,           // mov ebx, 0
        0xB9, 0x0A, 0x00, 0x00, 0x00,           // mov ecx, 0Ah   (GETVERSION)
        0xBA, 0x58, 0x56, 0x00, 0x00,           // mov edx, 'VX'
        0xED,                                   // in eax, dx
        0x81, 0xFB, 0x68, 0x58, 0x4D, 0x56,     // cmp ebx, 'VMXh'
        0x0F, 0x94, 0xC0,                       // sete al
        0x5B,                                   // pop rbx
        0xC3                                    // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(backdoor);

    EXPECT_TRUE(result.hasVmwareBackdoor);
    ASSERT_EQ(1u, result.antiVMInstructions.size());
    EXPECT_EQ(AntiVMTechnique::VMwareBackdoor, result.antiVMInstructions[0].associatedTechnique);
    EXPECT_EQ("in", result.antiVMInstructions[0].mnemonic);
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(result));
    EXPECT_NEAR(95.0f, result.evasionScore, 0.01f);
}

TEST(VMEvasionDetector_CodeDecode, VmwareBackdoorPortIsTrackedThroughPartialRegisters) {
    const std::vector<uint8_t> backdoor = {
        0x31, 0xD2,   // xor edx, edx
        0xB6, 0x56,   // mov dh, 56h
        0xB2, 0x58,   // mov dl, 58h
        0xED,         // in eax, dx   (DX = 5658h)
        0xC3          // ret
    };
    EXPECT_TRUE(AnalyzeCode(backdoor).hasVmwareBackdoor);
}

TEST(VMEvasionDetector_CodeDecode, VmwareBackdoorIsDetectedByItsResponseCheck) {
    // Magic and port come from memory, so neither is a tracked constant at the IN; the
    // protocol is still visible in the EBX response check right after it.
    const std::vector<uint8_t> backdoor = {
        0x8B, 0x05, 0x00, 0x10, 0x00, 0x00,     // mov eax, [rip+1000h]
        0x8B, 0x15, 0x00, 0x10, 0x00, 0x00,     // mov edx, [rip+1000h]
        0xED,                                   // in eax, dx
        0x81, 0xFB, 0x68, 0x58, 0x4D, 0x56,     // cmp ebx, 'VMXh'
        0x0F, 0x94, 0xC0,                       // sete al
        0xC3                                    // ret
    };
    EXPECT_TRUE(AnalyzeCode(backdoor).hasVmwareBackdoor);
}

TEST(VMEvasionDetector_CodeDecode, PortIoWithoutTheBackdoorProtocolIsNotAFinding) {
    // User-mode port I/O on any other port faults; with no magic and no VMware port in
    // sight there is no hypervisor interface being probed.
    const std::vector<uint8_t> bare = {
        0x8B, 0x05, 0x00, 0x10, 0x00, 0x00,     // mov eax, [rip+1000h]
        0x8B, 0x15, 0x00, 0x10, 0x00, 0x00,     // mov edx, [rip+1000h]
        0xED,                                   // in eax, dx
        0x85, 0xC0,                             // test eax, eax
        0xC3                                    // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(bare);

    EXPECT_EQ(1u, result.ioPortAccessCount);
    EXPECT_EQ(1u, result.systemInstructionsWithoutTechnique);
    EXPECT_TRUE(result.antiVMInstructions.empty());
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

TEST(VMEvasionDetector_CodeDecode, DataMarkersVetoTheBackdoorResponsePath) {
    // The magic is in view, but the IN sits between zero words - decoded data - and the
    // zero word also wipes the tracked EAX, so nothing is attributed.
    const std::vector<uint8_t> data = {
        0xB8, 0x68, 0x58, 0x4D, 0x56,   // mov eax, 'VMXh'
        0x00, 0x00,                     // add [rax], al   (a zero word)
        0xED,                           // in eax, dx
        0x00, 0x00,                     // add [rax], al
        0xC3                            // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(data);

    EXPECT_FALSE(result.hasVmwareBackdoor);
    EXPECT_EQ(1u, result.systemInstructionsWithoutTechnique);
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

TEST(VMEvasionDetector_CodeDecode, TraySwitchTableIsNotAnInstructionStream) {
    // The bytes at ShadowStrikePhantomTray.exe RVA 0x72E8: a jump, alignment, then an MSVC
    // switch table of RVAs and its byte index table. Entry 0x00006FE5 at RVA 0x7310 decodes
    // as `in eax, 6Fh`, which the VM run logged as a CRITICAL VM-evasion technique.
    const std::vector<uint8_t> tray = {
        0xE9, 0x92, 0xFA, 0xFF, 0xFF,                       // jmp back into the function
        0x0F, 0x1F, 0x00,                                   // nop dword ptr [rax]
        0x4C, 0x6E, 0x00, 0x00, 0x67, 0x6E, 0x00, 0x00,     // 0x6E4C, 0x6E67
        0x78, 0x6E, 0x00, 0x00, 0x96, 0x6E, 0x00, 0x00,     // 0x6E78, 0x6E96
        0xA1, 0x6F, 0x00, 0x00, 0xB2, 0x6F, 0x00, 0x00,     // 0x6FA1, 0x6FB2
        0xC3, 0x6F, 0x00, 0x00, 0xD4, 0x6F, 0x00, 0x00,     // 0x6FC3, 0x6FD4
        0xE5, 0x6F, 0x00, 0x00, 0x64, 0x71, 0x00, 0x00,     // 0x6FE5, 0x7164
        0x5F, 0x6D, 0x00, 0x00,                             // 0x6D5F
        0x00, 0x01, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A,     // byte index table
        0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x02, 0x03
    };
    const CodeAnalysisResult result = AnalyzeCode(tray, true, 0x1400072E8ULL);

    EXPECT_TRUE(result.antiVMInstructions.empty());
    EXPECT_FLOAT_EQ(0.0f, result.evasionScore);
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

TEST(VMEvasionDetector_CodeDecode, VmExitTimingIsDetected) {
    const std::vector<uint8_t> timing = {
        0x0F, 0x31,           // rdtsc
        0x41, 0x89, 0xC0,     // mov r8d, eax
        0x31, 0xC0,           // xor eax, eax
        0x0F, 0xA2,           // cpuid          (forces a VM exit)
        0x0F, 0x31,           // rdtsc
        0x44, 0x29, 0xC0,     // sub eax, r8d
        0xC3                  // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(timing);

    EXPECT_TRUE(result.hasVmExitTiming);
    EXPECT_FALSE(result.hasHypervisorCpuidLeaf);
    EXPECT_TRUE(HasEvidence(result, AntiVMTechnique::InstructionTiming));
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(result));
    EXPECT_NEAR(85.0f, result.evasionScore, 0.01f);
}

TEST(VMEvasionDetector_CodeDecode, PlainTscPairIsSupportingOnly) {
    const std::vector<uint8_t> pair = {
        0x0F, 0x31,                 // rdtsc
        0x48, 0xC1, 0xE2, 0x20,     // shl rdx, 20h
        0x48, 0x09, 0xD0,           // or rax, rdx
        0x49, 0x89, 0xC0,           // mov r8, rax
        0x0F, 0x31,                 // rdtsc
        0xC3                        // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(pair);

    EXPECT_TRUE(result.hasTscDeltaProbe);
    EXPECT_TRUE(HasEvidence(result, AntiVMTechnique::RDTSCTiming));
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
    EXPECT_NEAR(40.0f, result.evasionScore, 0.01f);
}

TEST(VMEvasionDetector_CodeDecode, TscReadsAroundACallAreNotAProbe) {
    const std::vector<uint8_t> timedCall = {
        0x0F, 0x31,                     // rdtsc
        0x49, 0x89, 0xC0,               // mov r8, rax
        0xE8, 0x00, 0x00, 0x00, 0x00,   // call $+5   (the work being timed)
        0x0F, 0x31,                     // rdtsc
        0xC3                            // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(timedCall);

    EXPECT_EQ(2u, result.rdtscCount);
    EXPECT_FALSE(result.hasTscDeltaProbe);
    EXPECT_FLOAT_EQ(0.0f, result.evasionScore);
}

TEST(VMEvasionDetector_CodeDecode, RedPillWithItsResultReadBackIsDetected) {
    const std::vector<uint8_t> redPill = {
        0x48, 0x83, 0xEC, 0x18,         // sub rsp, 18h
        0x0F, 0x01, 0x0C, 0x24,         // sidt [rsp]
        0x48, 0x8B, 0x44, 0x24, 0x02,   // mov rax, [rsp+2]   (the IDT base)
        0x48, 0x83, 0xC4, 0x18,         // add rsp, 18h
        0xC3                            // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(redPill);

    EXPECT_TRUE(result.hasDescriptorTableProbe);
    EXPECT_TRUE(HasEvidence(result, AntiVMTechnique::RedPillTest));
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(result));
    EXPECT_NEAR(85.0f, result.evasionScore, 0.01f);
}

TEST(VMEvasionDetector_CodeDecode, StackSlotIsFollowedAcrossAPush) {
    // After the push the IDTR stored at [rsp] is at [rsp+8]; its base is read at +0Ah.
    const std::vector<uint8_t> redPill = {
        0x48, 0x83, 0xEC, 0x18,         // sub rsp, 18h
        0x0F, 0x01, 0x0C, 0x24,         // sidt [rsp]
        0x53,                           // push rbx
        0x48, 0x8B, 0x44, 0x24, 0x0A,   // mov rax, [rsp+0Ah]
        0x5B,                           // pop rbx
        0x48, 0x83, 0xC4, 0x18,         // add rsp, 18h
        0xC3                            // ret
    };
    EXPECT_TRUE(AnalyzeCode(redPill).hasDescriptorTableProbe);
}

TEST(VMEvasionDetector_CodeDecode, NoPillRegisterFormWithATestIsDetected) {
    const std::vector<uint8_t> noPill = {
        0x0F, 0x00, 0xC0,   // sldt eax
        0x85, 0xC0,         // test eax, eax
        0x0F, 0x95, 0xC0,   // setne al
        0xC3                // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(noPill);

    EXPECT_TRUE(result.hasDescriptorTableProbe);
    EXPECT_TRUE(HasEvidence(result, AntiVMTechnique::LDTCheck));
    EXPECT_NEAR(75.0f, result.evasionScore, 0.01f);
}

TEST(VMEvasionDetector_CodeDecode, RedPillAgainstAGlobalIsDetectedIn32BitCode) {
    const std::vector<uint8_t> redPill = {
        0x0F, 0x01, 0x0D, 0x00, 0x30, 0x40, 0x00,   // sidt fword ptr [00403000h]
        0x8B, 0x05, 0x02, 0x30, 0x40, 0x00,         // mov eax, [00403002h]   (the base)
        0xC1, 0xE8, 0x18,                           // shr eax, 18h
        0x3D, 0xD0, 0x00, 0x00, 0x00,               // cmp eax, 0D0h
        0x0F, 0x97, 0xC0,                           // seta al
        0xC3                                        // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(redPill, false, 0x401000ULL);

    EXPECT_TRUE(result.hasDescriptorTableProbe);
    EXPECT_TRUE(HasEvidence(result, AntiVMTechnique::RedPillTest));
}

TEST(VMEvasionDetector_CodeDecode, DescriptorReadsNobodyInspectsAreNotProbes) {
    // An SLDT whose result is never read, and one stored through an arbitrary pointer -
    // the shape decoded data takes - evidence nothing.
    const std::vector<uint8_t> unread = {
        0x0F, 0x00, 0x44, 0x24, 0x08,   // sldt word ptr [rsp+8]
        0xC3                            // ret
    };
    const CodeAnalysisResult unreadResult = AnalyzeCode(unread);
    EXPECT_EQ(1u, unreadResult.sldtCount);
    EXPECT_FALSE(unreadResult.hasDescriptorTableProbe);
    EXPECT_EQ(1u, unreadResult.systemInstructionsWithoutTechnique);

    const std::vector<uint8_t> throughPointer = {
        0x0F, 0x00, 0x00,   // sldt word ptr [rax]
        0x8B, 0x08,         // mov ecx, [rax]   (read back through the same pointer)
        0xC3                // ret
    };
    const CodeAnalysisResult pointerResult = AnalyzeCode(throughPointer);
    EXPECT_FALSE(pointerResult.hasDescriptorTableProbe);
    EXPECT_EQ(1u, pointerResult.systemInstructionsWithoutTechnique);
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(pointerResult));
}

TEST(VMEvasionDetector_CodeDecode, EightBitPortIoMarksDecodedData) {
    // An IN on an 8-bit port faults at CPL 3 and reaches no hypervisor; next to it, a
    // well-formed Red Pill is the decode of data, not code.
    const std::vector<uint8_t> data = {
        0xE4, 0x70,                     // in al, 70h
        0x48, 0x83, 0xEC, 0x18,         // sub rsp, 18h
        0x0F, 0x01, 0x0C, 0x24,         // sidt [rsp]
        0x48, 0x8B, 0x44, 0x24, 0x02,   // mov rax, [rsp+2]
        0x48, 0x83, 0xC4, 0x18,         // add rsp, 18h
        0xC3                            // ret
    };
    const CodeAnalysisResult result = AnalyzeCode(data);

    EXPECT_EQ(1u, result.ioPortAccessCount);
    EXPECT_FALSE(result.hasDescriptorTableProbe);
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

TEST(VMEvasionDetector_CodeDecode, ScoreGradesTechniqueClassesNotRepetitions) {
    const std::vector<uint8_t> redPill = {
        0x48, 0x83, 0xEC, 0x18,         // sub rsp, 18h
        0x0F, 0x01, 0x0C, 0x24,         // sidt [rsp]
        0x48, 0x8B, 0x44, 0x24, 0x02,   // mov rax, [rsp+2]
        0x48, 0x83, 0xC4, 0x18,         // add rsp, 18h
    };
    const std::vector<uint8_t> leaf = {
        0xB8, 0x00, 0x00, 0x00, 0x40,   // mov eax, 40000000h
        0x0F, 0xA2,                     // cpuid
    };
    std::vector<uint8_t> twice = redPill;
    twice.insert(twice.end(), redPill.begin(), redPill.end());
    twice.push_back(0xC3);
    EXPECT_NEAR(85.0f, AnalyzeCode(twice).evasionScore, 0.01f)
        << "a repeated technique is the same evidence, not stronger evidence";

    std::vector<uint8_t> both = redPill;
    both.insert(both.end(), leaf.begin(), leaf.end());
    both.push_back(0xC3);
    // Noisy-OR of two independent classes: 1 - (1 - 0.85)(1 - 0.80) = 0.97.
    EXPECT_NEAR(97.0f, AnalyzeCode(both).evasionScore, 0.01f);
}

} // namespace ShadowStrike::AntiEvasion::Tests
