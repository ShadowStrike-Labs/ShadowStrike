/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 */

#include "pch.h"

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
// Anti-VM evasion gate and instruction decoding
//
// AnalyzeProcessAntiVMBehavior used to slide a 3-byte comparison over process
// memory (0F 01 0D = SIDT, 0F 00 00 = SLDT, 0F A2 = CPUID) and hardcode
// evasionScore = 100 on any hit. Those byte sequences occur constantly INSIDE
// other instructions, so code-heavy processes were convicted - measured,
// ngen.exe scored 100 with 400 "techniques" and cmd.exe 100 with 381, and
// RealTimeProtection returns Block on that. The fix routes the scan through the
// real disassembler (AnalyzeCodeBuffer) and makes the verdict a semantic
// predicate (IsAntiVMEvasion) over a graded score. These tests pin both halves.
// ============================================================================

TEST(VMEvasionDetector_EvasionGate, PrivilegedOrPatternFlags_FrequencyAloneDoesNot) {
    using CAR = CodeAnalysisResult;

    // A genuine ring-0 / descriptor instruction (SIDT/SGDT/SLDT/STR/IN/OUT/VMx/MSR) is
    // anomalous in user-mode code; any one of them flags.
    CAR privileged;
    privileged.sldtCount = 1;
    privileged.hasPrivilegedInstructions = true;
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(privileged));

    // A CPUID timing loop flags on the pattern.
    CAR cpuidLoop;
    cpuidLoop.cpuidCount = 2;
    cpuidLoop.hasCpuidLoop = true;
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(cpuidLoop));

    // An RDTSC sandwich flags on the pattern.
    CAR rdtscSandwich;
    rdtscSandwich.rdtscCount = 2;
    rdtscSandwich.hasRdtscSandwich = true;
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(rdtscSandwich));

    // A single CPUID (CRT ISA detection) is NOT evasion by itself.
    CAR loneCpuid;
    loneCpuid.cpuidCount = 1;
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(loneCpuid));

    // Many RDTSC with no sandwich pattern (profilers, high-resolution timers) is NOT
    // evasion - this is the frequency case the old heuristic convicted on.
    CAR manyRdtsc;
    manyRdtsc.rdtscCount = 9;
    manyRdtsc.timingInstructionCount = 9;
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(manyRdtsc));

    // Nothing decoded → not evasion.
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(CAR{}));
}

TEST(VMEvasionDetector_CodeDecode, IncidentalRedPillBytesInsideOperandsAreNotDetected) {
    // The bytes 0F 00 00 - the old heuristic's "SLDT" signature - appear here three times,
    // but only ever inside the 32-bit immediate of `mov eax, 0xF00` (B8 00 0F 00 00), never
    // at an instruction boundary. The byte scanner matched each and convicted; the decoder
    // steps over the whole MOV and never decodes at the 0F, so no SLDT is seen. This is the
    // exact false positive the fix removes.
    const std::vector<uint8_t> benign = {
        0xB8, 0x00, 0x0F, 0x00, 0x00,   // mov eax, 0xF00   (immediate contains 0F 00 00)
        0xB8, 0x00, 0x0F, 0x00, 0x00,   // mov eax, 0xF00
        0xB8, 0x00, 0x0F, 0x00, 0x00,   // mov eax, 0xF00
        0x90,                           // nop
        0xC3                            // ret
    };

    VMEvasionDetector detector;
    CodeAnalysisResult result;
    ASSERT_TRUE(detector.AnalyzeCodeBuffer(
        std::span<const uint8_t>(benign.data(), benign.size()), 0x140001000ULL, true, result));

    EXPECT_EQ(0u, result.sldtCount);
    EXPECT_EQ(0u, result.sidtCount);
    EXPECT_FALSE(result.hasPrivilegedInstructions);
    EXPECT_FALSE(result.hasCpuidLoop);
    EXPECT_FALSE(result.hasRdtscSandwich);
    EXPECT_FLOAT_EQ(0.0f, result.evasionScore);
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

TEST(VMEvasionDetector_CodeDecode, RealSldtAtInstructionBoundaryIsDetected) {
    // 0F 00 00 decoded at a boundary IS `sldt word ptr [rax]` - a real red-pill descriptor
    // read. Detection of what the old scanner caught is preserved, and now graded.
    const std::vector<uint8_t> sldt = { 0x0F, 0x00, 0x00, 0xC3 }; // sldt [rax]; ret
    VMEvasionDetector detector;
    CodeAnalysisResult result;
    ASSERT_TRUE(detector.AnalyzeCodeBuffer(
        std::span<const uint8_t>(sldt.data(), sldt.size()), 0x140001000ULL, true, result));

    EXPECT_GE(result.sldtCount, 1u);
    EXPECT_TRUE(result.hasPrivilegedInstructions);
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(result));
    EXPECT_GE(result.evasionScore, 75.0f);
}

TEST(VMEvasionDetector_CodeDecode, CpuidTimingLoopIsDetectedAndScoresCritical) {
    // Two CPUIDs a few instructions apart - the hypervisor-bit / timing probe the old
    // scanner's "CPUID loop" pattern looked for. Now graded, and high enough to cross the
    // RealTimeProtection CRITICAL threshold (>= 80).
    const std::vector<uint8_t> loop = {
        0x0F, 0xA2,   // cpuid
        0x90,         // nop
        0x0F, 0xA2,   // cpuid
        0xC3          // ret
    };
    VMEvasionDetector detector;
    CodeAnalysisResult result;
    ASSERT_TRUE(detector.AnalyzeCodeBuffer(
        std::span<const uint8_t>(loop.data(), loop.size()), 0x140001000ULL, true, result));

    EXPECT_EQ(2u, result.cpuidCount);
    EXPECT_TRUE(result.hasCpuidLoop);
    EXPECT_TRUE(VMEvasionDetector::IsAntiVMEvasion(result));
    EXPECT_GE(result.evasionScore, 80.0f);
}

TEST(VMEvasionDetector_CodeDecode, LoneCpuidDecodesButIsNotEvasion) {
    // A single CPUID is CRT/feature-detection boilerplate. It is counted but sets neither
    // the loop nor the privileged signal, so it does not read as evasion - the property
    // that stops code-heavy benign processes from being convicted.
    const std::vector<uint8_t> single = {
        0x0F, 0xA2,   // cpuid
        0x90,         // nop
        0xC3          // ret
    };
    VMEvasionDetector detector;
    CodeAnalysisResult result;
    ASSERT_TRUE(detector.AnalyzeCodeBuffer(
        std::span<const uint8_t>(single.data(), single.size()), 0x140001000ULL, true, result));

    EXPECT_EQ(1u, result.cpuidCount);
    EXPECT_FALSE(result.hasCpuidLoop);
    EXPECT_FALSE(result.hasPrivilegedInstructions);
    EXPECT_FALSE(VMEvasionDetector::IsAntiVMEvasion(result));
}

} // namespace ShadowStrike::AntiEvasion::Tests
