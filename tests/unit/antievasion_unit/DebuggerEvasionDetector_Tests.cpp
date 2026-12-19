/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 */

#include "pch.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <vector>

#include "../../../src/PhantomCore/AntiEvasion/DebuggerEvasionDetector.hpp"

namespace ShadowStrike::AntiEvasion::Tests {

TEST(DebuggerEvasionDetector_Helpers, TechniqueMetadataMappingsRemainStable) {
    EXPECT_STREQ("T1622", EvasionTechniqueToMitreId(EvasionTechnique::PEB_BeingDebugged));
    EXPECT_STREQ("T1497.003", EvasionTechniqueToMitreId(EvasionTechnique::TIMING_RDTSC));
    EXPECT_STREQ("T1106", EvasionTechniqueToMitreId(EvasionTechnique::API_NtSetInformationThread_HideFromDebugger));

    EXPECT_EQ(EvasionCategory::PEBBased, GetTechniqueCategory(EvasionTechnique::PEB_BeingDebugged));
    EXPECT_EQ(EvasionCategory::TimingBased, GetTechniqueCategory(EvasionTechnique::TIMING_RDTSC));
    EXPECT_EQ(EvasionCategory::APIBased, GetTechniqueCategory(EvasionTechnique::API_NtSetInformationThread_HideFromDebugger));

    EXPECT_EQ(EvasionSeverity::Medium, GetDefaultTechniqueSeverity(EvasionTechnique::PEB_BeingDebugged));
    EXPECT_EQ(EvasionSeverity::High, GetDefaultTechniqueSeverity(EvasionTechnique::TIMING_RDTSC));
    EXPECT_EQ(EvasionSeverity::Critical, GetDefaultTechniqueSeverity(EvasionTechnique::API_NtSetInformationThread_HideFromDebugger));
}

TEST(DebuggerEvasionDetector_Helpers, TechniqueStringTranslationReturnsStableLabels) {
    EXPECT_STREQ(L"PEB.BeingDebugged", EvasionTechniqueToString(EvasionTechnique::PEB_BeingDebugged));
    EXPECT_STREQ(L"RDTSC Timing Check", EvasionTechniqueToString(EvasionTechnique::TIMING_RDTSC));
    EXPECT_STREQ(L"NtSetInformationThread(HideFromDebugger)",
        EvasionTechniqueToString(EvasionTechnique::API_NtSetInformationThread_HideFromDebugger));
    EXPECT_STREQ(L"Unknown Technique", EvasionTechniqueToString(static_cast<EvasionTechnique>(0xFFFF)));
}

TEST(DebuggerEvasionDetector_Builder, DetectionPatternBuilderPopulatesDerivedFieldsAndPayload) {
    const std::array<uint8_t, 3> rawData{ 0x90, 0xCC, 0xC3 };

    DetectedTechnique detection = DetectionPatternBuilder{}
        .Technique(EvasionTechnique::THREAD_TLSCallback)
        .Confidence(0.94)
        .Address(0x1000)
        .ThreadId(1337)
        .Description(L"TLS callback anti-debug sequence")
        .TechnicalDetails(L"Callback executes before entry point.")
        .RawData(rawData.data(), rawData.size())
        .Build();

    EXPECT_EQ(EvasionTechnique::THREAD_TLSCallback, detection.technique);
    EXPECT_EQ(GetTechniqueCategory(EvasionTechnique::THREAD_TLSCallback), detection.category);
    EXPECT_EQ(GetDefaultTechniqueSeverity(EvasionTechnique::THREAD_TLSCallback), detection.severity);
    EXPECT_STREQ(EvasionTechniqueToMitreId(EvasionTechnique::THREAD_TLSCallback), detection.mitreId.c_str());
    EXPECT_DOUBLE_EQ(0.94, detection.confidence);
    EXPECT_EQ(0x1000u, detection.address);
    EXPECT_EQ(1337u, detection.threadId);
    EXPECT_EQ(L"TLS callback anti-debug sequence", detection.description);
    EXPECT_EQ(L"Callback executes before entry point.", detection.technicalDetails);
    EXPECT_EQ(std::vector<uint8_t>(rawData.begin(), rawData.end()), detection.rawData);
    EXPECT_GT(detection.detectionTime, std::chrono::system_clock::time_point{});
}

TEST(DebuggerEvasionDetector_ErrorHelpers, FactoryMethodsAndClearPreserveExplicitFailureState) {
    const Error win32Error = Error::FromWin32(ERROR_ACCESS_DENIED, L"OpenProcess");
    EXPECT_TRUE(win32Error.HasError());
    EXPECT_EQ(static_cast<DWORD>(ERROR_ACCESS_DENIED), win32Error.win32Code);
    EXPECT_EQ(0, win32Error.ntStatus);
    EXPECT_EQ(L"OpenProcess", win32Error.context);

    const LONG ntStatus = static_cast<LONG>(0xC0000022L);
    Error ntError = Error::FromNtStatus(ntStatus, L"NtQueryInformationProcess");
    EXPECT_TRUE(ntError.HasError());
    EXPECT_EQ(static_cast<DWORD>(ERROR_SUCCESS), ntError.win32Code);
    EXPECT_EQ(ntStatus, ntError.ntStatus);
    EXPECT_EQ(L"NtQueryInformationProcess", ntError.context);

    ntError.message = L"Access denied";
    ntError.Clear();

    EXPECT_FALSE(ntError.HasError());
    EXPECT_EQ(static_cast<DWORD>(ERROR_SUCCESS), ntError.win32Code);
    EXPECT_EQ(0, ntError.ntStatus);
    EXPECT_TRUE(ntError.message.empty());
    EXPECT_TRUE(ntError.context.empty());
}

TEST(DebuggerEvasionDetector_ResultHelpers, FilteringAndClearResetAllMutableState) {
    DebuggerEvasionResult result;
    result.targetPid = 4242;
    result.processName = L"sample.exe";
    result.processPath = L"C:\\Temp\\sample.exe";
    result.is64Bit = true;
    result.isEvasive = true;
    result.evasionScore = 88.5;
    result.maxSeverity = EvasionSeverity::Critical;
    result.totalDetections = 3;
    result.detectedCategories =
        (1u << static_cast<uint32_t>(EvasionCategory::TimingBased)) |
        (1u << static_cast<uint32_t>(EvasionCategory::PEBBased)) |
        (1u << static_cast<uint32_t>(EvasionCategory::APIBased));
    result.detectedTechniques = {
        DetectionPatternBuilder{}.Technique(EvasionTechnique::TIMING_RDTSC).Confidence(0.82).Build(),
        DetectionPatternBuilder{}.Technique(EvasionTechnique::PEB_BeingDebugged).Confidence(0.45).Build(),
        DetectionPatternBuilder{}.Technique(EvasionTechnique::API_NtSetInformationThread_HideFromDebugger)
            .Confidence(0.97)
            .Build()
    };
    result.techniquesChecked = 11;
    result.threadsScanned = 4;
    result.memoryRegionsScanned = 8;
    result.handlesEnumerated = 2;
    result.bytesScanned = 4096;
    result.analysisComplete = true;
    result.fromCache = true;
    result.errors.push_back(Error::FromWin32(ERROR_ACCESS_DENIED, L"UnitTest"));

    EXPECT_TRUE(result.HasCategory(EvasionCategory::TimingBased));
    EXPECT_TRUE(result.HasTechnique(EvasionTechnique::API_NtSetInformationThread_HideFromDebugger));
    EXPECT_FALSE(result.HasCategory(EvasionCategory::ThreadBased));
    EXPECT_FALSE(result.HasTechnique(EvasionTechnique::EXCEPTION_INT2D));
    EXPECT_EQ(1u, result.GetCategoryCount(EvasionCategory::TimingBased));
    EXPECT_EQ(0u, result.GetCategoryCount(EvasionCategory::ThreadBased));

    const auto highSeverity = result.GetBySeverity(EvasionSeverity::High);
    ASSERT_EQ(2u, highSeverity.size());
    EXPECT_EQ(EvasionTechnique::TIMING_RDTSC, highSeverity[0]->technique);
    EXPECT_EQ(EvasionTechnique::API_NtSetInformationThread_HideFromDebugger, highSeverity[1]->technique);

    result.Clear();

    EXPECT_EQ(0u, result.targetPid);
    EXPECT_TRUE(result.processName.empty());
    EXPECT_TRUE(result.processPath.empty());
    EXPECT_FALSE(result.is64Bit);
    EXPECT_FALSE(result.isEvasive);
    EXPECT_DOUBLE_EQ(0.0, result.evasionScore);
    EXPECT_EQ(EvasionSeverity::Low, result.maxSeverity);
    EXPECT_EQ(0u, result.totalDetections);
    EXPECT_EQ(0u, result.detectedCategories);
    EXPECT_TRUE(result.detectedTechniques.empty());
    EXPECT_TRUE(result.errors.empty());
    EXPECT_EQ(0u, result.techniquesChecked);
    EXPECT_EQ(0u, result.threadsScanned);
    EXPECT_EQ(0u, result.memoryRegionsScanned);
    EXPECT_EQ(0u, result.handlesEnumerated);
    EXPECT_EQ(0u, result.bytesScanned);
    EXPECT_FALSE(result.analysisComplete);
    EXPECT_FALSE(result.fromCache);
}

TEST(DebuggerEvasionDetector_Statistics, ResetClearsAllCounters) {
    DebuggerEvasionDetector::Statistics stats;
    stats.totalAnalyses = 9;
    stats.evasiveProcesses = 4;
    stats.totalDetections = 12;
    stats.cacheHits = 2;
    stats.cacheMisses = 3;
    stats.analysisErrors = 1;
    stats.totalAnalysisTimeUs = 5000;
    stats.categoryDetections[static_cast<size_t>(EvasionCategory::TimingBased)] = 7;

    stats.Reset();

    EXPECT_EQ(0u, stats.totalAnalyses.load());
    EXPECT_EQ(0u, stats.evasiveProcesses.load());
    EXPECT_EQ(0u, stats.totalDetections.load());
    EXPECT_EQ(0u, stats.cacheHits.load());
    EXPECT_EQ(0u, stats.cacheMisses.load());
    EXPECT_EQ(0u, stats.analysisErrors.load());
    EXPECT_EQ(0u, stats.totalAnalysisTimeUs.load());

    for (const auto& categoryCounter : stats.categoryDetections) {
        EXPECT_EQ(0u, categoryCounter.load());
    }
}

// ============================================================================
// PROCESS HANDLE HOLDER RULE (task 418)
// ============================================================================
//
// Every new process has holders with full access: its creator (CreateProcess returns
// PROCESS_ALL_ACCESS), its session's csrss.exe and, for console programs, its conhost.exe.
// The former rule reported each of their handles as High "Debugger Evasion". The rule now
// reports only a process with write-class access that is none of those holders.

namespace {

SystemHandleTableEntryEx Entry(ULONG_PTR pid, ULONG_PTR handle, uintptr_t object, ULONG access) {
    SystemHandleTableEntryEx entry{};
    entry.Object = reinterpret_cast<PVOID>(object);
    entry.UniqueProcessId = pid;
    entry.HandleValue = handle;
    entry.GrantedAccess = access;
    entry.ObjectTypeIndex = 7;
    return entry;
}

ProcessHandleHolder Holder(uint32_t pid, ACCESS_MASK access, uint32_t handles = 1) {
    ProcessHandleHolder holder;
    holder.pid = pid;
    holder.grantedAccess = access;
    holder.handleCount = handles;
    return holder;
}

const ProcessHandleHolder* FindHolder(const HandleHolderScan& scan, uint32_t pid) {
    const auto it = std::find_if(scan.holders.begin(), scan.holders.end(),
        [pid](const ProcessHandleHolder& holder) { return holder.pid == pid; });
    return it == scan.holders.end() ? nullptr : &*it;
}

// A distinct pid in every legitimate role, as on a real creation.
HandleHolderFacts EveryRole() {
    HandleHolderFacts facts;
    facts.targetPid = 9000;
    facts.analyzerPid = 9004;
    facts.parentPid = 9008;
    facts.creatorPid = 9012;
    facts.consoleHostPid = 9016;
    facts.sessionCsrssPid = 9020;
    return facts;
}

constexpr uint32_t kStranger = 9100;
constexpr ACCESS_MASK kFullAccess = PROCESS_ALL_ACCESS;

std::vector<DetectedTechnique> Evaluate(std::vector<ProcessHandleHolder> holders,
                                        const HandleHolderFacts& facts = EveryRole()) {
    return DebuggerEvasionDetector::EvaluateHandleHolders(holders, facts);
}

bool Names(const DetectedTechnique& detection, uint32_t pid) {
    return detection.technicalDetails.find(L"holder PID " + std::to_wstring(pid) + L" ") !=
        std::wstring::npos;
}

std::vector<const DetectedTechnique*> ForeignHolders(const DebuggerEvasionResult& result) {
    std::vector<const DetectedTechnique*> found;
    for (const auto& detection : result.detectedTechniques) {
        if (detection.technique == EvasionTechnique::OBJECT_ForeignWriteHandle) {
            found.push_back(&detection);
        }
    }
    return found;
}

std::wstring Describe(const DebuggerEvasionResult& result) {
    std::wstring text;
    for (const auto& detection : result.detectedTechniques) {
        text += detection.description + L": " + detection.technicalDetails + L"\n";
    }
    for (const auto& error : result.errors) {
        text += error.context + L" error " + std::to_wstring(error.win32Code) + L"/" +
            std::to_wstring(error.ntStatus) + L": " + error.message + L"\n";
    }
    return text;
}

bool HasHandleStageError(const DebuggerEvasionResult& result, DWORD win32Code) {
    return std::any_of(result.errors.begin(), result.errors.end(), [win32Code](const Error& error) {
        return error.context == L"AnalyzeHandles" && error.win32Code == win32Code;
    });
}

bool HasAnyHandleStageError(const DebuggerEvasionResult& result) {
    return std::any_of(result.errors.begin(), result.errors.end(),
        [](const Error& error) { return error.context == L"AnalyzeHandles"; });
}

// %SystemRoot%\System32\cmd.exe /c exit, created suspended and terminated on every path.
class SuspendedChild {
public:
    SuspendedChild() = default;
    SuspendedChild(const SuspendedChild&) = delete;
    SuspendedChild& operator=(const SuspendedChild&) = delete;

    ~SuspendedChild() {
        if (m_info.hProcess != nullptr) {
            // Detach first, so the exit does not wait on a debugger that pumps no events.
            if (m_debugged) {
                DebugActiveProcessStop(m_info.dwProcessId);
            }
            TerminateProcess(m_info.hProcess, 1);
            WaitForSingleObject(m_info.hProcess, 5000);
            CloseHandle(m_info.hThread);
            CloseHandle(m_info.hProcess);
        }
    }

    // DEBUG_ONLY_THIS_PROCESS in extraFlags makes the calling thread its debugger.
    bool Start(DWORD extraFlags = 0) {
        wchar_t systemDirectory[MAX_PATH] = {};
        const UINT length = GetSystemDirectoryW(systemDirectory, MAX_PATH);
        if (length == 0 || length >= MAX_PATH) {
            return false;
        }
        m_image = std::wstring(systemDirectory, length) + L"\\cmd.exe";
        std::wstring commandLine = L"\"" + m_image + L"\" /c exit";
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        if (!CreateProcessW(nullptr, commandLine.data(), nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED | extraFlags, nullptr, nullptr, &startup, &m_info)) {
            return false;
        }
        m_debugged = (extraFlags & (DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS)) != 0;
        return true;
    }

    [[nodiscard]] uint32_t Pid() const { return m_info.dwProcessId; }
    [[nodiscard]] HANDLE Handle() const { return m_info.hProcess; }
    [[nodiscard]] const std::wstring& Image() const { return m_image; }

private:
    PROCESS_INFORMATION m_info{};
    std::wstring m_image;
    bool m_debugged = false;
};

// Enables SeDebugPrivilege for the duration of a test when the token holds it, and restores
// the previous state. Windows 11 24H2 and later withhold handle object addresses without it.
class ScopedDebugPrivilege {
public:
    ScopedDebugPrivilege() {
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &m_token)) {
            m_token = nullptr;
            return;
        }
        TOKEN_PRIVILEGES enable{};
        enable.PrivilegeCount = 1;
        enable.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (!LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &enable.Privileges[0].Luid)) {
            return;
        }
        DWORD previousSize = 0;
        m_restore = AdjustTokenPrivileges(m_token, FALSE, &enable, sizeof(m_previous), &m_previous,
                                          &previousSize) != FALSE &&
            GetLastError() == ERROR_SUCCESS;
    }

    ScopedDebugPrivilege(const ScopedDebugPrivilege&) = delete;
    ScopedDebugPrivilege& operator=(const ScopedDebugPrivilege&) = delete;

    ~ScopedDebugPrivilege() {
        if (m_restore) {
            AdjustTokenPrivileges(m_token, FALSE, &m_previous, 0, nullptr, nullptr);
        }
        if (m_token != nullptr) {
            CloseHandle(m_token);
        }
    }

private:
    HANDLE m_token = nullptr;
    TOKEN_PRIVILEGES m_previous{};
    bool m_restore = false;
};

// The configuration RealTimeProtection uses for a creation, narrowed to the stages named.
AnalysisConfig LiveConfig(AnalysisFlags flags, const SuspendedChild& child) {
    AnalysisConfig config;
    config.flags = flags;
    config.enableCaching = false;
    KernelProcessContext kernel;
    kernel.imagePath = child.Image();
    kernel.parentProcessId = GetCurrentProcessId();
    kernel.creatingProcessId = GetCurrentProcessId();
    config.kernelContext = kernel;
    return config;
}

}  // namespace

TEST(DebuggerEvasionDetector_HandleHolders, EveryPresetRunsTheHandleStageUnderItsOwnFlag) {
    EXPECT_TRUE(HasFlag(AnalysisFlags::QuickScan, AnalysisFlags::ScanObjectHandles));
    EXPECT_TRUE(HasFlag(AnalysisFlags::StandardScan, AnalysisFlags::ScanObjectHandles));
    EXPECT_TRUE(HasFlag(AnalysisFlags::DeepScan, AnalysisFlags::ScanObjectHandles));
    EXPECT_TRUE(HasFlag(AnalysisFlags::ComprehensiveScan, AnalysisFlags::ScanObjectHandles));
    EXPECT_TRUE(HasFlag(AnalysisConfig{}.flags, AnalysisFlags::ScanObjectHandles));
}

TEST(DebuggerEvasionDetector_HandleHolders, CollectCountsHoldersNotHandlesOverTheWholeTable) {
    // 70,000 entries with the analyser's own entry and one holder's handles past index
    // 65,536, where the former cap stopped reading.
    constexpr uintptr_t kTarget = 0xFFFF800000001000;
    std::vector<SystemHandleTableEntryEx> table;
    table.reserve(70000);
    for (ULONG_PTR i = 0; i < 70000; ++i) {
        table.push_back(Entry(100 + (i % 50) * 4, 4 + i * 4, 0xFFFF800000100000 + i * 0x40, 0x1FFFFF));
    }
    table[10] = Entry(6000, 0x40, kTarget, kFullAccess);
    table[69000] = Entry(0x2000, 0x400, kTarget, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ);
    table[69100] = Entry(5000, 0x10, kTarget, PROCESS_VM_READ);
    table[69200] = Entry(5000, 0x14, kTarget, PROCESS_VM_WRITE);
    table[69300] = Entry(5000, 0x18, kTarget, PROCESS_QUERY_LIMITED_INFORMATION);

    const HandleHolderScan scan = DebuggerEvasionDetector::CollectHandleHolders(table, 0x2000, 0x400);

    ASSERT_EQ(HandleHolderScanStatus::Evaluated, scan.status);
    EXPECT_EQ(3u, scan.holders.size());
    const ProcessHandleHolder* repeated = FindHolder(scan, 5000);
    ASSERT_NE(nullptr, repeated);
    EXPECT_EQ(3u, repeated->handleCount);
    EXPECT_EQ(static_cast<ACCESS_MASK>(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_QUERY_LIMITED_INFORMATION),
              repeated->grantedAccess);
    const ProcessHandleHolder* early = FindHolder(scan, 6000);
    ASSERT_NE(nullptr, early);
    EXPECT_EQ(1u, early->handleCount);
    ASSERT_NE(nullptr, FindHolder(scan, 0x2000));

    HandleHolderFacts facts;
    facts.targetPid = 7000;
    facts.analyzerPid = 0x2000;
    const auto detections = DebuggerEvasionDetector::EvaluateHandleHolders(scan.holders, facts);
    ASSERT_EQ(2u, detections.size()) << "one detection per holder process, not per handle";
    EXPECT_TRUE(Names(detections[0], 6000));
    EXPECT_TRUE(Names(detections[1], 5000));
}

TEST(DebuggerEvasionDetector_HandleHolders, CollectComparesPidsAndHandleValuesAtFullWidth) {
    // Under SystemHandleInformation's USHORT fields the first entry would be the
    // analyser's: pid 0x20010 and handle 0x10004 truncate to 0x0010 and 0x0004.
    constexpr uintptr_t kOther = 0xFFFF800000002000;
    constexpr uintptr_t kTarget = 0xFFFF800000003000;
    const std::vector<SystemHandleTableEntryEx> table = {
        Entry(0x0010, 0x0004, kOther, kFullAccess),
        Entry(0x0008, 0x0020, kOther, kFullAccess),
        Entry(0x20010, 0x10004, kTarget, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ),
        Entry(0x30008, 0x0010, kTarget, kFullAccess),
    };

    const HandleHolderScan scan = DebuggerEvasionDetector::CollectHandleHolders(table, 0x20010, 0x10004);

    ASSERT_EQ(HandleHolderScanStatus::Evaluated, scan.status);
    ASSERT_EQ(2u, scan.holders.size());
    EXPECT_NE(nullptr, FindHolder(scan, 0x20010));
    EXPECT_NE(nullptr, FindHolder(scan, 0x30008)) << "a holder pid above 0xFFFF must survive intact";
    EXPECT_EQ(nullptr, FindHolder(scan, 0x0008));
    EXPECT_EQ(nullptr, FindHolder(scan, 0x0010));
}

TEST(DebuggerEvasionDetector_HandleHolders, CollectSaysWhenTheSnapshotCannotBeAttributed) {
    const std::vector<SystemHandleTableEntryEx> withheld = {
        Entry(0x2000, 0x400, 0, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ),
        Entry(5000, 0x10, 0, kFullAccess),
    };
    const HandleHolderScan hidden = DebuggerEvasionDetector::CollectHandleHolders(withheld, 0x2000, 0x400);
    EXPECT_EQ(HandleHolderScanStatus::ObjectAddressesWithheld, hidden.status);
    EXPECT_TRUE(hidden.holders.empty());

    const HandleHolderScan missing = DebuggerEvasionDetector::CollectHandleHolders(withheld, 0x2000, 0x404);
    EXPECT_EQ(HandleHolderScanStatus::OwnHandleNotFound, missing.status);
    EXPECT_TRUE(missing.holders.empty());
}

TEST(DebuggerEvasionDetector_HandleHolders, TheCreatorIsNotAForeignHolder) {
    const auto detections = Evaluate({ Holder(9012, kFullAccess), Holder(kStranger, kFullAccess) });
    ASSERT_EQ(1u, detections.size());
    EXPECT_TRUE(Names(detections[0], kStranger));
}

TEST(DebuggerEvasionDetector_HandleHolders, TheParentIsNotAForeignHolder) {
    const auto detections = Evaluate({ Holder(9008, kFullAccess), Holder(kStranger, kFullAccess) });
    ASSERT_EQ(1u, detections.size());
    EXPECT_TRUE(Names(detections[0], kStranger));
}

TEST(DebuggerEvasionDetector_HandleHolders, TheConsoleHostIsNotAForeignHolder) {
    const auto detections = Evaluate({ Holder(9016, kFullAccess), Holder(kStranger, kFullAccess) });
    ASSERT_EQ(1u, detections.size());
    EXPECT_TRUE(Names(detections[0], kStranger));
}

TEST(DebuggerEvasionDetector_HandleHolders, TheSessionCsrssIsNotAForeignHolder) {
    const auto detections = Evaluate({ Holder(9020, kFullAccess), Holder(kStranger, kFullAccess) });
    ASSERT_EQ(1u, detections.size());
    EXPECT_TRUE(Names(detections[0], kStranger));
}

TEST(DebuggerEvasionDetector_HandleHolders, SystemThisServiceAndTheTargetAreNotForeignHolders) {
    const auto detections = Evaluate({ Holder(0, kFullAccess), Holder(4, kFullAccess), Holder(9004, kFullAccess),
                                       Holder(9000, kFullAccess), Holder(kStranger, kFullAccess) });
    ASSERT_EQ(1u, detections.size());
    EXPECT_TRUE(Names(detections[0], kStranger));

    // Unknown facts are zero and exclude nothing.
    HandleHolderFacts unknown;
    unknown.targetPid = 9000;
    EXPECT_EQ(1u, Evaluate({ Holder(kStranger, kFullAccess) }, unknown).size());
}

TEST(DebuggerEvasionDetector_HandleHolders, OnlyWriteClassAccessIsReported) {
    // 0x1F1C51 is what Chromium's crashpad handler holds to every browser child (measured):
    // read, duplicate-handle and WRITE_DAC, but no write into memory and no thread creation.
    for (const ACCESS_MASK readOnly : { ACCESS_MASK{ 0x1F1C51 },
                                        ACCESS_MASK{ PROCESS_QUERY_INFORMATION | PROCESS_VM_READ },
                                        ACCESS_MASK{ PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE } }) {
        EXPECT_TRUE(Evaluate({ Holder(kStranger, readOnly) }).empty()) << std::hex << readOnly;
    }
    for (const ACCESS_MASK write : { ACCESS_MASK{ PROCESS_VM_WRITE }, ACCESS_MASK{ PROCESS_VM_OPERATION },
                                     ACCESS_MASK{ PROCESS_CREATE_THREAD }, ACCESS_MASK{ 0x1F3FFF } }) {
        EXPECT_EQ(1u, Evaluate({ Holder(kStranger, write) }).size()) << std::hex << write;
    }
}

TEST(DebuggerEvasionDetector_HandleHolders, ADetectionNamesTheHolderAndIsMediumProcessInjection) {
    ProcessHandleHolder holder = Holder(kStranger, PROCESS_VM_WRITE, 3);
    holder.imagePath = L"C:\\Tools\\inject.exe";

    const auto detections = Evaluate({ holder });

    ASSERT_EQ(1u, detections.size());
    const DetectedTechnique& detection = detections[0];
    EXPECT_EQ(EvasionTechnique::OBJECT_ForeignWriteHandle, detection.technique);
    EXPECT_EQ(EvasionCategory::ObjectHandleBased, detection.category);
    EXPECT_EQ(EvasionSeverity::Medium, detection.severity);
    EXPECT_EQ("T1055", detection.mitreId);
    EXPECT_EQ(L"Another process holds a write-capable handle to this process", detection.description);
    EXPECT_EQ(L"holder PID 9100 (C:\\Tools\\inject.exe) holds access 0x20 over 3 handle(s); it is not "
              L"this process's creator, parent, console host or session csrss.exe",
              detection.technicalDetails);
    EXPECT_STREQ(L"Foreign Write-Capable Process Handle",
                 EvasionTechniqueToString(EvasionTechnique::OBJECT_ForeignWriteHandle));
}

TEST(DebuggerEvasionDetector_HandleHolders, TheSessionCsrssIsVerifiedByPathSessionAndProtection) {
    constexpr std::wstring_view kSystem = L"C:\\Windows\\system32";
    constexpr uint8_t kWinTcbLight = 0x61;

    EXPECT_TRUE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\WINDOWS\\System32\\csrss.exe", 1, kWinTcbLight, kSystem, 1));
    EXPECT_TRUE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\Windows\\system32\\csrss.exe", 1, kWinTcbLight, L"C:\\Windows\\system32\\", 1));

    // System32\csrss.exe started by a user, then hollowed: right path, not protected.
    EXPECT_FALSE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\Windows\\System32\\csrss.exe", 1, 0x00, kSystem, 1));
    // Protected, but by the antimalware signer.
    EXPECT_FALSE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\Windows\\System32\\csrss.exe", 1, 0x31, kSystem, 1));
    // The csrss of another session.
    EXPECT_FALSE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\Windows\\System32\\csrss.exe", 2, kWinTcbLight, kSystem, 1));
    // Other images, protected or not.
    EXPECT_FALSE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\Users\\Public\\csrss.exe", 1, kWinTcbLight, kSystem, 1));
    EXPECT_FALSE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\Windows\\System32\\smss.exe", 1, kWinTcbLight, kSystem, 1));
    EXPECT_FALSE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\Windows\\System32\\csrss.exe.exe", 1, kWinTcbLight, kSystem, 1));
    EXPECT_FALSE(DebuggerEvasionDetector::IsSessionCsrss(
        L"C:\\Windows\\System32\\csrss.exe", 1, kWinTcbLight, L"", 1));
}

TEST(DebuggerEvasionDetector_HandleHolders, LiveHolderStageRunsUnderScanObjectHandlesOnly) {
    SuspendedChild child;
    ASSERT_TRUE(child.Start()) << "CreateProcessW failed: " << GetLastError();
    DebuggerEvasionDetector detector;
    ASSERT_TRUE(detector.Initialize());

    const auto apiOnly = detector.AnalyzeProcess(child.Pid(), LiveConfig(AnalysisFlags::ScanAPITechniques, child));
    EXPECT_EQ(0u, apiOnly.handlesEnumerated) << "the handle stage ran without ScanObjectHandles";
    EXPECT_FALSE(HasAnyHandleStageError(apiOnly));

    const auto handlesOnly = detector.AnalyzeProcess(child.Pid(), LiveConfig(AnalysisFlags::ScanObjectHandles, child));
    EXPECT_GT(handlesOnly.handlesEnumerated, 0u) << "the handle stage did not run under ScanObjectHandles";
}

TEST(DebuggerEvasionDetector_HandleHolders, LiveAttachedDebuggerIsReportedByTheDebugPortChecks) {
    // A held handle never showed a debugger. Attachment is read by AnalyzeAPIUsage, which
    // runs without the handle stage: this thread is the child's debugger from creation.
    SuspendedChild debuggee;
    ASSERT_TRUE(debuggee.Start(DEBUG_ONLY_THIS_PROCESS)) << "CreateProcessW failed: " << GetLastError();
    DebuggerEvasionDetector detector;
    ASSERT_TRUE(detector.Initialize());

    const auto result = detector.AnalyzeProcess(debuggee.Pid(), LiveConfig(AnalysisFlags::ScanAPITechniques, debuggee));

    EXPECT_TRUE(result.HasTechnique(EvasionTechnique::API_NtQueryInformationProcess_DebugPort)) << Describe(result);
    EXPECT_TRUE(result.HasTechnique(EvasionTechnique::OBJECT_DebugObjectHandle)) << Describe(result);
    EXPECT_TRUE(result.isEvasive);
    EXPECT_EQ(0u, result.handlesEnumerated);
}

TEST(DebuggerEvasionDetector_HandleHolders, LiveCreatorIsNotReportedAndADuplicatedWriteHandleIs) {
    const ScopedDebugPrivilege debugPrivilege;
    SuspendedChild target;
    SuspendedChild holder;
    ASSERT_TRUE(target.Start()) << "CreateProcessW failed: " << GetLastError();
    ASSERT_TRUE(holder.Start()) << "CreateProcessW failed: " << GetLastError();
    DebuggerEvasionDetector detector;
    ASSERT_TRUE(detector.Initialize());
    const AnalysisConfig config = LiveConfig(AnalysisFlags::ScanObjectHandles, target);

    // Negative control: this test process created the target and is its parent; the
    // session's csrss.exe holds 0x1FFFFF to it.
    const auto before = detector.AnalyzeProcess(target.Pid(), config);
    if (HasHandleStageError(before, ERROR_PRIVILEGE_NOT_HELD)) {
        EXPECT_TRUE(ForeignHolders(before).empty());
        GTEST_SKIP() << "the kernel withholds handle object addresses from this process "
                        "(Windows 11 24H2 and later without SeDebugPrivilege); the stage reported "
                        "itself not evaluated. Run elevated for the live controls.";
    }
    ASSERT_FALSE(HasAnyHandleStageError(before)) << Describe(before);
    EXPECT_TRUE(ForeignHolders(before).empty()) << Describe(before);

    // Positive control: the second child now holds PROCESS_VM_WRITE to the target.
    HANDLE remote = nullptr;
    ASSERT_TRUE(DuplicateHandle(GetCurrentProcess(), target.Handle(), holder.Handle(), &remote,
                                PROCESS_VM_WRITE, FALSE, 0))
        << "DuplicateHandle failed: " << GetLastError();
    const auto after = detector.AnalyzeProcess(target.Pid(), config);
    const auto reported = ForeignHolders(after);
    ASSERT_EQ(1u, reported.size()) << Describe(after);
    EXPECT_TRUE(Names(*reported[0], holder.Pid())) << Describe(after);
    EXPECT_FALSE(after.isEvasive) << "a lone Medium holder must not make the result evasive";
}

} // namespace ShadowStrike::AntiEvasion::Tests
