/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 */

#include "pch.h"

#include <gtest/gtest.h>

#include "../../../src/PhantomCore/AntiEvasion/ProcessEvasionDetector.hpp"
#include "../../../src/PhantomCore/PEParser/PEParser.hpp"
#include "../../../src/PhantomCore/Utils/StringUtils.hpp"

#include <array>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

namespace ShadowStrike::AntiEvasion {
const wchar_t* ProcessEvasionTechniqueToString(ProcessEvasionTechnique technique) noexcept;
const wchar_t* InjectionMethodToString(InjectionMethod method) noexcept;
const char* ProcessEvasionTechniqueToMitre(ProcessEvasionTechnique technique) noexcept;
}

namespace ShadowStrike::AntiEvasion::Tests {

TEST(ProcessEvasionDetector_Flags, OperatorsAndKernelContextBehaveAsDesigned) {
    constexpr ProcessAnalysisFlags customFlags =
        ProcessAnalysisFlags::CheckInjection |
        ProcessAnalysisFlags::CheckAntiDebug |
        ProcessAnalysisFlags::EnableCaching;

    EXPECT_TRUE(HasFlag(customFlags, ProcessAnalysisFlags::CheckInjection));
    EXPECT_TRUE(HasFlag(customFlags, ProcessAnalysisFlags::CheckAntiDebug));
    EXPECT_TRUE(HasFlag(customFlags, ProcessAnalysisFlags::EnableCaching));
    EXPECT_FALSE(HasFlag(customFlags, ProcessAnalysisFlags::CheckMasquerading));

    EXPECT_TRUE(HasFlag(ProcessAnalysisFlags::Default, ProcessAnalysisFlags::CheckInjection));
    EXPECT_TRUE(HasFlag(ProcessAnalysisFlags::Default, ProcessAnalysisFlags::CheckMasquerading));
    EXPECT_TRUE(HasFlag(ProcessAnalysisFlags::Default, ProcessAnalysisFlags::CheckAntiDebug));
    EXPECT_TRUE(HasFlag(ProcessAnalysisFlags::Default, ProcessAnalysisFlags::EnableCaching));

    ProcessKernelContext emptyContext;
    EXPECT_FALSE(emptyContext.hasKernelData());

    ProcessKernelContext parentOnlyContext;
    parentOnlyContext.parentProcessId = 4;
    EXPECT_TRUE(parentOnlyContext.hasKernelData());

    ProcessKernelContext commandLineOnlyContext;
    commandLineOnlyContext.commandLine = L"sample.exe /quiet";
    EXPECT_FALSE(commandLineOnlyContext.hasKernelData());

    ProcessKernelContext imagePathContext;
    imagePathContext.imagePath = L"C:\\Temp\\sample.exe";
    EXPECT_TRUE(imagePathContext.hasKernelData());
}

TEST(ProcessEvasionDetector_Helpers, StringAndMitreMappingsRemainStable) {
    EXPECT_STREQ(L"Classic DLL Injection",
        ProcessEvasionTechniqueToString(ProcessEvasionTechnique::INJ_ClassicDLLInjection));
    EXPECT_STREQ(L"Process Path Anomaly",
        ProcessEvasionTechniqueToString(ProcessEvasionTechnique::MASK_PathAnomaly));
    EXPECT_STREQ(L"IsDebuggerPresent Check",
        ProcessEvasionTechniqueToString(ProcessEvasionTechnique::ANTI_IsDebuggerPresent));
    EXPECT_STREQ(L"Temporary Process Creation",
        ProcessEvasionTechniqueToString(ProcessEvasionTechnique::ENUM_TemporaryProcessCreation));
    EXPECT_STREQ(L"Unknown",
        ProcessEvasionTechniqueToString(static_cast<ProcessEvasionTechnique>(0xFFFF)));

    EXPECT_STREQ(L"Classic DLL Injection", InjectionMethodToString(InjectionMethod::ClassicDLL));
    EXPECT_STREQ(L"Process Herpaderping", InjectionMethodToString(InjectionMethod::Herpaderping));
    EXPECT_STREQ(L"Unknown", InjectionMethodToString(static_cast<InjectionMethod>(0xFF)));

    EXPECT_STREQ("T1055.001", ProcessEvasionTechniqueToMitre(ProcessEvasionTechnique::INJ_ClassicDLLInjection));
    EXPECT_STREQ("T1036.005", ProcessEvasionTechniqueToMitre(ProcessEvasionTechnique::MASK_PathAnomaly));
    EXPECT_STREQ("T1622", ProcessEvasionTechniqueToMitre(ProcessEvasionTechnique::ANTI_IsDebuggerPresent));
    EXPECT_STREQ("T1055", ProcessEvasionTechniqueToMitre(static_cast<ProcessEvasionTechnique>(0xFFFF)));
}

TEST(ProcessEvasionDetector_ErrorHelpers, ResetClearsBothWin32AndMessageOnlyFailures) {
    ProcessEvasionError error;
    EXPECT_FALSE(error.IsError());

    error.message = L"Access denied";
    EXPECT_TRUE(error.IsError());

    error.Reset();
    EXPECT_FALSE(error.IsError());

    error.win32Code = ERROR_ACCESS_DENIED;
    error.context = L"AnalyzeProcess";
    EXPECT_TRUE(error.IsError());

    error.Reset();

    EXPECT_EQ(static_cast<DWORD>(0), error.win32Code);
    EXPECT_TRUE(error.message.empty());
    EXPECT_TRUE(error.context.empty());
}

TEST(ProcessEvasionDetector_ResultHelpers, GetHighestConfidenceReturnsMostConfidentTechnique) {
    ProcessEvasionResult emptyResult;
    EXPECT_EQ(nullptr, emptyResult.GetHighestConfidence());

    ProcessEvasionResult result;
    result.detectedTechniques = {
        ProcessDetectedTechnique{ ProcessEvasionTechnique::ANTI_IsDebuggerPresent },
        ProcessDetectedTechnique{ ProcessEvasionTechnique::MASK_PathAnomaly },
        ProcessDetectedTechnique{ ProcessEvasionTechnique::INJ_ClassicDLLInjection }
    };

    result.detectedTechniques[0].confidence = 0.42;
    result.detectedTechniques[1].confidence = 0.91;
    result.detectedTechniques[2].confidence = 0.75;

    const ProcessDetectedTechnique* highest = result.GetHighestConfidence();
    ASSERT_NE(nullptr, highest);
    EXPECT_EQ(ProcessEvasionTechnique::MASK_PathAnomaly, highest->technique);
    EXPECT_DOUBLE_EQ(0.91, highest->confidence);
}

TEST(ProcessEvasionDetector_Statistics, ResetAndAverageAnalysisTimeBehaveCorrectly) {
    ProcessEvasionDetector::Statistics stats;
    stats.totalAnalyses = 4;
    stats.evasiveProcesses = 2;
    stats.injectionsDetected = 1;
    stats.masqueradingDetected = 1;
    stats.antiDebugDetected = 2;
    stats.totalDetections = 7;
    stats.cacheHits = 3;
    stats.cacheMisses = 1;
    stats.analysisErrors = 1;
    stats.totalAnalysisTimeUs = 5000;
    stats.categoryDetections[0] = 2;

    EXPECT_DOUBLE_EQ(1.25, stats.GetAverageAnalysisTimeMs());

    stats.Reset();

    EXPECT_EQ(0u, stats.totalAnalyses.load());
    EXPECT_EQ(0u, stats.evasiveProcesses.load());
    EXPECT_EQ(0u, stats.injectionsDetected.load());
    EXPECT_EQ(0u, stats.masqueradingDetected.load());
    EXPECT_EQ(0u, stats.antiDebugDetected.load());
    EXPECT_EQ(0u, stats.totalDetections.load());
    EXPECT_EQ(0u, stats.cacheHits.load());
    EXPECT_EQ(0u, stats.cacheMisses.load());
    EXPECT_EQ(0u, stats.analysisErrors.load());
    EXPECT_EQ(0u, stats.totalAnalysisTimeUs.load());
    EXPECT_DOUBLE_EQ(0.0, stats.GetAverageAnalysisTimeMs());

    for (const auto& categoryCounter : stats.categoryDetections) {
        EXPECT_EQ(0u, categoryCounter.load());
    }
}

// ============================================================================
// INLINE-HOOK EVIDENCE (task 418)
// ============================================================================
//
// A hook is a difference from the module file, decoded to what it does; an unmodified
// forwarding stub is not one. The byte vectors are the host build's own code (Windows
// 10.0.26300, build\inv418bc\probe_stubs.out.txt) with the patches hooking libraries write.

namespace {

constexpr uint64_t kModuleBase = 0x00007FF810000000ULL;
constexpr uint64_t kModuleSize = 0x00000000000CB000ULL;
constexpr uint64_t kExport = kModuleBase + 0x33160;    // kernel32!VirtualAlloc's RVA
constexpr uint64_t kFarAway = 0x00007FF7A0001000ULL;   // outside the module, within +-2 GB
constexpr uint64_t kModuleBase32 = 0x76730000ULL;
constexpr uint64_t kModuleSize32 = 0x000F0000ULL;
constexpr uint64_t kExport32 = kModuleBase32 + 0x165F0;
constexpr size_t kLead = 8;
constexpr size_t kCompare = 32;

std::vector<uint8_t> Window(std::initializer_list<uint8_t> code) {
    std::vector<uint8_t> bytes(kLead, 0xCC);
    bytes.insert(bytes.end(), code.begin(), code.end());
    bytes.resize(kLead + kCompare, 0xCC);
    return bytes;
}

/// x64 kernel32!VirtualAlloc as its file holds it: jmp qword ptr [rip+585D1h]
std::vector<uint8_t> X64ForwardingStub() {
    return Window({ 0x48, 0xFF, 0x25, 0xD1, 0x85, 0x05, 0x00 });
}

/// x64 ntdll!NtOpenProcess: mov r10, rcx; mov eax, 26h; test byte ptr [7FFE0308h], 1;
/// jne +3; syscall; ret; int 2Eh; ret
std::vector<uint8_t> X64SyscallStub() {
    return Window({ 0x4C, 0x8B, 0xD1, 0xB8, 0x26, 0x00, 0x00, 0x00, 0xF6, 0x04, 0x25, 0x08,
                    0x03, 0xFE, 0x7F, 0x01, 0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E, 0xC3 });
}

/// x86 kernel32!VirtualAlloc: mov edi, edi; push ebp; mov ebp, esp; pop ebp; jmp [100816BCh]
std::vector<uint8_t> X86HotPatchWrapper() {
    return Window({ 0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xFF, 0x25, 0xBC, 0x16, 0x08, 0x10 });
}

void Put(std::vector<uint8_t>& bytes, size_t offsetFromExport, std::initializer_list<uint8_t> patch) {
    size_t at = kLead + offsetFromExport;
    for (const uint8_t b : patch) {
        bytes.at(at++) = b;
    }
}

void PutValue(std::vector<uint8_t>& bytes, size_t offsetFromExport, uint64_t value, size_t width) {
    for (size_t i = 0; i < width; ++i) {
        bytes.at(kLead + offsetFromExport + i) = static_cast<uint8_t>(value >> (8 * i));
    }
}

std::optional<PrologueVerdict> Classify(const std::vector<uint8_t>& memory, const std::vector<uint8_t>& disk,
                                        const TargetPointerReader& reader = {}) {
    PrologueWindow window;
    window.memory = memory;
    window.disk = disk;
    window.entryOffset = kLead;
    window.windowAddress = kExport - kLead;
    return ProcessEvasionDetector::ClassifyPrologue(window, true, kModuleBase, kModuleSize, reader);
}

std::optional<PrologueVerdict> Classify32(const std::vector<uint8_t>& memory, const std::vector<uint8_t>& disk,
                                          const TargetPointerReader& reader = {}) {
    PrologueWindow window;
    window.memory = memory;
    window.disk = disk;
    window.entryOffset = kLead;
    window.windowAddress = kExport32 - kLead;
    return ProcessEvasionDetector::ClassifyPrologue(window, false, kModuleBase32, kModuleSize32, reader);
}

}  // namespace

TEST(ProcessEvasionDetector_Prologue, AnUnmodifiedForwardingStubIsNotAHook) {
    // The six kernel32 stubs the old first-instruction rule convicted in every x64 process.
    const auto stub = X64ForwardingStub();
    const auto verdict = Classify(stub, stub);
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::Unmodified, verdict->patch);
    EXPECT_FALSE(verdict->IsHook());

    const auto wrapper = X86HotPatchWrapper();
    ASSERT_TRUE(Classify32(wrapper, wrapper).has_value());
    EXPECT_EQ(ProloguePatch::Unmodified, Classify32(wrapper, wrapper)->patch);
}

TEST(ProcessEvasionDetector_Prologue, ARelativeJumpOutOfTheModuleIsADetour) {
    const auto disk = X64SyscallStub();
    auto memory = disk;
    Put(memory, 0, { 0xE9 });
    PutValue(memory, 1, static_cast<uint32_t>(static_cast<int32_t>(kFarAway - (kExport + 5))), 4);

    const auto verdict = Classify(memory, disk);
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::Detour, verdict->patch);
    EXPECT_TRUE(verdict->IsHook());
    EXPECT_TRUE(verdict->destinationKnown);
    EXPECT_EQ(kFarAway, verdict->destination);
    EXPECT_EQ(0u, verdict->firstDifference);
}

TEST(ProcessEvasionDetector_Prologue, AnAbsoluteJumpThroughAnInlineSlotIsADetour) {
    // jmp qword ptr [rip+0] followed by the 64-bit destination (MinHook, Detours)
    const auto disk = X64SyscallStub();
    auto memory = disk;
    Put(memory, 0, { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 });
    PutValue(memory, 6, kFarAway, 8);

    const auto verdict = Classify(memory, disk);
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::Detour, verdict->patch);
    EXPECT_EQ(kFarAway, verdict->destination);
}

TEST(ProcessEvasionDetector_Prologue, ARegisterLoadedAndJumpedThroughIsADetour) {
    const auto disk = X64SyscallStub();

    auto viaRax = disk;   // mov rax, imm64; jmp rax
    Put(viaRax, 0, { 0x48, 0xB8 });
    PutValue(viaRax, 2, kFarAway, 8);
    Put(viaRax, 10, { 0xFF, 0xE0 });
    const auto rax = Classify(viaRax, disk);
    ASSERT_TRUE(rax.has_value());
    EXPECT_EQ(ProloguePatch::Detour, rax->patch);
    EXPECT_EQ(kFarAway, rax->destination);

    auto viaR11 = disk;   // mov r11, imm64; jmp r11
    Put(viaR11, 0, { 0x49, 0xBB });
    PutValue(viaR11, 2, kFarAway, 8);
    Put(viaR11, 10, { 0x41, 0xFF, 0xE3 });
    const auto r11 = Classify(viaR11, disk);
    ASSERT_TRUE(r11.has_value());
    EXPECT_EQ(ProloguePatch::Detour, r11->patch);
    EXPECT_EQ(kFarAway, r11->destination);

    auto mismatched = disk;   // mov r11, imm64; jmp rax - the loaded value is not what is jumped to
    Put(mismatched, 0, { 0x49, 0xBB });
    PutValue(mismatched, 2, kFarAway, 8);
    Put(mismatched, 10, { 0xFF, 0xE0 });
    const auto unknown = Classify(mismatched, disk);
    ASSERT_TRUE(unknown.has_value());
    EXPECT_EQ(ProloguePatch::Detour, unknown->patch);
    EXPECT_FALSE(unknown->destinationKnown);
}

TEST(ProcessEvasionDetector_Prologue, PushReturnTrampolinesAreDetours) {
    const auto disk = X64SyscallStub();

    auto pushRet = disk;   // push 70001000h; ret
    Put(pushRet, 0, { 0x68, 0x00, 0x10, 0x00, 0x70, 0xC3 });
    const auto shortForm = Classify(pushRet, disk);
    ASSERT_TRUE(shortForm.has_value());
    EXPECT_EQ(ProloguePatch::Detour, shortForm->patch);
    EXPECT_EQ(0x70001000ULL, shortForm->destination);

    auto fourteen = disk;   // push lo32; mov dword ptr [rsp+4], hi32; ret
    Put(fourteen, 0, { 0x68 });
    PutValue(fourteen, 1, kFarAway & 0xFFFFFFFFULL, 4);
    Put(fourteen, 5, { 0xC7, 0x44, 0x24, 0x04 });
    PutValue(fourteen, 9, kFarAway >> 32, 4);
    Put(fourteen, 13, { 0xC3 });
    const auto longForm = Classify(fourteen, disk);
    ASSERT_TRUE(longForm.has_value());
    EXPECT_EQ(ProloguePatch::Detour, longForm->patch);
    EXPECT_EQ(kFarAway, longForm->destination);

    const auto disk32 = X86HotPatchWrapper();   // push 10001000h; ret on a 32-bit export
    auto pushRet32 = disk32;
    Put(pushRet32, 0, { 0x68, 0x00, 0x10, 0x00, 0x10, 0xC3 });
    const auto x86 = Classify32(pushRet32, disk32);
    ASSERT_TRUE(x86.has_value());
    EXPECT_EQ(ProloguePatch::Detour, x86->patch);
    EXPECT_EQ(0x10001000ULL, x86->destination);
}

TEST(ProcessEvasionDetector_Prologue, APlantedTrapIsABreakpointHook) {
    const auto disk = X64SyscallStub();
    for (const auto& trap : { std::vector<uint8_t>{ 0xCC }, std::vector<uint8_t>{ 0xCD, 0x2D },
                              std::vector<uint8_t>{ 0xF1 }, std::vector<uint8_t>{ 0x0F, 0x0B } }) {
        auto memory = disk;
        std::copy(trap.begin(), trap.end(), memory.begin() + kLead);
        const auto verdict = Classify(memory, disk);
        ASSERT_TRUE(verdict.has_value());
        EXPECT_EQ(ProloguePatch::Breakpoint, verdict->patch) << "trap byte 0x" << std::hex << int(trap[0]);
        EXPECT_TRUE(verdict->IsHook());
    }
}

TEST(ProcessEvasionDetector_Prologue, APatchThatReturnsAtOnceIsAnEarlyReturn) {
    // xor eax, eax; ret over NtQueryInformationProcess-style stubs: the call reports success
    // and does nothing, which is how anti-analysis code blinds a debugger query.
    const auto disk = X64SyscallStub();
    auto memory = disk;
    Put(memory, 0, { 0x33, 0xC0, 0xC3 });
    const auto verdict = Classify(memory, disk);
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::EarlyReturn, verdict->patch);
    EXPECT_TRUE(verdict->IsHook());
}

TEST(ProcessEvasionDetector_Prologue, AChangedSyscallNumberIsModifiedNotAHook) {
    const auto disk = X64SyscallStub();
    auto memory = disk;
    Put(memory, 4, { 0x27 });   // mov eax, 27h
    const auto verdict = Classify(memory, disk);
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::Modified, verdict->patch);
    EXPECT_FALSE(verdict->IsHook());
    EXPECT_EQ(4u, verdict->firstDifference);
}

TEST(ProcessEvasionDetector_Prologue, AJumpThatStaysInTheModuleIsModifiedNotAHook) {
    const auto disk = X64SyscallStub();
    auto memory = disk;
    const uint64_t inside = kModuleBase + 0x1000;
    Put(memory, 0, { 0xE9 });
    PutValue(memory, 1, static_cast<uint32_t>(static_cast<int32_t>(inside - (kExport + 5))), 4);
    const auto verdict = Classify(memory, disk);
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::Modified, verdict->patch);
    EXPECT_TRUE(verdict->destinationKnown);
    EXPECT_EQ(inside, verdict->destination);
}

TEST(ProcessEvasionDetector_Prologue, AHotPatchJumpIntoTheLeadBytesIsFollowed) {
    // The classic 32-bit hot patch: `jmp $-5` over `mov edi, edi`, and `jmp hook` in the
    // five padding bytes before the export. The short jump alone stays in the module.
    const auto disk = X86HotPatchWrapper();
    auto memory = disk;
    const uint64_t hook = 0x10001000ULL;
    memory.at(kLead - 5) = 0xE9;
    const uint32_t rel = static_cast<uint32_t>(hook - kExport32);
    for (size_t i = 0; i < 4; ++i) {
        memory.at(kLead - 4 + i) = static_cast<uint8_t>(rel >> (8 * i));
    }
    Put(memory, 0, { 0xEB, 0xF9 });

    const auto verdict = Classify32(memory, disk);
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::Detour, verdict->patch);
    EXPECT_EQ(hook, verdict->destination);
}

TEST(ProcessEvasionDetector_Prologue, ADifferenceOnlyBeforeTheExportIsNotItsHook) {
    const auto disk = X64ForwardingStub();
    auto memory = disk;
    memory.at(0) = 0x90;   // padding of the function before it
    const auto verdict = Classify(memory, disk);
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::Unmodified, verdict->patch);
}

TEST(ProcessEvasionDetector_Prologue, APatchThatLeavesTheFilesOwnJumpInPlaceIsModified) {
    // mov edi, edi replaced by xor eax, eax: the stub's own jmp [slot] follows, unchanged.
    // That jump is the file's code, not something the patch planted.
    const auto disk = X86HotPatchWrapper();
    auto memory = disk;
    Put(memory, 0, { 0x33, 0xC0 });
    const auto verdict = Classify32(memory, disk,
        [](uint64_t) -> std::optional<uint64_t> { return 0x10001000ULL; });
    ASSERT_TRUE(verdict.has_value());
    EXPECT_EQ(ProloguePatch::Modified, verdict->patch);
    EXPECT_FALSE(verdict->IsHook());
}

TEST(ProcessEvasionDetector_Prologue, AnIndirectJumpIsResolvedThroughTheTarget) {
    const auto disk = X64SyscallStub();
    auto memory = disk;
    Put(memory, 0, { 0xFF, 0x25, 0x00, 0x10, 0x00, 0x00 });   // jmp [rip+1000h]
    const uint64_t slot = kExport + 6 + 0x1000;

    const auto unreadable = Classify(memory, disk, [](uint64_t) -> std::optional<uint64_t> { return std::nullopt; });
    ASSERT_TRUE(unreadable.has_value());
    EXPECT_EQ(ProloguePatch::Detour, unreadable->patch);
    EXPECT_FALSE(unreadable->destinationKnown);

    uint64_t asked = 0;
    const auto resolved = Classify(memory, disk, [&](uint64_t address) -> std::optional<uint64_t> {
        asked = address;
        return kFarAway;
    });
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(slot, asked);
    EXPECT_EQ(ProloguePatch::Detour, resolved->patch);
    EXPECT_EQ(kFarAway, resolved->destination);

    const auto inside = Classify(memory, disk, [](uint64_t) -> std::optional<uint64_t> { return kModuleBase + 0x2000; });
    ASSERT_TRUE(inside.has_value());
    EXPECT_EQ(ProloguePatch::Modified, inside->patch);
}

TEST(ProcessEvasionDetector_Prologue, AMalformedWindowIsNotCompared) {
    const auto stub = X64ForwardingStub();
    std::vector<uint8_t> shorter(stub.begin(), stub.end() - 1);
    EXPECT_FALSE(Classify(stub, shorter).has_value());

    PrologueWindow window;
    window.memory = stub;
    window.disk = stub;
    window.entryOffset = stub.size();
    EXPECT_FALSE(ProcessEvasionDetector::ClassifyPrologue(window, true, kModuleBase, kModuleSize, {}).has_value());
}

TEST(ProcessEvasionDetector_StubSlot, TheSlotOfAForwardingStubIsFound) {
    const auto x64 = X64ForwardingStub();
    const auto slot = ProcessEvasionDetector::FindStubSlot(
        std::span<const uint8_t>(x64).subspan(kLead), true, kExport);
    ASSERT_TRUE(slot.has_value());
    EXPECT_EQ(kExport + 7 + 0x585D1, *slot);

    const auto x86 = X86HotPatchWrapper();
    const auto slot32 = ProcessEvasionDetector::FindStubSlot(
        std::span<const uint8_t>(x86).subspan(kLead), false, kExport32);
    ASSERT_TRUE(slot32.has_value());
    EXPECT_EQ(0x100816BCULL, *slot32);
}

TEST(ProcessEvasionDetector_StubSlot, CodeThatIsNoForwardingStubHasNoSlot) {
    const auto syscall = X64SyscallStub();
    EXPECT_FALSE(ProcessEvasionDetector::FindStubSlot(
        std::span<const uint8_t>(syscall).subspan(kLead), true, kExport).has_value());

    const auto callFirst = Window({ 0xFF, 0x15, 0x10, 0x00, 0x00, 0x00, 0xC3 });   // call [rip+10h]; ret
    EXPECT_FALSE(ProcessEvasionDetector::FindStubSlot(
        std::span<const uint8_t>(callFirst).subspan(kLead), true, kExport).has_value());

    const auto x86Syscall = Window({ 0xB8, 0x26, 0x00, 0x00, 0x00, 0xBA, 0x10, 0xA3, 0x33, 0x4B, 0xFF, 0xD2, 0xC2, 0x10, 0x00 });
    EXPECT_FALSE(ProcessEvasionDetector::FindStubSlot(
        std::span<const uint8_t>(x86Syscall).subspan(kLead), false, kExport32).has_value());
}

TEST(ProcessEvasionDetector_StubSlot, ASlotPointsIntoItsHostOrIsRedirected) {
    constexpr uint64_t hostBase = 0x00007FF820000000ULL;
    constexpr uint64_t hostSize = 0x00400000ULL;
    constexpr uint64_t fileValue = 0x000A2F30ULL;   // the file's hint/name RVA, unbound
    EXPECT_EQ(StubSlotState::Expected,
        ProcessEvasionDetector::ClassifyStubSlot(hostBase + 0x2C3A0, fileValue, hostBase, hostSize));
    EXPECT_EQ(StubSlotState::Redirected,
        ProcessEvasionDetector::ClassifyStubSlot(kFarAway, fileValue, hostBase, hostSize));
    EXPECT_EQ(StubSlotState::Redirected,
        ProcessEvasionDetector::ClassifyStubSlot(hostBase + hostSize, fileValue, hostBase, hostSize));
    EXPECT_EQ(StubSlotState::NotYetBound,
        ProcessEvasionDetector::ClassifyStubSlot(fileValue, fileValue, hostBase, hostSize));
    EXPECT_EQ(StubSlotState::Redirected,
        ProcessEvasionDetector::ClassifyStubSlot(hostBase + 0x10, fileValue, hostBase, 0));
}

TEST(ProcessEvasionDetector_Relocations, OnlyWholeSupportedEntriesAreApplied) {
    std::vector<uint8_t> bytes(24, 0);
    const uint32_t rva = 0x165E0;
    bytes[4] = 0x00; bytes[5] = 0x10; bytes[6] = 0x00; bytes[7] = 0x10;   // 10001000h
    bytes[12] = 0x00; bytes[13] = 0x10; bytes[14] = 0x00; bytes[15] = 0x80;
    bytes[16] = 0x01; bytes[17] = 0x00; bytes[18] = 0x00; bytes[19] = 0x00;   // 180001000h... as DIR64
    const std::vector<ImageRelocation> relocations = {
        { rva + 4, 3 },    // HIGHLOW
        { rva + 12, 10 },  // DIR64
        { rva + 20, 0 },   // ABSOLUTE padding
        { rva - 2, 3 },    // crosses the start
        { rva + 22, 3 },   // crosses the end
    };
    const int64_t delta = 0x66730000;
    ASSERT_TRUE(ProcessEvasionDetector::ApplyBaseRelocations(bytes, rva, relocations, delta));
    uint32_t highLow = 0;
    std::memcpy(&highLow, bytes.data() + 4, 4);
    EXPECT_EQ(0x76731000u, highLow);
    uint64_t dir64 = 0;
    std::memcpy(&dir64, bytes.data() + 12, 8);
    EXPECT_EQ(0x0000000180001000ULL + 0x66730000ULL, dir64);
    EXPECT_EQ(0, bytes[0]);
    EXPECT_EQ(0, bytes[22]);

    const std::vector<ImageRelocation> unsupported = { { rva + 8, 1 } };   // HIGH
    EXPECT_FALSE(ProcessEvasionDetector::ApplyBaseRelocations(bytes, rva, unsupported, delta));
}

TEST(ProcessEvasionDetector_Identity, HeaderIdentityIsReadAndCorruptionRefused) {
    const auto* base = reinterpret_cast<const uint8_t*>(GetModuleHandleW(L"kernel32.dll"));
    ASSERT_NE(nullptr, base);
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    const auto identity = ProcessEvasionDetector::ReadImageIdentity(std::span<const uint8_t>(base, 0x1000));
    ASSERT_TRUE(identity.has_value());
    EXPECT_EQ(nt->FileHeader.Machine, identity->machine);
    EXPECT_EQ(nt->FileHeader.TimeDateStamp, identity->timeDateStamp);
    EXPECT_EQ(nt->OptionalHeader.SizeOfImage, identity->sizeOfImage);
    EXPECT_EQ(nt->OptionalHeader.CheckSum, identity->checkSum);

    std::vector<uint8_t> corrupt(base, base + 0x1000);
    corrupt[dos->e_lfanew] = 'X';
    EXPECT_FALSE(ProcessEvasionDetector::ReadImageIdentity(corrupt).has_value());
    EXPECT_FALSE(ProcessEvasionDetector::ReadImageIdentity(std::span<const uint8_t>(base, 0x40)).has_value());
}

// ----------------------------------------------------------------------------
// Command lines, read the way powershell.exe and pwsh.exe read their parameters (task 435)
// ----------------------------------------------------------------------------
//
// Each host-side vector below was run against both hosts on this build with "exit 7"
// encoded: the positives exited 7, the negatives did not run the encoded command
// (build\ped1220\ps_params_probe.out.txt, ps_params_probe2.out.txt).

namespace {

constexpr const wchar_t* kWindowsPowerShell = L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
constexpr const wchar_t* kPowerShell7 = L"C:\\Program Files\\PowerShell\\7\\pwsh.exe";
const std::wstring kExit7 = L"ZQB4AGkAdAAgADcA";   // "exit 7", UTF-16LE, base64

PowerShellCommandLine Read(const wchar_t* image, const std::wstring& arguments) {
    return ProcessEvasionDetector::ReadPowerShellCommandLine(image, L"\"" + std::wstring(image) + L"\" " + arguments);
}

std::string Describe(const wchar_t* image, const std::wstring& arguments) {
    return Utils::StringUtils::ToNarrow(std::wstring(image) + L" " + arguments);
}

}  // namespace

TEST(ProcessEvasionDetector_CommandLine, EveryEncodedCommandSpellingTheHostsAcceptIsRead) {
    const std::vector<std::wstring> both = {
        L"-NoProfile -e " + kExit7, L"-NoProfile -ec " + kExit7, L"-NoProfile -en " + kExit7,
        L"-NoProfile -enc " + kExit7, L"-NoProfile -EncodedC " + kExit7, L"-NoProfile -EncodedCommand " + kExit7,
        L"-NoProfile -encoded " + kExit7, L"-NoProfile -E " + kExit7, L"-NoProfile /e " + kExit7,
        L"-NoProfile /enc " + kExit7, L"-NoProfile \u2013e " + kExit7, L"-NoProfile \u2014e " + kExit7,
        L"-NoProfile \u2015e " + kExit7,
        L"-NoProfile -ex Bypass -e " + kExit7, L"-NoProfile -ep Bypass -e " + kExit7,
        L"-NoProfile -w hidden -e " + kExit7, L"-NoProfile -wd C:\\ -e " + kExit7,
        L"-NoProfile -wo C:\\ -e " + kExit7, L"-NoProfile -inp text -e " + kExit7,
        L"-NoProfile -if text -e " + kExit7, L"-NoProfile -o text -e " + kExit7,
        L"-NoProfile -of text -e " + kExit7, L"-NoProfile -sta -e " + kExit7, L"-NoProfile -mta -e " + kExit7,
        L"-NoProfile -nol -e " + kExit7, L"-e " + kExit7 + L" -NoProfile -NonInteractive",
        L"-noni -nop -w hidden -enc " + kExit7,
        L"-NoProfile -e \"" + kExit7.substr(0, 8) + L" " + kExit7.substr(8) + L"\"",
    };
    for (const auto& arguments : both) {
        EXPECT_TRUE(Read(kWindowsPowerShell, arguments).encodedCommand) << Describe(kWindowsPowerShell, arguments);
        EXPECT_TRUE(Read(kPowerShell7, arguments).encodedCommand) << Describe(kPowerShell7, arguments);
    }
    // Windows PowerShell: -i is -InputFormat, -st is -Sta, and its native host reads -Version
    // from the first argument
    for (const std::wstring arguments : { L"-NoProfile -i text -e " + kExit7, L"-NoProfile -st -e " + kExit7,
                                          L"-NoProfile -imp -e " + kExit7, L"-Version 5.1 -NoProfile -e " + kExit7 }) {
        EXPECT_TRUE(Read(kWindowsPowerShell, arguments).encodedCommand) << Describe(kWindowsPowerShell, arguments);
    }
    // pwsh drops a second dash, and takes -Login, -CustomPipeName and -NoProfileLoadTime
    for (const std::wstring arguments : { L"-NoProfile --e " + kExit7, L"-NoProfile -l -e " + kExit7,
                                          L"-NoProfile -cus ped1220pipe -e " + kExit7,
                                          L"-NoProfile -noprofileloadtime -e " + kExit7 }) {
        EXPECT_TRUE(Read(kPowerShell7, arguments).encodedCommand) << Describe(kPowerShell7, arguments);
    }
    // Without an image path the program name decides
    EXPECT_TRUE(ProcessEvasionDetector::ReadPowerShellCommandLine(L"", L"pwsh -ec " + kExit7).encodedCommand);
    EXPECT_TRUE(ProcessEvasionDetector::ReadPowerShellCommandLine(
        L"", L"POWERSHELL -nop -w hidden -enc " + kExit7).IsObfuscated());
}

TEST(ProcessEvasionDetector_CommandLine, WhatIsNotTheHostsEncodedCommandIsNotOne) {
    // Measured: the host did not run the encoded value
    const std::vector<std::wstring> both = {
        L"-NoProfile -e:" + kExit7,                                  // not a parameter
        L"-NoProfile -ea " + kExit7,                                 // -EncodedArguments
        L"-NoProfile -f nonexistent-ped1220.ps1 -e " + kExit7,       // the script's own arguments
        L"-NoProfile -e not*base64",                                 // the host refuses the value
        L"-NoProfile -e " + kExit7.substr(0, kExit7.size() - 1),
        L"-NoProfile -? -e " + kExit7,                               // help only
    };
    for (const auto& arguments : both) {
        EXPECT_FALSE(Read(kWindowsPowerShell, arguments).encodedCommand) << Describe(kWindowsPowerShell, arguments);
        EXPECT_FALSE(Read(kPowerShell7, arguments).encodedCommand) << Describe(kPowerShell7, arguments);
    }
    // pwsh: -Version prints the version, an unknown parameter or a plain argument is the
    // script file, and -CommandWithArgs passes what follows its command to the command
    for (const std::wstring arguments : { L"-NoProfile -ver 5.1 -e " + kExit7, L"-NoProfile -zzz -e " + kExit7,
                                          L"-NoProfile exit3.ps1 -e " + kExit7, L"-NoProfile /-e " + kExit7,
                                          L"-NoProfile -cwa \"exit 3\" -e " + kExit7 }) {
        EXPECT_FALSE(Read(kPowerShell7, arguments).encodedCommand) << Describe(kPowerShell7, arguments);
    }
    // -Encoding is a cmdlet's parameter in the command text, and no spelling of -EncodedCommand
    const std::wstring encoding = L"-NoProfile -Command \"Get-Content C:\\x.txt -Encoding UTF8 | Out-File C:\\y.txt -Encoding ascii\"";
    EXPECT_FALSE(Read(kWindowsPowerShell, encoding).IsObfuscated());
    EXPECT_FALSE(Read(kPowerShell7, encoding).IsObfuscated());
    EXPECT_FALSE(ProcessEvasionDetector::ReadPowerShellCommandLine(
        L"C:\\tools\\conv.exe", L"conv.exe -Encoding utf8 in.txt").IsObfuscated());
}

TEST(ProcessEvasionDetector_CommandLine, AHiddenWindowAloneIsNotObfuscation) {
    const auto task = Read(kWindowsPowerShell, L"-NoProfile -WindowStyle Hidden -File C:\\ProgramData\\task.ps1");
    EXPECT_TRUE(task.hiddenWindow);
    EXPECT_FALSE(task.IsObfuscated());
    for (const std::wstring value : { L"h", L"hid", L"Hidden", L"1" }) {
        EXPECT_TRUE(Read(kWindowsPowerShell, L"-w " + value + L" -File x.ps1").hiddenWindow) << Utils::StringUtils::ToNarrow(value);
        EXPECT_TRUE(Read(kPowerShell7, L"-wi " + value + L" -File x.ps1").hiddenWindow) << Utils::StringUtils::ToNarrow(value);
    }
    EXPECT_FALSE(Read(kWindowsPowerShell, L"-w Normal -File x.ps1").hiddenWindow);
    // -ExecutionPolicy takes its value, so -w is still read as the host's
    EXPECT_TRUE(Read(kWindowsPowerShell, L"-ex Bypass -w hidden -File x.ps1").hiddenWindow);
    EXPECT_TRUE(Read(kWindowsPowerShell, L"-Version 5.1 -w hidden -File x.ps1").hiddenWindow);
    // Inside the command text, or another program's -w, is not the host's window
    EXPECT_FALSE(Read(kWindowsPowerShell, L"-c \"Start-Process notepad -WindowStyle Hidden\"").hiddenWindow);
    EXPECT_FALSE(ProcessEvasionDetector::ReadPowerShellCommandLine(
        L"C:\\Windows\\System32\\PING.EXE", L"ping.exe -n 1 -w 1 127.0.0.1").hiddenWindow);
    // With an encoded command it is named, and the encoded command convicts
    const auto both = Read(kWindowsPowerShell, L"-nop -w hidden -enc " + kExit7);
    EXPECT_TRUE(both.hiddenWindow);
    EXPECT_TRUE(both.IsObfuscated());
}

TEST(ProcessEvasionDetector_CommandLine, WrappersAndRenamedHostsPassAnEncodedCommandOn) {
    EXPECT_TRUE(ProcessEvasionDetector::ReadPowerShellCommandLine(L"C:\\Windows\\System32\\cmd.exe",
        L"cmd.exe /c \"powershell -nop -w hidden -enc " + kExit7 + L"\"").encodedCommand);
    EXPECT_TRUE(ProcessEvasionDetector::ReadPowerShellCommandLine(L"C:\\Windows\\System32\\schtasks.exe",
        L"schtasks.exe /create /tn x /tr \"powershell.exe -e " + kExit7 + L"\"").encodedCommand);
    EXPECT_TRUE(ProcessEvasionDetector::ReadPowerShellCommandLine(L"C:\\Users\\Public\\svc.exe",
        L"svc.exe -NoP -ec " + kExit7).encodedCommand);
    // A host's command text that passes one on
    EXPECT_TRUE(Read(kWindowsPowerShell, L"-c \"Start-Process powershell -ArgumentList '-enc','" + kExit7 + L"'\"").encodedCommand);

    // Other programs' -e and /e: the next argument is no base64 of UTF-16LE text
    for (const auto& [image, line] : std::vector<std::pair<std::wstring, std::wstring>>{
             { L"C:\\Windows\\System32\\findstr.exe", L"findstr.exe /e abcd notes.txt" },
             { L"C:\\Windows\\System32\\xcopy.exe", L"xcopy.exe /e /i C:\\a C:\\b" },
             { L"C:\\Windows\\System32\\Robocopy.exe", L"robocopy.exe C:\\a C:\\b /e" },
             { L"C:\\tools\\tool.exe", L"tool.exe -e QUJDRA==" },
             { L"C:\\Program Files\\Java\\bin\\java.exe", L"java.exe -ea -jar app.jar" } }) {
        EXPECT_FALSE(ProcessEvasionDetector::ReadPowerShellCommandLine(image, line).IsObfuscated())
            << Utils::StringUtils::ToNarrow(line);
    }
}

TEST(ProcessEvasionDetector_CommandLine, InlineBase64DecodingIsObfuscation) {
    EXPECT_TRUE(Read(kWindowsPowerShell,
        L"-c \"[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" + kExit7 + L"'))\"").base64Decode);
    EXPECT_TRUE(ProcessEvasionDetector::ReadPowerShellCommandLine(L"C:\\Windows\\System32\\cmd.exe",
        L"cmd /c powershell -c [System.Convert]::FromBase64String('" + kExit7 + L"')").IsObfuscated());
}

TEST(ProcessEvasionDetector_CommandLine, NoProfileAloneIsNotObfuscation) {
    // The Critical rule exists for an injection-capable process with an OBFUSCATED
    // command line. -NoProfile only skips the profile script.
    EXPECT_FALSE(Read(kWindowsPowerShell, L"-NoProfile -ExecutionPolicy Bypass -File C:\\ProgramData\\task.ps1").IsObfuscated());
    EXPECT_FALSE(Read(kPowerShell7, L"-nop -c Get-Date").IsObfuscated());
    EXPECT_FALSE(ProcessEvasionDetector::ReadPowerShellCommandLine(L"", L"").IsObfuscated());
}

// ----------------------------------------------------------------------------
// Live: this process and real children, compared with their own files
// ----------------------------------------------------------------------------

namespace {

/// A child process, terminated at scope exit.
class ChildProcess {
public:
    ChildProcess() = default;
    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;
    ~ChildProcess() {
        if (m_info.hProcess != nullptr) {
            TerminateProcess(m_info.hProcess, 1);
            WaitForSingleObject(m_info.hProcess, 5000);
            CloseHandle(m_info.hThread);
            CloseHandle(m_info.hProcess);
        }
    }

    bool Start(const std::wstring& image, const std::wstring& arguments, DWORD flags) {
        std::wstring commandLine = L"\"" + image + L"\" " + arguments;
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        return CreateProcessW(image.c_str(), commandLine.data(), nullptr, nullptr, FALSE,
                              flags | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &m_info) != FALSE;
    }

    [[nodiscard]] uint32_t Pid() const { return m_info.dwProcessId; }

private:
    PROCESS_INFORMATION m_info{};
};

std::wstring SystemFile(bool wow64, const wchar_t* name) {
    wchar_t directory[MAX_PATH] = {};
    const UINT length = wow64 ? GetSystemWow64DirectoryW(directory, MAX_PATH)
                              : GetSystemDirectoryW(directory, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return {};
    }
    return std::wstring(directory, length) + L"\\" + name;
}

/// Probed exports with code of their own in this process's ntdll.dll and kernel32.dll:
/// an export the loader forwards elsewhere resolves outside its module.
uint32_t ExportsWithCode() {
    const std::pair<const wchar_t*, std::vector<const char*>> probes[] = {
        { L"ntdll.dll", { "NtQueryInformationProcess", "NtCreateThreadEx", "NtAllocateVirtualMemory",
                          "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtReadVirtualMemory",
                          "NtOpenProcess", "NtClose", "NtQuerySystemInformation" } },
        { L"kernel32.dll", { "VirtualAlloc", "VirtualProtect", "CreateRemoteThread", "WriteProcessMemory",
                             "ReadProcessMemory", "OpenProcess", "IsDebuggerPresent", "GetTickCount" } },
    };
    uint32_t count = 0;
    for (const auto& [module, names] : probes) {
        const auto base = reinterpret_cast<uintptr_t>(GetModuleHandleW(module));
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
            base + reinterpret_cast<const IMAGE_DOS_HEADER*>(base)->e_lfanew);
        for (const char* name : names) {
            const auto address = reinterpret_cast<uintptr_t>(GetProcAddress(reinterpret_cast<HMODULE>(base), name));
            if (address >= base && address - base < nt->OptionalHeader.SizeOfImage) {
                ++count;
            }
        }
    }
    return count;
}

BOOL WINAPI ReplacementIsDebuggerPresent() {
    return FALSE;
}

/// Writes `mov rax, imm64; jmp rax` over kernel32!IsDebuggerPresent in this process and
/// puts the original bytes back at scope exit.
class PatchedExport {
public:
    PatchedExport() {
        m_target = reinterpret_cast<uint8_t*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsDebuggerPresent"));
        if (m_target == nullptr) {
            return;
        }
        std::memcpy(m_original.data(), m_target, m_original.size());
        // Room for the 12-byte patch: the 7-byte stub and the INT3 padding after it
        for (size_t i = 7; i < m_original.size(); ++i) {
            if (m_original[i] != 0xCC) {
                return;
            }
        }
        std::array<uint8_t, 12> patch = { 0x48, 0xB8 };
        const auto destination = reinterpret_cast<uint64_t>(&ReplacementIsDebuggerPresent);
        std::memcpy(patch.data() + 2, &destination, sizeof(destination));
        patch[10] = 0xFF;
        patch[11] = 0xE0;
        SIZE_T written = 0;
        m_applied = WriteProcessMemory(GetCurrentProcess(), m_target, patch.data(), patch.size(), &written) &&
                    written == patch.size();
    }
    PatchedExport(const PatchedExport&) = delete;
    PatchedExport& operator=(const PatchedExport&) = delete;
    ~PatchedExport() {
        if (m_applied) {
            SIZE_T written = 0;
            (void)WriteProcessMemory(GetCurrentProcess(), m_target, m_original.data(), m_original.size(), &written);
        }
    }
    [[nodiscard]] bool Applied() const { return m_applied; }

private:
    uint8_t* m_target = nullptr;
    std::array<uint8_t, 12> m_original{};
    bool m_applied = false;
};

}  // namespace

TEST(ProcessEvasionDetector_LiveHooks, ThisProcessMatchesItsModuleFiles) {
    ProcessEvasionDetector detector;
    InlineHookScan scan;
    EXPECT_FALSE(detector.DetectInlineHooks(GetCurrentProcessId(), scan));
    EXPECT_EQ(ExportsWithCode(), scan.exportsCompared);
    EXPECT_TRUE(scan.findings.empty()) << (scan.findings.empty() ? "" : Utils::StringUtils::ToNarrow(
        scan.findings.front().function + L" " + scan.findings.front().details));
    EXPECT_TRUE(scan.notEvaluated.empty()) << (scan.notEvaluated.empty() ? "" :
        Utils::StringUtils::ToNarrow(scan.notEvaluated.front()));
}

TEST(ProcessEvasionDetector_LiveHooks, APatchedExportOfThisProcessIsADetour) {
    ProcessEvasionDetector detector;
    {
        PatchedExport patch;
        if (!patch.Applied()) {
            GTEST_SKIP() << "kernel32!IsDebuggerPresent has no 12 bytes of stub and padding on this build";
        }
        InlineHookScan scan;
        EXPECT_TRUE(detector.DetectInlineHooks(GetCurrentProcessId(), scan));
        ASSERT_EQ(1u, scan.findings.size());
        EXPECT_EQ(L"kernel32.dll!IsDebuggerPresent", scan.findings[0].function);
        EXPECT_EQ(ProloguePatch::Detour, scan.findings[0].patch);
        EXPECT_EQ(reinterpret_cast<uint64_t>(&ReplacementIsDebuggerPresent), scan.findings[0].destination);
    }
    InlineHookScan restored;
    EXPECT_FALSE(detector.DetectInlineHooks(GetCurrentProcessId(), restored));
    EXPECT_TRUE(restored.findings.empty());
}

TEST(ProcessEvasionDetector_LiveHooks, TheForwardingStubsDoNotMarkThisProcessInjected) {
    // The old rule set hasInjection from the six kernel32 stubs in every x64 process, which
    // armed the Critical command-line rule in AnalyzeProcessInternal.
    ProcessEvasionDetector detector;
    ProcessInjectionInfo info;
    EXPECT_FALSE(detector.DetectInjection(GetCurrentProcessId(), info));
    EXPECT_TRUE(info.valid);
    EXPECT_FALSE(info.hasInjection);
}
TEST(ProcessEvasionDetector_LiveHooks, AWow64ProcessIsComparedWithItsOwn32BitFiles) {
    const std::wstring ping = SystemFile(true, L"PING.EXE");
    if (ping.empty() || GetFileAttributesW(ping.c_str()) == INVALID_FILE_ATTRIBUTES) {
        GTEST_SKIP() << "no WoW64 subsystem";
    }
    ChildProcess child;
    ASSERT_TRUE(child.Start(ping, L"-n 30 127.0.0.1", 0)) << GetLastError();

    ProcessEvasionDetector detector;
    InlineHookScan scan;
    const uint32_t expected = ExportsWithCode();
    for (int attempt = 0; attempt < 50; ++attempt) {   // until the child's loader has run
        (void)detector.DetectInlineHooks(child.Pid(), scan);
        if (scan.exportsCompared == expected && scan.notEvaluated.empty()) {
            break;
        }
        Sleep(100);
    }
    EXPECT_EQ(expected, scan.exportsCompared);
    EXPECT_TRUE(scan.findings.empty()) << (scan.findings.empty() ? "" : Utils::StringUtils::ToNarrow(
        scan.findings.front().function + L" " + scan.findings.front().details));
    EXPECT_TRUE(scan.notEvaluated.empty()) << (scan.notEvaluated.empty() ? "" :
        Utils::StringUtils::ToNarrow(scan.notEvaluated.front()));
}

TEST(ProcessEvasionDetector_LiveHooks, AHookPatchedIntoAChildIsAHighDetection) {
    // The injector case end to end: a running child's kernel32!IsDebuggerPresent is patched
    // the way a hooking library does it, and the full analysis must report it and mark the
    // process injected.
    ChildProcess child;
    ASSERT_TRUE(child.Start(SystemFile(false, L"PING.EXE"), L"-n 30 127.0.0.1", 0)) << GetLastError();
    ProcessEvasionDetector detector;
    ASSERT_TRUE(detector.Initialize());
    InlineHookScan before;
    for (int attempt = 0; attempt < 50 && before.exportsCompared != ExportsWithCode(); ++attempt) {
        (void)detector.DetectInlineHooks(child.Pid(), before);
        Sleep(100);
    }
    ASSERT_EQ(ExportsWithCode(), before.exportsCompared);

    // System DLLs share one base per boot, so this process's export address is the child's
    auto* target = reinterpret_cast<uint8_t*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsDebuggerPresent"));
    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_VM_READ, FALSE, child.Pid());
    ASSERT_NE(nullptr, process);
    std::array<uint8_t, 12> childBytes{};
    SIZE_T done = 0;
    ASSERT_TRUE(ReadProcessMemory(process, target, childBytes.data(), childBytes.size(), &done));
    ASSERT_EQ(0, std::memcmp(childBytes.data(), target, childBytes.size()));
    std::array<uint8_t, 12> patch = { 0x48, 0xB8 };
    std::memcpy(patch.data() + 2, &kFarAway, sizeof(kFarAway));
    patch[10] = 0xFF;
    patch[11] = 0xE0;
    const BOOL written = WriteProcessMemory(process, target, patch.data(), patch.size(), &done);
    CloseHandle(process);
    ASSERT_TRUE(written);

    ProcessEvasionAnalysisConfig config;
    config.flags = ProcessAnalysisFlags::Default | ProcessAnalysisFlags::DeepAnalysis;
    config.enableDeepScan = true;
    config.timeoutMs = 0;
    const ProcessEvasionResult result = detector.AnalyzeProcess(child.Pid(), config);
    EXPECT_TRUE(result.injectionInfo.hasInjection);
    const auto hook = std::find_if(result.detectedTechniques.begin(), result.detectedTechniques.end(),
        [](const ProcessDetectedTechnique& t) { return t.technique == ProcessEvasionTechnique::CODE_InlineHooking; });
    ASSERT_NE(result.detectedTechniques.end(), hook);
    EXPECT_EQ(ProcessEvasionSeverity::High, hook->severity);
    EXPECT_NE(std::wstring::npos, hook->technicalDetails.find(L"kernel32.dll!IsDebuggerPresent"));
}
TEST(ProcessEvasionDetector_LiveHooks, AProcessFrozenAtCreationIsNotEvaluated) {
    ChildProcess child;
    ASSERT_TRUE(child.Start(SystemFile(false, L"PING.EXE"), L"-n 1 127.0.0.1", CREATE_SUSPENDED)) << GetLastError();

    ProcessEvasionDetector detector;
    InlineHookScan scan;
    EXPECT_FALSE(detector.DetectInlineHooks(child.Pid(), scan));
    EXPECT_EQ(0u, scan.exportsCompared);
    EXPECT_TRUE(scan.findings.empty());
    EXPECT_FALSE(scan.notEvaluated.empty());
}

// ============================================================================
// TLS CALLBACK, TOKEN AND IMPORT EVIDENCE (task 418)
// ============================================================================

namespace {

/// A small image laid out by RVA: code at 0x1000, import slots at 0x3000, .pdata at 0x2000.
class FakeImage {
public:
    explicit FakeImage(bool is64Bit) : m_is64Bit(is64Bit), m_bytes(0x4000, 0xCC) {}

    void Code(uint32_t rva, std::span<const uint8_t> code) {
        std::copy(code.begin(), code.end(), m_bytes.begin() + rva);
    }
    void Code(uint32_t rva, std::initializer_list<uint8_t> code) {
        Code(rva, std::span<const uint8_t>(code.begin(), code.size()));
    }
    void Put32(uint32_t rva, uint32_t value) { std::memcpy(m_bytes.data() + rva, &value, sizeof(value)); }
    void Import(uint32_t slotRva, std::string name) { m_imports[slotRva] = std::move(name); }
    void ExceptionDirectory(uint32_t rva, uint32_t size) { m_pdataRva = rva; m_pdataSize = size; }

    [[nodiscard]] uint64_t Base() const { return m_is64Bit ? 0x140000000ULL : 0x400000ULL; }

    [[nodiscard]] ImageCodeView View() const {
        ImageCodeView view;
        view.is64Bit = m_is64Bit;
        view.imageBase = Base();
        view.sizeOfImage = static_cast<uint32_t>(m_bytes.size());
        view.exceptionDirectoryRva = m_pdataRva;
        view.exceptionDirectorySize = m_pdataSize;
        view.importSlots = m_imports;
        view.read = [this](uint32_t rva, uint8_t* out, size_t size) -> size_t {
            if (rva >= m_bytes.size()) return 0;
            const size_t count = std::min(size, m_bytes.size() - rva);
            std::memcpy(out, m_bytes.data() + rva, count);
            return count;
        };
        return view;
    }

    [[nodiscard]] std::vector<std::wstring> Findings(uint32_t callbackRva = 0x1000) const {
        const uint64_t callback = Base() + callbackRva;
        return ProcessEvasionDetector::FindTlsCallbackAntiDebug(View(), std::span<const uint64_t>(&callback, 1));
    }

private:
    bool m_is64Bit;
    std::vector<uint8_t> m_bytes;
    std::unordered_map<uint32_t, std::string> m_imports;
    uint32_t m_pdataRva = 0;
    uint32_t m_pdataSize = 0;
};

/// mov rax, gs:[60h] - the PEB, through the TEB
constexpr std::array<uint8_t, 9> kLoadPeb64 = { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00 };

/// x64 SEH metadata for a function at 0x1000-0x1040 with one scope [0x1000, 0x1010)
void AddScope(FakeImage& image, uint32_t jumpTarget) {
    image.Put32(0x2000, 0x1000);            // RUNTIME_FUNCTION.BeginAddress
    image.Put32(0x2004, 0x1040);            // EndAddress
    image.Put32(0x2008, 0x2100);            // UnwindInfoAddress
    image.Code(0x2100, { 0x09, 0x00, 0x00, 0x00 });   // version 1, UNW_FLAG_EHANDLER, no codes
    image.Put32(0x2104, 0x1F00);            // the language handler (__C_specific_handler)
    image.Put32(0x2108, 1);                 // C_SCOPE_TABLE.Count
    image.Put32(0x210C, 0x1000);            // ScopeRecord.BeginAddress
    image.Put32(0x2110, 0x1010);            // EndAddress
    image.Put32(0x2114, 1);                 // HandlerAddress (EXCEPTION_EXECUTE_HANDLER)
    image.Put32(0x2118, jumpTarget);        // JumpTarget: 0 for __finally
    image.ExceptionDirectory(0x2000, 12);
}

}  // namespace

TEST(ProcessEvasionDetector_TlsCallbacks, ACallbackWithoutAntiDebugCodeIsNotEvidence) {
    FakeImage image(true);
    // sub rsp, 28h; xor eax, eax; add rsp, 28h; ret - with INT3 padding after the RET
    image.Code(0x1000, { 0x48, 0x83, 0xEC, 0x28, 0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3 });
    EXPECT_TRUE(image.Findings().empty());

    // The PEB is read, but a field no debugger check uses (ImageBaseAddress, +10h)
    FakeImage otherField(true);
    otherField.Code(0x1000, kLoadPeb64);
    otherField.Code(0x1009, { 0x48, 0x8B, 0x40, 0x10, 0xC3 });
    EXPECT_TRUE(otherField.Findings().empty());

    // An import that asks nothing about a debugger
    FakeImage tickCount(true);
    tickCount.Import(0x3000, "GetTickCount");
    tickCount.Code(0x1000, { 0xFF, 0x15, 0xFA, 0x1F, 0x00, 0x00, 0xC3 });   // call [rip+1FFAh] -> 0x3000
    EXPECT_TRUE(tickCount.Findings().empty());

    // A callback address outside the image
    EXPECT_TRUE(image.Findings(0x8000).empty());
}

TEST(ProcessEvasionDetector_TlsCallbacks, APebDebugFieldReadIsEvidence) {
    for (const auto& read : { std::vector<uint8_t>{ 0x0F, 0xB6, 0x40, 0x02 },            // movzx eax, byte ptr [rax+2]
                              std::vector<uint8_t>{ 0x80, 0x78, 0x02, 0x00 },            // cmp byte ptr [rax+2], 0
                              std::vector<uint8_t>{ 0x8B, 0x80, 0xBC, 0x00, 0x00, 0x00 } }) {  // mov eax, [rax+0BCh]
        FakeImage image(true);
        image.Code(0x1000, kLoadPeb64);
        std::vector<uint8_t> rest = read;
        rest.push_back(0xC3);
        image.Code(0x1009, rest);
        const auto findings = image.Findings();
        ASSERT_EQ(1u, findings.size()) << "field read opcode 0x" << std::hex << int(read[0]);
        EXPECT_NE(std::wstring::npos, findings[0].find(L"reads PEB+0x"));
    }

    // x86: mov eax, fs:[30h] in its moffs form; movzx eax, byte ptr [eax+2]
    FakeImage x86(false);
    x86.Code(0x1000, { 0x64, 0xA1, 0x30, 0x00, 0x00, 0x00, 0x0F, 0xB6, 0x40, 0x02, 0xC3 });
    EXPECT_EQ(1u, x86.Findings().size());
}

TEST(ProcessEvasionDetector_TlsCallbacks, APebFieldReadFarFromTheLoadIsNotEvidence) {
    FakeImage image(true);
    image.Code(0x1000, kLoadPeb64);
    image.Code(0x1009, { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x0F, 0xB6, 0x40, 0x02, 0xC3 });
    EXPECT_TRUE(image.Findings().empty());
}

TEST(ProcessEvasionDetector_TlsCallbacks, ADebuggerQueryThroughTheImportTableIsEvidence) {
    FakeImage call(true);
    call.Import(0x3000, "IsDebuggerPresent");
    call.Code(0x1000, { 0xFF, 0x15, 0xFA, 0x1F, 0x00, 0x00, 0x85, 0xC0, 0xC3 });   // call [rip+1FFAh]
    EXPECT_EQ(1u, call.Findings().size());

    FakeImage load(true);   // mov rax, [rip+1FF9h]; call rax
    load.Import(0x3000, "NtQueryInformationProcess");
    load.Code(0x1000, { 0x48, 0x8B, 0x05, 0xF9, 0x1F, 0x00, 0x00, 0xFF, 0xD0, 0xC3 });
    EXPECT_EQ(1u, load.Findings().size());

    FakeImage x86(false);   // call dword ptr [403000h]
    x86.Import(0x3000, "CheckRemoteDebuggerPresent");
    x86.Code(0x1000, { 0xFF, 0x15, 0x00, 0x30, 0x40, 0x00, 0xC3 });
    EXPECT_EQ(1u, x86.Findings().size());
}

TEST(ProcessEvasionDetector_TlsCallbacks, DebugTrapsAreEvidence) {
    FakeImage int2d(true);
    int2d.Code(0x1000, { 0xCD, 0x2D, 0x31, 0xC0, 0xC3 });
    EXPECT_EQ(1u, int2d.Findings().size());

    FakeImage icebp(true);
    icebp.Code(0x1000, { 0xF1, 0xC3 });
    EXPECT_EQ(1u, icebp.Findings().size());
}

TEST(ProcessEvasionDetector_TlsCallbacks, ATrapCountsOnlyWhereAHandlerResumesAfterIt) {
    FakeImage inExcept(true);   // INT3 inside an __except scope
    inExcept.Code(0x1000, { 0xCC });
    AddScope(inExcept, 0x1020);
    EXPECT_EQ(1u, inExcept.Findings().size());

    FakeImage inFinally(true);  // the same scope as a __finally
    inFinally.Code(0x1000, { 0xCC });
    AddScope(inFinally, 0);
    EXPECT_TRUE(inFinally.Findings().empty());

    FakeImage noScope(true);    // no unwind data at all
    noScope.Code(0x1000, { 0x0F, 0x0B });
    EXPECT_TRUE(noScope.Findings().empty());

    FakeImage x86Frame(false);  // mov fs:[0], esp; int3
    x86Frame.Code(0x1000, { 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, 0xCC });
    EXPECT_EQ(1u, x86Frame.Findings().size());

    FakeImage x86Moffs(false);  // mov fs:[0], eax in its moffs form; ud2
    x86Moffs.Code(0x1000, { 0x64, 0xA3, 0x00, 0x00, 0x00, 0x00, 0x0F, 0x0B });
    EXPECT_EQ(1u, x86Moffs.Findings().size());
}

TEST(ProcessEvasionDetector_TlsCallbacks, TheNoReturnMarkerAfterACallIsNotATrap) {
    FakeImage x86(false);   // mov fs:[0], esp; call 1100h; int3 - the INT3 is unreachable
    x86.Code(0x1000, { 0x64, 0x89, 0x25, 0x00, 0x00, 0x00, 0x00, 0xE8, 0xF4, 0x00, 0x00, 0x00, 0xCC });
    x86.Code(0x1100, { 0xC3 });
    EXPECT_TRUE(x86.Findings().empty());

    FakeImage x64(true);    // call 1100h; ud2 inside an __except scope
    x64.Code(0x1000, { 0xE8, 0xFB, 0x00, 0x00, 0x00, 0x0F, 0x0B });
    x64.Code(0x1100, { 0xC3 });
    AddScope(x64, 0x1020);
    EXPECT_TRUE(x64.Findings().empty());
}

TEST(ProcessEvasionDetector_TlsCallbacks, OneLevelOfCalleesIsExamined) {
    FakeImage direct(true);   // call 1100h; ret / 1100h: PEB.BeingDebugged read
    direct.Code(0x1000, { 0xE8, 0xFB, 0x00, 0x00, 0x00, 0xC3 });
    direct.Code(0x1100, kLoadPeb64);
    direct.Code(0x1109, { 0x0F, 0xB6, 0x40, 0x02, 0xC3 });
    EXPECT_EQ(1u, direct.Findings().size());

    FakeImage deeper(true);   // call 1100h / 1100h: call 1200h / 1200h: the read
    deeper.Code(0x1000, { 0xE8, 0xFB, 0x00, 0x00, 0x00, 0xC3 });
    deeper.Code(0x1100, { 0xE8, 0xFB, 0x00, 0x00, 0x00, 0xC3 });
    deeper.Code(0x1200, kLoadPeb64);
    deeper.Code(0x1209, { 0x0F, 0xB6, 0x40, 0x02, 0xC3 });
    EXPECT_TRUE(deeper.Findings().empty());
}

TEST(ProcessEvasionDetector_Privilege, OnlyAnEnablementBetweenSamplesIsAcquisition) {
    const PrivilegeSample absent{ false, 0 };
    const PrivilegeSample disabled{ true, 0 };
    const PrivilegeSample enabled{ true, SE_PRIVILEGE_ENABLED };
    const PrivilegeSample systemDefault{ true, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
    const PrivilegeSample defaultButOff{ true, SE_PRIVILEGE_ENABLED_BY_DEFAULT };

    // A first sample is a baseline, whatever it says: a SYSTEM token holds it enabled by default
    EXPECT_FALSE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(std::nullopt, systemDefault));
    EXPECT_FALSE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(std::nullopt, enabled));
    EXPECT_FALSE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(systemDefault, systemDefault));
    EXPECT_FALSE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(disabled, disabled));
    EXPECT_FALSE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(enabled, disabled));
    EXPECT_FALSE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(disabled, defaultButOff));

    // AdjustTokenPrivileges between two samples, or a token that gained it
    EXPECT_TRUE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(disabled, enabled));
    EXPECT_TRUE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(defaultButOff, systemDefault));
    EXPECT_TRUE(ProcessEvasionDetector::IsRuntimePrivilegeEnablement(absent, enabled));
}

namespace {

std::wstring ThisExecutable() {
    wchar_t path[MAX_PATH] = {};
    const DWORD length = GetModuleFileNameW(nullptr, path, MAX_PATH);
    return (length == 0 || length >= MAX_PATH) ? std::wstring() : std::wstring(path, length);
}

bool HasTechnique(const ProcessEvasionResult& result, ProcessEvasionTechnique technique) {
    return std::any_of(result.detectedTechniques.begin(), result.detectedTechniques.end(),
        [technique](const ProcessDetectedTechnique& t) { return t.technique == technique; });
}

}  // namespace

TEST(ProcessEvasionDetector_LiveEvidence, AProcessAtCreationIsNotConvictedOnImportsTlsOrToken) {
    // This test binary imports WriteProcessMemory (PatchedExport) and the CRT's
    // QueryPerformanceCounter and IsDebuggerPresent. Frozen at creation, the way the kernel
    // holds a process while it waits for a verdict, it has run none of its code.
    const std::wstring image = ThisExecutable();
    ASSERT_FALSE(image.empty());
    ChildProcess child;
    ASSERT_TRUE(child.Start(image, L"--gtest_list_tests", CREATE_SUSPENDED)) << GetLastError();

    ProcessEvasionDetector detector;
    ASSERT_TRUE(detector.Initialize());
    ProcessEvasionAnalysisConfig config;
    config.flags = ProcessAnalysisFlags::Default | ProcessAnalysisFlags::DeepAnalysis;
    config.enableDeepScan = true;
    config.timeoutMs = 0;
    const ProcessEvasionResult result = detector.AnalyzeProcess(child.Pid(), config);

    EXPECT_FALSE(HasTechnique(result, ProcessEvasionTechnique::CODE_CrossProcessWrite));
    EXPECT_FALSE(HasTechnique(result, ProcessEvasionTechnique::ANTI_TLSCallbackAntiDebug));
    EXPECT_FALSE(HasTechnique(result, ProcessEvasionTechnique::PRIV_SeDebugPrivilege));
    EXPECT_FALSE(result.antiDebugInfo.hasAntiDebug);
    EXPECT_FALSE(result.isEvasive);
    EXPECT_TRUE(std::any_of(result.injectionCapableImports.begin(), result.injectionCapableImports.end(),
        [](const std::wstring& entry) { return entry.find(L"WriteProcessMemory") != std::wstring::npos; }))
        << "the imports stay on the result as context";

    std::vector<std::wstring> evidence;
    const auto callbacks = ProcessEvasionDetector::FindTlsCallbackAntiDebugInFile(image, evidence);
    ASSERT_TRUE(callbacks.has_value());
    EXPECT_TRUE(evidence.empty());
}

TEST(ProcessEvasionDetector_LiveEvidence, AnEnablementBetweenTwoAnalysesIsReported) {
    ChildProcess child;
    ASSERT_TRUE(child.Start(SystemFile(false, L"PING.EXE"), L"-n 1 127.0.0.1", CREATE_SUSPENDED)) << GetLastError();
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, child.Pid());
    ASSERT_NE(nullptr, process);
    HANDLE token = nullptr;
    const BOOL opened = OpenProcessToken(process, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token);
    CloseHandle(process);
    ASSERT_TRUE(opened);

    ProcessEvasionDetector detector;
    AntiDebugInfo first;
    (void)detector.DetectAntiDebug(child.Pid(), first);
    EXPECT_FALSE(first.debugPrivilegeEnabledAtRuntime) << "a first sample is a baseline";

    TOKEN_PRIVILEGES enable{};
    enable.PrivilegeCount = 1;
    enable.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    const bool adjusted = LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &enable.Privileges[0].Luid) &&
        AdjustTokenPrivileges(token, FALSE, &enable, 0, nullptr, nullptr) && GetLastError() == ERROR_SUCCESS;
    CloseHandle(token);
    if (!adjusted) {
        GTEST_SKIP() << "this token holds no SeDebugPrivilege to enable (not elevated)";
    }

    AntiDebugInfo second;
    (void)detector.DetectAntiDebug(child.Pid(), second);
    EXPECT_TRUE(second.debugPrivilegeEnabledAtRuntime);
}

// ============================================================================
// A TRUNCATED ANALYSIS (task 420)
// ============================================================================
//
// A pass the deadline cut short examined only part of the process. It must say so and must
// not be cached, or it is returned as the final verdict for that pid until the TTL expires.
// The target is a child: an analysis of this process itself would suspend the calling
// thread (CheckHardwareBreakpoints suspends every thread of its target).

TEST(ProcessEvasionDetector_Truncation, ATruncatedAnalysisIsNeitherCompleteNorCached) {
    ChildProcess child;
    ASSERT_TRUE(child.Start(SystemFile(false, L"PING.EXE"), L"-n 30 127.0.0.1", 0)) << GetLastError();
    ProcessEvasionDetector detector;
    ASSERT_TRUE(detector.Initialize());
    ProcessEvasionAnalysisConfig config;
    config.flags = ProcessAnalysisFlags::Default | ProcessAnalysisFlags::DeepAnalysis;
    config.enableDeepScan = true;
    config.timeoutMs = 1;   // spent by the injection stage, which always runs whole

    const ProcessEvasionResult cut = detector.AnalyzeProcess(child.Pid(), config);
    ASSERT_TRUE(cut.analysisTruncated) << "the injection stage alone takes more than 1 ms";
    EXPECT_FALSE(cut.analysisComplete);
    EXPECT_FALSE(detector.GetCachedResult(child.Pid()).has_value());
    EXPECT_FALSE(detector.AnalyzeProcess(child.Pid(), config).fromCache)
        << "a truncated pass was returned as the final verdict";

    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, child.Pid());
    ASSERT_NE(nullptr, process);
    const ProcessEvasionResult byHandle = detector.AnalyzeProcess(process, config);
    CloseHandle(process);
    ASSERT_TRUE(byHandle.analysisTruncated);
    EXPECT_FALSE(byHandle.analysisComplete);

    config.timeoutMs = 0;
    const ProcessEvasionResult full = detector.AnalyzeProcess(child.Pid(), config);
    EXPECT_FALSE(full.analysisTruncated);
    EXPECT_TRUE(full.analysisComplete);
    EXPECT_TRUE(detector.GetCachedResult(child.Pid()).has_value());
    EXPECT_TRUE(detector.AnalyzeProcess(child.Pid(), config).fromCache);
}

// ============================================================================
// IMPORT-SLOT EVIDENCE (task 421)
// ============================================================================
//
// A slot holds exactly the export the loader binds it to - through API-set contracts and
// forwarders - or it was rewritten; only an application's own module may take one over.

namespace {

/// A contract of a synthetic API-set schema: its name without ".dll" and its values, the
/// first the default host, the rest (importer, host) exceptions
struct SchemaContract {
    std::wstring name;
    std::vector<std::pair<std::wstring, std::wstring>> values;
};

/// The version-6 layout the kernel maps from apisetschema.dll: a 28-byte header, 24-byte
/// entries, 20-byte values and UTF-16 names, all by offset from the start
std::vector<uint8_t> BuildApiSetSchema(const std::vector<SchemaContract>& contracts) {
    std::vector<uint8_t> out(28 + 24 * contracts.size());
    const auto put32 = [&](size_t at, size_t value) {
        const auto v = static_cast<uint32_t>(value);
        std::memcpy(out.data() + at, &v, sizeof(v));
    };
    const auto addText = [&](const std::wstring& text) {
        const size_t at = out.size();
        out.resize(out.size() + text.size() * sizeof(wchar_t));
        std::memcpy(out.data() + at, text.data(), text.size() * sizeof(wchar_t));
        return at;
    };
    put32(0, 6);
    put32(12, contracts.size());
    put32(16, 28);
    for (size_t i = 0; i < contracts.size(); ++i) {
        const auto& contract = contracts[i];
        const size_t nameAt = addText(contract.name);
        const size_t valuesAt = out.size();
        out.resize(out.size() + 20 * contract.values.size());
        for (size_t j = 0; j < contract.values.size(); ++j) {
            const size_t importerAt = addText(contract.values[j].first);
            const size_t hostAt = addText(contract.values[j].second);
            const size_t value = valuesAt + 20 * j;
            put32(value + 4, importerAt);
            put32(value + 8, contract.values[j].first.size() * sizeof(wchar_t));
            put32(value + 12, hostAt);
            put32(value + 16, contract.values[j].second.size() * sizeof(wchar_t));
        }
        const size_t entry = 28 + 24 * i;
        put32(entry + 4, nameAt);
        put32(entry + 8, contract.name.size() * sizeof(wchar_t));
        put32(entry + 12, contract.name.rfind(L'-') * sizeof(wchar_t));
        put32(entry + 16, valuesAt);
        put32(entry + 20, contract.values.size());
    }
    return out;
}

/// The regular imports of an image file, and the IAT slot RVA of one of them by name
struct FileImports {
    uint32_t count = 0;
    std::optional<uint32_t> slot;
};

FileImports ImportsOf(const std::wstring& path, const std::string& function) {
    FileImports out;
    PEParser::PEParser parser;
    PEParser::PEInfo info;
    std::vector<PEParser::ImportInfo> imports;
    if (!parser.ParseFile(path, info, nullptr) || !parser.ParseImports(imports, nullptr)) {
        return out;
    }
    for (const auto& dll : imports) {
        if (dll.isDelayLoad) continue;
        for (const auto& imported : dll.functions) {
            ++out.count;
            if (!imported.byOrdinal && imported.name == function) out.slot = static_cast<uint32_t>(imported.iatRva);
        }
    }
    return out;
}

/// Writes into a child's read-only data the way an import-table hook does: the page made
/// writable for the write (WriteProcessMemory refuses read-only data), its protection put back
bool WriteReadOnly(HANDLE process, uint64_t address, const void* data, size_t size) {
    DWORD old = 0;
    if (!VirtualProtectEx(process, reinterpret_cast<void*>(address), size, PAGE_READWRITE, &old)) {
        return false;
    }
    SIZE_T done = 0;
    const BOOL written = WriteProcessMemory(process, reinterpret_cast<void*>(address), data, size, &done);
    DWORD ignored = 0;
    (void)VirtualProtectEx(process, reinterpret_cast<void*>(address), size, old, &ignored);
    return written && done == size;
}

const ImportSlotFinding* FindingFor(const ImportSlotScan& scan, const std::wstring& import) {
    for (const auto& finding : scan.findings) {
        if (finding.import == import) return &finding;
    }
    return nullptr;
}

std::string FirstOf(const ImportSlotScan& scan) {
    if (!scan.findings.empty()) {
        return Utils::StringUtils::ToNarrow(scan.findings.front().import + L" -> " + scan.findings.front().destinationModule);
    }
    return scan.notEvaluated.empty() ? std::string() : Utils::StringUtils::ToNarrow(scan.notEvaluated.front());
}

}  // namespace

TEST(ProcessEvasionDetector_ImportSlots, ASlotHoldsItsExportOrWasRewritten) {
    constexpr uint64_t bound = kModuleBase + 0x33160;
    constexpr uint64_t thunk = 0x5A3C2;   // the file's hint/name RVA, before binding
    EXPECT_EQ(ImportSlotState::Bound, ProcessEvasionDetector::ClassifyImportSlot(bound, thunk, bound));
    EXPECT_EQ(ImportSlotState::NotYetBound, ProcessEvasionDetector::ClassifyImportSlot(thunk, thunk, bound));
    EXPECT_EQ(ImportSlotState::Redirected, ProcessEvasionDetector::ClassifyImportSlot(kFarAway, thunk, bound));
    EXPECT_EQ(ImportSlotState::Redirected, ProcessEvasionDetector::ClassifyImportSlot(bound + 0x10, thunk, bound));
    // An image prebound where it loaded holds its export in the file already
    EXPECT_EQ(ImportSlotState::Bound, ProcessEvasionDetector::ClassifyImportSlot(bound, bound, bound));
}

TEST(ProcessEvasionDetector_ImportSlots, AContractResolvesToItsHostForTheImporter) {
    const auto schema = BuildApiSetSchema({
        { L"api-ms-win-core-processthreads-l1-1-3", { { L"", L"kernel32.dll" }, { L"kernel32.dll", L"kernelbase.dll" } } },
        { L"api-ms-win-core-synch-l1-2-1", { { L"", L"kernelbase.dll" } } },
        { L"ext-ms-win-ntos-ksr-l1-1-5", {} },
    });
    // The version after the last hyphen is not matched, case is not, ".dll" is optional
    EXPECT_EQ(L"kernel32.dll", ProcessEvasionDetector::ResolveApiSetHost(
        schema, L"api-ms-win-core-processthreads-l1-1-0.dll", L"ping.exe").value_or(L"?"));
    EXPECT_EQ(L"kernelbase.dll", ProcessEvasionDetector::ResolveApiSetHost(
        schema, L"API-MS-Win-Core-ProcessThreads-L1-1-1.dll", L"KERNEL32.DLL").value_or(L"?"))
        << "an importer named in the exceptions gets its own host";
    EXPECT_EQ(L"kernelbase.dll", ProcessEvasionDetector::ResolveApiSetHost(
        schema, L"api-ms-win-core-synch-l1-2-0", L"ping.exe").value_or(L"?"));
    // No host, an unknown contract, and a schema of another version resolve to nothing
    EXPECT_EQ(L"", ProcessEvasionDetector::ResolveApiSetHost(schema, L"ext-ms-win-ntos-ksr-l1-1-5.dll", L"x.exe").value_or(L"?"));
    EXPECT_EQ(L"", ProcessEvasionDetector::ResolveApiSetHost(schema, L"api-ms-win-core-file-l1-1-0.dll", L"x.exe").value_or(L"?"));
    EXPECT_EQ(L"", ProcessEvasionDetector::ResolveApiSetHost(
        std::vector<uint8_t>(28, 0), L"api-ms-win-core-synch-l1-2-0", L"x.exe").value_or(L"?"));
    // A DLL name is no contract
    EXPECT_FALSE(ProcessEvasionDetector::ResolveApiSetHost(schema, L"kernel32.dll", L"ping.exe").has_value());
}

TEST(ProcessEvasionDetector_ImportSlots, OnlyAnApplicationsOwnModuleMayTakeItsImportOver) {
    const std::wstring dir = L"C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\159.0.4402.72\\";
    const std::vector<std::wstring> imported = { L"msedge_elf.dll", L"KERNEL32.dll", L"ntdll.dll" };
    const std::wstring image = dir + L"msedgewebview2.exe";
    EXPECT_TRUE(ProcessEvasionDetector::IsApplicationOwnModule(image, dir + L"MSEDGE_ELF.DLL", imported, L"C:\\Windows"));
    EXPECT_FALSE(ProcessEvasionDetector::IsApplicationOwnModule(image, dir + L"plugin.dll", imported, L"C:\\Windows"))
        << "not a DLL the image imports";
    EXPECT_FALSE(ProcessEvasionDetector::IsApplicationOwnModule(image, L"C:\\Users\\Public\\msedge_elf.dll", imported, L"C:\\Windows"));
    EXPECT_FALSE(ProcessEvasionDetector::IsApplicationOwnModule(image, dir + L"sub\\msedge_elf.dll", imported, L"C:\\Windows"));
    // A system binary shares its directory with every system DLL
    const std::vector<std::wstring> pingImports = { L"IPHLPAPI.DLL", L"msvcrt.dll" };
    EXPECT_FALSE(ProcessEvasionDetector::IsApplicationOwnModule(L"C:\\Windows\\System32\\PING.EXE",
        L"C:\\Windows\\System32\\IPHLPAPI.DLL", pingImports, L"C:\\WINDOWS\\"));
}

TEST(ProcessEvasionDetector_ImportSlots, EverySlotOfThisProcessHoldsTheExportItBindsTo) {
    // This binary imports KERNEL32.dll by name, and kernel32.dll forwards much of it to
    // kernelbase.dll and ntdll.dll, some through API-set contracts it resolves for itself
    ProcessEvasionDetector detector;
    ImportSlotScan scan;
    EXPECT_FALSE(detector.DetectIATHooks(GetCurrentProcessId(), scan));
    EXPECT_EQ(ImportsOf(ThisExecutable(), std::string()).count, scan.slotsCompared);
    EXPECT_TRUE(scan.findings.empty()) << FirstOf(scan);
    EXPECT_TRUE(scan.notEvaluated.empty()) << FirstOf(scan);
}

namespace {

/// Where a module is mapped in another process, in its 32-bit or 64-bit module list
uint64_t ModuleBaseIn(uint32_t pid, const wchar_t* name, DWORD filter) {
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (process == nullptr) {
        return 0;
    }
    std::vector<HMODULE> modules(1024);
    DWORD needed = 0;
    uint64_t base = 0;
    if (EnumProcessModulesEx(process, modules.data(), static_cast<DWORD>(modules.size() * sizeof(HMODULE)),
                             &needed, filter)) {
        for (size_t i = 0; i < std::min<size_t>(needed / sizeof(HMODULE), modules.size()) && base == 0; ++i) {
            wchar_t moduleName[MAX_PATH] = {};
            if (GetModuleBaseNameW(process, modules[i], moduleName, MAX_PATH) && _wcsicmp(moduleName, name) == 0) {
                base = reinterpret_cast<uint64_t>(modules[i]);
            }
        }
    }
    CloseHandle(process);
    return base;
}

}  // namespace

TEST(ProcessEvasionDetector_ImportSlots, ARewrittenSlotOfAChildIsAHighDetection) {
    const std::wstring ping = SystemFile(false, L"PING.EXE");
    const FileImports icmp6 = ImportsOf(ping, "Icmp6CreateFile");
    const FileImports ipError = ImportsOf(ping, "GetIpErrorString");
    ASSERT_TRUE(icmp6.slot.has_value() && ipError.slot.has_value());
    ChildProcess child;
    ASSERT_TRUE(child.Start(ping, L"-n 30 127.0.0.1", 0)) << GetLastError();
    ProcessEvasionDetector detector;
    ASSERT_TRUE(detector.Initialize());
    ImportSlotScan before;
    for (int attempt = 0; attempt < 50 && before.slotsCompared != icmp6.count; ++attempt) {   // until bound
        (void)detector.DetectIATHooks(child.Pid(), before);
        Sleep(100);
    }
    ASSERT_EQ(icmp6.count, before.slotsCompared) << FirstOf(before);
    ASSERT_TRUE(before.findings.empty()) << FirstOf(before);

    // An IPv4 ping that succeeds calls neither function
    const uint64_t image = ModuleBaseIn(child.Pid(), L"PING.EXE", LIST_MODULES_64BIT);
    const uint64_t iphlpapi = ModuleBaseIn(child.Pid(), L"IPHLPAPI.DLL", LIST_MODULES_64BIT);
    ASSERT_NE(0u, image);
    ASSERT_NE(0u, iphlpapi);
    const uint64_t intoNoModule = kFarAway;
    const uint64_t intoTheNamedDll = iphlpapi + 0x1000;   // inside the DLL the import names, at no export
    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, child.Pid());
    ASSERT_NE(nullptr, process);
    const bool written = WriteReadOnly(process, image + *icmp6.slot, &intoNoModule, sizeof(uint64_t)) &&
                         WriteReadOnly(process, image + *ipError.slot, &intoTheNamedDll, sizeof(uint64_t));
    CloseHandle(process);
    ASSERT_TRUE(written) << GetLastError();

    ImportSlotScan scan;
    EXPECT_TRUE(detector.DetectIATHooks(child.Pid(), scan));
    ASSERT_EQ(2u, scan.findings.size()) << FirstOf(scan);
    const ImportSlotFinding* nowhere = FindingFor(scan, L"IPHLPAPI.DLL!Icmp6CreateFile");
    const ImportSlotFinding* named = FindingFor(scan, L"IPHLPAPI.DLL!GetIpErrorString");
    ASSERT_NE(nullptr, nowhere);
    ASSERT_NE(nullptr, named);
    EXPECT_EQ(kFarAway, nowhere->value);
    EXPECT_TRUE(nowhere->destinationModule.empty());
    EXPECT_TRUE(nowhere->IsHook());
    EXPECT_EQ(L"iphlpapi.dll", named->destinationModule);
    EXPECT_TRUE(named->IsHook()) << "System32 is no application's own directory";

    ProcessEvasionAnalysisConfig config;
    config.flags = ProcessAnalysisFlags::Default | ProcessAnalysisFlags::DeepAnalysis;
    config.enableDeepScan = true;
    config.timeoutMs = 0;
    const ProcessEvasionResult result = detector.AnalyzeProcess(child.Pid(), config);
    EXPECT_TRUE(result.injectionInfo.hasInjection);
    EXPECT_EQ(2, std::count_if(result.detectedTechniques.begin(), result.detectedTechniques.end(),
        [](const ProcessDetectedTechnique& t) {
            return t.technique == ProcessEvasionTechnique::CODE_IATHooking &&
                   t.severity == ProcessEvasionSeverity::High && t.description == L"Import slot redirected";
        }));
}

TEST(ProcessEvasionDetector_ImportSlots, AWow64ChildsSlotsAreReadAtTheirOwnWidth) {
    const std::wstring ping = SystemFile(true, L"PING.EXE");
    if (ping.empty() || GetFileAttributesW(ping.c_str()) == INVALID_FILE_ATTRIBUTES) {
        GTEST_SKIP() << "no WoW64 subsystem";
    }
    const FileImports icmp6 = ImportsOf(ping, "Icmp6CreateFile");
    ASSERT_TRUE(icmp6.slot.has_value());
    ChildProcess child;
    ASSERT_TRUE(child.Start(ping, L"-n 30 127.0.0.1", 0)) << GetLastError();
    ProcessEvasionDetector detector;
    ImportSlotScan before;
    for (int attempt = 0; attempt < 50 && before.slotsCompared != icmp6.count; ++attempt) {
        (void)detector.DetectIATHooks(child.Pid(), before);
        Sleep(100);
    }
    ASSERT_EQ(icmp6.count, before.slotsCompared) << FirstOf(before);
    ASSERT_TRUE(before.findings.empty()) << FirstOf(before);
    ASSERT_TRUE(before.notEvaluated.empty()) << FirstOf(before);

    const uint64_t image = ModuleBaseIn(child.Pid(), L"PING.EXE", LIST_MODULES_32BIT);
    ASSERT_NE(0u, image);
    const uint32_t intoNoModule = 0x00001000;
    HANDLE process = OpenProcess(PROCESS_VM_WRITE | PROCESS_VM_OPERATION, FALSE, child.Pid());
    ASSERT_NE(nullptr, process);
    const bool written = WriteReadOnly(process, image + *icmp6.slot, &intoNoModule, sizeof(intoNoModule));
    CloseHandle(process);
    ASSERT_TRUE(written) << GetLastError();

    ImportSlotScan scan;
    EXPECT_TRUE(detector.DetectIATHooks(child.Pid(), scan));
    ASSERT_EQ(1u, scan.findings.size()) << FirstOf(scan);
    EXPECT_EQ(L"IPHLPAPI.DLL!Icmp6CreateFile", scan.findings[0].import);
    EXPECT_EQ(0x1000u, scan.findings[0].value);
    EXPECT_TRUE(scan.findings[0].destinationModule.empty());
}

} // namespace ShadowStrike::AntiEvasion::Tests
