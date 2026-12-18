// ============================================================================
// QuarantineOriginalRemoval_Tests.cpp
//
// RemoveQuarantinedOriginal runs after a file's content is in the vault and its
// database entry exists. A file that is still in use - a running image, a loaded
// DLL - cannot be deleted now, and used to be left on disk with "reboot
// required" reported and nothing scheduled, so it survived every restart.
//
// The restart scheduler is injected: these tests never write the host's
// PendingFileRenameOperations.
//
// RestoreFile refuses a path that such a pending operation deletes, renames or
// replaces: restored before the restart, the file was deleted at the restart by
// the operation scheduled for its original. The parser and the path test are
// exercised on literal data, never on the host's registry.
// ============================================================================
#include "pch.h"
#include <gtest/gtest.h>
#include <Windows.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#include "../../../src/PhantomCore/Core/Engine/QuarantineManager.hpp"

namespace ShadowStrike::Core::Engine::Test {

namespace {

class TempFile {
public:
    TempFile() {
        wchar_t dir[MAX_PATH] = {};
        ::GetTempPathW(MAX_PATH, dir);
        m_path = std::filesystem::path(dir) /
                 (L"ss_qremoval_" + std::to_wstring(::GetCurrentProcessId()) + L"_" +
                  std::to_wstring(::GetTickCount64()) + L".bin");
        std::ofstream(m_path, std::ios::binary) << "quarantined content";
    }
    ~TempFile() {
        std::error_code ec;
        std::filesystem::remove(m_path, ec);
    }
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;

    [[nodiscard]] std::wstring Path() const { return m_path.wstring(); }
    [[nodiscard]] bool Exists() const { return std::filesystem::exists(m_path); }

private:
    std::filesystem::path m_path;
};

// Holds the file open the way a running image is held: readable, not deletable.
class HeldWithoutDeleteSharing {
public:
    explicit HeldWithoutDeleteSharing(const std::wstring& path)
        : m_handle(::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)) {}
    ~HeldWithoutDeleteSharing() {
        if (m_handle != INVALID_HANDLE_VALUE) {
            ::CloseHandle(m_handle);
        }
    }
    HeldWithoutDeleteSharing(const HeldWithoutDeleteSharing&) = delete;
    HeldWithoutDeleteSharing& operator=(const HeldWithoutDeleteSharing&) = delete;

    [[nodiscard]] bool Held() const { return m_handle != INVALID_HANDLE_VALUE; }

private:
    HANDLE m_handle;
};

struct RecordingScheduler {
    bool succeed = true;
    std::vector<std::wstring> requests;
    [[nodiscard]] std::function<bool(const std::wstring&)> Fn() {
        return [this](const std::wstring& path) {
            requests.push_back(path);
            return succeed;
        };
    }
};

} // namespace

TEST(QuarantineOriginalRemovalTest, AFreeOriginalIsDeletedNowAndNothingIsScheduled) {
    TempFile file;
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::Removed,
              RemoveQuarantinedOriginal(file.Path(), /*secureWipe=*/false, scheduler.Fn()));
    EXPECT_FALSE(file.Exists());
    EXPECT_TRUE(scheduler.requests.empty());
}

TEST(QuarantineOriginalRemovalTest, ASecureWipeOfAFreeOriginalDeletesIt) {
    TempFile file;
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::Removed,
              RemoveQuarantinedOriginal(file.Path(), /*secureWipe=*/true, scheduler.Fn()));
    EXPECT_FALSE(file.Exists());
    EXPECT_TRUE(scheduler.requests.empty());
}

TEST(QuarantineOriginalRemovalTest, AnOriginalInUseIsScheduledForDeletionAtRestart) {
    TempFile file;
    HeldWithoutDeleteSharing held(file.Path());
    ASSERT_TRUE(held.Held()) << "CreateFileW failed: " << ::GetLastError();
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::ScheduledAtRestart,
              RemoveQuarantinedOriginal(file.Path(), /*secureWipe=*/false, scheduler.Fn()));
    ASSERT_EQ(1u, scheduler.requests.size());
    EXPECT_EQ(file.Path(), scheduler.requests.front());
    EXPECT_TRUE(file.Exists()) << "a held original cannot have been deleted now";
}

TEST(QuarantineOriginalRemovalTest, ASecureWipeOfAnOriginalInUseFallsBackToTheRestartSchedule) {
    TempFile file;
    HeldWithoutDeleteSharing held(file.Path());
    ASSERT_TRUE(held.Held()) << "CreateFileW failed: " << ::GetLastError();
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::ScheduledAtRestart,
              RemoveQuarantinedOriginal(file.Path(), /*secureWipe=*/true, scheduler.Fn()));
    EXPECT_EQ(1u, scheduler.requests.size());
}

TEST(QuarantineOriginalRemovalTest, AFailedScheduleIsReportedAsNotRemoved) {
    TempFile file;
    HeldWithoutDeleteSharing held(file.Path());
    ASSERT_TRUE(held.Held()) << "CreateFileW failed: " << ::GetLastError();
    RecordingScheduler scheduler;
    scheduler.succeed = false;

    EXPECT_EQ(OriginalRemoval::NotRemoved,
              RemoveQuarantinedOriginal(file.Path(), /*secureWipe=*/false, scheduler.Fn()))
        << "an original that is neither deleted nor scheduled must not read as handled";
    EXPECT_TRUE(file.Exists());
}

// ---------------------------------------------------------------------------
// Operations Windows performs at the next start
// ---------------------------------------------------------------------------

using namespace std::string_literals;

TEST(QuarantineRestartOperationsTest, ADeleteIsAnOperationWithAnEmptyDestination) {
    const auto ops = ParsePendingRestartOperations(L"\\??\\C:\\Users\\u\\a.exe\0\0"s);

    ASSERT_EQ(1u, ops.size());
    EXPECT_EQ(L"C:\\Users\\u\\a.exe", ops[0].source) << "the NT prefix must be removed";
    EXPECT_TRUE(ops[0].destination.empty());
    EXPECT_FALSE(ops[0].replacesExisting);
}

TEST(QuarantineRestartOperationsTest, OperationsAfterADeleteAreNotLost) {
    // A delete's destination is an empty string. Reading the value as an ordinary
    // REG_MULTI_SZ stops there and hides every operation queued after it.
    const auto ops = ParsePendingRestartOperations(
        L"\\??\\C:\\a.exe\0\0\\??\\C:\\b.tmp\0!\\??\\C:\\b.exe\0\0"s);

    ASSERT_EQ(2u, ops.size());
    EXPECT_EQ(L"C:\\a.exe", ops[0].source);
    EXPECT_TRUE(ops[0].destination.empty());
    EXPECT_EQ(L"C:\\b.tmp", ops[1].source);
    EXPECT_EQ(L"C:\\b.exe", ops[1].destination) << "the '!' and the NT prefix must be removed";
    EXPECT_TRUE(ops[1].replacesExisting);
}

TEST(QuarantineRestartOperationsTest, TheTerminatorAndPaddingAreNotOperations) {
    const auto ops = ParsePendingRestartOperations(L"\\??\\C:\\a.exe\0\0\0\0\0"s);

    ASSERT_EQ(1u, ops.size());
    EXPECT_EQ(L"C:\\a.exe", ops[0].source);
    EXPECT_TRUE(ParsePendingRestartOperations(std::wstring_view{}).empty());
}

TEST(QuarantineRestartOperationsTest, ADeletedPathIsChangedWhateverItsCaseOrPrefix) {
    const std::vector<PendingRestartOperation> ops{
        {L"C:\\Users\\u\\Downloads\\tool.exe", L"", false}};

    EXPECT_TRUE(RestartOperationsChangePath(ops, L"C:\\Users\\u\\Downloads\\tool.exe"));
    EXPECT_TRUE(RestartOperationsChangePath(ops, L"c:\\users\\U\\downloads\\TOOL.EXE"))
        << "NTFS names compare without regard to case";
    EXPECT_TRUE(RestartOperationsChangePath(ops, L"\\\\?\\C:\\Users\\u\\Downloads\\tool.exe"));
    EXPECT_FALSE(RestartOperationsChangePath(ops, L"C:\\Users\\u\\Downloads\\tool.exe.bak"));
    EXPECT_FALSE(RestartOperationsChangePath(ops, L"C:\\Users\\u\\Downloads\\tool2.exe"));
    EXPECT_FALSE(RestartOperationsChangePath({}, L"C:\\Users\\u\\Downloads\\tool.exe"));
}

TEST(QuarantineRestartOperationsTest, OnlyAReplacingRenameChangesItsDestination) {
    const std::vector<PendingRestartOperation> replacing{
        {L"C:\\dir\\new.tmp", L"C:\\dir\\tool.exe", true}};
    const std::vector<PendingRestartOperation> plain{
        {L"C:\\dir\\new.tmp", L"C:\\dir\\tool.exe", false}};

    EXPECT_TRUE(RestartOperationsChangePath(replacing, L"C:\\dir\\tool.exe"));
    EXPECT_FALSE(RestartOperationsChangePath(plain, L"C:\\dir\\tool.exe"))
        << "without '!' the rename fails at boot while a file is at its destination";
    EXPECT_TRUE(RestartOperationsChangePath(plain, L"C:\\dir\\new.tmp"))
        << "the source of a rename is moved away";
}

TEST(QuarantineRestartOperationsTest, TheOriginalScheduledByQuarantineBlocksItsRestore) {
    // The exact shape MoveFileExW(path, nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)
    // leaves for the original that RemoveQuarantinedOriginal could not delete.
    const std::wstring original = L"C:\\Users\\u\\Downloads\\setup.exe";
    const std::wstring value = L"\\??\\" + original + L"\0\0"s;

    EXPECT_TRUE(RestartOperationsChangePath(ParsePendingRestartOperations(value), original));
}

}  // namespace ShadowStrike::Core::Engine::Test
