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
// The original is opened once (OpenQuarantineOriginal) and read and removed through
// that handle: the service runs as LocalSystem, and a path-based delete followed a
// junction a user swapped into the path to a file of the same name elsewhere (task 407).
//
// RestoreFile refuses a path that such a pending operation deletes, renames or
// replaces: restored before the restart, the file was deleted at the restart by
// the operation scheduled for its original. The parser and the path test are
// exercised on literal data, never on the host's registry.
// ============================================================================
#include "pch.h"
#include <gtest/gtest.h>
#include <Windows.h>

#include <winioctl.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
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

// Opens the original as QuarantineFile does and removes it through that handle.
[[nodiscard]] OriginalRemoval RemoveAt(const std::wstring& path, bool secureWipe,
                                       RecordingScheduler& scheduler) {
    QuarantineOriginal original;
    const DWORD error = OpenQuarantineOriginal(path, original);
    EXPECT_EQ(static_cast<DWORD>(ERROR_SUCCESS), error) << "OpenQuarantineOriginal";
    if (error != ERROR_SUCCESS) {
        return OriginalRemoval::NotRemoved;
    }
    return RemoveQuarantinedOriginal(original, path, secureWipe, scheduler.Fn());
}

class TempDirectory {
public:
    TempDirectory() {
        const auto base = std::filesystem::canonical(std::filesystem::temp_directory_path());
        m_path = base / (L"ss_qoriginal_" + std::to_wstring(::GetCurrentProcessId()) + L"_" +
                         std::to_wstring(::GetTickCount64()) + L"_" + std::to_wstring(s_counter++));
        std::filesystem::create_directories(m_path);
    }
    ~TempDirectory() {
        std::error_code ec;
        std::filesystem::remove_all(m_path, ec);
    }
    TempDirectory(const TempDirectory&) = delete;
    TempDirectory& operator=(const TempDirectory&) = delete;

    [[nodiscard]] const std::filesystem::path& Path() const { return m_path; }

private:
    static inline unsigned s_counter = 0;
    std::filesystem::path m_path;
};

[[nodiscard]] std::string ReadText(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void WriteText(const std::filesystem::path& path, const std::string& text) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream(path, std::ios::binary) << text;
}

// Third-party reparse tags (bit 31 clear), which any user may set on a file of their own.
constexpr ULONG kDataTag = 0x00001234;
constexpr ULONG kNameSurrogateTag = 0x20001234;  // bit 29: stands for another name

[[nodiscard]] bool SetThirdPartyReparsePoint(const std::filesystem::path& path, ULONG tag) {
    HANDLE file = ::CreateFileW(path.c_str(), GENERIC_WRITE | FILE_WRITE_ATTRIBUTES, 0, nullptr,
                                OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                                nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    alignas(8) unsigned char buffer[REPARSE_GUID_DATA_BUFFER_HEADER_SIZE + 8] = {};
    auto* data = reinterpret_cast<REPARSE_GUID_DATA_BUFFER*>(buffer);
    data->ReparseTag = tag;
    data->ReparseDataLength = 8;
    data->ReparseGuid = {0x6a2c1f3e, 0x41b7, 0x4f5e, {0x9a, 0x51, 0x2c, 0x7d, 0x13, 0xe4, 0x88, 0x01}};
    std::memcpy(data->GenericReparseBuffer.DataBuffer, "ssreparz", 8);
    DWORD returned = 0;
    const BOOL set = ::DeviceIoControl(file, FSCTL_SET_REPARSE_POINT, buffer, sizeof(buffer), nullptr,
                                       0, &returned, nullptr);
    ::CloseHandle(file);
    return set != FALSE;
}

// A directory junction made with mklink /J - which needs no privilege at all.
class Junction {
public:
    Junction(const std::filesystem::path& link, const std::filesystem::path& target)
        : m_link(link) {
        std::wstring command = L"cmd.exe /c mklink /J \"" + link.wstring() + L"\" \"" +
                               target.wstring() + L"\"";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (!::CreateProcessW(nullptr, command.data(), nullptr, nullptr, FALSE,
                              CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            return;
        }
        DWORD exitCode = 1;
        if (::WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0) {
            ::GetExitCodeProcess(pi.hProcess, &exitCode);
        } else {
            ::TerminateProcess(pi.hProcess, 1);
        }
        ::CloseHandle(pi.hThread);
        ::CloseHandle(pi.hProcess);
        const DWORD attributes = ::GetFileAttributesW(link.c_str());
        m_made = exitCode == 0 && attributes != INVALID_FILE_ATTRIBUTES &&
                 (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }
    ~Junction() {
        // Removes the link only; the folder it points to is left alone.
        ::RemoveDirectoryW(m_link.c_str());
    }
    Junction(const Junction&) = delete;
    Junction& operator=(const Junction&) = delete;

    [[nodiscard]] bool Made() const { return m_made; }

private:
    std::filesystem::path m_link;
    bool m_made = false;
};

} // namespace

TEST(QuarantineOriginalRemovalTest, AFreeOriginalIsDeletedNowAndNothingIsScheduled) {
    TempFile file;
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::Removed,
              RemoveAt(file.Path(), /*secureWipe=*/false, scheduler));
    EXPECT_FALSE(file.Exists());
    EXPECT_TRUE(scheduler.requests.empty());
}

TEST(QuarantineOriginalRemovalTest, ASecureWipeOfAFreeOriginalDeletesIt) {
    TempFile file;
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::Removed,
              RemoveAt(file.Path(), /*secureWipe=*/true, scheduler));
    EXPECT_FALSE(file.Exists());
    EXPECT_TRUE(scheduler.requests.empty());
}

TEST(QuarantineOriginalRemovalTest, AnOriginalInUseIsScheduledForDeletionAtRestart) {
    TempFile file;
    HeldWithoutDeleteSharing held(file.Path());
    ASSERT_TRUE(held.Held()) << "CreateFileW failed: " << ::GetLastError();
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::ScheduledAtRestart,
              RemoveAt(file.Path(), /*secureWipe=*/false, scheduler));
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
              RemoveAt(file.Path(), /*secureWipe=*/true, scheduler));
    EXPECT_EQ(1u, scheduler.requests.size());
}

TEST(QuarantineOriginalRemovalTest, AFailedScheduleIsReportedAsNotRemoved) {
    TempFile file;
    HeldWithoutDeleteSharing held(file.Path());
    ASSERT_TRUE(held.Held()) << "CreateFileW failed: " << ::GetLastError();
    RecordingScheduler scheduler;
    scheduler.succeed = false;

    EXPECT_EQ(OriginalRemoval::NotRemoved,
              RemoveAt(file.Path(), /*secureWipe=*/false, scheduler))
        << "an original that is neither deleted nor scheduled must not read as handled";
    EXPECT_TRUE(file.Exists());
}

// ---------------------------------------------------------------------------
// The original is the file the path names (task 407)
// ---------------------------------------------------------------------------

TEST(QuarantineOriginalTest, AFolderThatIsAJunctionIsRefusedAndWhatItLeadsToIsUntouched) {
    TempDirectory dir;
    const auto system = dir.Path() / L"system";
    WriteText(system / L"x.dll", "a file the user may not delete");
    const Junction downloads(dir.Path() / L"Downloads", system);
    ASSERT_TRUE(downloads.Made()) << "mklink /J did not create the junction";

    QuarantineOriginal original;
    EXPECT_EQ(static_cast<DWORD>(ERROR_REPARSE_POINT_ENCOUNTERED),
              OpenQuarantineOriginal((dir.Path() / L"Downloads" / L"x.dll").wstring(), original));
    EXPECT_FALSE(original.file) << "a handle was kept on the file the junction leads to";
    EXPECT_EQ("a file the user may not delete", ReadText(system / L"x.dll"));
}

TEST(QuarantineOriginalTest, AJunctionHigherUpThePathIsRefusedToo) {
    TempDirectory dir;
    const auto system = dir.Path() / L"system";
    WriteText(system / L"sub" / L"x.dll", "a file the user may not delete");
    const Junction user(dir.Path() / L"user", system);
    ASSERT_TRUE(user.Made()) << "mklink /J did not create the junction";

    QuarantineOriginal original;
    EXPECT_EQ(static_cast<DWORD>(ERROR_REPARSE_POINT_ENCOUNTERED),
              OpenQuarantineOriginal((dir.Path() / L"user" / L"sub" / L"x.dll").wstring(), original));
    EXPECT_TRUE(std::filesystem::exists(system / L"sub" / L"x.dll"));
}

TEST(QuarantineOriginalTest, ALinkAtTheNameItselfIsNotFollowed) {
    TempDirectory dir;
    const auto system = dir.Path() / L"system";
    WriteText(system / L"inside.dll", "content");
    const Junction named(dir.Path() / L"x.dll", system);
    ASSERT_TRUE(named.Made()) << "mklink /J did not create the junction";

    // Windows does not open a junction as a file at all (ERROR_ACCESS_DENIED): nothing
    // behind it is reached.
    QuarantineOriginal original;
    EXPECT_EQ(static_cast<DWORD>(ERROR_ACCESS_DENIED),
              OpenQuarantineOriginal((dir.Path() / L"x.dll").wstring(), original));
    EXPECT_FALSE(original.file);
    EXPECT_FALSE(original.folder) << "the folder stays held after a refusal";
    EXPECT_TRUE(std::filesystem::exists(system / L"inside.dll"));
}

TEST(QuarantineOriginalTest, AReparsePointThatStandsForAnotherNameIsRefused) {
    TempDirectory dir;
    const auto path = dir.Path() / L"x.dll";
    WriteText(path, "content");
    ASSERT_TRUE(SetThirdPartyReparsePoint(path, kNameSurrogateTag)) << ::GetLastError();

    QuarantineOriginal original;
    EXPECT_EQ(static_cast<DWORD>(ERROR_REPARSE_POINT_ENCOUNTERED),
              OpenQuarantineOriginal(path.wstring(), original));
    EXPECT_FALSE(original.file);
}

TEST(QuarantineOriginalTest, AReparsePointHoldingTheFilesOwnDataIsOpenedForItsFilter) {
    // Not refused as a link: opened again by id for the filter that owns the tag. No
    // filter owns this one, so the open fails as any reader's would, and nothing is
    // removed.
    TempDirectory dir;
    const auto path = dir.Path() / L"x.dll";
    WriteText(path, "content");
    ASSERT_TRUE(SetThirdPartyReparsePoint(path, kDataTag)) << ::GetLastError();

    QuarantineOriginal original;
    EXPECT_EQ(static_cast<DWORD>(ERROR_CANT_ACCESS_FILE),
              OpenQuarantineOriginal(path.wstring(), original));
    // std::filesystem::exists throws for a file the system cannot open; the attributes
    // are read without opening it.
    EXPECT_NE(INVALID_FILE_ATTRIBUTES, ::GetFileAttributesW(path.c_str())) << "it was removed";
}

// The folder is held without delete sharing for exactly this. On NTFS the open original
// alone also refuses the rename (measured), so this test cannot tell which handle does it.
TEST(QuarantineOriginalTest, WhileTheOriginalIsHeldItsFolderCannotBeReplaced) {
    TempDirectory dir;
    const auto folder = dir.Path() / L"Downloads";
    WriteText(folder / L"x.exe", "detected");

    QuarantineOriginal original;
    ASSERT_EQ(static_cast<DWORD>(ERROR_SUCCESS),
              OpenQuarantineOriginal((folder / L"x.exe").wstring(), original));
    const auto moved = dir.Path() / L"Downloads.moved";
    EXPECT_FALSE(::MoveFileExW(folder.c_str(), moved.c_str(), 0))
        << "the folder could be renamed away and replaced by a junction while held";

    RecordingScheduler scheduler;
    EXPECT_EQ(OriginalRemoval::Removed,
              RemoveQuarantinedOriginal(original, (folder / L"x.exe").wstring(), false, scheduler.Fn()));
    EXPECT_FALSE(original.folder) << "the folder is still held after the removal";
    EXPECT_TRUE(::MoveFileExW(folder.c_str(), moved.c_str(), 0)) << "error " << ::GetLastError();
}

TEST(QuarantineOriginalTest, TheReadReturnsTheFileAndRefusesOneTooLarge) {
    TempDirectory dir;
    const auto path = dir.Path() / L"x.bin";
    const std::string text(3 * 1024 * 1024 + 7, 'q');  // more than one read chunk
    WriteText(path, text);

    QuarantineOriginal original;
    ASSERT_EQ(static_cast<DWORD>(ERROR_SUCCESS), OpenQuarantineOriginal(path.wstring(), original));
    std::vector<uint8_t> content;
    ASSERT_EQ(static_cast<DWORD>(ERROR_SUCCESS), ReadQuarantineOriginal(original, text.size(), content));
    EXPECT_EQ(text, std::string(content.begin(), content.end()));
    EXPECT_EQ(static_cast<DWORD>(ERROR_FILE_TOO_LARGE),
              ReadQuarantineOriginal(original, text.size() - 1, content));
    EXPECT_TRUE(content.empty());
}

TEST(QuarantineOriginalTest, AShortNameForTheSameFileIsAccepted) {
    TempDirectory dir;
    const auto path = dir.Path() / L"a long folder name" / L"a long file name.bin";
    WriteText(path, "detected");
    wchar_t shortName[MAX_PATH] = {};
    const DWORD length = ::GetShortPathNameW(path.c_str(), shortName, MAX_PATH);
    if (length == 0 || length >= MAX_PATH || path.wstring() == shortName) {
        GTEST_SKIP() << "the volume makes no 8.3 names";
    }
    QuarantineOriginal original;
    EXPECT_EQ(static_cast<DWORD>(ERROR_SUCCESS), OpenQuarantineOriginal(shortName, original))
        << "a short name is not a link to elsewhere";
}

TEST(QuarantineOriginalTest, AReadOnlyOriginalIsDeleted) {
    TempDirectory dir;
    const auto path = dir.Path() / L"x.exe";
    WriteText(path, "detected");
    ASSERT_TRUE(::SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_READONLY));
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::Removed, RemoveAt(path.wstring(), /*secureWipe=*/false, scheduler));
    EXPECT_FALSE(std::filesystem::exists(path));
    EXPECT_TRUE(scheduler.requests.empty());
}

TEST(QuarantineOriginalTest, TheWipeOverwritesTheBytesThroughTheHandle) {
    // A second name for the same file outlives the deleted one and shows its bytes.
    TempDirectory dir;
    const auto path = dir.Path() / L"x.exe";
    const auto alias = dir.Path() / L"alias.exe";
    const std::string text = "the content a wipe must not leave behind";
    WriteText(path, text);
    ASSERT_TRUE(::CreateHardLinkW(alias.c_str(), path.c_str(), nullptr)) << ::GetLastError();
    RecordingScheduler scheduler;

    EXPECT_EQ(OriginalRemoval::Removed, RemoveAt(path.wstring(), /*secureWipe=*/true, scheduler));
    EXPECT_FALSE(std::filesystem::exists(path));
    const std::string left = ReadText(alias);
    EXPECT_EQ(text.size(), left.size());
    EXPECT_EQ(std::string::npos, left.find("must not leave")) << "the bytes were not overwritten";
}

TEST(QuarantineOriginalTest, AnOriginalHeldWithoutDeleteSharingIsStillRead) {
    TempFile file;
    HeldWithoutDeleteSharing held(file.Path());
    ASSERT_TRUE(held.Held());

    QuarantineOriginal original;
    ASSERT_EQ(static_cast<DWORD>(ERROR_SUCCESS), OpenQuarantineOriginal(file.Path(), original));
    EXPECT_FALSE(original.removable);
    std::vector<uint8_t> content;
    ASSERT_EQ(static_cast<DWORD>(ERROR_SUCCESS), ReadQuarantineOriginal(original, 1024, content));
    EXPECT_EQ("quarantined content", std::string(content.begin(), content.end()));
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
