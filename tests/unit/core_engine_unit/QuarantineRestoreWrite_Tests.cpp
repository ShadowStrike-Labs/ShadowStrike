// ============================================================================
// QuarantineRestoreWrite_Tests.cpp
//
// WriteRestoredFile puts a restored file back. RestoreFile used to write it with
// an unchecked stream write: a write that failed was reported as a successful
// restore, the entry was marked Restored, and a truncated file stood where the
// user's had been. The write also followed any junction in the path, and the
// service writes as LocalSystem, so a user who replaced a folder with a junction
// could have a restore written into System32. CheckRestoreTarget makes the same
// refusals before anything is written or decrypted.
//
// Every test works in its own directory under %TEMP%.
// ============================================================================
#include "pch.h"
#include <gtest/gtest.h>
#include <Windows.h>

#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "../../../src/PhantomCore/Core/Engine/QuarantineManager.hpp"

namespace ShadowStrike::Core::Engine::Test {

namespace {

class TempDirectory {
public:
    TempDirectory() {
        // The canonical form: a short (8.3) or linked component in %TEMP% itself
        // would make the final-name checks of the writer refuse every test path.
        const auto base = std::filesystem::canonical(std::filesystem::temp_directory_path());
        m_path = base /
                 (L"ss_qrestore_" + std::to_wstring(::GetCurrentProcessId()) + L"_" +
                  std::to_wstring(::GetTickCount64()) + L"_" +
                  std::to_wstring(s_counter++));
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

[[nodiscard]] std::vector<uint8_t> ReadAll(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

// A directory junction made with mklink /J. Creating one needs no privilege at
// all, which is what makes it a threat to a writer running as LocalSystem.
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

TEST(QuarantineRestoreWriteTest, TheContentIsWrittenExactly) {
    TempDirectory dir;
    const auto target = dir.Path() / L"restored.bin";
    // Larger than one 4 MiB write, so the chunked loop runs more than once.
    std::vector<uint8_t> content(5u * 1024u * 1024u + 17u);
    for (size_t i = 0; i < content.size(); ++i) {
        content[i] = static_cast<uint8_t>((i * 131u) ^ (i >> 7));
    }

    ASSERT_EQ(static_cast<DWORD>(ERROR_SUCCESS), WriteRestoredFile(target.wstring(), content));
    EXPECT_EQ(content, ReadAll(target));
}

TEST(QuarantineRestoreWriteTest, AnEmptyFileIsRestoredAsAnEmptyFile) {
    TempDirectory dir;
    const auto target = dir.Path() / L"empty.txt";

    ASSERT_EQ(static_cast<DWORD>(ERROR_SUCCESS), WriteRestoredFile(target.wstring(), {}));
    ASSERT_TRUE(std::filesystem::exists(target));
    EXPECT_EQ(0u, std::filesystem::file_size(target));
}

TEST(QuarantineRestoreWriteTest, AnExistingFileIsNeverReplaced) {
    TempDirectory dir;
    const auto target = dir.Path() / L"present.txt";
    std::ofstream(target, std::ios::binary) << "keep";
    const std::vector<uint8_t> content{'r', 'e', 's', 't', 'o', 'r', 'e', 'd'};

    EXPECT_EQ(static_cast<DWORD>(ERROR_FILE_EXISTS), WriteRestoredFile(target.wstring(), content));
    const std::vector<uint8_t> expected{'k', 'e', 'e', 'p'};
    EXPECT_EQ(expected, ReadAll(target)) << "the file already there was changed";
}

TEST(QuarantineRestoreWriteTest, AMissingFolderIsReportedAndNotCreated) {
    TempDirectory dir;
    const auto folder = dir.Path() / L"gone";
    const auto target = folder / L"restored.bin";
    const std::vector<uint8_t> content{1, 2, 3};

    EXPECT_EQ(static_cast<DWORD>(ERROR_PATH_NOT_FOUND), WriteRestoredFile(target.wstring(), content));
    EXPECT_FALSE(std::filesystem::exists(folder));
}

TEST(QuarantineRestoreWriteTest, ARelativeNameIsRefused) {
    // With a folder in it, so the refusal cannot come from the empty parent of a
    // bare file name instead.
    const std::vector<uint8_t> content{1};

    EXPECT_EQ(static_cast<DWORD>(ERROR_INVALID_NAME),
              WriteRestoredFile(L"sub\\restored.bin", content));
    EXPECT_FALSE(std::filesystem::exists(L"sub\\restored.bin"));
}

TEST(QuarantineRestoreWriteTest, ForwardSlashesAreAccepted) {
    TempDirectory dir;
    std::wstring target = (dir.Path() / L"slashed.bin").wstring();
    for (auto& ch : target) {
        if (ch == L'\\') {
            ch = L'/';
        }
    }
    const std::vector<uint8_t> content{7, 7};

    ASSERT_EQ(static_cast<DWORD>(ERROR_SUCCESS), WriteRestoredFile(target, content));
    EXPECT_EQ(content, ReadAll(dir.Path() / L"slashed.bin"));
}

TEST(QuarantineRestoreWriteTest, AFolderThatIsAJunctionIsNotFollowed) {
    TempDirectory dir;
    const auto elsewhere = dir.Path() / L"elsewhere";
    std::filesystem::create_directories(elsewhere);
    const Junction downloads(dir.Path() / L"Downloads", elsewhere);
    ASSERT_TRUE(downloads.Made()) << "mklink /J did not create the junction";
    const std::vector<uint8_t> content{'p', 'l', 'a', 'n', 't', 'e', 'd'};
    const auto untouched = std::filesystem::last_write_time(elsewhere);

    EXPECT_EQ(static_cast<DWORD>(ERROR_REPARSE_POINT_ENCOUNTERED),
              WriteRestoredFile((dir.Path() / L"Downloads" / L"version.dll").wstring(), content));
    EXPECT_FALSE(std::filesystem::exists(elsewhere / L"version.dll"))
        << "the restore was written through the junction";
    EXPECT_EQ(untouched, std::filesystem::last_write_time(elsewhere))
        << "a file was created through the junction, even if it was removed again";
}

TEST(QuarantineRestoreWriteTest, AJunctionHigherUpThePathIsNotFollowed) {
    TempDirectory dir;
    const auto elsewhere = dir.Path() / L"elsewhere";
    std::filesystem::create_directories(elsewhere / L"tools");
    const Junction user(dir.Path() / L"user", elsewhere);
    ASSERT_TRUE(user.Made()) << "mklink /J did not create the junction";
    const std::vector<uint8_t> content{'p', 'l', 'a', 'n', 't', 'e', 'd'};

    EXPECT_EQ(static_cast<DWORD>(ERROR_REPARSE_POINT_ENCOUNTERED),
              WriteRestoredFile((dir.Path() / L"user" / L"tools" / L"version.dll").wstring(),
                                content));
    EXPECT_FALSE(std::filesystem::exists(elsewhere / L"tools" / L"version.dll"))
        << "the restore was written through a junction above its folder";
}

// ---------------------------------------------------------------------------
// CheckRestoreTarget: the same refusals, decided before anything is written
// ---------------------------------------------------------------------------

TEST(QuarantineRestoreTargetTest, AnEmptyPlaceInARealFolderIsUsable) {
    TempDirectory dir;
    EXPECT_EQ(RestoreTarget::Usable, CheckRestoreTarget((dir.Path() / L"new.bin").wstring(), {}));
}

TEST(QuarantineRestoreTargetTest, AnOccupiedPathIsRefused) {
    TempDirectory dir;
    const auto target = dir.Path() / L"present.txt";
    std::ofstream(target, std::ios::binary) << "keep";

    EXPECT_EQ(RestoreTarget::Occupied, CheckRestoreTarget(target.wstring(), {}));
}

TEST(QuarantineRestoreTargetTest, AMissingFolderIsRefused) {
    TempDirectory dir;
    EXPECT_EQ(RestoreTarget::FolderMissing,
              CheckRestoreTarget((dir.Path() / L"gone" / L"new.bin").wstring(), {}));
}

TEST(QuarantineRestoreTargetTest, AFolderThatIsAJunctionIsRefused) {
    TempDirectory dir;
    const auto elsewhere = dir.Path() / L"elsewhere";
    std::filesystem::create_directories(elsewhere);
    const Junction downloads(dir.Path() / L"Downloads", elsewhere);
    ASSERT_TRUE(downloads.Made()) << "mklink /J did not create the junction";

    EXPECT_EQ(RestoreTarget::FolderElsewhere,
              CheckRestoreTarget((dir.Path() / L"Downloads" / L"version.dll").wstring(), {}));
}

TEST(QuarantineRestoreTargetTest, APathWindowsChangesAtRestartIsRefusedFirst) {
    TempDirectory dir;
    const std::wstring target = (dir.Path() / L"setup.exe").wstring();
    // A delete Windows performs at the restart: another program's, or one quarantine
    // schedules for an original in use on a volume without links.
    const std::vector<PendingRestartOperation> pending{{target, L"", false}};

    EXPECT_EQ(RestoreTarget::ChangedAtRestart, CheckRestoreTarget(target, pending));
}

TEST(QuarantineRestoreTargetTest, ARelativePathIsUnreachable) {
    EXPECT_EQ(RestoreTarget::Unreachable, CheckRestoreTarget(L"sub\\new.bin", {}));
}

}  // namespace ShadowStrike::Core::Engine::Test
