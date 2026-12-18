// ============================================================================
// QuarantineRestoreWrite_Tests.cpp
//
// WriteRestoredFile puts a restored file back. RestoreFile used to write it with
// an unchecked stream write: a write that failed was reported as a successful
// restore, the entry was marked Restored, and a truncated file stood where the
// user's had been.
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
        wchar_t base[MAX_PATH] = {};
        ::GetTempPathW(MAX_PATH, base);
        m_path = std::filesystem::path(base) /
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

}  // namespace ShadowStrike::Core::Engine::Test
