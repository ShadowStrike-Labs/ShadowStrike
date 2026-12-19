// ============================================================================
// QuarantineRoundTrip_Tests.cpp
//
// The whole quarantine and restore, through QuarantineManager as the service runs
// it: a real file is vaulted (encrypted, recorded in the vault database) and its
// original removed, then restored byte for byte. The focused suites cover each
// step on its own (QuarantineOriginalTest, QuarantineRestoreWriteTest,
// QuarantineRestoreTargetTest); this one runs them in sequence, so a defect
// between the steps - the vault copy, the entry, the decryption - is caught on
// the host instead of in the VM.
//
// The vault is a temporary folder. The manager restricts it to SYSTEM and the
// Administrators; the test opts in to an entry for its own account, which the
// non-elevated test process needs and the LocalSystem service never sets.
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

[[nodiscard]] std::string ReadBytes(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void WriteBytes(const std::filesystem::path& path, const std::string& bytes) {
    std::filesystem::create_directories(path.parent_path());
    std::ofstream(path, std::ios::binary) << bytes;
}

class QuarantineRoundTripTest : public ::testing::Test {
protected:
    void SetUp() override {
        const auto base = std::filesystem::canonical(std::filesystem::temp_directory_path());
        m_root = base / (L"ss_qroundtrip_" + std::to_wstring(::GetCurrentProcessId()) + L"_" +
                         std::to_wstring(::GetTickCount64()));
        std::filesystem::create_directories(m_root / L"user");

        auto& qm = QuarantineManager::Instance();
        qm.Shutdown();  // a manager another suite left open has another vault
        auto config = QuarantineManagerConfig::CreateDefault();  // the product's settings
        config.vaultPath = (m_root / L"vault").wstring();
        config.autoTerminateProcesses = false;  // never stop a process of the test host
        config.grantVaultAccessToCurrentAccount = true;  // the test process is not elevated
        m_ready = qm.Initialize(nullptr, config);
    }

    void TearDown() override {
        QuarantineManager::Instance().Shutdown();
        std::error_code ec;
        std::filesystem::remove_all(m_root, ec);
    }

    // A file of the user's, written the way a download lands.
    [[nodiscard]] std::filesystem::path UserFile(const std::wstring& name, const std::string& bytes) const {
        const auto path = m_root / L"user" / name;
        WriteBytes(path, bytes);
        return path;
    }

    [[nodiscard]] static std::string Content() {
        // Not a real threat: QuarantineFile vaults whatever it is asked to. More than one
        // read chunk, and every byte value, so a truncated or mangled restore shows.
        std::string bytes;
        for (int i = 0; i < 3 * 1024 * 1024 + 123; ++i) {
            bytes.push_back(static_cast<char>((i * 31 + 7) & 0xFF));
        }
        return bytes;
    }

    std::filesystem::path m_root;
    bool m_ready = false;
};

}  // namespace

TEST_F(QuarantineRoundTripTest, AQuarantinedFileIsVaultedAndRestoredByteForByte) {
    ASSERT_TRUE(m_ready) << "QuarantineManager did not initialize on a temporary vault";
    auto& qm = QuarantineManager::Instance();
    const std::string bytes = Content();
    const auto original = UserFile(L"setup.exe", bytes);

    const QuarantineResult quarantined = qm.QuarantineFile(original.wstring(), L"Test.RoundTrip", 0);
    ASSERT_TRUE(quarantined.IsSuccess()) << "status " << static_cast<int>(quarantined.status) << ": "
                                         << std::string(quarantined.message.begin(), quarantined.message.end());
    EXPECT_FALSE(quarantined.rebootRequired) << "a file nothing holds is deleted now";
    EXPECT_FALSE(std::filesystem::exists(original)) << "the original is still where it was";

    ASSERT_FALSE(quarantined.quarantinePath.empty());
    ASSERT_TRUE(std::filesystem::exists(quarantined.quarantinePath)) << "no vault copy";
    EXPECT_EQ(std::string::npos, ReadBytes(quarantined.quarantinePath).find(bytes.substr(0, 4096)))
        << "the vault holds the content in the clear";

    const auto entry = qm.GetEntry(quarantined.entryId);
    ASSERT_TRUE(entry.has_value()) << "no entry for the vaulted file";
    EXPECT_EQ(QuarantineState::Active, entry->state);
    EXPECT_EQ(original.wstring(), entry->originalPath);
    EXPECT_EQ(bytes.size(), entry->originalSize);
    ASSERT_FALSE(entry->hashes.sha256.empty());
    EXPECT_TRUE(qm.IsQuarantined(entry->hashes.sha256));

    RestoreRequest request{};
    request.entryId = quarantined.entryId;
    EXPECT_EQ(QuarantineStatus::Success, qm.CheckRestorable(request).status)
        << "the pre-check the service runs before it allows the content refuses";

    const RestoreResult restored = qm.RestoreFile(request);
    ASSERT_EQ(QuarantineStatus::Success, restored.status)
        << std::string(restored.message.begin(), restored.message.end());
    EXPECT_EQ(original.wstring(), restored.restoredPath);
    ASSERT_TRUE(std::filesystem::exists(original)) << "nothing was restored";
    EXPECT_TRUE(ReadBytes(original) == bytes) << "the restored file differs from the original";

    const auto after = qm.GetEntry(quarantined.entryId);
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(QuarantineState::Restored, after->state);
    EXPECT_EQ(QuarantineStatus::UnknownError, qm.CheckRestorable(request).status)
        << "a restored entry can be restored a second time";
}

TEST_F(QuarantineRoundTripTest, ARestoreOntoAnExistingFileIsRefusedAndTheEntryKept) {
    ASSERT_TRUE(m_ready) << "QuarantineManager did not initialize on a temporary vault";
    auto& qm = QuarantineManager::Instance();
    const auto original = UserFile(L"report.docm", "the detected content");

    const QuarantineResult quarantined = qm.QuarantineFile(original.wstring(), L"Test.RoundTrip", 0);
    ASSERT_TRUE(quarantined.IsSuccess());
    WriteBytes(original, "a new file the user saved under the same name");

    RestoreRequest request{};
    request.entryId = quarantined.entryId;
    EXPECT_NE(QuarantineStatus::Success, qm.CheckRestorable(request).status);
    const RestoreResult refused = qm.RestoreFile(request);
    EXPECT_NE(QuarantineStatus::Success, refused.status);
    EXPECT_EQ(std::wstring(L"A file already exists at this location"), refused.message);
    EXPECT_EQ("a new file the user saved under the same name", ReadBytes(original))
        << "the user's newer file was replaced";

    const auto entry = qm.GetEntry(quarantined.entryId);
    ASSERT_TRUE(entry.has_value());
    EXPECT_EQ(QuarantineState::Active, entry->state) << "a refused restore lost the vault entry";
}

TEST_F(QuarantineRoundTripTest, ASecondCopyAtAnotherPathIsQuarantinedToo) {
    ASSERT_TRUE(m_ready) << "QuarantineManager did not initialize on a temporary vault";
    auto& qm = QuarantineManager::Instance();
    const auto original = UserFile(L"tool.exe", "the same detected content");
    const QuarantineResult first = qm.QuarantineFile(original.wstring(), L"Test.RoundTrip", 0);
    ASSERT_TRUE(first.IsSuccess());

    const auto copy = UserFile(L"tool-copy.exe", "the same detected content");
    const QuarantineResult second = qm.QuarantineFile(copy.wstring(), L"Test.RoundTrip", 0);
    ASSERT_TRUE(second.IsSuccess()) << "status " << static_cast<int>(second.status);
    EXPECT_FALSE(std::filesystem::exists(copy)) << "the second copy was left on disk";
    EXPECT_NE(first.entryId, second.entryId);
    EXPECT_NE(first.quarantinePath, second.quarantinePath);

    RestoreRequest request{};
    request.entryId = second.entryId;
    ASSERT_EQ(QuarantineStatus::Success, qm.RestoreFile(request).status);
    EXPECT_EQ("the same detected content", ReadBytes(copy)) << "the copy did not come back where it was";
    EXPECT_FALSE(std::filesystem::exists(original)) << "restoring the copy brought back the other one";
    const auto other = qm.GetEntry(first.entryId);
    ASSERT_TRUE(other.has_value());
    EXPECT_EQ(QuarantineState::Active, other->state);
}

TEST_F(QuarantineRoundTripTest, TheContentDroppedAgainWhereItWasRemovedIsQuarantinedAgain) {
    ASSERT_TRUE(m_ready) << "QuarantineManager did not initialize on a temporary vault";
    auto& qm = QuarantineManager::Instance();
    const auto path = UserFile(L"dropper.exe", "the same detected content");
    const QuarantineResult first = qm.QuarantineFile(path.wstring(), L"Test.RoundTrip", 0);
    ASSERT_TRUE(first.IsSuccess());
    ASSERT_FALSE(std::filesystem::exists(path));

    WriteBytes(path, "the same detected content");
    const QuarantineResult second = qm.QuarantineFile(path.wstring(), L"Test.RoundTrip", 0);
    ASSERT_TRUE(second.IsSuccess()) << "status " << static_cast<int>(second.status);
    EXPECT_FALSE(std::filesystem::exists(path)) << "the file dropped again was left on disk";
    EXPECT_NE(first.entryId, second.entryId);
}

}  // namespace ShadowStrike::Core::Engine::Test
