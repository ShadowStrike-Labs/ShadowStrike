// ============================================================================
// ScanEngineRestoreAllow_Tests.cpp
//
// A file restored from quarantine used to be detected again on its next access,
// blocked, and quarantined again by the deferred scan, so a false positive could
// never be recovered from the Quarantine page (task 402). Restore now allows
// exactly the restored bytes through ScanEngine::AllowRestoredContent, before the
// file is written, and withdraws that allow through DisallowRestoredContent when
// the restore does not happen.
//
// The engine runs on a temporary whitelist store only: a value-initialised
// EngineConfig leaves the signature and threat-intel paths empty (CreateDefault
// is what fills them), so these tests neither read nor write the product's data
// stores. Cloud lookups are off, so no scan leaves the machine.
// ============================================================================
#include "pch.h"
#include <gtest/gtest.h>
#include <Windows.h>

#include <filesystem>
#include <fstream>
#include <string>

#include "../../../src/PhantomCore/Core/Engine/ScanEngine.hpp"
#include "../../../src/PhantomCore/Utils/HashUtils.hpp"

namespace ShadowStrike::Core::Engine::Test {

namespace {

std::filesystem::path UniqueTempPath(const wchar_t* stem, const wchar_t* ext) {
    wchar_t dir[MAX_PATH] = {};
    ::GetTempPathW(MAX_PATH, dir);
    static unsigned counter = 0;
    return std::filesystem::path(dir) /
           (std::wstring(stem) + std::to_wstring(::GetCurrentProcessId()) + L"_" +
            std::to_wstring(::GetTickCount64()) + L"_" + std::to_wstring(++counter) + ext);
}

std::string Sha256Of(const std::filesystem::path& path) {
    std::vector<uint8_t> digest;
    if (!Utils::HashUtils::ComputeFile(Utils::HashUtils::Algorithm::SHA256, path.wstring(), digest)) {
        return {};
    }
    return Utils::HashUtils::ToHexLower(digest);
}

class ScanEngineRestoreAllowTest : public ::testing::Test {
protected:
    void SetUp() override {
        m_store = UniqueTempPath(L"ss_restore_allow_", L".db");
        m_file = UniqueTempPath(L"ss_restored_", L".bin");
        m_other = UniqueTempPath(L"ss_not_restored_", L".bin");
        std::ofstream(m_file, std::ios::binary) << "content the user restored from quarantine";
        std::ofstream(m_other, std::ios::binary) << "different content, never restored";

        ScanEngine::Instance().Shutdown();
        ASSERT_TRUE(ScanEngine::Instance().Initialize(Config()));
    }

    void TearDown() override {
        ScanEngine::Instance().Shutdown();
        std::error_code ec;
        std::filesystem::remove(m_file, ec);
        std::filesystem::remove(m_other, ec);
        std::filesystem::remove(m_store, ec);
    }

    [[nodiscard]] EngineConfig Config() const {
        EngineConfig cfg{};
        cfg.whitelistDbPath = m_store.wstring();
        cfg.enableResultCache = true;
        cfg.enableCloudLookup = false;
        return cfg;
    }

    void RestartEngine() {
        ScanEngine::Instance().Shutdown();
        ASSERT_TRUE(ScanEngine::Instance().Initialize(Config()));
    }

    static EngineResult Scan(const std::filesystem::path& path) {
        ScanContext ctx{};
        ctx.type = ScanType::OnDemand;
        ctx.filePath = path.wstring();
        return ScanEngine::Instance().ScanFile(path.wstring(), ctx);
    }

    std::filesystem::path m_store;
    std::filesystem::path m_file;
    std::filesystem::path m_other;
};

} // namespace

TEST_F(ScanEngineRestoreAllowTest, RestoredBytesAreAllowedEvenAfterAVerdictWasCached) {
    const std::string hash = Sha256Of(m_file);
    ASSERT_EQ(64u, hash.size());

    // Scan first so a verdict for these bytes is in the result cache, which is
    // consulted before the whitelist stage.
    const EngineResult before = Scan(m_file);
    ASSERT_NE(ScanVerdict::Whitelisted, before.verdict);

    ASSERT_EQ(ContentAllowance::Added, ScanEngine::Instance().AllowRestoredContent(hash, L"restore test"));

    const EngineResult after = Scan(m_file);
    EXPECT_EQ(ScanVerdict::Whitelisted, after.verdict)
        << "the restored bytes are still served the cached verdict";
    EXPECT_EQ("Whitelist-Hash", after.detectionSource);
}

TEST_F(ScanEngineRestoreAllowTest, OnlyTheRestoredBytesAreAllowed) {
    ASSERT_EQ(ContentAllowance::Added,
              ScanEngine::Instance().AllowRestoredContent(Sha256Of(m_file), L"restore test"));

    EXPECT_NE(ScanVerdict::Whitelisted, Scan(m_other).verdict)
        << "content that was never restored must still be scanned";
}

TEST_F(ScanEngineRestoreAllowTest, RestoringTheSameContentTwiceFindsTheAllowInPlace) {
    const std::string hash = Sha256Of(m_file);
    ASSERT_EQ(ContentAllowance::Added, ScanEngine::Instance().AllowRestoredContent(hash, L"first restore"));
    EXPECT_EQ(ContentAllowance::AlreadyAllowed,
              ScanEngine::Instance().AllowRestoredContent(hash, L"second restore"))
        << "a second restore of the same bytes is not a failure, and must not be withdrawn "
           "as if it had added the entry";
}

TEST_F(ScanEngineRestoreAllowTest, AMalformedDigestIsRefused) {
    auto& engine = ScanEngine::Instance();
    EXPECT_EQ(ContentAllowance::Refused, engine.AllowRestoredContent("", L"empty"));
    EXPECT_EQ(ContentAllowance::Refused, engine.AllowRestoredContent(std::string(63, 'a'), L"short"));
    EXPECT_EQ(ContentAllowance::Refused, engine.AllowRestoredContent(std::string(64, 'g'), L"not hex"));
    EXPECT_FALSE(engine.DisallowRestoredContent(std::string(64, 'g')));
}

TEST_F(ScanEngineRestoreAllowTest, TheAllowSurvivesAnEngineRestart) {
    const std::string hash = Sha256Of(m_file);
    ASSERT_EQ(ContentAllowance::Added, ScanEngine::Instance().AllowRestoredContent(hash, L"restore test"));

    RestartEngine();

    EXPECT_EQ(ScanVerdict::Whitelisted, Scan(m_file).verdict)
        << "the allow entry was not persisted";
}

TEST_F(ScanEngineRestoreAllowTest, AWithdrawnAllowNoLongerAllowsEvenFromTheCache) {
    const std::string hash = Sha256Of(m_file);
    ASSERT_EQ(ContentAllowance::Added, ScanEngine::Instance().AllowRestoredContent(hash, L"restore test"));
    // Cache the clean verdict the allow produces.
    ASSERT_EQ(ScanVerdict::Whitelisted, Scan(m_file).verdict);

    ASSERT_TRUE(ScanEngine::Instance().DisallowRestoredContent(hash));

    EXPECT_NE(ScanVerdict::Whitelisted, Scan(m_file).verdict)
        << "the bytes are still allowed, or served the verdict cached while they were";
}

TEST_F(ScanEngineRestoreAllowTest, AWithdrawnAllowStaysWithdrawnAfterAnEngineRestart) {
    const std::string hash = Sha256Of(m_file);
    ASSERT_EQ(ContentAllowance::Added, ScanEngine::Instance().AllowRestoredContent(hash, L"restore test"));
    ASSERT_TRUE(ScanEngine::Instance().DisallowRestoredContent(hash));

    RestartEngine();

    EXPECT_NE(ScanVerdict::Whitelisted, Scan(m_file).verdict)
        << "the withdrawal was not persisted";
}

TEST_F(ScanEngineRestoreAllowTest, AWithdrawnAllowCanBeAddedAgain) {
    const std::string hash = Sha256Of(m_file);
    ASSERT_EQ(ContentAllowance::Added, ScanEngine::Instance().AllowRestoredContent(hash, L"first try"));
    ASSERT_TRUE(ScanEngine::Instance().DisallowRestoredContent(hash));

    EXPECT_EQ(ContentAllowance::Added, ScanEngine::Instance().AllowRestoredContent(hash, L"after restart"))
        << "a restore retried after the restart it waited for could not allow its bytes";
    EXPECT_EQ(ScanVerdict::Whitelisted, Scan(m_file).verdict);
}

TEST_F(ScanEngineRestoreAllowTest, WithdrawingWhatWasNeverAllowedIsNotAFailure) {
    EXPECT_TRUE(ScanEngine::Instance().DisallowRestoredContent(Sha256Of(m_other)));
    EXPECT_NE(ScanVerdict::Whitelisted, Scan(m_other).verdict);
}

}  // namespace ShadowStrike::Core::Engine::Test
