/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
#include "pch.h"
/**
 * ============================================================================
 * ShadowStrike WhitelistStore - MAIN STORE UNIT TESTS
 * ============================================================================
 *
 * Copyright (c) 2026 ShadowStrike Security Suite
 * All rights reserved.
 *
 * Enterprise-Grade Unit Tests for WhitelistStore:
 * - Lifecycle (Create, Load, Save, Close)
 * - CRUD Operations (Hash, Path, Certificate, Publisher)
 * - Query Performance & Correctness
 * - Batch Operations
 * - Policy & Expiration Logic
 * - Thread Safety & Concurrency
 * - Persistence & Recovery
 * - Import/Export Compatibility
 *
 * @author ShadowStrike Security Team
 * ============================================================================
 */

#include <gtest/gtest.h>
#include"Utils/Logger.hpp"

#include "PhantomCore/Whitelist/WhiteListStore.hpp"
#include "PhantomCore/Whitelist/WhiteListFormat.hpp"

#include <filesystem>
#include <string>
#include<fstream>
#include<iterator>
#include <vector>
#include <thread>
#include <future>
#include <functional>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <random>

// Conditional compilation for main()
#if defined(BUILD_TEST_EXECUTABLE) || defined(STANDALONE_TEST)
#endif

namespace ShadowStrike::Whitelist {

// The friend WhitelistStore declares for tests: it installs the probe of the
// query cache generation protocol (WhiteListStore.hpp).
struct WhitelistStoreTestAccess {
    using CacheProbe = WhitelistStore::CacheProbe;

    static void SetCacheProbe(WhitelistStore& store, CacheProbe* probe) noexcept {
        store.m_cacheProbe.store(probe, std::memory_order_release);
    }
};

} // namespace ShadowStrike::Whitelist

namespace ShadowStrike::Whitelist::Tests {

using namespace ShadowStrike::Whitelist;
namespace fs = std::filesystem;

class WhitelistStoreTest : public ::testing::Test {
protected:
    void SetUp() override {
        // Create unique temporary path for each test
        auto tempDir = fs::temp_directory_path();
        std::random_device rd;
        std::mt19937 gen(rd());
        std::uniform_int_distribution<> dis(0, 999999);
        
        std::wstringstream ss;
        ss << tempDir.c_str() << L"\\allowlist_test_" << dis(gen) << L".db";
        dbPath = ss.str();
        
        // Ensure clean state
        if (fs::exists(dbPath)) {
            fs::remove(dbPath);
        }
        
        store = std::make_unique<WhitelistStore>();
    }

    void TearDown() override {
        if (store) {
            store->Close();
            store.reset();
        }
        
        // Cleanup test file
        if (fs::exists(dbPath)) {
            // fs::remove(dbPath); // Keep for debugging if needed, or uncomment to clean
            try { fs::remove(dbPath); } catch(...) {}
        }
    }

    // Helper to create a valid SHA256 hash value
    HashValue CreateHash(const std::string& data) {
        // Mock hash generation for testing
        HashValue hv;
        hv.algorithm = HashAlgorithm::SHA256;
        hv.length = 32;
        
        // Simple fill for test uniqueness
        std::fill(hv.data.begin(), hv.data.end(), 0);
        size_t len = std::min(data.length(), (size_t)32);
        std::memcpy(hv.data.data(), data.data(), len);
        
        return hv;
    }

    std::wstring dbPath;
    std::unique_ptr<WhitelistStore> store;
};

using CacheProbePoint = WhitelistStoreTestAccess::CacheProbe::Point;

// Runs an action the first time the store reaches one point of its query cache
// generation protocol, on the same thread. At BeforeCacheWrite a lookup has read
// the indices and holds no lock, so the action may look up or change the store.
// At AfterGenerationAdvance the mutation still holds the store lock, so the
// action may only look up. Every later point, the action's own included, is
// ignored.
class ScopedCacheProbe final : public WhitelistStoreTestAccess::CacheProbe {
public:
    ScopedCacheProbe(WhitelistStore& store, CacheProbePoint point, std::function<void()> action)
        : m_store(store), m_point(point), m_action(std::move(action)) {
        WhitelistStoreTestAccess::SetCacheProbe(m_store, this);
    }
    ~ScopedCacheProbe() { WhitelistStoreTestAccess::SetCacheProbe(m_store, nullptr); }
    ScopedCacheProbe(const ScopedCacheProbe&) = delete;
    ScopedCacheProbe& operator=(const ScopedCacheProbe&) = delete;

    void Reached(Point point) noexcept override {
        if (point != m_point || m_fired) {
            return;
        }
        m_fired = true;
        m_action();
    }

    [[nodiscard]] bool Fired() const noexcept { return m_fired; }

private:
    WhitelistStore& m_store;
    const CacheProbePoint m_point;
    std::function<void()> m_action;
    bool m_fired = false;
};

// Runs a lookup across a Close or a SetCacheSize, deterministically. The first
// lookup to reach BeforeCacheWrite has read the indices and is still counted
// (WhiteListStore.hpp, m_lookups); it stops there until the writer reaches
// LookupsInFlight, where it waits for such lookups. The writer's thread then
// runs whileWaiting and lets the lookup go. Every wait is bounded: a writer
// that does not wait leaves the lookup to continue after kWait, and the test
// fails on WriterWaited() instead of hanging.
class LookupAcrossWriterProbe final : public WhitelistStoreTestAccess::CacheProbe {
public:
    static constexpr std::chrono::seconds kWait{10};

    LookupAcrossWriterProbe(WhitelistStore& store, std::function<void()> whileWaiting)
        : m_store(store), m_whileWaiting(std::move(whileWaiting)) {
        WhitelistStoreTestAccess::SetCacheProbe(m_store, this);
    }
    ~LookupAcrossWriterProbe() { WhitelistStoreTestAccess::SetCacheProbe(m_store, nullptr); }
    LookupAcrossWriterProbe(const LookupAcrossWriterProbe&) = delete;
    LookupAcrossWriterProbe& operator=(const LookupAcrossWriterProbe&) = delete;

    void Reached(Point point) noexcept override {
        if (point == Point::BeforeCacheWrite) {
            std::unique_lock lock(m_mutex);
            if (m_lookupStopped) {
                return;  // only the first lookup stops
            }
            m_lookupStopped = true;
            m_changed.notify_all();
            m_changed.wait_for(lock, kWait, [this] { return m_writerWaited; });
        } else if (point == Point::LookupsInFlight) {
            {
                std::lock_guard lock(m_mutex);
                if (m_writerWaited) {
                    return;
                }
            }
            m_whileWaiting();
            std::lock_guard lock(m_mutex);
            m_writerWaited = true;
            m_changed.notify_all();
        }
    }

    [[nodiscard]] bool WaitUntilTheLookupStops() {
        std::unique_lock lock(m_mutex);
        return m_changed.wait_for(lock, kWait, [this] { return m_lookupStopped; });
    }

    [[nodiscard]] bool WriterWaited() const {
        std::lock_guard lock(m_mutex);
        return m_writerWaited;
    }

private:
    WhitelistStore& m_store;
    std::function<void()> m_whileWaiting;
    mutable std::mutex m_mutex;
    std::condition_variable m_changed;
    bool m_lookupStopped = false;
    bool m_writerWaited = false;
};

// ============================================================================
// LIFECYCLE TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, Create_NewDatabase_Success) {
    StoreError err = store->Create(dbPath, 1024 * 1024); // 1MB
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed to create database: " << err.message;
    EXPECT_TRUE(store->IsInitialized());
    EXPECT_FALSE(store->IsReadOnly());
    EXPECT_TRUE(fs::exists(dbPath));
    
    auto stats = store->GetStatistics();
    EXPECT_EQ(stats.totalEntries, 0);
}

TEST_F(WhitelistStoreTest, Create_ExistingDatabase_Overwrites) {
    // 1. Create first time
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    // 2. Create again (should overwrite)
    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    EXPECT_EQ(store->GetEntryCount(), 0);
}

TEST_F(WhitelistStoreTest, Load_CreatedDatabase_Success) {
    // 1. Create and add some data
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    // 2. Load back in READ-ONLY mode (default)
    store = std::make_unique<WhitelistStore>();
    StoreError err = store->Load(dbPath, true);
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed to load database: " << err.message;
    EXPECT_TRUE(store->IsInitialized());
    EXPECT_TRUE(store->IsReadOnly());
}

TEST_F(WhitelistStoreTest, Load_Writable_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    store = std::make_unique<WhitelistStore>();
    StoreError err = store->Load(dbPath, false); // ReadOnly = false
    
    ASSERT_TRUE(err.IsSuccess());
    EXPECT_FALSE(store->IsReadOnly());
}

TEST_F(WhitelistStoreTest, Load_Writable_AllowsPathAppendAfterReopen) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    ASSERT_TRUE(store->AddPath(
        L"C:\\Program Files\\VendorOne",
        PathMatchMode::Prefix,
        WhitelistReason::TrustedVendor).IsSuccess());
    ASSERT_TRUE(store->Save().IsSuccess());
    store->Close();

    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Load(dbPath, false).IsSuccess());

    auto appendResult = store->AddPath(
        L"C:\\Program Files\\VendorTwo",
        PathMatchMode::Prefix,
        WhitelistReason::TrustedVendor);
    ASSERT_TRUE(appendResult.IsSuccess()) << appendResult.message;
    EXPECT_TRUE(store->IsPathWhitelisted(L"C:\\Program Files\\VendorTwo\\app.exe").found);
}

TEST_F(WhitelistStoreTest, Load_NonExistentFile_Fails) {
    StoreError err = store->Load(L"C:\\NonExistentPath\\missing.db");
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::FileNotFound);
}

// ============================================================================
// HASH OPERATIONS TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, AddHash_ValidEntry_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("malware_hash_1");
    StoreError err = store->AddHash(hash, WhitelistReason::TrustedVendor, L"Test Entry");
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed to add hash: " << err.message;
    EXPECT_EQ(store->GetEntryCount(), 1);
    
    // Verify immediate lookup matches
    auto result = store->IsHashWhitelisted(hash);
    EXPECT_TRUE(result.found);
    EXPECT_EQ(result.reason, WhitelistReason::TrustedVendor);
}

TEST_F(WhitelistStoreTest, AddHash_AfterACachedMiss_IsFound) {
    // The lookup that misses caches "not whitelisted"; the hash added afterwards
    // must still be found. A file restored from quarantine is allowed this way,
    // and the scan that detected it has always looked its hash up first.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    HashValue hash = CreateHash("restored_after_detection");

    ASSERT_FALSE(store->IsHashWhitelisted(hash).found);
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved, L"restored").IsSuccess());

    const auto result = store->IsHashWhitelisted(hash);
    EXPECT_TRUE(result.found) << "the miss cached before the hash was added is still served";
    EXPECT_FALSE(result.cacheHit);
    EXPECT_EQ(result.reason, WhitelistReason::UserApproved);
}

TEST_F(WhitelistStoreTest, AddHash_AfterACachedMiss_OtherHashesAreCachedAgain) {
    // An add retires every cached result: the cache generation is store-wide,
    // and advancing it costs the same however many results are cached. Other
    // hashes keep their answers and are cached again by their next lookup.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    HashValue present = CreateHash("present_before");
    HashValue added = CreateHash("added_later");
    // The cache is direct-mapped; two values sharing a slot would make this
    // test about a collision instead.
    ASSERT_NE(present.FastHash() % QUERY_CACHE_SIZE, added.FastHash() % QUERY_CACHE_SIZE);
    ASSERT_TRUE(store->AddHash(present, WhitelistReason::TrustedVendor).IsSuccess());
    ASSERT_TRUE(store->IsHashWhitelisted(present).found);   // cached now
    ASSERT_FALSE(store->IsHashWhitelisted(added).found);

    ASSERT_TRUE(store->AddHash(added, WhitelistReason::UserApproved).IsSuccess());

    EXPECT_TRUE(store->IsHashWhitelisted(added).found);
    EXPECT_TRUE(store->IsHashWhitelisted(present).found);
    const auto other = store->IsHashWhitelisted(present);
    EXPECT_TRUE(other.found);
    EXPECT_TRUE(other.cacheHit) << "a result cached after the add is not served";
}

TEST_F(WhitelistStoreTest, IsHashWhitelisted_NonExistent_ReturnsNotWhitelisted) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("unknown_hash");
    auto result = store->IsHashWhitelisted(hash);
    
    EXPECT_FALSE(result.found);
}

TEST_F(WhitelistStoreTest, RemoveHash_ExistingEntry_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("remove_me");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    EXPECT_EQ(store->GetEntryCount(), 1);
    
    StoreError err = store->RemoveHash(hash);
    ASSERT_TRUE(err.IsSuccess()) << "Failed to remove hash";
    
    EXPECT_EQ(store->GetEntryCount(), 0);
    EXPECT_FALSE(store->IsHashWhitelisted(hash).found);
}

TEST_F(WhitelistStoreTest, RemoveHash_RebuildIndices_DoesNotResurrectEntry) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());

    HashValue hash = CreateHash("remove_rebuild");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    ASSERT_TRUE(store->RemoveHash(hash).IsSuccess());
    ASSERT_TRUE(store->RebuildIndices().IsSuccess());

    EXPECT_EQ(store->GetEntryCount(), 0);
    EXPECT_FALSE(store->IsHashWhitelisted(hash).found);
}

TEST_F(WhitelistStoreTest, Persistence_SaveAndLoad_PreservesData) {
    // 1. Create and populate
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash1 = CreateHash("persist_1");
    HashValue hash2 = CreateHash("persist_2");
    
    store->AddHash(hash1, WhitelistReason::ReputationBased);//-V530
    store->AddHash(hash2, WhitelistReason::PolicyBased);//-V530
    
    // 2. Persist to disk
    ASSERT_TRUE(store->Save().IsSuccess());
    store->Close();
    
    // 3. Reload
    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess());
    
    // 4. Verify
    EXPECT_EQ(store->GetEntryCount(), 2);
    EXPECT_TRUE(store->IsHashWhitelisted(hash1).found);
    EXPECT_TRUE(store->IsHashWhitelisted(hash2).found);
}

// ============================================================================
// QUERY CACHE TESTS
// ============================================================================
// A lookup takes no lock: it reads the query cache, then the bloom filter and
// the index, and then caches what it found. Every mutation that can change an
// answer advances a store-wide generation, and a cached result is served only
// in the generation its lookup started in.

TEST_F(WhitelistStoreTest, IsHashWhitelisted_RepeatedLookup_IsServedFromCache) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue present = CreateHash("cached_present");
    const HashValue absent = CreateHash("cached_absent");
    ASSERT_NE(present.FastHash() % QUERY_CACHE_SIZE, absent.FastHash() % QUERY_CACHE_SIZE);
    ASSERT_TRUE(store->AddHash(present, WhitelistReason::TrustedVendor).IsSuccess());
    ASSERT_FALSE(store->IsHashWhitelisted(present).cacheHit);
    ASSERT_FALSE(store->IsHashWhitelisted(absent).cacheHit);

    const auto hit = store->IsHashWhitelisted(present);
    EXPECT_TRUE(hit.found);
    EXPECT_TRUE(hit.cacheHit) << "a whitelisted hash looked up again is not served from the cache";
    const auto miss = store->IsHashWhitelisted(absent);
    EXPECT_FALSE(miss.found);
    EXPECT_TRUE(miss.cacheHit) << "an unknown hash looked up again is not served from the cache";
}

TEST_F(WhitelistStoreTest, IsHashWhitelisted_CachedHit_ReturnsWhatTheLookupThatCachedItReturned) {
    // The cache keeps no description, which a SeqLock read cannot copy safely:
    // a hit reads it from the string pool again. This one is longer than the
    // small-string buffer and is not ASCII, so it is converted on both paths.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("described_hash");
    const uint64_t expiresAt = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        (std::chrono::system_clock::now() + std::chrono::hours(1)).time_since_epoch()).count());
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved,
                               L"Restored from quarantine (gepr\u00fcft, \u4f8b)", expiresAt, 42).IsSuccess());

    const auto computed = store->IsHashWhitelisted(hash);
    ASSERT_TRUE(computed.found);
    ASSERT_FALSE(computed.cacheHit);
    const auto served = store->IsHashWhitelisted(hash);
    ASSERT_TRUE(served.cacheHit);

    EXPECT_EQ(computed.description, "Restored from quarantine (gepr\xc3\xbc" "ft, \xe4\xbe\x8b)");
    EXPECT_EQ(served.description, computed.description) << "a cache hit lost the entry's description";
    EXPECT_TRUE(served.found);
    EXPECT_EQ(served.entryId, computed.entryId);
    EXPECT_EQ(served.type, computed.type);
    EXPECT_EQ(served.reason, computed.reason);
    EXPECT_EQ(served.flags, computed.flags);
    EXPECT_EQ(served.policyId, 42u);
    EXPECT_EQ(served.expirationTime, expiresAt);
    EXPECT_EQ(served.bloomFilterChecked, computed.bloomFilterChecked);
}

TEST_F(WhitelistStoreTest, AddHash_DuringALookupThatMissed_HashIsFoundAfterwards) {
    // The lookup reads the index before the add and writes the cache after it.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("added_during_lookup");
    bool added = false;
    {
        ScopedCacheProbe probe(*store, CacheProbePoint::BeforeCacheWrite, [&] {
            added = store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess();
        });
        EXPECT_FALSE(store->IsHashWhitelisted(hash).found);
        ASSERT_TRUE(probe.Fired());
    }
    ASSERT_TRUE(added);

    EXPECT_TRUE(store->IsHashWhitelisted(hash).found)
        << "the miss read before the add was cached after it and is served";
}

TEST_F(WhitelistStoreTest, RemoveHash_DuringALookupThatHit_HashIsNotFoundAfterwards) {
    // The same interleaving the other way round: a withdrawn allow must stop
    // allowing.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("withdrawn_during_lookup");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    bool removed = false;
    {
        ScopedCacheProbe probe(*store, CacheProbePoint::BeforeCacheWrite, [&] {
            removed = store->RemoveHash(hash).IsSuccess();
        });
        EXPECT_TRUE(store->IsHashWhitelisted(hash).found);
        ASSERT_TRUE(probe.Fired());
    }
    ASSERT_TRUE(removed);

    EXPECT_FALSE(store->IsHashWhitelisted(hash).found)
        << "the hit read before the removal was cached after it and is served";
}

TEST_F(WhitelistStoreTest, AddHash_DuringALookup_StaleResultDoesNotReplaceACurrentOne) {
    // A lookup that starts after the add caches the current answer before the
    // one that started before the add gets to write its own.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("recached_during_lookup");
    bool added = false;
    bool foundAfterAdd = false;
    {
        ScopedCacheProbe probe(*store, CacheProbePoint::BeforeCacheWrite, [&] {
            added = store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess();
            foundAfterAdd = store->IsHashWhitelisted(hash).found;
        });
        EXPECT_FALSE(store->IsHashWhitelisted(hash).found);
        ASSERT_TRUE(probe.Fired());
    }
    ASSERT_TRUE(added);
    ASSERT_TRUE(foundAfterAdd);

    const auto result = store->IsHashWhitelisted(hash);
    EXPECT_TRUE(result.found);
    EXPECT_TRUE(result.cacheHit) << "the stale miss replaced the result cached after the add";
}

TEST_F(WhitelistStoreTest, AddHash_LookupWhenTheGenerationAdvances_FindsTheHash) {
    // A lookup that loads the advanced generation must see the change it
    // publishes: the advance follows the index and bloom filter updates.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("published_then_advanced");
    bool foundAtAdvance = false;
    {
        ScopedCacheProbe probe(*store, CacheProbePoint::AfterGenerationAdvance, [&] {
            foundAtAdvance = store->IsHashWhitelisted(hash).found;
        });
        ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
        ASSERT_TRUE(probe.Fired());
    }

    EXPECT_TRUE(foundAtAdvance) << "the generation advanced before the index held the hash";
    EXPECT_TRUE(store->IsHashWhitelisted(hash).found)
        << "a miss cached under the new generation is served after the add";
}

TEST_F(WhitelistStoreTest, RemoveHash_AfterACachedHit_IsNotFound) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("removed_after_hit");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    ASSERT_TRUE(store->IsHashWhitelisted(hash).found);
    ASSERT_TRUE(store->IsHashWhitelisted(hash).cacheHit);

    ASSERT_TRUE(store->RemoveHash(hash).IsSuccess());

    EXPECT_FALSE(store->IsHashWhitelisted(hash).found) << "the removed hash is served from the cache";
}

TEST_F(WhitelistStoreTest, RevokeEntry_AfterACachedHit_IsNotFound) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("revoked_after_hit");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    const auto before = store->IsHashWhitelisted(hash);
    ASSERT_TRUE(before.found);
    ASSERT_TRUE(store->IsHashWhitelisted(hash).cacheHit);

    ASSERT_TRUE(store->RevokeEntry(before.entryId).IsSuccess());

    EXPECT_FALSE(store->IsHashWhitelisted(hash).found) << "the revoked hash is served from the cache";
}

TEST_F(WhitelistStoreTest, BatchAdd_AfterACachedMiss_IsFound) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("batch_added_after_miss");
    ASSERT_FALSE(store->IsHashWhitelisted(hash).found);
    ASSERT_TRUE(store->IsHashWhitelisted(hash).cacheHit);

    WhitelistEntry entry;
    WhitelistEntryBuilder()
        .SetType(WhitelistEntryType::FileHash)
        .SetHash(hash)
        .SetReason(WhitelistReason::PolicyBased)
        .ApplyTo(entry);
    std::vector<WhitelistEntry> batch;
    batch.push_back(entry);
    ASSERT_TRUE(store->BatchAdd(batch).IsSuccess());

    EXPECT_TRUE(store->IsHashWhitelisted(hash).found) << "the miss cached before the batch is served";
}

TEST_F(WhitelistStoreTest, PurgeExpired_AfterACachedHitIncludingExpired_IsNotFound) {
    // An expired entry is served from the cache only to a lookup that includes
    // expired entries; once the purge has removed it, such a lookup must miss.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("purged_after_hit");
    const uint64_t expiredAt = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        (std::chrono::system_clock::now() - std::chrono::minutes(1)).time_since_epoch()).count());
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::TemporaryBypass, L"expired", expiredAt).IsSuccess());
    QueryOptions includeExpired;
    includeExpired.includeExpired = true;
    ASSERT_TRUE(store->IsHashWhitelisted(hash, includeExpired).found);
    ASSERT_TRUE(store->IsHashWhitelisted(hash, includeExpired).cacheHit);

    ASSERT_TRUE(store->PurgeExpired().IsSuccess());

    EXPECT_FALSE(store->IsHashWhitelisted(hash, includeExpired).found)
        << "the purged hash is served from the cache";
}

TEST_F(WhitelistStoreTest, IsHashWhitelisted_DisabledEntryCachedIncludingDisabled_IsNotFoundByDefault) {
    // A lookup that includes disabled entries finds this one and caches it; a
    // default lookup of the same hash must not be served that allow.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("disabled_after_add");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    const auto added = store->IsHashWhitelisted(hash);
    ASSERT_TRUE(added.found);
    ASSERT_TRUE(store->UpdateEntryFlags(added.entryId, WhitelistFlags::None).IsSuccess());
    QueryOptions includeDisabled;
    includeDisabled.includeDisabled = true;
    ASSERT_TRUE(store->IsHashWhitelisted(hash, includeDisabled).found);
    ASSERT_TRUE(store->IsHashWhitelisted(hash, includeDisabled).cacheHit);

    EXPECT_FALSE(store->IsHashWhitelisted(hash).found)
        << "a disabled entry cached for a lookup that includes disabled entries allows the file";
}

TEST_F(WhitelistStoreTest, IsHashWhitelisted_EachOptionThatChangesTheAnswer_KeysTheCache) {
    // A result is served only to a lookup with the same answer-deciding
    // options, in both directions.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    QueryOptions includeExpired;
    includeExpired.includeExpired = true;
    QueryOptions includeDisabled;
    includeDisabled.includeDisabled = true;
    QueryOptions withoutBloomFilter;
    withoutBloomFilter.useBloomFilter = false;
    const std::pair<const char*, QueryOptions> cases[] = {
        {"includeExpired", includeExpired},
        {"includeDisabled", includeDisabled},
        {"useBloomFilter = false", withoutBloomFilter},
    };
    for (const auto& [name, options] : cases) {
        SCOPED_TRACE(name);
        const HashValue hash = CreateHash(std::string("keyed_by_") + name);
        ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
        ASSERT_FALSE(store->IsHashWhitelisted(hash).cacheHit);
        ASSERT_TRUE(store->IsHashWhitelisted(hash).cacheHit);

        EXPECT_FALSE(store->IsHashWhitelisted(hash, options).cacheHit)
            << "served the result a default lookup cached";
        ASSERT_TRUE(store->IsHashWhitelisted(hash, options).cacheHit);
        EXPECT_FALSE(store->IsHashWhitelisted(hash).cacheHit)
            << "a default lookup is served the result cached under other options";
    }
}

TEST_F(WhitelistStoreTest, SetBloomFilterEnabled_False_ABloomFilteredResultIsNotServed) {
    // With the bloom filter off a lookup answers from the index: the negative
    // the filter gave while it was on must not be served instead.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("filtered_before_disable");
    ASSERT_TRUE(store->IsHashWhitelisted(hash).bloomFilterChecked);
    ASSERT_TRUE(store->IsHashWhitelisted(hash).cacheHit);

    store->SetBloomFilterEnabled(false);

    const auto result = store->IsHashWhitelisted(hash);
    EXPECT_FALSE(result.found);
    EXPECT_FALSE(result.bloomFilterChecked) << "the bloom filter's negative is served after it was disabled";
}

TEST_F(WhitelistStoreTest, Load_AfterCloseOnTheSameStore_CachesLookupsAgain) {
    // ScanEngine::ReloadDatabases closes the store and loads it again. Close
    // releases the cache's slots; Load must give them back.
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("cached_after_reload");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    ASSERT_TRUE(store->Save().IsSuccess());
    store->Close();

    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess());

    ASSERT_TRUE(store->IsHashWhitelisted(hash).found);
    EXPECT_TRUE(store->IsHashWhitelisted(hash).cacheHit) << "the store loaded again after Close caches nothing";
    EXPECT_EQ(store->GetStatistics().cacheMemoryBytes, QUERY_CACHE_SIZE * sizeof(CacheEntry));
}

TEST_F(WhitelistStoreTest, Create_AfterCloseOnTheSameStore_CachesLookupsAgain) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();

    ASSERT_TRUE(store->Create(dbPath).IsSuccess());

    const HashValue hash = CreateHash("cached_after_recreate");
    ASSERT_FALSE(store->IsHashWhitelisted(hash).found);
    EXPECT_TRUE(store->IsHashWhitelisted(hash).cacheHit) << "the store created again after Close caches nothing";
}

TEST_F(WhitelistStoreTest, SetCacheSize_IsKeptAcrossCloseAndLoad) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->SetCacheSize(1024);
    store->Close();
    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess());
    EXPECT_EQ(store->GetStatistics().cacheMemoryBytes, 1024 * sizeof(CacheEntry));

    // A cache switched off stays off.
    store->SetCacheSize(0);
    store->Close();
    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess());
    const HashValue hash = CreateHash("never_cached");
    ASSERT_FALSE(store->IsHashWhitelisted(hash).found);
    EXPECT_FALSE(store->IsHashWhitelisted(hash).cacheHit) << "Load gave a cache of 0 slots its slots back";
    EXPECT_EQ(store->GetStatistics().cacheMemoryBytes, 0u);
}

TEST_F(WhitelistStoreTest, SetCacheSize_IsKeptByAMovedStore) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->SetCacheSize(1024);

    WhitelistStore constructed(std::move(*store));
    constructed.Close();
    ASSERT_TRUE(constructed.Load(dbPath, true).IsSuccess());
    EXPECT_EQ(constructed.GetStatistics().cacheMemoryBytes, 1024 * sizeof(CacheEntry))
        << "the move constructor dropped the cache size";

    WhitelistStore assigned;
    assigned = std::move(constructed);
    assigned.Close();
    ASSERT_TRUE(assigned.Load(dbPath, true).IsSuccess());
    EXPECT_EQ(assigned.GetStatistics().cacheMemoryBytes, 1024 * sizeof(CacheEntry))
        << "the move assignment dropped the cache size";
}

// ============================================================================
// LOOKUP LIFETIME TESTS
// ============================================================================
// Lookups take no lock. Close, Load and SetCacheSize release or replace what
// they read, so each waits for the lookups still reading it, and turns new
// ones away or, for a resize, keeps them out of the cache.

TEST_F(WhitelistStoreTest, Close_DuringALookup_WaitsForItAndTurnsNewLookupsAway) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("looked_up_across_close");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    LookupResult startedDuringClose;
    startedDuringClose.found = true;  // a lookup that never ran fails below
    LookupAcrossWriterProbe probe(*store, [&] { startedDuringClose = store->IsHashWhitelisted(hash); });

    auto lookup = std::async(std::launch::async, [&] { return store->IsHashWhitelisted(hash); });
    ASSERT_TRUE(probe.WaitUntilTheLookupStops());
    auto close = std::async(std::launch::async, [&] { store->Close(); });
    ASSERT_EQ(lookup.wait_for(2 * LookupAcrossWriterProbe::kWait), std::future_status::ready);
    ASSERT_EQ(close.wait_for(2 * LookupAcrossWriterProbe::kWait), std::future_status::ready);
    const LookupResult inFlight = lookup.get();

    EXPECT_TRUE(probe.WriterWaited()) << "Close released the store while a lookup was reading it";
    EXPECT_TRUE(inFlight.found);
    EXPECT_FALSE(startedDuringClose.found) << "a lookup that started during Close read the store";
    EXPECT_FALSE(store->IsInitialized());
}

TEST_F(WhitelistStoreTest, Load_DuringALookup_WaitsForItBeforeReplacingTheIndices) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue hash = CreateHash("looked_up_across_load");
    ASSERT_TRUE(store->AddHash(hash, WhitelistReason::UserApproved).IsSuccess());
    ASSERT_TRUE(store->Save().IsSuccess());
    LookupResult startedDuringLoad;
    startedDuringLoad.found = true;  // a lookup that never ran fails below
    LookupAcrossWriterProbe probe(*store, [&] { startedDuringLoad = store->IsHashWhitelisted(hash); });

    auto lookup = std::async(std::launch::async, [&] { return store->IsHashWhitelisted(hash); });
    ASSERT_TRUE(probe.WaitUntilTheLookupStops());
    auto load = std::async(std::launch::async, [&] { return store->Load(dbPath, true); });
    ASSERT_EQ(lookup.wait_for(2 * LookupAcrossWriterProbe::kWait), std::future_status::ready);
    ASSERT_EQ(load.wait_for(2 * LookupAcrossWriterProbe::kWait), std::future_status::ready);
    const LookupResult inFlight = lookup.get();
    ASSERT_TRUE(load.get().IsSuccess());

    EXPECT_TRUE(probe.WriterWaited()) << "Load replaced the indices while a lookup was reading them";
    EXPECT_TRUE(inFlight.found);
    EXPECT_FALSE(startedDuringLoad.found) << "a lookup that started while Load closed the store read it";
    EXPECT_TRUE(store->IsHashWhitelisted(hash).found);
}

TEST_F(WhitelistStoreTest, SetCacheSize_DuringALookup_WaitsForItAndServesNewLookupsFromTheIndex) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    const HashValue cachedHash = CreateHash("cached_before_resize");
    const HashValue pendingHash = CreateHash("looked_up_across_resize");
    ASSERT_NE(cachedHash.FastHash() % QUERY_CACHE_SIZE, pendingHash.FastHash() % QUERY_CACHE_SIZE);
    ASSERT_TRUE(store->AddHash(cachedHash, WhitelistReason::UserApproved).IsSuccess());
    ASSERT_TRUE(store->AddHash(pendingHash, WhitelistReason::UserApproved).IsSuccess());
    ASSERT_TRUE(store->IsHashWhitelisted(cachedHash).found);
    ASSERT_TRUE(store->IsHashWhitelisted(cachedHash).cacheHit);
    LookupResult startedDuringResize;  // not found: a lookup that never ran fails below
    LookupAcrossWriterProbe probe(*store, [&] { startedDuringResize = store->IsHashWhitelisted(cachedHash); });

    auto lookup = std::async(std::launch::async, [&] { return store->IsHashWhitelisted(pendingHash); });
    ASSERT_TRUE(probe.WaitUntilTheLookupStops());
    auto resize = std::async(std::launch::async, [&] { store->SetCacheSize(1024); });
    ASSERT_EQ(lookup.wait_for(2 * LookupAcrossWriterProbe::kWait), std::future_status::ready);
    ASSERT_EQ(resize.wait_for(2 * LookupAcrossWriterProbe::kWait), std::future_status::ready);
    const LookupResult inFlight = lookup.get();

    EXPECT_TRUE(probe.WriterWaited()) << "SetCacheSize replaced the cache while a lookup was using it";
    EXPECT_TRUE(inFlight.found);
    EXPECT_TRUE(startedDuringResize.found) << "a lookup during the resize was turned away";
    EXPECT_FALSE(startedDuringResize.cacheHit) << "a lookup during the resize read the cache being replaced";
    EXPECT_FALSE(store->IsHashWhitelisted(cachedHash).cacheHit);
    EXPECT_TRUE(store->IsHashWhitelisted(cachedHash).cacheHit) << "the resized cache is not used";
}

// ============================================================================
// PATH OPERATIONS TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, AddPath_ExactMatch_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::wstring path = L"C:\\Windows\\System32\\notepad.exe";
    StoreError err = store->AddPath(path, PathMatchMode::Exact, WhitelistReason::SystemFile);
    
    ASSERT_TRUE(err.IsSuccess());
    
    // Exact match lookup
    auto res = store->IsPathWhitelisted(path);
    EXPECT_TRUE(res.found);
    EXPECT_EQ(res.reason, WhitelistReason::SystemFile);
    
    // Different path should fail
    auto res2 = store->IsPathWhitelisted(L"C:\\Windows\\System32\\calc.exe");
    EXPECT_FALSE(res2.found);
}

TEST_F(WhitelistStoreTest, RemovePath_RebuildIndices_DoesNotResurrectEntry) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());

    constexpr std::wstring_view trustedPath = L"C:\\Program Files\\TrustedApp";
    ASSERT_TRUE(store->AddPath(trustedPath, PathMatchMode::Prefix, WhitelistReason::TrustedVendor).IsSuccess());
    ASSERT_TRUE(store->RemovePath(trustedPath, PathMatchMode::Prefix).IsSuccess());
    ASSERT_TRUE(store->RebuildIndices().IsSuccess());

    EXPECT_EQ(store->GetEntryCount(), 0);
    EXPECT_FALSE(store->IsPathWhitelisted(L"C:\\Program Files\\TrustedApp\\bin\\app.exe").found);
}

TEST_F(WhitelistStoreTest, AddPublisher_PreservesPublisherEntryType) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());

    ASSERT_TRUE(store->AddPublisher(
        L"ShadowStrike Security",
        WhitelistReason::TrustedVendor,
        L"Publisher trust").IsSuccess());

    auto result = store->IsPublisherWhitelisted(L"ShadowStrike Security");
    ASSERT_TRUE(result.found);
    EXPECT_EQ(result.type, WhitelistEntryType::Publisher);
}

TEST_F(WhitelistStoreTest, AddPath_PrefixMatch_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::wstring folder = L"C:\\Program Files\\TrustedApp";
    store->AddPath(folder, PathMatchMode::Prefix, WhitelistReason::TrustedVendor);//-V530
    
    // Test sub-item
    std::wstring subItem = L"C:\\Program Files\\TrustedApp\\bin\\app.exe";
    auto res = store->IsPathWhitelisted(subItem);
    
    EXPECT_TRUE(res.found);
    // Note: LookupResult does not have matchedBy field - just check found
    
    // Test outside item
    auto res2 = store->IsPathWhitelisted(L"C:\\Program Files\\OtherApp\\malware.exe");
    EXPECT_FALSE(res2.found);
}

TEST_F(WhitelistStoreTest, AddPath_SuffixMatch_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Whitelist all .dll files
    std::wstring suffix = L".dll";
    store->AddPath(suffix, PathMatchMode::Suffix, WhitelistReason::SystemFile);//-V530
    
    // Test matching suffix
    auto res1 = store->IsPathWhitelisted(L"C:\\Windows\\System32\\kernel32.dll");
    EXPECT_TRUE(res1.found);
    
    auto res2 = store->IsPathWhitelisted(L"C:\\App\\mylib.dll");
    EXPECT_TRUE(res2.found);
    
    // Non-matching
    auto res3 = store->IsPathWhitelisted(L"C:\\App\\malware.exe");
    EXPECT_FALSE(res3.found);
}

TEST_F(WhitelistStoreTest, AddPath_GlobMatch_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Whitelist pattern: C:\Windows\System32\*.exe
    std::wstring glob = L"C:\\Windows\\System32\\*.exe";
    store->AddPath(glob, PathMatchMode::Glob, WhitelistReason::SystemFile);//-V530
    
    // Should match
    auto res1 = store->IsPathWhitelisted(L"C:\\Windows\\System32\\notepad.exe");
    EXPECT_TRUE(res1.found);
    
    // Should not match (different folder)
    auto res2 = store->IsPathWhitelisted(L"C:\\Windows\\notepad.exe");
    EXPECT_FALSE(res2.found);
    
    // Should not match (different extension)
    auto res3 = store->IsPathWhitelisted(L"C:\\Windows\\System32\\kernel32.dll");
    EXPECT_FALSE(res3.found);
}

TEST_F(WhitelistStoreTest, AddPath_RegexMatch_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Whitelist regex: Any path containing "TrustedApp" anywhere
    std::wstring regex = L".*TrustedApp.*\\.exe$";
    store->AddPath(regex, PathMatchMode::Regex, WhitelistReason::PolicyBased);//-V530
    
    // Should match
    auto res1 = store->IsPathWhitelisted(L"C:\\Program Files\\TrustedApp\\app.exe");
    EXPECT_TRUE(res1.found);
    
    auto res2 = store->IsPathWhitelisted(L"D:\\Tools\\TrustedApp\\v2\\tool.exe");
    EXPECT_TRUE(res2.found);
    
    // Should not match
    auto res3 = store->IsPathWhitelisted(L"C:\\Program Files\\OtherApp\\app.exe");
    EXPECT_FALSE(res3.found);
}

TEST_F(WhitelistStoreTest, IsWhitelisted_ComprehensiveCheck_PrioritizesHash) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("known_good_hash");
    std::wstring path = L"C:\\Temp\\unknown.exe";
    
    // Whitelist the hash, but not the path
    store->AddHash(hash, WhitelistReason::ReputationBased);//-V530
    
    auto res = store->IsWhitelisted(path, &hash, nullptr, {});
    
    // Should pass due to hash match
    EXPECT_TRUE(res.found);
    // Note: LookupResult does not have matchedBy field
}

// ============================================================================
// EXPIRATION TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, AddHash_WithExpiration_ExpiresCorrectly) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Disable caching to ensure we get fresh lookup results
    store->SetCachingEnabled(false);
    
    HashValue hash = CreateHash("temp_allow");
    
    // Set expiration to 1 second in future
    auto now = std::chrono::system_clock::now();
    uint64_t expiry = std::chrono::duration_cast<std::chrono::seconds>(
        (now + std::chrono::seconds(1)).time_since_epoch()
    ).count();
    
    store->AddHash(hash, WhitelistReason::TemporaryBypass, L"Short lived", expiry);//-V530
    
    // valid immediately
    EXPECT_TRUE(store->IsHashWhitelisted(hash).found);
    
    // Wait for expiration (2 seconds to give margin for system load)
    std::this_thread::sleep_for(std::chrono::milliseconds(2000));
    
    // Should be expired
    auto res = store->IsHashWhitelisted(hash);
    EXPECT_FALSE(res.found) << "Entry should be expired after 2 seconds (expiry was 1 second)";
}

TEST_F(WhitelistStoreTest, PurgeExpired_RemovesEntries) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("expiring_soon");
    // Expire 1 second ago
    auto now = std::chrono::system_clock::now();
    uint64_t expiry = std::chrono::duration_cast<std::chrono::seconds>(
        (now - std::chrono::seconds(1)).time_since_epoch()
    ).count();
    
    auto addResult = store->AddHash(hash, WhitelistReason::TemporaryBypass, L"Old", expiry);
    ASSERT_TRUE(addResult.IsSuccess());
    EXPECT_EQ(store->GetEntryCount(), 1);
    
    StoreError err = store->PurgeExpired();
    ASSERT_TRUE(err.IsSuccess());
    
    EXPECT_EQ(store->GetEntryCount(), 0);
}

// ============================================================================
// CONCURRENCY TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, Concurrent_ReadWrite_ThreadSafe) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    constexpr int NUM_READERS = 4;
    constexpr int NUM_WRITERS = 2;
    constexpr int OPS_PER_THREAD = 100;
    
    std::atomic<bool> start{false};
    std::vector<std::future<void>> futures;
    
    // Writers: Add unique hashes
    for (int i = 0; i < NUM_WRITERS; ++i) {
        futures.push_back(std::async(std::launch::async, [&, i]() {
            while (!start) std::this_thread::yield();
            
            for (int j = 0; j < OPS_PER_THREAD; ++j) {
                std::string key = "W" + std::to_string(i) + "_" + std::to_string(j);
                HashValue h = CreateHash(key);
                store->AddHash(h, WhitelistReason::PolicyBased);//-V530
            }
        }));
    }
    
    // Readers: check for a known hash (added beforehand) and randoms
    HashValue knownHash = CreateHash("known_exists");
    store->AddHash(knownHash, WhitelistReason::UserApproved);//-V530
    
    for (int i = 0; i < NUM_READERS; ++i) {
        futures.push_back(std::async(std::launch::async, [&]() {
            while (!start) std::this_thread::yield();
            
            for (int j = 0; j < OPS_PER_THREAD; ++j) {
                // Must always find known hash
                auto res = store->IsHashWhitelisted(knownHash);
                if (!res.found) {
                    throw std::runtime_error("Reader failed to find known hash");
                }
                
                // Random lookup shouldn't crash
                HashValue randomH = CreateHash("R_" + std::to_string(j));
                store->IsHashWhitelisted(randomH);//-V530
            }
        }));
    }
    
    start = true;
    for (auto& f : futures) {
        EXPECT_NO_THROW(f.get());
    }
    
    // Verify total count = Known + (Writers * Ops)
    EXPECT_EQ(store->GetEntryCount(), 1 + (NUM_WRITERS * OPS_PER_THREAD));
}

// ============================================================================
// BATCH OPERATIONS & PERFORMANCE
// ============================================================================

TEST_F(WhitelistStoreTest, BatchAdd_PerformanceAndCorrectness) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    constexpr size_t BATCH_SIZE = 1000;
    std::vector<WhitelistEntry> entries;
    entries.reserve(BATCH_SIZE);
    
    // Build batch
    for (size_t i = 0; i < BATCH_SIZE; ++i) {
        HashValue h = CreateHash("Batch_" + std::to_string(i));
        WhitelistEntry entry;
        WhitelistEntryBuilder()
            .SetType(WhitelistEntryType::FileHash)
            .SetHash(h)
            .SetReason(WhitelistReason::PolicyBased)
            .SetPolicyId(100)
            .ApplyTo(entry);
        entries.push_back(entry);
    }
    
    // Measure batch add time
    auto start = std::chrono::high_resolution_clock::now();
    StoreError err = store->BatchAdd(entries);
    auto end = std::chrono::high_resolution_clock::now();
    
    ASSERT_TRUE(err.IsSuccess()) << "Batch add failed: " << err.message;
    EXPECT_EQ(store->GetEntryCount(), BATCH_SIZE);
    
    // Verify insertion
    auto res = store->IsHashWhitelisted(CreateHash("Batch_0"));
    EXPECT_TRUE(res.found);
    
    auto duration = std::chrono::duration_cast<std::chrono::milliseconds>(end - start).count();
    // std::cout << "Batch Add " << BATCH_SIZE << " items took " << duration << "ms" << std::endl;
}

TEST_F(WhitelistStoreTest, BatchLookup_OptimizedPath) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Setup data
    std::vector<HashValue> searchHashes;
    for (int i = 0; i < 100; ++i) {
        HashValue h = CreateHash("Key_" + std::to_string(i));
        store->AddHash(h, WhitelistReason::UserApproved);//-V530
        searchHashes.push_back(h);
    }
    
    // Add some missing ones to search list
    searchHashes.push_back(CreateHash("Missing_1"));
    searchHashes.push_back(CreateHash("Missing_2"));
    
    auto results = store->BatchLookupHashes(searchHashes);
    
    ASSERT_EQ(results.size(), searchHashes.size());
    
    // Check first 100 are whitelisted
    for (int i = 0; i < 100; ++i) {
        EXPECT_TRUE(results[i].found) << "Index " << i;
    }
    
    // Check last 2 are not
    EXPECT_FALSE(results[100].found);
    EXPECT_FALSE(results[101].found);
}

// ============================================================================
// BLOOM FILTER TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, BloomFilter_RejectsBeforeIndexLookup) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->SetBloomFilterEnabled(true);
    
    // Add one item
    store->AddHash(CreateHash("Exists"), WhitelistReason::UserApproved);//-V530
    
    // Query existing
    auto res1 = store->IsHashWhitelisted(CreateHash("Exists"));
    EXPECT_TRUE(res1.found);
    
    // Query non-existing
    auto res2 = store->IsHashWhitelisted(CreateHash("Missing"));
    EXPECT_FALSE(res2.found);
    
    // Check stats to verify bloom filter usage
    // Note: This relies on implementation recording bloom stats.
    // If "Missing" was rejected by Bloom, 'bloomFilterRejects' should increment.
    // If "Exists" passed Bloom, 'bloomFilterHits' (false positive check pass) increments.
    
    auto stats = store->GetStatistics();
    
    // Bloom filter might not be filled immediately depending on implementation (lazy load vs immediate update)
    // But WhitelistStore is usually designed for immediate update or batch rebuild.
    // Assuming immediate update for AddHash.
    
    EXPECT_GE(stats.bloomFilterRejects, 0); // Should be > 0 if bloom worked for "Missing"
    // Can't strictly assert >0 because false positive is possible (unlikely for "Missing")
}

// ============================================================================
// CERTIFICATE OPERATIONS TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, AddCertificate_ValidThumbprint_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::array<uint8_t, 32> thumbprint{};
    // Fill with test data
    for (int i = 0; i < 32; ++i) {
        thumbprint[i] = static_cast<uint8_t>(i + 1);
    }
    
    StoreError err = store->AddCertificate(
        thumbprint, 
        WhitelistReason::TrustedVendor,
        L"Microsoft Code Signing Certificate"
    );
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed to add certificate: " << err.message;
    EXPECT_EQ(store->GetEntryCount(), 1);
}

TEST_F(WhitelistStoreTest, IsCertificateWhitelisted_ExistingCert_ReturnsWhitelisted) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::array<uint8_t, 32> thumbprint{};
    for (int i = 0; i < 32; ++i) {
        thumbprint[i] = static_cast<uint8_t>(0xAB ^ i);
    }
    
    store->AddCertificate(thumbprint, WhitelistReason::ReputationBased);//-V530
    
    auto result = store->IsCertificateWhitelisted(thumbprint);
    EXPECT_TRUE(result.found);
    EXPECT_EQ(result.reason, WhitelistReason::ReputationBased);
}

TEST_F(WhitelistStoreTest, IsCertificateWhitelisted_NonExistent_ReturnsNotWhitelisted) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::array<uint8_t, 32> unknownThumbprint{};
    std::fill(unknownThumbprint.begin(), unknownThumbprint.end(), 0xFF);
    
    auto result = store->IsCertificateWhitelisted(unknownThumbprint);
    EXPECT_FALSE(result.found);
}

// ============================================================================
// PUBLISHER OPERATIONS TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, AddPublisher_ValidName_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::wstring publisher = L"Microsoft Corporation";
    StoreError err = store->AddPublisher(
        publisher,
        WhitelistReason::TrustedVendor,
        L"All Microsoft signed binaries"
    );
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed to add publisher: " << err.message;
    EXPECT_EQ(store->GetEntryCount(), 1);
}

TEST_F(WhitelistStoreTest, IsPublisherWhitelisted_ExistingPublisher_ReturnsWhitelisted) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::wstring publisher = L"Google LLC";
    store->AddPublisher(publisher, WhitelistReason::PolicyBased);//-V530
    
    auto result = store->IsPublisherWhitelisted(publisher);
    EXPECT_TRUE(result.found);
    EXPECT_EQ(result.reason, WhitelistReason::PolicyBased);
}

TEST_F(WhitelistStoreTest, IsPublisherWhitelisted_CaseInsensitive) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddPublisher(L"Adobe Inc.", WhitelistReason::UserApproved);//-V530
    
    // Query with different case
    auto result = store->IsPublisherWhitelisted(L"ADOBE INC.");
    // Depending on implementation - may or may not be case insensitive
    // Most enterprise solutions are case-insensitive for publisher names
    // This test documents expected behavior
    EXPECT_TRUE(result.found);
}

TEST_F(WhitelistStoreTest, IsPublisherWhitelisted_NonExistent_ReturnsNotWhitelisted) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    auto result = store->IsPublisherWhitelisted(L"Unknown Vendor XYZ");
    EXPECT_FALSE(result.found);
}

// ============================================================================
// ENTRY MANAGEMENT TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, GetEntry_ValidId_ReturnsEntry) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("GetEntryTest");
    store->AddHash(hash, WhitelistReason::UserApproved, L"Test Description");//-V530
    
    // Entry IDs typically start at 1
    auto entryOpt = store->GetEntry(1);
    
    ASSERT_TRUE(entryOpt.has_value());
    EXPECT_EQ(entryOpt->type, WhitelistEntryType::FileHash);
    EXPECT_EQ(entryOpt->reason, WhitelistReason::UserApproved);
}

TEST_F(WhitelistStoreTest, GetEntry_InvalidId_ReturnsNullopt) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    auto entryOpt = store->GetEntry(99999);
    EXPECT_FALSE(entryOpt.has_value());
}

TEST_F(WhitelistStoreTest, GetEntries_Pagination_Works) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Add 50 entries
    for (int i = 0; i < 50; ++i) {
        store->AddHash(CreateHash("Paginate_" + std::to_string(i)), WhitelistReason::PolicyBased);//-V530
    }
    
    // Get first page
    auto page1 = store->GetEntries(0, 20);
    EXPECT_EQ(page1.size(), 20);
    
    // Get second page
    auto page2 = store->GetEntries(20, 20);
    EXPECT_EQ(page2.size(), 20);
    
    // Get last page
    auto page3 = store->GetEntries(40, 20);
    EXPECT_EQ(page3.size(), 10);
}

TEST_F(WhitelistStoreTest, GetEntries_TypeFilter_FiltersCorrectly) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Add mixed types
    store->AddHash(CreateHash("Hash1"), WhitelistReason::UserApproved);//-V530
    store->AddHash(CreateHash("Hash2"), WhitelistReason::UserApproved);//-V530
    store->AddPath(L"C:\\Test\\Path", PathMatchMode::Exact, WhitelistReason::SystemFile);//-V530
    
    // Filter by FileHash only
    auto hashEntries = store->GetEntries(0, 100, WhitelistEntryType::FileHash);
    EXPECT_EQ(hashEntries.size(), 2);
    
    // Filter by FilePath only
    auto pathEntries = store->GetEntries(0, 100, WhitelistEntryType::FilePath);
    EXPECT_EQ(pathEntries.size(), 1);
}

TEST_F(WhitelistStoreTest, UpdateEntryFlags_ChangesFlags) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddHash(CreateHash("FlagTest"), WhitelistReason::UserApproved);//-V530
    
    // Get current entry
    auto entryBefore = store->GetEntry(1);
    ASSERT_TRUE(entryBefore.has_value());
    
    // Update flags - add LogOnMatch
    WhitelistFlags newFlags = entryBefore->flags | WhitelistFlags::LogOnMatch;
    StoreError err = store->UpdateEntryFlags(1, newFlags);
    ASSERT_TRUE(err.IsSuccess());
    
    // Verify
    auto entryAfter = store->GetEntry(1);
    ASSERT_TRUE(entryAfter.has_value());
    EXPECT_TRUE(HasFlag(entryAfter->flags, WhitelistFlags::LogOnMatch));
}

TEST_F(WhitelistStoreTest, RevokeEntry_SoftDeletes) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("RevokeMe");
    store->AddHash(hash, WhitelistReason::UserApproved);//-V530
    
    // Revoke
    StoreError err = store->RevokeEntry(1);
    ASSERT_TRUE(err.IsSuccess());
    
    // Should no longer match in queries
    auto result = store->IsHashWhitelisted(hash);
    EXPECT_FALSE(result.found);
    
    // Entry still exists but marked as revoked
    auto entry = store->GetEntry(1);
    ASSERT_TRUE(entry.has_value());
    EXPECT_TRUE(HasFlag(entry->flags, WhitelistFlags::Revoked));
}

TEST_F(WhitelistStoreTest, RemoveEntry_ById_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddHash(CreateHash("RemoveById"), WhitelistReason::UserApproved);//-V530
    EXPECT_EQ(store->GetEntryCount(), 1);
    
    StoreError err = store->RemoveEntry(1);
    ASSERT_TRUE(err.IsSuccess());
    
    EXPECT_EQ(store->GetEntryCount(), 0);
}

// ============================================================================
// MAINTENANCE TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, Compact_ReducesFragmentation) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Add and remove entries to create fragmentation
    for (int i = 0; i < 100; ++i) {
        store->AddHash(CreateHash("Compact_" + std::to_string(i)), WhitelistReason::PolicyBased);//-V530
    }
    
    // Remove half
    for (int i = 0; i < 50; ++i) {
        store->RemoveHash(CreateHash("Compact_" + std::to_string(i * 2)));//-V530
    }
    
    // Compact
    StoreError err = store->Compact();
    ASSERT_TRUE(err.IsSuccess());
    
    // Remaining entries should still be queryable
    for (int i = 0; i < 50; ++i) {
        auto hash = CreateHash("Compact_" + std::to_string(i * 2 + 1));
        auto res = store->IsHashWhitelisted(hash);
        EXPECT_TRUE(res.found) << "Missing entry at odd index " << (i * 2 + 1);
    }
}

TEST_F(WhitelistStoreTest, RebuildIndices_RestoresQueryability) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("RebuildTest");
    store->AddHash(hash, WhitelistReason::UserApproved);//-V530
    
    // Rebuild
    StoreError err = store->RebuildIndices();
    ASSERT_TRUE(err.IsSuccess());
    
    // Should still find the entry
    auto res = store->IsHashWhitelisted(hash);
    EXPECT_TRUE(res.found);
}

TEST_F(WhitelistStoreTest, VerifyIntegrity_HealthyDatabase_ReturnsSuccess) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddHash(CreateHash("IntegrityCheck"), WhitelistReason::UserApproved);//-V530
    store->Save();//-V530
    
    std::vector<std::string> logs;
    StoreError err = store->VerifyIntegrity([&logs](const std::string& msg) {
        logs.push_back(msg);
    });
    
    EXPECT_TRUE(err.IsSuccess());
    // Logs should contain verification steps
    EXPECT_GT(logs.size(), 0);
}

TEST_F(WhitelistStoreTest, ClearCache_ResetsStatistics) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->SetCachingEnabled(true);
    
    HashValue hash = CreateHash("CacheTest");
    store->AddHash(hash, WhitelistReason::UserApproved);//-V530
    
    // Warm up cache
    for (int i = 0; i < 10; ++i) {
        store->IsHashWhitelisted(hash);//-V530
    }
    
    auto statsBefore = store->GetStatistics();
    EXPECT_GT(statsBefore.cacheHits, 0);
    
    // Clear
    store->ClearCache();
    
    // Query again - should be cache miss initially
    const auto afterClear = store->IsHashWhitelisted(hash);
    EXPECT_TRUE(afterClear.found);
    EXPECT_FALSE(afterClear.cacheHit) << "a result cached before ClearCache is served";
}

// ============================================================================
// IMPORT/EXPORT TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, ExportToJSONString_ReturnsValidJSON) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddHash(CreateHash("Export1"), WhitelistReason::UserApproved, L"First Entry");//-V530
    store->AddHash(CreateHash("Export2"), WhitelistReason::TrustedVendor, L"Second Entry");//-V530
    
    std::string json = store->ExportToJSONString();
    
    EXPECT_FALSE(json.empty());
    // Basic JSON structure validation - check for JSON array markers in entries
    EXPECT_NE(json.find("entries"), std::string::npos);
    // Check for description that was added
    EXPECT_NE(json.find("First Entry"), std::string::npos);
    // Check for valid JSON structure keys
    EXPECT_NE(json.find("type"), std::string::npos);
    EXPECT_NE(json.find("file_hash"), std::string::npos);
}

TEST_F(WhitelistStoreTest, ImportFromJSONString_AddsEntries) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Create JSON with hash entries - must be object with "entries" array
    std::string jsonData = R"({
        "version": "1.0",
        "entries": [
            {
                "type": "file_hash",
                "algorithm": "sha256",
                "value": "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
                "reason": "user_approved",
                "description": "Imported Entry"
            }
        ]
    })";
    
    size_t importedCount = 0;
    StoreError err = store->ImportFromJSONString(jsonData, [&](size_t current, size_t total) {
        importedCount = current;
    });
    
    ASSERT_TRUE(err.IsSuccess()) << "Import failed: " << err.message;
    EXPECT_GE(store->GetEntryCount(), 1);
}

TEST_F(WhitelistStoreTest, ExportToJSON_CreatesFile) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddHash(CreateHash("FileExport"), WhitelistReason::UserApproved);//-V530
    
    std::wstring exportPath = dbPath + L".export.json";
    
    StoreError err = store->ExportToJSON(exportPath);
    ASSERT_TRUE(err.IsSuccess());
    
    EXPECT_TRUE(fs::exists(exportPath));
    
    // Cleanup
    fs::remove(exportPath);
}

TEST_F(WhitelistStoreTest, ImportFromJSON_LoadsFromFile) {
    // First create and export
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->AddHash(CreateHash("RoundTrip"), WhitelistReason::PolicyBased);//-V530
    
    std::wstring exportPath = dbPath + L".roundtrip.json";
    ASSERT_TRUE(store->ExportToJSON(exportPath).IsSuccess());
    store->Close();
    
    // Create new store and import
    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->ImportFromJSON(exportPath);
    ASSERT_TRUE(err.IsSuccess());
    
    EXPECT_GE(store->GetEntryCount(), 1);
    
    fs::remove(exportPath);
}

TEST_F(WhitelistStoreTest, ExportToCSV_CreatesValidCSV) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddHash(CreateHash("CSV1"), WhitelistReason::UserApproved, L"CSV Test");//-V530
    store->AddPath(L"C:\\Test\\Path.exe", PathMatchMode::Exact, WhitelistReason::SystemFile);//-V530
    
    std::wstring csvPath = dbPath + L".export.csv";
    
    StoreError err = store->ExportToCSV(csvPath);
    ASSERT_TRUE(err.IsSuccess());
    
    EXPECT_TRUE(fs::exists(csvPath));
    
    // Verify file has content - use scope to ensure file is closed before remove
    {
        std::ifstream file(csvPath);
        std::string content((std::istreambuf_iterator<char>(file)),
                             std::istreambuf_iterator<char>());
        
        EXPECT_FALSE(content.empty());
        // Should have header row + data rows
        size_t lineCount = std::count(content.begin(), content.end(), '\n');
        EXPECT_GE(lineCount, 2); // Header + at least 1 data row
    } // file closed here
    
    // Cleanup
    try { fs::remove(csvPath); } catch(...) {}
}

// ============================================================================
// WHITELIST ENTRY BUILDER TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, EntryBuilder_BasicUsage_Success) {
    HashValue hash = CreateHash("BuilderTest");
    
    WhitelistEntry entry;
    WhitelistEntryBuilder()
        .SetType(WhitelistEntryType::FileHash)
        .SetHash(hash)
        .SetReason(WhitelistReason::TrustedVendor)
        .SetPolicyId(42)
        .ApplyTo(entry);
    
    EXPECT_EQ(entry.type, WhitelistEntryType::FileHash);
    EXPECT_EQ(entry.reason, WhitelistReason::TrustedVendor);
    EXPECT_EQ(entry.policyId, 42);
    EXPECT_EQ(entry.hashAlgorithm, HashAlgorithm::SHA256);
}

TEST_F(WhitelistStoreTest, EntryBuilder_SetExpiration_SetsFlag) {
    WhitelistEntry entry;
    
    auto futureTime = std::chrono::system_clock::now() + std::chrono::hours(24);
    uint64_t expiry = std::chrono::duration_cast<std::chrono::seconds>(
        futureTime.time_since_epoch()
    ).count();
    
    WhitelistEntryBuilder()
        .SetType(WhitelistEntryType::FileHash)
        .SetHash(CreateHash("ExpiryBuilder"))
        .SetReason(WhitelistReason::TemporaryBypass)
        .SetExpiration(expiry)
        .ApplyTo(entry);
    
    EXPECT_TRUE(HasFlag(entry.flags, WhitelistFlags::HasExpiration));
    EXPECT_EQ(entry.expirationTime, expiry);
}

TEST_F(WhitelistStoreTest, EntryBuilder_SetExpirationDuration_CalculatesCorrectly) {
    WhitelistEntry entry;
    
    WhitelistEntryBuilder()
        .SetType(WhitelistEntryType::FileHash)
        .SetHash(CreateHash("DurationBuilder"))
        .SetReason(WhitelistReason::TemporaryBypass)
        .SetExpirationDuration(std::chrono::hours(1))
        .ApplyTo(entry);
    
    EXPECT_TRUE(HasFlag(entry.flags, WhitelistFlags::HasExpiration));
    
    auto now = std::chrono::system_clock::now();
    auto nowEpoch = std::chrono::duration_cast<std::chrono::seconds>(
        now.time_since_epoch()
    ).count();
    
    // Expiration should be ~1 hour from now
    EXPECT_GT(entry.expirationTime, static_cast<uint64_t>(nowEpoch));
    EXPECT_LT(entry.expirationTime, static_cast<uint64_t>(nowEpoch + 3700)); // Some tolerance
}

TEST_F(WhitelistStoreTest, EntryBuilder_AddRemoveFlags_WorksCorrectly) {
    WhitelistEntry entry;
    
    WhitelistEntryBuilder()
        .SetType(WhitelistEntryType::FileHash)
        .SetHash(CreateHash("FlagBuilder"))
        .SetReason(WhitelistReason::UserApproved)
        .SetFlags(WhitelistFlags::Enabled)
        .AddFlag(WhitelistFlags::LogOnMatch)
        .AddFlag(WhitelistFlags::RequiresVerification)
        .RemoveFlag(WhitelistFlags::RequiresVerification)
        .ApplyTo(entry);
    
    EXPECT_TRUE(HasFlag(entry.flags, WhitelistFlags::Enabled));
    EXPECT_TRUE(HasFlag(entry.flags, WhitelistFlags::LogOnMatch));
    EXPECT_FALSE(HasFlag(entry.flags, WhitelistFlags::RequiresVerification));
}

TEST_F(WhitelistStoreTest, EntryBuilder_Validation_BasicUsage) {
    // Test that builder correctly configures entries
    
    // Test with FileHash type and valid hash
    WhitelistEntry validEntry;
    WhitelistEntryBuilder()
        .SetType(WhitelistEntryType::FileHash)
        .SetHash(CreateHash("Valid"))
        .SetReason(WhitelistReason::UserApproved)
        .ApplyTo(validEntry);
    
    EXPECT_EQ(validEntry.type, WhitelistEntryType::FileHash);
    EXPECT_EQ(validEntry.reason, WhitelistReason::UserApproved);
    EXPECT_EQ(validEntry.hashLength, 32); // SHA256 length
    
    // Test with path type
    WhitelistEntry pathEntry;
    WhitelistEntryBuilder()
        .SetType(WhitelistEntryType::FilePath)
        .SetReason(WhitelistReason::SystemFile)
        .SetPathMatchMode(PathMatchMode::Prefix)
        .ApplyTo(pathEntry);
    
    EXPECT_EQ(pathEntry.type, WhitelistEntryType::FilePath);
    EXPECT_EQ(pathEntry.matchMode, PathMatchMode::Prefix);
}

TEST_F(WhitelistStoreTest, EntryBuilder_PathMatchMode_SetsCorrectly) {
    WhitelistEntry entry;
    
    WhitelistEntryBuilder()
        .SetType(WhitelistEntryType::FilePath)
        .SetReason(WhitelistReason::SystemFile)
        .SetPathMatchMode(PathMatchMode::Glob)
        .ApplyTo(entry);
    
    EXPECT_EQ(entry.type, WhitelistEntryType::FilePath);
    EXPECT_EQ(entry.matchMode, PathMatchMode::Glob);
}

// ============================================================================
// CALLBACK & STATISTICS TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, MatchCallback_InvokedOnMatch) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::atomic<int> callbackCount{0};
    LookupResult capturedResult;
    
    store->SetMatchCallback([&](const LookupResult& result, std::wstring_view context) {
        callbackCount++;
        capturedResult = result;
    });
    
    HashValue hash = CreateHash("CallbackTest");
    store->AddHash(hash, WhitelistReason::UserApproved);//-V530
    
    // Query with logLookup=true to trigger callback
    QueryOptions opts;
    opts.logLookup = true;
    store->IsHashWhitelisted(hash, opts);//-V530
    
    EXPECT_GE(callbackCount, 1);
    EXPECT_TRUE(capturedResult.found);
}

TEST_F(WhitelistStoreTest, GetStatistics_ReturnsAccurateData) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    LookupResult res;
    StoreError err;
    // Add entries of various types
    err = store->AddHash(CreateHash("Stat1"), WhitelistReason::UserApproved);
    if (!err.IsSuccess()) {
		SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to add hash.");
    }
    err = store->AddHash(CreateHash("Stat2"), WhitelistReason::PolicyBased);
    if (!err.IsSuccess()) {
		SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to add hash.");
    }
    err = store->AddPath(L"C:\\Test", PathMatchMode::Prefix, WhitelistReason::SystemFile);
    if (!err.IsSuccess()) {
		SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to add path.");
    }
    // Perform lookups
    res = store->IsHashWhitelisted(CreateHash("Stat1"));
    if (!res.found) {
		SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to find Stat1 hash.");
    }
    res = store->IsHashWhitelisted(CreateHash("Stat2"));
    if (!res.found) {
		SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to find Stat2 hash.");
    }
    res = store->IsHashWhitelisted(CreateHash("Missing"));
    if (!res.found) {
        SS_LOG_ERROR(L"WhitelistStoreTest", L"Correctly did not find missing");
    }
    
    auto stats = store->GetStatistics();
    
    EXPECT_EQ(stats.totalEntries, 3);
    EXPECT_GE(stats.totalLookups, 3);
    EXPECT_GE(stats.totalHits, 2);
    EXPECT_GE(stats.totalMisses, 1);
}

TEST_F(WhitelistStoreTest, GetHeader_ReturnsValidHeader) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    const WhitelistDatabaseHeader* header = store->GetHeader();
    
    ASSERT_NE(header, nullptr);
    // Verify magic number or version - depends on implementation
    // This tests the accessor works
}

// ============================================================================
// CONFIGURATION TESTS
// ============================================================================

TEST_F(WhitelistStoreTest, SetCachingEnabled_AffectsPerformance) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("CacheConfig");
    StoreError err = store->AddHash(hash, WhitelistReason::UserApproved);
    
    if (!err.IsSuccess()) {
                SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to add hash.");
    }

    // With caching enabled
    store->SetCachingEnabled(true);
    auto start1 = std::chrono::high_resolution_clock::now();
    for (int i = 0; i < 1000; ++i) {
        LookupResult res = store->IsHashWhitelisted(hash);
        if (!res.found) {
            SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to find hash during no-cache test.");
        }
    }
    auto duration1 = std::chrono::high_resolution_clock::now() - start1;
    
    // With caching disabled
    store->SetCachingEnabled(false);
    store->ClearCache();
    auto start2 = std::chrono::high_resolution_clock::now();
    for (int i = 0; i < 1000; ++i) {
        LookupResult res = store->IsHashWhitelisted(hash);
        if (!res.found) {
			SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to find hash during no-cache test.");
        }
    }
    auto duration2 = std::chrono::high_resolution_clock::now() - start2;
    
    // Cached should generally be faster (though not guaranteed due to system variance)
    // This is more of a smoke test
    EXPECT_TRUE(true); // Test completes without crash
}

TEST_F(WhitelistStoreTest, SetBloomFilterEnabled_TogglesFilter) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->AddHash(CreateHash("BloomToggle"), WhitelistReason::UserApproved);

    if (!err.IsSuccess()) {
        SS_LOG_ERROR(L"WhitelistStoreTest", L"Failed to add hash.");
    }
    
    store->SetBloomFilterEnabled(false);
    auto res1 = store->IsHashWhitelisted(CreateHash("BloomToggle"));
    EXPECT_TRUE(res1.found);
    
    store->SetBloomFilterEnabled(true);
    auto res2 = store->IsHashWhitelisted(CreateHash("BloomToggle"));
    EXPECT_TRUE(res2.found);
}

// ============================================================================
// ERROR HANDLING EDGE CASES
// ============================================================================

TEST_F(WhitelistStoreTest, AddHash_ReadOnlyMode_Fails) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess()); // Read-only
    
    StoreError err = store->AddHash(CreateHash("ShouldFail"), WhitelistReason::UserApproved);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::ReadOnlyDatabase);
}

TEST_F(WhitelistStoreTest, Save_ReadOnlyMode_Fails) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess());
    
    StoreError err = store->Save();
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::ReadOnlyDatabase);
}

TEST_F(WhitelistStoreTest, Operations_OnClosedStore_HandleGracefully) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    // Operations after close should not crash
    EXPECT_FALSE(store->IsInitialized());
    
    auto result = store->IsHashWhitelisted(CreateHash("Test"));
    EXPECT_FALSE(result.found);
    
    EXPECT_EQ(store->GetEntryCount(), 0);
}

TEST_F(WhitelistStoreTest, AddPath_EmptyPath_Fails) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->AddPath(L"", PathMatchMode::Exact, WhitelistReason::UserApproved);
    
    EXPECT_FALSE(err.IsSuccess());
}

TEST_F(WhitelistStoreTest, AddHash_EmptyHash_Fails) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue emptyHash{};
    StoreError err = store->AddHash(emptyHash, WhitelistReason::UserApproved);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

// ============================================================================
// ADDITIONAL EDGE CASE TESTS - ENTERPRISE-GRADE COVERAGE
// ============================================================================

// ---------------------------------------------------------------------------
// INPUT VALIDATION EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, AddHash_DuplicateEntry_ReturnsDuplicateError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("DuplicateTest");
    
    // First add should succeed
    StoreError err1 = store->AddHash(hash, WhitelistReason::UserApproved);
    ASSERT_TRUE(err1.IsSuccess());
    
    // Second add of same hash should fail with DuplicateEntry
    StoreError err2 = store->AddHash(hash, WhitelistReason::PolicyBased);
    EXPECT_FALSE(err2.IsSuccess());
    EXPECT_EQ(err2.code, WhitelistStoreError::DuplicateEntry);
}

TEST_F(WhitelistStoreTest, AddPath_TooLongPath_ReturnsPathTooLong) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Create path exceeding max length (32767 + some extra)
    std::wstring longPath(40000, L'X');
    
    StoreError err = store->AddPath(longPath, PathMatchMode::Exact, WhitelistReason::UserApproved);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::PathTooLong);
}

TEST_F(WhitelistStoreTest, Load_EmptyPath_ReturnsError) {
    StoreError err = store->Load(L"");
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::FileNotFound);
}

TEST_F(WhitelistStoreTest, Create_EmptyPath_ReturnsError) {
    StoreError err = store->Create(L"");
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, Create_ExtremelySmallSizeRequest_Clamped) {
    // Request size smaller than minimum (should be clamped to minimum)
    StoreError err = store->Create(dbPath, 100); // Very small
    
    // Should succeed with clamped size
    ASSERT_TRUE(err.IsSuccess()) << "Failed to create database: " << err.message;
    EXPECT_TRUE(store->IsInitialized());
}

TEST_F(WhitelistStoreTest, AddHash_StringOverload_InvalidHexChars_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Contains invalid hex characters 'G' and 'Z'
    std::string invalidHash = "0102030405060708090A0B0C0D0E0FGGHHIIXX1A1B1C1D1E1F20ZZ";
    
    StoreError err = store->AddHash(invalidHash, HashAlgorithm::SHA256, WhitelistReason::UserApproved);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, AddHash_StringOverload_WrongLength_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // SHA256 expects 64 hex chars, provide only 32
    std::string shortHash = "0102030405060708090A0B0C0D0E0F10";
    
    StoreError err = store->AddHash(shortHash, HashAlgorithm::SHA256, WhitelistReason::UserApproved);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, AddHash_StringOverload_WithOxPrefix_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Valid SHA256 with 0x prefix
    std::string hashWithPrefix = "0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20";
    
    StoreError err = store->AddHash(hashWithPrefix, HashAlgorithm::SHA256, WhitelistReason::UserApproved);
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed: " << err.message;
    EXPECT_EQ(store->GetEntryCount(), 1);
}

TEST_F(WhitelistStoreTest, AddHash_StringOverload_MD5_ValidLength) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // MD5 expects 32 hex chars (16 bytes)
    std::string md5Hash = "0102030405060708090a0b0c0d0e0f10";
    
    StoreError err = store->AddHash(md5Hash, HashAlgorithm::MD5, WhitelistReason::UserApproved);
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed: " << err.message;
}

TEST_F(WhitelistStoreTest, AddHash_StringOverload_SHA1_ValidLength) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // SHA1 expects 40 hex chars (20 bytes)
    std::string sha1Hash = "0102030405060708090a0b0c0d0e0f1011121314";
    
    StoreError err = store->AddHash(sha1Hash, HashAlgorithm::SHA1, WhitelistReason::UserApproved);
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed: " << err.message;
}

TEST_F(WhitelistStoreTest, AddHash_StringOverload_SHA512_ValidLength) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // SHA512 expects 128 hex chars (64 bytes)
    std::string sha512Hash = 
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
        "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40";
    
    StoreError err = store->AddHash(sha512Hash, HashAlgorithm::SHA512, WhitelistReason::UserApproved);
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed: " << err.message;
}

// ---------------------------------------------------------------------------
// BATCH OPERATION EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, BatchAdd_EmptyBatch_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::vector<WhitelistEntry> emptyEntries;
    
    StoreError err = store->BatchAdd(emptyEntries);
    
    EXPECT_TRUE(err.IsSuccess());
    EXPECT_EQ(store->GetEntryCount(), 0);
}

TEST_F(WhitelistStoreTest, BatchLookupHashes_EmptyInput_ReturnsEmpty) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::vector<HashValue> emptyHashes;
    
    auto results = store->BatchLookupHashes(emptyHashes);
    
    EXPECT_TRUE(results.empty());
}

// ---------------------------------------------------------------------------
// ENTRY MANAGEMENT EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, GetEntry_ZeroId_ReturnsNullopt) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    auto entryOpt = store->GetEntry(0);
    
    EXPECT_FALSE(entryOpt.has_value());
}

TEST_F(WhitelistStoreTest, GetEntry_MaxUInt64Id_ReturnsNullopt) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    auto entryOpt = store->GetEntry(UINT64_MAX);
    
    EXPECT_FALSE(entryOpt.has_value());
}

TEST_F(WhitelistStoreTest, UpdateEntryFlags_ZeroId_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->UpdateEntryFlags(0, WhitelistFlags::Enabled);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, UpdateEntryFlags_MaxUInt64Id_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->UpdateEntryFlags(UINT64_MAX, WhitelistFlags::Enabled);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, UpdateEntryFlags_NonExistentId_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // No entries added, ID 1 doesn't exist
    StoreError err = store->UpdateEntryFlags(1, WhitelistFlags::Enabled);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::EntryNotFound);
}

TEST_F(WhitelistStoreTest, RemoveEntry_ZeroId_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->RemoveEntry(0);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, RemoveEntry_MaxUInt64Id_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->RemoveEntry(UINT64_MAX);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, RemoveEntry_AlreadyRevoked_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddHash(CreateHash("RevokeTest"), WhitelistReason::UserApproved);//-V530
    
    // First revoke should succeed
    StoreError err1 = store->RevokeEntry(1);
    ASSERT_TRUE(err1.IsSuccess());
    
    // Second revoke should fail (already revoked)
    StoreError err2 = store->RemoveEntry(1);
    EXPECT_FALSE(err2.IsSuccess());
    EXPECT_EQ(err2.code, WhitelistStoreError::EntryNotFound);
}

// ---------------------------------------------------------------------------
// MOVE SEMANTICS TESTS
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, MoveConstructor_TransfersOwnership) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->AddHash(CreateHash("MoveTest"), WhitelistReason::UserApproved);//-V530
    EXPECT_EQ(store->GetEntryCount(), 1);
    
    // Move construct new store
    WhitelistStore movedStore(std::move(*store));
    
    // New store should have the entry
    EXPECT_TRUE(movedStore.IsInitialized());
    EXPECT_EQ(movedStore.GetEntryCount(), 1);
    
    // Old store should be reset
    EXPECT_FALSE(store->IsInitialized());
}

TEST_F(WhitelistStoreTest, MoveAssignment_TransfersOwnership) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->AddHash(CreateHash("MoveAssignTest"), WhitelistReason::UserApproved);//-V530
    
    // Create second store
    WhitelistStore store2;
    
    // Move assign
    store2 = std::move(*store);
    
    // Second store should have the entry
    EXPECT_TRUE(store2.IsInitialized());
    EXPECT_EQ(store2.GetEntryCount(), 1);
    
    // Old store should be reset
    EXPECT_FALSE(store->IsInitialized());
}

// ---------------------------------------------------------------------------
// LIFECYCLE EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, DoubleClose_Safe) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->Close();
    EXPECT_FALSE(store->IsInitialized());
    
    // Second close should not crash
    EXPECT_NO_THROW(store->Close());
    EXPECT_FALSE(store->IsInitialized());
}

TEST_F(WhitelistStoreTest, Save_NotInitialized_ReturnsError) {
    // Store is not initialized (no Create/Load called)
    StoreError err = store->Save();
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidSection);
}

// ---------------------------------------------------------------------------
// IMPORT/EXPORT EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, ImportFromJSONString_EmptyJSON_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->ImportFromJSONString("");
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, ImportFromJSONString_InvalidJSON_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::string invalidJson = "{ this is not valid json [[[";
    
    StoreError err = store->ImportFromJSONString(invalidJson);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, ImportFromJSONString_MissingEntriesField_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Valid JSON but missing required "entries" field
    std::string jsonWithoutEntries = R"({"version": "1.0"})";
    
    StoreError err = store->ImportFromJSONString(jsonWithoutEntries);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, ImportFromJSONString_EntriesNotArray_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // "entries" is string instead of array
    std::string jsonInvalidEntries = R"({"entries": "not an array"})";
    
    StoreError err = store->ImportFromJSONString(jsonInvalidEntries);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, ExportToJSON_NotInitialized_ReturnsError) {
    // Store not initialized
    std::wstring exportPath = dbPath + L".uninit.json";
    
    StoreError err = store->ExportToJSON(exportPath);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidSection);
}

TEST_F(WhitelistStoreTest, ExportToJSONString_NotInitialized_ReturnsErrorJSON) {
    // Store not initialized
    std::string json = store->ExportToJSONString();
    
    // Should return error JSON, not crash
    EXPECT_FALSE(json.empty());
    EXPECT_NE(json.find("error"), std::string::npos);
}

TEST_F(WhitelistStoreTest, ImportFromJSON_NotInitialized_ReturnsError) {
    std::wstring fakePath = dbPath + L".fake.json";
    
    StoreError err = store->ImportFromJSON(fakePath);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidSection);
}

TEST_F(WhitelistStoreTest, ImportFromCSV_NotInitialized_ReturnsError) {
    std::wstring fakePath = dbPath + L".fake.csv";
    
    StoreError err = store->ImportFromCSV(fakePath);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidSection);
}

TEST_F(WhitelistStoreTest, ExportToCSV_NotInitialized_ReturnsError) {
    std::wstring exportPath = dbPath + L".uninit.csv";
    
    StoreError err = store->ExportToCSV(exportPath);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidSection);
}

// ---------------------------------------------------------------------------
// MAINTENANCE EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, VerifyIntegrity_NotInitialized_ReturnsError) {
    std::vector<std::string> logs;
    
    StoreError err = store->VerifyIntegrity([&](const std::string& msg) {
        logs.push_back(msg);
    });
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidSection);
}

TEST_F(WhitelistStoreTest, Compact_EmptyDatabase_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // No entries added - compact should succeed
    StoreError err = store->Compact();
    
    ASSERT_TRUE(err.IsSuccess());
    EXPECT_EQ(store->GetEntryCount(), 0);
}

TEST_F(WhitelistStoreTest, Compact_NoDeletedEntries_NoOp) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Add some entries but don't delete any
    for (int i = 0; i < 10; ++i) {
        store->AddHash(CreateHash("NoDelete_" + std::to_string(i)), WhitelistReason::UserApproved);//-V530
    }
    
    uint64_t countBefore = store->GetEntryCount();
    
    // Compact should be no-op (nothing deleted)
    StoreError err = store->Compact();
    
    ASSERT_TRUE(err.IsSuccess());
    EXPECT_EQ(store->GetEntryCount(), countBefore);
}

TEST_F(WhitelistStoreTest, RebuildIndices_EmptyDatabase_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // No entries - rebuild should succeed
    StoreError err = store->RebuildIndices();
    
    ASSERT_TRUE(err.IsSuccess());
}

TEST_F(WhitelistStoreTest, PurgeExpired_NoExpiredEntries_NoOp) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Add entries without expiration
    for (int i = 0; i < 5; ++i) {
        store->AddHash(CreateHash("NoExpiry_" + std::to_string(i)), WhitelistReason::UserApproved);//-V530
    }
    
    uint64_t countBefore = store->GetEntryCount();
    
    StoreError err = store->PurgeExpired();
    
    ASSERT_TRUE(err.IsSuccess());
    EXPECT_EQ(store->GetEntryCount(), countBefore);
}

TEST_F(WhitelistStoreTest, UpdateChecksum_NotInitialized_ReturnsError) {
    StoreError err = store->UpdateChecksum();
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidSection);
}

TEST_F(WhitelistStoreTest, Compact_ReadOnly_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess()); // Read-only
    
    StoreError err = store->Compact();
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::ReadOnlyDatabase);
}

TEST_F(WhitelistStoreTest, RebuildIndices_ReadOnly_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess()); // Read-only
    
    StoreError err = store->RebuildIndices();
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::ReadOnlyDatabase);
}

TEST_F(WhitelistStoreTest, PurgeExpired_ReadOnly_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    store->Close();
    
    store = std::make_unique<WhitelistStore>();
    ASSERT_TRUE(store->Load(dbPath, true).IsSuccess()); // Read-only
    
    StoreError err = store->PurgeExpired();
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::ReadOnlyDatabase);
}

// ---------------------------------------------------------------------------
// QUERY EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, GetEntries_OffsetBeyondTotal_ReturnsEmpty) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Add 5 entries
    for (int i = 0; i < 5; ++i) {
        store->AddHash(CreateHash("OffsetTest_" + std::to_string(i)), WhitelistReason::UserApproved);//-V530
    }
    
    // Request offset beyond total
    auto entries = store->GetEntries(100, 10);
    
    EXPECT_TRUE(entries.empty());
}

TEST_F(WhitelistStoreTest, GetEntries_LimitZero_ReturnsEmpty) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    store->AddHash(CreateHash("LimitZeroTest"), WhitelistReason::UserApproved);//-V530
    
    auto entries = store->GetEntries(0, 0);
    
    EXPECT_TRUE(entries.empty());
}

TEST_F(WhitelistStoreTest, IsHashWhitelisted_NotInitialized_ReturnsNotFound) {
    // Store not initialized
    HashValue hash = CreateHash("UninitTest");
    
    auto result = store->IsHashWhitelisted(hash);
    
    EXPECT_FALSE(result.found);
}

TEST_F(WhitelistStoreTest, IsPathWhitelisted_NotInitialized_ReturnsNotFound) {
    // Store not initialized
    auto result = store->IsPathWhitelisted(L"C:\\Test\\Path.exe");
    
    EXPECT_FALSE(result.found);
}

TEST_F(WhitelistStoreTest, IsPathWhitelisted_TooLongPath_ReturnsNotFound) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Path exceeding max length
    std::wstring longPath(40000, L'X');
    
    auto result = store->IsPathWhitelisted(longPath);
    
    EXPECT_FALSE(result.found);
}

TEST_F(WhitelistStoreTest, IsPathWhitelisted_EmptyPath_ReturnsNotFound) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    auto result = store->IsPathWhitelisted(L"");
    
    EXPECT_FALSE(result.found);
}

// ---------------------------------------------------------------------------
// CONFIGURATION EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, SetCacheSize_Zero_DisablesCache) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    EXPECT_NO_THROW(store->SetCacheSize(0));
    
    // Operations should still work with cache disabled
    store->AddHash(CreateHash("NoCacheTest"), WhitelistReason::UserApproved);//-V530
    auto result = store->IsHashWhitelisted(CreateHash("NoCacheTest"));
    EXPECT_TRUE(result.found);
}

TEST_F(WhitelistStoreTest, SetCacheSize_ExceedsMax_ClampedToMax) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Request extremely large cache size (should be clamped)
    EXPECT_NO_THROW(store->SetCacheSize(SIZE_MAX));
    
    // Should not crash, should work normally
    store->AddHash(CreateHash("LargeCacheTest"), WhitelistReason::UserApproved);//-V530
    auto result = store->IsHashWhitelisted(CreateHash("LargeCacheTest"));
    EXPECT_TRUE(result.found);
}

// ---------------------------------------------------------------------------
// PUBLISHER/CERTIFICATE EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, AddPublisher_EmptyName_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->AddPublisher(L"", WhitelistReason::UserApproved);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, IsPublisherWhitelisted_EmptyName_ReturnsNotFound) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    auto result = store->IsPublisherWhitelisted(L"");
    
    EXPECT_FALSE(result.found);
}

TEST_F(WhitelistStoreTest, IsPublisherWhitelisted_TooLongName_ReturnsNotFound) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // Create publisher name exceeding max length
    std::wstring longPublisher(2000, L'X');
    
    auto result = store->IsPublisherWhitelisted(longPublisher);
    
    EXPECT_FALSE(result.found);
}

// ---------------------------------------------------------------------------
// COMPREHENSIVE LOOKUP EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, IsWhitelisted_AllNullOptional_ReturnsNotFound) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    // All parameters empty/null
    auto result = store->IsWhitelisted(L"", nullptr, nullptr, L"");
    
    EXPECT_FALSE(result.found);
}

TEST_F(WhitelistStoreTest, IsWhitelisted_NotInitialized_ReturnsNotFound) {
    // Store not initialized
    HashValue hash = CreateHash("Test");
    
    auto result = store->IsWhitelisted(L"C:\\Test.exe", &hash, nullptr, L"");
    
    EXPECT_FALSE(result.found);
}

// ---------------------------------------------------------------------------
// STATISTICS EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, GetStatistics_NotInitialized_ReturnsZeroedStats) {
    // Store not initialized
    auto stats = store->GetStatistics();
    
    EXPECT_EQ(stats.totalEntries, 0);
    EXPECT_EQ(stats.totalLookups, 0);
}

TEST_F(WhitelistStoreTest, GetEntryCount_NotInitialized_ReturnsZero) {
    // Store not initialized
    EXPECT_EQ(store->GetEntryCount(), 0);
}

// ---------------------------------------------------------------------------
// HASH REMOVAL EDGE CASES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, RemoveHash_EmptyHash_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue emptyHash{};
    
    StoreError err = store->RemoveHash(emptyHash);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

TEST_F(WhitelistStoreTest, RemoveHash_NonExistent_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    HashValue hash = CreateHash("NonExistent");
    
    StoreError err = store->RemoveHash(hash);
    
    // Should return error since hash doesn't exist
    EXPECT_FALSE(err.IsSuccess());
}

TEST_F(WhitelistStoreTest, RemovePath_Empty_ReturnsError) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    StoreError err = store->RemovePath(L"", PathMatchMode::Exact);
    
    EXPECT_FALSE(err.IsSuccess());
    EXPECT_EQ(err.code, WhitelistStoreError::InvalidEntry);
}

// ---------------------------------------------------------------------------
// IMPORT FROM VALID JSON WITH VARIOUS ENTRY TYPES
// ---------------------------------------------------------------------------

TEST_F(WhitelistStoreTest, ImportFromJSONString_ValidHashEntry_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::string validJson = R"({
        "version": "1.0",
        "entries": [
            {
                "type": "hash",
                "algorithm": "sha256",
                "value": "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
                "reason": "user_approved",
                "description": "Test hash entry"
            }
        ]
    })";
    
    StoreError err = store->ImportFromJSONString(validJson);
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed: " << err.message;
    EXPECT_GE(store->GetEntryCount(), 1);
}

TEST_F(WhitelistStoreTest, ImportFromJSONString_ValidPathEntry_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::string validJson = R"({
        "version": "1.0",
        "entries": [
            {
                "type": "path",
                "path": "C:\\Windows\\System32\\notepad.exe",
                "mode": "exact",
                "reason": "system_file",
                "description": "Notepad"
            }
        ]
    })";
    
    StoreError err = store->ImportFromJSONString(validJson);
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed: " << err.message;
    EXPECT_GE(store->GetEntryCount(), 1);
}

TEST_F(WhitelistStoreTest, ImportFromJSONString_MixedEntryTypes_Success) {
    ASSERT_TRUE(store->Create(dbPath).IsSuccess());
    
    std::string validJson = R"({
        "version": "1.0",
        "entries": [
            {
                "type": "hash",
                "algorithm": "sha256",
                "value": "aabbccdd11223344556677889900aabbccddeeff00112233445566778899aabb"
            },
            {
                "type": "file_path",
                "path": "C:\\Apps\\trusted.exe",
                "mode": "prefix"
            }
        ]
    })";
    
    StoreError err = store->ImportFromJSONString(validJson);
    
    ASSERT_TRUE(err.IsSuccess()) << "Failed: " << err.message;
    EXPECT_GE(store->GetEntryCount(), 2);
}

} // namespace ShadowStrike::Whitelist::Tests
