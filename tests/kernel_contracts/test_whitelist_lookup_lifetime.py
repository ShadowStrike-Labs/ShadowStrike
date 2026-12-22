#!/usr/bin/env python3
"""Guard: whitelist lookups are counted, and Close and SetCacheSize wait for them (task 428).

IsHashWhitelisted and IsPathWhitelisted take no lock, while Close (also reached from Load
and Create) released the indices, the string pool, the mapped view and the query cache, and
SetCacheSize reallocated the cache, with lookups possibly in flight. A lookup now counts
itself (LookupPin) before it checks the gates, and the writers move their gate before they
wait for the count to drain. The WhitelistStoreTest lifetime gtests run a hash lookup across
Close, Load and SetCacheSize; these checks pin what no deterministic gtest can stop at: the
order inside LookupPin, the wait for lookups that bypass the cache, the path lookup, the
release before the match callback, and the cache restore while the store is still closed.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Whitelist/WhiteListStore.cpp"


def strip_comments(source: str) -> str:
    """Remove // and /* */ comments, leaving string and char literals intact."""
    out = []
    i = 0
    n = len(source)
    quote = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
        elif ch == "/" and nxt == "/":
            end = source.find("\n", i)
            i = n if end == -1 else end
        elif ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
        else:
            if ch in ('"', "'"):
                quote = ch
            out.append(ch)
            i += 1
    return "".join(out)


def function_body(code: str, signature: str) -> str:
    start = code.find(signature)
    if start < 0:
        return ""
    brace = code.find("{", start)
    depth = 0
    for i in range(brace, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace:i + 1]
    return ""


def position(test, body, needle, what):
    index = body.find(needle)
    test.assertGreaterEqual(index, 0, f"{what}: '{needle}' not found")
    return index


class LookupsAreCountedAndWaitedFor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(CPP.read_text(encoding="utf-8-sig", errors="surrogateescape"))
        cls.pin = function_body(cls.code, "WhitelistStore::LookupPin::LookupPin(const WhitelistStore& store) noexcept")
        cls.wait = function_body(cls.code, "void WhitelistStore::WaitForLookupsUnsafe(bool uncachedToo) const noexcept")
        cls.close = function_body(cls.code, "void WhitelistStore::Close() noexcept")
        cls.close_internal = function_body(cls.code, "void WhitelistStore::CloseInternal() noexcept")
        cls.resize = function_body(cls.code, "void WhitelistStore::SetCacheSize(size_t entries) noexcept")
        cls.load = function_body(cls.code, "StoreError WhitelistStore::Load(const std::wstring& databasePath, bool readOnly) noexcept")
        cls.create = function_body(cls.code, "StoreError WhitelistStore::Create(const std::wstring& databasePath, uint64_t initialSizeBytes) noexcept")
        cls.hash_lookup = function_body(cls.code, "LookupResult WhitelistStore::IsHashWhitelisted(\n    const HashValue& hash,")
        cls.path_lookup = function_body(cls.code, "LookupResult WhitelistStore::IsPathWhitelisted(")

    def test_a_lookup_counts_itself_before_it_checks_the_gates(self):
        self.assertIn("store.m_lookups[ThisThreadsLookupStripe() % LOOKUP_STRIPES]", self.pin,
                      "a lookup no longer counts itself in its thread's stripe")
        self.assertIn("m_counter = resizing ? &stripe.uncached : &stripe.cached;", self.pin)
        count = position(self, self.pin, "m_counter->fetch_add(1, std::memory_order_seq_cst)", "LookupPin")
        opened = position(self, self.pin, "m_storeOpen = store.m_initialized.load(std::memory_order_seq_cst)", "LookupPin")
        resize = position(self, self.pin, "!store.m_cacheResizing.load(std::memory_order_seq_cst)", "LookupPin")
        self.assertLess(count, opened, "the store gate is checked before the lookup is counted")
        self.assertLess(count, resize, "the cache gate is checked before the lookup is counted")
        self.assertRegex(self.pin, r"m_cacheUsable\s*=\s*m_storeOpen\s*&&\s*!resizing\s*&&",
                         "a lookup counted in `uncached` may use the cache")

    def test_close_turns_lookups_away_waits_and_only_then_releases(self):
        gate = position(self, self.close_internal, "m_initialized.store(false, std::memory_order_seq_cst);", "CloseInternal")
        wait = position(self, self.close_internal, "WaitForLookupsUnsafe(true);", "CloseInternal")
        self.assertLess(gate, wait, "CloseInternal waits before it turns new lookups away")
        for release in ("m_hashBloomFilter.reset()", "m_pathBloomFilter.reset()", "m_hashIndex.reset()",
                        "m_pathIndex.reset()", "m_stringPool.reset()", "m_queryCache.clear()",
                        "MemoryMapping::CloseView(m_mappedView)"):
            self.assertLess(wait, position(self, self.close_internal, release, "CloseInternal"),
                            f"{release} happens before the lookups in flight have finished")
        self.assertEqual(1, self.close_internal.count("m_initialized.store("),
                         "CloseInternal marks the store closed a second time")

    def test_every_close_goes_through_close_internal(self):
        self.assertIn("CloseInternal();", self.close)
        self.assertNotRegex(self.close, r"\.reset\(\)|CloseView|m_queryCache", "Close releases on its own")
        self.assertLess(position(self, self.load, "CloseInternal();", "Load"),
                        position(self, self.load, "MemoryMapping::OpenView(", "Load"))
        self.assertLess(position(self, self.create, "Close();", "Create"),
                        position(self, self.create, "MemoryMapping::CreateDatabase(", "Create"))
        for release in ("m_hashIndex.reset()", "m_pathIndex.reset()", "m_stringPool.reset()",
                        "MemoryMapping::CloseView(m_mappedView)"):
            outside = self.code.replace(self.close_internal, "")
            for fn in (self.load, self.create):
                outside = outside.replace(fn, "")
            self.assertNotIn(release, outside, f"{release} outside CloseInternal, Load and Create")

    def test_close_also_waits_for_lookups_that_bypass_the_cache_in_every_stripe(self):
        self.assertRegex(self.wait, r"for\s*\(\s*const LookupCounters&\s*stripe\s*:\s*m_lookups\s*\)",
                         "WaitForLookupsUnsafe does not look at every stripe")
        self.assertIn("stripe.cached.load(std::memory_order_seq_cst) != 0", self.wait)
        self.assertRegex(self.wait, r"uncachedToo\s*&&\s*stripe\.uncached\.load\(std::memory_order_seq_cst\)\s*!=\s*0")
        self.assertRegex(self.wait, r"for\s*\([^)]*inFlight\(\)", "WaitForLookupsUnsafe does not loop until drained")

    def test_set_cache_size_raises_the_gate_waits_resizes_and_lowers_it(self):
        raised = position(self, self.resize, "m_cacheResizing.store(true, std::memory_order_seq_cst);", "SetCacheSize")
        wait = position(self, self.resize, "WaitForLookupsUnsafe(false);", "SetCacheSize")
        resized = position(self, self.resize, "m_queryCache.resize(entries);", "SetCacheSize")
        lowered = position(self, self.resize, "m_cacheResizing.store(false, std::memory_order_seq_cst);", "SetCacheSize")
        self.assertLess(raised, wait)
        self.assertLess(wait, resized)
        self.assertLess(resized, lowered)
        self.assertGreater(lowered, self.resize.rfind("catch ("), "the gate stays up when the resize throws")

    def test_both_lookups_are_counted_before_they_read_and_released_before_the_callback(self):
        for name, body, first_reads in (
                ("IsHashWhitelisted", self.hash_lookup,
                 ("m_cacheGeneration.load", "GetFromCache(", "m_hashBloomFilter", "m_hashIndex", "m_mappedView")),
                ("IsPathWhitelisted", self.path_lookup,
                 ("m_pathIndex", "m_mappedView", "m_stringPool"))):
            pin = position(self, body, "LookupPin pin(*this);", name)
            position(self, body, "if (!pin.StoreOpen())", name)
            for read in first_reads:
                self.assertLess(pin, position(self, body, read, name), f"{name} reads {read} before it is counted")
            self.assertNotIn("m_initialized.load", body, f"{name} checks the store gate without being counted")
            self.assertLess(position(self, body, "pin.Release();", name), position(self, body, "NotifyMatch(", name),
                            f"{name} is still counted while the match callback runs")

    def test_a_hash_lookup_uses_the_cache_only_when_its_pin_allows(self):
        self.assertIn("const bool useCache = options.useCache && pin.CacheUsable();", self.hash_lookup)
        self.assertNotIn("options.useCache &&", self.hash_lookup.replace(
            "const bool useCache = options.useCache && pin.CacheUsable();", ""))
        self.assertEqual(self.hash_lookup.count("GetFromCache(") + self.hash_lookup.count("AddToCache("),
                         len(re.findall(r"if \(useCache && m_cachingEnabled\.load\(std::memory_order_acquire\)\)",
                                        self.hash_lookup)),
                         "a cache access is not guarded by useCache")

    def test_load_and_create_restore_the_cache_while_the_store_is_closed(self):
        for name, body in (("Load", self.load), ("Create", self.create)):
            self.assertLess(position(self, body, "RestoreQueryCacheUnsafe();", name),
                            position(self, body, "m_initialized.store(true", name),
                            f"{name} resizes the cache after lookups may use it")


if __name__ == "__main__":
    unittest.main()
