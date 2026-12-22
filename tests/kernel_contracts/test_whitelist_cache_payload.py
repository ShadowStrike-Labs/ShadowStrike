#!/usr/bin/env python3
"""Guard: the whitelist query cache copies only trivially copyable data under its SeqLock (task 427).

GetFromCache copies a cache slot while AddToCache may be writing it; the sequence check
discards a torn copy only after the copy was made. The slot held a whole LookupResult,
whose std::string description a reader could copy while a writer freed its buffer. The
slot now holds a CachedLookup (no description: a hit reads it from the string pool), and a
static_assert in WhiteListStore.hpp rejects any member read under the SeqLock that is not
trivially copyable. A gtest cannot observe a missing static_assert, so these checks keep it
and the member type in place.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HPP = ROOT / "src/PhantomCore/Whitelist/WhiteListStore.hpp"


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


def struct_body(code: str, head: str) -> str:
    start = code.find(head)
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


class CachePayloadIsTriviallyCopyable(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(HPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.entry = struct_body(cls.code, "struct alignas(ShadowStrike::Whitelist::CACHE_LINE_SIZE) CacheEntry")

    def test_the_slot_holds_a_cached_lookup_not_a_lookup_result(self):
        self.assertTrue(self.entry, "CacheEntry not found")
        self.assertRegex(self.entry, r"\n\s*CachedLookup\s+result\s*\{\s*\}\s*;",
                         "CacheEntry::result must be a CachedLookup")
        self.assertNotRegex(self.entry, r"\bLookupResult\s+result\b",
                            "CacheEntry holds a LookupResult (with its std::string) again")

    def test_a_static_assert_covers_every_member_read_under_the_seqlock(self):
        asserts = re.findall(r"static_assert\s*\((.*?)\)\s*;", self.code, re.S)
        covering = [a for a in asserts
                    if all(re.search(r"std::is_trivially_copyable_v\s*<\s*decltype\s*\(\s*CacheEntry::"
                                     + member + r"\s*\)\s*>", a)
                           for member in ("hash", "result", "generation"))]
        self.assertTrue(covering, "the static_assert over CacheEntry's SeqLock-read members is gone")

    def test_get_from_cache_returns_the_trivially_copyable_type(self):
        self.assertRegex(self.code, r"std::optional\s*<\s*CachedLookup\s*>\s*GetFromCache\s*\(",
                         "GetFromCache must copy out a CachedLookup")


if __name__ == "__main__":
    unittest.main()
