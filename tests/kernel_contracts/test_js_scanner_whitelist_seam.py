#!/usr/bin/env python3
"""Guard: JavaScriptScanner never builds its own whitelist store (task 181).

ScanContent default-constructed a WhitelistStore on the stack for every script it
scanned, on the on-access path. A default-constructed store is never initialised
(only Load/Create set m_initialized), so the known-good check could not succeed,
and the constructor zero-fills a 65,536-entry query cache - several megabytes -
on each call. The store is now injected through SetWhitelistStore.

The ordering is pinned as well: the known-good skip runs after the threat-intel
known-bad check, so a whitelist entry can never outrank a malicious verdict, and
the skip is not cached, so the next scan of the same content reaches that check
again.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JS_CPP = ROOT / "src/PhantomCore/Scripts/JavaScriptScanner.cpp"
JS_HPP = ROOT / "src/PhantomCore/Scripts/JavaScriptScanner.hpp"
SCAN_CONTENT = "JSScanResult JavaScriptScannerImpl::ScanContent("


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


def function_body(source: str, signature: str) -> str:
    """Brace-balanced body after `signature`, ignoring braces inside literals."""
    assert source.count(signature) == 1, f"{signature!r} is not unique"
    i = source.index("{", source.index(signature))
    depth = 0
    quote = None
    start = i
    while i < len(source):
        ch = source[i]
        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start:i + 1]
        i += 1
    raise AssertionError(f"unbalanced body for {signature!r}")


class JavaScriptScannerWhitelistSeam(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = strip_comments(JS_CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.hpp = strip_comments(JS_HPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.scan = function_body(cls.cpp, SCAN_CONTENT)

    def test_the_scanner_never_constructs_a_whitelist_store(self):
        self.assertIsNone(
            re.search(r"\bWhitelist::WhitelistStore\s+\w+\s*[;({=]", self.cpp),
            "JavaScriptScanner constructs a WhitelistStore again; a default-constructed "
            "store is never initialised and costs a multi-megabyte cache per call")
        self.assertIsNone(
            re.search(r"(make_unique|make_shared)\s*<\s*Whitelist::WhitelistStore\s*>|"
                      r"\bnew\s+Whitelist::WhitelistStore\b", self.cpp),
            "JavaScriptScanner must use the injected store, not own one")

    def test_the_store_is_injectable(self):
        self.assertRegex(
            self.hpp,
            r"void\s+SetWhitelistStore\s*\(\s*Whitelist::WhitelistStore\s*\*\s*store\s*\)\s*noexcept\s*;",
            "the public injection seam is gone, so no caller can supply the store")

    def test_known_bad_is_checked_before_known_good(self):
        self.assertIn("IsKnownMalicious(", self.scan)
        self.assertIn("m_whitelistStore.load(", self.scan)
        self.assertGreater(
            self.scan.index("m_whitelistStore.load("), self.scan.index("IsKnownMalicious("),
            "the whitelist is consulted before threat intel, so a whitelist entry could "
            "skip a script threat intel knows is malicious")

    def test_the_whitelist_skip_is_not_cached(self):
        start = self.scan.index("m_whitelistStore.load(")
        branch = self.scan[start:self.scan.index("return result;", start)]
        self.assertIn("JSScanStatus::SkippedWhitelisted", branch)
        self.assertNotIn(
            "InsertCache(", branch,
            "a cached whitelist skip would answer later scans of the same content before "
            "the threat-intel check runs")

    def test_the_scan_path_still_hashes_and_analyses(self):
        # Non-vacuity: the body read is the real scan path.
        self.assertIn("ComputeContentHash(content)", self.scan)
        self.assertIn("LookupCache(result.sha256)", self.scan)


if __name__ == "__main__":
    unittest.main(verbosity=2)
