#!/usr/bin/env python3
"""Guard: feed sync history survives a restart and never runs ahead of the database (task 413).

The feed manager kept each feed's last success only in memory, and its SaveState/LoadState
had no caller, so every service start downloaded every feed again - for AbuseIPDB, one of
the five blacklist downloads its free plan allows a day. The store now restores the history
before any feed is registered and writes it after each database flush, captured before that
flush, so the file never records a sync whose indicators are not on disk yet. The document
names the database it describes and is ignored for any other.

The behaviour is pinned by the FeedSyncHistory gtests; these checks pin the ordering, which
a unit test can only catch by luck.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
STORE = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelStore.cpp"
MANAGER = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFeedManager.cpp"
MANAGER_HPP = ROOT / "src/PhantomCore/ThreatIntel/ThreatIntelFeedManager.hpp"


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


def read(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class FeedHistoryIsKeptWithTheDatabase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store = read(STORE)
        cls.initialize = function_body(cls.store, "bool ThreatIntelStore::Initialize(const StoreConfig& config)")
        cls.flush = function_body(cls.store, "void ThreatIntelStore::Flush() noexcept")
        cls.shutdown = function_body(cls.store, "void ThreatIntelStore::Shutdown()")
        cls.write = function_body(cls.store, "void ThreatIntelStore::Impl::WriteFeedState(const std::string& feeds) noexcept")

    def test_functions_found(self):
        for name, body in (("Initialize", self.initialize), ("Flush", self.flush),
                           ("Shutdown", self.shutdown), ("WriteFeedState", self.write)):
            self.assertTrue(body, name + " not found")

    def test_history_is_restored_before_any_feed_is_registered(self):
        restore = self.initialize.find("m_impl->feedManager->RestoreState(")
        self.assertGreater(restore, 0, "the store no longer restores the feed history")
        self.assertGreater(restore, self.initialize.find("m_impl->feedManager->Initialize("))
        self.assertIn("FeedStateFromDocument(document, m_impl->databaseId)", self.initialize,
                      "history is restored without checking which database it describes")
        self.assertIn("header->databaseUuid", self.initialize)
        self.assertNotIn("AddFeed(", self.initialize, "a feed is added before its history is restored")

    def test_a_flush_captures_before_writing_the_database(self):
        capture = self.flush.find("CaptureState()")
        database = self.flush.find("m_impl->database->Flush()")
        write = self.flush.find("m_impl->WriteFeedState(feedState)")
        self.assertGreater(capture, 0, "Flush no longer keeps the feed history")
        self.assertGreater(database, capture, "the history is captured after the database flush")
        self.assertGreater(write, database, "the history is written before the database")
        self.assertLess(capture, self.flush.find("m_impl->rwLock"),
                        "capturing under rwLock can deadlock against a running sync")
        self.assertRegex(self.flush[database - 200:write], r"if\s*\(\s*databaseFlushed\s*\)",
                         "the history is written even when the database flush failed")

    def test_shutdown_captures_before_the_feeds_are_cleared(self):
        capture = self.shutdown.find("CaptureState()")
        clear = self.shutdown.find("m_impl->feedManager->Shutdown()")
        database = self.shutdown.find("m_impl->database->Flush()")
        write = self.shutdown.find("m_impl->WriteFeedState(feedState)")
        self.assertGreater(capture, 0)
        self.assertLess(capture, clear, "the feed manager's Shutdown clears its feeds first")
        self.assertGreater(write, database, "the history is written before the last database flush")

    def test_the_file_is_replaced_whole(self):
        self.assertIn("FlushFileBuffers(file)", self.write)
        self.assertIn("MOVEFILE_REPLACE_EXISTING", self.write)
        self.assertIn("FeedStateDocument(databaseId, feeds)", self.write)

    def test_the_unused_file_api_is_gone(self):
        header = read(MANAGER_HPP)
        for name in ("SaveState(", "LoadState("):
            self.assertNotIn(name, header, name + " reads and writes a file no one opens")
        manager = read(MANAGER)
        add = function_body(manager, "bool ThreatIntelFeedManager::AddFeed(const ThreatFeedConfig& config)")
        self.assertTrue(add)
        self.assertIn("ApplyRestoredState(*context, restored->second);", add,
                      "a feed added after the restore does not get its history")
        restore = function_body(manager, "bool ThreatIntelFeedManager::RestoreState(std::string_view json)")
        self.assertRegex(restore, r"lastSuccessfulSync\s*>\s*now",
                         "a last success in the future is restored")


if __name__ == "__main__":
    unittest.main()
