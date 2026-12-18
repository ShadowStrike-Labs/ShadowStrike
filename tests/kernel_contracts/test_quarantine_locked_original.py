#!/usr/bin/env python3
"""Guard: a quarantined file that is in use is vaulted and removed at restart (task 402).

QuarantineFile used to delete the original BEFORE writing the database entry, set
rebootRequired when the delete failed without scheduling anything, and - when a
locking process could not be stopped - either gave up without vaulting or let
FileLockManager schedule the ORIGINAL for deletion before any vault copy existed.
A running sample therefore survived every restart, and a false positive could be
deleted with nothing left to restore.

The behaviour of the removal step is pinned by QuarantineOriginalRemovalTest; these
checks pin the ordering and the wiring inside QuarantineFile.

An original scheduled for deletion at restart also constrains RestoreFile: a file
restored to that path before the restart was deleted by the pending operation. The
parser and the path test are pinned by QuarantineRestartOperationsTest; these checks
pin that RestoreFile consults them before it writes anything.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Core/Engine/QuarantineManager.cpp"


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


class QuarantineRemovesLockedOriginalsSafely(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.body = function_body(
            cls.code, "QuarantineResult QuarantineManager::QuarantineFile(const QuarantineRequest& request)")

    def test_function_found(self):
        self.assertTrue(self.body, "QuarantineFile(const QuarantineRequest&) not found")

    def test_the_entry_is_stored_before_the_original_is_removed(self):
        store = self.body.find("QuarantineFileDetailed(")
        removal = self.body.find("RemoveQuarantinedOriginal(")
        self.assertGreater(store, 0, "the database store is missing")
        self.assertGreater(removal, 0, "the original is no longer removed through the helper")
        self.assertLess(store, removal,
                        "the original is removed before its database entry exists; a failed "
                        "store would lose a false positive with nothing to restore")
        self.assertLess(self.body.find("outFile.write("), store,
                        "the entry is stored before the vault copy is written")

    def test_no_direct_delete_of_the_original_remains(self):
        self.assertNotRegex(self.body, r"fs::remove\s*\(\s*request\.filePath",
                            "the original is deleted directly again, bypassing the restart schedule")
        self.assertNotRegex(self.body, r"SecureEraseFile\s*\(\s*request\.filePath",
                            "the original is erased directly again, bypassing the restart schedule")

    def test_an_in_use_original_is_scheduled_or_rolled_back(self):
        self.assertIn("ScheduleDeleteAtRestart", self.body,
                      "the removal step is not given the restart scheduler")
        not_removed = self.body.find("OriginalRemoval::NotRemoved")
        self.assertGreater(not_removed, 0, "the NotRemoved outcome is not handled")
        branch = self.body[not_removed:not_removed + 1500]
        self.assertIn("DeleteQuarantinedFile(", branch,
                      "an original that could not be removed or scheduled leaves its entry "
                      "behind, so every retry stops at AlreadyQuarantined")
        self.assertIn("QuarantineStatus::FileInUse", branch)
        helper = function_body(self.code, "bool ScheduleDeleteAtRestart(const std::wstring& path)")
        self.assertIn("MOVEFILE_DELAY_UNTIL_REBOOT", helper,
                      "the restart schedule no longer asks Windows to delete the file")

    def test_lockers_that_survive_do_not_abort_the_quarantine(self):
        self.assertNotIn("ForceUnlockFile", self.body,
                         "FileLockManager's forced unlock closes handles inside processes that "
                         "were not stopped and schedules the original's deletion before it is vaulted")
        self.assertNotIn("QuarantineStatus::ProcessKillFailed", self.body,
                         "a locker that could not be stopped aborts the quarantine again")


class RestoreRefusesAPathWindowsChangesAtRestart(unittest.TestCase):
    """A restore written to the path of an original scheduled for deletion at restart
    was deleted by that pending operation, after the entry was marked Restored."""

    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.body = function_body(
            cls.code, "RestoreResult QuarantineManager::RestoreFile(const RestoreRequest& request)")

    def test_function_found(self):
        self.assertTrue(self.body, "RestoreFile(const RestoreRequest&) not found")

    def test_the_restore_path_is_checked_before_anything_is_written(self):
        guard = re.search(
            r"RestartOperationsChangePath\s*\(\s*ReadPendingRestartOperations\s*\(\s*\)\s*,"
            r"\s*restorePath\s*\)", self.body)
        self.assertIsNotNone(guard, "RestoreFile no longer checks the restore path against the "
                                    "operations queued for restart")
        branch = self.body[guard.end():guard.end() + 700]
        self.assertIn("QuarantineStatus::RebootRequired", branch,
                      "a path Windows changes at restart is not refused as RebootRequired")
        self.assertIn("return result;", branch)
        write = self.body.find("WriteRestoredFile(")
        self.assertGreater(write, 0, "the restored file is no longer written")
        self.assertLess(guard.start(), write, "the file is written before the restart check")
        self.assertLess(guard.start(), self.body.find("QuarantineState::Restored"),
                        "the entry is marked Restored before the restart check")

    def test_both_queues_are_read(self):
        reader = function_body(self.code,
                               "std::vector<PendingRestartOperation> ReadPendingRestartOperations()")
        self.assertTrue(reader, "ReadPendingRestartOperations not found")
        self.assertIn('L"PendingFileRenameOperations"', reader)
        self.assertIn('L"PendingFileRenameOperations2"', reader,
                      "operations queued under PendingFileRenameOperations2 are ignored")
        self.assertIn("ParsePendingRestartOperations(", reader)
        self.assertNotRegex(reader, r"RegSetValue|WriteMultiString|DeleteValue",
                            "the reader must never modify the queue")


if __name__ == "__main__":
    unittest.main()
