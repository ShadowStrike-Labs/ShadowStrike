#!/usr/bin/env python3
"""Guard: restoring from quarantine allows the restored bytes (task 402).

The Quarantine page's Restore wrote the file back and cleared real-time protection's
cached verdict, but nothing recorded the operator's decision: the next access scanned
the file again, the same detection fired, the access was blocked and the deferred
scan quarantined it again. A false positive could not be recovered.

Restore now allows exactly the restored SHA-256 as a UserApproved whitelist entry,
which scan stage 1 consults before any detection stage. A restore RestoreFile would
refuse is refused first (QuarantineManager::CheckRestorable), so nothing is allowed
for it while the original may still be on disk; the allow is in effect before the
file is written; it is withdrawn when the restore fails anyway; and real-time
protection's cached verdict is cleared only once the file is back (pinned also by
QuarantineRestoreInvalidationContractTests). Behaviour is pinned by
ScanEngineRestoreAllowTest; these checks pin the wiring.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DISPATCHER = ROOT / "src/PhantomCore/Service/HomeIpcDispatcher.cpp"
ENGINE = ROOT / "src/PhantomCore/Core/Engine/ScanEngine.cpp"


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


class RestoreAllowsTheRestoredBytes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dispatcher = strip_comments(DISPATCHER.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.engine = strip_comments(ENGINE.read_text(encoding="utf-8", errors="surrogateescape"))
        start = cls.dispatcher.find('if (*action == "restore")')
        end = cls.dispatcher.find('else if (*action == "delete")', start)
        cls.restore = cls.dispatcher[start:end] if start >= 0 and end > start else ""

    def test_restore_branch_found(self):
        self.assertTrue(self.restore, "the QuarantineAction restore branch was not found")

    def test_a_restore_that_cannot_happen_allows_nothing(self):
        precheck = self.restore.find("qm.CheckRestorable(req)")
        allow = self.restore.find("AllowRestoredContent(")
        self.assertGreater(precheck, 0, "the restore no longer asks whether it can happen first")
        self.assertGreater(allow, precheck,
                           "the bytes are allowed before the restore is known to be possible")
        refused = re.search(r"if\s*\(\s*!precheck\.IsSuccess\(\)\s*\)\s*\{(.*?)\}\s*else\s*\{",
                            self.restore, re.S)
        self.assertIsNotNone(refused, "a refused precheck no longer skips the allow")
        self.assertNotIn("AllowRestoredContent(", refused.group(1))
        self.assertNotIn("RestoreFile(", refused.group(1))

    def test_the_allow_is_in_effect_before_the_file_is_written(self):
        allow = self.restore.find("AllowRestoredContent(")
        restore = self.restore.find("qm.RestoreFile(req)")
        self.assertGreater(allow, 0, "a restore no longer allows the restored content, so the "
                                     "file is detected and quarantined again on its next access")
        self.assertGreater(restore, 0)
        self.assertLess(allow, restore,
                        "the file is written before its allow exists; an access in between is "
                        "scanned without it and quarantined again")

    def test_the_real_time_verdict_is_cleared_only_once_the_file_is_back(self):
        restore = self.restore.find("qm.RestoreFile(req)")
        invalidate = self.restore.find("InvalidateCacheEntry(")
        self.assertGreater(invalidate, restore,
                           "the cached verdict is cleared before the restore succeeded; a failed "
                           "restore would drop a verdict a file scan may not reproduce")
        self.assertRegex(self.restore[restore:invalidate], r"if\s*\(\s*ok\s*&&\s*!sha256\.empty\(\)\s*\)")

    def test_an_allow_added_for_a_restore_that_failed_is_withdrawn(self):
        failed = re.search(r"if\s*\(\s*!ok\s*&&\s*addedNow\s*\)", self.restore)
        self.assertIsNotNone(failed, "a failed restore no longer withdraws the allow it added")
        self.assertGreater(failed.start(), self.restore.find("qm.RestoreFile(req)"))
        self.assertIn("DisallowRestoredContent(sha256)", self.restore[failed.end():failed.end() + 600])
        added_now = re.search(r"addedNow\s*=\s*([^;]*);", self.restore)
        self.assertIsNotNone(added_now)
        self.assertNotIn("AlreadyAllowed", added_now.group(1),
                         "an allow that predates this restore would be withdrawn with it")
        self.assertRegex(self.restore, r"restoreAllowed\s*=\s*ok\s*&&")
        self.assertRegex(self.dispatcher, r'resp\["allowed"\]',
                         "the response no longer tells the UI whether the restore stays restored")

    def test_the_engine_records_a_user_approved_hash_and_clears_its_cache(self):
        body = function_body(self.engine, "ContentAllowance ScanEngine::AllowRestoredContent(")
        self.assertTrue(body, "ScanEngine::AllowRestoredContent not found")
        self.assertIn("WhitelistReason::UserApproved", body)
        self.assertIn("HashAlgorithm::SHA256", body)
        self.assertRegex(body, r"m_resultCache\.erase\(",
                         "the result cache is consulted before stage 1; a cached verdict would "
                         "outlive the allow")
        self.assertIn("Save()", body, "the allow is not persisted across a service restart")
        duplicate = body.find("DuplicateEntry")
        self.assertGreater(duplicate, 0)
        self.assertIn("IsHashWhitelisted(", body[duplicate:duplicate + 300],
                      "a withdrawn entry that still counts as a duplicate reads as an allow")

    def test_the_withdrawal_removes_the_entry_and_its_cached_verdict(self):
        body = function_body(self.engine, "bool ScanEngine::DisallowRestoredContent(")
        self.assertTrue(body, "ScanEngine::DisallowRestoredContent not found")
        self.assertIn("RemoveHash(", body)
        self.assertRegex(body, r"m_resultCache\.erase\(",
                         "a clean verdict cached while the allow stood outlives its withdrawal")
        self.assertIn("Save()", body, "the withdrawal is lost when the service restarts")


if __name__ == "__main__":
    unittest.main()
