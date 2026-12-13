#!/usr/bin/env python3
"""Contract: one shadow-copy/backup destruction raises one alert, not two (task 169).

BackupProtector and ShadowCopyProtector both fire on the same T1490 command
(vssadmin delete shadows and friends), dispatched from the same RansomwareWiring
fan-out, so a single command produced two Critical alerts. Neither detector is
removed - that would lose coverage, and ShadowCopyProtector matches commands
BackupProtector does not. Instead both stamp the SAME correlation id on the
alert, and AlertSystem's dedup (on by default, keyed on correlationId) collapses
the duplicate into one incident. BackupProtector is dispatched first and also
enforces, so its alert is the one that survives; ShadowCopyProtector's
classification, counters and event history still run - only its redundant alert
is withheld.

These pin: both modules stamp the identical category (drift guard), both pass it
to RaiseAlert, the convenience RaiseAlert carries correlationId through to the
Alert, and dedup is enabled and keyed on correlationId.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKUP = ROOT / "src/PhantomCore/RansomwareProtection/BackupProtector.cpp"
SHADOW = ROOT / "src/PhantomCore/RansomwareProtection/ShadowCopyProtector.cpp"
ALERT_CPP = ROOT / "src/PhantomCore/Communication/AlertSystem.cpp"
ALERT_HPP = ROOT / "src/PhantomCore/Communication/AlertSystem.hpp"

_CATEGORY = re.compile(r'CorrelationIdForProcess\(\s*"([^"]+)"\s*,')


def _strip_c_comments(s: str) -> str:
    s = re.sub(r"/\*.*?\*/", " ", s, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", " ", s)


class VssAlertDedup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backup = _strip_c_comments(BACKUP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.shadow = _strip_c_comments(SHADOW.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.alert_cpp = _strip_c_comments(ALERT_CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.alert_hpp = ALERT_HPP.read_text(encoding="utf-8", errors="surrogateescape")

    def test_both_modules_stamp_the_same_category(self):
        b = _CATEGORY.findall(self.backup)
        s = _CATEGORY.findall(self.shadow)
        self.assertTrue(b, "BackupProtector no longer builds a correlation id for its alert")
        self.assertTrue(s, "ShadowCopyProtector no longer builds a correlation id for its alert")
        # The dedup only fires when the categories are byte-equal, so they must match.
        self.assertEqual(
            set(b), set(s),
            f"BackupProtector category {b} and ShadowCopyProtector category {s} "
            f"differ, so the duplicate T1490 alert would not dedup")
        self.assertIn("ransomware-backup-shadow-destruction", b)

    def test_both_pass_the_correlation_id_to_raisealert(self):
        self.assertRegex(
            self.backup, r'"BackupProtector"\s*,\s*correlationId\s*\)',
            "BackupProtector no longer passes the correlation id to RaiseAlert")
        self.assertRegex(
            self.shadow, r'"ShadowCopyProtector"\s*,\s*correlationId\s*\)',
            "ShadowCopyProtector no longer passes the correlation id to RaiseAlert")

    def test_convenience_raisealert_carries_correlation_id(self):
        # The convenience overload must thread correlationId onto the Alert, or the
        # id the modules compute never reaches dedup.
        self.assertRegex(
            self.alert_cpp,
            r"alert\.correlationId\s*=\s*correlationId\s*;",
            "the convenience RaiseAlert no longer sets the alert's correlationId")
        self.assertRegex(
            self.alert_cpp,
            r"AlertSystem::CorrelationIdForProcess\([^)]*\)\s*\{",
            "CorrelationIdForProcess helper is gone")

    def test_dedup_is_enabled_and_keyed_on_correlation_id(self):
        self.assertRegex(self.alert_hpp, r"bool\s+enableDeduplication\s*=\s*true\s*;",
                         "alert deduplication is no longer on by default")
        # IsDuplicate keys on correlationId and treats an empty id as never-duplicate.
        self.assertRegex(
            self.alert_cpp,
            r"IsDuplicate\([^)]*\)\s*\{\s*if\s*\(\s*alert\.correlationId\.empty\(\)\s*\)",
            "IsDuplicate no longer early-outs on an empty correlationId")
        self.assertIn("m_dedupCache.find(alert.correlationId)", self.alert_cpp,
                      "IsDuplicate no longer looks up the correlationId in the dedup cache")


if __name__ == "__main__":
    unittest.main(verbosity=2)
