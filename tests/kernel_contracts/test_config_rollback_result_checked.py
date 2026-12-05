#!/usr/bin/env python3
"""Contract: the Home config reset/migrate/import paths never discard a snapshot
rollback result.

ConfigManager::RestoreSnapshot is [[nodiscard]] bool. HomeConfigRegistration's
ResetToDefaults / MigrateConfiguration / ImportUserConfiguration each roll back a
pre-operation snapshot on error, and five of those restore calls discarded the
result (C4834). A discarded rollback is worse than the original failure: if the
restore itself fails the configuration is left partially modified with no return
to its pre-operation state, and nothing reports it.

The fix routes every restore through RestoreSnapshotOrReport, which checks the
result and logs a failed rollback at ERROR. This pins that no discarded restore
can creep back in.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src/Products/Community/PhantomHome/Config/HomeConfigRegistration.cpp"


def _strip_c_comments(s: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", s, flags=re.DOTALL)


class ConfigRollbackResultChecked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = _strip_c_comments(SRC.read_text(encoding="utf-8", errors="surrogateescape"))

    def test_single_checked_restore_call(self):
        calls = re.findall(r"\.RestoreSnapshot\s*\(", self.src)
        self.assertEqual(
            len(calls), 1,
            f"expected exactly one RestoreSnapshot call (checked, inside the helper); found "
            f"{len(calls)}. A rollback whose [[nodiscard]] result is discarded hides a failed "
            f"restore and leaves the config inconsistent (C4834).")
        self.assertRegex(
            self.src, r"if\s*\(\s*!\s*CM::Instance\(\)\.RestoreSnapshot\s*\(",
            "the RestoreSnapshot call must be checked (if (!...)) so a failed rollback is handled")

    def test_helper_reports_failure(self):
        m = re.search(r"void\s+RestoreSnapshotOrReport\s*\([^)]*\)\s*\{(.*?)\n\}", self.src, re.DOTALL)
        self.assertIsNotNone(m, "RestoreSnapshotOrReport helper must be defined")
        body = m.group(1)
        self.assertIn("RestoreSnapshot(", body, "the helper must perform the restore")
        self.assertIn("Logger::Error", body, "the helper must report a failed rollback at ERROR")

    def test_rollback_sites_route_through_helper(self):
        n = len(re.findall(r"RestoreSnapshotOrReport\s*\(", self.src))
        self.assertGreaterEqual(
            n, 6, f"expected the helper definition plus >=5 rollback call sites; found {n}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
