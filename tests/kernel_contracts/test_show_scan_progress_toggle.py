"""Host-safe contract: the "Scan progress" toggle reaches the tray and shows live scan
progress in the tooltip while a scan runs, with a fail-safe default of on.

Home/UX/ShowScanProgress ("Show scan progress from the tray") was persisted and shown in
Settings but inert: the tray had no scan-progress signal. The service already tracks
active scans (the activeScans registry with per-scan itemsScanned / totalFiles / stateStr),
so GetStatus now surfaces a compact summary and the flag, and the tray shows "Scanning N%"
in its tooltip while a scan runs.

Binds the slice:
  (a) GetStatus reads Home/UX/ShowScanProgress (default true), calls ActiveScanSnapshot,
      and carries showScanProgress + scanActive + scanPercent;
  (b) ActiveScanSnapshot only counts RUNNING scans (skips finished / non-running) and
      derives percent from the engine's own itemsScanned / totalFiles - no fabricated
      number;
  (c) TrayState has the fields (showScanProgress default true) and GetState parses them;
  (d) the tooltip shows progress only when showScanProgress AND a scan is active, and the
      icon still tracks health so protection state is never masked.

Fail-safe: default true; this only changes the tooltip text, never detection.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DISPATCH_CPP = ROOT / "src" / "PhantomCore" / "Service" / "HomeIpcDispatcher.cpp"
TRAY_IPC_HPP = ROOT / "src" / "Products" / "Community" / "PhantomHome" / "UI" / "Tray" / "TrayIpc.hpp"
TRAY_IPC_CPP = ROOT / "src" / "Products" / "Community" / "PhantomHome" / "UI" / "Tray" / "TrayIpc.cpp"
TRAY_APP_CPP = ROOT / "src" / "Products" / "Community" / "PhantomHome" / "UI" / "Tray" / "TrayApp.cpp"


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class ScanProgressServiceContract(unittest.TestCase):
    def setUp(self) -> None:
        self.src = _strip_c_comments(DISPATCH_CPP.read_text(encoding="utf-8"))
        start = self.src.index("CommandType::GetStatus")
        send = self.src.index("SendResponseEnvelope(clientId, CommandType::GetStatus", start)
        self.window = self.src[start: send + 300]

    def test_getstatus_exposes_flag_default_true_and_summary(self) -> None:
        self.assertRegex(
            self.window,
            r'GetValue<bool>\(\s*"Home/UX/ShowScanProgress",\s*true\s*\)',
            "GetStatus must read Home/UX/ShowScanProgress with a true default")
        self.assertIn("ActiveScanSnapshot()", self.window,
                      "GetStatus must derive the signal from the active-scan registry")
        for field in ('"showScanProgress"', '"scanActive"', '"scanPercent"'):
            self.assertIn(field, self.window, "GetStatus response must carry " + field)

    def test_snapshot_counts_only_running_scans(self) -> None:
        start = self.src.index("ActiveScanSnapshot() const")
        body = self.src[start: start + 1200]
        self.assertIn("finished.load", body,
                      "a finished scan must not be reported as active")
        self.assertRegex(body, r'stateStr\s*==\s*"running"',
                         "only a running scan counts as active")
        self.assertIn("totalFiles", body)
        self.assertIn("itemsScanned", body)


class ScanProgressTrayParseContract(unittest.TestCase):
    def test_state_struct_has_fields_default_true(self) -> None:
        hpp = _strip_c_comments(TRAY_IPC_HPP.read_text(encoding="utf-8"))
        self.assertRegex(hpp, r"bool\s+showScanProgress\s*=\s*true",
                         "TrayState must carry showScanProgress defaulting to true")
        self.assertRegex(hpp, r"bool\s+scanActive\s*=\s*false")

    def test_getstate_parses_fields(self) -> None:
        cpp = _strip_c_comments(TRAY_IPC_CPP.read_text(encoding="utf-8"))
        self.assertRegex(
            cpp, r'showScanProgress\s*=\s*j\.value\(\s*"showScanProgress",\s*true\s*\)',
            "GetState must parse showScanProgress with a true fallback")
        self.assertIn('j.value("scanActive"', cpp)
        self.assertIn('j.value("scanPercent"', cpp)


class ScanProgressTooltipContract(unittest.TestCase):
    def test_tooltip_shows_progress_only_when_flag_and_active(self) -> None:
        cpp = _strip_c_comments(TRAY_APP_CPP.read_text(encoding="utf-8"))
        start = cpp.index("void ApplyStateToIcon()")
        body = cpp[start: start + 900]
        self.assertRegex(
            body, r"if\s*\(\s*showScanProgress\s*&&\s*scanActive\s*\)",
            "the tooltip must show scan progress only when the flag is on AND a scan "
            "is active")
        self.assertIn("Scanning", body, "the progress tooltip text must be present")
        self.assertIn("TipForState", body,
                      "the health label must remain the tooltip when not scanning")


if __name__ == "__main__":
    unittest.main(verbosity=2)
