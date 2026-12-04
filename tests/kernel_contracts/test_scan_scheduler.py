"""Contract: the scan scheduler fires the startup quick scan and the weekly full scan
through the shared tracked LaunchScan, never stacks scans, and is torn down cleanly.

Home/Scan/QuickScanOnStartup and Home/Scan/ScheduledScan (+ ScheduledDay/ScheduledHour)
were persisted and shown in Settings but inert - no scheduler consumed them. A single
background jthread (same stop_token discipline as the pause timer) now does:
  - startup: once, after a boot-settle delay, LaunchScan("fast") if QuickScanOnStartup;
  - weekly: LaunchScan("full") when IsScheduledScanDue(day, hour, now, lastYday).

Both launches pass onlyIfIdle=true so a scheduled/startup scan never piles onto a running
one. The scan-due decision lives in the pure, unit-tested ScanScheduleDecision.hpp (the
Sunday=7 -> tm_wday 0 remap is the easy-to-break part). FULL for the weekly scan is the
owner's choice; startup is a quick scan by its own definition.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DISP = ROOT / "src" / "PhantomCore" / "Service" / "HomeIpcDispatcher.cpp"
DECIDE = ROOT / "src" / "PhantomCore" / "Service" / "ScanScheduleDecision.hpp"
VCXPROJ = ROOT / "PhantomTests.vcxproj"


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class ScanSchedulerContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.disp = _strip_c_comments(DISP.read_text(encoding="utf-8"))

    def test_started_from_install_and_stopped_in_dtor(self):
        self.assertIn("impl->StartScanScheduler();", self.disp,
                      "Install must start the scan scheduler after ScanEngine is up")
        self.assertRegex(self.disp, r"scanSchedulerThread\.request_stop\(\)",
                         "the destructor must request the scheduler thread to stop")
        self.assertRegex(self.disp, r"scanSchedCv\.notify_all\(\)",
                         "and notify it so the join does not block")

    def test_startup_scan_is_quick_default_off_and_idle_guarded(self):
        start = self.disp.index("void StartScanScheduler()")
        body = self.disp[start: start + 1800]
        self.assertRegex(
            body, r'GetValue<bool>\(\s*"Home/Scan/QuickScanOnStartup",\s*false\s*\)',
            "startup scan must read QuickScanOnStartup with a false default")
        self.assertRegex(
            body, r'LaunchScan\([^;]*"fast"[^;]*,\s*true\s*\)',
            "the startup scan must be a quick (fast) scan launched onlyIfIdle=true")

    def test_scheduled_scan_is_full_default_on_and_idle_guarded(self):
        start = self.disp.index("void MaybeRunScheduledScan()")
        body = self.disp[start: start + 1800]
        self.assertRegex(
            body, r'GetValue<bool>\(\s*"Home/Scan/ScheduledScan",\s*true\s*\)',
            "scheduled scan must read ScheduledScan with a true default")
        self.assertIn('"Home/Scan/ScheduledDay"', body)
        self.assertIn('"Home/Scan/ScheduledHour"', body)
        self.assertIn("IsScheduledScanDue(", body,
                      "the day/hour/slot decision must come from the pure helper")
        self.assertRegex(
            body, r'LaunchScan\([^;]*"full"[^;]*,\s*true\s*\)',
            "the weekly scan must be a full scan launched onlyIfIdle=true")

    def test_decision_header_remaps_sunday_and_honours_daily(self):
        h = _strip_c_comments(DECIDE.read_text(encoding="utf-8"))
        self.assertIn("IsScheduledScanDue", h)
        self.assertRegex(h, r"day\s*==\s*7u?\s*\)\s*\?\s*0",
                         "Sunday(7) must remap to tm_wday 0")
        self.assertRegex(h, r"day\s*!=\s*0",
                         "Daily(0) must short-circuit the weekday check")

    def test_decision_unit_test_is_wired_into_the_build(self):
        # Non-vacuity: the executed gtest for the pure decision is in the test build.
        self.assertIn("ScanScheduleDecision_Tests.cpp",
                      VCXPROJ.read_text(encoding="utf-8"),
                      "the schedule-due gtest must be compiled by PhantomTests")


if __name__ == "__main__":
    unittest.main(verbosity=2)
