"""Host-safe contract: the "Restart notifications" toggle reaches the tray and balloons
once when an applied update newly needs a restart, with a fail-safe default of on.

Home/Update/NotifyBeforeRestart was persisted and shown in Settings but inert. The product
never force-reboots; this toggle only NOTIFIES that a restart is needed to finish an
update. ProgramUpdater already owns the reboot-required state (IsRebootRequired), so
GetStatus surfaces it plus the flag over the poll the tray already does, and the tray
balloons on the rising edge.

Binds the slice:
  (a) GetStatus reads Home/Update/NotifyBeforeRestart (default true) and derives
      rebootPending from ProgramUpdater::IsRebootRequired, guarded by HasInstance (a real
      source, not fabricated), carrying both;
  (b) TrayState has the fields (flag default true, rebootPending default false) and
      GetState parses them;
  (c) the tray balloons only on the rising edge (rebootPending && !lastRebootPending) when
      the flag is on, and advances the edge tracker every poll so it does not repeat.

Fail-safe: default true; detection is never touched, and the balloon only informs.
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


class NotifyBeforeRestartServiceContract(unittest.TestCase):
    def setUp(self) -> None:
        self.src = _strip_c_comments(DISPATCH_CPP.read_text(encoding="utf-8"))
        start = self.src.index("CommandType::GetStatus")
        send = self.src.index("SendResponseEnvelope(clientId, CommandType::GetStatus", start)
        self.window = self.src[start: send + 300]

    def test_getstatus_exposes_flag_default_true(self) -> None:
        self.assertRegex(
            self.window,
            r'GetValue<bool>\(\s*"Home/Update/NotifyBeforeRestart",\s*true\s*\)',
            "GetStatus must read Home/Update/NotifyBeforeRestart with a true default")
        self.assertIn('"notifyBeforeRestart"', self.window)
        self.assertIn('"rebootPending"', self.window)

    def test_rebootpending_from_real_source_guarded(self) -> None:
        self.assertRegex(
            self.window,
            r"ProgramUpdater::HasInstance\(\)\s*&&[\s\S]{0,120}?IsRebootRequired\(\)",
            "rebootPending must come from ProgramUpdater::IsRebootRequired, guarded by "
            "HasInstance - a real source, not a fabricated flag")
        self.assertIn('#include "../Update/ProgramUpdater.hpp"',
                      DISPATCH_CPP.read_text(encoding="utf-8"),
                      "the dispatcher must include ProgramUpdater")


class NotifyBeforeRestartTrayParseContract(unittest.TestCase):
    def test_state_struct_has_fields(self) -> None:
        hpp = _strip_c_comments(TRAY_IPC_HPP.read_text(encoding="utf-8"))
        self.assertRegex(hpp, r"bool\s+notifyBeforeRestart\s*=\s*true",
                         "TrayState must carry notifyBeforeRestart defaulting to true")
        self.assertRegex(hpp, r"bool\s+rebootPending\s*=\s*false")

    def test_getstate_parses_fields(self) -> None:
        cpp = _strip_c_comments(TRAY_IPC_CPP.read_text(encoding="utf-8"))
        self.assertRegex(
            cpp, r'notifyBeforeRestart\s*=\s*j\.value\(\s*"notifyBeforeRestart",\s*true\s*\)',
            "GetState must parse notifyBeforeRestart with a true fallback")
        self.assertIn('j.value("rebootPending"', cpp)


class NotifyBeforeRestartBalloonContract(unittest.TestCase):
    def setUp(self) -> None:
        cpp = _strip_c_comments(TRAY_APP_CPP.read_text(encoding="utf-8"))
        start = cpp.index("== kPollTimerId")
        self.poll = cpp[start: start + 3600]

    def test_balloons_only_on_rising_edge_gated_by_flag(self) -> None:
        self.assertRegex(
            self.poll, r"ipcState\.rebootPending\s*&&\s*!lastRebootPending",
            "the restart balloon must fire only on the rising edge, not every poll")
        i_edge = self.poll.find("ipcState.rebootPending && !lastRebootPending")
        tail = self.poll[i_edge: i_edge + 400]
        self.assertIn("ipcState.notifyBeforeRestart", tail,
                      "the balloon must be gated by the notifyBeforeRestart flag")
        self.assertIn("ShowBalloon(", tail)

    def test_edge_tracker_advanced_every_poll(self) -> None:
        self.assertRegex(
            self.poll, r"lastRebootPending\s*=\s*ipcState\.rebootPending",
            "lastRebootPending must be advanced so the balloon does not repeat")


if __name__ == "__main__":
    unittest.main(verbosity=2)
