"""Host-safe contract: the "Notification sound" toggle reaches the tray and silences the
alert balloon's sound when off, with a fail-safe default of on.

Home/UX/NotificationSound ("Play a sound for important local alerts") was persisted and
shown in Settings but inert. The only local-alert surface is the tray balloon (the threat
popup), so this flag gates that balloon's sound: the tray already builds the balloon with
NIIF_WARNING (which plays the system warning sound); when the flag is off it adds
NIIF_NOSOUND so the balloon still SHOWS but is silent.

Binds the slice:
  (a) GetStatus reads Home/UX/NotificationSound (default true) and carries it;
  (b) TrayState has notificationSound (default true) and GetState parses it with a true
      fallback;
  (c) ShowBalloon adds NIIF_NOSOUND only when asked to be silent, and the poll handler
      asks for silence exactly when the flag is off (passes !notificationSound).

Fail-safe: default true everywhere, so a missing/unreadable value keeps the sound on.
This only affects the notification sound - never detection, and never whether the popup
itself appears (that is Home/UX/ShowThreatPopup).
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


class NotificationSoundServiceContract(unittest.TestCase):
    def setUp(self) -> None:
        src = _strip_c_comments(DISPATCH_CPP.read_text(encoding="utf-8"))
        start = src.index("CommandType::GetStatus")
        send = src.index("SendResponseEnvelope(clientId, CommandType::GetStatus", start)
        self.window = src[start: send + 300]

    def test_getstatus_exposes_flag_default_true(self) -> None:
        self.assertRegex(
            self.window,
            r'GetValue<bool>\(\s*"Home/UX/NotificationSound",\s*true\s*\)',
            "GetStatus must read Home/UX/NotificationSound with a true default")
        self.assertIn('"notificationSound"', self.window,
                      "GetStatus response must carry the notificationSound flag")


class NotificationSoundTrayParseContract(unittest.TestCase):
    def test_state_struct_has_flag_default_true(self) -> None:
        hpp = _strip_c_comments(TRAY_IPC_HPP.read_text(encoding="utf-8"))
        self.assertRegex(hpp, r"bool\s+notificationSound\s*=\s*true",
                         "TrayState must carry notificationSound defaulting to true")

    def test_getstate_parses_flag_with_true_fallback(self) -> None:
        cpp = _strip_c_comments(TRAY_IPC_CPP.read_text(encoding="utf-8"))
        self.assertRegex(
            cpp, r'notificationSound\s*=\s*j\.value\(\s*"notificationSound",\s*true\s*\)',
            "GetState must parse notificationSound with a true fallback")


class NotificationSoundBalloonContract(unittest.TestCase):
    def setUp(self) -> None:
        self.cpp = _strip_c_comments(TRAY_APP_CPP.read_text(encoding="utf-8"))

    def test_balloon_silences_only_when_asked(self) -> None:
        # NIIF_NOSOUND must be conditional on the silent parameter, not always set
        # (which would mute even when the user wants sound) and not absent (which
        # would ignore the toggle entirely).
        start = self.cpp.index("void ShowBalloon(")
        body = self.cpp[start: start + 900]
        self.assertIn("NIIF_NOSOUND", body,
                      "ShowBalloon must be able to suppress the sound")
        self.assertRegex(
            body, r"silent\s*\?\s*NIIF_NOSOUND\s*:\s*0",
            "NIIF_NOSOUND must be gated on the silent parameter, not unconditional")

    def test_poll_requests_silence_exactly_when_flag_off(self) -> None:
        start = self.cpp.index("== kPollTimerId")
        poll = self.cpp[start: start + 3000]
        self.assertRegex(
            poll, r"ShowBalloon\([^;]*!ipcState\.notificationSound\s*\)",
            "the poll handler must pass silent = !notificationSound so sound is "
            "suppressed exactly when the toggle is off")


if __name__ == "__main__":
    unittest.main(verbosity=2)
