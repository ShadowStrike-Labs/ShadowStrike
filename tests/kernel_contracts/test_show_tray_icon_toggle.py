"""Host-safe contract: the "Show system tray icon" toggle reaches the tray process
and gates the icon, with a fail-safe default of visible.

Home/UX/ShowTrayIcon was persisted and shown in Settings but inert: the tray process
(a native Win32 app) reads no config and had no channel to learn the setting. The
tray polls the service's GetStatus every few seconds, so the flag is surfaced in that
response and consumed in the poll handler (which runs on the message-window thread,
where Shell_NotifyIcon is safe).

Binds the full vertical slice:
  (a) the service GetStatus response carries showTrayIcon, read from
      Home/UX/ShowTrayIcon with a default of true,
  (b) the tray's TrayState struct has the field (default true) and GetState parses it
      with a true fallback (an older service that omits it keeps the icon visible),
  (c) the poll handler removes the icon when the flag is off and re-adds it when on.

Fail-safe: default true everywhere, so a missing/unreadable value never hides the
product's presence indicator. Purely cosmetic - this never gates protection.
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


class ShowTrayIconServiceContract(unittest.TestCase):
    def test_getstatus_exposes_flag_default_true(self) -> None:
        src = _strip_c_comments(DISPATCH_CPP.read_text(encoding="utf-8"))
        start = src.index("CommandType::GetStatus")
        send = src.index("SendResponseEnvelope(clientId, CommandType::GetStatus", start)
        window = src[start: send + 300]
        self.assertRegex(
            window,
            r'GetValue<bool>\(\s*"Home/UX/ShowTrayIcon",\s*true\s*\)',
            "GetStatus must read Home/UX/ShowTrayIcon with a true default")
        self.assertIn('"showTrayIcon"', window,
                      "GetStatus response must carry the showTrayIcon flag")


class ShowTrayIconTrayParseContract(unittest.TestCase):
    def test_state_struct_has_flag_default_true(self) -> None:
        hpp = _strip_c_comments(TRAY_IPC_HPP.read_text(encoding="utf-8"))
        self.assertRegex(
            hpp, r"bool\s+showTrayIcon\s*=\s*true",
            "TrayState must carry showTrayIcon defaulting to true")

    def test_getstate_parses_flag_with_true_fallback(self) -> None:
        cpp = _strip_c_comments(TRAY_IPC_CPP.read_text(encoding="utf-8"))
        self.assertRegex(
            cpp, r'showTrayIcon\s*=\s*j\.value\(\s*"showTrayIcon",\s*true\s*\)',
            "GetState must parse showTrayIcon with a true fallback (older service "
            "omitting the field keeps the icon visible)")


class ShowTrayIconGateContract(unittest.TestCase):
    def setUp(self) -> None:
        self.cpp = _strip_c_comments(TRAY_APP_CPP.read_text(encoding="utf-8"))

    def _poll_body(self) -> str:
        start = self.cpp.index("kPollTimerId")
        # second occurrence is the handler branch
        start = self.cpp.index("kPollTimerId", start + 1)
        return self.cpp[start: start + 1500]

    def test_poll_removes_icon_when_off(self) -> None:
        body = self._poll_body()
        i_flag = body.find("ipcState.showTrayIcon")
        i_remove = body.find("RemoveTrayIcon()")
        self.assertGreaterEqual(i_flag, 0, "poll handler must consult showTrayIcon")
        self.assertGreaterEqual(i_remove, 0,
                                "poll handler must remove the icon when the flag is off")
        self.assertIn("if (!ipcState.showTrayIcon)", body,
                      "the icon must be removed specifically when the flag is false")

    def test_poll_readds_icon_when_on(self) -> None:
        body = self._poll_body()
        self.assertIn("TryAddTrayIcon()", body,
                      "poll handler must re-add the icon when the flag is on and the "
                      "icon is not currently present")


if __name__ == "__main__":
    unittest.main(verbosity=2)
