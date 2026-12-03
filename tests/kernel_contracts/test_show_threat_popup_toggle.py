"""Host-safe contract: the "Threat popups" toggle reaches the tray process and shows a
balloon on a genuinely new threat, with a fail-safe default of on.

Home/UX/ShowThreatPopup was persisted and shown in Settings but inert: the tray (a
native Win32 app) had no threat signal. GetStatus (which the tray already polls) now
carries the flag plus the newest ThreatDetected report from HomeReportsStore - the same
live, AlertSystem-fed source GetDashboard reads - identified by its monotonic id so the
tray can tell a genuinely new threat from a repeat across polls.

Binds the full vertical slice:
  (a) GetStatus reads Home/UX/ShowThreatPopup (default true) and carries showThreatPopup,
      lastThreatId and a bounded lastThreatTitle sourced from the ThreatDetected journal;
      the response is dumped with the replace handler so a clipped title cannot throw;
  (b) TrayState has the fields (popup default true) and GetState parses them with safe
      fallbacks (older service omitting them => popups on, no threat so nothing fires);
  (c) the poll handler balloons once per NEW threat (id strictly greater than the last
      acted on) when the flag is on, sets a first-poll baseline so pre-existing threats
      never burst, and advances the id regardless of the flag so toggling on never
      replays an old threat.

Detection integrity: the flag gates only the user-facing popup; it never touches
detection. Security: only the id and a short title cross to the tray - the file path /
details stay out of the balloon, which shows a fixed "click to review" line.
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


class ShowThreatPopupServiceContract(unittest.TestCase):
    def setUp(self) -> None:
        src = _strip_c_comments(DISPATCH_CPP.read_text(encoding="utf-8"))
        start = src.index("CommandType::GetStatus")
        send = src.index("SendResponseEnvelope(clientId, CommandType::GetStatus", start)
        self.window = src[start: send + 300]

    def test_getstatus_exposes_popup_flag_default_true(self) -> None:
        self.assertRegex(
            self.window,
            r'GetValue<bool>\(\s*"Home/UX/ShowThreatPopup",\s*true\s*\)',
            "GetStatus must read Home/UX/ShowThreatPopup with a true default")
        self.assertIn('"showThreatPopup"', self.window,
                      "GetStatus response must carry the showThreatPopup flag")

    def test_getstatus_sources_threat_from_journal(self) -> None:
        # The signal must come from the real ThreatDetected journal, not be fabricated.
        self.assertIn("ReportKind::ThreatDetected", self.window,
                      "GetStatus must query the ThreatDetected journal for the signal")
        self.assertIn('"lastThreatId"', self.window,
                      "GetStatus must carry the monotonic lastThreatId (new-vs-repeat)")
        self.assertIn('"lastThreatTitle"', self.window)

    def test_getstatus_keeps_untrusted_path_out_of_wire(self) -> None:
        # Only id + short title cross to the tray; the path/details do not.
        self.assertNotIn('"lastThreatTarget"', self.window)
        self.assertNotIn('"lastThreatDetail"', self.window)

    def test_getstatus_dump_cannot_throw_on_clipped_title(self) -> None:
        self.assertIn("error_handler_t::replace", self.window,
                      "the GetStatus dump must use the replace handler so a byte-clipped "
                      "UTF-8 title can never make the poll response throw")


class ShowThreatPopupTrayParseContract(unittest.TestCase):
    def test_state_struct_has_fields_popup_default_true(self) -> None:
        hpp = _strip_c_comments(TRAY_IPC_HPP.read_text(encoding="utf-8"))
        self.assertRegex(hpp, r"bool\s+showThreatPopup\s*=\s*true",
                         "TrayState must carry showThreatPopup defaulting to true")
        self.assertRegex(hpp, r"std::uint64_t\s+lastThreatId\s*=\s*0",
                         "TrayState must carry lastThreatId defaulting to 0 (no threat)")
        self.assertIn("lastThreatTitle", hpp)

    def test_getstate_parses_with_safe_fallbacks(self) -> None:
        cpp = _strip_c_comments(TRAY_IPC_CPP.read_text(encoding="utf-8"))
        self.assertRegex(
            cpp, r'showThreatPopup\s*=\s*j\.value\(\s*"showThreatPopup",\s*true\s*\)',
            "GetState must parse showThreatPopup with a true fallback")
        self.assertRegex(cpp, r'lastThreatId\s*=\s*j\.value\(\s*"lastThreatId"',
                         "GetState must parse lastThreatId")


class ShowThreatPopupGateContract(unittest.TestCase):
    def setUp(self) -> None:
        self.cpp = _strip_c_comments(TRAY_APP_CPP.read_text(encoding="utf-8"))
        start = self.cpp.index("== kPollTimerId")
        self.poll = self.cpp[start: start + 3000]

    def test_balloon_fires_only_on_newer_threat_and_gated_by_flag(self) -> None:
        self.assertRegex(
            self.poll, r"ipcState\.lastThreatId\s*>\s*lastThreatIdShown",
            "a balloon must fire only when the threat id strictly increases")
        self.assertIn("ipcState.showThreatPopup", self.poll,
                      "the balloon must be gated by the showThreatPopup flag")
        self.assertIn("ShowBalloon(", self.poll,
                      "the poll handler must raise the balloon for a new threat")

    def test_first_poll_sets_baseline_without_firing(self) -> None:
        # The baseline guard must assign lastThreatIdShown before any comparison, so
        # threats that predate tray startup do not all balloon at once.
        i_base = self.poll.find("threatBaselineSet")
        i_cmp = self.poll.find("ipcState.lastThreatId > lastThreatIdShown")
        self.assertGreaterEqual(i_base, 0, "poll handler must keep a first-poll baseline")
        self.assertGreaterEqual(i_cmp, 0)
        self.assertLess(i_base, i_cmp,
                        "the baseline must be established before the new-threat comparison")

    def test_id_advances_regardless_of_flag(self) -> None:
        # The id must be advanced outside the showThreatPopup branch, so turning the
        # setting on later never replays an already-passed threat.
        branch = self.poll.index("ipcState.lastThreatId > lastThreatIdShown")
        body = self.poll[branch: branch + 700]
        i_show = body.find("if (ipcState.showThreatPopup")
        i_advance = body.rfind("lastThreatIdShown = ipcState.lastThreatId")
        self.assertGreaterEqual(i_show, 0)
        self.assertGreater(i_advance, i_show,
                           "the id advance must come after (outside) the popup-gated block")

    def test_balloon_body_is_fixed_not_untrusted_text(self) -> None:
        # The balloon body is a constant; the untrusted detail never reaches it.
        self.assertIn("Click to review", self.poll,
                      "the balloon body must be the fixed review prompt, not threat text")


if __name__ == "__main__":
    unittest.main(verbosity=2)
