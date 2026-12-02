"""Host-safe contract: the "Block potentially unwanted programs" toggle gates only
the ACTION on a PUA, never the detection, and never touches malware.

Owner decision (A, with switch polarity): the switch ON = block PUPs; OFF = detect,
log and notify the user, but do not block. Default ON (maximum protection).

Design: ScanEngine surfaces a potentially-unwanted detection as the first-class
ScanVerdict::PUA by relabelling a Suspicious result whose category is an explicit
PUP marker (never an Infected result). RealTimeProtection marks a PUA a threat (so
it is reported and the user is notified) and gates only the block/quarantine action
on the m_blockPotentiallyUnwanted atomic.

This binds the wiring so a future edit cannot:
  (a) relabel a malware verdict as PUA (the reclassification must require
      ScanVerdict::Suspicious; Infected must never be eligible),
  (b) gate the reclassification/identification itself by the setting (detection must
      always happen; only the action is user-gated),
  (c) stop a PUA from being reported (isThreat must include PUA so the notification
      fires in both switch positions),
  (d) default the switch OFF (a missing/corrupt key must leave PUA blocking ON),
  (e) let a PUA be quarantined by the deferred path when blocking is off, or
  (f) drop the UI switch bound to Home/Protection/PUPDetection.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCAN_CPP = ROOT / "src" / "PhantomCore" / "Core" / "Engine" / "ScanEngine.cpp"
RTP_CPP = ROOT / "src" / "PhantomCore" / "RealTime" / "RealTimeProtection.cpp"
RTP_HPP = ROOT / "src" / "PhantomCore" / "RealTime" / "RealTimeProtection.hpp"
HOME_CFG_CPP = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config"
    / "HomeConfigRegistration.cpp"
)
SETTINGS_QML = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "UI" / "Client" / "qml"
    / "Pages" / "SettingsPage.qml"
)


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class PupReclassificationContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(SCAN_CPP.read_text(encoding="utf-8"))

    def test_reclassification_is_suspicious_only_never_infected(self) -> None:
        start = self.src.index("finalize_scan:")
        window = self.src[start: start + 900]
        self.assertIn("ScanVerdict::PUA", window, "the PUA reclassification is missing")
        self.assertIn("IsPotentiallyUnwantedCategory(result.threatCategory)", window,
                      "reclassification must key off the category allow-list")
        # The guard must require a Suspicious verdict; Infected must not appear in it.
        m = re.search(
            r"if \(result\.verdict == ScanVerdict::Suspicious &&\s*"
            r"IsPotentiallyUnwantedCategory\(result\.threatCategory\)\) \{\s*"
            r"result\.verdict = ScanVerdict::PUA;",
            window)
        self.assertIsNotNone(
            m, "the reclassification must be exactly Suspicious + PUP-category -> PUA")
        guard = window[window.index("if (result.verdict"): window.index("ScanVerdict::PUA;")]
        self.assertNotIn("Infected", guard,
                         "Infected must never be eligible for PUA reclassification")

    def test_category_matcher_is_an_explicit_pup_allowlist(self) -> None:
        start = self.src.index("bool IsPotentiallyUnwantedCategory(")
        end = self.src.index("EngineResult ScanEngine::ScanFile(", start)
        body = self.src[start:end]
        for marker in ('"pua"', '"pup"', '"adware"'):
            self.assertIn(marker, body,
                          "the PUP category allow-list must include %s" % marker)
        for malware in ('"trojan"', '"ransomware"', '"malware"'):
            self.assertNotIn(malware, body,
                             "the allow-list must not contain malware category %s" % malware)


class PupRealTimeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cpp = _strip_c_comments(RTP_CPP.read_text(encoding="utf-8"))
        cls.hpp = _strip_c_comments(RTP_HPP.read_text(encoding="utf-8"))

    def test_flag_defaults_enabled(self) -> None:
        self.assertIn(
            "m_blockPotentiallyUnwanted{ true }", self.cpp,
            "PUA blocking must default to ON (maximum protection); a missing key "
            "must not silently stop blocking PUPs")

    def test_setter_and_getter_declared(self) -> None:
        self.assertIn("void SetBlockPotentiallyUnwanted(bool enabled) noexcept", self.hpp)
        self.assertIn("bool IsBlockPotentiallyUnwantedEnabled() const noexcept", self.hpp)
        self.assertIn("RealTimeProtection::SetBlockPotentiallyUnwanted", self.cpp)

    def test_pua_is_reported_as_threat(self) -> None:
        # MapEngineResult.isThreat must include PUA so HandleThreatDetection runs and
        # the user is notified in BOTH switch positions.
        start = self.cpp.index("ScanResult MapEngineResult(")
        body = self.cpp[start: start + 1200]
        m = re.search(r"isThreat = \([^;]*ScanVerdict::PUA\)", body)
        self.assertIsNotNone(
            m, "a PUA must be marked a threat so it is reported/notified even when "
               "blocking is off")

    def test_onaccess_pua_block_is_gated_by_setting(self) -> None:
        # In the on-access verdict switch, the PUA case must block only when the
        # setting is on, else Monitor (detect + notify, no block).
        idx = self.cpp.index("m_stats.puaFiles++")
        case = self.cpp[idx: idx + 500]
        self.assertIn("m_blockPotentiallyUnwanted.load", case,
                      "the on-access PUA verdict must consult the block setting")
        self.assertIn("KernelVerdict::Block", case)
        self.assertIn("KernelVerdict::Monitor", case,
                      "with the setting off a PUA must Monitor (not block)")

    def test_deferred_remediation_withholds_pua_when_off(self) -> None:
        start = self.cpp.index("bool MayRemediateDetectedFile(")
        end = self.cpp.index("void HandleDeferredThreat(", start)
        body = self.cpp[start:end]
        m = re.search(
            r"result\.verdict == Core::Engine::ScanVerdict::PUA &&\s*"
            r"!m_blockPotentiallyUnwanted\.load\([^)]*\)\) \{\s*return false;",
            body)
        self.assertIsNotNone(
            m, "the deferred remediation gate must withhold quarantine of a PUA when "
               "blocking is off, so PUP-off never quarantines via AutoQuarantine")


class PupHomeBridgeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(HOME_CFG_CPP.read_text(encoding="utf-8"))

    def test_push_reads_key_fail_safe_on(self) -> None:
        start = self.src.index("void PushPUPDetectionToEngine()")
        end = self.src.index("\n}", start)
        body = self.src[start:end]
        self.assertRegex(
            body, r"GetValue<bool>\(\s*std::string\(Keys::PUPDetection\),\s*true\s*\)",
            "the persisted value must default to true (fail-safe: block PUPs)")
        self.assertIn("SetBlockPotentiallyUnwanted(blockPua)", body)

    def test_applied_subscribed_released(self) -> None:
        ap = self.src.index("bool ApplyProtectionPolicies()")
        rel = self.src.index("void ReleaseProtectionPolicySubscriptions()", ap)
        apply_body = self.src[ap:rel]
        self.assertIn("PushPUPDetectionToEngine()", apply_body)
        self.assertIn("Keys::PUPDetection", apply_body)
        rel_body = self.src[rel: rel + 1600]
        self.assertIn("g_pupDetectionCallbackId.exchange(0", rel_body)


class PupUiSwitchContract(unittest.TestCase):
    def test_settings_page_has_pup_switch(self) -> None:
        qml = SETTINGS_QML.read_text(encoding="utf-8")
        self.assertIn('"Home/Protection/PUPDetection"', qml,
                      "the Settings page must expose a switch bound to the PUP key")
        # It lives in the Protection section and uses the shared ToggleSwitch.
        self.assertIn("ToggleSwitch", qml)


if __name__ == "__main__":
    unittest.main(verbosity=2)
