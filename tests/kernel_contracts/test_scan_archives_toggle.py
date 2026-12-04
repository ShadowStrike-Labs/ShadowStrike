"""Contract: the "Scan archive contents" toggle gates archive extraction in the live
ScanEngine, defaulting on and never weaker than the engine default.

Home/Scan/Archives was persisted and shown in Settings but inert. Archive scanning is
gated by (context.scanArchives && archiveOptions.action != Skip); user-initiated directory
scans set context.scanArchives=true, so EngineConfig.archiveOptions.action is the lever.
The Home bridge maps the toggle to that field via ScanEngine::UpdateConfig on the
post-core-start engine-config phase (mirroring cloud-lookup):

  - ON  -> ArchiveAction::Extract (the engine's own CreateDefault value - thorough, never
           weaker than the default), and
  - OFF -> ArchiveAction::Skip (archives not extracted).

Guarded by HasInstance()+IsInitialized(); read-modify-write of the single field; applied at
startup and re-applied on change; released on shutdown. Default true. On-access never
extracts archives by design, so this only affects on-demand / scheduled scans.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOME_REG_CPP = ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config" / "HomeConfigRegistration.cpp"


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class ScanArchivesBridgeContract(unittest.TestCase):
    def setUp(self) -> None:
        self.cpp = _strip_c_comments(HOME_REG_CPP.read_text(encoding="utf-8"))
        start = self.cpp.index("void PushScanArchivesToEngine(")
        self.body = self.cpp[start: start + 1100]

    def test_reads_key_default_true(self) -> None:
        self.assertRegex(
            self.body,
            r'GetValue<bool>\(\s*std::string\(\s*Keys::ScanArchives\s*\),\s*true\s*\)',
            "the bridge must read Home/Scan/Archives with a true default")

    def test_on_extract_off_skip_never_weaker(self) -> None:
        # ON must map to Extract (the engine's thorough default), OFF to Skip. Using the
        # weaker ArchiveAction::Scan when on would under-scan archives vs the default.
        self.assertRegex(self.body, r"\?\s*::ShadowStrike::Core::Engine::ArchiveAction::Extract",
                         "enabled must select Extract (thorough)")
        self.assertRegex(self.body, r":\s*::ShadowStrike::Core::Engine::ArchiveAction::Skip",
                         "disabled must select Skip")
        self.assertNotRegex(self.body, r"ArchiveAction::Scan\b",
                            "enabled must not downgrade to the weaker Scan action")

    def test_guarded_and_read_modify_write(self) -> None:
        self.assertIn("HasInstance()", self.body)
        self.assertIn("IsInitialized()", self.body)
        self.assertIn("GetConfig()", self.body)
        self.assertIn("UpdateConfig(cfg)", self.body)

    def test_applied_subscribed_and_released(self) -> None:
        apply = self.cpp.index("ApplyEngineConfigPolicies")
        abody = self.cpp[apply: apply + 2500]
        self.assertIn("PushScanArchivesToEngine()", abody,
                      "ApplyEngineConfigPolicies must apply the archive policy")
        self.assertIn("g_scanArchivesCallbackId", abody,
                      "it must register a live change subscription")
        rel = self.cpp.index("ReleaseEngineConfigSubscriptions")
        rbody = self.cpp[rel: rel + 1500]
        self.assertRegex(rbody, r"g_scanArchivesCallbackId\.exchange\(\s*0",
                         "the subscription must be released on shutdown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
