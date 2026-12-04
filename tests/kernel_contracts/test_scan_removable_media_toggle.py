"""Contract: the "Scan removable media" toggle gates USBDeviceMonitor's existing
scan-on-mount, defaulting on - it does NOT add a second scan trigger.

Home/Scan/RemovableMedia was persisted and shown in Settings but inert. USBDeviceMonitor
already scans a freshly mounted removable volume through USBScanner when
policy.autoScanOnMount is set (its mount path), and USBWiring starts the monitor during
Home product start. So the correct wiring GATES that path - a Home bridge maps the toggle
to policy.autoScanOnMount via GetConfiguration/UpdateConfiguration - rather than
registering a parallel connected-callback that would double-scan every insert.

Binds the slice:
  (a) PushRemovableMediaScanToEngine reads Home/Scan/RemovableMedia (default true) and
      read-modify-writes USBDeviceMonitor's policy.autoScanOnMount, guarded by
      HasInstance + IsInitialized;
  (b) it is applied and subscribed on the post-core-start engine-config phase (monitor up
      by then) and released on shutdown;
  (c) it gates the existing path - no LaunchScan and no RegisterConnectedCallback here, so
      an insert is not scanned twice.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOME_REG_CPP = ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config" / "HomeConfigRegistration.cpp"


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class ScanRemovableMediaBridgeContract(unittest.TestCase):
    def setUp(self) -> None:
        self.cpp = _strip_c_comments(HOME_REG_CPP.read_text(encoding="utf-8"))
        start = self.cpp.index("void PushRemovableMediaScanToEngine(")
        self.body = self.cpp[start: start + 1100]

    def test_reads_key_default_true(self) -> None:
        self.assertRegex(
            self.body,
            r'GetValue<bool>\(\s*std::string\(\s*Keys::ScanRemovableMedia\s*\),\s*true\s*\)',
            "the bridge must read Home/Scan/RemovableMedia with a true default")

    def test_gates_autoscanonmount_via_rmw_guarded(self) -> None:
        self.assertIn("HasInstance()", self.body)
        self.assertIn("IsInitialized()", self.body)
        self.assertIn("GetConfiguration()", self.body)
        self.assertRegex(self.body, r"policy\.autoScanOnMount\s*=\s*enabled",
                         "must set policy.autoScanOnMount from the toggle")
        self.assertIn("UpdateConfiguration(cfg)", self.body)

    def test_does_not_add_a_parallel_scan_trigger(self) -> None:
        # Gating the existing mount-scan, not a second trigger that would double-scan.
        self.assertNotIn("RegisterConnectedCallback", self.body)
        self.assertNotIn("LaunchScan", self.body)

    def test_applied_subscribed_and_released(self) -> None:
        apply = self.cpp.index("ApplyEngineConfigPolicies")
        abody = self.cpp[apply: apply + 3000]
        self.assertIn("PushRemovableMediaScanToEngine()", abody)
        self.assertIn("g_removableMediaCallbackId", abody)
        rel = self.cpp.index("ReleaseEngineConfigSubscriptions")
        rbody = self.cpp[rel: rel + 1800]
        self.assertRegex(rbody, r"g_removableMediaCallbackId\.exchange\(\s*0")


if __name__ == "__main__":
    unittest.main(verbosity=2)
