"""Host-safe contract: the "Real-time file protection" toggle gates exactly the
on-access file-scan path, fails safe to ON, and nothing else.

Background (task 397): Home/Protection/RealTime was persisted but inert. The
authoritative on-access file-scan verdict path is RealTimeProtection::OnKernelFileScan
(registered with IPCManager); FileSystemFilter::Pause and the scanOn* config do not
gate it (scanOn* is a kernel-policy concern). The toggle is implemented as an
order-immune atomic (m_realtimeFileProtectionEnabled) checked at the TOP of
OnKernelFileScan, next to the existing m_state fail-open: when off it answers the
kernel Allow without scanning.

This binds the wiring so a future edit cannot:
  (a) default the flag OFF (a missing/corrupt key must leave real-time protection ON),
  (b) move the gate below the scan work (so a disabled toggle would still scan/block),
  (c) scatter the gate into the process / image-load / registry / network handlers
      or the manual-scan path - this toggle is file-on-access ONLY, so the flag must
      be read in exactly two places (the gate and the getter),
  (d) make the gate do anything but fail OPEN (KernelVerdict::Allow) when off,
  (e) stop the Home bridge from applying / re-applying / releasing the key, or source
      the value without a fail-safe-ON default.

The behavioural half - with the toggle off an on-access open of a known-malicious
file is allowed, and with it on the same file is blocked, while process/image
monitoring keeps working either way - is validated on the VM.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RTP_CPP = ROOT / "src" / "PhantomCore" / "RealTime" / "RealTimeProtection.cpp"
RTP_HPP = ROOT / "src" / "PhantomCore" / "RealTime" / "RealTimeProtection.hpp"
HOME_CFG_CPP = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config"
    / "HomeConfigRegistration.cpp"
)

LOAD = "m_realtimeFileProtectionEnabled.load("


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class RealtimeFileProtectionEngineContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cpp = _strip_c_comments(RTP_CPP.read_text(encoding="utf-8"))
        cls.hpp = _strip_c_comments(RTP_HPP.read_text(encoding="utf-8"))

    def _on_kernel_file_scan(self) -> str:
        start = self.cpp.index("OnKernelFileScan(const FILE_SCAN_REQUEST")
        return self.cpp[start: start + 3000]

    def test_flag_defaults_enabled(self) -> None:
        self.assertIn(
            "m_realtimeFileProtectionEnabled{ true }", self.cpp,
            "real-time file protection must default to ON so a missing/corrupt key "
            "never silently leaves the machine unscanned on-access")

    def test_setter_and_getter_declared(self) -> None:
        self.assertIn("void SetRealtimeFileProtectionEnabled(bool enabled) noexcept", self.hpp)
        self.assertIn("bool IsRealtimeFileProtectionEnabled() const noexcept", self.hpp)
        self.assertIn("RealTimeProtection::SetRealtimeFileProtectionEnabled", self.cpp)
        self.assertIn("RealTimeProtection::IsRealtimeFileProtectionEnabled", self.cpp)

    def test_gate_is_at_top_of_file_scan_and_fails_open(self) -> None:
        body = self._on_kernel_file_scan()
        i_gate = body.find(LOAD)
        i_work = body.find("DevicePathToDosPath(filePath)")
        self.assertGreaterEqual(i_gate, 0, "OnKernelFileScan is not gated by the toggle")
        self.assertGreaterEqual(i_work, 0, "the scan body changed shape unexpectedly")
        self.assertLess(
            i_gate, i_work,
            "the toggle gate must come before any scan work, or a disabled toggle "
            "would still resolve and scan the path")
        after = body[i_gate: i_gate + 160]
        self.assertIn(
            "KernelVerdict::Allow", after,
            "a disabled real-time file protection must FAIL OPEN (Allow), not block")

    def test_gate_is_file_path_only_not_scattered(self) -> None:
        # Exactly two reads: the OnKernelFileScan gate and the getter. Any more
        # would mean the toggle leaked into the process / image / registry / network
        # handlers or the manual scan path, which it must not touch.
        self.assertEqual(
            self.cpp.count(LOAD), 2,
            "expected exactly 2 reads of the flag (file-scan gate + getter); found "
            "%d - this toggle must gate the on-access file path only" % self.cpp.count(LOAD))
        self.assertEqual(
            self.cpp.count("m_realtimeFileProtectionEnabled.store("), 1,
            "expected exactly one writer (the setter)")


class RealtimeFileProtectionHomeBridgeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(HOME_CFG_CPP.read_text(encoding="utf-8"))

    def test_push_reads_key_fail_safe_on(self) -> None:
        start = self.src.index("void PushRealtimeFileProtectionToEngine()")
        end = self.src.index("\n}", start)
        body = self.src[start:end]
        self.assertRegex(
            body, r"GetValue<bool>\(\s*std::string\(Keys::RealTimeProtection\),\s*true\s*\)",
            "the persisted value must default to true (fail-safe ON)")
        self.assertIn("SetRealtimeFileProtectionEnabled(enabled)", body,
                      "the push must forward the value to the engine")

    def test_applied_and_subscribed(self) -> None:
        start = self.src.index("bool ApplyProtectionPolicies()")
        end = self.src.index("void ReleaseProtectionPolicySubscriptions()", start)
        body = self.src[start:end]
        self.assertIn("PushRealtimeFileProtectionToEngine()", body)
        self.assertIn("Keys::RealTimeProtection", body,
                      "a key-change subscription must re-apply on live UI changes")

    def test_subscription_released(self) -> None:
        start = self.src.index("void ReleaseProtectionPolicySubscriptions()")
        body = self.src[start: start + 1400]
        self.assertIn("g_realtimeFileProtectionCallbackId.exchange(0", body,
                      "the real-time subscription must be released at shutdown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
