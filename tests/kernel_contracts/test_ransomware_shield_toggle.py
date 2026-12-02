"""Host-safe contract: the Home ransomware-shield toggle gates the whole
subsystem feed, fails safe to ON, and cannot lose coverage of a dispatch path.

Background (task 397): "Ransomware behavior shield" (Home/Protection/RansomwareShield)
is a Home Settings toggle that was persisted but inert. The ransomware subsystem
lives in PhantomCore (RansomwareWiring) and is fed exclusively through five
Dispatch* functions called from RealTimeProtection's kernel handlers; the header
states every kernel event the service receives is routed through exactly one of
them. The toggle is wired as a single order-immune atomic (g_ransomwareShieldEnabled)
checked at the top of all five, mirroring the BYOVD policy pattern.

This binds the wiring so a future edit cannot:
  (a) default the shield OFF (a missing/corrupt key must leave protection ON),
  (b) drop the guard from one dispatch path while keeping the others (a partial
      gate that silently leaves one ransomware feed live, or - worse - leaves a
      detector permanently off when the shield is "on"),
  (c) put the guard AFTER the module fan-out (so a disabled shield would still
      run the first detector / honeypot before returning), or
  (d) stop the Home config bridge from applying / re-applying / releasing the key,
      or source the value without a fail-safe-ON default.

Machine-independent wiring half. The behavioural half - a ransomware simulation
with the shield off produces no RansomwareWiring detections, and with it on still
convicts - is validated on the VM.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WIRING_CPP = ROOT / "src" / "PhantomCore" / "RansomwareProtection" / "RansomwareWiring.cpp"
WIRING_HPP = ROOT / "src" / "PhantomCore" / "RansomwareProtection" / "RansomwareWiring.hpp"
HOME_CFG_CPP = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config"
    / "HomeConfigRegistration.cpp"
)

GUARD = "g_ransomwareShieldEnabled.load(std::memory_order_acquire)"

# Each dispatch and a token that marks its first real fan-out work, so the guard
# can be proven to precede the work rather than merely be present.
DISPATCHERS = {
    "DispatchFileWrite":     "IsHoneypotPath",
    "DispatchFileRename":    "RansomwareDetector_OnFileRename",
    "DispatchFileDelete":    "RansomwareDetector_OnFileDelete",
    "DispatchProcessNotify": "SS_DIAG_SCOPE",
    "DispatchImageLoad":     "RansomwareDetector_OnImageLoad",
}


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class RansomwareShieldWiringContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cpp = _strip_c_comments(WIRING_CPP.read_text(encoding="utf-8"))
        cls.hpp = _strip_c_comments(WIRING_HPP.read_text(encoding="utf-8"))

    def _dispatch_body(self, name: str) -> str:
        start = self.cpp.index("void " + name + "(")
        # Body runs to the next dispatch definition or the namespace close.
        rest = self.cpp[start + 1:]
        nexts = [rest.find("\nvoid Dispatch"), rest.find("}  // namespace")]
        nexts = [n for n in nexts if n >= 0]
        end = (start + 1 + min(nexts)) if nexts else len(self.cpp)
        return self.cpp[start:end]

    def test_shield_defaults_enabled(self) -> None:
        self.assertIn(
            "g_ransomwareShieldEnabled{true}", self.cpp,
            "the shield flag must default to true so the subsystem is protected "
            "before any config is applied and if the key is ever missing")

    def test_setter_and_getter_declared(self) -> None:
        self.assertIn("void SetRansomwareShieldEnabled(bool enabled) noexcept", self.hpp)
        self.assertIn("bool IsRansomwareShieldEnabled() noexcept", self.hpp)
        self.assertIn("void SetRansomwareShieldEnabled(bool enabled) noexcept", self.cpp)

    def test_every_dispatch_is_gated(self) -> None:
        for name in DISPATCHERS:
            body = self._dispatch_body(name)
            self.assertIn(
                GUARD, body,
                "%s is not gated by the shield switch - a dropped guard leaves "
                "one ransomware feed ungoverned by the toggle" % name)

    def test_guard_precedes_fanout_in_each_dispatch(self) -> None:
        for name, work in DISPATCHERS.items():
            body = self._dispatch_body(name)
            i_guard = body.find(GUARD)
            i_work = body.find(work)
            self.assertGreaterEqual(i_guard, 0, "%s missing guard" % name)
            self.assertGreaterEqual(
                i_work, 0, "%s missing its work marker %r" % (name, work))
            self.assertLess(
                i_guard, i_work,
                "%s runs %s before the shield guard - a disabled shield would "
                "still reach a module" % (name, work))

    def test_gated_count_is_exactly_the_five_dispatchers(self) -> None:
        # The guard appears once per dispatcher; the getter returns the flag via
        # a .load too, so the dispatcher-guard form (with the early return) must
        # appear exactly five times.
        returns = self.cpp.count("if (!" + GUARD + ") return")
        self.assertEqual(
            returns, len(DISPATCHERS),
            "expected exactly %d dispatch guards, found %d" % (len(DISPATCHERS), returns))


class RansomwareShieldHomeBridgeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(HOME_CFG_CPP.read_text(encoding="utf-8"))

    def _push_body(self) -> str:
        start = self.src.index("void PushRansomwareShieldToEngine()")
        end = self.src.index("}", start)
        # include a little past the first brace-close to capture the full body
        end = self.src.index("\n}", start)
        return self.src[start:end]

    def test_push_reads_key_fail_safe_on(self) -> None:
        body = self._push_body()
        self.assertIn("Keys::RansomwareShield", body,
                      "the push must source Home/Protection/RansomwareShield")
        self.assertRegex(
            body, r"GetValue<bool>\(\s*std::string\(Keys::RansomwareShield\),\s*true\s*\)",
            "the persisted value must default to true (fail-safe ON) when the key "
            "is absent or unreadable")
        self.assertIn("SetRansomwareShieldEnabled(enabled)", body,
                      "the push must forward the value to the subsystem switch")

    def test_applied_and_subscribed_at_foundation_bridge(self) -> None:
        start = self.src.index("bool ApplyProtectionPolicies()")
        end = self.src.index("void ReleaseProtectionPolicySubscriptions()", start)
        body = self.src[start:end]
        self.assertIn("PushRansomwareShieldToEngine()", body,
                      "ApplyProtectionPolicies must apply the shield at startup")
        self.assertIn("RegisterKeyChangeCallback", body)
        self.assertIn("Keys::RansomwareShield", body,
                      "a key-change subscription must re-apply on live UI changes")

    def test_subscription_released(self) -> None:
        start = self.src.index("void ReleaseProtectionPolicySubscriptions()")
        end = start + 900
        body = self.src[start:end]
        self.assertIn("g_ransomwareShieldCallbackId.exchange(0", body,
                      "the shield subscription must be released at shutdown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
