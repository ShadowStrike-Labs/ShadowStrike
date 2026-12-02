"""Host-safe contract: automatic updates are actually driven by the scheduler, the
auto-update toggle gates only the APPLY (not the check), and apply stays verified.

Before this change the UpdateScheduler sub-module was initialized but never started
and had no check-triggered handler registered, so automatic updates never ran at all
(UpdateConfiguration.autoUpdate was a dead field). This wires the scheduler to
RunAutomaticUpdateCycle and honours Home/Update/AutoUpdate.

Binds:
  (a) UpdateManager::Initialize registers a check-triggered callback AND starts the
      scheduler (only when updates are enabled),
  (b) the cycle always CHECKS (CheckForUpdates) so availability is surfaced, and
      APPLIES (StartAllUpdates) only when auto-update is enabled - check before gate,
      apply after it,
  (c) apply goes through StartAllUpdates (which verifies each package and fails
      closed) - the cycle never calls an unverified apply primitive directly,
  (d) the cycle is exception-safe (runs on the scheduler thread),
  (e) the Home bridge applies / re-applies / releases Home/Update/AutoUpdate, default
      true, read-modify-write of the whole UpdateConfiguration.

The behavioural half (a real update server offering a signed package) is out of
scope for a host contract; the dev/VM environment has no reachable update feed, so
the cycle is a safe no-op there.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
UPDATE_CPP = ROOT / "src" / "PhantomCore" / "Update" / "UpdateManager.cpp"
HOME_CFG_CPP = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config"
    / "HomeConfigRegistration.cpp"
)


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class UpdateSchedulerWiringContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(UPDATE_CPP.read_text(encoding="utf-8"))

    def test_scheduler_is_registered_and_started(self) -> None:
        start = self.src.index("bool UpdateManager::Initialize(")
        end = self.src.index("void UpdateManager::RunAutomaticUpdateCycle(", start)
        body = self.src[start:end]
        self.assertIn("RegisterCheckTriggeredCallback", body,
                      "Initialize must register the scheduler's check handler, or "
                      "automatic updates never run")
        self.assertIn("scheduler.Start()", body,
                      "Initialize must start the scheduler")
        self.assertIn("RunAutomaticUpdateCycle", body,
                      "the registered handler must be RunAutomaticUpdateCycle")

    def test_scheduler_start_is_gated_by_updates_enabled(self) -> None:
        start = self.src.index("bool UpdateManager::Initialize(")
        end = self.src.index("void UpdateManager::RunAutomaticUpdateCycle(", start)
        body = self.src[start:end]
        i_enabled = body.find("if (updatesEnabled)")
        i_start = body.find("scheduler.Start()")
        self.assertGreaterEqual(i_enabled, 0,
                                "scheduler start must be gated by the enabled flag")
        self.assertLess(i_enabled, i_start,
                        "scheduler.Start() must be inside the updatesEnabled gate")

    def _cycle_body(self) -> str:
        start = self.src.index("void UpdateManager::RunAutomaticUpdateCycle(")
        # Ends at the next free-function/method definition after it.
        end = self.src.index("UpdateManager::UpdateConfiguration(", start)
        return self.src[start:end]

    def test_check_always_apply_only_when_enabled(self) -> None:
        body = self._cycle_body()
        i_check = body.find("CheckForUpdates()")
        i_gate = body.find("if (!autoApply)")
        i_apply = body.find("StartAllUpdates()")
        self.assertGreaterEqual(i_check, 0, "the cycle must check for updates")
        self.assertGreaterEqual(i_gate, 0, "the cycle must gate on the auto-apply flag")
        self.assertGreaterEqual(i_apply, 0, "the cycle must apply via StartAllUpdates")
        self.assertLess(i_check, i_gate,
                        "CheckForUpdates must run BEFORE the auto-apply gate (checking "
                        "is never user-gated, so availability is always surfaced)")
        self.assertLess(i_gate, i_apply,
                        "StartAllUpdates must run only AFTER the auto-apply gate")

    def test_apply_goes_through_verified_startall(self) -> None:
        body = self._cycle_body()
        # The cycle must not call the raw per-package apply primitive directly;
        # it must go through StartAllUpdates, which verifies and fails closed.
        self.assertNotIn("ApplyPackageInternal", body,
                         "the auto cycle must apply via StartAllUpdates (verified), "
                         "never call ApplyPackageInternal directly")

    def test_cycle_is_exception_safe(self) -> None:
        body = self._cycle_body()
        self.assertIn("catch (...)", body,
                      "the cycle runs on the scheduler thread and must not throw back "
                      "into it")


class AutoUpdateHomeBridgeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(HOME_CFG_CPP.read_text(encoding="utf-8"))

    def test_push_reads_key_default_on_and_rmw(self) -> None:
        start = self.src.index("void PushAutoUpdateToEngine()")
        end = self.src.index("\n}", start)
        body = self.src[start:end]
        self.assertRegex(
            body, r"GetValue<bool>\(\s*std::string\(Keys::AutoUpdate\),\s*true\s*\)",
            "auto-update must default to true")
        self.assertIn("GetConfiguration()", body,
                      "must read the current UpdateConfiguration first")
        self.assertIn("UpdateConfiguration(cfg)", body,
                      "must write the modified configuration back")
        i_get = body.index("GetConfiguration()")
        i_set = body.index("UpdateConfiguration(cfg)")
        self.assertLess(i_get, i_set, "read-modify-write order")

    def test_guarded_by_hasinstance_and_initialized(self) -> None:
        start = self.src.index("void PushAutoUpdateToEngine()")
        end = self.src.index("\n}", start)
        body = self.src[start:end]
        self.assertIn("HasInstance()", body)
        self.assertIn("IsInitialized()", body)

    def test_applied_subscribed_released(self) -> None:
        ap = self.src.index("bool ApplyProtectionPolicies()")
        rel = self.src.index("void ReleaseProtectionPolicySubscriptions()", ap)
        apply_body = self.src[ap:rel]
        self.assertIn("PushAutoUpdateToEngine()", apply_body)
        self.assertIn("Keys::AutoUpdate", apply_body)
        rel_body = self.src[rel: rel + 2600]
        self.assertIn("g_autoUpdateCallbackId.exchange(0", rel_body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
