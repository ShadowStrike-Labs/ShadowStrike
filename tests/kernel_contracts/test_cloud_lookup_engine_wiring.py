"""Host-safe contract: the Home cloud-lookup toggle reaches the live ScanEngine
at the only point where it can stick, and only gates the cloud stage.

Background (task 397): the Home Settings toggles were designed separately from
the engine controls, so many toggles are "shown but inert" - the UI persists a
value that no engine ever reads. CloudLookup is the first toggle wired for real.

Two ordering facts make this subtle:
  1. ScanEngine's EngineConfig.enableCloudLookup is initialized from compiled
     defaults inside RealTimeProtection::Start() -> InitializeScanEngine(),
     during the service Start phase.
  2. The Home orchestrator (and its Foundation-phase ApplyProtectionPolicies
     bridge) runs earlier, inside AntivirusService::Initialize(), BEFORE the
     engine exists. A value applied there is clobbered by (1).

So the cloud-lookup value must be pushed from a hook that runs AFTER the engine
is up: ProductExtensions::StartProduct(), called from Impl::Start() once
RealTimeProtection (and therefore ScanEngine) has started. This test binds that
wiring so a future edit cannot:
  (a) move the apply back before RealTimeProtection::Start() (engine not yet
      initialized -> the write lands on nothing / is overwritten),
  (b) push the toggle without the HasInstance()/IsInitialized() guards
      (constructing or touching a dead engine),
  (c) widen the write past enableCloudLookup into a local-detection field
      (which would turn a reputation toggle into a detection kill-switch -
      forbidden by the detection-integrity directive), or
  (d) stop re-applying on live UI changes.

This is the machine-independent wiring half. The behavioural half - that a scan
with the toggle off skips only the cloud/threat-intel stage while local
signatures/heuristics/YARA still convict - is validated on the VM.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVICE_CPP = ROOT / "src" / "PhantomCore" / "Service" / "AntivirusService.cpp"
PRODEXT_CPP = ROOT / "src" / "PhantomCore" / "Service" / "ProductExtensions.cpp"
PRODEXT_HPP = ROOT / "src" / "PhantomCore" / "Service" / "ProductExtensions.hpp"
HOME_ENTRY_CPP = ROOT / "src" / "Products" / "Community" / "PhantomHome" / "HomeProductEntry.cpp"
CONFIG_WIRING_CPP = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config" / "ConfigWiring.cpp"
)
HOME_CFG_CPP = (
    ROOT / "src" / "Products" / "Community" / "PhantomHome" / "Config"
    / "HomeConfigRegistration.cpp"
)


def _strip_c_comments(source: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.DOTALL)


class CloudLookupStartOrderingContract(unittest.TestCase):
    """The post-core-start hook fires after the engine is up, before the UI pipe."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(SERVICE_CPP.read_text(encoding="utf-8"))

    def test_start_product_hook_is_invoked_in_start_phase(self) -> None:
        self.assertIn(
            "ProductExtensions::Instance().StartProduct()", self.src,
            "Impl::Start() must invoke the product post-core-start hook; without "
            "it no engine-level Home setting is ever applied at startup")

    def test_hook_runs_after_realtimeprotection_start(self) -> None:
        i_rtp = self.src.find('impl-Start-RealTimeProtection-leave')
        i_hook = self.src.find('impl-Start-ProductPostCoreStart-enter')
        self.assertGreaterEqual(i_rtp, 0, "RealTimeProtection start trace missing")
        self.assertGreaterEqual(i_hook, 0, "post-core-start hook trace missing")
        self.assertLess(
            i_rtp, i_hook,
            "StartProduct() must run AFTER RealTimeProtection::Start() so that "
            "ScanEngine is initialized; applying cloud-lookup before that writes "
            "a value InitializeScanEngine() then overwrites with CreateDefault()")

    def test_hook_runs_before_ui_ipc_pipe_opens(self) -> None:
        i_hook = self.src.find('impl-Start-ProductPostCoreStart-enter')
        i_ui = self.src.find('impl-Start-ServiceCommunicator-Initialize-enter')
        self.assertGreaterEqual(i_hook, 0, "post-core-start hook trace missing")
        self.assertGreaterEqual(i_ui, 0, "ServiceCommunicator init trace missing")
        self.assertLess(
            i_hook, i_ui,
            "the engine must reflect persisted config BEFORE the UI IPC pipe "
            "opens, or a client can connect and read a stale engine state")

    def test_hook_failure_is_non_fatal(self) -> None:
        # The call is wrapped in `if (!...StartProduct()) { SS_LOG_WARN... }` -
        # there must be no `return false;` tied to the hook, so a bridge failure
        # cannot take the whole service down (engine keeps its safe defaults).
        idx = self.src.find("ProductExtensions::Instance().StartProduct()")
        window = self.src[idx: idx + 400]
        self.assertIn("SS_LOG_WARN", window,
                      "a hook failure must be logged as a warning")
        self.assertNotIn("return false", window,
                         "a post-core-start hook failure must be non-fatal to Start()")


class StartProductImplementationContract(unittest.TestCase):
    """ProductExtensions::StartProduct is idempotent and safe when absent."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.cpp = _strip_c_comments(PRODEXT_CPP.read_text(encoding="utf-8"))
        cls.hpp = _strip_c_comments(PRODEXT_HPP.read_text(encoding="utf-8"))

    def _body(self) -> str:
        start = self.cpp.index("bool ProductExtensions::StartProduct()")
        end = self.cpp.index("void ProductExtensions::ShutdownProduct()", start)
        return self.cpp[start:end]

    def test_declared_and_defined(self) -> None:
        self.assertIn("bool StartProduct() noexcept", self.hpp,
                      "StartProduct must be declared on the extension point")
        self.assertIn("bool ProductExtensions::StartProduct()", self.cpp,
                      "StartProduct must be defined")

    def test_runs_at_most_once(self) -> None:
        body = self._body()
        self.assertIn(
            "m_started.exchange(true", body,
            "StartProduct must latch m_started so the hook runs at most once")

    def test_noop_when_no_product_or_no_hook(self) -> None:
        body = self._body()
        self.assertIn("m_registered.load", body,
                      "StartProduct must no-op when no product is registered")
        self.assertIn("if (!m_postCoreStart)", body,
                      "StartProduct must no-op when the product supplied no hook")

    def test_hook_exceptions_are_swallowed(self) -> None:
        body = self._body()
        self.assertIn("catch (...)", body,
                      "the hook is invoked under a noexcept contract; exceptions "
                      "must be caught, not allowed to cross the service boundary")


class HomeEntryWiresEngineBridgeContract(unittest.TestCase):
    """The Home entry registers the post-core-start callback -> engine bridge."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.entry = _strip_c_comments(HOME_ENTRY_CPP.read_text(encoding="utf-8"))
        cls.wiring = _strip_c_comments(CONFIG_WIRING_CPP.read_text(encoding="utf-8"))

    def test_post_core_start_calls_engine_config_bridge(self) -> None:
        self.assertIn(
            "ApplyEngineConfigPolicies()", self.entry,
            "the Home post-core-start callback must call ApplyEngineConfigPolicies "
            "- the engine-level bridge distinct from the Foundation-phase one")

    def test_engine_bridge_is_a_setproductentry_callback(self) -> None:
        # ApplyEngineConfigPolicies must be invoked from inside the SetProductEntry
        # argument list (a lifecycle callback), never from a free call elsewhere.
        self.assertLess(
            self.entry.index("SetProductEntry"),
            self.entry.index("ApplyEngineConfigPolicies"),
            "the engine bridge must be registered as a SetProductEntry callback")

    def test_engine_bridge_not_in_foundation_start_path(self) -> None:
        # The Foundation-phase HomeConfig module (ConfigWiring.cpp) runs inside
        # AntivirusService::Initialize(), before the engine is initialized. The
        # engine bridge must NOT be called from there - only its release is.
        self.assertNotIn(
            "ApplyEngineConfigPolicies", self.wiring,
            "the engine-config bridge must run from the post-core-start hook, not "
            "the Foundation-phase HomeConfig module which runs before the engine "
            "is initialized")


class CloudLookupPushContract(unittest.TestCase):
    """PushCloudLookupToEngine is guarded, minimal, and re-applied on change."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.src = _strip_c_comments(HOME_CFG_CPP.read_text(encoding="utf-8"))

    def _push_body(self) -> str:
        start = self.src.index("void PushCloudLookupToEngine()")
        # After comment stripping the "} // anonymous namespace" marker loses its
        # comment, so anchor on the next definition instead.
        end = self.src.index("ApplyEngineConfigPolicies", start)
        return self.src[start:end]

    def test_guards_before_touching_engine(self) -> None:
        body = self._push_body()
        i_has = body.find("HasInstance()")
        i_init = body.find("IsInitialized()")
        i_update = body.find("UpdateConfig(")
        self.assertGreaterEqual(i_has, 0, "missing HasInstance() guard")
        self.assertGreaterEqual(i_init, 0, "missing IsInitialized() guard")
        self.assertGreaterEqual(i_update, 0, "the push must call UpdateConfig")
        self.assertLess(i_has, i_update,
                        "HasInstance() must gate the write (never construct the "
                        "engine singleton from the config bridge)")
        self.assertLess(i_init, i_update,
                        "IsInitialized() must gate the write (never push into an "
                        "uninitialized engine)")

    def test_is_read_modify_write(self) -> None:
        body = self._push_body()
        self.assertIn("GetConfig()", body,
                      "must read the current EngineConfig first")
        self.assertIn("UpdateConfig(", body,
                      "must write the modified EngineConfig back")
        self.assertLess(
            body.index("GetConfig()"), body.index("UpdateConfig("),
            "GetConfig() must precede UpdateConfig() - a blind UpdateConfig with "
            "a fresh EngineConfig would clobber every other engine setting")

    def test_reads_the_home_cloudlookup_key(self) -> None:
        body = self._push_body()
        self.assertIn("Keys::CloudLookup", body,
                      "the push must source its value from Home/Protection/CloudLookup")

    def test_only_cloudlookup_field_is_written(self) -> None:
        # Detection-integrity gate: the cloud toggle must touch exactly one
        # EngineConfig field. If a future edit also set, say, enableHeuristics or
        # enableSignatures, turning off cloud lookup would silently disable local
        # detection - exactly what the directive forbids.
        body = self._push_body()
        assigned = set(re.findall(r"cfg\.(\w+)\s*=(?!=)", body))
        self.assertEqual(
            assigned, {"enableCloudLookup"},
            "PushCloudLookupToEngine must write only enableCloudLookup; it "
            "writes: %s" % sorted(assigned))

    def test_live_changes_are_reapplied(self) -> None:
        start = self.src.index("bool ApplyEngineConfigPolicies()")
        end = self.src.index("void ReleaseEngineConfigSubscriptions()", start)
        apply_body = self.src[start:end]
        self.assertIn("RegisterKeyChangeCallback", apply_body,
                      "ApplyEngineConfigPolicies must subscribe to live changes")
        self.assertIn("Keys::CloudLookup", apply_body,
                      "the subscription must be for the CloudLookup key")
        self.assertIn("PushCloudLookupToEngine", apply_body,
                      "the change callback must re-run the same push")

    def test_subscription_is_released(self) -> None:
        start = self.src.index("void ReleaseEngineConfigSubscriptions()")
        end = start + 600
        rel_body = self.src[start:end]
        self.assertIn("UnregisterCallback", rel_body,
                      "the subscription must be unregistered at shutdown so no "
                      "callback runs against a torn-down engine")


if __name__ == "__main__":
    unittest.main(verbosity=2)
