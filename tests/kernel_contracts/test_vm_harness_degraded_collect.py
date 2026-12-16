#!/usr/bin/env python3
"""Contract: the VM harness survives the post-install VIX channel wedge and still
collects evidence (task 390 / harness).

After the product installs and the guest reboots, VMware's VIX guest-exec and
file-copy channel can go fully down: the sensor scores the SYSTEM-spawned encoded
PowerShell that guest-exec uses, and the whole VGAuth/VIX channel stops answering
(copy-to-guest returns exit -1). Two source invariants must hold so a run still
produces a screenshot and the service log instead of a FATAL:

  1. Invoke-PhantomGuestScript must honor -AllowFailure for EVERY guest op it
     performs, including the copy-IN of its helper script. It used to Assert-Vmrun
     (throw) on the copy-in regardless of -AllowFailure, which aborted the run at
     the postBoot/collect steps before the InteractiveLogin screenshot was reached.

  2. A VIX-INDEPENDENT log dead-drop must be armed BEFORE the reboot: a scheduled
     task that robocopies the logs to the HGFS shared folder, which the host reads
     with no guest-exec. It must use robocopy (a signed Microsoft binary), NOT a
     PowerShell / encoded-command action the sensor would score and block - that
     would recreate the very failure it works around.

These are source invariants so the fix cannot silently regress.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PSM1 = ROOT / "tools" / "vm-harness" / "PhantomVm.psm1"
RUNNER = ROOT / "tools" / "vm-harness" / "Invoke-VmTestRun.ps1"


def function_body(text, name):
    """The text of one PowerShell function, from its 'function <name>' to the next
    top-level module function. Module functions are all Verb-Noun (hyphenated); a helper
    like 'function Note(...)' embedded in a here-string is not, so it is not a boundary."""
    marker = "function %s" % name
    start = text.index(marker)
    m = re.search(r"\nfunction [A-Za-z]+-[A-Za-z]", text[start + len(marker):])
    end = (start + len(marker) + m.start()) if m else len(text)
    return text[start:end]


class VmHarnessDegradedCollectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psm1 = PSM1.read_text(encoding="utf-8")
        cls.runner = RUNNER.read_text(encoding="utf-8")
        cls.guest_script = function_body(cls.psm1, "Invoke-PhantomGuestScript")
        cls.deaddrop = function_body(cls.psm1, "Set-PhantomGuestLogDeadDrop")
        # The collector script the task runs is built by its own function (task 401).
        cls.collector = function_body(cls.psm1, "Get-PhantomDeadDropCollector")

    # --- non-vacuity: the guard sees what it protects -------------------------
    def test_files_and_functions_present(self):
        self.assertTrue(PSM1.exists(), "PhantomVm.psm1 missing")
        self.assertTrue(RUNNER.exists(), "Invoke-VmTestRun.ps1 missing")
        self.assertIn("function Invoke-PhantomGuestScript", self.psm1)
        self.assertIn("function Set-PhantomGuestLogDeadDrop", self.psm1)
        self.assertRegex(
            self.psm1, r"Export-ModuleMember[\s\S]*Set-PhantomGuestLogDeadDrop",
            "Set-PhantomGuestLogDeadDrop is defined but not exported")

    # --- fix 1: -AllowFailure covers the copy-in ------------------------------
    def test_copy_in_does_not_throw_past_allowfailure(self):
        # The old bug: Assert-Vmrun on the copy-in threw regardless of -AllowFailure.
        self.assertNotRegex(
            self.guest_script,
            r"Assert-Vmrun\s*\(\s*Invoke-Vmrun\s+-Command\s+CopyFileFromHostToGuest",
            "copy-in still Assert-Vmruns (throws past -AllowFailure) - this is the FATAL")

    def test_copy_in_returns_failure_under_allowfailure(self):
        # The copy-in failure path must check $AllowFailure and return the standard
        # failure shape, mirroring the runProgramInGuest path below it.
        self.assertIn("copy script to guest failed", self.guest_script)
        self.assertRegex(
            self.guest_script,
            r"if\s*\(\s*\$copyIn\.ExitCode\s*-ne\s*0\s*\)[\s\S]{0,400}?"
            r"if\s*\(\s*\$AllowFailure\s*\)\s*\{\s*return",
            "copy-in failure must return a result under -AllowFailure, not abort")

    # --- fix 2: a VIX-independent dead-drop -----------------------------------
    def test_deaddrop_task_runs_file_collector_not_encoded(self):
        self.assertIn("Register-ScheduledTask", self.deaddrop)
        # The task action must run a dropped collector with -File, never -EncodedCommand
        # (the pattern the sensor scores). Check the code, not the doc comment that names it.
        code = re.sub(r"<#.*?#>", "", self.deaddrop, flags=re.S)
        self.assertNotIn("-EncodedCommand", code)
        self.assertRegex(code, r"-File ")

    def test_deaddrop_arms_the_collector_checked_below(self):
        # The collector assertions read Get-PhantomDeadDropCollector; they only protect the
        # dead-drop if that is the script Set-PhantomGuestLogDeadDrop writes into the guest.
        code = re.sub(r"<#.*?#>", "", self.deaddrop, flags=re.S)
        self.assertRegex(code, r"\$collector\s*=\s*Get-PhantomDeadDropCollector\b")
        self.assertRegex(code, r"GetBytes\(\$collector\)")

    def test_deaddrop_reads_open_logs_with_shared_write(self):
        # The live service log is held open for write by the running service; the collector
        # must read it with FileShare ReadWrite or it gets a sharing violation and skips it
        # (which is what plain robocopy did - only the closed driver logs came through).
        self.assertRegex(self.collector, r"FileShare\]::ReadWrite")

    def test_deaddrop_captures_a_screenshot(self):
        # captureScreen dies with the wedged channel, so the collector screenshots the
        # desktop itself and drops the png for the host to pick up.
        self.assertRegex(self.collector, r"CopyFromScreen")

    def test_deaddrop_targets_hgfs_share(self):
        self.assertRegex(
            self.deaddrop, r"vmware-host|Shared Folders",
            "the dead-drop must write to the HGFS shared folder (survives the VIX wedge)")

    def test_runner_arms_deaddrop_before_restart(self):
        idx_arm = self.runner.find("Set-PhantomGuestLogDeadDrop")
        idx_restart = self.runner.find("Restart-PhantomGuest")
        self.assertNotEqual(idx_arm, -1, "runner never arms the dead-drop")
        self.assertNotEqual(idx_restart, -1, "runner never restarts the guest")
        self.assertLess(
            idx_arm, idx_restart,
            "dead-drop must be armed BEFORE the reboot, while the VIX channel still works")

    def test_runner_reads_deaddrop_fallback(self):
        self.assertIn("deaddrop", self.runner.lower())
        self.assertRegex(
            self.runner, r"logSource",
            "the interactive step must record whether the log came from VIX or the dead-drop")


if __name__ == "__main__":
    unittest.main()
