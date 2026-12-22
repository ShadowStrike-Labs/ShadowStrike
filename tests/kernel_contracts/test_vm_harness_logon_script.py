#!/usr/bin/env python3
"""Contract: a VM run can execute checks inside the guest after the product is active.

Once the product is active, VMware's VIX guest-exec and file-copy channel goes down (task
390), so a check that needs a command inside the guest after the post-install restart (an
administrator's sc pause refused, Defender policy writes, a measured service stop) could only
be run by hand. Set-PhantomGuestLogonScript arms a host-supplied script, over the still-working
pre-reboot channel, as a scheduled task that Task Scheduler starts at the next interactive
logon, the same VIX-independent route as the log dead-drop. These source invariants keep it on
that route and within the VM-testing rules: every step has a deadline, and the guest runs
PowerShell from a file, never from an encoded command line.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PSM1 = ROOT / "tools" / "vm-harness" / "PhantomVm.psm1"
RUNNER = ROOT / "tools" / "vm-harness" / "Invoke-VmTestRun.ps1"


def function_body(text, name):
    """One module function, from 'function <name>' to the next Verb-Noun module function."""
    marker = "function %s" % name
    start = text.index(marker)
    m = re.search(r"\nfunction [A-Za-z]+-[A-Za-z]", text[start + len(marker):])
    end = (start + len(marker) + m.start()) if m else len(text)
    return text[start:end]


class VmHarnessLogonScriptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psm1 = PSM1.read_text(encoding="utf-8")
        cls.runner = RUNNER.read_text(encoding="utf-8")
        cls.arm = function_body(cls.psm1, "Set-PhantomGuestLogonScript")

    def test_the_script_starts_at_logon_through_task_scheduler(self):
        self.assertIn("New-ScheduledTaskTrigger -AtLogOn", self.arm)
        self.assertIn("Register-ScheduledTask -TaskName 'SsVmLogonChecks'", self.arm)
        self.assertRegex(self.arm, r"New-ScheduledTaskPrincipal -UserId '\$userEsc' -LogonType Interactive -RunLevel Highest")

    def test_the_guest_runs_powershell_from_a_file(self):
        action = next((l for l in self.arm.splitlines() if "New-ScheduledTaskAction" in l), "")
        self.assertIn("-File ' + `$p", action)
        self.assertNotIn("EncodedCommand", action,
                         "the sensor scores encoded PowerShell, the pattern that takes the channel down")

    def test_the_task_has_a_deadline_in_the_guest(self):
        self.assertRegex(self.arm, r"-ExecutionTimeLimit \(New-TimeSpan -Minutes \$TimeLimitMin\)")
        self.assertRegex(self.arm, r"\[ValidateRange\(1, 120\)\]\[int\]\$TimeLimitMin")

    def test_the_arming_itself_is_bounded_and_survives_a_failure(self):
        self.assertRegex(self.arm, r"Invoke-PhantomGuestScript -Script \$s -TimeoutSec \$TimeoutSec -AllowFailure")

    def test_the_module_exports_it(self):
        # The module lists its exports; a function left off the list is not visible to
        # Invoke-VmTestRun, which then stops with "not recognized" after the install.
        exports = re.search(r"Export-ModuleMember -Function ([^\n]+(?:\n\s+[^\n]+)*)", self.psm1)
        self.assertIsNotNone(exports, "PhantomVm.psm1 no longer lists its exports")
        names = re.findall(r"[A-Za-z]+-[A-Za-z]+", exports.group(1))
        self.assertIn("Set-PhantomGuestLogonScript", names)
        for called in re.findall(r"\b(Set-PhantomGuest[A-Za-z]+|Restart-PhantomGuest)\b", self.runner):
            self.assertIn(called, names, called + " is called by Invoke-VmTestRun but not exported")

    def test_the_runner_arms_it_before_the_restart_and_only_for_interactive_runs(self):
        arm = self.runner.find("Set-PhantomGuestLogonScript -ScriptPath $LogonScript")
        restart = self.runner.find("Restart-PhantomGuest -TimeoutSec 900")
        self.assertGreater(arm, 0, "Invoke-VmTestRun never arms the logon script")
        self.assertLess(arm, restart, "the logon script must be armed over the pre-reboot channel")
        guard = self.runner.find("if ($LogonScript -and -not $InteractiveLogin) { throw")
        self.assertGreater(guard, 0, "-LogonScript without -InteractiveLogin must be refused")
        self.assertLess(guard, self.runner.find("Initialize-PhantomVm"),
                        "the refusal must come before any VM step")


if __name__ == "__main__":
    unittest.main()
