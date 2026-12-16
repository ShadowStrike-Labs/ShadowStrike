#!/usr/bin/env python3
"""Guard: the VM harness waits on evidence, with a deadline, not on fixed sleeps (task 401).

Measured on runs 1.0.144-20261215-102806 (685 s) and -121723 (717 s): after the
post-install power-cycle the harness spent about 290 s before accepting the guest,
because each liveness pass sat in a 60 s guest-exec probe the driver now blocks by
design (task 390), so the VMware-Tools grace was only evaluated about once a minute;
it then slept a fixed 180 s although the guest collector had already finished. And
the collector stopped two passes after it first saw the service log, so a run's log
covered only its first ~90 s.

What is pinned:
  - Restart-PhantomGuest takes a VIX-independent liveness file, checks it before
    probing, and probes guest-exec for 20 s per pass, keeping the Tools grace as the
    fallback and the overall deadline;
  - the interactive settle ends on the collector's final "done" line and is capped;
  - the collector observes for ObserveSec after first seeing the service log, and a
    repetition after "done" exits without rewriting anything.
The collector's behaviour is exercised on the host by tools/vm-harness/
Test-DeadDropCollector.ps1 (Windows PowerShell 5.1, scratch folders, no VM).
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PSM1 = ROOT / "tools/vm-harness/PhantomVm.psm1"
RUN = ROOT / "tools/vm-harness/Invoke-VmTestRun.ps1"


def strip_ps_comments(source: str) -> str:
    """Remove <# #> blocks and whole-line # comments (enough for these assertions)."""
    source = re.sub(r"<#.*?#>", " ", source, flags=re.S)
    return "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("#"))


def function_body(source: str, name: str) -> str:
    start = source.index(f"function {name} {{")
    depth = 0
    for i in range(source.index("{", start), len(source)):
        if source[i] == "{":
            depth += 1
        elif source[i] == "}":
            depth -= 1
            if depth == 0:
                return source[start:i + 1]
    raise AssertionError(f"unbalanced function {name}")


class VmHarnessWaits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.psm1 = strip_ps_comments(PSM1.read_text(encoding="utf-8-sig"))
        cls.runner = strip_ps_comments(RUN.read_text(encoding="utf-8-sig"))

    def test_restart_checks_the_heartbeat_before_probing(self):
        body = function_body(self.psm1, "Restart-PhantomGuest")
        self.assertIn("[string]$LivenessFile", body)
        loop = body[body.index("Start-PhantomVm"):]
        self.assertLess(loop.index("$LivenessFile"), loop.index("Wait-PhantomVmGuest"),
                        "the heartbeat must be checked before the guest-exec probe")
        self.assertRegex(loop, r"LastWriteTimeUtc\s*\n?.*\n?\s*if \(\$beat -gt \$cycleStartUtc\)",
                         "only a heartbeat written after this power-cycle counts")
        self.assertIn("Wait-PhantomVmGuest -TimeoutSec 20", loop)
        self.assertNotIn("Wait-PhantomVmGuest -TimeoutSec 60", loop)
        self.assertIn("TotalSeconds -ge 150", loop, "the VMware-Tools grace fallback is gone")
        self.assertIn("while ([DateTime]::UtcNow -lt $deadline)", loop, "the overall deadline is gone")

    def test_the_interactive_settle_waits_for_the_collector_with_a_cap(self):
        self.assertNotIn("Start-Sleep -Seconds 180", self.runner,
                         "the fixed 180 s settle is back")
        self.assertIn("Restart-PhantomGuest -TimeoutSec 900 -LivenessFile $ddStatusFile", self.runner)
        self.assertRegex(self.runner, r"\$settleCapSec\s*=\s*75 \+ 180 \+ \$ObserveSec")
        settle = self.runner[self.runner.index("$settleDeadline = "):]
        settle = settle[:settle.index("Interactive settle ended")]
        self.assertIn("while ([DateTime]::UtcNow -lt $settleDeadline)", settle)
        self.assertIn("-SimpleMatch ' done pass='", settle)

    def test_the_collector_observes_then_finishes_once(self):
        builder = function_body(self.psm1, "Get-PhantomDeadDropCollector")
        self.assertIn("$observe = @@OBSERVE@@", builder)
        self.assertIn("((Get-Date) - $svcSeenAt).TotalSeconds -ge $observe) { break }", builder)
        self.assertNotIn("$extra -ge 2", builder, "the two-pass early stop is back")
        guard = builder.index("-SimpleMatch ' done pass=' -Quiet)) { exit 0 }")
        self.assertLess(guard, builder.index(" started pid="),
                        "a repetition after done must exit before writing anything")
        self.assertIn("-ExecutionTimeLimit (New-TimeSpan -Minutes $($deadlineMin + 1))",
                      function_body(self.psm1, "Set-PhantomGuestLogDeadDrop"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
