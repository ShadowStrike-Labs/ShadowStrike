"""Host-safe contract: the wire-contract dead kernel-block sends are removed, and
the REAL user-mode enforcement is preserved (tasks 158 / 361, fix option A).

Many user-mode modules sent the kernel a "block this PID" request as a local
struct whose first field was an invented message type (0x30, 0x31, 0x90, ...)
with NO SHADOWSTRIKE_MESSAGE_HEADER. SendToKernel transmits the buffer unchanged,
and the driver's ShadowStrikeValidateInputBuffer refuses any frame that does not
begin with a valid header - so every one of these sends was dead: silently
refused, yet logged as "kernel block requested". The kernel also has no
on-demand process-block handler at all; malicious code is blocked at scan/create
time (verdicts) and running processes are terminated in USER MODE via
Core::Process::ProcessKiller::TerminateTree.

The fix (option A) removes each dead send and guarantees the real user-mode
termination runs, so detection is never weakened - only the false kernel-block
claim and the dead code go. This test pins, per cleaned module, that (a) the
invented-type dead send is gone and (b) the module's real enforcement remains.
It grows as each module is cleaned; a regression that reintroduces a headerless
0x30-style send, or drops the ProcessKiller enforcement, fails here.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# The invented dead-send fingerprints. A bare struct whose first field is set to
# a hardcoded hex message type and shipped straight to SendToKernel. These values
# are >= FilterMessageType_Max (or collide with a kernel->user notify) and never
# carried a SHADOWSTRIKE_MESSAGE_HEADER.
DEAD_SEND_PATTERNS = (
    "messageType = 0x30",
    "msgType; uint32_t pid; } blockReq{0x30",
    "blockReq{0x30",
    "= 0x31;",
    "= 0x35;",
    "= 0x36;",
    "= 0x90;",
    "0x00AD0001",
    "0x00BB0001",
    "0x00BB0002",
)


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8", errors="ignore")


class WireContractDeadSendsContract(unittest.TestCase):
    # Modules cleaned so far. Each entry: the source file, and a token proving the
    # module's REAL user-mode enforcement is still present (so the dead-send
    # removal did not also remove the actual block).
    CLEANED = {
        "src/PhantomCore/RansomwareProtection/RansomwareDetector.cpp":
            "Core::Process::ProcessKiller::TerminateTree",
    }

    # The six script scanners (tasks 158/361): each convicted a malicious script
    # and asked the kernel to "block the PID" through a headerless wire struct the
    # driver refused (0x30/0x31/0x35/0x36/0x90 or a flat ProcessNotify buffer), so a
    # fileless payload was DETECTED but never STOPPED. Each now routes its conviction
    # through the one confidence-gated response policy (RespondToScriptThreat), which
    # terminates the offending process tree in user mode for a blockable target and
    # reports-only for System/self or a critical/PPL target.
    SCRIPT_SCANNERS = (
        "src/PhantomCore/Scripts/PowerShellScanner.cpp",
        "src/PhantomCore/Scripts/JavaScriptScanner.cpp",
        "src/PhantomCore/Scripts/VBScriptScanner.cpp",
        "src/PhantomCore/Scripts/PythonScriptScanner.cpp",
        "src/PhantomCore/Scripts/MacroDetector.cpp",
        "src/PhantomCore/Scripts/AMSIIntegration.cpp",
    )

    # The ransomware cluster (tasks 158/361). RansomwareDetector was first (CLEANED
    # above). WannaCry kept its real Utils::ProcessUtils::TerminateProcess enforcement
    # and dropped five redundant/dead kernel-block sends. The seven recovery/detection
    # satellites carried an uncalled dead block method (plus a couple of inline dead
    # sends); none send to the kernel directly - they feed the central detector,
    # terminate locally, or are purely protective.
    RANSOMWARE_NO_KERNEL_SEND = (
        "src/PhantomCore/RansomwareProtection/WannaCryDetector.cpp",
        "src/PhantomCore/RansomwareProtection/BackupProtector.cpp",
        "src/PhantomCore/RansomwareProtection/FileBackupManager.cpp",
        "src/PhantomCore/RansomwareProtection/HoneyPotManager.cpp",
        "src/PhantomCore/RansomwareProtection/LockyDetector.cpp",
        "src/PhantomCore/RansomwareProtection/RansomwareDecryptor.cpp",
        "src/PhantomCore/RansomwareProtection/ShadowCopyProtector.cpp",
        "src/PhantomCore/RansomwareProtection/VolumeSnapshotService.cpp",
    )

    # The self-protection cluster (tasks 158/361). AntiDebug now terminates a
    # debugger/tamperer attached to the service in user mode (ProcessKiller);
    # CertificateValidator and ProcessProtection dropped their dead block sends.
    # None of the three sends a headerless process-block to the kernel any more.
    SELF_PROTECTION_NO_BLOCK = (
        "src/PhantomCore/SelfProtection/AntiDebug.cpp",
        "src/PhantomCore/SelfProtection/CertificateValidator.cpp",
        "src/PhantomCore/SelfProtection/ProcessProtection.cpp",
    )

    def test_cleaned_modules_have_no_invented_dead_send(self) -> None:
        for rel in self.CLEANED:
            src = _read(rel)
            for pat in DEAD_SEND_PATTERNS:
                self.assertNotIn(
                    pat, src,
                    "%s still contains an invented headerless kernel send (%r); the "
                    "driver refuses it and it is logged as a block that never "
                    "happens (task 158/361)" % (rel, pat))

    def test_cleaned_modules_keep_real_enforcement(self) -> None:
        for rel, enforcement in self.CLEANED.items():
            src = _read(rel)
            self.assertIn(
                enforcement, src,
                "%s no longer calls %s - removing the dead kernel send must NOT "
                "remove the real user-mode enforcement (detection integrity)"
                % (rel, enforcement))

    def test_script_scanners_have_no_direct_kernel_block(self) -> None:
        # No script scanner sends to the kernel directly any more, and the dead
        # block-request helpers are gone. Enforcement is the user-mode response
        # policy, not a wire send the driver refuses.
        for rel in self.SCRIPT_SCANNERS:
            src = _read(rel)
            for banned in ("SendToKernel",
                           "RequestKernelProcessBlock",
                           "notifyKernelBlock"):
                self.assertNotIn(
                    banned, src,
                    "%s still references %s - a script conviction must enforce "
                    "through RespondToScriptThreat, not a kernel send the driver "
                    "refuses (task 158/361)" % (rel, banned))

    def test_script_scanners_route_through_response_policy(self) -> None:
        # Each scanner's conviction path calls the one confidence-gated policy.
        for rel in self.SCRIPT_SCANNERS:
            src = _read(rel)
            self.assertIn(
                "RespondToScriptThreat", src,
                "%s no longer routes its conviction through the response policy "
                "(detection integrity: detected must mean enforced)" % rel)

    def test_ransomware_modules_have_no_kernel_block_send(self) -> None:
        # None of the ransomware detectors/satellites send a process-block to the
        # kernel any more. The "(" on RequestKernelProcessBlock keeps this check off
        # the explanatory comments that mention the former helper by name.
        for rel in self.RANSOMWARE_NO_KERNEL_SEND:
            src = _read(rel)
            self.assertNotIn(
                "SendToKernel", src,
                "%s still calls SendToKernel - the dead kernel-block wire send must "
                "be gone (task 158/361)" % rel)
            self.assertNotIn(
                "RequestKernelProcessBlock(", src,
                "%s still defines or calls RequestKernelProcessBlock - the dead block "
                "method must be gone (task 158/361)" % rel)

    def test_wannacry_keeps_real_termination(self) -> None:
        # WannaCry's enforcement is the user-mode TerminateProcess at each detection
        # site; removing the redundant dead sends must not remove it.
        src = _read("src/PhantomCore/RansomwareProtection/WannaCryDetector.cpp")
        self.assertIn(
            "Utils::ProcessUtils::TerminateProcess", src,
            "WannaCryDetector must keep its real user-mode termination "
            "(detection integrity)")

    def test_selfprotection_has_no_dead_block_send(self) -> None:
        # AntiDebug, CertificateValidator and ProcessProtection each dropped the dead
        # RequestKernelProcessBlock. The "(" keeps this off the explanatory comments
        # that name the former helper. Module-specific invented message types are
        # pinned gone too. ProcessProtection keeps its legitimate RegisterProtected
        # send, so SendToKernel is not banned wholesale here.
        for rel in self.SELF_PROTECTION_NO_BLOCK:
            self.assertNotIn(
                "RequestKernelProcessBlock(", _read(rel),
                "%s still defines or calls RequestKernelProcessBlock (task 158/361)" % rel)
        self.assertNotIn(
            "kMsgTypeAntiDebugBlock",
            _read("src/PhantomCore/SelfProtection/AntiDebug.cpp"),
            "AntiDebug still builds its invented 0x00AD0001 block frame")
        self.assertNotIn(
            "CERT_BLOCK_REQUEST",
            _read("src/PhantomCore/SelfProtection/CertificateValidator.cpp"),
            "CertificateValidator still builds its invented 0x0010 block frame")
        self.assertNotIn(
            "0x00BB0002",
            _read("src/PhantomCore/SelfProtection/ProcessProtection.cpp"),
            "ProcessProtection still builds its invented 0x00BB0002 block frame")

    def test_antidebug_terminates_the_attacker(self) -> None:
        # A debugger attached to the service is terminated in user mode now, not sent
        # to a kernel block the driver refused.
        src = _read("src/PhantomCore/SelfProtection/AntiDebug.cpp")
        self.assertIn(
            "Core::Process::ProcessKiller::TerminateTree", src,
            "AntiDebug must enforce via user-mode termination (detection integrity)")

    def test_certvalidator_makes_no_false_refusal_claim(self) -> None:
        # The dead send is gone, so the logs/alerts must not claim a refusal that
        # never happened; they describe a detection.
        src = _read("src/PhantomCore/SelfProtection/CertificateValidator.cpp")
        for banned in ("Refusing image load", "Refusing process creation",
                       "ImageLoad REFUSED", "ProcessCreate REFUSED"):
            self.assertNotIn(
                banned, src,
                "CertificateValidator still claims a refusal it does not perform: %r "
                "(task 158/361)" % banned)

    def test_ransomwaredetector_block_method_is_gone(self) -> None:
        # RansomwareDetector::RequestKernelProcessBlock was uncalled dead code
        # wrapping a 0x30 send. It was removed from both the .cpp and the header.
        cpp = _read("src/PhantomCore/RansomwareProtection/RansomwareDetector.cpp")
        hpp = _read("src/PhantomCore/RansomwareProtection/RansomwareDetector.hpp")
        self.assertNotIn("RequestKernelProcessBlock", cpp,
                         "the dead RequestKernelProcessBlock definition must be gone")
        self.assertNotIn("RequestKernelProcessBlock", hpp,
                         "the dead RequestKernelProcessBlock declaration must be gone")

    def test_response_pipeline_still_terminates(self) -> None:
        # The confirmed-ransomware response must still terminate the process tree.
        cpp = _read("src/PhantomCore/RansomwareProtection/RansomwareDetector.cpp")
        self.assertIn("ProcessKiller::TerminateTree(pid)", cpp,
                      "ExecuteResponsePipeline must still terminate the ransomware "
                      "process tree - that is the real block")


if __name__ == "__main__":
    unittest.main(verbosity=2)
