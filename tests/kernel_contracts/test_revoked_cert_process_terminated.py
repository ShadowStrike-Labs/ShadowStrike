#!/usr/bin/env python3
"""Contract: a confirmed-revoked image certificate terminates the running process.

Task 215. The off-hot-path signature worker (SignatureDeterminationLoop) used to
reduce a 16-value verdict to the IsMicrosoftSigned bool and `continue` on anything
non-trust, so a Revoked verdict it discovered produced no response at all. It now
reads the full verdict (TryGetCachedSignatureResult) and, for a process a responder
had WITHHELD action on (a pid carried through the determination queue), routes a
Revoked result to RespondToRevokedImageProcess. That responder re-validates the
pid's CURRENT image before terminating through the guarded BlockProcess, so a
recycled pid cannot cause an innocent process to be killed.

These pin the three properties that make the response safe and non-regressable:
  1. the revoked-certificate source is identification-class (acts in BLOCK_KNOWN);
  2. the trust loop reads the rich verdict and routes Revoked to the responder;
  3. the responder re-checks the live image (PID-recycling safety) before killing,
     and kills through the guarded BlockProcess rather than a bare TerminateProcess.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src/PhantomCore/RealTime/RealTimeProtection.cpp"


def _strip_c_comments(s: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", s, flags=re.DOTALL)


class RevokedCertProcessTerminated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.src = _strip_c_comments(SRC.read_text(encoding="utf-8", errors="surrogateescape"))

    def test_revocation_source_is_identification_class(self):
        # kIdentifyingSources must contain "CertificateRevocation" so the terminate
        # acts in BLOCK_KNOWN. Were it absent it would classify as inference and be
        # gated behind BLOCK_SUSPICIOUS plus the Microsoft-signed withhold - and a
        # revoked binary is by definition not validly signed, so the response would
        # never fire.
        m = re.search(r"kIdentifyingSources\[\]\s*=\s*\{(.*?)\}", self.src, re.DOTALL)
        self.assertIsNotNone(m, "kIdentifyingSources table must exist")
        self.assertIn('"CertificateRevocation"', m.group(1),
            "a CA-revoked whole-chain is a definitive identification; it must be "
            "identification-class so its process termination is not withheld")

    def test_loop_reads_rich_verdict_and_routes_revoked(self):
        # The old discard (if (!trusted) continue;) must now read the full verdict
        # and route Revoked to the responder. Pin the accessor, the branch and the
        # routing call with its carried pid.
        self.assertIn("TryGetCachedSignatureResult", self.src,
            "the trust loop must read the full verdict, not just the IsMicrosoftSigned bool")
        self.assertRegex(self.src, r"SignatureValidationResult::Revoked",
            "the loop must branch on a Revoked verdict")
        self.assertRegex(self.src, r"RespondToRevokedImageProcess\s*\(\s*pid",
            "a Revoked verdict carrying a pid must be routed to the terminate responder")
        self.assertRegex(self.src, r"if\s*\(\s*pid\s*!=\s*0\s*\)",
            "the non-trust arm must act on a carried pid rather than discard every verdict")

    def test_responder_revalidates_image_before_terminating(self):
        # RespondToRevokedImageProcess must confirm the pid STILL runs the revoked
        # image (PID-recycling safety) and then kill through the guarded
        # BlockProcess, not a bare TerminateProcess.
        m = re.search(
            r"void\s+RespondToRevokedImageProcess\s*\([^)]*\)\s*\{(.*?)\n    \}",
            self.src, re.DOTALL)
        self.assertIsNotNone(m, "RespondToRevokedImageProcess must be defined")
        body = m.group(1)
        self.assertIn("QueryFullProcessImageNameW", body,
            "the responder must read the pid's CURRENT image for the recycle check")
        self.assertIn("ToLowerW", body,
            "the current image must be compared to the revoked image (case-folded)")
        # Comments are stripped, so /*terminate=*/ is gone: match the bare call.
        self.assertRegex(
            body,
            r'BlockProcess\s*\(\s*pid\s*,\s*true\s*,\s*"CertificateRevocation"\s*\)',
            "termination must go through the guarded BlockProcess with the revocation source")
        self.assertNotRegex(
            body, r"::TerminateProcess\s*\(",
            "the responder must not call TerminateProcess directly - that bypasses "
            "the self/system, protection-mode and own-install-directory guards")
        # The recycle guard must GATE the kill: the image read precedes the terminate.
        self.assertLess(
            body.index("QueryFullProcessImageNameW"), body.index("BlockProcess"),
            "the image re-validation must happen before the terminate")

    def test_process_creation_path_carries_pid(self):
        # The main population: the pre-execution image scan on process creation
        # must carry req.processId into the determination, so a process the worker
        # later confirms Revoked is terminated rather than only cached for its next
        # launch (the behaviour the directive said to replace). The module-load
        # path deliberately stays pid-less - a revoked DLL must not kill its host.
        self.assertRegex(
            self.src,
            r"QueueSignatureDetermination\s*\(\s*imagePath\s*,\s*std::wstring\(\)\s*,\s*req\.processId\s*\)",
            "the process-creation determination must carry req.processId so a revoked "
            "just-created process is terminated, not merely remembered for next time")


if __name__ == "__main__":
    unittest.main(verbosity=2)
