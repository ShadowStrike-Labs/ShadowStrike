#!/usr/bin/env python3
"""Guard: the Quarantine page says why a restore did not happen (task 402).

QuarantineAction answered every failed restore with "Quarantine operation failed",
dropping the RestoreResult that said why, and the Quarantine page did not handle
requestError at all: the row stayed and nothing was shown, whether the file was in
use until a restart, its folder was gone, or another file stood in its place.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DISPATCHER = ROOT / "src/PhantomCore/Service/HomeIpcDispatcher.cpp"
QML = ROOT / "src/Products/Community/PhantomHome/UI/Client/qml/Pages/QuarantineSubroute.qml"
MODEL = ROOT / "src/Products/Community/PhantomHome/UI/Client/ViewModels/QuarantineModel.cpp"


def strip_comments(source: str) -> str:
    """Remove // and /* */ comments, leaving string and char literals intact."""
    out = []
    i = 0
    n = len(source)
    quote = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
        elif ch == "/" and nxt == "/":
            end = source.find("\n", i)
            i = n if end == -1 else end
        elif ch == "/" and nxt == "*":
            end = source.find("*/", i + 2)
            i = n if end == -1 else end + 2
            out.append(" ")
        else:
            if ch in ('"', "'"):
                quote = ch
            out.append(ch)
            i += 1
    return "".join(out)


def read(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class QuarantinePageReportsFailures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dispatcher = read(DISPATCHER)
        start = cls.dispatcher.find('if (*action == "restore")')
        end = cls.dispatcher.find('svc.RegisterV2Handler(CommandType::QuarantineAction', start)
        cls.handler = cls.dispatcher[start:end] if start >= 0 and end > start else ""
        cls.qml = read(QML)
        cls.model = read(MODEL)

    def test_handler_found(self):
        self.assertTrue(self.handler, "the QuarantineAction restore branch was not found")

    def test_the_response_carries_the_restore_result(self):
        self.assertRegex(self.handler, r"const\s+RestoreResult\s+restored\s*=\s*qm\.RestoreFile\(",
                         "the RestoreResult is discarded again")
        self.assertRegex(
            self.handler,
            r"restoreFailure\.emplace\(\s*ScanDetections::QuarantineOutcomeCode\(restored\.status\)\s*,"
            r"\s*WideToNarrow\(restored\.message\)\s*\)",
            "the failure is no longer reported with its wire code and message")
        first = self.handler.find("if (restoreFailure)")
        generic = self.handler.find('"Quarantine operation failed"')
        self.assertGreater(first, 0, "the response no longer uses the restore's own reason")
        self.assertLess(first, generic,
                        "the generic message still wins over the reason the restore gave")

    def test_the_page_shows_request_errors(self):
        handler = re.search(r"function\s+onRequestError\s*\(\s*code\s*,\s*message\s*\)\s*\{([^}]*)\}",
                            self.qml)
        self.assertIsNotNone(handler, "the Quarantine page ignores requestError again")
        self.assertIn("root.lastError", handler.group(1))
        banner = re.search(r"id:\s*errorBanner(.*?)\n        \}", self.qml, re.S)
        self.assertIsNotNone(banner, "the error banner is gone")
        self.assertRegex(banner.group(1), r"visible:\s*root\.lastError\.length\s*>\s*0")
        self.assertRegex(banner.group(1), r"text:\s*root\.lastError")
        self.assertRegex(self.qml, r"height:\s*parent\.height\s*-\s*topBar\.implicitHeight\s*-\s*errorBanner\.height",
                         "the list does not make room for the banner")

    def test_a_restore_that_could_not_be_allowed_is_reported(self):
        self.assertIn('QLatin1String("allowed")', self.model,
                      "the model no longer reads whether the restored file stays restored")
        self.assertIn('QStringLiteral("restored_not_allowed")', self.model)


if __name__ == "__main__":
    unittest.main()
