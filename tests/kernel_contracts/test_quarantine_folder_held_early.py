#!/usr/bin/env python3
"""Guard: QuarantineFile holds the original's folder before anything names it by path (task 417).

The original's own handle exists only from STAGE 4. Before it, the size check, the metadata,
the hash and STAGE 3 - which finds the processes holding the file through Restart Manager
and FileLockManager, by path, and may terminate them - all named the file by path. A junction
swapped in before STAGE 3 made those steps report, and terminate, the holders of another
file. The folder is now opened and held, without delete sharing and only where its name
says, right after the path is validated, and kept to the end of QuarantineFile.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/Core/Engine/QuarantineManager.cpp"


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


def function_body(code: str, signature: str) -> str:
    start = code.find(signature)
    if start < 0:
        return ""
    brace = code.find("{", start)
    depth = 0
    for i in range(brace, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return code[brace:i + 1]
    return ""


PATH_STEPS = ("fs::exists(request.filePath", "GetFileSizeSafe(request.filePath", "CollectMetadata(",
              "CalculateHashes(", "GetLockingProcessesImpl(", "GetLockInfo(", "TerminateLockingProcessesImpl(")


class TheFolderIsHeldBeforeAnyStepByPath(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.body = function_body(
            code, "QuarantineResult QuarantineManager::QuarantineFile(const QuarantineRequest& request)")
        match = re.search(r"OpenRestoreFolder\(name->parent_path\(\)\.wstring\(\),\s*pathFolder\)", cls.body)
        cls.pin = match.start() if match else -1

    def test_the_folder_is_opened_after_the_path_is_validated(self):
        self.assertGreater(self.pin, 0, "QuarantineFile does not hold the original's folder")
        self.assertLess(self.body.find("IsValidQuarantinePath(request.filePath)"), self.pin)

    def test_every_step_by_path_comes_after_it(self):
        for step in PATH_STEPS:
            at = self.body.find(step)
            self.assertGreater(at, 0, step + " not found; update this guard")
            self.assertLess(self.pin, at, step + " runs before the folder is held")

    def test_the_folder_stays_held_to_the_end(self):
        self.assertNotRegex(self.body, r"pathFolder\s*(\.reset|=[^=]|\.release)",
                            "the folder is let go before QuarantineFile ends")
        self.assertNotIn("std::move(pathFolder)", self.body)

    def test_a_folder_that_leads_elsewhere_is_refused(self):
        branch = self.body[self.pin:self.pin + 600]
        self.assertIn("ERROR_REPARSE_POINT_ENCOUNTERED", branch)
        self.assertIn("return refuseLinkedPath();", branch)


if __name__ == "__main__":
    unittest.main()
