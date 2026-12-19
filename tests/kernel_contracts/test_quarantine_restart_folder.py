#!/usr/bin/env python3
"""Guard: an original in use is deleted at restart under a name no user can redirect (task 417).

QuarantineFile asked Windows to delete an original it could not delete now (a running
image, a loaded DLL) with MoveFileExW(path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT). Session
Manager resolves that name at boot as SYSTEM, so a user who replaced a folder on it with a
junction before restarting had a file of the same name deleted wherever the junction led.
The original is now moved, through the quarantine's own handle, into a restart folder
inside the vault, and that name is scheduled; its own path is scheduled only on a volume
that cannot hold links. Whatever the restart folder still holds is swept at the next start.

The behaviour is pinned by the RunningImageTest, QuarantineOriginalRemovalTest and
QuarantineRestartFolderTest gtests; these checks pin the wiring those tests do not run.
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


def body_at(code: str, start: int) -> str:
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


def function_body(code: str, pattern: str) -> str:
    match = re.search(pattern, code)
    return body_at(code, match.start() if match else -1)


class InUseOriginalsAreScheduledUnderTheVault(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.code = strip_comments(CPP.read_text(encoding="utf-8", errors="surrogateescape"))
        cls.quarantine = function_body(
            cls.code, r"QuarantineResult QuarantineManager::QuarantineFile\(const QuarantineRequest& request\)")
        cls.removal = function_body(cls.code, r"OriginalRemoval RemoveQuarantinedOriginal\(")
        cls.move = function_body(cls.code, r"DWORD MoveIntoRestartFolder\(")
        cls.links = function_body(cls.code, r"bool VolumeHoldsLinks\(HANDLE file\)")
        cls.folder = function_body(cls.code, r"std::wstring RestartFolder\(\) const")
        cls.init = function_body(cls.code, r"bool Initialize\(\s*std::shared_ptr<ThreadPool> threadPool,")

    def test_functions_found(self):
        for name, body in (("QuarantineFile", self.quarantine), ("RemoveQuarantinedOriginal", self.removal),
                           ("MoveIntoRestartFolder", self.move), ("VolumeHoldsLinks", self.links),
                           ("Impl::RestartFolder", self.folder), ("Impl::Initialize", self.init)):
            self.assertTrue(body, name + " not found")

    def test_quarantine_hands_the_vaults_restart_folder_to_the_removal(self):
        call = re.search(r"RemoveQuarantinedOriginal\(([^;]*)\);", self.quarantine)
        self.assertIsNotNone(call, "QuarantineFile no longer removes the original through the helper")
        self.assertIn("m_impl->RestartFolder()", call.group(1),
                      "the removal is not given the vault's restart folder")
        self.assertIn("m_config.vaultPath", self.folder, "the restart folder is not inside the vault")

    def test_the_path_itself_is_scheduled_only_without_links(self):
        self.assertEqual(1, self.removal.count("scheduleAtRestart(path)"),
                         "the original's own path is scheduled in more than one place")
        check = self.removal.find("VolumeHoldsLinks(")
        refuse = self.removal.find("return OriginalRemoval::NotRemoved;", check)
        schedule = self.removal.find("scheduleAtRestart(path)")
        self.assertGreater(check, 0, "the volume is not asked whether it holds links")
        self.assertTrue(check < refuse < schedule,
                        "a path on a volume that holds links reaches the restart schedule")

    def test_an_unknown_volume_counts_as_holding_links(self):
        self.assertRegex(self.links, r"GetVolumeInformationByHandleW\([^;]*\)\)\s*\{\s*return true;",
                         "a volume that cannot be queried is treated as one without links")
        self.assertIn("FILE_SUPPORTS_REPARSE_POINTS", self.links)

    def test_the_move_is_made_into_a_verified_folder_and_replaces_nothing(self):
        verify = self.move.find("OpenRestoreFolder(restartFolder, folder)")
        rename = self.move.find("SetFileInformationByHandle(file, FileRenameInfo")
        self.assertGreater(verify, 0, "the restart folder is not verified before the move")
        self.assertGreater(rename, verify, "the move happens before the folder is verified")
        self.assertIn("ReplaceIfExists = FALSE", self.move)

    def test_the_service_sweeps_the_restart_folder_when_it_starts(self):
        self.assertIn("SweepRestartFolder(", self.init,
                      "what the restart folder still holds is never deleted")


if __name__ == "__main__":
    unittest.main()
