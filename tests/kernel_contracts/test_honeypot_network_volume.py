#!/usr/bin/env python3
"""Contract: no ransomware decoy is placed on a network volume (task 244).

The owner decided for Home on 2026-12-19 that decoys never go on storage another machine
serves: a share belongs to a file server or to other users, who never agreed to tripwire
files, and every endpoint using it would plant its own. The volume decides, not the location
type, so the rule binds every path a decoy can take - a known folder redirected to a share,
an explicitly configured path, a mapped drive.

HoneypotManager_Tests pins what IsOnNetworkVolume answers. What a gtest cannot reach without
a real share is the wiring, pinned here:
  - DeployHoneypot asks before it builds a file name or touches the path, and returns no
    decoy, without counting a deployment failure, when the answer is network;
  - DeployToLocation asks for each folder before fs::exists touches it, and skips the folder;
  - every caller passes the production query, QueryDriveTypeOfRoot, which is GetDriveTypeW;
  - IsOnNetworkVolume decides from the text and the injected drive-type query alone. It opens,
    probes and enumerates nothing, so an offline share cannot stall a deployment cycle, and
    the query it is given is the only one it consults, so the gtest's stand-in is meaningful.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CPP = ROOT / "src/PhantomCore/RansomwareProtection/HoneyPotManager.cpp"
HPP = ROOT / "src/PhantomCore/RansomwareProtection/HoneypotManager.hpp"

DEPLOY_HONEYPOT = "std::optional<std::string> HoneypotManagerImpl::DeployHoneypot("
DEPLOY_TO_LOCATION = "bool HoneypotManagerImpl::DeployToLocation("
DECISION = "bool IsOnNetworkVolume(std::wstring_view path, DriveTypeQuery driveTypeOfRoot) noexcept"
QUERY = "unsigned QueryDriveTypeOfRoot(const wchar_t* rootPath) noexcept"


def _skip_literal(src: str, i: int) -> int:
    """Index just past the string or character literal that starts at src[i]."""
    quote = src[i]
    j = i + 1
    while j < len(src) and src[j] != quote:
        j += 2 if src[j] == "\\" else 1
    return j + 1


def strip_comments(src: str) -> str:
    """Remove // and /* */ comments; string and character literals are kept intact."""
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        elif src[i] in "\"'":
            j = _skip_literal(src, i)
            out.append(src[i:j])
            i = j
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def braced_block(code: str, start: int) -> str:
    """The text from the first '{' at or after start to its matching '}', literals skipped."""
    i = code.index("{", start)
    depth, begin = 0, i
    while i < len(code):
        c = code[i]
        if c in "\"'":
            i = _skip_literal(code, i)
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return code[begin:i + 1]
        i += 1
    raise AssertionError("unbalanced braces")


def call_arguments(code: str, open_paren: int) -> str:
    """The argument text of the call whose '(' is at open_paren, literals skipped."""
    i, depth = open_paren, 0
    while i < len(code):
        c = code[i]
        if c in "\"'":
            i = _skip_literal(code, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return code[open_paren + 1:i]
        i += 1
    raise AssertionError("unbalanced parentheses")


class HoneypotNetworkVolumeContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = strip_comments(CPP.read_text(encoding="utf-8", errors="replace"))

    def definition(self, signature: str) -> str:
        self.assertEqual(1, self.cpp.count(signature), "expected one definition of " + signature)
        return braced_block(self.cpp, self.cpp.index(signature))

    def test_deploy_honeypot_asks_first_and_places_nothing_on_a_network_volume(self):
        body = self.definition(DEPLOY_HONEYPOT)
        check = "if (IsOnNetworkVolume(directory, &QueryDriveTypeOfRoot)) {"
        self.assertIn(check, body,
                      "DeployHoneypot no longer asks whether the folder is on a network volume, so "
                      "any caller can plant a decoy on a share")
        at = body.index(check)
        for later in ("GenerateHoneypotFilename(", "fs::exists(", "CreateHoneypotFile("):
            self.assertIn(later, body)
            self.assertLess(at, body.index(later),
                            later + " runs before the network-volume check, so a share is touched "
                            "or written before the decoy is refused")
        branch = braced_block(body, at)
        self.assertIn("return std::nullopt;", branch,
                      "a decoy on a network volume is reported and then placed anyway")
        self.assertNotIn("m_cycleDeployFailures", branch,
                         "a refusal by decision is counted as a deployment failure")

    def test_deploy_to_location_skips_a_network_folder_before_touching_it(self):
        body = self.definition(DEPLOY_TO_LOCATION)
        loop_at = body.index("for (const auto& basePath : basePaths)")
        loop = braced_block(body, loop_at)
        check = "if (IsOnNetworkVolume(basePath, &QueryDriveTypeOfRoot)) {"
        self.assertIn(check, loop,
                      "DeployToLocation no longer screens each folder, so a redirected known folder "
                      "is probed on the share and seeded through DeployHoneypot one refusal at a time")
        self.assertIn("fs::exists(basePath", loop)
        self.assertLess(loop.index(check), loop.index("fs::exists(basePath"),
                        "fs::exists touches the folder before it is known to be local; an offline "
                        "share stalls the deployment cycle")
        self.assertIn("continue;", braced_block(loop, loop.index(check)),
                      "a network folder is reported but still seeded")

    def test_every_caller_passes_the_production_query(self):
        definition_at = self.cpp.index(DECISION)
        callers = []
        for m in re.finditer(r"\bIsOnNetworkVolume\(", self.cpp):
            if m.start() == definition_at + len("bool "):
                continue
            callers.append(call_arguments(self.cpp, m.end() - 1).strip())
        self.assertGreaterEqual(len(callers), 2, "a placement path stopped asking: %r" % callers)
        for args in callers:
            self.assertTrue(args.endswith(", &QueryDriveTypeOfRoot"),
                            "a placement path decides with a stand-in drive-type query: " + args)

    def test_the_production_query_is_get_drive_type(self):
        self.assertIn("::GetDriveTypeW(rootPath)", self.definition(QUERY),
                      "QueryDriveTypeOfRoot no longer asks Windows for the drive type, so a mapped "
                      "network drive is no longer recognised")

    def test_the_decision_touches_nothing_but_the_query_it_is_given(self):
        body = self.definition(DECISION)
        for api in ("CreateFile", "GetFileAttributes", "FindFirstFile", "fs::", "std::filesystem",
                    "GetVolumePathName", "GetVolumeInformation", "QueryDosDevice", "PathIsNetworkPath",
                    "WNetGetConnection", "WNetOpenEnum", "WNetEnumResource", "NetShareEnum",
                    "GetLogicalDrives", "GetDriveType"):
            self.assertNotIn(api, body,
                             "IsOnNetworkVolume now calls %s: deciding by probing the path touches a "
                             "share that may be offline, and asking anything but the injected query "
                             "makes the gtest's stand-in meaningless" % api)
        self.assertIn("driveTypeOfRoot(", body, "the injected drive-type query is never consulted")

    def test_the_header_declares_the_rule_next_to_the_query(self):
        header = strip_comments(HPP.read_text(encoding="utf-8", errors="replace"))
        self.assertIn("using DriveTypeQuery = unsigned (*)(const wchar_t* rootPath);", header)
        self.assertIn("bool IsOnNetworkVolume(std::wstring_view path,", header)
        self.assertIn("unsigned QueryDriveTypeOfRoot(const wchar_t* rootPath) noexcept;", header)


if __name__ == "__main__":
    unittest.main()
