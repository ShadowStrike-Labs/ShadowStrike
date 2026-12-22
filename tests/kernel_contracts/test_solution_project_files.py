#!/usr/bin/env python3
"""Guard: the solution and the Coverity build name only project files that exist (task 343).

ShadowStrike.vcxproj was a googletest runner that compiled 695 sources itself instead of
linking PhantomCoreLib.lib. 607 of them are built by PhantomCoreLib, PhantomTests or a
product project, with other settings (it set no CharacterSet, so no UNICODE), and the
project no longer built. Nothing shipped or linked its output. Task 343 retired it.

A retired project leaves its name behind, and nothing that runs regularly reads it: the
host gate and the deploy script build project files directly, never the solution, and
MSBuild's ValidateSolutionConfiguration exits 0 on a copy of this solution whose project
files are all absent. The Coverity step runs msbuild as a native command, whose failure
does not stop the PowerShell script it runs in. So these tests read the solution and the
workflow: every project they name exists, every configuration mapping and dependency
names a project the solution declares, and the retired project stays retired.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOLUTION = ROOT / "ShadowStrike.sln"
COVERITY = ROOT / ".github" / "workflows" / "coverity-scan.yml"

# A solution folder ("Installer") is a Project entry whose path is only its name.
SOLUTION_FOLDER_TYPE = "2150E333-8FDC-42A3-9474-1A3956D46DE8"
RETIRED_FILES = ("ShadowStrike.vcxproj", "ShadowStrike.vcxproj.filters")
RETIRED_GUID = "7E511BF5-F27B-BF5E-7FE3-AF087A6A05F1"

GUID = r"\{([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}"
PROJECT_LINE = re.compile(
    r'^Project\("' + GUID + r'"\)\s*=\s*"([^"]*)",\s*"([^"]*)",\s*"' + GUID + r'"', re.M)
# The project argument of every msbuild call, inline or on the continuation line.
COVERITY_PROJECT = re.compile(
    r"\bmsbuild[ \t]*`?[ \t]*\r?\n?[ \t]*((?:[\w.-]+\\)*[\w.-]+\.vcxproj)\b")


def solution():
    """(text, [(type, name, path, guid)]) with GUIDs upper-cased."""
    text = SOLUTION.read_text(encoding="utf-8-sig")
    entries = [(t.upper(), name, path, guid.upper())
               for t, name, path, guid in PROJECT_LINE.findall(text)]
    return text, entries


def section_guids(text, opener):
    """Every GUID inside the sections opened by `opener`, up to their End...Section."""
    bodies = re.findall(
        r"^[ \t]*" + re.escape(opener) + r"[^\n]*\n(.*?)^[ \t]*End(?:Global|Project)Section",
        text, re.M | re.S)
    return [g.upper() for body in bodies for g in re.findall(GUID, body)]


class SolutionNamesOnlyExistingProjects(unittest.TestCase):
    def test_every_project_the_solution_names_exists(self):
        _, entries = solution()
        projects = [(name, path) for kind, name, path, _ in entries
                    if kind != SOLUTION_FOLDER_TYPE]
        self.assertGreaterEqual(
            len(projects), 10, f"parsed {len(projects)} project entries; the parse is broken")
        missing = [f"{name} -> {path}" for name, path in projects
                   if not (ROOT / path.replace("\\", "/")).is_file()]
        self.assertEqual(
            [], missing,
            "the solution names a project file that does not exist: Visual Studio shows it "
            "unavailable and a solution build fails on it with MSB3202")

    def test_every_mapping_and_dependency_names_a_declared_project(self):
        text, entries = solution()
        declared = {guid for _, _, _, guid in entries}
        mapped = section_guids(text, "GlobalSection(ProjectConfigurationPlatforms)")
        self.assertGreaterEqual(
            len(mapped), 40, f"parsed {len(mapped)} configuration mappings; the parse is broken")
        nested = section_guids(text, "GlobalSection(NestedProjects)")
        depends = section_guids(text, "ProjectSection(ProjectDependencies)")
        self.assertGreaterEqual(
            len(depends), 2, "parsed no project dependencies; the parse is broken")
        orphans = sorted(set(mapped + nested + depends) - declared)
        self.assertEqual(
            [], orphans,
            "a configuration mapping, nesting or dependency names a project the solution "
            "does not declare: what is left of a project removed from the list only")

    def test_the_retired_aggregate_project_stays_retired(self):
        text, entries = solution()
        present = [name for name in RETIRED_FILES if (ROOT / name).exists()]
        named = [path for _, _, path, guid in entries
                 if guid == RETIRED_GUID or path.replace("\\", "/").rsplit("/", 1)[-1].lower()
                 == RETIRED_FILES[0].lower()]
        guid_left = RETIRED_GUID in text.upper()
        self.assertEqual(
            ([], [], False), (present, named, guid_left),
            "ShadowStrike.vcxproj recompiled sources PhantomCoreLib builds, with other "
            "settings, until it no longer built (task 343). A new test or tool project links "
            "PhantomCoreLib.lib, as PhantomTests does.")


class CoverityBuildsOnlyExistingProjects(unittest.TestCase):
    def test_every_project_the_coverity_build_names_exists(self):
        text = COVERITY.read_text(encoding="utf-8-sig")
        named = COVERITY_PROJECT.findall(text)
        calls = len(re.findall(r"\bcov-build\b[^\n]*\bmsbuild\b", text))
        self.assertGreaterEqual(len(named), 7, f"found {len(named)} projects; the parse is broken")
        self.assertEqual(
            calls, len(named),
            f"{calls} msbuild calls but {len(named)} project arguments read: a call this test "
            "cannot read would go unchecked")
        missing = [rel for rel in named if not (ROOT / rel.replace("\\", "/")).is_file()]
        self.assertEqual(
            [], missing,
            "the Coverity build names a project file that does not exist: msbuild stops "
            "at MSB1009 and the script goes on to the next phase without that project")


if __name__ == "__main__":
    unittest.main()
