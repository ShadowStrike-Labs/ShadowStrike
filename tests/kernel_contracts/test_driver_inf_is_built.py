#!/usr/bin/env python3
"""Guard: every driver INF in the source tree is built, and installs its own driver (task 445).

PhantomSensor/ShadowStrikeELAM.inf declared ShadowStrikeELAM.sys a boot-start driver with
ErrorControl 3, critical: Windows does not finish booting without it. No project listed
the INF or built that driver, so nothing stamped, signed or packaged it, and installing
it would have made the boot depend on a file that does not exist. An early-launch
anti-malware driver needs Microsoft's ELAM signature, given only to members of the
Microsoft Virus Initiative; the INF is gone until that driver is built for real.

Every .inf in the source trees must be an <Inf> item of a .vcxproj, and each driver file
it installs (ServiceBinary, [SourceDisksFiles]) must be the output of that project.
"""
import re
import shutil
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TREES = ("PhantomSensor", "src", "packaging", "tools")
# Build output and tool folders that can sit inside the trees, and trees that are not ours.
SKIP_DIRS = {"x64", "ARM64", "Debug", "Release", "obj", ".vs", "__pycache__"}
NOT_SOURCE = {"build", "vendor", "node_modules", ".git"}


def strip_inf_comments(text):
    return "\n".join(line.split(";", 1)[0] for line in text.splitlines())


def source_infs(root):
    found = []
    for tree in TREES:
        base = root / tree
        if base.is_dir():
            found += [p for p in base.rglob("*.inf")
                      if not SKIP_DIRS.intersection(p.relative_to(root).parts)]
    return sorted(found)


def projects(root):
    """{INF path: name of the driver its project builds} for every <Inf Include> item."""
    built = {}
    for project in list(root.glob("*.vcxproj")) + list(root.glob("*/*.vcxproj")):
        if NOT_SOURCE.intersection(project.relative_to(root).parts):
            continue
        text = project.read_text(encoding="utf-8", errors="replace")
        name = re.search(r"<TargetName>\s*([^<$]+?)\s*</TargetName>", text)
        target = (name.group(1) if name else project.stem) + ".sys"
        for item in re.findall(r'<Inf\s+Include="([^"]+)"', text):
            built[(project.parent / item.replace("\\", "/")).resolve()] = target.lower()
    return built


def installed_drivers(inf_text):
    """Lower-case names of the .sys files an INF registers or copies."""
    text = strip_inf_comments(inf_text)
    names = {m.group(1).replace("\\", "/").rsplit("/", 1)[-1].lower()
             for m in re.finditer(r"(?im)^\s*ServiceBinary\s*=\s*(\S+)", text)}
    for section in re.finditer(r"(?ims)^\s*\[SourceDisksFiles[^\]]*\]\s*$(.*?)(?=^\s*\[|\Z)", text):
        names |= {m.group(1).lower()
                  for m in re.finditer(r"(?im)^\s*([^\s=]+\.sys)\s*=", section.group(1))}
    return names


def problems(root):
    built = projects(root)
    found = []
    for inf in source_infs(root):
        rel = inf.relative_to(root).as_posix()
        target = built.get(inf.resolve())
        if target is None:
            found.append(f"{rel}: no project builds it")
            continue
        foreign = sorted(installed_drivers(inf.read_text(encoding="utf-8", errors="replace")) - {target})
        if foreign:
            found.append(f"{rel}: installs {', '.join(foreign)}, its project builds {target}")
    return found


class TheCheckerReadsProjects(unittest.TestCase):
    """The rules on a tree written for the purpose, so a checker that sees nothing fails."""

    PROJECT = ('<Project><ItemGroup><Inf Include="Good.inf" /></ItemGroup>'
               '<ItemGroup><ClCompile Include="Good.c" /></ItemGroup></Project>')
    GOOD = "[SourceDisksFiles]\nGood.sys = 1\n[Good.Service]\nServiceBinary = %12%\\Good.sys ; ok\n"

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="inf_contract_"))
        (self.root / "PhantomSensor").mkdir()
        (self.root / "PhantomSensor" / "Good.vcxproj").write_text(self.PROJECT, encoding="utf-8")
        (self.root / "PhantomSensor" / "Good.inf").write_text(self.GOOD, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_a_built_inf_that_installs_its_driver_passes(self):
        self.assertEqual([], problems(self.root))

    def test_an_inf_no_project_builds_is_caught(self):
        (self.root / "PhantomSensor" / "Orphan.inf").write_text(
            "[Orphan.Service]\nStartType = 0\nErrorControl = 3\nServiceBinary = %13%\\Orphan.sys\n",
            encoding="utf-8")
        self.assertEqual(["PhantomSensor/Orphan.inf: no project builds it"], problems(self.root))

    def test_an_inf_that_installs_another_driver_is_caught(self):
        (self.root / "PhantomSensor" / "Good.inf").write_text(
            self.GOOD + "[SourceDisksFiles.amd64]\nOther.sys = 1,,\n", encoding="utf-8")
        self.assertEqual(["PhantomSensor/Good.inf: installs other.sys, its project builds good.sys"],
                         problems(self.root))


class EveryDriverInfIsBuilt(unittest.TestCase):
    def test_the_checker_sees_the_sensor_driver(self):
        inf = ROOT / "PhantomSensor" / "PhantomSensor.inf"
        self.assertIn(inf, source_infs(ROOT))
        self.assertEqual("phantomsensor.sys", projects(ROOT).get(inf.resolve()))
        self.assertEqual({"phantomsensor.sys"}, installed_drivers(inf.read_text(encoding="utf-8")))

    def test_every_inf_is_built_and_installs_its_own_driver(self):
        self.assertEqual([], problems(ROOT), "an INF installs a driver that nothing builds")


if __name__ == "__main__":
    unittest.main()
