#!/usr/bin/env python3
"""Guard: FileLockManager has no kernel channel (task 363).

FileLockManager sent a private request - an 8-byte {command, dataLength} header,
command 0x201 "ForceCloseHandle" - with FilterSendMessage. The driver's message
callback validates SHADOWSTRIKE_MESSAGE_HEADER first and has no force-close
handler, so the request was refused every time and the kernel unlock step could
never succeed. Reaching it also cost a probe connect and a persistent connection
to the sensor port, one of its eight connection slots, held for nothing.

The kernel integration was removed whole: the request types, the probe and the
connection, the KernelDriver unlock method, allowKernelUnlock, the kernelUnlocks
counter, the four kernel APIs and the lock-event callback, which nothing ever
raised. This fails if any of it returns. The user-mode unlock methods that do work
(Restart Manager, handle close, process termination, delete on reboot) are
asserted present so the guard cannot pass over an emptied file.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FLM = ROOT / "src/PhantomCore/Core/FileSystem"
CPP = FLM / "FileLockManager.cpp"
HPP = FLM / "FileLockManager.hpp"

REMOVED = (
    "FilterSendMessage", "FilterPortGate", "FilterConnectCommunicationPort",
    "ShadowStrikePort", "KernelProtocol", "ForceCloseRequest", "KernelDriver",
    "allowKernelUnlock", "kernelUnlocks", "KernelUnlockFile", "TryKernelUnlock",
    "IsKernelDriverAvailable", "ConnectKernelDriver", "DisconnectKernelDriver",
    "CheckKernelDriver", "m_kernelPort", "LockEventCallback", "FltLib",
)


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


def code(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class FileLockManagerHasNoKernelChannel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpp = code(CPP)
        cls.hpp = code(HPP)

    def test_the_kernel_integration_stays_removed(self):
        for token in REMOVED:
            for name, text in (("cpp", self.cpp), ("hpp", self.hpp)):
                self.assertNotIn(
                    token, text,
                    f"{token} is back in FileLockManager.{name}. The driver has no handler "
                    f"for a FileLockManager request; route any future kernel unlock through "
                    f"the framed FilterConnection transport with a real driver handler")

    def test_the_working_unlock_methods_remain(self):
        enum = re.search(r"enum class UnlockMethod\s*:\s*uint8_t\s*\{(.*?)\};", self.hpp, re.S)
        self.assertIsNotNone(enum, "UnlockMethod enum not found")
        for method in ("HandleClose", "ProcessTerminate", "RestartManager", "DeleteOnReboot"):
            self.assertRegex(enum.group(1), rf"\b{method}\b", f"UnlockMethod lost {method}")
        for helper in ("TryRestartManager(", "TryHandleClose(", "TryProcessTerminate(",
                       "ScheduleDeleteOnRebootInternal("):
            self.assertIn(helper, self.cpp, f"FileLockManager lost {helper}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
