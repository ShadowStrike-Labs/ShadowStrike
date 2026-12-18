#!/usr/bin/env python3
"""Guard: the service pipe admits only the product's own UI and tray (task 406).

The pipe DACL admits every interactive and authenticated user, and the session token
AuthHandshake checks lives in a file every process of the session user can read, so
any program the user ran could restore and allow quarantined content, pause protection
or rewrite settings. The owner chose to admit only the genuine, signed product clients.
A client is now identified before its first byte is read: its image must be named as
one of the product's pipe clients, lie in the directory the service runs from, and be
signed with the key that signed the service.

The decision is pinned by IpcClientIdentityDecide and its inputs by
IpcClientIdentityReadSigner / IpcClientIdentityVerify; these checks pin the wiring and
the parts a unit test cannot reach.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COMMUNICATOR = ROOT / "src/PhantomCore/Service/ServiceCommunicator.cpp"
IDENTITY_CPP = ROOT / "src/PhantomCore/Service/IpcClientIdentity.cpp"
IDENTITY_HPP = ROOT / "src/PhantomCore/Service/IpcClientIdentity.hpp"
PRODUCT = ROOT / "src/PhantomCore/SelfProtection/ProductExecutables.hpp"
LIB_PROJECT = ROOT / "PhantomCoreLib.vcxproj"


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


def read(path: Path) -> str:
    return strip_comments(path.read_text(encoding="utf-8", errors="surrogateescape"))


class ThePipeIdentifiesItsClients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.communicator = read(COMMUNICATOR)
        cls.identity = read(IDENTITY_CPP)
        cls.header = read(IDENTITY_HPP)
        cls.handle_client = function_body(
            cls.communicator, "void ServiceCommunicatorImpl::HandleClient(std::shared_ptr<ClientContext> client)")
        cls.admit = function_body(
            cls.communicator, "bool ServiceCommunicatorImpl::AdmitClient(const ClientContext& client)")

    def test_functions_found(self):
        self.assertTrue(self.handle_client, "HandleClient not found")
        self.assertTrue(self.admit, "AdmitClient not found")

    def test_a_client_is_identified_before_anything_is_read(self):
        gate = re.search(r"if\s*\(\s*!AdmitClient\s*\(\s*\*client\s*\)\s*\)\s*\{([^}]*)\}", self.handle_client)
        self.assertIsNotNone(gate, "HandleClient no longer refuses an unidentified client")
        self.assertIn("ForgetClient(client->clientId);", gate.group(1))
        self.assertIn("return;", gate.group(1))
        self.assertLess(gate.start(), self.handle_client.find("ReadFile("),
                        "the client's messages are read before it is identified")

    def test_admission_identifies_the_connected_process(self):
        self.assertIn("GetNamedPipeClientProcessId(client.pipeHandle.handle", self.admit)
        self.assertIn("IpcClientIdentity::Verify(processId)", self.admit)
        self.assertRegex(self.admit, r"if\s*\(\s*IpcClientIdentity::Admits\s*\(\s*identity\.verdict\s*\)\s*\)",
                         "a verdict other than Admits() can let a client in")
        refused = self.admit[self.admit.find("m_stats.authFailures++"):]
        self.assertTrue(refused, "a refused client is no longer counted")
        self.assertIn("return false;", refused)

    def test_refusals_cannot_flood_the_log(self):
        self.assertIn("kRefusalLogIntervalMs", self.admit,
                      "a refused process connecting in a loop logs one warning per attempt")
        self.assertIn("compare_exchange_strong", self.admit)

    def test_only_the_ui_and_tray_are_clients_and_both_are_installed(self):
        names = re.findall(r'L"([^"]+\.exe)"', self.header[self.header.find("kClientNames"):])
        self.assertEqual(["ShadowStrikePhantomUI.exe", "ShadowStrikePhantomTray.exe"], names[:2])
        product = read(PRODUCT)
        installed = re.findall(r'L"([^"\\]+\.exe)"', product[product.find("kNames"):product.find("};")])
        for name in names[:2]:
            self.assertIn(name, installed, name + " is a pipe client the installer does not ship")

    def test_the_decision_requires_name_location_and_the_service_key(self):
        decide = function_body(self.identity, "Verdict Decide(std::wstring_view imagePath,")
        self.assertTrue(decide, "Decide not found")
        self.assertIn("IsClientName(fileName)", decide)
        self.assertIn("Product::IsInsideDirectory(imagePath, installDirectory)", decide)
        self.assertRegex(decide, r"client\.state\s*==\s*Signer::State::Signed\s*&&\s*client\.key\s*==\s*service\.key",
                         "a client is trusted without the service's signing key")
        trusted = [m.start() for m in re.finditer(r"return\s+Verdict::Trusted\s*;", decide)]
        self.assertEqual(1, len(trusted), "more than one path returns Trusted")
        unsigned = decide.find("case Signer::State::Unsigned:")
        self.assertGreater(unsigned, 0)
        self.assertIn("return Verdict::TrustedUnsignedBuild;", decide[unsigned:unsigned + 120],
                      "only an unsigned SERVICE image may fall back to name and location")

    def test_the_signer_is_read_from_the_file_alone(self):
        reader = function_body(self.identity, "Signer ReadSigner(const std::wstring& path)")
        self.assertTrue(reader, "ReadSigner not found")
        self.assertIn("WTD_REVOKE_NONE", reader)
        self.assertIn("WTD_CACHE_ONLY_URL_RETRIEVAL", reader,
                      "reading who signed an image may fetch from the network")
        self.assertIn("TRUSTERROR_STEP_FINAL_OBJPROV", reader,
                      "a signer key is accepted without the image digest having verified")
        self.assertIn("TRUSTERROR_STEP_FINAL_SIGPROV", reader)
        self.assertIn("IsVerdictOnTheCertificate(status)", reader)
        self.assertIn("TRUST_E_BAD_DIGEST", reader)
        self.assertIn("WTD_STATEACTION_CLOSE", reader, "the WinVerifyTrust state leaks")
        verdicts = function_body(self.identity, "constexpr bool IsVerdictOnTheCertificate(LONG status)")
        self.assertTrue(verdicts)
        for not_a_certificate_verdict in ("TRUST_E_NOSIGNATURE", "TRUST_E_BAD_DIGEST",
                                          "TRUST_E_SUBJECT_FORM_UNKNOWN", "CRYPT_E_FILE_ERROR",
                                          "TRUST_E_EXPLICIT_DISTRUST"):
            self.assertNotIn(not_a_certificate_verdict, verdicts)

    def test_a_non_client_costs_no_signature_check(self):
        verify = function_body(self.identity, "Identity Verify(DWORD processId)")
        self.assertTrue(verify)
        gate = verify.find("if (!IsClientImage(identity.imagePath, installDirectory))")
        self.assertGreater(gate, 0)
        self.assertLess(gate, verify.find("ServiceSigner()"),
                        "every connecting process triggers signature verification")

    def test_the_module_is_built(self):
        self.assertIn(r'<ClCompile Include="src\PhantomCore\Service\IpcClientIdentity.cpp" />',
                      LIB_PROJECT.read_text(encoding="utf-8", errors="surrogateescape"))


if __name__ == "__main__":
    unittest.main()
