// ============================================================================
// IpcClientIdentity_Tests.cpp
//
// The service pipe admits only the product's own UI and tray: a client image
// named as one, in the directory the service runs from, signed with the key
// that signed the service. Holding the session token used to be enough, and
// every process of the session user can read it (task 406).
//
// Decide is pure and covers every branch on literal facts. ReadSigner and
// Verify run against real files and processes: an embedded-signed Windows
// image (ci.dll, which the kernel loads at boot), a copy of it with one byte
// changed, this unsigned test binary, and renamed copies of waitfor.exe
// running inside and outside the directory this binary was started from -
// which is the "install directory" of the test process, exactly as it is for
// the service.
// ============================================================================
#include "pch.h"
#include <gtest/gtest.h>
#include <Windows.h>

#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "../../../src/PhantomCore/Service/IpcClientIdentity.hpp"
#include "../../../src/PhantomCore/SelfProtection/ProductExecutables.hpp"

namespace ShadowStrike::Service::IpcClientIdentity::Test {

namespace {

constexpr std::wstring_view kInstall = L"C:\\Program Files\\ShadowStrike\\";

[[nodiscard]] Signer SignedWith(uint8_t marker) {
    Signer signer{};
    signer.state = Signer::State::Signed;
    signer.key.fill(marker);
    return signer;
}

[[nodiscard]] Signer InState(Signer::State state) {
    Signer signer{};
    signer.state = state;
    return signer;
}

[[nodiscard]] std::filesystem::path SystemFile(const wchar_t* name) {
    wchar_t system[MAX_PATH]{};
    const UINT length = ::GetSystemDirectoryW(system, MAX_PATH);
    return std::filesystem::path(std::wstring(system, length)) / name;
}

[[nodiscard]] std::filesystem::path ThisExecutable() {
    std::wstring buffer(32768, L'\0');
    const DWORD length = ::GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    buffer.resize(length);
    return std::filesystem::path(buffer);
}

// A renamed copy of waitfor.exe, running. It waits for a signal that never comes,
// so the process stays alive until the destructor ends it.
class RunningCopy {
public:
    RunningCopy(const std::filesystem::path& directory, const std::wstring& fileName) : m_dir(directory) {
        std::filesystem::create_directories(m_dir);
        m_image = m_dir / fileName;
        std::error_code ec;
        std::filesystem::copy_file(SystemFile(L"waitfor.exe"), m_image,
                                   std::filesystem::copy_options::overwrite_existing, ec);
        if (ec) {
            return;
        }
        std::wstring commandLine = L"\"" + m_image.wstring() + L"\" /t 120 ShadowStrikeIpcIdentityTest" +
                                   std::to_wstring(::GetCurrentProcessId());
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        if (::CreateProcessW(m_image.c_str(), commandLine.data(), nullptr, nullptr, FALSE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &si, &m_pi)) {
            ::CloseHandle(m_pi.hThread);
            m_pi.hThread = nullptr;
        }
    }
    ~RunningCopy() {
        if (m_pi.hProcess) {
            ::TerminateProcess(m_pi.hProcess, 0);
            ::WaitForSingleObject(m_pi.hProcess, 5000);
            ::CloseHandle(m_pi.hProcess);
        }
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }
    RunningCopy(const RunningCopy&) = delete;
    RunningCopy& operator=(const RunningCopy&) = delete;

    [[nodiscard]] bool Running() const { return m_pi.hProcess != nullptr; }
    [[nodiscard]] DWORD Pid() const { return m_pi.dwProcessId; }
    [[nodiscard]] const std::filesystem::path& Image() const { return m_image; }

private:
    std::filesystem::path m_dir;
    std::filesystem::path m_image;
    PROCESS_INFORMATION m_pi{};
};

// A copy of a file in its own temporary directory, removed afterwards.
class TempCopy {
public:
    explicit TempCopy(const std::filesystem::path& source) {
        m_dir = std::filesystem::temp_directory_path() /
                (L"ss_ipcid_" + std::to_wstring(::GetCurrentProcessId()) + L"_" +
                 std::to_wstring(::GetTickCount64()));
        std::filesystem::create_directories(m_dir);
        m_path = m_dir / source.filename();
        std::filesystem::copy_file(source, m_path, std::filesystem::copy_options::overwrite_existing, m_ec);
    }
    ~TempCopy() {
        std::error_code ec;
        std::filesystem::remove_all(m_dir, ec);
    }
    TempCopy(const TempCopy&) = delete;
    TempCopy& operator=(const TempCopy&) = delete;

    [[nodiscard]] bool Made() const { return !m_ec; }
    [[nodiscard]] const std::filesystem::path& Path() const { return m_path; }

private:
    std::filesystem::path m_dir;
    std::filesystem::path m_path;
    std::error_code m_ec;
};

// Size of the PE certificate table: non-zero when the image carries an embedded signature.
[[nodiscard]] uint32_t EmbeddedSignatureSize(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    std::vector<char> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (bytes.size() < 0x40) {
        return 0;
    }
    uint32_t pe = 0;
    std::memcpy(&pe, bytes.data() + 0x3C, sizeof(pe));
    if (pe + 24 + 2 > bytes.size()) {
        return 0;
    }
    uint16_t magic = 0;
    std::memcpy(&magic, bytes.data() + pe + 24, sizeof(magic));
    const size_t dataDirectories = pe + 24 + (magic == 0x20B ? 112 : 96);
    const size_t securityEntry = dataDirectories + 4 * 8;
    uint32_t size = 0;
    if (securityEntry + 8 > bytes.size()) {
        return 0;
    }
    std::memcpy(&size, bytes.data() + securityEntry + 4, sizeof(size));
    return size;
}

}  // namespace

// ---------------------------------------------------------------------------
// Decide - every branch, no I/O
// ---------------------------------------------------------------------------

TEST(IpcClientIdentityDecide, TheUiAndTraySignedWithTheServiceKeyAreTrusted) {
    const auto key = SignedWith(0x5A);
    EXPECT_EQ(Verdict::Trusted,
              Decide(L"C:\\Program Files\\ShadowStrike\\ShadowStrikePhantomUI.exe", kInstall, key, key));
    EXPECT_EQ(Verdict::Trusted,
              Decide(L"C:\\Program Files\\ShadowStrike\\ShadowStrikePhantomTray.exe", kInstall, key, key));
    EXPECT_EQ(Verdict::Trusted,
              Decide(L"c:\\program files\\shadowstrike\\SHADOWSTRIKEPHANTOMUI.EXE", kInstall, key, key))
        << "Windows file names compare without regard to case";
}

TEST(IpcClientIdentityDecide, AnotherKeyAnUnsignedOrAModifiedClientIsRefused) {
    const auto service = SignedWith(0x5A);
    const std::wstring_view ui = L"C:\\Program Files\\ShadowStrike\\ShadowStrikePhantomUI.exe";
    EXPECT_EQ(Verdict::DifferentSigner, Decide(ui, kInstall, service, SignedWith(0xA5)));
    EXPECT_EQ(Verdict::DifferentSigner, Decide(ui, kInstall, service, InState(Signer::State::Unsigned)));
    EXPECT_EQ(Verdict::DifferentSigner, Decide(ui, kInstall, service, InState(Signer::State::Modified)));
    EXPECT_EQ(Verdict::Undetermined, Decide(ui, kInstall, service, InState(Signer::State::Unknown)))
        << "a client whose signature could not be read now may try again";
}

TEST(IpcClientIdentityDecide, OnlyTheTwoClientNamesQualify) {
    const auto key = SignedWith(0x5A);
    for (const wchar_t* image : {
             L"C:\\Program Files\\ShadowStrike\\ShadowStrikePhantomService.exe",
             L"C:\\Program Files\\ShadowStrike\\ShadowStrikeDriverResume.exe",
             L"C:\\Program Files\\ShadowStrike\\powershell.exe",
             L"C:\\Program Files\\ShadowStrike\\ShadowStrikePhantomUI.exe.bak",
             L"C:\\Program Files\\ShadowStrike\\xShadowStrikePhantomUI.exe"}) {
        EXPECT_EQ(Verdict::NotAClient, Decide(image, kInstall, key, key)) << std::wstring(image);
    }
}

TEST(IpcClientIdentityDecide, AClientNameOutsideTheInstallDirectoryIsRefused) {
    const auto key = SignedWith(0x5A);
    EXPECT_EQ(Verdict::OutsideInstallDirectory,
              Decide(L"C:\\Users\\u\\Downloads\\ShadowStrikePhantomUI.exe", kInstall, key, key));
    EXPECT_EQ(Verdict::OutsideInstallDirectory,
              Decide(L"C:\\Program Files\\ShadowStrike2\\ShadowStrikePhantomUI.exe", kInstall, key, key))
        << "a sibling directory sharing the prefix is not the install directory";
    EXPECT_EQ(Verdict::OutsideInstallDirectory,
              Decide(L"C:\\Program Files\\ShadowStrike\\ShadowStrikePhantomUI.exe", L"", key, key))
        << "an unknown install directory admits nothing";
}

TEST(IpcClientIdentityDecide, AnUnsignedServiceComparesByNameAndLocationOnly) {
    EXPECT_EQ(Verdict::TrustedUnsignedBuild,
              Decide(L"C:\\Program Files\\ShadowStrike\\ShadowStrikePhantomUI.exe", kInstall,
                     InState(Signer::State::Unsigned), InState(Signer::State::Unknown)));
    EXPECT_EQ(Verdict::OutsideInstallDirectory,
              Decide(L"C:\\Temp\\ShadowStrikePhantomUI.exe", kInstall,
                     InState(Signer::State::Unsigned), InState(Signer::State::Unknown)))
        << "a developer build still requires the install directory";
}

TEST(IpcClientIdentityDecide, AServiceSignerThatCannotBeEstablishedAdmitsNobody) {
    const std::wstring_view ui = L"C:\\Program Files\\ShadowStrike\\ShadowStrikePhantomUI.exe";
    const auto client = SignedWith(0x5A);
    EXPECT_EQ(Verdict::Undetermined, Decide(ui, kInstall, InState(Signer::State::Unknown), client));
    EXPECT_EQ(Verdict::Undetermined, Decide(ui, kInstall, InState(Signer::State::Modified), client));
    EXPECT_EQ(Verdict::Undetermined, Decide(L"", kInstall, client, client));
}

TEST(IpcClientIdentityDecide, OnlyTrustedVerdictsAdmit) {
    EXPECT_TRUE(Admits(Verdict::Trusted));
    EXPECT_TRUE(Admits(Verdict::TrustedUnsignedBuild));
    for (const auto refused : {Verdict::NotAClient, Verdict::OutsideInstallDirectory,
                               Verdict::DifferentSigner, Verdict::Undetermined}) {
        EXPECT_FALSE(Admits(refused));
        EXPECT_NE(std::wstring(Describe(refused)), std::wstring(Describe(Verdict::Trusted)));
    }
}

TEST(IpcClientIdentityDecide, EveryClientIsAnInstalledExecutable) {
    for (const auto name : kClientNames) {
        EXPECT_TRUE(Security::ProductExecutables::IsProductName(name))
            << "a pipe client the installer does not ship";
    }
}

// ---------------------------------------------------------------------------
// ReadSigner - real files
// ---------------------------------------------------------------------------

TEST(IpcClientIdentityReadSigner, AnEmbeddedSignatureIsReadAndFollowsTheFileNotThePath) {
    const auto signedImage = SystemFile(L"ci.dll");
    ASSERT_GT(EmbeddedSignatureSize(signedImage), 0u) << "ci.dll carries no embedded signature on this machine";

    const Signer original = ReadSigner(signedImage.wstring());
    ASSERT_EQ(Signer::State::Signed, original.state);
    EXPECT_NE((std::array<uint8_t, 32>{}), original.key);

    TempCopy copy(signedImage);
    ASSERT_TRUE(copy.Made());
    const Signer copied = ReadSigner(copy.Path().wstring());
    EXPECT_EQ(Signer::State::Signed, copied.state);
    EXPECT_EQ(original.key, copied.key) << "the key identifies the signer, wherever the file is";
}

TEST(IpcClientIdentityReadSigner, ABinaryChangedAfterSigningIsModified) {
    const auto signedImage = SystemFile(L"ci.dll");
    TempCopy copy(signedImage);
    ASSERT_TRUE(copy.Made());
    {
        std::fstream file(copy.Path(), std::ios::binary | std::ios::in | std::ios::out);
        file.seekg(0, std::ios::end);
        const auto size = static_cast<std::streamoff>(file.tellg());
        ASSERT_GT(size, 0x10000);
        // The middle of the image: inside the hashed sections, well before the
        // certificate table at the end.
        file.seekg(size / 2);
        char byte = 0;
        file.read(&byte, 1);
        file.seekp(size / 2);
        byte = static_cast<char>(byte ^ 0x5A);
        file.write(&byte, 1);
    }
    EXPECT_EQ(Signer::State::Modified, ReadSigner(copy.Path().wstring()).state);
}

TEST(IpcClientIdentityReadSigner, AnUnsignedImageAndAMissingFileAreTold) {
    ASSERT_EQ(0u, EmbeddedSignatureSize(ThisExecutable())) << "the test binary is expected unsigned";
    EXPECT_EQ(Signer::State::Unsigned, ReadSigner(ThisExecutable().wstring()).state);
    EXPECT_EQ(Signer::State::Unknown,
              ReadSigner((std::filesystem::temp_directory_path() / L"ss_ipcid_absent.exe").wstring()).state);
    EXPECT_EQ(Signer::State::Unknown, ReadSigner(L"").state);
}

TEST(IpcClientIdentityReadSigner, AFileThatCannotBeReadNowIsUnknownNotUnsigned) {
    // Unknown, not Unsigned: an unsigned service image means a developer build, which
    // identifies clients by name and location alone, so a service image that cannot be
    // read for a moment must never be taken for one.
    TempCopy copy(SystemFile(L"waitfor.exe"));
    ASSERT_TRUE(copy.Made());
    ASSERT_EQ(0u, EmbeddedSignatureSize(copy.Path())) << "waitfor.exe is expected to carry no embedded signature";
    ASSERT_EQ(Signer::State::Unsigned, ReadSigner(copy.Path().wstring()).state);

    HANDLE held = ::CreateFileW(copy.Path().c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    ASSERT_NE(INVALID_HANDLE_VALUE, held);
    const Signer whileHeld = ReadSigner(copy.Path().wstring());
    ::CloseHandle(held);

    EXPECT_EQ(Signer::State::Unknown, whileHeld.state);
    EXPECT_EQ(Signer::State::Unsigned, ReadSigner(copy.Path().wstring()).state)
        << "the same file, once it can be read again";
}

// ---------------------------------------------------------------------------
// Verify - real processes
// ---------------------------------------------------------------------------

TEST(IpcClientIdentityVerify, ThisTestProcessIsNotAClient) {
    const Identity self = Verify(::GetCurrentProcessId());
    EXPECT_EQ(Verdict::NotAClient, self.verdict);
    EXPECT_FALSE(self.imagePath.empty());
}

TEST(IpcClientIdentityVerify, AProcessThatCannotBeOpenedIsUndetermined) {
    EXPECT_EQ(Verdict::Undetermined, Verify(0).verdict);
    EXPECT_TRUE(Verify(0).imagePath.empty());
}

TEST(IpcClientIdentityVerify, ARenamedBinaryOutsideTheInstallDirectoryIsRefused) {
    RunningCopy impostor(std::filesystem::temp_directory_path() /
                             (L"ss_ipcid_" + std::to_wstring(::GetCurrentProcessId())),
                         L"ShadowStrikePhantomUI.exe");
    ASSERT_TRUE(impostor.Running());

    EXPECT_EQ(Verdict::OutsideInstallDirectory, Verify(impostor.Pid()).verdict);
}

TEST(IpcClientIdentityVerify, AClientImageInTheInstallDirectoryReachesTheSignerCheck) {
    // This binary is unsigned, so as the "service" it compares by name and location
    // only - the developer-build path. A signed build reaches DifferentSigner here,
    // because waitfor.exe is not signed with the product's key.
    ASSERT_FALSE(Security::ProductExecutables::InstallDirectory().empty());
    RunningCopy client(std::filesystem::path(Security::ProductExecutables::InstallDirectory()) /
                           (L"ss_ipcid_" + std::to_wstring(::GetCurrentProcessId())),
                       L"ShadowStrikePhantomTray.exe");
    ASSERT_TRUE(client.Running());

    const Identity identity = Verify(client.Pid());
    EXPECT_EQ(Verdict::TrustedUnsignedBuild, identity.verdict);
    EXPECT_EQ(std::filesystem::path(identity.imagePath).filename(), client.Image().filename());
}

}  // namespace ShadowStrike::Service::IpcClientIdentity::Test
