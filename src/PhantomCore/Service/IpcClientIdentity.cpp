#include "pch.h"
/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * @file IpcClientIdentity.cpp
 * @see  IpcClientIdentity.hpp for what is checked and why.
 */

#include "IpcClientIdentity.hpp"

#include "../SelfProtection/ProductExecutables.hpp"
#include "../Utils/HashUtils.hpp"
#include "../Utils/Logger.hpp"

#include <wintrust.h>
#include <softpub.h>

#include <algorithm>
#include <mutex>
#include <vector>

#pragma comment(lib, "wintrust.lib")

namespace ShadowStrike::Service::IpcClientIdentity {

namespace {

namespace Product = ::ShadowStrike::Security::ProductExecutables;

// The long form of an existing path. An 8.3 component (PROGRA~1) would otherwise make
// a genuine client's name or directory compare unequal.
[[nodiscard]] std::wstring LongPath(const std::wstring& path) {
    if (path.empty()) {
        return path;
    }
    const DWORD needed = ::GetLongPathNameW(path.c_str(), nullptr, 0);
    if (needed == 0) {
        return path;
    }
    std::wstring out(needed, L'\0');
    const DWORD written = ::GetLongPathNameW(path.c_str(), out.data(), needed);
    if (written == 0 || written >= needed) {
        return path;
    }
    out.resize(written);
    return out;
}

[[nodiscard]] const std::wstring& InstallDirectoryLongForm() {
    static const std::wstring directory = []() -> std::wstring {
        std::wstring longForm = LongPath(Product::InstallDirectory());
        if (!longForm.empty() && longForm.back() != L'\\') {
            longForm.push_back(L'\\');
        }
        return longForm;
    }();
    return directory;
}

[[nodiscard]] std::wstring ServiceImagePath() {
    std::wstring buffer(32768, L'\0');
    const DWORD length = ::GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0 || length >= buffer.size()) {
        return {};
    }
    buffer.resize(length);
    return LongPath(buffer);
}

// Who signed the service's own image. Established once; a failure to establish it is
// not remembered, so the next client tries again.
[[nodiscard]] Signer ServiceSigner() {
    static std::mutex mutex;
    static Signer established{};
    static bool known = false;
    static bool reportedUnknown = false;

    std::lock_guard lock(mutex);
    if (known) {
        return established;
    }
    const Signer read = ReadSigner(ServiceImagePath());
    if (read.state == Signer::State::Unknown) {
        if (!reportedUnknown) {
            reportedUnknown = true;
            SS_LOG_WARN(L"IPC",
                L"Who signed the service's own image could not be established; pipe clients "
                L"are refused until it can be");
        }
        return read;
    }
    established = read;
    known = true;
    if (read.state == Signer::State::Modified) {
        SS_LOG_ERROR(L"IPC",
            L"The service's own image no longer matches its signature; no pipe client can be "
            L"identified and none is admitted");
    }
    return established;
}

// The WinVerifyTrust results that are a verdict on the signer's CERTIFICATE - whether
// this machine trusts it - reached after the signature itself was examined. Anything
// else (a file that cannot be read, a subject the provider does not understand) says
// nothing about who signed the image.
[[nodiscard]] constexpr bool IsVerdictOnTheCertificate(LONG status) noexcept {
    switch (status) {
        case ERROR_SUCCESS:
        case CERT_E_UNTRUSTEDROOT:
        case CERT_E_UNTRUSTEDTESTROOT:
        case CERT_E_UNTRUSTEDCA:
        case CERT_E_CHAINING:
        case CERT_E_EXPIRED:
        case CERT_E_VALIDITYPERIODNESTING:
        case CERT_E_WRONG_USAGE:
        case CERT_E_PURPOSE:
            return true;
        default:
            return false;
    }
}

[[nodiscard]] std::wstring ImagePathOf(DWORD processId) {
    HANDLE process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (process == nullptr) {
        return {};
    }
    std::wstring buffer(32768, L'\0');
    DWORD length = static_cast<DWORD>(buffer.size());
    const BOOL ok = ::QueryFullProcessImageNameW(process, 0, buffer.data(), &length);
    ::CloseHandle(process);
    if (!ok || length == 0 || length >= buffer.size()) {
        return {};
    }
    buffer.resize(length);
    return LongPath(buffer);
}

}  // namespace

const wchar_t* Describe(Verdict verdict) noexcept {
    switch (verdict) {
        case Verdict::Trusted:
            return L"a product client signed with the service's key";
        case Verdict::TrustedUnsignedBuild:
            return L"a product client in the install directory (the service is unsigned)";
        case Verdict::NotAClient:
            return L"not one of the product's pipe clients";
        case Verdict::OutsideInstallDirectory:
            return L"a product client's name outside the install directory";
        case Verdict::DifferentSigner:
            return L"not signed with the key that signed the service";
        case Verdict::Undetermined:
            return L"its identity could not be established";
    }
    return L"unknown verdict";
}

bool IsClientName(std::wstring_view fileName) noexcept {
    for (const auto name : kClientNames) {
        if (Product::detail::OrdinalEqualsIgnoreCase(name, fileName)) {
            return true;
        }
    }
    return false;
}

bool IsClientImage(std::wstring_view imagePath, std::wstring_view installDirectory) noexcept {
    const size_t slash = imagePath.find_last_of(L"\\/");
    const std::wstring_view fileName =
        slash == std::wstring_view::npos ? imagePath : imagePath.substr(slash + 1);
    return IsClientName(fileName) && Product::IsInsideDirectory(imagePath, installDirectory);
}

Verdict Decide(std::wstring_view imagePath, std::wstring_view installDirectory,
               const Signer& service, const Signer& client) noexcept {
    if (imagePath.empty()) {
        return Verdict::Undetermined;
    }
    const size_t slash = imagePath.find_last_of(L"\\/");
    const std::wstring_view fileName =
        slash == std::wstring_view::npos ? imagePath : imagePath.substr(slash + 1);
    if (!IsClientName(fileName)) {
        return Verdict::NotAClient;
    }
    if (!Product::IsInsideDirectory(imagePath, installDirectory)) {
        return Verdict::OutsideInstallDirectory;
    }

    switch (service.state) {
        case Signer::State::Unsigned:
            // A developer build: there is no signer to compare against. A shipped
            // build is always signed, so this never decides for one.
            return Verdict::TrustedUnsignedBuild;
        case Signer::State::Signed:
            if (client.state == Signer::State::Signed && client.key == service.key) {
                return Verdict::Trusted;
            }
            return client.state == Signer::State::Unknown ? Verdict::Undetermined
                                                          : Verdict::DifferentSigner;
        case Signer::State::Modified:
        case Signer::State::Unknown:
            break;
    }
    return Verdict::Undetermined;
}

Signer ReadSigner(const std::wstring& path) {
    Signer signer{};
    if (path.empty()) {
        return signer;
    }

    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();

    WINTRUST_DATA trust{};
    trust.cbStruct = sizeof(trust);
    trust.dwUIChoice = WTD_UI_NONE;
    trust.fdwRevocationChecks = WTD_REVOKE_NONE;
    trust.dwUnionChoice = WTD_CHOICE_FILE;
    trust.pFile = &file;
    trust.dwStateAction = WTD_STATEACTION_VERIFY;
    // Who signed the image is answered from the image. Fetching revocation or issuer
    // data is not needed for that, and a network fetch on this path is what once held
    // scan workers for 180 seconds (DigitalSignatureValidator).
    trust.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL;

    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = ::WinVerifyTrust(nullptr, &action, &trust);
    const DWORD lastError = ::GetLastError();

    if (status == TRUST_E_NOSIGNATURE) {
        // WinVerifyTrust documents TRUST_E_NOSIGNATURE as also covering failures other
        // than an absent signature, told apart by the last error. A file that cannot be
        // opened or read arrives as CRYPT_E_FILE_ERROR instead and stays Unknown
        // (measured: a missing file, one held open with share 0, one denied to the caller).
        if (lastError == static_cast<DWORD>(TRUST_E_NOSIGNATURE) ||
            lastError == static_cast<DWORD>(TRUST_E_SUBJECT_FORM_UNKNOWN) ||
            lastError == static_cast<DWORD>(TRUST_E_PROVIDER_UNKNOWN)) {
            signer.state = Signer::State::Unsigned;
        }
    } else if (status == TRUST_E_BAD_DIGEST) {
        signer.state = Signer::State::Modified;
    } else if (IsVerdictOnTheCertificate(status) && trust.hWVTStateData != nullptr) {
        // ANY VERDICT ON THE CERTIFICATE IS ACCEPTED HERE, an untrusted root included,
        // but only once the image's digest and the signature over it have verified:
        // those are the trust steps that tie the signature to these bytes. Measured on
        // the build host, where the development root is not trusted: the service, UI
        // and tray report CERT_E_UNTRUSTEDROOT with both steps clean and one signer key.
        CRYPT_PROVIDER_DATA* provider = ::WTHelperProvDataFromStateData(trust.hWVTStateData);
        const bool stepsRecorded = provider != nullptr && provider->padwTrustStepErrors != nullptr &&
                                   provider->cdwTrustStepErrors > TRUSTERROR_STEP_FINAL_SIGPROV;
        if (stepsRecorded &&
            provider->padwTrustStepErrors[TRUSTERROR_STEP_FINAL_OBJPROV] == ERROR_SUCCESS &&
            provider->padwTrustStepErrors[TRUSTERROR_STEP_FINAL_SIGPROV] == ERROR_SUCCESS) {
            CRYPT_PROVIDER_SGNR* primary = ::WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0);
            CRYPT_PROVIDER_CERT* leaf = (primary != nullptr && primary->csCertChain > 0)
                ? ::WTHelperGetProvCertFromChain(primary, 0)
                : nullptr;
            if (leaf != nullptr && leaf->pCert != nullptr && leaf->pCert->pCertInfo != nullptr) {
                const CRYPT_BIT_BLOB& publicKey = leaf->pCert->pCertInfo->SubjectPublicKeyInfo.PublicKey;
                std::vector<uint8_t> digest;
                if (publicKey.pbData != nullptr && publicKey.cbData > 0 &&
                    Utils::HashUtils::Compute(Utils::HashUtils::Algorithm::SHA256,
                                              publicKey.pbData, publicKey.cbData, digest) &&
                    digest.size() == signer.key.size()) {
                    std::copy(digest.begin(), digest.end(), signer.key.begin());
                    signer.state = Signer::State::Signed;
                }
            }
        }
    }

    trust.dwStateAction = WTD_STATEACTION_CLOSE;
    (void)::WinVerifyTrust(nullptr, &action, &trust);
    return signer;
}

Identity Verify(DWORD processId) {
    Identity identity{};
    identity.imagePath = ImagePathOf(processId);
    if (identity.imagePath.empty()) {
        return identity;
    }

    const std::wstring& installDirectory = InstallDirectoryLongForm();
    if (!IsClientImage(identity.imagePath, installDirectory)) {
        // Decided by name and location alone; no signature is read for a process
        // that is not a client, however often it connects.
        identity.verdict = Decide(identity.imagePath, installDirectory, Signer{}, Signer{});
        return identity;
    }

    const Signer service = ServiceSigner();
    Signer client{};
    if (service.state == Signer::State::Signed) {
        client = ReadSigner(identity.imagePath);
    }
    identity.verdict = Decide(identity.imagePath, installDirectory, service, client);
    return identity;
}

}  // namespace ShadowStrike::Service::IpcClientIdentity
