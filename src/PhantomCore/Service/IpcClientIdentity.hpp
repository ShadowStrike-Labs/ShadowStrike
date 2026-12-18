/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * @file IpcClientIdentity.hpp
 * @brief Which processes may use the service pipe: the product's own UI and tray.
 *
 * The pipe's DACL admits every interactive and authenticated user, and the session
 * token AuthHandshake checks lives in a file every process of the session user can
 * read. Holding the token therefore proved only "runs as this user": any program the
 * user ran could restore and allow a quarantined file, pause protection or rewrite
 * settings. A client is now admitted only when the image its process runs
 *   - is named as one of the product's pipe clients (kClientNames),
 *   - lies in the directory the service itself was started from, and
 *   - carries an intact Authenticode signature made with the key that signed the
 *     service's own image.
 *
 * Who signed an image is a different question from whether this machine trusts the
 * signer's root, and only the first is asked: a development build is signed with a
 * certificate the build host does not trust, and the answer must not depend on that.
 * Nothing is fetched from the network to answer it.
 *
 * WHAT THIS DOES NOT COVER. The check identifies the image a process was started
 * from. Code that another process of the same user injects into the genuine UI, or a
 * pipe handle it duplicates out of the UI, is not seen by it. Keeping the UI and tray
 * out of reach of other processes is the kernel's process protection.
 */

#pragma once

#include <Windows.h>

#include <array>
#include <cstdint>
#include <string>
#include <string_view>

namespace ShadowStrike::Service::IpcClientIdentity {

/// The product executables that are clients of the service pipe. Each one is also
/// listed in Security::ProductExecutables::kNames, the installer's file list.
inline constexpr std::array<std::wstring_view, 2> kClientNames = {
    L"ShadowStrikePhantomUI.exe",
    L"ShadowStrikePhantomTray.exe",
};

/// Who signed an image, as far as the image itself can tell.
struct Signer {
    enum class State : uint8_t {
        Unsigned,  ///< the image carries no Authenticode signature
        Signed,    ///< an intact signature; key identifies the certificate that made it
        Modified,  ///< a signature the image no longer matches: changed after signing
        Unknown    ///< not established - the file could not be read or verified now
    };
    State state = State::Unknown;
    /// SHA-256 of the signing certificate's public key. Meaningful only when Signed.
    std::array<uint8_t, 32> key{};
};

/// The decision about one client process.
enum class Verdict : uint8_t {
    Trusted,                  ///< a client image in the install directory, signed by the service's signer
    TrustedUnsignedBuild,     ///< as Trusted, but the service itself is unsigned (a developer build)
    NotAClient,               ///< the image is not one of kClientNames
    OutsideInstallDirectory,  ///< a client's name, outside the directory the service runs from
    DifferentSigner,          ///< unsigned, modified, or signed with another key than the service
    Undetermined              ///< a fact could not be established now; the client may try again
};

/// True for the verdicts that admit a client.
[[nodiscard]] constexpr bool Admits(Verdict verdict) noexcept {
    return verdict == Verdict::Trusted || verdict == Verdict::TrustedUnsignedBuild;
}

/// The verdict in words, for the log.
[[nodiscard]] const wchar_t* Describe(Verdict verdict) noexcept;

/// True when @p fileName (no directory) is one of kClientNames, without regard to case.
[[nodiscard]] bool IsClientName(std::wstring_view fileName) noexcept;

/// True when @p imagePath is named as a client and lies below @p installDirectory,
/// which must end in a separator.
[[nodiscard]] bool IsClientImage(std::wstring_view imagePath,
                                 std::wstring_view installDirectory) noexcept;

/**
 * @brief The decision, on facts already established. No I/O.
 *
 * @param imagePath         the client's image, long form; empty when unreadable
 * @param installDirectory  the directory the service runs from, ending in a separator
 * @param service           who signed the service's own image
 * @param client            who signed the client's image
 */
[[nodiscard]] Verdict Decide(std::wstring_view imagePath, std::wstring_view installDirectory,
                             const Signer& service, const Signer& client) noexcept;

/// Who signed the image at @p path. Reads only the file; never the network.
[[nodiscard]] Signer ReadSigner(const std::wstring& path);

/// A client process, identified.
struct Identity {
    Verdict verdict = Verdict::Undetermined;
    std::wstring imagePath;   ///< long form; empty when it could not be read
};

/// Establish the facts for @p processId and decide.
[[nodiscard]] Identity Verify(DWORD processId);

}  // namespace ShadowStrike::Service::IpcClientIdentity
