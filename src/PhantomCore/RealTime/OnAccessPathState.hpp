/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
/**
 * @file OnAccessPathState.hpp
 * @brief Whether an on-access scan request's path names content that can be examined.
 *
 * The minifilter asks for a verdict in pre-create, before the file system has
 * resolved the name, so a request arrives for every open of a code-bearing name -
 * including the loader's search-order probes for DLLs that do not exist in a given
 * directory, and directory opens that carry write access (FILE_ADD_FILE shares its
 * bit with FILE_WRITE_DATA). Neither has a content stream. Without this check each
 * one ran the in-line analyzers to a failed open, was requeued for a deep scan, and
 * failed again there: about one request a second during an interactive logon
 * (task 400).
 *
 * The classification is deliberately narrow. Only two answers stop examination:
 *   - Absent: a drive-letter path whose file or parent directory does not exist.
 *   - Directory: the name of a directory itself.
 * Everything else - files, alternate data streams (including streams on a
 * directory, a known hiding place), paths the query could not judge, UNC paths and
 * unresolved device paths - is Content and is examined exactly as before.
 *
 * Header-only so the classifier can be tested without a file system.
 */

#pragma once

#ifndef NOMINMAX
#  define NOMINMAX
#endif
#include <Windows.h>

#include <cstdint>
#include <string>
#include <string_view>

namespace ShadowStrike::RealTime::OnAccess {

enum class PathState : uint8_t {
    Content,    ///< examine as before: a file, a stream, or anything not proven otherwise
    Absent,     ///< a drive-letter path that does not exist
    Directory,  ///< a directory's own name, which has no content stream
};

/// @brief True when the last path component carries a stream separator
///        ("name:stream"). A drive specifier ("C:\") is not in the last component.
[[nodiscard]] inline bool NamesAStream(std::wstring_view path) noexcept {
    const size_t separator = path.find_last_of(L"\\/");
    const std::wstring_view last =
        separator == std::wstring_view::npos ? path : path.substr(separator + 1);
    return last.find(L':') != std::wstring_view::npos;
}

/// @brief "X:\..." - the only form whose NOT_FOUND answer is trusted to mean absent.
///        Device paths the converter could not resolve to a drive letter also fail
///        with PATH_NOT_FOUND, and must keep their existing handling.
[[nodiscard]] inline bool IsDriveLetterPath(std::wstring_view path) noexcept {
    if (path.size() < 3) return false;
    const wchar_t drive = path[0];
    const bool letter = (drive >= L'A' && drive <= L'Z') || (drive >= L'a' && drive <= L'z');
    return letter && path[1] == L':' && (path[2] == L'\\' || path[2] == L'/');
}

/// @brief Classify one GetFileAttributesW outcome. Pure: no file-system access.
/// @param attributes  the value GetFileAttributesW returned
/// @param lastError   GetLastError() when attributes is INVALID_FILE_ATTRIBUTES
[[nodiscard]] inline PathState Classify(std::wstring_view path, DWORD attributes,
                                        DWORD lastError) noexcept {
    if (NamesAStream(path)) {
        return PathState::Content;
    }
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const bool notFound =
            lastError == ERROR_FILE_NOT_FOUND || lastError == ERROR_PATH_NOT_FOUND;
        return (notFound && IsDriveLetterPath(path)) ? PathState::Absent : PathState::Content;
    }
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ? PathState::Directory
                                                        : PathState::Content;
}

/// @brief Query the path now: one attribute query, which reads no file content. The
///        service's own opens are not sent back to it (PreCreate skips protected
///        processes), so this cannot re-enter the on-access path.
[[nodiscard]] inline PathState Query(const std::wstring& path) noexcept {
    const DWORD attributes = ::GetFileAttributesW(path.c_str());
    const DWORD lastError = attributes == INVALID_FILE_ATTRIBUTES ? ::GetLastError() : ERROR_SUCCESS;
    return Classify(path, attributes, lastError);
}

}  // namespace ShadowStrike::RealTime::OnAccess
