/*
 * ShadowStrike - Enterprise NGAV/EDR Platform
 * Copyright (C) 2026 ShadowStrike Security
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */
/**
 * @file AttachmentScanner.cpp
 * @brief Enterprise implementation of email attachment scanning engine.
 *
 * The Email Guardian of ShadowStrike NGAV - provides comprehensive attachment analysis
 * with archive extraction, format-specific exploit detection, macro scanning, and
 * embedded content analysis to protect against malicious email threats.
 *
 * @author ShadowStrike Security Team
 * @copyright (c) 2026 ShadowStrike Security Suite. All rights reserved.
 */

#include "pch.h"
#include "AttachmentScanner.hpp"
#include "PhantomCore/Utils/FileExtensionRisk.hpp"

// ============================================================================
// INFRASTRUCTURE INCLUDES
// ============================================================================
#include "PhantomCore/Utils/Logger.hpp"
#include "PhantomCore/Utils/StringUtils.hpp"
#include "PhantomCore/Utils/FileUtils.hpp"
#include "PhantomCore/Utils/HashUtils.hpp"
#include "PhantomCore/Utils/SystemUtils.hpp"
#include "PhantomCore/Utils/JSONUtils.hpp"
#include "PhantomCore/HashStore/HashStore.hpp"
#include "PhantomCore/SignatureStore/SignatureStore.hpp"
#include "PhantomCore/PatternStore/PatternStore.hpp"
#include "PhantomCore/ThreatIntel/ThreatIntelManager.hpp"
#include "PhantomCore/Scripts/MacroDetector.hpp"
#include "PhantomCore/Core/FileSystem/FileHasher.hpp"
#include "PhantomCore/Core/FileSystem/ArchiveExtractor.hpp"

// Standard library includes
#include <semaphore>
#include <bit>
#include <algorithm>
#include <chrono>
#include <format>
#include <fstream>
#include <filesystem>
#include <sstream>
#include <thread>
#include <future>
#include <cmath>
#include <numeric>
#include <regex>
#include <cstring>
#include <random>

// ============================================================================
// WINDOWS INCLUDES
// ============================================================================
#ifdef _WIN32
#  include <Windows.h>
#  include <imagehlp.h>
#  pragma comment(lib, "imagehlp.lib")
#endif

namespace ShadowStrike {
namespace Email {

using namespace std::chrono;
using namespace Utils;
namespace fs = std::filesystem;

// ============================================================================
// HELPER FUNCTIONS
// ============================================================================

namespace {

/**
 * @brief Magic byte signatures for file type detection (constexpr).
 */
struct MagicSignature {
    std::array<uint8_t, 8> signature;
    size_t signatureLen;
    FileTypeCategory category;
    std::string_view mimeType;
    /// Where the signature sits. Most are at 0; TAR's "ustar" is at 257 and an ISO 9660
    /// volume descriptor's "CD001" at 32769, which a table compared only at byte 0 could
    /// never match (task 313).
    size_t offset = 0;
};

// The first match wins, so executables stay first. Formats with a signature too short to
// be distinctive on its own (BMP "BM", ICO, a script shebang) are deliberately absent: they
// would type ordinary text by its first two bytes.
static constexpr auto g_magicSignatures = std::to_array<MagicSignature>({
    // Executables
    {{0x4D, 0x5A, 0, 0, 0, 0, 0, 0}, 2, FileTypeCategory::Executable, "application/x-msdownload"},  // PE (MZ)
    {{0x7F, 0x45, 0x4C, 0x46, 0, 0, 0, 0}, 4, FileTypeCategory::Executable, "application/x-elf"},  // ELF
    {{0xFE, 0xED, 0xFA, 0xCE, 0, 0, 0, 0}, 4, FileTypeCategory::Executable, "application/x-mach-binary"},  // Mach-O 32 BE
    {{0xFE, 0xED, 0xFA, 0xCF, 0, 0, 0, 0}, 4, FileTypeCategory::Executable, "application/x-mach-binary"},  // Mach-O 64 BE
    {{0xCE, 0xFA, 0xED, 0xFE, 0, 0, 0, 0}, 4, FileTypeCategory::Executable, "application/x-mach-binary"},  // Mach-O 32 LE
    {{0xCF, 0xFA, 0xED, 0xFE, 0, 0, 0, 0}, 4, FileTypeCategory::Executable, "application/x-mach-binary"},  // Mach-O 64 LE

    // Archives
    {{0x50, 0x4B, 0x03, 0x04, 0, 0, 0, 0}, 4, FileTypeCategory::Archive, "application/zip"},  // ZIP
    {{0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0}, 4, FileTypeCategory::Archive, "application/zip"},  // ZIP (empty)
    {{0x52, 0x61, 0x72, 0x21, 0, 0, 0, 0}, 4, FileTypeCategory::Archive, "application/x-rar"},  // RAR
    {{0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 0}, 6, FileTypeCategory::Archive, "application/x-7z-compressed"},  // 7z
    {{0x1F, 0x8B, 0, 0, 0, 0, 0, 0}, 2, FileTypeCategory::Archive, "application/gzip"},  // GZIP
    {{0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00, 0, 0}, 6, FileTypeCategory::Archive, "application/x-xz"},  // XZ
    {{0x28, 0xB5, 0x2F, 0xFD, 0, 0, 0, 0}, 4, FileTypeCategory::Archive, "application/zstd"},  // Zstandard
    {{0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0, 0}, 6, FileTypeCategory::Archive, "application/x-bzip2", 4},  // BZIP2 block after "BZh9"
    {{0x4D, 0x53, 0x43, 0x46, 0x00, 0x00, 0x00, 0x00}, 8, FileTypeCategory::Archive, "application/vnd.ms-cab-compressed"},  // CAB
    {{0x75, 0x73, 0x74, 0x61, 0x72, 0, 0, 0}, 5, FileTypeCategory::Archive, "application/x-tar", 257},  // TAR "ustar"

    // Documents
    {{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, 8, FileTypeCategory::Document, "application/vnd.ms-office"},  // OLE/DOC
    {{0x25, 0x50, 0x44, 0x46, 0, 0, 0, 0}, 4, FileTypeCategory::PDF, "application/pdf"},  // PDF
    {{0x7B, 0x5C, 0x72, 0x74, 0x66, 0, 0, 0}, 5, FileTypeCategory::Document, "application/rtf"},  // RTF "{\rtf"

    // Disk Images
    {{0x43, 0x44, 0x30, 0x30, 0x31, 0, 0, 0}, 5, FileTypeCategory::DiskImage, "application/x-iso9660-image", 0x8001},  // ISO
    {{0x76, 0x68, 0x64, 0x78, 0x66, 0x69, 0x6C, 0x65}, 8, FileTypeCategory::DiskImage, "application/x-vhdx"},  // "vhdxfile"
    {{0x63, 0x6F, 0x6E, 0x65, 0x63, 0x74, 0x69, 0x78}, 8, FileTypeCategory::DiskImage, "application/x-vhd"},  // "conectix"

    // Images
    {{0xFF, 0xD8, 0xFF, 0, 0, 0, 0, 0}, 3, FileTypeCategory::Media, "image/jpeg"},  // JPEG
    {{0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A}, 8, FileTypeCategory::Media, "image/png"},  // PNG
    {{0x47, 0x49, 0x46, 0x38, 0, 0, 0, 0}, 4, FileTypeCategory::Media, "image/gif"},  // GIF87a / GIF89a
    {{0x57, 0x45, 0x42, 0x50, 0, 0, 0, 0}, 4, FileTypeCategory::Media, "image/webp", 8},  // RIFF....WEBP
    {{0x49, 0x49, 0x2A, 0x00, 0, 0, 0, 0}, 4, FileTypeCategory::Media, "image/tiff"},  // TIFF little-endian
    {{0x4D, 0x4D, 0x00, 0x2A, 0, 0, 0, 0}, 4, FileTypeCategory::Media, "image/tiff"},  // TIFF big-endian
});

/// Bytes a caller must read for every signature to be reachable: the ISO 9660 descriptor
/// ends at 32774. Reading 64 left TAR and ISO unmatchable.
constexpr size_t kMagicProbeBytes = []() {
    size_t n = 0;
    for (const auto& sig : g_magicSignatures) n = std::max(n, sig.offset + sig.signatureLen);
    return n;
}();
static_assert(kMagicProbeBytes == 0x8001 + 5);

/**
 * @brief Calculate Shannon entropy over a single buffer.
 */
[[nodiscard]] double CalculateEntropyBlock(std::span<const uint8_t> data) noexcept {
    if (data.empty()) return 0.0;

    std::array<uint64_t, 256> frequencies{};
    for (uint8_t byte : data) {
        frequencies[byte]++;
    }

    double entropy = 0.0;
    const double dataSize = static_cast<double>(data.size());

    for (uint64_t freq : frequencies) {
        if (freq > 0) {
            double probability = static_cast<double>(freq) / dataSize;
            entropy -= probability * std::log2(probability);
        }
    }

    return entropy;
}

/**
 * @brief Calculate average Shannon entropy by sampling multiple 4KB blocks.
 * 
 * H-6 FIX: Sample from offsets 0%, 25%, 50%, 75% and average the results.
 */
[[nodiscard]] double CalculateEntropy(std::ifstream& file, size_t fileSize) noexcept {
    constexpr size_t BLOCK_SIZE = 4096;
    constexpr size_t NUM_SAMPLES = 4;
    
    if (fileSize == 0) return 0.0;
    
    std::array<size_t, NUM_SAMPLES> offsets = {
        0,
        fileSize / 4,
        fileSize / 2,
        (fileSize * 3) / 4
    };
    
    double totalEntropy = 0.0;
    size_t validSamples = 0;
    std::array<uint8_t, BLOCK_SIZE> buffer{};
    
    for (size_t offset : offsets) {
        if (offset >= fileSize) continue;
        
        file.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
        if (!file) continue;
        
        size_t bytesToRead = std::min(BLOCK_SIZE, fileSize - offset);
        file.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(bytesToRead));
        size_t bytesRead = static_cast<size_t>(file.gcount());
        
        if (bytesRead > 0) {
            totalEntropy += CalculateEntropyBlock({buffer.data(), bytesRead});
            ++validSamples;
        }
    }
    
    return validSamples > 0 ? totalEntropy / static_cast<double>(validSamples) : 0.0;
}

/**
 * @brief Calculate Shannon entropy from an in-memory buffer (legacy API).
 */
[[nodiscard]] double CalculateEntropy(std::span<const uint8_t> data) noexcept {
    return CalculateEntropyBlock(data);
}

/**
 * @brief Check if file has PE header.
 * 
 * C-4 FIX: Use std::memcpy to avoid unaligned reinterpret_cast.
 */
[[nodiscard]] bool IsPEFile(std::span<const uint8_t> data) noexcept {
    if (data.size() < 64) return false;

    // Check MZ signature
    if (data[0] != 'M' || data[1] != 'Z') return false;

    // Get PE offset using memcpy to avoid unaligned access
    uint32_t peOffset = 0;
    std::memcpy(&peOffset, &data[60], sizeof(peOffset));

    const size_t peOffsetSize = static_cast<size_t>(peOffset);
    if (peOffsetSize > data.size() || data.size() - peOffsetSize < 4) {
        return false;
    }

    // Check PE signature
    return (data[peOffsetSize] == 'P' && data[peOffsetSize + 1] == 'E' &&
            data[peOffsetSize + 2] == 0x00 && data[peOffsetSize + 3] == 0x00);
}

/**
 * @brief Detect if extension is high-risk.
 */
[[nodiscard]] bool IsHighRiskExtensionImpl(std::string_view extension) noexcept {
    // The shared list (task 309). This copy lacked .cpl and .jar.
    return Utils::FileExtensionRisk::IsExecutableContentExtension(extension);
}

/**
 * @brief Detect if extension is archive.
 */
[[nodiscard]] bool IsArchiveExtensionImpl(std::string_view extension) noexcept {
    for (const auto& ext : AttachmentConstants::ARCHIVE_EXTENSIONS) {
        if (StringUtils::ToLowerCopy(StringUtils::ToWide(extension)) ==
            StringUtils::ToLowerCopy(StringUtils::ToWide(ext))) {
            return true;
        }
    }
    return false;
}

/**
 * @brief Convert verdict to string.
 */
[[nodiscard]] std::string_view VerdictToString(AttachmentVerdict verdict) noexcept {
    switch (verdict) {
        case AttachmentVerdict::Clean: return "Clean";
        case AttachmentVerdict::Malicious: return "Malicious";
        case AttachmentVerdict::Suspicious: return "Suspicious";
        case AttachmentVerdict::PotentiallyUnwanted: return "PotentiallyUnwanted";
        case AttachmentVerdict::HighRisk: return "HighRisk";
        case AttachmentVerdict::EncryptedArchive: return "EncryptedArchive";
        case AttachmentVerdict::CorruptedFile: return "CorruptedFile";
        case AttachmentVerdict::UnsupportedType: return "UnsupportedType";
        case AttachmentVerdict::SizeLimitExceeded: return "SizeLimitExceeded";
        case AttachmentVerdict::ScanError: return "ScanError";
        default: return "Unknown";
    }
}

} // anonymous namespace

// ============================================================================
// STRUCTURE JSON SERIALIZATION
// ============================================================================

// Import JSON type alias
using Json = Utils::JSON::Json;

[[nodiscard]] std::string DetectedArtifact::ToJson() const {
    Json j;
    j["artifactType"] = artifactType;
    j["description"] = description;
    j["location"] = location;
    j["riskLevel"] = riskLevel;
    j["extractionSuccessful"] = extractionSuccessful;
    return j.dump();
}

[[nodiscard]] std::string NestedFileInfo::ToJson() const {
    Json j;
    j["fileName"] = fileName;
    j["relativePath"] = relativePath;
    j["fileSize"] = fileSize;
    j["compressedSize"] = compressedSize;
    j["fileType"] = static_cast<int>(fileType);
    j["isHighRisk"] = isHighRisk;
    j["isEncrypted"] = isEncrypted;
    j["verdict"] = std::string(VerdictToString(verdict));
    j["threatName"] = threatName;
    return j.dump();
}

[[nodiscard]] bool AttachmentScanResult::IsMalicious() const noexcept {
    return verdict == AttachmentVerdict::Malicious;
}

[[nodiscard]] bool AttachmentScanResult::ShouldBlock() const noexcept {
    // A Suspicious verdict blocks at or above the content-risk band floor of 50, which is
    // where AnalyzeAttachment starts assigning Suspicious. The floor was 70 while the 50-79
    // band was mislabelled HighRisk to force it to block (task 272); now that the band is
    // Suspicious the floor moves to 50, so the same range still blocks and nothing else
    // changes - every other Suspicious verdict (nested archive riskScore>=70, macro>=80) is
    // already above 50. HighRisk here is the dangerous-file-TYPE verdict from the extension
    // check and blocks on its own.
    return verdict == AttachmentVerdict::Malicious ||
           verdict == AttachmentVerdict::HighRisk ||
           (verdict == AttachmentVerdict::Suspicious && riskScore >= 50);
}

[[nodiscard]] std::string AttachmentScanResult::ToJson() const {
    Json j;
    j["fileName"] = fileName;
    j["filePath"] = filePath.string();
    j["verdict"] = std::string(VerdictToString(verdict));
    j["fileType"] = static_cast<int>(fileType);
    j["mimeType"] = mimeType;
    j["isArchive"] = isArchive;
    j["archiveDepth"] = archiveDepth;
    j["threats"] = static_cast<uint32_t>(threats);
    j["threatName"] = threatName;
    j["threatFamily"] = threatFamily;
    j["riskScore"] = riskScore;
    j["sha256"] = sha256;
    j["fileSize"] = fileSize;
    j["hasMacros"] = hasMacros;
    j["hasEmbeddedContent"] = hasEmbeddedContent;
    j["isPasswordProtected"] = isPasswordProtected;
    j["extensionMatchesContent"] = extensionMatchesContent;
    j["scanDuration"] = scanDuration.count();
    j["errorMessage"] = errorMessage;

    Json artifactsArray = Json::array();
    for (const auto& artifact : this->artifacts) {
        artifactsArray.push_back(Utils::JSON::ParseObjectOrError(artifact.ToJson(), "artifact"));
    }
    j["artifacts"] = artifactsArray;

    return j.dump();
}

[[nodiscard]] bool AttachmentScanConfig::IsValid() const noexcept {
    return maxArchiveDepth > 0 && maxArchiveDepth <= 20 &&
           maxExtractionSize > 0;
}

[[nodiscard]] std::string AttachmentScanConfig::ToJson() const {
    Json j;
    j["depth"] = static_cast<int>(depth);
    j["extractArchives"] = extractArchives;
    j["maxArchiveDepth"] = maxArchiveDepth;
    j["maxExtractionSize"] = maxExtractionSize;
    j["scanMacros"] = scanMacros;
    j["scanEmbeddedContent"] = scanEmbeddedContent;
    j["useYARA"] = useYARA;
    j["useSandbox"] = useSandbox;
    j["blockHighRiskExtensions"] = blockHighRiskExtensions;
    j["blockPasswordProtected"] = blockPasswordProtected;
    j["calculateAllHashes"] = calculateAllHashes;
    return j.dump();
}

void AttachmentStatistics::Reset() noexcept {
    totalScans.store(0, std::memory_order_relaxed);
    maliciousDetected.store(0, std::memory_order_relaxed);
    suspiciousDetected.store(0, std::memory_order_relaxed);
    cleanDetected.store(0, std::memory_order_relaxed);
    archivesExtracted.store(0, std::memory_order_relaxed);
    nestedFilesScanned.store(0, std::memory_order_relaxed);
    macrosDetected.store(0, std::memory_order_relaxed);
    passwordProtectedBlocked.store(0, std::memory_order_relaxed);
    highRiskExtensionsBlocked.store(0, std::memory_order_relaxed);
    scanErrors.store(0, std::memory_order_relaxed);
    totalBytesScanned.store(0, std::memory_order_relaxed);

    for (auto& counter : byFileType) {
        counter.store(0, std::memory_order_relaxed);
    }
    for (auto& counter : byThreatType) {
        counter.store(0, std::memory_order_relaxed);
    }

    startTime = Clock::now();
}

[[nodiscard]] AttachmentStatisticsSnapshot AttachmentStatistics::ToSnapshot() const noexcept {
    AttachmentStatisticsSnapshot snapshot;
    snapshot.totalScans = totalScans.load(std::memory_order_relaxed);
    snapshot.maliciousDetected = maliciousDetected.load(std::memory_order_relaxed);
    snapshot.suspiciousDetected = suspiciousDetected.load(std::memory_order_relaxed);
    snapshot.cleanDetected = cleanDetected.load(std::memory_order_relaxed);
    snapshot.archivesExtracted = archivesExtracted.load(std::memory_order_relaxed);
    snapshot.nestedFilesScanned = nestedFilesScanned.load(std::memory_order_relaxed);
    snapshot.macrosDetected = macrosDetected.load(std::memory_order_relaxed);
    snapshot.passwordProtectedBlocked = passwordProtectedBlocked.load(std::memory_order_relaxed);
    snapshot.highRiskExtensionsBlocked = highRiskExtensionsBlocked.load(std::memory_order_relaxed);
    snapshot.scanErrors = scanErrors.load(std::memory_order_relaxed);
    snapshot.totalBytesScanned = totalBytesScanned.load(std::memory_order_relaxed);
    
    for (size_t i = 0; i < byFileType.size(); ++i) {
        snapshot.byFileType[i] = byFileType[i].load(std::memory_order_relaxed);
    }
    for (size_t i = 0; i < byThreatType.size(); ++i) {
        snapshot.byThreatType[i] = byThreatType[i].load(std::memory_order_relaxed);
    }
    
    snapshot.startTime = startTime;
    return snapshot;
}

[[nodiscard]] std::string AttachmentStatisticsSnapshot::ToJson() const {
    Json j;
    j["totalScans"] = totalScans;
    j["maliciousDetected"] = maliciousDetected;
    j["suspiciousDetected"] = suspiciousDetected;
    j["cleanDetected"] = cleanDetected;
    j["archivesExtracted"] = archivesExtracted;
    j["nestedFilesScanned"] = nestedFilesScanned;
    j["macrosDetected"] = macrosDetected;
    j["passwordProtectedBlocked"] = passwordProtectedBlocked;
    j["highRiskExtensionsBlocked"] = highRiskExtensionsBlocked;
    j["scanErrors"] = scanErrors;
    j["totalBytesScanned"] = totalBytesScanned;
    return j.dump();
}

[[nodiscard]] bool AttachmentScannerConfiguration::IsValid() const noexcept {
    return maxConcurrentScans > 0 && maxConcurrentScans <= 32 &&
           defaultScanConfig.IsValid();
}

// ============================================================================
// UTILITY FUNCTIONS
// ============================================================================

[[nodiscard]] std::string_view GetAttachmentVerdictName(AttachmentVerdict verdict) noexcept {
    return VerdictToString(verdict);
}

[[nodiscard]] std::string_view GetFileTypeCategoryName(FileTypeCategory cat) noexcept {
    switch (cat) {
        case FileTypeCategory::Unknown: return "Unknown";
        case FileTypeCategory::Executable: return "Executable";
        case FileTypeCategory::Script: return "Script";
        case FileTypeCategory::Document: return "Document";
        case FileTypeCategory::Spreadsheet: return "Spreadsheet";
        case FileTypeCategory::Presentation: return "Presentation";
        case FileTypeCategory::PDF: return "PDF";
        case FileTypeCategory::Archive: return "Archive";
        case FileTypeCategory::DiskImage: return "DiskImage";
        case FileTypeCategory::Media: return "Media";
        case FileTypeCategory::Data: return "Data";
        case FileTypeCategory::Configuration: return "Configuration";
        default: return "Unknown";
    }
}

[[nodiscard]] std::string_view GetAttachmentThreatTypeName(AttachmentThreatType type) noexcept {
    switch (type) {
        case AttachmentThreatType::None: return "None";
        case AttachmentThreatType::KnownMalware: return "KnownMalware";
        case AttachmentThreatType::SuspiciousContent: return "SuspiciousContent";
        case AttachmentThreatType::MaliciousMacro: return "MaliciousMacro";
        case AttachmentThreatType::PDFJavaScript: return "PDFJavaScript";
        case AttachmentThreatType::OLEObject: return "OLEObject";
        case AttachmentThreatType::DDEExploit: return "DDEExploit";
        case AttachmentThreatType::TemplateInjection: return "TemplateInjection";
        case AttachmentThreatType::EmbeddedExecutable: return "EmbeddedExecutable";
        case AttachmentThreatType::DisguisedExecutable: return "DisguisedExecutable";
        case AttachmentThreatType::ExtensionMismatch: return "ExtensionMismatch";
        case AttachmentThreatType::HighEntropy: return "HighEntropy";
        case AttachmentThreatType::PolyglotFile: return "PolyglotFile";
        case AttachmentThreatType::ExploitCode: return "ExploitCode";
        case AttachmentThreatType::ShellcodeDetected: return "ShellcodeDetected";
        case AttachmentThreatType::PasswordProtected: return "PasswordProtected";
        case AttachmentThreatType::ZipBomb: return "ZipBomb";
        default: return "Unknown";
    }
}

[[nodiscard]] std::string_view GetScanDepthName(ScanDepth depth) noexcept {
    switch (depth) {
        case ScanDepth::Quick: return "Quick";
        case ScanDepth::Standard: return "Standard";
        case ScanDepth::Deep: return "Deep";
        case ScanDepth::Forensic: return "Forensic";
        default: return "Unknown";
    }
}

[[nodiscard]] FileTypeCategory ClassifyByExtension(std::string_view extension) noexcept {
    std::string ext = StringUtils::ToNarrow(StringUtils::ToLowerCopy(StringUtils::ToWide(extension)));

    // Executables
    if (ext == ".exe" || ext == ".dll" || ext == ".scr" || ext == ".com" ||
        ext == ".msi" || ext == ".msp") {
        return FileTypeCategory::Executable;
    }

    // Scripts
    if (ext == ".bat" || ext == ".cmd" || ext == ".vbs" || ext == ".vbe" ||
        ext == ".js" || ext == ".jse" || ext == ".wsf" || ext == ".wsh" ||
        ext == ".ps1" || ext == ".psm1" || ext == ".psd1") {
        return FileTypeCategory::Script;
    }

    // Documents
    if (ext == ".doc" || ext == ".docx" || ext == ".dot" || ext == ".dotx" ||
        ext == ".rtf" || ext == ".odt") {
        return FileTypeCategory::Document;
    }

    // Spreadsheets
    if (ext == ".xls" || ext == ".xlsx" || ext == ".xlsm" || ext == ".xlt" ||
        ext == ".xltx" || ext == ".ods") {
        return FileTypeCategory::Spreadsheet;
    }

    // Presentations
    if (ext == ".ppt" || ext == ".pptx" || ext == ".pps" || ext == ".ppsx" ||
        ext == ".odp") {
        return FileTypeCategory::Presentation;
    }

    // PDF
    if (ext == ".pdf") {
        return FileTypeCategory::PDF;
    }

    // Disk images, BEFORE archives: .iso and .img are also in ARCHIVE_EXTENSIONS (they are
    // extracted like one), and checked second they typed as Archive - a mismatch against
    // the ISO signature on every genuine image.
    if (ext == ".iso" || ext == ".img" || ext == ".vhd" || ext == ".vhdx") {
        return FileTypeCategory::DiskImage;
    }

    // Archives
    if (IsArchiveExtensionImpl(extension)) {
        return FileTypeCategory::Archive;
    }

    // Images. Without these, a JPEG signature would make every photo.jpg a mismatch.
    if (ext == ".jpg" || ext == ".jpeg" || ext == ".jfif" || ext == ".jpe" || ext == ".png" ||
        ext == ".gif" || ext == ".webp" || ext == ".tif" || ext == ".tiff" || ext == ".bmp" ||
        ext == ".ico") {
        return FileTypeCategory::Media;
    }

    return FileTypeCategory::Unknown;
}

/**
 * @brief Is a magic category the ENVELOPE of a format the extension names?
 *
 * A container's signature describes its wrapper rather than its content. OOXML and ODF documents are
 * ZIP archives; legacy Office documents and Windows installers are OLE compound documents. In those
 * pairings the extension is the more useful answer - macro scanning keys on Document, Spreadsheet and
 * Presentation - and the difference between the two is not a mismatch.
 *
 * Without this, making magic bytes authoritative would type every .docx as Archive and so stop macro
 * scanning on modern Office documents, which would be a detection regression rather than a fix.
 */
[[nodiscard]] bool IsConsistentContainer(FileTypeCategory extensionCategory,
                                         FileTypeCategory magicCategory) noexcept {
    const bool officeExtension = extensionCategory == FileTypeCategory::Document ||
                                 extensionCategory == FileTypeCategory::Spreadsheet ||
                                 extensionCategory == FileTypeCategory::Presentation;

    // OOXML and ODF are ZIP containers.
    if (officeExtension && magicCategory == FileTypeCategory::Archive) {
        return true;
    }

    // Legacy Office is an OLE compound document, which this table categorises as Document - so a .xls
    // reads as Spreadsheet by extension and Document by magic.
    if (officeExtension && magicCategory == FileTypeCategory::Document) {
        return true;
    }

    // .msi and .msp are OLE compound documents too, and are classified Executable by extension.
    if (extensionCategory == FileTypeCategory::Executable &&
        magicCategory == FileTypeCategory::Document) {
        return true;
    }

    return false;
}
[[nodiscard]] FileTypeCategory ClassifyByMagic(std::span<const uint8_t> header) noexcept {
    for (const auto& sig : g_magicSignatures) {
        // signatureLen, not signature.size(). The array is a fixed eight bytes, so comparing all of
        // it required the file to carry the zero padding as well - matching MZ meant demanding
        // 4D 5A 00 00 00 00 00 00, which no real PE has. Only the eight-byte OLE signature could
        // ever match, so magic typing was dead and DetectFileType fell through to the extension.
        if (sig.signatureLen == 0 || sig.signatureLen > sig.signature.size()) {
            continue;  // the sentinel; a range-based loop never needed one
        }
        if (header.size() < sig.offset || header.size() - sig.offset < sig.signatureLen) {
            continue;
        }
        if (std::equal(sig.signature.begin(),
                       sig.signature.begin() + static_cast<std::ptrdiff_t>(sig.signatureLen),
                       header.begin() + static_cast<std::ptrdiff_t>(sig.offset))) {
            return sig.category;
        }
    }

    return FileTypeCategory::Unknown;
}

// ============================================================================
// PIMPL IMPLEMENTATION
// ============================================================================

/**
 * @brief Private implementation class for AttachmentScanner.
 */
class AttachmentScanner::AttachmentScannerImpl {
public:
    // ========================================================================
    // MEMBERS
    // ========================================================================

    // Thread safety
    mutable std::shared_mutex m_configMutex;
    mutable std::shared_mutex m_callbackMutex;
    mutable std::shared_mutex m_statsMutex;
    std::mutex m_scanMutex;

    // State
    std::atomic<ModuleStatus> m_status{ModuleStatus::Uninitialized};
    std::atomic<bool> m_initialized{false};

    // Configuration
    AttachmentScannerConfiguration m_config{};

    // Statistics
    AttachmentStatistics m_stats{};

    // Callbacks
    AttachmentScanResultCallback m_scanResultCallback;
    AttachmentThreatCallback m_threatCallback;
    AttachmentProgressCallback m_progressCallback;
    AttachmentErrorCallback m_errorCallback;

    // ========================================================================
    // CONSTRUCTOR / DESTRUCTOR
    // ========================================================================

    AttachmentScannerImpl() = default;
    ~AttachmentScannerImpl() = default;

    // ========================================================================
    // INITIALIZATION
    // ========================================================================

    [[nodiscard]] bool Initialize(const AttachmentScannerConfiguration& config) {
        std::unique_lock lock(m_configMutex);

        if (m_initialized.load(std::memory_order_acquire)) {
            Logger::Warn("AttachmentScanner::Impl already initialized");
            return true;
        }

        try {
            Logger::Info("AttachmentScanner::Impl: Initializing");

            m_status.store(ModuleStatus::Initializing, std::memory_order_release);

            // Validate configuration
            if (!config.IsValid()) {
                Logger::Error("AttachmentScanner: Invalid configuration");
                m_status.store(ModuleStatus::Error, std::memory_order_release);
                return false;
            }

            // Store configuration
            m_config = config;

            // Create temp extraction directory
            if (!m_config.tempExtractionPath.empty()) {
                if (!fs::exists(m_config.tempExtractionPath)) {
                    fs::create_directories(m_config.tempExtractionPath);
                }
            } else {
                m_config.tempExtractionPath = fs::temp_directory_path() / "ShadowStrike" / "Attachments";
                fs::create_directories(m_config.tempExtractionPath);
            }

            // Reset statistics
            m_stats.Reset();

            m_initialized.store(true, std::memory_order_release);
            m_status.store(ModuleStatus::Running, std::memory_order_release);

            Logger::Info("AttachmentScanner::Impl: Initialization complete");
            return true;

        } catch (const std::exception& e) {
            Logger::Error("AttachmentScanner::Impl: Initialization exception: {}", e.what());
            m_status.store(ModuleStatus::Error, std::memory_order_release);
            return false;
        }
    }

    void Shutdown() noexcept {
        std::unique_lock lock(m_configMutex);

        if (!m_initialized.load(std::memory_order_acquire)) {
            return;
        }

        Logger::Info("AttachmentScanner::Impl: Shutting down");

        m_status.store(ModuleStatus::Stopping, std::memory_order_release);

        // Clear callbacks
        {
            std::unique_lock cbLock(m_callbackMutex);
            m_scanResultCallback = nullptr;
            m_threatCallback = nullptr;
            m_progressCallback = nullptr;
            m_errorCallback = nullptr;
        }

        m_initialized.store(false, std::memory_order_release);
        m_status.store(ModuleStatus::Stopped, std::memory_order_release);

        Logger::Info("AttachmentScanner::Impl: Shutdown complete");
    }

    // ========================================================================
    // SCANNING
    // ========================================================================

    // DESIGN: nestedDepth carries the current archive-recursion depth across
    // ScanAttachment <-> ExtractAndScanArchive cycles so the configured
    // maxArchiveDepth actually bounds the recursion. Public Scan APIs always
    // pass 0; nested invocations propagate currentDepth+1.
    [[nodiscard]] AttachmentScanResult ScanAttachmentImpl(
        const fs::path& path,
        const AttachmentScanConfig& config,
        size_t nestedDepth = 0
    ) {
        AttachmentScanResult result;
        result.fileName = path.filename().string();
        result.filePath = path;
        result.scanTime = system_clock::now();

        const auto scanStart = steady_clock::now();

        // DESIGN: RAII guard restores module status to Running after the scan
        // regardless of return path or exception, fixing a stuck-Scanning state
        // bug where the trailing m_status.store after the try/catch block was
        // unreachable because both branches returned earlier.
        struct StatusGuard {
            std::atomic<ModuleStatus>& s;
            bool initialized;
            ~StatusGuard() noexcept {
                if (initialized) {
                    s.store(ModuleStatus::Running, std::memory_order_release);
                }
            }
        } statusGuard{m_status, m_initialized.load(std::memory_order_acquire)};

        try {
            m_status.store(ModuleStatus::Scanning, std::memory_order_release);

            // Validate file exists
            if (!fs::exists(path)) {
                result.verdict = AttachmentVerdict::ScanError;
                result.errorMessage = "File not found";
                m_stats.scanErrors.fetch_add(1, std::memory_order_relaxed);
                return result;
            }

            // Check file size (use error_code variant; fs::file_size throws
            // on directories/broken symlinks which would surface as a generic
            // ScanError with no diagnostic).
            std::error_code szEc;
            const auto rawSize = fs::file_size(path, szEc);
            if (szEc) {
                result.verdict = AttachmentVerdict::ScanError;
                result.errorMessage = "file_size failed: " + szEc.message();
                m_stats.scanErrors.fetch_add(1, std::memory_order_relaxed);
                return result;
            }
            result.fileSize = static_cast<size_t>(rawSize);
            if (result.fileSize > AttachmentConstants::MAX_ATTACHMENT_SIZE) {
                result.verdict = AttachmentVerdict::SizeLimitExceeded;
                result.riskScore = 50;
                m_stats.totalScans.fetch_add(1, std::memory_order_relaxed);
                return result;
            }

            m_stats.totalBytesScanned.fetch_add(result.fileSize, std::memory_order_relaxed);

            // Detect file type
            result.fileType = DetectFileTypeImpl(path);
            m_stats.byFileType[static_cast<size_t>(result.fileType)].fetch_add(1, std::memory_order_relaxed);

            // Check high-risk extension
            std::string extension = path.extension().string();
            if (config.blockHighRiskExtensions && IsHighRiskExtensionImpl(extension)) {
                result.verdict = AttachmentVerdict::HighRisk;
                result.riskScore = 90;
                result.threats = AttachmentThreatType::DisguisedExecutable;
                m_stats.highRiskExtensionsBlocked.fetch_add(1, std::memory_order_relaxed);
                m_stats.totalScans.fetch_add(1, std::memory_order_relaxed);

                InvokeThreatCallback(result);
                return result;
            }

            // Read enough for every magic signature; the entropy and PE checks keep
            // measuring the first KiB, as they always have.
            std::vector<uint8_t> magicProbe(kMagicProbeBytes);
            {
                std::ifstream file(path, std::ios::binary);
                if (file) {
                    file.read(reinterpret_cast<char*>(magicProbe.data()), magicProbe.size());
                    magicProbe.resize(file.gcount());
                }
            }
            const std::span<const uint8_t> fileHeader(
                magicProbe.data(), std::min<size_t>(magicProbe.size(), 1024));

            // Verify extension matches content
            result.extensionMatchesContent = VerifyExtensionImpl(path, magicProbe);
            if (!result.extensionMatchesContent) {
                result.threats = static_cast<AttachmentThreatType>(
                    static_cast<uint32_t>(result.threats) |
                    static_cast<uint32_t>(AttachmentThreatType::ExtensionMismatch)
                );
                result.riskScore += 30;
            }

            // Calculate hashes
            {
                std::vector<uint8_t> digest;
                if (HashUtils::ComputeFile(HashUtils::Algorithm::SHA256, path.wstring(), digest)) {
                    result.sha256 = HashUtils::ToHexLower(digest);
                }
                if (config.calculateAllHashes) {
                    if (HashUtils::ComputeFile(HashUtils::Algorithm::MD5, path.wstring(), digest)) {
                        result.md5 = HashUtils::ToHexLower(digest);
                    }
                    if (HashUtils::ComputeFile(HashUtils::Algorithm::SHA1, path.wstring(), digest)) {
                        result.sha1 = HashUtils::ToHexLower(digest);
                    }
                }
            }

            // Check against known malware hashes
            if (CheckKnownMalwareImpl(result.sha256)) {
                result.verdict = AttachmentVerdict::Malicious;
                result.threatName = "Known.Malware";
                result.riskScore = 100;
                result.threats = AttachmentThreatType::KnownMalware;

                m_stats.maliciousDetected.fetch_add(1, std::memory_order_relaxed);
                m_stats.totalScans.fetch_add(1, std::memory_order_relaxed);

                InvokeThreatCallback(result);
                return result;
            }

            // Entropy analysis
            if (config.depth >= ScanDepth::Standard) {
                double entropy = CalculateEntropy(fileHeader);
                if (entropy >= 7.5) {
                    result.threats = static_cast<AttachmentThreatType>(
                        static_cast<uint32_t>(result.threats) |
                        static_cast<uint32_t>(AttachmentThreatType::HighEntropy)
                    );
                    result.riskScore += 20;
                }
            }

            // PE file detection
            if (IsPEFile(fileHeader)) {
                result.threats = static_cast<AttachmentThreatType>(
                    static_cast<uint32_t>(result.threats) |
                    static_cast<uint32_t>(AttachmentThreatType::EmbeddedExecutable)
                );
                result.riskScore += 40;
            }

            // Archive handling
            result.isArchive = IsArchiveImpl(path);
            if (result.isArchive && config.extractArchives) {
                // Check password protection
                result.isPasswordProtected = IsPasswordProtectedArchiveImpl(path);

                if (result.isPasswordProtected) {
                    if (config.blockPasswordProtected) {
                        result.verdict = AttachmentVerdict::EncryptedArchive;
                        result.riskScore = 70;
                        m_stats.passwordProtectedBlocked.fetch_add(1, std::memory_order_relaxed);
                        m_stats.totalScans.fetch_add(1, std::memory_order_relaxed);

                        InvokeThreatCallback(result);
                        return result;
                    }

                    result.threats = static_cast<AttachmentThreatType>(
                        static_cast<uint32_t>(result.threats) |
                        static_cast<uint32_t>(AttachmentThreatType::PasswordProtected)
                    );
                    result.riskScore += 30;
                }

                // Extract and scan archive (propagate nestedDepth so the
                // maxArchiveDepth bound is actually enforced across recursion).
                auto extractResult = ExtractAndScanArchiveImpl(path, config, nestedDepth);
                result.nestedFiles = extractResult.nestedFiles;
                result.archiveDepth = extractResult.maxDepth;

                // Aggregate nested results
                for (const auto& nested : result.nestedFiles) {
                    if (nested.verdict == AttachmentVerdict::Malicious) {
                        result.verdict = AttachmentVerdict::Malicious;
                        result.threatName = nested.threatName;
                        result.riskScore = 100;
                        break;
                    }
                    if (nested.verdict == AttachmentVerdict::Suspicious) {
                        result.verdict = AttachmentVerdict::Suspicious;
                        result.riskScore = std::max(result.riskScore, 70);
                    }
                }

                m_stats.archivesExtracted.fetch_add(1, std::memory_order_relaxed);
            }

            // Macro detection for Office documents
            if (config.scanMacros && (result.fileType == FileTypeCategory::Document ||
                result.fileType == FileTypeCategory::Spreadsheet ||
                result.fileType == FileTypeCategory::Presentation)) {

                result.hasMacros = DetectMacrosImpl(path);
                if (result.hasMacros) {
                    result.threats = static_cast<AttachmentThreatType>(
                        static_cast<uint32_t>(result.threats) |
                        static_cast<uint32_t>(AttachmentThreatType::MaliciousMacro)
                    );
                    result.riskScore += 50;
                    m_stats.macrosDetected.fetch_add(1, std::memory_order_relaxed);

                    // Analyze macro content
                    auto macroResult = AnalyzeMacroContentImpl(path);
                    if (macroResult.isSuspicious) {
                        result.verdict = AttachmentVerdict::Suspicious;
                        result.threatName = "Suspicious.Macro";
                        result.riskScore = std::max(result.riskScore, 80);
                    }
                }
            }

            // Determine final verdict
            if (result.verdict == AttachmentVerdict::Clean) {
                if (result.riskScore >= 80) {
                    result.verdict = AttachmentVerdict::Suspicious;
                    m_stats.suspiciousDetected.fetch_add(1, std::memory_order_relaxed);
                } else if (result.riskScore >= 50) {
                    result.verdict = AttachmentVerdict::Suspicious;
                    // task 272: this is a CONTENT-risk score band, not a high-risk file
                    // TYPE, so it is Suspicious - HighRisk is reserved for dangerous
                    // extensions (set at the extension check above), which is what that
                    // verdict's "High-risk file type" documentation means. It still blocks:
                    // ShouldBlock treats a Suspicious verdict at or above the 50 band floor
                    // as blocking, so relabelling it does not weaken the 50-69 range the way
                    // reassigning it would have while ShouldBlock's floor was still 70.
                    m_stats.suspiciousDetected.fetch_add(1, std::memory_order_relaxed);
                } else {
                    m_stats.cleanDetected.fetch_add(1, std::memory_order_relaxed);
                }
            }

            m_stats.totalScans.fetch_add(1, std::memory_order_relaxed);

            result.scanDuration = duration_cast<microseconds>(steady_clock::now() - scanStart);

            InvokeScanResultCallback(result);

            // HighRisk is included because ShouldBlock() blocks on it. Previously a verdict
            // reached from the 50-79 heuristic band was blocked without any subscriber being
            // told, so the attachment vanished and nothing reported why. The other site that
            // assigns HighRisk, the high-risk extension check, already calls this directly.
            if (result.IsMalicious()
                || result.verdict == AttachmentVerdict::Suspicious
                || result.verdict == AttachmentVerdict::HighRisk) {
                InvokeThreatCallback(result);
            }

            return result;

        } catch (const std::exception& e) {
            Logger::Error("AttachmentScanner: Scan exception: {}", e.what());
            result.verdict = AttachmentVerdict::ScanError;
            result.errorMessage = e.what();
            m_stats.scanErrors.fetch_add(1, std::memory_order_relaxed);

            InvokeErrorCallback(e.what(), -1);
            return result;
        }
        // statusGuard restores ModuleStatus::Running here.
    }

    [[nodiscard]] AttachmentScanResult ScanBufferImpl(
        std::span<const uint8_t> buffer,
        const std::string& fileName,
        const AttachmentScanConfig& config
    ) {
        // Write buffer to temp file and scan
        try {
            fs::path tempPath = m_config.tempExtractionPath / fileName;

            std::ofstream outFile(tempPath, std::ios::binary);
            if (!outFile) {
                AttachmentScanResult result;
                result.fileName = fileName;
                result.verdict = AttachmentVerdict::ScanError;
                result.errorMessage = "Failed to create temp file";
                return result;
            }

            outFile.write(reinterpret_cast<const char*>(buffer.data()), buffer.size());
            outFile.close();

            auto result = ScanAttachmentImpl(tempPath, config);

            // Clean up temp file
            try {
                fs::remove(tempPath);
            } catch (const std::exception& e) {
                Logger::Warn("AttachmentScanner: Failed to clean up temp file '{}': {}",
                            tempPath.string(), e.what());
            }

            return result;

        } catch (const std::exception& e) {
            Logger::Error("AttachmentScanner: Buffer scan exception: {}", e.what());
            AttachmentScanResult result;
            result.fileName = fileName;
            result.verdict = AttachmentVerdict::ScanError;
            result.errorMessage = e.what();
            return result;
        }
    }

    // ========================================================================
    // FILE TYPE DETECTION
    // ========================================================================

    [[nodiscard]] FileTypeCategory DetectFileTypeImpl(const fs::path& path) {
        // First try by magic bytes
        std::vector<uint8_t> header(kMagicProbeBytes);
        {
            std::ifstream file(path, std::ios::binary);
            if (file) {
                file.read(reinterpret_cast<char*>(header.data()), header.size());
                header.resize(file.gcount());
            }
        }

        const FileTypeCategory magicCategory = ClassifyByMagic(header);
        const FileTypeCategory extensionCategory =
            ClassifyByExtension(path.extension().string());

        if (magicCategory != FileTypeCategory::Unknown) {
            // For a container format the extension is the more specific answer, and downstream policy
            // - macro scanning in particular - depends on it.
            if (IsConsistentContainer(extensionCategory, magicCategory)) {
                return extensionCategory;
            }
            return magicCategory;
        }

        // No signature matched, so the extension is all there is.
        return extensionCategory;
    }

    [[nodiscard]] bool VerifyExtensionImpl(
        const fs::path& path,
        const std::vector<uint8_t>& header
    ) {
        const FileTypeCategory extensionCat = ClassifyByExtension(path.extension().string());
        const FileTypeCategory magicCat = ClassifyByMagic(header);

        if (magicCat == FileTypeCategory::Unknown) {
            return true;  // no signature matched, so there is nothing to contradict the extension
        }

        // An image under a name with no recognised extension (an inline "image001", a
        // .heic export) contradicts nothing; flagging it would mark ordinary mail.
        if (extensionCat == FileTypeCategory::Unknown && magicCat == FileTypeCategory::Media) {
            return true;
        }

        // A container pairing is not a mismatch: a .docx really is a ZIP and a .msi really is an OLE
        // compound document.
        return extensionCat == magicCat || IsConsistentContainer(extensionCat, magicCat);
    }

    // ========================================================================
    // ARCHIVE HANDLING
    // ========================================================================

    struct ArchiveExtractionResult {
        std::vector<NestedFileInfo> nestedFiles;
        size_t maxDepth = 0;
        bool zipBombDetected = false;
    };

    [[nodiscard]] ArchiveExtractionResult ExtractAndScanArchiveImpl(
        const fs::path& archivePath,
        const AttachmentScanConfig& config,
        size_t currentDepth
    ) {
        ArchiveExtractionResult result;

        if (currentDepth >= config.maxArchiveDepth) {
            Logger::Warn("AttachmentScanner: Max archive depth reached");
            return result;
        }

        try {
            // SECURITY: temp extraction dirs must be unpredictable and
            // unique-per-call. Using std::hash of the archive path is both
            // collision-prone (two distinct attachments can collide and
            // cross-contaminate) and predictable, opening TOCTOU / symlink
            // races where an attacker pre-creates the path.
            std::array<uint64_t, 2> rnd{};
            {
                std::random_device rd;
                rnd[0] = (static_cast<uint64_t>(rd()) << 32) | rd();
                rnd[1] = (static_cast<uint64_t>(rd()) << 32) | rd();
            }
            fs::path extractDir = m_config.tempExtractionPath /
                std::format("extract_{:016x}{:016x}", rnd[0], rnd[1]);

            std::error_code mkEc;
            fs::create_directories(extractDir, mkEc);
            if (mkEc) {
                Logger::Error("AttachmentScanner: Failed to create extraction dir '{}': {}",
                    extractDir.string(), mkEc.message());
                return result;
            }

            // Use ArchiveExtractor infrastructure
            auto& extractor = Core::FileSystem::ArchiveExtractor::Instance();
            auto summary = extractor.ExtractAll(
                archivePath.wstring(), extractDir.wstring());

            if (summary.result != Core::FileSystem::ExtractionResult::Success) {
                Logger::Warn("AttachmentScanner: Archive extraction returned non-success for '{}'",
                    archivePath.string());
            }

            // Enumerate extracted files from the output directory.
            // SECURITY: refuse to follow symlinks so a malicious archive
            // cannot pivot the scan outside extractDir via crafted links.
            std::vector<fs::path> extractedFiles;
            for (const auto& entry : fs::recursive_directory_iterator(extractDir,
                     fs::directory_options::skip_permission_denied)) {
                std::error_code symEc;
                if (entry.is_symlink(symEc) || symEc) {
                    Logger::Warn("AttachmentScanner: Skipping symlink/unreadable entry '{}'",
                        entry.path().string());
                    continue;
                }
                if (entry.is_regular_file()) {
                    extractedFiles.push_back(entry.path());
                }
            }

            size_t totalExtractedSize = 0;

            for (const auto& extractedPath : extractedFiles) {
                if (!fs::exists(extractedPath)) continue;

                NestedFileInfo nestedInfo;
                nestedInfo.fileName = extractedPath.filename().string();
                nestedInfo.relativePath = fs::relative(extractedPath, extractDir).string();
                std::error_code szEc;
                const auto rawSize = fs::file_size(extractedPath, szEc);
                if (szEc) {
                    Logger::Warn("AttachmentScanner: file_size failed for '{}': {}",
                        extractedPath.string(), szEc.message());
                    continue;
                }
                nestedInfo.fileSize = static_cast<size_t>(rawSize);
                totalExtractedSize += nestedInfo.fileSize;

                // Zip bomb detection
                if (totalExtractedSize > config.maxExtractionSize) {
                    result.zipBombDetected = true;
                    Logger::Error("AttachmentScanner: Zip bomb detected in {}",
                        archivePath.string());
                    break;
                }

                // Detect nested file type
                nestedInfo.fileType = DetectFileTypeImpl(extractedPath);
                nestedInfo.isHighRisk = IsHighRiskExtensionImpl(extractedPath.extension().string());

                // Scan nested file. Pass currentDepth+1 so the configured
                // maxArchiveDepth bound is enforced across recursive cycles.
                AttachmentScanConfig nestedConfig = config;
                nestedConfig.depth = ScanDepth::Standard;  // Don't do deep scans on nested

                auto nestedResult = ScanAttachmentImpl(extractedPath, nestedConfig, currentDepth + 1);
                nestedInfo.verdict = nestedResult.verdict;
                nestedInfo.threatName = nestedResult.threatName;

                result.nestedFiles.push_back(nestedInfo);
                result.maxDepth = std::max(result.maxDepth, currentDepth + 1);

                m_stats.nestedFilesScanned.fetch_add(1, std::memory_order_relaxed);
            }

            // Clean up extraction directory
            std::error_code rmEc;
            fs::remove_all(extractDir, rmEc);
            if (rmEc) {
                Logger::Warn("AttachmentScanner: Failed to clean up extraction dir '{}': {}",
                            extractDir.string(), rmEc.message());
            }

        } catch (const std::exception& e) {
            Logger::Error("AttachmentScanner: Archive extraction exception: {}", e.what());
        }

        return result;
    }

    [[nodiscard]] bool IsArchiveImpl(const fs::path& path) {
        return IsArchiveExtensionImpl(path.extension().string());
    }

    [[nodiscard]] bool IsPasswordProtectedArchiveImpl(const fs::path& path) {
        try {
            std::ifstream file(path, std::ios::binary);
            if (!file) return false;

            std::array<uint8_t, 128> header{};
            file.read(reinterpret_cast<char*>(header.data()), header.size());
            const size_t bytesRead = static_cast<size_t>(file.gcount());

            if (bytesRead < 10) return false;

            // ZIP: check local file header encryption flag (bit 0 of general purpose bit flag)
            if (header[0] == 0x50 && header[1] == 0x4B &&
                header[2] == 0x03 && header[3] == 0x04) {
                uint16_t flags = 0;
                std::memcpy(&flags, &header[6], sizeof(flags));
                if (flags & 0x01) return true;

                // Also scan for strong encryption flag (bit 6) 
                if (flags & 0x40) return true;

                // Walk central directory entries to check additional local file headers
                // that may also be encrypted (multi-file ZIP)
                return false;
            }

            // ZIP empty archive signature
            if (header[0] == 0x50 && header[1] == 0x4B &&
                header[2] == 0x05 && header[3] == 0x06) {
                return false;  // Empty archive, not encrypted
            }

            // RAR signature 0x526172211A07 followed by version byte at index 6:
            //   0x00 => RAR4, 0x01 => RAR5.
            if (bytesRead >= 14 &&
                header[0] == 0x52 && header[1] == 0x61 &&
                header[2] == 0x72 && header[3] == 0x21 &&
                header[4] == 0x1A && header[5] == 0x07) {
                // RAR4: encryption flag is HEAD_FLAGS bit 0x0080 at offset 10
                if (header[6] == 0x00) {
                    uint16_t headFlags = 0;
                    std::memcpy(&headFlags, &header[10], sizeof(headFlags));
                    return (headFlags & 0x0080) != 0;  // MHD_PASSWORD
                }
                // RAR5: encryption header presence is signaled by archive
                // header flag 0x0004 (encrypted header). Conservative parse
                // of vint flags at offset 8 onward; treat low bits as flags.
                if (header[6] == 0x01) {
                    uint32_t archFlags = 0;
                    std::memcpy(&archFlags, &header[8], sizeof(archFlags));
                    return (archFlags & 0x0004) != 0;
                }
                return false;
            }

            // 7z: signature 37 7A BC AF 27 1C.
            // Detecting encryption reliably requires full LZMA2/7z metadata
            // parsing which is out of scope here. Returning true would
            // false-positive every 7z attachment when blockPasswordProtected
            // is on; return false (unknown) and let downstream extractor
            // detect the actual password-required condition at extract time.
            if (bytesRead >= 32 &&
                header[0] == 0x37 && header[1] == 0x7A &&
                header[2] == 0xBC && header[3] == 0xAF &&
                header[4] == 0x27 && header[5] == 0x1C) {
                return false;
            }

            return false;

        } catch (const std::exception& e) {
            Logger::Error("AttachmentScanner: Password-protected archive check failed: {}", e.what());
            return false;
        }
    }

    // ========================================================================
    // MALWARE DETECTION
    // ========================================================================

    [[nodiscard]] bool CheckKnownMalwareImpl(const std::string& sha256) {
        try {
            auto& threatIntel = ThreatIntel::ThreatIntelManager::Instance();
            double riskScore = 0.0;
            std::string threatName;
            return threatIntel.IsKnownMalicious(sha256, riskScore, threatName);
        } catch (const std::exception& e) {
            Logger::Error("AttachmentScanner: Hash lookup failed for SHA256 '{}': {}",
                         sha256.substr(0, 16) + "...", e.what());
            return false;
        }
    }

    struct MacroAnalysisResult {
        bool isSuspicious = false;
        std::vector<std::string> suspiciousPatterns;
    };

    [[nodiscard]] bool DetectMacrosImpl(const fs::path& path) {
        try {
            auto& macroDetector = Scripts::MacroDetector::Instance();
            return macroDetector.HasMacros(path);
        } catch (const std::exception& e) {
            Logger::Error("AttachmentScanner: Macro detection failed for '{}': {}",
                         path.filename().string(), e.what());
            return false;
        }
    }

    [[nodiscard]] MacroAnalysisResult AnalyzeMacroContentImpl(const fs::path& path) {
        MacroAnalysisResult result;

        try {
            auto& macroDetector = Scripts::MacroDetector::Instance();
            auto macroResult = macroDetector.AnalyzeMacros(path);

            result.isSuspicious = macroResult.isSuspicious;

            // Populate suspicious patterns from the macro analysis result
            if (!macroResult.suspiciousAPIs.empty()) {
                result.suspiciousPatterns.reserve(macroResult.suspiciousAPIs.size());
                for (const auto& pattern : macroResult.suspiciousAPIs) {
                    result.suspiciousPatterns.push_back(pattern);
                }
            }

        } catch (const std::exception& e) {
            Logger::Error("AttachmentScanner: Macro analysis exception for '{}': {}",
                         path.filename().string(), e.what());
        }

        return result;
    }

    // ========================================================================
    // CALLBACKS
    // ========================================================================

    void InvokeScanResultCallback(const AttachmentScanResult& result) {
        std::function<void(const AttachmentScanResult&)> callbackCopy;
        {
            std::shared_lock lock(m_callbackMutex);
            callbackCopy = m_scanResultCallback;
        }
        if (callbackCopy) {
            try {
                callbackCopy(result);
            } catch (const std::exception& e) {
                Logger::Error("AttachmentScanner: Scan result callback exception: {}", e.what());
            }
        }
    }

    void InvokeThreatCallback(const AttachmentScanResult& result) {
        std::function<void(const AttachmentScanResult&)> callbackCopy;
        {
            std::shared_lock lock(m_callbackMutex);
            callbackCopy = m_threatCallback;
        }
        if (callbackCopy) {
            try {
                callbackCopy(result);
            } catch (const std::exception& e) {
                Logger::Error("AttachmentScanner: Threat callback exception: {}", e.what());
            }
        }
    }

    void InvokeProgressCallback(float progress, const std::string& currentFile) {
        std::function<void(float, const std::string&)> callbackCopy;
        {
            std::shared_lock lock(m_callbackMutex);
            callbackCopy = m_progressCallback;
        }
        if (callbackCopy) {
            try {
                callbackCopy(progress, currentFile);
            } catch (const std::exception& e) {
                Logger::Error("AttachmentScanner: Progress callback exception: {}", e.what());
            }
        }
    }

    void InvokeErrorCallback(const std::string& message, int code) {
        std::function<void(const std::string&, int)> callbackCopy;
        {
            std::shared_lock lock(m_callbackMutex);
            callbackCopy = m_errorCallback;
        }
        if (callbackCopy) {
            try {
                callbackCopy(message, code);
            } catch (const std::exception& e) {
                Logger::Error("AttachmentScanner: Error callback exception: {}", e.what());
            }
        }
    }
};

// ============================================================================
// SINGLETON INSTANCE
// ============================================================================

std::atomic<bool> AttachmentScanner::s_instanceCreated{false};

[[nodiscard]] AttachmentScanner& AttachmentScanner::Instance() noexcept {
    static AttachmentScanner instance;
    s_instanceCreated.store(true, std::memory_order_release);
    return instance;
}

[[nodiscard]] bool AttachmentScanner::HasInstance() noexcept {
    return s_instanceCreated.load(std::memory_order_acquire);
}

// ============================================================================
// CONSTRUCTOR / DESTRUCTOR
// ============================================================================

AttachmentScanner::AttachmentScanner()
    : m_impl(std::make_unique<AttachmentScannerImpl>())
{
    Logger::Info("AttachmentScanner: Constructor called");
}

AttachmentScanner::~AttachmentScanner() {
    if (m_impl) {
        m_impl->Shutdown();
    }
    Logger::Info("AttachmentScanner: Destructor called");
}

// ============================================================================
// LIFECYCLE
// ============================================================================

[[nodiscard]] bool AttachmentScanner::Initialize(const AttachmentScannerConfiguration& config) {
    if (!m_impl) {
        Logger::Error("AttachmentScanner: Implementation is null");
        return false;
    }

    return m_impl->Initialize(config);
}

void AttachmentScanner::Shutdown() {
    if (m_impl) {
        m_impl->Shutdown();
    }
}

[[nodiscard]] bool AttachmentScanner::IsInitialized() const noexcept {
    return m_impl && m_impl->m_initialized.load(std::memory_order_acquire);
}

[[nodiscard]] ModuleStatus AttachmentScanner::GetStatus() const noexcept {
    return m_impl ? m_impl->m_status.load(std::memory_order_acquire) : ModuleStatus::Uninitialized;
}

[[nodiscard]] bool AttachmentScanner::UpdateConfiguration(const AttachmentScannerConfiguration& config) {
    if (!m_impl || !m_impl->m_initialized.load(std::memory_order_acquire)) {
        Logger::Error("AttachmentScanner: Not initialized");
        return false;
    }

    if (!config.IsValid()) {
        Logger::Error("AttachmentScanner: Invalid configuration");
        return false;
    }

    std::unique_lock lock(m_impl->m_configMutex);
    m_impl->m_config = config;

    Logger::Info("AttachmentScanner: Configuration updated");
    return true;
}

[[nodiscard]] AttachmentScannerConfiguration AttachmentScanner::GetConfiguration() const {
    if (!m_impl) {
        return AttachmentScannerConfiguration{};
    }

    std::shared_lock lock(m_impl->m_configMutex);
    return m_impl->m_config;
}

// ============================================================================
// SCANNING
// ============================================================================

[[nodiscard]] AttachmentScanResult AttachmentScanner::ScanAttachment(
    const std::filesystem::path& path,
    const AttachmentScanConfig& config
) {
    if (!m_impl || !m_impl->m_initialized.load(std::memory_order_acquire)) {
        Logger::Error("AttachmentScanner: Not initialized");
        AttachmentScanResult result;
        result.fileName = path.filename().string();
        result.verdict = AttachmentVerdict::ScanError;
        result.errorMessage = "Scanner not initialized";
        return result;
    }

    return m_impl->ScanAttachmentImpl(path, config);
}

[[nodiscard]] AttachmentScanResult AttachmentScanner::ScanBuffer(
    std::span<const uint8_t> buffer,
    const std::string& fileName,
    const AttachmentScanConfig& config
) {
    if (!m_impl || !m_impl->m_initialized.load(std::memory_order_acquire)) {
        Logger::Error("AttachmentScanner: Not initialized");
        AttachmentScanResult result;
        result.fileName = fileName;
        result.verdict = AttachmentVerdict::ScanError;
        result.errorMessage = "Scanner not initialized";
        return result;
    }

    return m_impl->ScanBufferImpl(buffer, fileName, config);
}

[[nodiscard]] std::future<AttachmentScanResult> AttachmentScanner::ScanAttachmentAsync(
    const std::filesystem::path& path,
    const AttachmentScanConfig& config
) {
    return std::async(std::launch::async, [this, path, config]() {
        return ScanAttachment(path, config);
    });
}

[[nodiscard]] std::vector<AttachmentScanResult> AttachmentScanner::ScanBatch(
    const std::vector<std::filesystem::path>& paths,
    const AttachmentScanConfig& config
) {
    std::vector<AttachmentScanResult> results;
    results.reserve(paths.size());

    for (const auto& path : paths) {
        results.push_back(ScanAttachment(path, config));
    }

    return results;
}

// ============================================================================
// ANALYSIS
// ============================================================================

[[nodiscard]] FileTypeCategory AttachmentScanner::DetectFileType(const std::filesystem::path& path) {
    if (!m_impl || !m_impl->m_initialized.load(std::memory_order_acquire)) {
        return FileTypeCategory::Unknown;
    }

    return m_impl->DetectFileTypeImpl(path);
}

[[nodiscard]] FileTypeCategory AttachmentScanner::DetectFileType(
    std::span<const uint8_t> buffer,
    const std::string& fileName
) {
    const FileTypeCategory magicCat = ClassifyByMagic(buffer);
    const fs::path path(fileName);
    const FileTypeCategory extensionCat = ClassifyByExtension(path.extension().string());

    if (magicCat != FileTypeCategory::Unknown) {
        if (IsConsistentContainer(extensionCat, magicCat)) {
            return extensionCat;
        }
        return magicCat;
    }

    return extensionCat;
}

[[nodiscard]] bool AttachmentScanner::IsHighRiskExtension(std::string_view extension) const noexcept {
    return IsHighRiskExtensionImpl(extension);
}

[[nodiscard]] bool AttachmentScanner::VerifyExtension(const std::filesystem::path& path) {
    if (!m_impl || !m_impl->m_initialized.load(std::memory_order_acquire)) {
        return false;
    }

    std::vector<uint8_t> header(kMagicProbeBytes);
    {
        std::ifstream file(path, std::ios::binary);
        if (file) {
            file.read(reinterpret_cast<char*>(header.data()), header.size());
            header.resize(file.gcount());
        }
    }

    return m_impl->VerifyExtensionImpl(path, header);
}

// ============================================================================
// ARCHIVE HANDLING
// ============================================================================

[[nodiscard]] std::vector<NestedFileInfo> AttachmentScanner::ExtractArchive(
    const std::filesystem::path& archivePath,
    const std::filesystem::path& extractTo
) {
    if (!m_impl || !m_impl->m_initialized.load(std::memory_order_acquire)) {
        Logger::Error("AttachmentScanner: Not initialized");
        return {};
    }

    try {
        auto& extractor = Core::FileSystem::ArchiveExtractor::Instance();
        auto summary = extractor.ExtractAll(
            archivePath.wstring(), extractTo.wstring());

        if (summary.result != Core::FileSystem::ExtractionResult::Success) {
            Logger::Warn("AttachmentScanner: Archive extraction returned non-success for '{}'",
                archivePath.string());
        }

        // Enumerate extracted files from the output directory.
        // SECURITY: refuse to follow symlinks to prevent scan pivot escape.
        std::vector<NestedFileInfo> nestedFiles;
        for (const auto& dirEntry : fs::recursive_directory_iterator(extractTo,
                 fs::directory_options::skip_permission_denied)) {
            std::error_code symEc;
            if (dirEntry.is_symlink(symEc) || symEc) continue;
            if (!dirEntry.is_regular_file()) continue;

            NestedFileInfo info;
            info.fileName = dirEntry.path().filename().string();
            info.relativePath = fs::relative(dirEntry.path(), extractTo).string();
            std::error_code szEc;
            const auto rawSize = fs::file_size(dirEntry.path(), szEc);
            info.fileSize = szEc ? 0U : static_cast<size_t>(rawSize);
            info.fileType = m_impl->DetectFileTypeImpl(dirEntry.path());
            info.isHighRisk = IsHighRiskExtensionImpl(dirEntry.path().extension().string());
            nestedFiles.push_back(info);
        }

        return nestedFiles;

    } catch (const std::exception& e) {
        Logger::Error("AttachmentScanner: Extract archive exception: {}", e.what());
        return {};
    }
}

[[nodiscard]] bool AttachmentScanner::IsPasswordProtectedArchive(const std::filesystem::path& path) {
    if (!m_impl || !m_impl->m_initialized.load(std::memory_order_acquire)) {
        return false;
    }

    return m_impl->IsPasswordProtectedArchiveImpl(path);
}

[[nodiscard]] bool AttachmentScanner::IsArchive(const std::filesystem::path& path) {
    return IsArchiveExtensionImpl(path.extension().string());
}

// ============================================================================
// CALLBACKS
// ============================================================================

void AttachmentScanner::RegisterScanResultCallback(AttachmentScanResultCallback callback) {
    if (!m_impl) return;

    std::unique_lock lock(m_impl->m_callbackMutex);
    m_impl->m_scanResultCallback = std::move(callback);

    Logger::Debug("AttachmentScanner: Registered scan result callback");
}

void AttachmentScanner::RegisterThreatCallback(AttachmentThreatCallback callback) {
    if (!m_impl) return;

    std::unique_lock lock(m_impl->m_callbackMutex);
    m_impl->m_threatCallback = std::move(callback);

    Logger::Debug("AttachmentScanner: Registered threat callback");
}

void AttachmentScanner::RegisterProgressCallback(AttachmentProgressCallback callback) {
    if (!m_impl) return;

    std::unique_lock lock(m_impl->m_callbackMutex);
    m_impl->m_progressCallback = std::move(callback);

    Logger::Debug("AttachmentScanner: Registered progress callback");
}

void AttachmentScanner::RegisterErrorCallback(AttachmentErrorCallback callback) {
    if (!m_impl) return;

    std::unique_lock lock(m_impl->m_callbackMutex);
    m_impl->m_errorCallback = std::move(callback);

    Logger::Debug("AttachmentScanner: Registered error callback");
}

void AttachmentScanner::UnregisterCallbacks() {
    if (!m_impl) return;

    std::unique_lock lock(m_impl->m_callbackMutex);
    m_impl->m_scanResultCallback = nullptr;
    m_impl->m_threatCallback = nullptr;
    m_impl->m_progressCallback = nullptr;
    m_impl->m_errorCallback = nullptr;

    Logger::Debug("AttachmentScanner: Unregistered all callbacks");
}

// ============================================================================
// STATISTICS
// ============================================================================

[[nodiscard]] AttachmentStatisticsSnapshot AttachmentScanner::GetStatistics() const {
    if (!m_impl) {
        return AttachmentStatisticsSnapshot{};
    }

    std::shared_lock lock(m_impl->m_statsMutex);
    return m_impl->m_stats.ToSnapshot();
}

void AttachmentScanner::ResetStatistics() {
    if (!m_impl) return;

    std::unique_lock lock(m_impl->m_statsMutex);
    m_impl->m_stats.Reset();

    Logger::Info("AttachmentScanner: Statistics reset");
}

[[nodiscard]] bool AttachmentScanner::SelfTest() {
    if (!m_impl || !m_impl->m_initialized.load(std::memory_order_acquire)) {
        Logger::Error("AttachmentScanner: Self-test failed - not initialized");
        return false;
    }

    try {
        Logger::Info("AttachmentScanner: Running self-test");

        // Test 1: File type detection
        std::vector<uint8_t> peHeader = {0x4D, 0x5A};  // MZ
        if (ClassifyByMagic(peHeader) != FileTypeCategory::Executable) {
            Logger::Error("AttachmentScanner: Self-test failed - PE detection");
            return false;
        }

        // Test 2: Extension classification
        if (ClassifyByExtension(".exe") != FileTypeCategory::Executable) {
            Logger::Error("AttachmentScanner: Self-test failed - extension classification");
            return false;
        }

        // Test 3: High-risk extension detection
        if (!IsHighRiskExtensionImpl(".exe")) {
            Logger::Error("AttachmentScanner: Self-test failed - high-risk detection");
            return false;
        }

        // Test 4: Entropy calculation
        std::vector<uint8_t> randomData(1024);
        for (size_t i = 0; i < randomData.size(); ++i) {
            randomData[i] = static_cast<uint8_t>(i % 256);
        }
        double entropy = CalculateEntropy(randomData);
        if (entropy < 0.0 || entropy > 8.0) {
            Logger::Error("AttachmentScanner: Self-test failed - entropy calculation");
            return false;
        }

        Logger::Info("AttachmentScanner: Self-test passed");
        return true;

    } catch (const std::exception& e) {
        Logger::Error("AttachmentScanner: Self-test exception: {}", e.what());
        return false;
    }
}

[[nodiscard]] std::string AttachmentScanner::GetVersionString() noexcept {
    return std::format("{}.{}.{}",
        AttachmentConstants::VERSION_MAJOR,
        AttachmentConstants::VERSION_MINOR,
        AttachmentConstants::VERSION_PATCH);
}

} // namespace Email
} // namespace ShadowStrike
