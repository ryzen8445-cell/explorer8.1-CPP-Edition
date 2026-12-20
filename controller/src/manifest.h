#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace wrp81 {

struct ManifestItem {
    uint64_t size = 0;
    std::wstring sha256;
    std::wstring url;
    std::wstring relativePath;
};

struct Manifest {
    std::filesystem::path sourcePath;
    std::vector<ManifestItem> items;
};

bool loadManifest(const std::filesystem::path& path, Manifest& manifest,
                  std::wstring& error);

bool isValidRelativeManifestPath(const std::wstring& rawPath,
                                 std::wstring& normalized, std::wstring& error);

} // namespace wrp81
