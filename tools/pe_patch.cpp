// Zero-dependency PE patcher for the wrp81 real-target experiment.
// Build with the project's g++/Make toolchain. No third-party libraries.
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<uint8_t>;

bool Has(const Bytes& b, size_t off, size_t size) {
    return off <= b.size() && size <= b.size() - off;
}

template <typename T>
T Read(const Bytes& b, size_t off) {
    T value{};
    std::memcpy(&value, b.data() + off, sizeof(value));
    return value;
}

template <typename T>
void Write(Bytes& b, size_t off, T value) {
    std::memcpy(b.data() + off, &value, sizeof(value));
}

uint32_t AlignUp(uint32_t value, uint32_t alignment) {
    return alignment == 0 ? value : (value + alignment - 1) / alignment * alignment;
}

bool LoadFile(const char* path, Bytes& out) {
    FILE* file = std::fopen(path, "rb");
    if (file == nullptr) {
        std::printf("PATCH: cannot open %s\n", path);
        return false;
    }
    if (std::fseek(file, 0, SEEK_END) != 0) {
        std::fclose(file);
        return false;
    }
    const long length = std::ftell(file);
    if (length <= 0 || std::fseek(file, 0, SEEK_SET) != 0) {
        std::fclose(file);
        return false;
    }
    out.assign(static_cast<size_t>(length), 0);
    const size_t read = std::fread(out.data(), 1, out.size(), file);
    std::fclose(file);
    if (read != out.size()) {
        return false;
    }
    return true;
}

bool SaveFile(const char* path, const Bytes& data) {
    FILE* file = std::fopen(path, "wb");
    if (file == nullptr) {
        std::printf("PATCH: cannot write %s\n", path);
        return false;
    }
    const size_t written = std::fwrite(data.data(), 1, data.size(), file);
    std::fclose(file);
    if (written != data.size()) {
        return false;
    }
    return true;
}

struct Pe {
    size_t nt = 0;
    size_t opt = 0;
    size_t sectionTable = 0;
    WORD sectionCount = 0;
    DWORD sectionAlignment = 0;
    DWORD fileAlignment = 0;
    DWORD64 imageBase = 0;
    DWORD sizeOfImage = 0;
    DWORD sizeOfHeaders = 0;
    WORD directoryCount = 0;

    size_t directory(size_t index) const { return opt + 112 + index * 8; }
};

bool ParsePe(const Bytes& b, Pe& pe) {
    if (!Has(b, 0, 0x40) || Read<uint16_t>(b, 0) != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    pe.nt = Read<uint32_t>(b, 0x3c);
    if (!Has(b, pe.nt, 24) || Read<uint32_t>(b, pe.nt) != IMAGE_NT_SIGNATURE) {
        return false;
    }
    pe.sectionCount = Read<uint16_t>(b, pe.nt + 6);
    const WORD optSize = Read<uint16_t>(b, pe.nt + 20);
    pe.opt = pe.nt + 24;
    if (!Has(b, pe.opt, optSize) || Read<uint16_t>(b, pe.opt) != 0x20b) {
        return false; // PE32+ only
    }
    pe.sectionTable = pe.opt + optSize;
    if (!Has(b, pe.sectionTable, static_cast<size_t>(pe.sectionCount) * 40)) {
        return false;
    }
    pe.sectionAlignment = Read<uint32_t>(b, pe.opt + 32);
    pe.fileAlignment = Read<uint32_t>(b, pe.opt + 36);
    pe.imageBase = Read<uint64_t>(b, pe.opt + 24); // PE32+ ImageBase is 8 bytes
    pe.sizeOfImage = Read<uint32_t>(b, pe.opt + 56);
    pe.sizeOfHeaders = Read<uint32_t>(b, pe.opt + 60);
    pe.directoryCount = Read<uint16_t>(b, pe.opt + 108);
    return pe.fileAlignment != 0 && pe.sectionAlignment != 0;
}

size_t RvaToOffset(const Bytes& b, const Pe& pe, uint32_t rva) {
    if (rva < pe.sizeOfHeaders && Has(b, rva, 1)) {
        return rva;
    }
    for (WORD i = 0; i < pe.sectionCount; ++i) {
        const size_t header = pe.sectionTable + static_cast<size_t>(i) * 40;
        const uint32_t virtualSize = Read<uint32_t>(b, header + 8);
        const uint32_t virtualAddress = Read<uint32_t>(b, header + 12);
        const uint32_t rawSize = Read<uint32_t>(b, header + 16);
        const uint32_t rawPointer = Read<uint32_t>(b, header + 20);
        if (rva >= virtualAddress && rva - virtualAddress < rawSize) {
            const size_t offset = rawPointer + (rva - virtualAddress);
            return Has(b, offset, 1) ? offset : 0;
        }
        (void)virtualSize;
    }
    return 0;
}

DWORD FindExportRva(const Bytes& b, const Pe& pe, const char* wanted) {
    if (pe.directoryCount < 1) {
        return 0;
    }
    const uint32_t exportRva = Read<uint32_t>(b, pe.directory(0));
    if (exportRva == 0) {
        return 0;
    }
    const size_t dir = RvaToOffset(b, pe, exportRva);
    if (dir == 0 || !Has(b, dir, 40)) {
        return 0;
    }
    const uint32_t functionCount = Read<uint32_t>(b, dir + 20);
    const uint32_t nameCount = Read<uint32_t>(b, dir + 24);
    const uint32_t functions = Read<uint32_t>(b, dir + 28);
    const uint32_t names = Read<uint32_t>(b, dir + 32);
    const uint32_t ordinals = Read<uint32_t>(b, dir + 36);
    for (uint32_t i = 0; i < nameCount; ++i) {
        const size_t nameEntry = RvaToOffset(b, pe, names + i * 4);
        if (nameEntry == 0) {
            continue;
        }
        const size_t nameOffset = RvaToOffset(b, pe, Read<uint32_t>(b, nameEntry));
        if (nameOffset == 0 || std::strcmp(reinterpret_cast<const char*>(b.data() + nameOffset), wanted) != 0) {
            continue;
        }
        const size_t ordinalEntry = RvaToOffset(b, pe, ordinals + i * 2);
        if (ordinalEntry == 0) {
            continue;
        }
        const uint16_t ordinal = Read<uint16_t>(b, ordinalEntry);
        if (ordinal >= functionCount) {
            continue;
        }
        const size_t functionEntry = RvaToOffset(b, pe, functions + ordinal * 4);
        return functionEntry == 0 ? 0 : Read<uint32_t>(b, functionEntry);
    }
    return 0;
}

bool PatchTls(const char* dllPath) {
    Bytes dll;
    if (!LoadFile(dllPath, dll)) {
        return false;
    }
    Pe pe;
    if (!ParsePe(dll, pe)) {
        std::printf("PATCH: %s is not a PE32+ image\n", dllPath);
        return false;
    }
    if (pe.directoryCount <= IMAGE_DIRECTORY_ENTRY_TLS) {
        std::printf("PATCH: TLS_PATCH=FAIL reason=no-tls-directory\n");
        return false;
    }
    const uint32_t tlsRva = Read<uint32_t>(dll, pe.directory(IMAGE_DIRECTORY_ENTRY_TLS));
    if (tlsRva == 0) {
        std::printf("PATCH: TLS_PATCH=FAIL reason=tls-rva-zero\n");
        return false;
    }
    const uint32_t callbackArrayRva = FindExportRva(dll, pe, "Wrp81TlsCallbacks");
    if (callbackArrayRva == 0) {
        std::printf("PATCH: TLS_PATCH=FAIL reason=export-not-found\n");
        return false;
    }
    const size_t tlsOffset = RvaToOffset(dll, pe, tlsRva);
    if (tlsOffset == 0 || !Has(dll, tlsOffset, 32)) {
        std::printf("PATCH: TLS_PATCH=FAIL reason=tls-offset-invalid\n");
        return false;
    }
    const DWORD64 callbackVa = pe.imageBase + callbackArrayRva;
    Write<DWORD64>(dll, tlsOffset + 24, callbackVa);
    if (Read<DWORD64>(dll, tlsOffset + 24) != callbackVa || !SaveFile(dllPath, dll)) {
        std::printf("PATCH: TLS_PATCH=FAIL reason=writeback\n");
        return false;
    }
    std::printf("PATCH: TLS_PATCH=OK tls_rva=0x%X callbacks_rva=0x%X callbacks_va=0x%llX\n",
        tlsRva, callbackArrayRva, static_cast<unsigned long long>(callbackVa));
    return true;
}

bool PatchImports(const char* exePath, const char* outPath) {
    Bytes image;
    if (!LoadFile(exePath, image)) {
        return false;
    }
    const size_t originalLength = image.size();
    Pe pe;
    if (!ParsePe(image, pe)) {
        std::printf("PATCH: %s is not a PE32+ image\n", exePath);
        return false;
    }
    if (pe.directoryCount <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
        std::printf("PATCH: IMPORT_PATCH=FAIL reason=no-import-directory\n");
        return false;
    }
    const uint32_t importRva = Read<uint32_t>(image, pe.directory(IMAGE_DIRECTORY_ENTRY_IMPORT));
    const uint32_t importSize = Read<uint32_t>(image, pe.directory(IMAGE_DIRECTORY_ENTRY_IMPORT) + 4);
    const size_t importOffset = RvaToOffset(image, pe, importRva);
    if (importOffset == 0 || importSize < sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        std::printf("PATCH: IMPORT_PATCH=FAIL reason=invalid-import-directory\n");
        return false;
    }

    size_t descriptorCount = 0;
    while ((descriptorCount + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR) <= importSize) {
        const size_t entry = importOffset + descriptorCount * sizeof(IMAGE_IMPORT_DESCRIPTOR);
        if (Read<uint32_t>(image, entry + 12) == 0) {
            break;
        }
        ++descriptorCount;
    }
    if (descriptorCount == 0) {
        std::printf("PATCH: IMPORT_PATCH=FAIL reason=no-import-descriptors\n");
        return false;
    }
    std::vector<uint8_t> originals(
        image.begin() + static_cast<ptrdiff_t>(importOffset),
        image.begin() + static_cast<ptrdiff_t>(importOffset + descriptorCount * sizeof(IMAGE_IMPORT_DESCRIPTOR)));

    uint32_t highest = 0;
    for (WORD i = 0; i < pe.sectionCount; ++i) {
        const size_t header = pe.sectionTable + static_cast<size_t>(i) * 40;
        const uint32_t virtualAddress = Read<uint32_t>(image, header + 12);
        const uint32_t virtualSize = Read<uint32_t>(image, header + 8);
        const uint32_t rawSize = Read<uint32_t>(image, header + 16);
        highest = std::max(highest, virtualAddress + std::max(virtualSize, rawSize));
    }
    const uint32_t sectionRva = AlignUp(highest, pe.sectionAlignment);
    const uint32_t fileOffset = AlignUp(static_cast<uint32_t>(image.size()), pe.fileAlignment);

    const size_t descriptorArraySize = (descriptorCount + 2) * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    const size_t iltOffset = descriptorArraySize;
    const size_t iatOffset = iltOffset + 2 * sizeof(uint64_t);
    const size_t byNameOffset = iatOffset + 2 * sizeof(uint64_t);
    static const char kFunction[] = "InstallWrp81Hooks";
    const size_t dllNameOffset = byNameOffset + AlignUp(static_cast<uint32_t>(sizeof(WORD) + sizeof(kFunction)), 4);
    const size_t virtualSize = dllNameOffset + AlignUp(static_cast<uint32_t>(sizeof("wrp81.dll")), 4);
    const uint32_t rawSize = AlignUp(static_cast<uint32_t>(virtualSize), pe.fileAlignment);

    if (!Has(image, pe.sectionTable, static_cast<size_t>(pe.sectionCount + 1) * 40) ||
        pe.sectionTable + static_cast<size_t>(pe.sectionCount + 1) * 40 > pe.sizeOfHeaders) {
        std::printf("PATCH: IMPORT_PATCH=FAIL reason=no-section-header-slack\n");
        return false;
    }

    image.resize(fileOffset + rawSize, 0);
    uint8_t* const section = image.data() + fileOffset;

    auto put32 = [section](size_t offset, uint32_t value) {
        std::memcpy(section + offset, &value, sizeof(value));
    };
    auto put64 = [section](size_t offset, uint64_t value) {
        std::memcpy(section + offset, &value, sizeof(value));
    };

    put32(0, sectionRva + static_cast<uint32_t>(iltOffset));
    put32(12, sectionRva + static_cast<uint32_t>(dllNameOffset));
    put32(16, sectionRva + static_cast<uint32_t>(iatOffset));
    std::memcpy(section + sizeof(IMAGE_IMPORT_DESCRIPTOR), originals.data(), originals.size());

    put64(iltOffset, sectionRva + byNameOffset);
    put64(iatOffset, sectionRva + byNameOffset);
    std::memcpy(section + byNameOffset + sizeof(WORD), kFunction, sizeof(kFunction));
    std::memcpy(section + dllNameOffset, "wrp81.dll", sizeof("wrp81.dll"));

    const size_t newHeader = pe.sectionTable + static_cast<size_t>(pe.sectionCount) * 40;
    std::memset(image.data() + newHeader, 0, 40);
    std::memcpy(image.data() + newHeader, ".wrp81", 6);
    Write<uint32_t>(image, newHeader + 8, static_cast<uint32_t>(virtualSize));
    Write<uint32_t>(image, newHeader + 12, sectionRva);
    Write<uint32_t>(image, newHeader + 16, rawSize);
    Write<uint32_t>(image, newHeader + 20, fileOffset);
    Write<uint32_t>(image, newHeader + 36, 0xC0000040); // initialized data, read, write

    Write<uint16_t>(image, pe.nt + 6, static_cast<uint16_t>(pe.sectionCount + 1));
    Write<uint32_t>(image, pe.opt + 56, AlignUp(sectionRva + static_cast<uint32_t>(virtualSize), pe.sectionAlignment));
    Write<uint32_t>(image, pe.directory(IMAGE_DIRECTORY_ENTRY_IMPORT), sectionRva);
    Write<uint32_t>(image, pe.directory(IMAGE_DIRECTORY_ENTRY_IMPORT) + 4, static_cast<uint32_t>(descriptorArraySize));

    // The original explorer.exe is signed with IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY.
    // Any modification invalidates the signature hash, and the loader rejects the image
    // with ERROR_BAD_EXE_FORMAT (193). Clearing only this bit lets the patched image load.
    const size_t characteristicsOffset = pe.opt + 70;
    const uint16_t originalCharacteristics = Read<uint16_t>(image, characteristicsOffset);
    const uint16_t patchedCharacteristics = static_cast<uint16_t>(originalCharacteristics & ~0x0080u);
    Write<uint16_t>(image, characteristicsOffset, patchedCharacteristics);
    std::printf("PATCH: FORCE_INTEGRITY old=0x%X new=0x%X cleared=%d\n",
        originalCharacteristics, patchedCharacteristics,
        (originalCharacteristics & 0x0080u) != 0 ? 1 : 0);

    // Original section data must be untouched; only headers and the appended section change.
    Bytes baseline;
    if (!LoadFile(exePath, baseline) || baseline.size() != originalLength) {
        return false;
    }
    const size_t sectionDataStart = std::min<size_t>(pe.sizeOfHeaders, originalLength);
    const bool originalsPreserved =
        std::memcmp(baseline.data() + sectionDataStart, image.data() + sectionDataStart,
            originalLength - sectionDataStart) == 0;

    if (!originalsPreserved || !SaveFile(outPath, image)) {
        std::printf("PATCH: IMPORT_PATCH=FAIL reason=original-bytes-changed-or-write\n");
        return false;
    }
    std::printf("PATCH: IMPORT_PATCH=OK descriptors=%zu new_section_rva=0x%X file_offset=0x%X raw_size=0x%X output=%s\n",
        descriptorCount, sectionRva, fileOffset, rawSize, outPath);
    return true;
}

} // namespace

int main(int argc, char** argv) {
    if (argc != 4) {
        std::printf("usage: pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe\n");
        return 2;
    }
    if (!PatchTls(argv[1])) {
        return 1;
    }
    if (!PatchImports(argv[2], argv[3])) {
        return 1;
    }
    std::printf("PATCH: ALL_OK\n");
    return 0;
}
