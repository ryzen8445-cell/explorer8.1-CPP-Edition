// Process-local compatibility patch for the Windows 8.1 x64 uxtheme.dll
// (6.3.9600.17415) staged next to explorer.exe via explorer.exe.local.
//
// Why this exists:
//  * Win8.1 uxtheme imports ntdll ordinal 6 (SbtLogDllMapping) and ordinal 1
//    (AitLogFeatureUsageByApp). Those ordinal-only ntdll exports were removed
//    in Windows 10, so the loader fails with STATUS_ORDINAL_NOT_FOUND.
//    We patch the four call sites to skip those telemetry hooks and retarget
//    the two import thunks at an existing harmless named ntdll import so the
//    loader can resolve the image. The IAT slots are no longer called.
//  * Windows 10 dxgi.dll statically imports OpenThemeDataForDpi from
//    UxTheme.dll. Win8.1 uxtheme does not export that name. We append a new
//    export section that copies the export directory and adds
//    OpenThemeDataForDpi as an alias of OpenThemeData (extra DPI argument is
//    ignored on x64).
//
// The source binary is checked byte-for-byte at every patched location so a
// different uxtheme build fails the build instead of silently mispatching.

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct SectionInfo {
    size_t headerOffset = 0;
    std::string name;
    uint32_t virtualSize = 0;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawPointer = 0;
};

struct ExportName {
    std::string name;
    uint16_t ordinalIndex = 0;
};

bool Fail(const char* message) {
    std::fprintf(stderr, "PATCH_UXTHEME81_ERROR: %s\n", message);
    return false;
}

uint16_t Read16(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint16_t>(data[offset]) |
           static_cast<uint16_t>(static_cast<uint16_t>(data[offset + 1]) << 8);
}

uint32_t Read32(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint32_t>(data[offset]) |
           (static_cast<uint32_t>(data[offset + 1]) << 8) |
           (static_cast<uint32_t>(data[offset + 2]) << 16) |
           (static_cast<uint32_t>(data[offset + 3]) << 24);
}

uint64_t Read64(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint64_t>(Read32(data, offset)) |
           (static_cast<uint64_t>(Read32(data, offset + 4)) << 32);
}

void Write16(std::vector<uint8_t>& data, size_t offset, uint16_t value) {
    data[offset] = static_cast<uint8_t>(value & 0xFF);
    data[offset + 1] = static_cast<uint8_t>((value >> 8) & 0xFF);
}

void Write32(std::vector<uint8_t>& data, size_t offset, uint32_t value) {
    data[offset] = static_cast<uint8_t>(value & 0xFF);
    data[offset + 1] = static_cast<uint8_t>((value >> 8) & 0xFF);
    data[offset + 2] = static_cast<uint8_t>((value >> 16) & 0xFF);
    data[offset + 3] = static_cast<uint8_t>((value >> 24) & 0xFF);
}

void Write64(std::vector<uint8_t>& data, size_t offset, uint64_t value) {
    Write32(data, offset, static_cast<uint32_t>(value & 0xFFFFFFFFu));
    Write32(data, offset + 4, static_cast<uint32_t>(value >> 32));
}

uint32_t AlignUp(uint32_t value, uint32_t alignment) {
    if (alignment == 0) {
        return value;
    }
    const uint32_t remainder = value % alignment;
    return remainder == 0 ? value : value + (alignment - remainder);
}

bool ReadFile(const char* path, std::vector<uint8_t>& out) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        return false;
    }
    const std::streamoff size = stream.tellg();
    if (size <= 0) {
        return false;
    }
    out.resize(static_cast<size_t>(size));
    stream.seekg(0, std::ios::beg);
    stream.read(reinterpret_cast<char*>(out.data()), size);
    return static_cast<bool>(stream);
}

bool WriteFile(const char* path, const std::vector<uint8_t>& data) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream) {
        return false;
    }
    stream.write(reinterpret_cast<const char*>(data.data()),
                 static_cast<std::streamsize>(data.size()));
    return static_cast<bool>(stream);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 3) {
        std::fprintf(stderr, "usage: %s <win81-uxtheme.dll> <output-uxtheme.dll>\n", argv[0]);
        return 2;
    }

    std::vector<uint8_t> image;
    if (!ReadFile(argv[1], image)) {
        return Fail("cannot read input uxtheme.dll") ? 1 : 1;
    }
    if (image.size() < 0x400 || image[0] != 'M' || image[1] != 'Z') {
        return Fail("input is not a PE image") ? 1 : 1;
    }

    const size_t peOffset = Read32(image, 0x3C);
    if (peOffset + 24 > image.size() || std::memcmp(image.data() + peOffset, "PE\0\0", 4) != 0) {
        return Fail("missing PE signature") ? 1 : 1;
    }
    const uint16_t machine = Read16(image, peOffset + 4);
    const uint16_t numberOfSections = Read16(image, peOffset + 6);
    const uint16_t optionalHeaderSize = Read16(image, peOffset + 20);
    const size_t optionalOffset = peOffset + 24;
    if (machine != IMAGE_FILE_MACHINE_AMD64) {
        return Fail("expected x64 PE image") ? 1 : 1;
    }
    if (optionalOffset + optionalHeaderSize > image.size() ||
        optionalHeaderSize < 120 ||
        Read16(image, optionalOffset) != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return Fail("invalid PE32+ optional header") ? 1 : 1;
    }

    const uint32_t sectionAlignment = Read32(image, optionalOffset + 32);
    const uint32_t fileAlignment = Read32(image, optionalOffset + 36);
    const uint32_t sizeOfImageOffset = optionalOffset + 56;
    const uint32_t sizeOfHeaders = Read32(image, optionalOffset + 60);
    const uint32_t dataDirOffset = optionalOffset + 112;
    const size_t sectionTableOffset = optionalOffset + optionalHeaderSize;
    if (sectionAlignment == 0 || fileAlignment == 0 ||
        sectionTableOffset + static_cast<size_t>(numberOfSections) * 40 > image.size()) {
        return Fail("invalid section table") ? 1 : 1;
    }

    std::vector<SectionInfo> sections;
    sections.reserve(numberOfSections);
    for (uint16_t i = 0; i < numberOfSections; ++i) {
        const size_t header = sectionTableOffset + static_cast<size_t>(i) * 40;
        SectionInfo info;
        info.headerOffset = header;
        char name[9] = {};
        std::memcpy(name, image.data() + header, 8);
        info.name = name;
        info.virtualSize = Read32(image, header + 8);
        info.virtualAddress = Read32(image, header + 12);
        info.rawSize = Read32(image, header + 16);
        info.rawPointer = Read32(image, header + 20);
        if (info.rawPointer + info.rawSize > image.size()) {
            return Fail("section extends past end of input") ? 1 : 1;
        }
        sections.push_back(info);
    }

    auto rvaToOffset = [&](uint32_t rva, size_t& offset) -> bool {
        for (const SectionInfo& section : sections) {
            const uint32_t span = std::max(section.virtualSize, section.rawSize);
            if (rva >= section.virtualAddress &&
                rva < section.virtualAddress + span) {
                const uint32_t delta = rva - section.virtualAddress;
                if (delta >= section.rawSize) {
                    return false;
                }
                offset = static_cast<size_t>(section.rawPointer) + delta;
                return offset < image.size();
            }
        }
        return false;
    };

    auto readCStringAtRva = [&](uint32_t rva, std::string& out) -> bool {
        size_t offset = 0;
        if (!rvaToOffset(rva, offset)) {
            return false;
        }
        out.clear();
        while (offset < image.size() && image[offset] != 0) {
            if (out.size() > 512) {
                return false;
            }
            out.push_back(static_cast<char>(image[offset++]));
        }
        return offset < image.size();
    };

    // ---------------------------------------------------------------------
    // 1. Patch ntdll ordinal imports and their call sites.
    // ---------------------------------------------------------------------
    struct CallPatch {
        uint32_t rva;
        uint32_t expectedIatRva;
    };
    const CallPatch callPatches[] = {
        {0x41A6A, 0x1181B8},  // SbtLogDllMapping -> return false
        {0xA9944, 0x1181C0},  // AitLogFeatureUsageByApp -> return 0
        {0xACC49, 0x1181C0},  // AitLogFeatureUsageByApp -> return 0
        {0xACC68, 0x1181C0},  // AitLogFeatureUsageByApp -> return 0
    };
    for (const CallPatch& patch : callPatches) {
        size_t offset = 0;
        if (!rvaToOffset(patch.rva, offset) || offset + 6 > image.size()) {
            return Fail("call site RVA is not mapped") ? 1 : 1;
        }
        if (image[offset] != 0xFF || image[offset + 1] != 0x15) {
            return Fail("unexpected call instruction bytes at patched RVA") ? 1 : 1;
        }
        const int32_t displacement = static_cast<int32_t>(Read32(image, offset + 2));
        const uint64_t target = static_cast<uint64_t>(patch.rva) + 6 +
                                static_cast<uint64_t>(static_cast<int64_t>(displacement));
        if (target != patch.expectedIatRva) {
            return Fail("call site does not reference expected ntdll IAT slot") ? 1 : 1;
        }
        // xor eax, eax; nop x4
        const uint8_t replacement[6] = {0x31, 0xC0, 0x90, 0x90, 0x90, 0x90};
        std::memcpy(image.data() + offset, replacement, sizeof(replacement));
    }

    const uint32_t importRva = Read32(image, dataDirOffset + 8);
    const uint32_t importSize = Read32(image, dataDirOffset + 12);
    if (importRva == 0 || importSize == 0) {
        return Fail("missing import directory") ? 1 : 1;
    }
    size_t importOffset = 0;
    if (!rvaToOffset(importRva, importOffset)) {
        return Fail("unmapped import directory") ? 1 : 1;
    }

    bool ntdllFound = false;
    for (size_t desc = importOffset; desc + 20 <= image.size(); desc += 20) {
        const uint32_t originalFirstThunk = Read32(image, desc);
        const uint32_t nameRva = Read32(image, desc + 12);
        const uint32_t firstThunk = Read32(image, desc + 16);
        if (nameRva == 0) {
            break;
        }
        std::string dllName;
        if (!readCStringAtRva(nameRva, dllName)) {
            return Fail("unreadable import DLL name") ? 1 : 1;
        }
        if (dllName != "ntdll.dll") {
            continue;
        }
        ntdllFound = true;

        const uint32_t lookupRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
        size_t lookupOffset = 0;
        size_t iatOffset = 0;
        if (!rvaToOffset(lookupRva, lookupOffset) ||
            !rvaToOffset(firstThunk, iatOffset)) {
            return Fail("unmapped ntdll thunk table") ? 1 : 1;
        }

        bool foundOrdinal1 = false;
        bool foundOrdinal6 = false;
        bool foundNamedThunk = false;
        uint64_t namedThunkValue = 0;
        for (size_t index = 0;; ++index) {
            const size_t entryOffset = lookupOffset + index * 8;
            if (entryOffset + 8 > image.size()) {
                return Fail("unterminated ntdll import lookup table") ? 1 : 1;
            }
            const uint64_t value = Read64(image, entryOffset);
            if (value == 0) {
                break;
            }
            const bool isOrdinal = (value & 0x8000000000000000ull) != 0;
            if (isOrdinal) {
                const uint16_t ordinal = static_cast<uint16_t>(value & 0xFFFFu);
                if (ordinal == 1) {
                    foundOrdinal1 = true;
                } else if (ordinal == 6) {
                    foundOrdinal6 = true;
                }
            } else if (!foundNamedThunk) {
                std::string importName;
                size_t hintNameOffset = 0;
                if (!rvaToOffset(static_cast<uint32_t>(value), hintNameOffset) ||
                    hintNameOffset + 2 >= image.size()) {
                    return Fail("invalid ntdll named import") ? 1 : 1;
                }
                const size_t nameStart = hintNameOffset + 2;
                size_t cursor = nameStart;
                while (cursor < image.size() && image[cursor] != 0) {
                    importName.push_back(static_cast<char>(image[cursor++]));
                }
                if (importName == "NtQueryInformationToken") {
                    foundNamedThunk = true;
                    namedThunkValue = value;
                }
            }
            (void)iatOffset;
        }
        if (!foundOrdinal1 || !foundOrdinal6 || !foundNamedThunk) {
            return Fail("expected ntdll ordinal 1/6 and NtQueryInformationToken imports") ? 1 : 1;
        }

        bool replaced1 = false;
        bool replaced6 = false;
        for (size_t index = 0;; ++index) {
            const size_t entryOffset = lookupOffset + index * 8;
            const uint64_t value = Read64(image, entryOffset);
            if (value == 0) {
                break;
            }
            if ((value & 0x8000000000000000ull) == 0) {
                continue;
            }
            const uint16_t ordinal = static_cast<uint16_t>(value & 0xFFFFu);
            if (ordinal != 1 && ordinal != 6) {
                continue;
            }
            // Point both the lookup entry and initial IAT entry at the valid
            // named NtQueryInformationToken import. The call sites using
            // these slots were bypassed above, so the resolved pointer is
            // never invoked.
            Write64(image, entryOffset, namedThunkValue);
            Write64(image, iatOffset + index * 8, namedThunkValue);
            if (ordinal == 1) {
                replaced1 = true;
            } else {
                replaced6 = true;
            }
        }
        if (!replaced1 || !replaced6) {
            return Fail("failed to replace both ntdll ordinal imports") ? 1 : 1;
        }
        break;
    }
    if (!ntdllFound) {
        return Fail("ntdll import descriptor not found") ? 1 : 1;
    }

    // ---------------------------------------------------------------------
    // 2. Add OpenThemeDataForDpi export alias in a new .edata section.
    // ---------------------------------------------------------------------
    const uint32_t exportRva = Read32(image, dataDirOffset + 0);
    const uint32_t exportSize = Read32(image, dataDirOffset + 4);
    if (exportRva == 0 || exportSize == 0) {
        return Fail("missing export directory") ? 1 : 1;
    }
    size_t exportOffset = 0;
    if (!rvaToOffset(exportRva, exportOffset) || exportOffset + 40 > image.size()) {
        return Fail("unmapped export directory") ? 1 : 1;
    }

    const uint32_t exportCharacteristics = Read32(image, exportOffset + 0);
    const uint32_t exportTimeDateStamp = Read32(image, exportOffset + 4);
    const uint32_t exportMajorVersion = Read16(image, exportOffset + 8);
    const uint32_t exportMinorVersion = Read16(image, exportOffset + 10);
    const uint32_t exportNameRva = Read32(image, exportOffset + 12);
    const uint32_t exportBase = Read32(image, exportOffset + 16);
    const uint32_t numberOfFunctions = Read32(image, exportOffset + 20);
    const uint32_t numberOfNames = Read32(image, exportOffset + 24);
    const uint32_t addressOfFunctionsRva = Read32(image, exportOffset + 28);
    const uint32_t addressOfNamesRva = Read32(image, exportOffset + 32);
    const uint32_t addressOfNameOrdinalsRva = Read32(image, exportOffset + 36);

    if (exportBase != 1 || numberOfFunctions != 181 || numberOfNames != 84) {
        return Fail("unexpected uxtheme export table geometry") ? 1 : 1;
    }

    size_t functionsOffset = 0;
    size_t namesOffset = 0;
    size_t ordinalsOffset = 0;
    if (!rvaToOffset(addressOfFunctionsRva, functionsOffset) ||
        !rvaToOffset(addressOfNamesRva, namesOffset) ||
        !rvaToOffset(addressOfNameOrdinalsRva, ordinalsOffset)) {
        return Fail("unmapped export tables") ? 1 : 1;
    }

    std::vector<uint32_t> functions(numberOfFunctions);
    for (uint32_t i = 0; i < numberOfFunctions; ++i) {
        functions[i] = Read32(image, functionsOffset + static_cast<size_t>(i) * 4);
    }

    std::vector<ExportName> names;
    names.reserve(numberOfNames + 1);
    for (uint32_t i = 0; i < numberOfNames; ++i) {
        const uint32_t nameRva = Read32(image, namesOffset + static_cast<size_t>(i) * 4);
        const uint16_t ordinalIndex =
            Read16(image, ordinalsOffset + static_cast<size_t>(i) * 2);
        std::string name;
        if (!readCStringAtRva(nameRva, name) || ordinalIndex >= numberOfFunctions) {
            return Fail("invalid existing export name") ? 1 : 1;
        }
        names.push_back({name, ordinalIndex});
    }
    if (!std::is_sorted(names.begin(), names.end(),
                        [](const ExportName& a, const ExportName& b) {
                            return a.name < b.name;
                        })) {
        return Fail("existing export names are not sorted") ? 1 : 1;
    }

    uint16_t openThemeDataOrdinalIndex = 0;
    bool foundOpenThemeData = false;
    for (const ExportName& entry : names) {
        if (entry.name == "OpenThemeDataForDpi") {
            return Fail("OpenThemeDataForDpi already present") ? 1 : 1;
        }
        if (entry.name == "OpenThemeData") {
            openThemeDataOrdinalIndex = entry.ordinalIndex;
            foundOpenThemeData = true;
        }
    }
    if (!foundOpenThemeData || openThemeDataOrdinalIndex != 176) {
        return Fail("OpenThemeData export ordinal changed") ? 1 : 1;
    }

    std::string moduleName;
    if (!readCStringAtRva(exportNameRva, moduleName)) {
        return Fail("unreadable export module name") ? 1 : 1;
    }

    const std::string newExportName = "OpenThemeDataForDpi";
    ExportName newEntry{newExportName, openThemeDataOrdinalIndex};
    auto insertPosition = std::lower_bound(
        names.begin(), names.end(), newEntry,
        [](const ExportName& a, const ExportName& b) { return a.name < b.name; });
    names.insert(insertPosition, newEntry);

    const uint32_t newNumberOfNames = static_cast<uint32_t>(names.size());

    // Find the last section by RVA to place the new section after it.
    const SectionInfo* lastSection = &sections.front();
    for (const SectionInfo& section : sections) {
        if (section.virtualAddress > lastSection->virtualAddress) {
            lastSection = &section;
        }
    }
    const uint32_t newSectionRva =
        AlignUp(lastSection->virtualAddress + lastSection->virtualSize, sectionAlignment);
    const uint32_t newRawPointer = AlignUp(static_cast<uint32_t>(image.size()), fileAlignment);

    // Layout of the new export section (all offsets relative to newSectionRva).
    const uint32_t offExportDir = 0;
    const uint32_t offFunctions = 40;
    const uint32_t offNames = offFunctions + numberOfFunctions * 4;
    const uint32_t offOrdinals = offNames + newNumberOfNames * 4;
    const uint32_t offStrings = AlignUp(offOrdinals + newNumberOfNames * 2, 2);
    const uint32_t offModuleName = offStrings;
    uint32_t offNextString = offModuleName + static_cast<uint32_t>(moduleName.size()) + 1;

    std::vector<uint32_t> nameStringOffsets;
    nameStringOffsets.reserve(names.size());
    for (const ExportName& entry : names) {
        nameStringOffsets.push_back(offNextString);
        offNextString += static_cast<uint32_t>(entry.name.size()) + 1;
    }
    const uint32_t newExportDataSize = offNextString;
    const uint32_t newRawSize = AlignUp(newExportDataSize, fileAlignment);
    const uint32_t newVirtualSize = newExportDataSize;

    if (sectionTableOffset + static_cast<size_t>(numberOfSections + 1) * 40 > sizeOfHeaders ||
        sectionTableOffset + static_cast<size_t>(numberOfSections + 1) * 40 > image.size()) {
        return Fail("no room for an additional section header") ? 1 : 1;
    }

    std::vector<uint8_t> newSection(newRawSize, 0);
    Write32(newSection, offExportDir + 0, exportCharacteristics);
    Write32(newSection, offExportDir + 4, exportTimeDateStamp);
    Write16(newSection, offExportDir + 8, static_cast<uint16_t>(exportMajorVersion));
    Write16(newSection, offExportDir + 10, static_cast<uint16_t>(exportMinorVersion));
    Write32(newSection, offExportDir + 12, newSectionRva + offModuleName);
    Write32(newSection, offExportDir + 16, exportBase);
    Write32(newSection, offExportDir + 20, numberOfFunctions);
    Write32(newSection, offExportDir + 24, newNumberOfNames);
    Write32(newSection, offExportDir + 28, newSectionRva + offFunctions);
    Write32(newSection, offExportDir + 32, newSectionRva + offNames);
    Write32(newSection, offExportDir + 36, newSectionRva + offOrdinals);

    for (uint32_t i = 0; i < numberOfFunctions; ++i) {
        Write32(newSection, offFunctions + static_cast<size_t>(i) * 4, functions[i]);
    }
    for (uint32_t i = 0; i < newNumberOfNames; ++i) {
        Write32(newSection, offNames + static_cast<size_t>(i) * 4,
                newSectionRva + nameStringOffsets[i]);
        Write16(newSection, offOrdinals + static_cast<size_t>(i) * 2,
                names[i].ordinalIndex);
    }

    std::memcpy(newSection.data() + offModuleName, moduleName.c_str(), moduleName.size() + 1);
    for (size_t i = 0; i < names.size(); ++i) {
        std::memcpy(newSection.data() + nameStringOffsets[i], names[i].name.c_str(),
                    names[i].name.size() + 1);
    }

    const uint32_t newSizeOfImage =
        newSectionRva + AlignUp(newVirtualSize, sectionAlignment);
    const size_t newHeaderOffset =
        sectionTableOffset + static_cast<size_t>(numberOfSections) * 40;
    std::memset(image.data() + newHeaderOffset, 0, 40);
    std::memcpy(image.data() + newHeaderOffset, ".edata", 6);
    Write32(image, newHeaderOffset + 8, newVirtualSize);
    Write32(image, newHeaderOffset + 12, newSectionRva);
    Write32(image, newHeaderOffset + 16, newRawSize);
    Write32(image, newHeaderOffset + 20, newRawPointer);
    Write32(image, newHeaderOffset + 24, 0);
    Write32(image, newHeaderOffset + 28, 0);
    Write16(image, newHeaderOffset + 32, 0);
    Write16(image, newHeaderOffset + 34, 0);
    Write32(image, newHeaderOffset + 36,
            IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);

    Write16(image, peOffset + 6, static_cast<uint16_t>(numberOfSections + 1));
    Write32(image, sizeOfImageOffset, newSizeOfImage);
    Write32(image, dataDirOffset + 0, newSectionRva);
    Write32(image, dataDirOffset + 4, newVirtualSize);

    if (image.size() < newRawPointer) {
        image.resize(newRawPointer, 0);
    }
    image.insert(image.end(), newSection.begin(), newSection.end());

    if (!WriteFile(argv[2], image)) {
        return Fail("cannot write patched uxtheme.dll") ? 1 : 1;
    }

    std::printf("PATCH_UXTHEME81=OK calls_patched=4 ordinals_replaced=1,6 "
                "ordinal_import_target=NtQueryInformationToken "
                "export_added=OpenThemeDataForDpi alias_of=OpenThemeData#177 "
                "section=.edata rva=0x%X vsize=0x%X raw=0x%X out_bytes=%zu\n",
                newSectionRva, newVirtualSize, newRawPointer, image.size());
    return 0;
}
