#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

using PatchFn = BOOL (*)(HMODULE, const char*, const char*, void*, void**);
using StubFn = DWORD (WINAPI*)();

namespace {

// Maps a PE file into a private RW buffer laid out by RVA, so the patcher can
// walk descriptor RVAs and WriteIatSlot can VirtualProtect the target page.
BYTE* MapImage(const char* path)
{
    HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return nullptr;
    }
    const DWORD fileSize = GetFileSize(file, nullptr);
    std::vector<BYTE> raw(fileSize);
    DWORD bytesRead = 0;
    const bool readOk = ReadFile(file, raw.data(), fileSize, &bytesRead, nullptr) != FALSE;
    CloseHandle(file);
    if (!readOk || bytesRead != fileSize || fileSize < sizeof(IMAGE_DOS_HEADER)) {
        return nullptr;
    }

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return nullptr;
    }

    auto* image = static_cast<BYTE*>(VirtualAlloc(nullptr, nt->OptionalHeader.SizeOfImage,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (image == nullptr) {
        return nullptr;
    }
    const DWORD headerBytes = std::min<DWORD>(fileSize, nt->OptionalHeader.SizeOfHeaders);
    std::memcpy(image, raw.data(), headerBytes);

    IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if (section->SizeOfRawData == 0 || section->PointerToRawData == 0) {
            continue;
        }
        if (static_cast<DWORD64>(section->PointerToRawData) + section->SizeOfRawData > fileSize) {
            continue;
        }
        std::memcpy(image + section->VirtualAddress,
            raw.data() + section->PointerToRawData, section->SizeOfRawData);
    }
    return image;
}

// Derives the expected delay-import slot from the image itself instead of
// hard-coding an RVA for one explorer build. Also returns the next two slots
// so the test can prove only the selected entry was rewritten.
bool FindDelaySlot(BYTE* base, const char* dllName, const char* functionName,
    ULONG_PTR** slot, ULONG_PTR** nextSlot, ULONG_PTR** thirdSlot)
{
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY& directory =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (directory.VirtualAddress == 0 || directory.Size < 32) {
        return false;
    }

    for (DWORD d = 0; d + 32 <= directory.Size; d += 32) {
        auto* desc = reinterpret_cast<DWORD*>(base + directory.VirtualAddress + d);
        const DWORD nameRva = desc[1];
        if (nameRva == 0) {
            break;
        }
        if (_stricmp(reinterpret_cast<const char*>(base + nameRva), dllName) != 0) {
            continue;
        }

        auto* lookup = reinterpret_cast<ULONG_PTR*>(base + desc[4]);
        auto* iat = reinterpret_cast<ULONG_PTR*>(base + desc[3]);

        DWORD count = 0;
        while (lookup[count] != 0) {
            ++count;
        }
        for (DWORD i = 0; i < count; ++i) {
            const ULONG_PTR entry = lookup[i];
            if ((entry & IMAGE_ORDINAL_FLAG64) != 0) {
                continue;
            }
            auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(base + entry);
            if (std::strcmp(byName->Name, functionName) != 0) {
                continue;
            }
            if (i + 2 >= count) {
                return false;
            }
            *slot = &iat[i];
            *nextSlot = &iat[i + 1];
            *thirdSlot = &iat[i + 2];
            return true;
        }
    }
    return false;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::printf("USAGE=test_delay_import_patch.exe <explorer-image>\n");
        std::printf("DELAY_PATCH_EXIT=1\n");
        return 1;
    }

    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr)
    {
        std::printf("HOOK_DLL_LOAD_FAILED=%lu\n", GetLastError());
        std::printf("DELAY_PATCH_EXIT=1\n");
        return 1;
    }

    FARPROC patchProc = GetProcAddress(hooks, "Wrp81PatchDelayImportSlot");
    if (patchProc == nullptr)
    {
        std::printf("PATCH_EXPORT_MISSING=%lu\n", GetLastError());
        std::printf("DELAY_PATCH_EXIT=1\n");
        FreeLibrary(hooks);
        return 1;
    }

    FARPROC stubProc = GetProcAddress(hooks, "Wrp81SqmLanguageProfileDataStub");
    if (stubProc == nullptr)
    {
        std::printf("STUB_EXPORT_MISSING=%lu\n", GetLastError());
        std::printf("DELAY_PATCH_EXIT=1\n");
        FreeLibrary(hooks);
        return 1;
    }

    PatchFn patch = nullptr;
    std::memcpy(&patch, &patchProc, sizeof(patch));
    StubFn stub = nullptr;
    std::memcpy(&stub, &stubProc, sizeof(stub));
    const DWORD stubResult = stub();
    std::printf("STUB_EXPORT=%p STUB_RESULT=%lu\n",
        reinterpret_cast<void*>(stubProc), static_cast<unsigned long>(stubResult));

    BYTE* base = MapImage(argv[1]);
    if (base == nullptr)
    {
        std::printf("IMAGE_MAP_FAILED=%lu\n", GetLastError());
        std::printf("DELAY_PATCH_EXIT=1\n");
        FreeLibrary(hooks);
        return 1;
    }
    HMODULE image = reinterpret_cast<HMODULE>(base);

    ULONG_PTR* slot = nullptr;
    ULONG_PTR* nextSlot = nullptr;
    ULONG_PTR* thirdSlot = nullptr;
    if (!FindDelaySlot(base, "Bcp47Langs.dll", "SqmLanguageProfileData",
            &slot, &nextSlot, &thirdSlot))
    {
        std::printf("DELAY_SLOT_NOT_FOUND=1\n");
        std::printf("DELAY_PATCH_EXIT=1\n");
        VirtualFree(base, 0, MEM_RELEASE);
        FreeLibrary(hooks);
        return 1;
    }

    const ULONG_PTR before = *slot;
    const ULONG_PTR nextBefore = *nextSlot;
    const ULONG_PTR thirdBefore = *thirdSlot;

    void* previous = nullptr;
    const BOOL ok = patch(image, "Bcp47Langs.dll", "SqmLanguageProfileData",
        reinterpret_cast<void*>(stub), &previous);
    const ULONG_PTR after = *slot;

    std::printf("PATCH_RESULT=%d BEFORE=%p PREVIOUS=%p AFTER=%p\n",
        static_cast<int>(ok), reinterpret_cast<void*>(before), previous,
        reinterpret_cast<void*>(after));
    std::printf("NEIGHBORS_UNCHANGED=%d\n",
        (*nextSlot == nextBefore && *thirdSlot == thirdBefore) ? 1 : 0);

    const int exitCode = (stubResult == 0 && ok == TRUE &&
        before == reinterpret_cast<ULONG_PTR>(previous) &&
        after == reinterpret_cast<ULONG_PTR>(stub) &&
        *nextSlot == nextBefore && *thirdSlot == thirdBefore) ? 0 : 1;
    std::printf("DELAY_PATCH_EXIT=%d\n", exitCode);

    VirtualFree(base, 0, MEM_RELEASE);
    FreeLibrary(hooks);
    return exitCode;
}
