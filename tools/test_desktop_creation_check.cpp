#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

using PatchFn = BOOL (*)(HMODULE);

namespace {

// Maps the target PE into a private RW buffer laid out by RVA, so the code
// patcher can VirtualProtect a real page without touching the on-disk image.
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

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::printf("USAGE=test_desktop_creation_check.exe <explorer-image>\n");
        std::printf("DESKTOP_CHECK_EXIT=1\n");
        return 1;
    }

    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr)
    {
        std::printf("HOOK_DLL_LOAD_FAILED=%lu\n", GetLastError());
        std::printf("DESKTOP_CHECK_EXIT=1\n");
        return 1;
    }

    FARPROC patchProc = GetProcAddress(hooks, "Wrp81PatchDesktopCreationCheck");
    if (patchProc == nullptr)
    {
        std::printf("PATCH_EXPORT_MISSING=%lu\n", GetLastError());
        std::printf("DESKTOP_CHECK_EXIT=1\n");
        FreeLibrary(hooks);
        return 1;
    }

    PatchFn patch = nullptr;
    std::memcpy(&patch, &patchProc, sizeof(patch));

    BYTE* base = MapImage(argv[1]);
    if (base == nullptr)
    {
        std::printf("IMAGE_MAP_FAILED=%lu\n", GetLastError());
        std::printf("DESKTOP_CHECK_EXIT=1\n");
        FreeLibrary(hooks);
        return 1;
    }

    // explorer+0x3BA6C: 85 C0 74 54  test eax,eax ; je 0x3BAC4
    // The conditional jump at +0x3BA6E is the only byte pair under test.
    BYTE* target = base + 0x3BA6E;
    const BYTE before0 = target[0];
    const BYTE before1 = target[1];
    const BYTE beforePrev = target[-1];
    const BYTE beforeNext = target[2];

    const BOOL ok = patch(reinterpret_cast<HMODULE>(base));
    const BYTE after0 = target[0];
    const BYTE after1 = target[1];

    std::printf("PATCH_RESULT=%d BEFORE=%02X %02X AFTER=%02X %02X\n",
        static_cast<int>(ok), before0, before1, after0, after1);
    std::printf("NEIGHBORS_UNCHANGED=%d\n",
        (beforePrev == 0xC0 && target[-1] == 0xC0 &&
         beforeNext == 0x48 && target[2] == 0x48) ? 1 : 0);

    // Regression: InstallWrp81Hooks passes GetModuleHandleW(nullptr) as the
    // host. In this non-explorer process explorer+0x3BA6E is outside the image,
    // so the guard patch must be skipped instead of dereferencing that RVA.
    std::printf("CHECKING_NON_EXPLORER_HOST=%p\n", reinterpret_cast<void*>(GetModuleHandleW(nullptr)));
    std::fflush(stdout);
    const BOOL nonExplorerPatchResult = patch(GetModuleHandleW(nullptr));
    std::printf("NON_EXPLORER_PATCH_RESULT=%d\n", static_cast<int>(nonExplorerPatchResult));

    FARPROC rawInstall = GetProcAddress(hooks, "InstallWrp81Hooks");
    using InstallFn = BOOL (*)();
    InstallFn install = nullptr;
    std::memcpy(&install, &rawInstall, sizeof(install));
    if (install == nullptr)
    {
        std::printf("INSTALL_SYMBOL_MISSING=%lu\n", GetLastError());
        VirtualFree(base, 0, MEM_RELEASE);
        FreeLibrary(hooks);
        std::printf("DESKTOP_CHECK_EXIT=1\n");
        return 1;
    }
    std::printf("CALLING_INSTALL host=%p\n", reinterpret_cast<void*>(GetModuleHandleW(nullptr)));
    std::fflush(stdout);
    const BOOL installResult = install();
    std::printf("NON_EXPLORER_INSTALL_RESULT=%d\n", static_cast<int>(installResult));

    const int exitCode = (ok == TRUE &&
        before0 == 0x74 && before1 == 0x54 &&
        after0 == 0x90 && after1 == 0x90 &&
        beforePrev == 0xC0 && target[-1] == 0xC0 &&
        beforeNext == 0x48 && target[2] == 0x48 &&
        nonExplorerPatchResult == FALSE) ? 0 : 1;
    std::printf("DESKTOP_CHECK_EXIT=%d\n", exitCode);

    VirtualFree(base, 0, MEM_RELEASE);
    FreeLibrary(hooks);
    return exitCode;
}
