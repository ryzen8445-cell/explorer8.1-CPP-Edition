// TDD test for the log-first USER32 ordinal-2564 delay-import shim.
//
// RED condition: wrp81.dll has none of the new seams. GREEN exercises the real
// exported patch helper, formatter, decision helper and hook entry point. No
// explorer is launched and no injected code is left installed after exit.
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>

namespace {

// Kept local and byte-identical to production; this test must compile before
// the production header contains the new snapshot.
struct Wrp81Ordinal2564Snapshot {
    ULONG_PTR hwnd;
    UINT opcode;
    ULONG_PTR ret;
    DWORD error;
    char className[128];
    char targetModule[128];
    ULONG_PTR iatRva;
};

using PatchOrdinalFn = BOOL (WINAPI *)(HMODULE, const char*, WORD,
    void*, void**);
using FormatFn = size_t (WINAPI *)(const Wrp81Ordinal2564Snapshot*,
    char*, size_t);
using ShouldOverrideFn = BOOL (WINAPI *)(const Wrp81Ordinal2564Snapshot*);
using HookFn = ULONG_PTR (WINAPI *)(HWND, UINT);
using SetRealFn = void (WINAPI *)(void*);

const char kDllName[] = "ext-ms-win-ntuser-window-l1-1-4.dll";
const wchar_t kTargetClass[] = L"WindowManagementEvents";
const wchar_t kOtherClass[] = L"Wrp81OtherWindowClass";

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("USER32_ORDINAL2564_SHIM_TEST_EXIT=1\n");
    return 1;
}

LRESULT CALLBACK TestWndProc(HWND window, UINT message, WPARAM wParam,
    LPARAM lParam)
{
    return DefWindowProcW(window, message, wParam, lParam);
}

// Builds a minimal RVA-based delay descriptor whose first entry is the target
// ordinal thunk and whose second entry is a named thunk that must be untouched.
BYTE* BuildSyntheticImage()
{
    constexpr DWORD imageSize = 0x4000;
    BYTE* image = static_cast<BYTE*>(VirtualAlloc(nullptr, imageSize,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (image == nullptr) {
        return nullptr;
    }
    std::memset(image, 0, imageSize);

    IMAGE_DOS_HEADER dos = {};
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = 0x80;
    std::memcpy(image, &dos, sizeof(dos));

    IMAGE_NT_HEADERS64 nt = {};
    nt.Signature = IMAGE_NT_SIGNATURE;
    nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt.FileHeader.NumberOfSections = 1;
    nt.OptionalHeader.Magic = 0x20B;
    nt.OptionalHeader.SizeOfImage = imageSize;
    nt.OptionalHeader.SizeOfHeaders = 0x200;
    nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]
        .VirtualAddress = 0x1000;
    nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT]
        .Size = 32;
    std::memcpy(image + dos.e_lfanew, &nt, sizeof(nt));

    IMAGE_SECTION_HEADER section = {};
    std::strncpy(reinterpret_cast<char*>(section.Name), ".wrp81",
        sizeof(section.Name) - 1);
    section.VirtualAddress = 0x1000;
    section.Misc.VirtualSize = 0x3000;
    section.SizeOfRawData = 0x3000;
    section.PointerToRawData = 0x200;
    section.Characteristics = IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;
    std::memcpy(image + dos.e_lfanew + sizeof(nt), &section, sizeof(section));

    // IMAGE_DELAYLOAD_DESCRIPTOR: attrs, name, hmod, IAT, INT, bound, unload, ts.
    // The name string occupies 0x1100..0x1123; keep the IAT/INT disjoint from it.
    const DWORD descriptor[8] = {1, 0x1100, 0x1108, 0x1200,
        0x1220, 0, 0, 0};
    std::memcpy(image + 0x1000, descriptor, sizeof(descriptor));
    std::strcpy(reinterpret_cast<char*>(image + 0x1100), kDllName);

    auto* ordinalIat = reinterpret_cast<ULONG_PTR*>(image + 0x1200);
    auto* namedIat = reinterpret_cast<ULONG_PTR*>(image + 0x1208);
    *ordinalIat = 0x0000000140001000ULL;
    *namedIat = 0x0000000140002000ULL;

    auto* ordinalInt = reinterpret_cast<ULONG_PTR*>(image + 0x1220);
    auto* namedInt = reinterpret_cast<ULONG_PTR*>(image + 0x1228);
    *ordinalInt = static_cast<ULONG_PTR>(IMAGE_ORDINAL_FLAG64) | 2564;
    *namedInt = 0x1250;

    auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(image + 0x1250);
    byName->Hint = 97;
    std::strcpy(byName->Name, "ShowWindowAsync");
    return image;
}

LONG_PTR LogSize(const char* path)
{
    HANDLE file = CreateFileA(path, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return -1;
    }
    LARGE_INTEGER size = {};
    const BOOL ok = GetFileSizeEx(file, &size);
    CloseHandle(file);
    return ok ? static_cast<LONG_PTR>(size.QuadPart) : -1;
}

bool LogContainsSince(LONG_PTR start, const char* needle)
{
    HANDLE file = CreateFileA("wrp81.log", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE || start < 0) {
        return false;
    }
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= start ||
        size.QuadPart - start > 0x100000) {
        CloseHandle(file);
        return false;
    }
    LARGE_INTEGER position = {};
    position.QuadPart = start;
    if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN)) {
        CloseHandle(file);
        return false;
    }
    const DWORD bytes = static_cast<DWORD>(size.QuadPart - start);
    std::string data(bytes, '\0');
    DWORD read = 0;
    const BOOL ok = ReadFile(file, &data[0], bytes, &read, nullptr);
    CloseHandle(file);
    return ok && read == bytes && data.find(needle) != std::string::npos;
}

int g_fakeCalls = 0;
HWND g_fakeHwnd = nullptr;
UINT g_fakeOpcode = 0;

ULONG_PTR WINAPI FakeRealOrdinal2564(HWND hwnd, UINT opcode)
{
    ++g_fakeCalls;
    g_fakeHwnd = hwnd;
    g_fakeOpcode = opcode;
    SetLastError(ERROR_INVALID_PARAMETER);
    return 0;
}

int g_passthroughCalls = 0;

ULONG_PTR WINAPI FakeRealOrdinal2564Passthrough(HWND, UINT)
{
    ++g_passthroughCalls;
    SetLastError(ERROR_ACCESS_DENIED);
    return 0x123456789ABCDEF0ULL;
}

HWND CreateTargetWindow(const wchar_t* className)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = &TestWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = className;
    if (RegisterClassW(&wc) == 0 && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        return nullptr;
    }
    return CreateWindowExW(0, className, L"wrp81 ordinal-2564 test", 0,
        0, 0, 0, 0, HWND_MESSAGE, nullptr, GetModuleHandleW(nullptr), nullptr);
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    FARPROC patchProc = GetProcAddress(hooks,
        "Wrp81PatchDelayImportOrdinalSlot");
    if (patchProc == nullptr) {
        std::printf("MISSING_EXPORT=Wrp81PatchDelayImportOrdinalSlot\n");
        FreeLibrary(hooks);
        return Fail("missing ordinal delay-import patch export");
    }
    FARPROC formatProc = GetProcAddress(hooks,
        "Wrp81FormatOrdinal2564Diagnostic");
    if (formatProc == nullptr) {
        std::printf("MISSING_EXPORT=Wrp81FormatOrdinal2564Diagnostic\n");
        FreeLibrary(hooks);
        return Fail("missing ordinal-2564 formatter export");
    }
    FARPROC overrideProc = GetProcAddress(hooks,
        "Wrp81ShouldOverrideOrdinal2564");
    if (overrideProc == nullptr) {
        std::printf("MISSING_EXPORT=Wrp81ShouldOverrideOrdinal2564\n");
        FreeLibrary(hooks);
        return Fail("missing ordinal-2564 decision export");
    }
    FARPROC hookProc = GetProcAddress(hooks, "Wrp81Ordinal2564LogHook");
    if (hookProc == nullptr) {
        std::printf("MISSING_EXPORT=Wrp81Ordinal2564LogHook\n");
        FreeLibrary(hooks);
        return Fail("missing ordinal-2564 hook export");
    }
    FARPROC setRealProc = GetProcAddress(hooks, "Wrp81SetRealOrdinal2564");
    if (setRealProc == nullptr) {
        std::printf("MISSING_EXPORT=Wrp81SetRealOrdinal2564\n");
        FreeLibrary(hooks);
        return Fail("missing real-target seam export");
    }

    PatchOrdinalFn patch = nullptr;
    FormatFn format = nullptr;
    ShouldOverrideFn shouldOverride = nullptr;
    HookFn hook = nullptr;
    SetRealFn setReal = nullptr;
    std::memcpy(&patch, &patchProc, sizeof(patch));
    std::memcpy(&format, &formatProc, sizeof(format));
    std::memcpy(&shouldOverride, &overrideProc, sizeof(shouldOverride));
    std::memcpy(&hook, &hookProc, sizeof(hook));
    std::memcpy(&setReal, &setRealProc, sizeof(setReal));

    BYTE* image = BuildSyntheticImage();
    if (image == nullptr) {
        FreeLibrary(hooks);
        return Fail("allocate synthetic PE image");
    }
    HMODULE module = reinterpret_cast<HMODULE>(image);
    auto* ordinalSlot = reinterpret_cast<ULONG_PTR*>(image + 0x1200);
    auto* namedSlot = reinterpret_cast<ULONG_PTR*>(image + 0x1208);
    const ULONG_PTR ordinalBefore = *ordinalSlot;
    const ULONG_PTR namedBefore = *namedSlot;
    void* const replacement = reinterpret_cast<void*>(0x0000000140003000ULL);
    void* previous = nullptr;

    const BOOL patched = patch(module, kDllName, 2564, replacement, &previous);
    const BOOL namedUnchanged = *namedSlot == namedBefore;
    const BOOL patchCorrect = patched == TRUE &&
        previous == reinterpret_cast<void*>(ordinalBefore) &&
        *ordinalSlot == reinterpret_cast<ULONG_PTR>(replacement);
    std::printf("ORDINAL_PATCH=%d PREVIOUS=%p SLOT=%p NAMED_UNCHANGED=%d\n",
        static_cast<int>(patched), previous,
        reinterpret_cast<void*>(*ordinalSlot),
        static_cast<int>(namedUnchanged));
    if (!patchCorrect || !namedUnchanged) {
        VirtualFree(image, 0, MEM_RELEASE);
        FreeLibrary(hooks);
        return Fail("ordinal slot was not patched in isolation");
    }

    void* wrongPrevious = nullptr;
    const BOOL wrongPatched = patch(module, kDllName, 9999, replacement,
        &wrongPrevious);
    const BOOL wrongUnchanged = *ordinalSlot ==
        reinterpret_cast<ULONG_PTR>(replacement);
    std::printf("WRONG_ORDINAL_PATCH=%d SLOT_UNCHANGED=%d\n",
        static_cast<int>(wrongPatched), static_cast<int>(wrongUnchanged));
    if (wrongPatched != FALSE || !wrongUnchanged) {
        VirtualFree(image, 0, MEM_RELEASE);
        FreeLibrary(hooks);
        return Fail("wrong ordinal changed the ordinal slot");
    }

    Wrp81Ordinal2564Snapshot snapshot = {};
    snapshot.hwnd = 0x200A6;
    snapshot.opcode = 0x67;
    snapshot.ret = 0;
    snapshot.error = ERROR_INVALID_PARAMETER;
    std::strcpy(snapshot.className, "WindowManagementEvents");
    std::strcpy(snapshot.targetModule, "user32.dll#2564");
    snapshot.iatRva = 0x69D990;

    char formatted[512] = {};
    const size_t used = format(&snapshot, formatted, sizeof(formatted));
    const char* expected =
        "wrp81: ord2564 hwnd=0x00000000000200A6 "
        "class=WindowManagementEvents opcode=0x00000067 "
        "ret=0x0000000000000000 ret32=0x00000000 err=87 "
        "iat=0x69D990 target=user32.dll#2564\r\n";
    if (used != std::strlen(expected) + 1 ||
        std::strcmp(formatted, expected) != 0) {
        std::printf("FORMAT_USED=%zu FORMAT=%s\n", used, formatted);
        VirtualFree(image, 0, MEM_RELEASE);
        FreeLibrary(hooks);
        return Fail("unexpected ordinal-2564 diagnostic format");
    }

    struct OverrideCase {
        const char* className;
        ULONG_PTR ret;
        DWORD error;
        UINT opcode;
        BOOL expected;
    };
    const OverrideCase cases[] = {
        {"WindowManagementEvents", 0, ERROR_INVALID_PARAMETER, 0x67, TRUE},
        {"WindowManagementEvents", 0x0000000100000000ULL,
            ERROR_INVALID_PARAMETER, 0x67, TRUE},
        {"WindowManagementEvents", 0, ERROR_INVALID_PARAMETER, 0x01, TRUE},
        {"WindowManagementEventsX", 0, ERROR_INVALID_PARAMETER, 0x67, FALSE},
        {"Wrp81OtherWindowClass", 0, ERROR_INVALID_PARAMETER, 0x67, FALSE},
        {"WindowManagementEvents", 0, ERROR_ACCESS_DENIED, 0x67, FALSE},
        {"WindowManagementEvents", 1, ERROR_INVALID_PARAMETER, 0x67, FALSE}};
    for (const OverrideCase& item : cases) {
        std::strcpy(snapshot.className, item.className);
        snapshot.ret = item.ret;
        snapshot.error = item.error;
        snapshot.opcode = item.opcode;
        const BOOL actual = shouldOverride(&snapshot);
        std::printf("OVERRIDE_CASE class=%s ret=0x%016llX err=%lu "
            "opcode=0x%08lX expected=%d actual=%d\n",
            item.className, static_cast<unsigned long long>(item.ret),
            static_cast<unsigned long>(item.error),
            static_cast<unsigned long>(item.opcode),
            static_cast<int>(item.expected), static_cast<int>(actual));
        if (actual != item.expected) {
            VirtualFree(image, 0, MEM_RELEASE);
            FreeLibrary(hooks);
            return Fail("narrow override predicate did not match expected cases");
        }
    }
    std::printf("OVERRIDE_CASES_MATCHED=%d\n", 7);

    const HWND window = CreateTargetWindow(kTargetClass);
    if (window == nullptr) {
        VirtualFree(image, 0, MEM_RELEASE);
        FreeLibrary(hooks);
        return Fail("create WindowManagementEvents test window");
    }

    const LONG_PTR logStart = LogSize("wrp81.log");
    setReal(reinterpret_cast<void*>(&FakeRealOrdinal2564));
    HWND other = nullptr;
    auto failWithReset = [&](const char* what) {
        setReal(nullptr);
        if (other != nullptr) {
            DestroyWindow(other);
        }
        DestroyWindow(window);
        VirtualFree(image, 0, MEM_RELEASE);
        FreeLibrary(hooks);
        return Fail(what);
    };

    SetLastError(0);
    const ULONG_PTR hookRet = hook(window, 0x67);
    const DWORD hookError = GetLastError();
    std::printf("HOOK_RET=0x%016llX HOOK_ERROR=%lu FAKE_CALLS=%d "
        "FAKE_OPCODE=0x%08lX\n",
        static_cast<unsigned long long>(hookRet),
        static_cast<unsigned long>(hookError), g_fakeCalls,
        static_cast<unsigned long>(g_fakeOpcode));

    if (g_fakeCalls != 1 || g_fakeHwnd != window || g_fakeOpcode != 0x67 ||
        hookRet != 1 || hookError != 0) {
        return failWithReset("hook did not apply the narrow override");
    }
    if (!LogContainsSince(logStart,
            "class=WindowManagementEvents opcode=0x00000067")) {
        return failWithReset("hook log missing class or opcode");
    }
    if (!LogContainsSince(logStart,
            "ret=0x0000000000000000 ret32=0x00000000 err=87")) {
        return failWithReset("hook log missing real return or captured error");
    }
    if (!LogContainsSince(logStart,
            "wrp81: ord2564 override applied class=WindowManagementEvents "
            "opcode=0x00000067 ret32=0x00000000 err=87 -> "
            "ret=0x0000000000000001 err=0")) {
        return failWithReset("hook log missing narrow override line");
    }

    other = CreateTargetWindow(kOtherClass);
    if (other == nullptr) {
        return failWithReset("create non-target test window");
    }
    g_passthroughCalls = 0;
    const LONG_PTR passthroughLogStart = LogSize("wrp81.log");
    setReal(reinterpret_cast<void*>(&FakeRealOrdinal2564Passthrough));
    SetLastError(0);
    const ULONG_PTR passthroughRet = hook(other, 0x67);
    const DWORD passthroughError = GetLastError();
    std::printf("PASSTHROUGH_RET=0x%016llX PASSTHROUGH_ERROR=%lu "
        "PASSTHROUGH_CALLS=%d\n",
        static_cast<unsigned long long>(passthroughRet),
        static_cast<unsigned long>(passthroughError), g_passthroughCalls);
    if (g_passthroughCalls != 1 ||
        passthroughRet != 0x123456789ABCDEF0ULL ||
        passthroughError != ERROR_ACCESS_DENIED) {
        return failWithReset("non-target hook did not preserve real return");
    }
    if (LogContainsSince(passthroughLogStart,
            "wrp81: ord2564 override applied")) {
        return failWithReset("override applied to non-target window");
    }

    setReal(nullptr);
    DestroyWindow(other);
    DestroyWindow(window);
    VirtualFree(image, 0, MEM_RELEASE);
    FreeLibrary(hooks);
    std::printf("USER32_ORDINAL2564_SHIM_TEST_EXIT=0\n");
    return 0;
}
