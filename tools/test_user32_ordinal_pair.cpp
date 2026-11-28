// TDD test for paired USER32 ordinal-2564 / ordinal-2567 behavior.
//
// RED condition: wrp81.dll has none of the new paired decision exports. GREEN
// exercises the real exported helpers loaded from the built DLL. No explorer is
// launched and no process state outside this test is changed.
#include <windows.h>

#include <cstdio>
#include <cstring>

namespace {

using Decide2564Fn = int (WINAPI *)(int, ULONG_PTR, DWORD, BOOL, BOOL);
using Decide2567Fn = ULONG_PTR (WINAPI *)(int, ULONG_PTR, DWORD, ULONG_PTR,
    ULONG_PTR, ULONG_PTR*, ULONG_PTR*, DWORD*);
using GetStageFn = int (WINAPI *)();
using ResetFn = void (WINAPI *)();
using Hook2564Fn = ULONG_PTR (WINAPI *)(HWND, UINT);
using Hook2567Fn = ULONG_PTR (WINAPI *)(ULONG_PTR, ULONG_PTR);
using SetRealFn = void (WINAPI *)(void*);
using InstallFn = BOOL (WINAPI *)(HMODULE);
using GetHookStateFn = LONG (WINAPI *)();

const char kDelayDllName[] = "ext-ms-win-ntuser-window-l1-1-4.dll";
const wchar_t kTargetClass[] = L"WindowManagementEvents";

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("ORDINAL_PAIR_TEST_EXIT=1\n");
    return 1;
}

template <typename Fn>
Fn LoadExport(HMODULE module, const char* name)
{
    FARPROC proc = GetProcAddress(module, name);
    if (proc == nullptr) {
        std::printf("MISSING_EXPORT=%s\n", name);
        return nullptr;
    }
    Fn fn = nullptr;
    std::memcpy(&fn, &proc, sizeof(fn));
    return fn;
}

LRESULT CALLBACK TestWndProc(HWND window, UINT message, WPARAM wParam,
    LPARAM lParam)
{
    return DefWindowProcW(window, message, wParam, lParam);
}

HWND CreateTargetWindow()
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = &TestWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = kTargetClass;
    if (RegisterClassW(&wc) == 0 &&
        GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        return nullptr;
    }
    return CreateWindowExW(0, kTargetClass, L"wrp81 ordinal pair test", 0,
        0, 0, 1, 1, HWND_MESSAGE, nullptr, GetModuleHandleW(nullptr), nullptr);
}

// Minimal delay-import image with ordinal 2564 at IAT 0x1200 and ordinal 2567
// at IAT 0x1208, sharing one descriptor and adjacent INT entries.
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

    const DWORD descriptor[8] = {1, 0x1100, 0x1108, 0x1200,
        0x1220, 0, 0, 0};
    std::memcpy(image + 0x1000, descriptor, sizeof(descriptor));
    std::strcpy(reinterpret_cast<char*>(image + 0x1100), kDelayDllName);

    auto* iat = reinterpret_cast<ULONG_PTR*>(image + 0x1200);
    iat[0] = 0x0000000140001000ULL;
    iat[1] = 0x0000000140002000ULL;

    auto* intel = reinterpret_cast<ULONG_PTR*>(image + 0x1220);
    intel[0] = static_cast<ULONG_PTR>(IMAGE_ORDINAL_FLAG64) | 2564;
    intel[1] = static_cast<ULONG_PTR>(IMAGE_ORDINAL_FLAG64) | 2567;
    return image;
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA("wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    Decide2564Fn decide2564 = LoadExport<Decide2564Fn>(hooks,
        "Wrp81DecideOrdinal2564Stage");
    if (decide2564 == nullptr) {
        return Fail("missing Wrp81DecideOrdinal2564Stage");
    }
    Decide2567Fn decide2567 = LoadExport<Decide2567Fn>(hooks,
        "Wrp81DecideOrdinal2567");
    if (decide2567 == nullptr) {
        return Fail("missing Wrp81DecideOrdinal2567");
    }
    GetStageFn getStage = LoadExport<GetStageFn>(hooks,
        "Wrp81GetOrdinalPairStage");
    if (getStage == nullptr) {
        return Fail("missing Wrp81GetOrdinalPairStage");
    }
    ResetFn reset = LoadExport<ResetFn>(hooks,
        "Wrp81ResetOrdinalPairState");
    if (reset == nullptr) {
        return Fail("missing Wrp81ResetOrdinalPairState");
    }
    std::printf("ORDINAL_PAIR_EXPORT_OK=1\n");

    reset();
    if (getStage() != 0) {
        return Fail("initial stage");
    }

    if (decide2564(0, 0, ERROR_INVALID_PARAMETER, TRUE, TRUE) != 1) {
        return Fail("2564 err87 real available activates emulation");
    }
    if (decide2564(0, 0, ERROR_INVALID_PARAMETER, TRUE, FALSE) != 1) {
        return Fail("2564 absent ordinal activates emulation");
    }
    if (decide2564(0, 1, 0, TRUE, TRUE) != 2) {
        return Fail("2564 real success");
    }
    if (decide2564(0, 0, ERROR_INVALID_PARAMETER, FALSE, TRUE) != 0) {
        return Fail("2564 non-WME caller keeps prior stage");
    }

    ULONG_PTR storedMask = 0;
    ULONG_PTR storedFlags = 0;
    DWORD outError = 0xFFFFFFFFu;
    ULONG_PTR result = decide2567(0, 1, 0, 0xFF, 0x41, &storedMask,
        &storedFlags, &outError);
    if (result != 0 || outError != 5023) {
        return Fail("2567 before registration fails with ERROR_INVALID_STATE");
    }

    storedMask = 0;
    storedFlags = 0;
    outError = 0xFFFFFFFFu;
    result = decide2567(1, 0, 0, 0xFF, 0x41, &storedMask,
        &storedFlags, &outError);
    if (result != 1 || outError != 0 || storedMask != 0xFF ||
        storedFlags != 0x41) {
        return Fail("2567 emulated registration stores mask and flags");
    }

    storedMask = 0;
    storedFlags = 0;
    outError = 0xFFFFFFFFu;
    result = decide2567(2, 1, 0, 0xFF, 0x41, &storedMask,
        &storedFlags, &outError);
    if (result != 1 || outError != 0) {
        return Fail("2567 real registration forwards real success");
    }

    std::printf("ORDINAL_PAIR_DECISIONS_OK=1\n");

    Hook2564Fn hook2564 = LoadExport<Hook2564Fn>(hooks,
        "Wrp81Ordinal2564LogHook");
    if (hook2564 == nullptr) {
        return Fail("missing Wrp81Ordinal2564LogHook");
    }
    Hook2567Fn hook2567 = LoadExport<Hook2567Fn>(hooks,
        "Wrp81Ordinal2567Hook");
    if (hook2567 == nullptr) {
        return Fail("missing Wrp81Ordinal2567Hook");
    }
    SetRealFn setReal2564 = LoadExport<SetRealFn>(hooks,
        "Wrp81SetRealOrdinal2564");
    if (setReal2564 == nullptr) {
        return Fail("missing Wrp81SetRealOrdinal2564");
    }
    SetRealFn setReal2567 = LoadExport<SetRealFn>(hooks,
        "Wrp81SetRealOrdinal2567");
    if (setReal2567 == nullptr) {
        return Fail("missing Wrp81SetRealOrdinal2567");
    }
    InstallFn install2564 = LoadExport<InstallFn>(hooks,
        "Wrp81InstallOrdinal2564LogHook");
    if (install2564 == nullptr) {
        return Fail("missing Wrp81InstallOrdinal2564LogHook");
    }
    InstallFn install2567 = LoadExport<InstallFn>(hooks,
        "Wrp81InstallOrdinal2567Hook");
    if (install2567 == nullptr) {
        return Fail("missing Wrp81InstallOrdinal2567Hook");
    }
    GetHookStateFn get2567State = LoadExport<GetHookStateFn>(hooks,
        "Wrp81GetOrdinal2567HookState");
    if (get2567State == nullptr) {
        return Fail("missing Wrp81GetOrdinal2567HookState");
    }
    std::printf("ORDINAL_PAIR_HOOK_EXPORTS_OK=1\n");

    void* hookAddress2564 = nullptr;
    void* hookAddress2567 = nullptr;
    std::memcpy(&hookAddress2564, &hook2564, sizeof(hookAddress2564));
    std::memcpy(&hookAddress2567, &hook2567, sizeof(hookAddress2567));

    BYTE* image = BuildSyntheticImage();
    if (image == nullptr) {
        return Fail("allocate synthetic delay-import image");
    }
    HMODULE module = reinterpret_cast<HMODULE>(image);
    auto* slots = reinterpret_cast<ULONG_PTR*>(image + 0x1200);
    const BOOL installed2564 = install2564(module);
    const BOOL installed2567 = install2567(module);
    std::printf("PAIR_INSTALL_2564=%d PAIR_INSTALL_2567=%d "
        "STATE_2567=%ld SLOT_2564=%p SLOT_2567=%p\n",
        static_cast<int>(installed2564), static_cast<int>(installed2567),
        static_cast<long>(get2567State()),
        reinterpret_cast<void*>(slots[0]),
        reinterpret_cast<void*>(slots[1]));
    if (installed2564 != TRUE || installed2567 != TRUE ||
        get2567State() != 1 ||
        slots[0] != reinterpret_cast<ULONG_PTR>(hookAddress2564) ||
        slots[1] != reinterpret_cast<ULONG_PTR>(hookAddress2567)) {
        VirtualFree(image, 0, MEM_RELEASE);
        return Fail("both ordinal IAT slots must bind to emulated hooks");
    }

    HWND window = CreateTargetWindow();
    if (window == nullptr) {
        VirtualFree(image, 0, MEM_RELEASE);
        return Fail("create WindowManagementEvents test window");
    }
    auto failCleanup = [&](const char* what) {
        DestroyWindow(window);
        VirtualFree(image, 0, MEM_RELEASE);
        return Fail(what);
    };

    // Simulate the Windows 8.1 absent-ordinal case: no real target is available.
    setReal2564(nullptr);
    setReal2567(nullptr);
    reset();
    SetLastError(0);
    const ULONG_PTR registration = hook2564(window, 1);
    const DWORD registrationError = GetLastError();
    if (registration != 1 || registrationError != 0 || getStage() != 1) {
        return failCleanup("absent ord2564 must activate emulated registration");
    }

    SetLastError(0);
    const ULONG_PTR enabled = hook2567(0xFF, 0x41);
    const DWORD enabledError = GetLastError();
    std::printf("PAIR_HOOKS registration=0x%llX/%lu "
        "enabled=0x%llX/%lu stage=%d\n",
        static_cast<unsigned long long>(registration),
        static_cast<unsigned long>(registrationError),
        static_cast<unsigned long long>(enabled),
        static_cast<unsigned long>(enabledError), getStage());
    if (enabled != 1 || enabledError != 0 || getStage() != 1) {
        return failCleanup("ord2567 must accept emulated registration");
    }

    reset();
    SetLastError(0);
    const ULONG_PTR rejected = hook2567(0xFF, 0x41);
    const DWORD rejectedError = GetLastError();
    std::printf("PAIR_NO_REGISTRATION enabled=0x%llX/%lu stage=%d\n",
        static_cast<unsigned long long>(rejected),
        static_cast<unsigned long>(rejectedError), getStage());
    if (rejected != 0 || rejectedError != 5023 || getStage() != 0) {
        return failCleanup("ord2567 before ord2564 must fail with 5023");
    }

    setReal2564(nullptr);
    setReal2567(nullptr);
    DestroyWindow(window);
    VirtualFree(image, 0, MEM_RELEASE);
    std::printf("ORDINAL_PAIR_HOOKS_OK=1\n");
    std::printf("ORDINAL_PAIR_TEST_EXIT=0\n");
    return 0;
}
