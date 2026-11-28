// TDD test for the narrow CreateWindowInBand fallback shim.
//
// RED condition: wrp81.dll has neither the fallback seam nor the
// GetProcAddress shim export. GREEN exercises the real fallback entry point
// with real registered window classes and the traced wide-string class name.
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>

namespace {

const wchar_t kTargetClass[] = L"ApplicationManager_ImmersiveShellWindow";
const wchar_t kWorkerClass[] = L"Worker Window";
const wchar_t kForegroundClass[] = L"ForegroundStaging";
const wchar_t kOtherClass[] = L"Wrp81NonTargetWindowClass";

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1\n");
    return 1;
}

LRESULT CALLBACK TestWndProc(HWND window, UINT message, WPARAM wParam,
    LPARAM lParam)
{
    return DefWindowProcW(window, message, wParam, lParam);
}

HWND WINAPI FakeDeniedCreateWindowInBand(DWORD, const wchar_t*,
    const wchar_t*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE,
    void*, DWORD)
{
    SetLastError(ERROR_ACCESS_DENIED);
    return nullptr;
}

ATOM EnsureClass(const wchar_t* name)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = &TestWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = name;
    const ATOM registered = RegisterClassW(&wc);
    if (registered != 0) {
        return registered;
    }
    if (GetLastError() == ERROR_CLASS_ALREADY_EXISTS) {
        return FindAtomW(name);
    }
    return 0;
}

bool ClassNameEquals(HWND window, const wchar_t* expected)
{
    wchar_t actual[256] = {};
    const int length = GetClassNameW(window, actual, ARRAYSIZE(actual));
    return length > 0 && std::wcscmp(actual, expected) == 0;
}

bool AddressInsideModule(const void* address, HMODULE module)
{
    if (address == nullptr || module == nullptr) {
        return false;
    }
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS*>(
        reinterpret_cast<const BYTE*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    const auto value = reinterpret_cast<const BYTE*>(address);
    const auto base = reinterpret_cast<const BYTE*>(module);
    return value >= base && value < base + nt->OptionalHeader.SizeOfImage;
}

ULONG_PTR* FindImportSlot(HMODULE module, const char* functionName)
{
    if (module == nullptr) {
        return nullptr;
    }
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<BYTE*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return nullptr;
    }
    auto* directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory->VirtualAddress == 0 || directory->Size == 0) {
        return nullptr;
    }
    auto* base = reinterpret_cast<BYTE*>(module);
    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        base + directory->VirtualAddress);
    for (; descriptor->Name != 0; ++descriptor) {
        const DWORD lookupRva = descriptor->OriginalFirstThunk != 0
            ? descriptor->OriginalFirstThunk : descriptor->FirstThunk;
        auto* lookup = reinterpret_cast<IMAGE_THUNK_DATA*>(base + lookupRva);
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA*>(
            base + descriptor->FirstThunk);
        for (; lookup->u1.AddressOfData != 0; ++lookup, ++iat) {
            if ((lookup->u1.Ordinal & IMAGE_ORDINAL_FLAG) != 0) {
                continue;
            }
            auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                base + lookup->u1.AddressOfData);
            if (std::strcmp(byName->Name, functionName) == 0) {
                return &iat->u1.Function;
            }
        }
    }
    return nullptr;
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
    return ok && read == bytes &&
        data.find(needle) != std::string::npos;
}

using FallbackFn = HWND (WINAPI *)(HWND, DWORD, DWORD, const wchar_t*,
    const wchar_t*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE,
    void*, DWORD);
using ProcShimFn = FARPROC (WINAPI *)(HMODULE, LPCSTR);
using CreateWindowInBandFn = HWND (WINAPI *)(DWORD, const wchar_t*,
    const wchar_t*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE,
    void*, DWORD);
using SetRealFn = void (WINAPI *)(void*);
using ShimStateFn = LONG (WINAPI *)();
using InstallFn = BOOL (WINAPI *)(HMODULE);
using ResetFn = void (WINAPI *)();
using RecordAtomFn = void (WINAPI *)(ATOM, const wchar_t*);
using ResolveAtomFn = BOOL (WINAPI *)(ATOM, wchar_t*, DWORD);

bool WriteImportSlot(ULONG_PTR* slot, ULONG_PTR value)
{
    DWORD oldProtection = 0;
    if (!VirtualProtect(slot, sizeof(ULONG_PTR), PAGE_READWRITE,
            &oldProtection)) {
        return false;
    }
    *slot = value;
    DWORD ignored = 0;
    VirtualProtect(slot, sizeof(ULONG_PTR), oldProtection, &ignored);
    return *slot == value;
}

HWND CallFallback(FallbackFn fallback, HWND original, DWORD originalError,
    const wchar_t* className, DWORD band)
{
    return fallback(original, originalError, 0, className, nullptr,
        WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, nullptr, nullptr,
        GetModuleHandleW(nullptr), nullptr, band);
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    FARPROC fallbackProc = GetProcAddress(hooks,
        "Wrp81CreateWindowInBandFallback");
    if (fallbackProc == nullptr) {
        return Fail("missing Wrp81CreateWindowInBandFallback export");
    }
    FARPROC shimProc = GetProcAddress(hooks,
        "Wrp81CreateWindowInBandProcAddressShim");
    if (shimProc == nullptr) {
        return Fail("missing Wrp81CreateWindowInBandProcAddressShim export");
    }
    std::printf("FALLBACK_EXPORT=%p PROC_SHIM_EXPORT=%p\n",
        reinterpret_cast<void*>(fallbackProc),
        reinterpret_cast<void*>(shimProc));

    FallbackFn fallback = nullptr;
    ProcShimFn shim = nullptr;
    std::memcpy(&fallback, &fallbackProc, sizeof(fallback));
    std::memcpy(&shim, &shimProc, sizeof(shim));

    if (EnsureClass(kTargetClass) == 0 || EnsureClass(kOtherClass) == 0) {
        return Fail("register test window classes");
    }
    // Class atoms are dynamic; derive the atom from this process's registration
    // instead of pinning a value observed in one Sandbox run.
    const ATOM workerAtom = EnsureClass(kWorkerClass);
    if (workerAtom == 0) {
        return Fail("register Worker Window test class");
    }

    HWND retried = CallFallback(fallback, nullptr, ERROR_ACCESS_DENIED,
        kTargetClass, 0xC);
    if (retried == nullptr) {
        return Fail("target class with ACCESS_DENIED was not retried");
    }
    if (!ClassNameEquals(retried, kTargetClass)) {
        DestroyWindow(retried);
        return Fail("retry created the wrong window class");
    }
    DestroyWindow(retried);

    HWND wrongClass = CallFallback(fallback, nullptr, ERROR_ACCESS_DENIED,
        kOtherClass, 0xC);
    if (wrongClass != nullptr) {
        DestroyWindow(wrongClass);
        return Fail("non-target class was retried");
    }

    HWND successfulOriginal = CreateWindowExW(0, kTargetClass, nullptr,
        WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, nullptr, nullptr,
        GetModuleHandleW(nullptr), nullptr);
    if (successfulOriginal == nullptr) {
        return Fail("create successful-original fixture window");
    }
    HWND afterSuccess = CallFallback(fallback, successfulOriginal,
        ERROR_ACCESS_DENIED, kTargetClass, 0xC);
    DestroyWindow(successfulOriginal);
    if (afterSuccess != nullptr) {
        DestroyWindow(afterSuccess);
        return Fail("successful original call was retried");
    }

    HWND wrongError = CallFallback(fallback, nullptr, ERROR_FILE_NOT_FOUND,
        kTargetClass, 0xC);
    if (wrongError != nullptr) {
        DestroyWindow(wrongError);
        return Fail("non-ACCESS_DENIED error was retried");
    }

    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    if (user32 == nullptr || kernel32 == nullptr) {
        return Fail("load user32/kernel32 for shim check");
    }
    FARPROC substituted = shim(user32, "CreateWindowInBand");
    if (substituted == nullptr) {
        return Fail("shim returned NULL for CreateWindowInBand");
    }
    if (!AddressInsideModule(reinterpret_cast<void*>(substituted), hooks)) {
        return Fail("shim did not substitute wrp81 CreateWindowInBand");
    }
    FARPROC expected = GetProcAddress(kernel32, "GetLastError");
    FARPROC forwarded = shim(kernel32, "GetLastError");
    if (expected == nullptr || forwarded != expected) {
        return Fail("shim did not forward other GetProcAddress names");
    }

    // A failed CreateWindowExW retry must surface its own last error, not the
    // original ERROR_ACCESS_DENIED from CreateWindowInBand.
    FARPROC setRealProc = GetProcAddress(hooks,
        "Wrp81SetRealCreateWindowInBand");
    if (setRealProc == nullptr) {
        return Fail("missing Wrp81SetRealCreateWindowInBand export");
    }
    SetRealFn setReal = nullptr;
    std::memcpy(&setReal, &setRealProc, sizeof(setReal));

    CreateWindowInBandFn hookedCreate = nullptr;
    std::memcpy(&hookedCreate, &substituted, sizeof(hookedCreate));
    HWND badParent = reinterpret_cast<HWND>(static_cast<ULONG_PTR>(1));
    SetLastError(0);
    HWND retryBadParent = fallback(nullptr, ERROR_ACCESS_DENIED, 0,
        kTargetClass, nullptr, WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, badParent,
        nullptr, GetModuleHandleW(nullptr), nullptr, 0xC);
    const DWORD retryError = GetLastError();
    if (retryBadParent != nullptr || retryError == ERROR_ACCESS_DENIED) {
        std::printf("RETRY_FIXTURE hwnd=%p err=%lu\n",
            reinterpret_cast<void*>(retryBadParent),
            static_cast<unsigned long>(retryError));
        return Fail("prepare failed-retry last-error fixture");
    }

    setReal(reinterpret_cast<void*>(&FakeDeniedCreateWindowInBand));
    SetLastError(0);
    HWND hookedResult = hookedCreate(0, kTargetClass, nullptr,
        WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, badParent, nullptr,
        GetModuleHandleW(nullptr), nullptr, 0xC);
    const DWORD hookedError = GetLastError();
    std::printf("HOOK_RETRY_ERROR expected=%lu actual=%lu hwnd=%p\n",
        static_cast<unsigned long>(retryError),
        static_cast<unsigned long>(hookedError),
        reinterpret_cast<void*>(hookedResult));
    if (hookedResult != nullptr || hookedError != retryError) {
        return Fail("hook discarded failed-retry last error");
    }

    // A failed shim installation must be terminal; retrying a partially patched
    // IAT could store Hooked_CreateWindowInBand as its own real pointer.
    FARPROC stateProc = GetProcAddress(hooks, "Wrp81GetTwinuiShimState");
    FARPROC installProc = GetProcAddress(hooks,
        "Wrp81InstallTwinuiCreateWindowInBandShim");
    if (stateProc == nullptr || installProc == nullptr) {
        return Fail("missing twinui shim state/install exports");
    }
    ShimStateFn shimState = nullptr;
    InstallFn install = nullptr;
    std::memcpy(&shimState, &stateProc, sizeof(shimState));
    std::memcpy(&install, &installProc, sizeof(install));

    const LONG beforeState = shimState();
    const BOOL firstInstall = install(kernel32);
    const LONG failedState = shimState();
    const BOOL secondInstall = install(kernel32);
    const LONG secondState = shimState();
    std::printf("SHIM_STATE before=%ld afterFail=%ld afterRetry=%ld first=%d second=%d\n",
        static_cast<long>(beforeState), static_cast<long>(failedState),
        static_cast<long>(secondState), static_cast<int>(firstInstall),
        static_cast<int>(secondInstall));
    if (firstInstall != FALSE || failedState == beforeState ||
        secondInstall != FALSE || secondState != failedState) {
        return Fail("failed twinui shim install was not terminal");
    }

    // Task 1: atom resolution via the RegisterClassExW-derived map. The real
    // class atom is in the user atom table, where GetAtomNameW returns 0.
    FARPROC recordProc = GetProcAddress(hooks, "Wrp81RecordClassAtom");
    FARPROC resolveProc = GetProcAddress(hooks, "Wrp81ResolveClassAtom");
    if (recordProc == nullptr || resolveProc == nullptr) {
        return Fail("missing atom map test exports");
    }
    RecordAtomFn recordAtom = nullptr;
    ResolveAtomFn resolveAtom = nullptr;
    std::memcpy(&recordAtom, &recordProc, sizeof(recordAtom));
    std::memcpy(&resolveAtom, &resolveProc, sizeof(resolveAtom));

    recordAtom(workerAtom, kWorkerClass);
    wchar_t resolved[128] = {0};
    const BOOL resolvedOk = resolveAtom(workerAtom, resolved,
        ARRAYSIZE(resolved));
    std::printf("ATOM_RESOLVE ok=%d name=%ls\n", static_cast<int>(resolvedOk),
        resolved);
    if (resolvedOk == FALSE || std::wcscmp(resolved, kWorkerClass) != 0) {
        return Fail("atom did not resolve to Worker Window");
    }

    // An integer atom resolving to Worker Window must be retried. The invalid
    // parent makes the retry fail with 1400, so the gate is observable without
    // depending on which window class the API creates.
    const wchar_t* workerAtomClass = reinterpret_cast<const wchar_t*>(
        static_cast<ULONG_PTR>(workerAtom));
    SetLastError(0);
    HWND atomRetry = fallback(nullptr, ERROR_ACCESS_DENIED, 0x00000008,
        workerAtomClass, nullptr, WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, badParent,
        nullptr, GetModuleHandleW(nullptr), nullptr, 14);
    const DWORD atomRetryError = GetLastError();
    if (atomRetry != nullptr || atomRetryError != 1400UL) {
        std::printf("WORKER_ATOM_RETRY hwnd=%p err=%lu\n",
            reinterpret_cast<void*>(atomRetry),
            static_cast<unsigned long>(atomRetryError));
        return Fail("Worker Window atom was not retried");
    }

    HWND workerRetry = CallFallback(fallback, nullptr, ERROR_ACCESS_DENIED,
        kWorkerClass, 14);
    if (workerRetry == nullptr) {
        return Fail("Worker Window string was not retried");
    }
    if (!ClassNameEquals(workerRetry, kWorkerClass)) {
        DestroyWindow(workerRetry);
        return Fail("Worker Window retry created the wrong class");
    }
    DestroyWindow(workerRetry);

    // ForegroundStaging is now authorized by exact string and by resolved atom.
    // Derive the atom in this process; class atoms differ between runs.
    const ATOM foregroundAtom = EnsureClass(kForegroundClass);
    if (foregroundAtom == 0) {
        return Fail("register ForegroundStaging test class");
    }
    recordAtom(foregroundAtom, kForegroundClass);
    wchar_t foregroundResolved[128] = {0};
    const BOOL foregroundResolvedOk = resolveAtom(foregroundAtom,
        foregroundResolved, ARRAYSIZE(foregroundResolved));
    SetLastError(0);
    HWND foregroundAtomRetry = fallback(nullptr, ERROR_ACCESS_DENIED, 0,
        reinterpret_cast<const wchar_t*>(static_cast<ULONG_PTR>(foregroundAtom)),
        nullptr, WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, badParent, nullptr,
        GetModuleHandleW(nullptr), nullptr, 16);
    const DWORD foregroundAtomError = GetLastError();
    HWND foregroundStringRetry = CallFallback(fallback, nullptr,
        ERROR_ACCESS_DENIED, kForegroundClass, 16);
    const bool foregroundStringClass = foregroundStringRetry != nullptr &&
        ClassNameEquals(foregroundStringRetry, kForegroundClass);

    SetLastError(0);
    HWND typoRetry = CallFallback(fallback, nullptr, ERROR_ACCESS_DENIED,
        L"ForegroundStagingX", 16);
    const DWORD typoError = GetLastError();

    SetLastError(0);
    HWND workerTypoRetry = CallFallback(fallback, nullptr,
        ERROR_ACCESS_DENIED, L"Worker Windo", 14);
    const DWORD workerTypoError = GetLastError();

    const ATOM otherAtom = EnsureClass(kOtherClass);
    SetLastError(0);
    HWND otherAtomRetry = fallback(nullptr, ERROR_ACCESS_DENIED, 0,
        reinterpret_cast<const wchar_t*>(static_cast<ULONG_PTR>(otherAtom)),
        nullptr, WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, badParent, nullptr,
        GetModuleHandleW(nullptr), nullptr, 14);
    const DWORD otherAtomError = GetLastError();

    std::printf("FOREGROUND_RETRY atom=%u resolved=%d name=%ls atomHwnd=%p atomErr=%lu stringHwnd=%p stringClass=%d fgTypoHwnd=%p fgTypoErr=%lu workerTypoHwnd=%p workerTypoErr=%lu otherAtomHwnd=%p otherAtomErr=%lu\n",
        static_cast<unsigned>(foregroundAtom),
        static_cast<int>(foregroundResolvedOk), foregroundResolved,
        reinterpret_cast<void*>(foregroundAtomRetry),
        static_cast<unsigned long>(foregroundAtomError),
        reinterpret_cast<void*>(foregroundStringRetry),
        static_cast<int>(foregroundStringClass),
        reinterpret_cast<void*>(typoRetry),
        static_cast<unsigned long>(typoError),
        reinterpret_cast<void*>(workerTypoRetry),
        static_cast<unsigned long>(workerTypoError),
        reinterpret_cast<void*>(otherAtomRetry),
        static_cast<unsigned long>(otherAtomError));

    if (foregroundResolvedOk == FALSE ||
        std::wcscmp(foregroundResolved, kForegroundClass) != 0) {
        return Fail("ForegroundStaging atom did not resolve");
    }
    if (foregroundAtomRetry != nullptr || foregroundAtomError != 1400UL) {
        return Fail("ForegroundStaging atom was not retried");
    }
    if (foregroundStringRetry == nullptr) {
        return Fail("ForegroundStaging was not retried");
    }
    if (!foregroundStringClass) {
        DestroyWindow(foregroundStringRetry);
        return Fail("ForegroundStaging retry created the wrong class");
    }
    DestroyWindow(foregroundStringRetry);
    if (typoRetry != nullptr || typoError != ERROR_ACCESS_DENIED) {
        return Fail("ForegroundStaging typo was retried");
    }
    if (workerTypoRetry != nullptr || workerTypoError != ERROR_ACCESS_DENIED) {
        return Fail("Worker Window typo was retried");
    }
    if (otherAtomRetry != nullptr || otherAtomError != ERROR_ACCESS_DENIED) {
        return Fail("non-authorized atom was retried");
    }

    // Task 2: serviceprovider hooks have their own terminal state. A null or
    // failed install must not touch twinui state or the caller's IAT.
    FARPROC spStateProc = GetProcAddress(hooks,
        "Wrp81GetServiceProviderHookState");
    FARPROC spInstallProc = GetProcAddress(hooks,
        "Wrp81InstallServiceProviderHooks");
    if (spStateProc == nullptr || spInstallProc == nullptr) {
        return Fail("missing serviceprovider hook state/install exports");
    }
    ShimStateFn spState = nullptr;
    InstallFn installSp = nullptr;
    std::memcpy(&spState, &spStateProc, sizeof(spState));
    std::memcpy(&installSp, &spInstallProc, sizeof(installSp));

    const LONG spBefore = spState();
    const LONG twinBeforeSp = shimState();
    const BOOL nullInstall = installSp(nullptr);
    const LONG spAfterNull = spState();
    std::printf("SERVICE_PROVIDER_NULL before=%ld after=%ld install=%d\n",
        static_cast<long>(spBefore), static_cast<long>(spAfterNull),
        static_cast<int>(nullInstall));
    if (nullInstall != FALSE || spAfterNull != spBefore) {
        return Fail("null serviceprovider install changed state");
    }

    ULONG_PTR* selfGpaSlot = FindImportSlot(hooks, "GetProcAddress");
    if (selfGpaSlot == nullptr) {
        return Fail("wrp81 fixture has no GetProcAddress import slot");
    }
    const ULONG_PTR selfGpaBefore = *selfGpaSlot;
    const BOOL selfInstall = installSp(hooks);
    const LONG spAfterSelf = spState();
    const LONG twinAfterSelf = shimState();
    const ULONG_PTR selfGpaAfter = *selfGpaSlot;
    std::printf("SERVICE_PROVIDER_SELF state=%ld twin=%ld->%ld install=%d gpa=%p->%p\n",
        static_cast<long>(spAfterSelf), static_cast<long>(twinBeforeSp),
        static_cast<long>(twinAfterSelf), static_cast<int>(selfInstall),
        reinterpret_cast<void*>(selfGpaBefore),
        reinterpret_cast<void*>(selfGpaAfter));
    if (selfInstall != FALSE || spAfterSelf != 3 ||
        twinAfterSelf != twinBeforeSp || selfGpaAfter != selfGpaBefore) {
        return Fail("failed serviceprovider install was not terminal/independent");
    }

    // The terminal state must be reset only by this explicit test seam; the
    // production installer itself never reopens a failed state.
    FARPROC spResetProc = GetProcAddress(hooks,
        "Wrp81ResetServiceProviderHookState");
    if (spResetProc == nullptr) {
        return Fail("missing serviceprovider hook reset export");
    }
    ResetFn resetSp = nullptr;
    std::memcpy(&resetSp, &spResetProc, sizeof(resetSp));
    resetSp();
    const LONG spAfterReset = spState();
    std::printf("SERVICE_PROVIDER_RESET state=%ld\n",
        static_cast<long>(spAfterReset));
    if (spAfterReset != 0) {
        return Fail("serviceprovider hook reset failed");
    }

    // The fixture imports both required slots but no CreateWindowInBand. It
    // must install successfully and log the absent import explicitly.
    HMODULE fixture = LoadLibraryW(L".\\tools\\sp_hook_fixture.dll");
    if (fixture == nullptr) {
        return Fail("load serviceprovider hook fixture");
    }
    ULONG_PTR* fixtureRaise = FindImportSlot(fixture, "RaiseFailFastException");
    ULONG_PTR* fixtureGpa = FindImportSlot(fixture, "GetProcAddress");
    if (fixtureRaise == nullptr || fixtureGpa == nullptr) {
        return Fail("serviceprovider fixture missing required imports");
    }
    const ULONG_PTR raiseBefore = *fixtureRaise;
    const ULONG_PTR gpaBefore = *fixtureGpa;
    const LONG_PTR logOffset = LogSize("wrp81.log");
    const BOOL fixtureInstall = installSp(fixture);
    const LONG spAfterFixture = spState();
    const LONG twinAfterFixture = shimState();
    const ULONG_PTR raiseAfter = *fixtureRaise;
    const ULONG_PTR gpaAfter = *fixtureGpa;
    const bool absentLogged = LogContainsSince(logOffset,
        "serviceprovider CreateWindowInBand import absent");
    std::printf("SERVICE_PROVIDER_FIXTURE install=%d state=%ld twin=%ld raise=%p->%p gpa=%p->%p absentLog=%d\n",
        static_cast<int>(fixtureInstall), static_cast<long>(spAfterFixture),
        static_cast<long>(twinAfterFixture),
        reinterpret_cast<void*>(raiseBefore), reinterpret_cast<void*>(raiseAfter),
        reinterpret_cast<void*>(gpaBefore), reinterpret_cast<void*>(gpaAfter),
        static_cast<int>(absentLogged));
    if (fixtureInstall != TRUE || spAfterFixture != 1 ||
        twinAfterFixture != twinBeforeSp || raiseAfter == raiseBefore ||
        gpaAfter == gpaBefore || !absentLogged) {
        return Fail("serviceprovider import-optional install failed");
    }

    // Restore only RaiseFailFastException, then reinstall the already-patched
    // fixture. The GetProcAddress slot is still our shim, so this exercises the
    // GPA self-pointer gate rather than the earlier missing-import failure.
    if (!WriteImportSlot(fixtureRaise, raiseBefore)) {
        return Fail("restore fixture RaiseFailFastException slot");
    }
    resetSp();
    const BOOL selfGpaInstall = installSp(fixture);
    const LONG spAfterSelfGpa = spState();
    const ULONG_PTR selfGpaSlotAfter = *fixtureGpa;
    std::printf("SERVICE_PROVIDER_SELF_GPA install=%d state=%ld gpa=%p->%p\n",
        static_cast<int>(selfGpaInstall), static_cast<long>(spAfterSelfGpa),
        reinterpret_cast<void*>(gpaAfter),
        reinterpret_cast<void*>(selfGpaSlotAfter));
    if (selfGpaInstall != FALSE || spAfterSelfGpa != 3 ||
        selfGpaSlotAfter != gpaAfter) {
        return Fail("GetProcAddress self-pointer was not rejected");
    }

    FreeLibrary(hooks);
    std::printf("CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0\n");
    return 0;
}
