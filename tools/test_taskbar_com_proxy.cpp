#include <windows.h>
#include <objbase.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

const CLSID kTaskbarClsid = {0x4AA0A5C4, 0x1B9B, 0x4F2E,
    {0x99, 0xD7, 0x99, 0xC6, 0xAE, 0xC8, 0x34, 0x74}};
const GUID kTaskbarIid81 = {0xB00F21CD, 0xFE89, 0x47C7,
    {0x9E, 0xB0, 0x29, 0x34, 0x8E, 0xAF, 0x99, 0x6D}};
const IID kTaskbarIidUnknown = {0x00000000, 0x0000, 0x0000,
    {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
const GUID kTaskbarBadIid = {0x12345678, 0x0000, 0x0000,
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};

const CLSID kExplorerLauncherClsid = {0x1F849CCE, 0x2546, 0x4B9F,
    {0xB0, 0x3E, 0x40, 0x04, 0x78, 0x1B, 0xDC, 0x40}};
const GUID kExplorerLauncherIid81 = {0x5AC8C8F7, 0x1CC7, 0x46CB,
    {0x8D, 0x7D, 0x3C, 0xF1, 0x4B, 0x64, 0x86, 0x8C}};

// The test lives in tools\ beside the repository root. Resolve wrp81.dll from the
// directory holding this executable, then from its parent, so the tool works from any
// checkout location instead of a hardcoded absolute path.
std::wstring ExeDirectory() {
    wchar_t buffer[MAX_PATH] = {};
    const DWORD length = GetModuleFileNameW(nullptr, buffer, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return std::wstring();
    }
    std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::wstring ResolveBesideExe(const wchar_t* name) {
    const std::wstring directory = ExeDirectory();
    if (directory.empty()) {
        return std::wstring(name);
    }
    const std::wstring local = directory + L"\\" + name;
    if (GetFileAttributesW(local.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return local;
    }
    const size_t slash = directory.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        const std::wstring parent = directory.substr(0, slash) + L"\\" + name;
        if (GetFileAttributesW(parent.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return parent;
        }
    }
    return std::wstring(name);
}

// The log always sits beside the DLL that is actually loaded.
std::wstring ResolveLogPath() {
    const std::wstring dll = ResolveBesideExe(L"wrp81.dll");
    const size_t slash = dll.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return std::wstring(L"wrp81.log");
    }
    return dll.substr(0, slash) + L"\\wrp81.log";
}

int g_failures = 0;

void Check(bool condition, const char* name, HRESULT hr = S_OK) {
    if (condition) {
        std::printf("PASS %s\n", name);
        return;
    }
    std::printf("FAIL %s hr=0x%08lX\n", name, static_cast<unsigned long>(hr));
    ++g_failures;
}

DWORD LogSize() {
    const std::wstring logPath = ResolveLogPath();
    HANDLE file = CreateFileW(logPath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return 0;
    }
    const DWORD size = GetFileSize(file, nullptr);
    CloseHandle(file);
    return size;
}

int CountSince(DWORD offset, const char* needle) {
    const std::wstring logPath = ResolveLogPath();
    HANDLE file = CreateFileW(logPath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return -1;
    }
    SetFilePointer(file, static_cast<LONG>(offset), nullptr, FILE_BEGIN);
    char buffer[65536] = {0};
    DWORD total = 0;
    DWORD read = 0;
    while (ReadFile(file, buffer + total, sizeof(buffer) - total - 1,
               &read, nullptr) &&
           read > 0) {
        total += read;
        if (total >= sizeof(buffer) - 1) {
            break;
        }
    }
    buffer[total] = '\0';
    CloseHandle(file);

    int count = 0;
    char* cursor = buffer;
    while ((cursor = std::strstr(cursor, needle)) != nullptr) {
        ++count;
        cursor += std::strlen(needle);
    }
    return count;
}

using InstallFn = BOOL (*)();
using FactoryFn = HRESULT (STDMETHODCALLTYPE *)(
    REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);

} // namespace

int main() {
    const DWORD logStart = LogSize();
    HRESULT hr = CoInitialize(nullptr);
    Check(SUCCEEDED(hr), "coinit", hr);

    const std::wstring dllPath = ResolveBesideExe(L"wrp81.dll");
    HMODULE dll = LoadLibraryW(dllPath.c_str());
    Check(dll != nullptr, "load-dll", HRESULT_FROM_WIN32(GetLastError()));
    if (dll == nullptr) {
        std::printf("RESULT failures=%d\n", g_failures);
        return 1;
    }

    FARPROC rawInstall = GetProcAddress(dll, "InstallWrp81Hooks");
    InstallFn install = nullptr;
    std::memcpy(&install, &rawInstall, sizeof(install));
    Check(install != nullptr, "install-symbol", HRESULT_FROM_WIN32(GetLastError()));
    if (install != nullptr) {
        Check(install(), "install-hooks", E_FAIL);
    }

    FARPROC rawFactory = GetProcAddress(dll, "Wrp81TryCreateTaskbarProxy");
    FactoryFn factory = nullptr;
    std::memcpy(&factory, &rawFactory, sizeof(factory));
    Check(factory != nullptr, "taskbar-factory-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    void* pv = nullptr;
    hr = CoCreateInstance(kTaskbarClsid, nullptr, CLSCTX_INPROC_SERVER,
        kTaskbarIid81, &pv);
    Check(SUCCEEDED(hr) && pv != nullptr, "taskbar-proxy-intercept", hr);
    Check(CountSince(logStart, "ctx=taskbar-proxy") == 1,
        "taskbar-proxy-no-recursion", E_FAIL);

    if (SUCCEEDED(hr) && pv != nullptr) {
        auto* proxy = static_cast<IUnknown*>(pv);

        void* q = nullptr;
        hr = proxy->QueryInterface(kTaskbarIid81, &q);
        Check(hr == S_OK && q == pv, "taskbar-qi-81", hr);
        if (q != nullptr) {
            static_cast<IUnknown*>(q)->Release();
        }

        q = nullptr;
        hr = proxy->QueryInterface(kTaskbarIidUnknown, &q);
        Check(hr == S_OK && q != nullptr, "taskbar-qi-unknown", hr);
        if (q != nullptr) {
            static_cast<IUnknown*>(q)->Release();
        }

        q = nullptr;
        hr = proxy->QueryInterface(kTaskbarBadIid, &q);
        Check(hr == static_cast<HRESULT>(0x80004002) && q == nullptr,
            "taskbar-qi-bad", hr);

        ULONG_PTR* vtable = *reinterpret_cast<ULONG_PTR**>(pv);
        bool slotsPopulated = vtable != nullptr;
        for (int i = 0; i < 8 && slotsPopulated; ++i) {
            slotsPopulated = vtable[i] != 0;
        }
        Check(slotsPopulated, "taskbar-vtable-0-through-7", E_FAIL);

        // Win8.1 explorer calls vtable offsets +0x18, +0x20, +0x28, +0x38,
        // i.e. slots 3, 4, 5, and 7 after IUnknown.
        const int calledSlots[] = {3, 4, 5, 7};
        bool calledSlotsPopulated = vtable != nullptr;
        for (int slot : calledSlots) {
            calledSlotsPopulated = calledSlotsPopulated && vtable[slot] != 0;
        }
        Check(calledSlotsPopulated, "taskbar-called-slots-present", E_FAIL);

        // The Win8.1 slots are what explorer actually invokes.  Forwarding them
        // into the Win10 object faulted (report 10m.5), so the shim must return
        // E_NOTIMPL without touching that object.  Call each one with benign
        // pointers to prove the path is safe.
        using SlotFn = HRESULT (STDMETHODCALLTYPE *)(
            void*, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
        ULONG_PTR a = 0;
        ULONG_PTR b = 0;
        ULONG_PTR c = 0;
        ULONG_PTR d = 0;
        bool calledSlotsSafe = true;
        for (int slot : calledSlots) {
            SlotFn fn = nullptr;
            std::memcpy(&fn, &vtable[slot], sizeof(fn));
            if (fn == nullptr) {
                calledSlotsSafe = false;
                break;
            }
            const HRESULT slotHr = fn(pv,
                reinterpret_cast<ULONG_PTR>(&a), reinterpret_cast<ULONG_PTR>(&b),
                reinterpret_cast<ULONG_PTR>(&c), reinterpret_cast<ULONG_PTR>(&d));
            if (slotHr != static_cast<HRESULT>(0x80004001)) {
                calledSlotsSafe = false;
            }
        }
        Check(calledSlotsSafe, "taskbar-called-slots-safe", E_FAIL);

        proxy->Release();
    }

    // CLSID_ExplorerLauncher: the Win8.1 CLSID survives on Win10 but its IID
    // was renamed to IExplorerLauncher, so activation failed with E_NOINTERFACE.
    FARPROC rawLauncher = GetProcAddress(dll, "Wrp81TryCreateExplorerLauncherProxy");
    FactoryFn launcherFactory = nullptr;
    std::memcpy(&launcherFactory, &rawLauncher, sizeof(launcherFactory));
    Check(launcherFactory != nullptr, "explorer-launcher-factory-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    void* launcher = nullptr;
    hr = CoCreateInstance(kExplorerLauncherClsid, nullptr, CLSCTX_INPROC_SERVER,
        kExplorerLauncherIid81, &launcher);
    Check(SUCCEEDED(hr) && launcher != nullptr, "explorer-launcher-intercept", hr);
    Check(CountSince(logStart, "ctx=explorer-launcher-proxy") == 1,
        "explorer-launcher-no-recursion", E_FAIL);

    if (SUCCEEDED(hr) && launcher != nullptr) {
        auto* proxy = static_cast<IUnknown*>(launcher);

        void* q = nullptr;
        hr = proxy->QueryInterface(kExplorerLauncherIid81, &q);
        Check(hr == S_OK && q == launcher, "explorer-launcher-qi-81", hr);
        if (q != nullptr) {
            static_cast<IUnknown*>(q)->Release();
        }

        q = nullptr;
        hr = proxy->QueryInterface(kTaskbarIidUnknown, &q);
        Check(hr == S_OK && q != nullptr, "explorer-launcher-qi-unknown", hr);
        if (q != nullptr) {
            static_cast<IUnknown*>(q)->Release();
        }

        q = nullptr;
        hr = proxy->QueryInterface(kTaskbarBadIid, &q);
        Check(hr == static_cast<HRESULT>(0x80004002) && q == nullptr,
            "explorer-launcher-qi-bad", hr);

        ULONG_PTR* vtable = *reinterpret_cast<ULONG_PTR**>(launcher);
        bool slotsPopulated = vtable != nullptr;
        for (int i = 0; i < 13 && slotsPopulated; ++i) {
            slotsPopulated = vtable[i] != 0;
        }
        Check(slotsPopulated, "explorer-launcher-vtable-0-through-12", E_FAIL);

        // explorer+0xa82d3 calls slot +0x18 (slot 3) and ignores its return.
        using LauncherSlotFn = HRESULT (STDMETHODCALLTYPE *)(
            void*, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR,
            ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
        LauncherSlotFn slot3 = nullptr;
        if (vtable != nullptr) {
            std::memcpy(&slot3, &vtable[3], sizeof(slot3));
        }
        Check(slot3 != nullptr, "explorer-launcher-called-slot-present", E_FAIL);
        if (slot3 != nullptr) {
            ULONG_PTR zero = 0;
            const HRESULT slotHr = slot3(launcher, zero, zero, zero, zero,
                zero, zero, zero, zero);
            Check(slotHr == static_cast<HRESULT>(0x80004001),
                "explorer-launcher-called-slot-safe", slotHr);
        }

        proxy->Release();
    }

    CoUninitialize();
    std::printf("RESULT failures=%d\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
