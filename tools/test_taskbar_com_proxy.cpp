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

// Fake Win10 IPinnedList3 used to prove Win8.1 IPinnedList2 slot 6 routes to
// the inner object's slot 4 (GetPinnableInfo), not its slot 6 (Resolve).
struct FakePinnedObject {
    void** vptr;
};

struct PinnedSlotCapture {
    int slot4Calls = 0;
    int slot6Calls = 0;
    void* self = nullptr;
    void* dataObject = nullptr;
    ULONG flags = 0;
    void** out1 = nullptr;
    void** out2 = nullptr;
    wchar_t** out3 = nullptr;
    int* out4 = nullptr;
};

PinnedSlotCapture g_pinnedCapture;

HRESULT STDMETHODCALLTYPE FakePinnedSlot4(void* self, void* dataObject,
    ULONG flags, void** out1, void** out2, wchar_t** out3, int* out4) {
    ++g_pinnedCapture.slot4Calls;
    g_pinnedCapture.self = self;
    g_pinnedCapture.dataObject = dataObject;
    g_pinnedCapture.flags = flags;
    g_pinnedCapture.out1 = out1;
    g_pinnedCapture.out2 = out2;
    g_pinnedCapture.out3 = out3;
    g_pinnedCapture.out4 = out4;
    if (out1 != nullptr) {
        *out1 = nullptr;
    }
    if (out2 != nullptr) {
        *out2 = nullptr;
    }
    if (out3 != nullptr) {
        *out3 = nullptr;
    }
    if (out4 != nullptr) {
        *out4 = 0;
    }
    return 1; // S_FALSE-with-info result observed from Win10 shell32 slot 4.
}

HRESULT STDMETHODCALLTYPE FakePinnedSlot6(void*, void*, ULONG,
    void**, void**, wchar_t**, int*) {
    ++g_pinnedCapture.slot6Calls;
    return E_FAIL;
}

void* g_fakePinnedVtbl[21] = {};
FakePinnedObject g_fakePinnedObject = {g_fakePinnedVtbl};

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

    // Win8.1 IPinnedList2 slot 6 (GetPinnableInfo) must dispatch to the Win10
    // IPinnedList3 slot 4 implementation with all six arguments preserved.
    FARPROC rawPinnedSlot6 = GetProcAddress(dll, "Wrp81ForwardPinnedList2Slot6");
    Check(rawPinnedSlot6 != nullptr, "pinned-slot6-symbol",
        HRESULT_FROM_WIN32(GetLastError()));
    if (rawPinnedSlot6 != nullptr) {
        using PinnedSlot6Fn = HRESULT (STDMETHODCALLTYPE *)(
            void*, void*, ULONG, void**, void**, wchar_t**, int*);
        PinnedSlot6Fn pinnedSlot6 = nullptr;
        std::memcpy(&pinnedSlot6, &rawPinnedSlot6, sizeof(pinnedSlot6));
        g_fakePinnedVtbl[4] =
            reinterpret_cast<void*>(&FakePinnedSlot4);
        g_fakePinnedVtbl[6] =
            reinterpret_cast<void*>(&FakePinnedSlot6);
        g_pinnedCapture = PinnedSlotCapture{};
        int outInt = 1234;
        ULONG_PTR marker = 0;
        const HRESULT slotHr = pinnedSlot6(&g_fakePinnedObject,
            &marker, 2, nullptr, nullptr, nullptr, &outInt);
        Check(slotHr == 1, "pinned-slot6-return", slotHr);
        Check(g_pinnedCapture.slot4Calls == 1 &&
              g_pinnedCapture.slot6Calls == 0, "pinned-slot6-routes-slot4",
            E_FAIL);
        Check(g_pinnedCapture.self == &g_fakePinnedObject &&
              g_pinnedCapture.dataObject == &marker &&
              g_pinnedCapture.flags == 2 &&
              g_pinnedCapture.out4 == &outInt && outInt == 0,
            "pinned-slot6-abi-args", E_FAIL);

        // Non-null optional outputs must be forwarded verbatim.
        g_pinnedCapture = PinnedSlotCapture{};
        void* out1 = reinterpret_cast<void*>(1);
        void* out2 = reinterpret_cast<void*>(2);
        wchar_t* out3 = reinterpret_cast<wchar_t*>(3);
        outInt = 55;
        const HRESULT slotHr2 = pinnedSlot6(&g_fakePinnedObject, &marker, 3,
            &out1, &out2, &out3, &outInt);
        Check(slotHr2 == 1 && g_pinnedCapture.out1 == &out1 &&
              g_pinnedCapture.out2 == &out2 &&
              g_pinnedCapture.out3 == &out3 &&
              g_pinnedCapture.out4 == &outInt &&
              out1 == nullptr && out2 == nullptr && out3 == nullptr &&
              outInt == 0, "pinned-slot6-optional-outputs", E_FAIL);

        const HRESULT nullInnerHr = pinnedSlot6(nullptr, &marker, 2,
            nullptr, nullptr, nullptr, &outInt);
        Check(FAILED(nullInnerHr), "pinned-slot6-null-inner", nullInnerHr);
    }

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
