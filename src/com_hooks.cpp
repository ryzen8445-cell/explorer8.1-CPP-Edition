#include "com_hooks.h"
#include "apvisual_stub.h"
#include "diagnostic_classes.h"

#include <atomic>
#include <cstdio>
#include <cwchar>
#include <cstring>
#include <new>

const CLSID CLSID_StartMenuCache81 = {0x660B90C8, 0x73A9, 0x4B58,
    {0x8C, 0xAE, 0x35, 0x5B, 0x7F, 0x55, 0x34, 0x1B}};
const GUID IID_Wrp81StartMenuCache81 = {0x934332DD, 0xB0FE, 0x41F9,
    {0xBC, 0x63, 0x9C, 0x7F, 0x9F, 0x3C, 0x3A, 0xEC}};
const GUID IID_Wrp81StartMenuCache10 = {0xBA5A92AE, 0xBFD7, 0x4916,
    {0x85, 0x4F, 0x6B, 0x3A, 0x40, 0x2B, 0x84, 0xA8}};

const CLSID CLSID_SettingSyncTask81 = {0x4AA0A5C4, 0x1B9B, 0x4F2E,
    {0x99, 0xD7, 0x99, 0xC6, 0xAE, 0xC8, 0x34, 0x74}};
const GUID IID_Wrp81SettingSyncTask81 = {0xB00F21CD, 0xFE89, 0x47C7,
    {0x9E, 0xB0, 0x29, 0x34, 0x8E, 0xAF, 0x99, 0x6D}};
const GUID IID_Wrp81SettingSyncTask10 = {0x9C0CE862, 0x0B63, 0x46BC,
    {0xB2, 0x52, 0x03, 0x90, 0x4D, 0x16, 0x28, 0x6B}};

const CLSID CLSID_ExplorerLauncher81 = {0x1F849CCE, 0x2546, 0x4B9F,
    {0xB0, 0x3E, 0x40, 0x04, 0x78, 0x1B, 0xDC, 0x40}};
const GUID IID_Wrp81ExplorerLauncher81 = {0x5AC8C8F7, 0x1CC7, 0x46CB,
    {0x8D, 0x7D, 0x3C, 0xF1, 0x4B, 0x64, 0x86, 0x8C}};
const GUID IID_Wrp81ExplorerLauncher10 = {0x9B25C299, 0x03B6, 0x4A14,
    {0x82, 0x7D, 0x09, 0x54, 0x85, 0xD0, 0xC0, 0x22}};

namespace {

HMODULE g_module = nullptr;
INIT_ONCE g_logOnce = INIT_ONCE_STATIC_INIT;
CRITICAL_SECTION g_logLock;

// Thread-scoped marker for window calls nested inside the log-only AppFrame
// boundary hooks. It is never read by hooking decisions, only by log formatters.
thread_local LONG g_appFrameScopeDepth = 0;

const GUID kIidUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
const GUID kIidClassFactory = {0x00000001, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

BOOL CALLBACK InitLogLock(PINIT_ONCE, PVOID, PVOID*) {
    InitializeCriticalSection(&g_logLock);
    return TRUE;
}

void LockLog() {
    InitOnceExecuteOnce(&g_logOnce, InitLogLock, nullptr, nullptr);
    EnterCriticalSection(&g_logLock);
}

void UnlockLog() {
    LeaveCriticalSection(&g_logLock);
}

void GetLogPath(wchar_t (&path)[MAX_PATH]) {
    DWORD n = g_module ? GetModuleFileNameW(g_module, path, MAX_PATH) : 0;
    if (n == 0 || n >= MAX_PATH) {
        n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    }
    if (n == 0 || n >= MAX_PATH) {
        path[0] = L'\0';
        return;
    }
    wchar_t* slash = std::wcsrchr(path, L'\\');
    if (slash != nullptr) {
        *(slash + 1) = L'\0';
    } else {
        path[0] = L'\0';
    }
    const size_t used = std::wcslen(path);
    if (used + 1 < MAX_PATH) {
        std::wcsncat(path + used, L"wrp81.log", MAX_PATH - used - 1);
    }
}

} // namespace

extern "C" void Wrp81AppFrameScopeEnter() noexcept {
    ++g_appFrameScopeDepth;
}

extern "C" void Wrp81AppFrameScopeLeave() noexcept {
    if (g_appFrameScopeDepth > 0) {
        --g_appFrameScopeDepth;
    }
}

extern "C" BOOL Wrp81AppFrameScopeActive() noexcept {
    return g_appFrameScopeDepth > 0 ? TRUE : FALSE;
}

void Wrp81SetModuleHandle(HMODULE module) noexcept {
    g_module = module;
    wrp81::SetApVisualLog(&Wrp81LogMessage);
}

void Wrp81FormatGuid(REFGUID guid, wchar_t (&out)[40]) noexcept {
    std::swprintf(out, 40,
        L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        static_cast<unsigned long>(guid.Data1),
        static_cast<unsigned int>(guid.Data2),
        static_cast<unsigned int>(guid.Data3),
        static_cast<unsigned int>(guid.Data4[0]),
        static_cast<unsigned int>(guid.Data4[1]),
        static_cast<unsigned int>(guid.Data4[2]),
        static_cast<unsigned int>(guid.Data4[3]),
        static_cast<unsigned int>(guid.Data4[4]),
        static_cast<unsigned int>(guid.Data4[5]),
        static_cast<unsigned int>(guid.Data4[6]),
        static_cast<unsigned int>(guid.Data4[7]));
}

namespace {

void AppendLogBytes(const char* bytes, DWORD length) {
    if (length == 0) {
        return;
    }
    wchar_t path[MAX_PATH] = {0};
    GetLogPath(path);

    LockLog();
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        SetFilePointer(file, 0, nullptr, FILE_END);
        DWORD written = 0;
        WriteFile(file, bytes, length, &written, nullptr);
        CloseHandle(file);
    }
    UnlockLog();
}

} // namespace

void Wrp81LogMessage(const char* message) noexcept {
    if (message == nullptr) {
        return;
    }
    char tagged[2304] = {0};
    const int length = std::snprintf(tagged, sizeof(tagged),
        "[pid=%lu tid=%lu] %s",
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(GetCurrentThreadId()), message);
    if (length <= 0) {
        return;
    }
    OutputDebugStringA(tagged);
    AppendLogBytes(tagged, static_cast<DWORD>(std::strlen(tagged)));
}

void Wrp81FlushLog() noexcept {
    // Log writes open/append/close per message; nothing to flush. Kept for VEH.
}

void Wrp81LogComFailure(REFCLSID clsid, REFIID iid, HRESULT hr, const wchar_t* context) noexcept {
    wchar_t clsidText[40] = {0};
    wchar_t iidText[40] = {0};
    wchar_t line[512] = {0};
    Wrp81FormatGuid(clsid, clsidText);
    Wrp81FormatGuid(iid, iidText);
    std::swprintf(line, 512,
        L"wrp81: CoCreateInstance CLSID=%ls IID=%ls hr=0x%08lX ctx=%ls\r\n",
        clsidText, iidText, static_cast<unsigned long>(hr),
        context != nullptr ? context : L"unknown");

    OutputDebugStringW(line);

    char utf8[1024] = {0};
    const int bytes = WideCharToMultiByte(
        CP_UTF8, 0, line, -1, utf8, sizeof(utf8), nullptr, nullptr);
    if (bytes <= 1) {
        return;
    }

    AppendLogBytes(utf8, static_cast<DWORD>(bytes - 1));
}

// ---- diagnostic-only pcshell CoCreateInstance filter ------------------------
// Pure helpers mirroring the fixed IID at twinui.pcshell.dll+0x180558dd8 and
// the 11-entry CLSID table at +0x180646f80, both read from FUN_180016ba0.
// Membership selects extra logging only: it never changes an argument, an
// HRESULT, or an object, and never synthesizes an interface.
namespace {

void FormatGuidNarrow(REFGUID guid, char (&out)[40]) noexcept {
    wchar_t wide[40] = {0};
    Wrp81FormatGuid(guid, wide);
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, out, 40, nullptr, nullptr);
}

// Lazy GIT path reached from the pinned 9c670 subcall chain. Membership adds
// logging on both success and failure; it never changes the call or object.
const GUID kClsidWrp81StdGlobalInterfaceTable = {
    0x00000323, 0x0000, 0x0000,
    {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
const GUID kIidWrp81GlobalInterfaceTable = {
    0x00000146, 0x0000, 0x0000,
    {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

} // namespace

// IID requested by FUN_180016ba0: 0x180558dd8.
const GUID IID_Wrp81PcshellCoCreate = {0x5FEFBB8E, 0x82C3, 0x4EC4,
    {0x93, 0xA0, 0x05, 0xC4, 0xB9, 0xFC, 0xD4, 0xCD}};

// 11-entry CLSID table at twinui.pcshell.dll+0x180646f80.
const GUID kWrp81PcshellClsidTable[11] = {
    {0xFA61E9F8, 0x580E, 0x4575, {0xAB, 0x01, 0x4A, 0x62, 0xC3, 0x1F, 0xCF, 0x43}},
    {0x3B64E510, 0x8192, 0x4224, {0xA7, 0xAD, 0x67, 0xE9, 0xA8, 0x6E, 0xC4, 0x79}},
    {0xDD767E9D, 0xCC0F, 0x47B1, {0x8F, 0x27, 0xBB, 0x89, 0x04, 0x91, 0x33, 0x9D}},
    {0x95B63696, 0x18B6, 0x4D3E, {0x8E, 0xC2, 0xCD, 0xB4, 0x35, 0x23, 0x18, 0xEB}},
    {0xEBB236B1, 0xF57F, 0x480D, {0x9D, 0xE9, 0xB1, 0x5A, 0x87, 0x29, 0x8E, 0xEC}},
    {0x19227DC0, 0xFC88, 0x4AAA, {0x8C, 0x2D, 0xA0, 0xDB, 0x91, 0x3A, 0xA2, 0xFF}},
    {0x0946D37F, 0xCE20, 0x485F, {0x93, 0x14, 0x41, 0x29, 0xB8, 0x03, 0xAA, 0x35}},
    {0x10493933, 0x661B, 0x4083, {0x9C, 0xE0, 0xEF, 0xE4, 0x8A, 0xDD, 0x07, 0x70}},
    {0x0CD069CF, 0xAC9B, 0x41F4, {0x95, 0x71, 0x3A, 0x95, 0xA6, 0x2C, 0x36, 0xA1}},
    {0x7D0E1FD9, 0xE110, 0x45A9, {0x9C, 0x24, 0x95, 0xE7, 0x68, 0x0D, 0x9C, 0xB8}},
    {0x949CAC9A, 0x8ED9, 0x42B5, {0x9B, 0xB8, 0x63, 0x7D, 0x43, 0x12, 0x7E, 0x5D}},
};

extern "C" BOOL WINAPI Wrp81IsPcshellDiagnosticTarget(
    const GUID* clsid, const GUID* iid) noexcept {
    if (clsid != nullptr && iid != nullptr &&
        IsEqualIID(*clsid, kClsidWrp81StdGlobalInterfaceTable) &&
        IsEqualIID(*iid, kIidWrp81GlobalInterfaceTable)) {
        return TRUE;
    }
    if (iid != nullptr && IsEqualIID(*iid, IID_Wrp81PcshellCoCreate)) {
        return TRUE;
    }
    if (clsid != nullptr) {
        for (const GUID& candidate : kWrp81PcshellClsidTable) {
            if (IsEqualIID(*clsid, candidate)) {
                return TRUE;
            }
        }
    }
    return FALSE;
}

extern "C" size_t WINAPI Wrp81FormatPcshellCoCreateDiagnostic(
    const GUID* clsid, const GUID* iid, HRESULT hr,
    const char* context, char* out, size_t outSize) noexcept {
    if (clsid == nullptr || iid == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    char clsidText[40] = {0};
    char iidText[40] = {0};
    FormatGuidNarrow(*clsid, clsidText);
    FormatGuidNarrow(*iid, iidText);
    const int used = std::snprintf(out, outSize,
        "wrp81: pcshell-cocreate CLSID=%s IID=%s hr=0x%08lX ctx=%s\r\n",
        clsidText, iidText,
        static_cast<unsigned long>(static_cast<unsigned int>(hr)),
        context != nullptr ? context : "unknown");
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

using CoCreateInstanceFn = HRESULT (STDMETHODCALLTYPE *)(
    REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);

// Exact SDK signatures from roapi.h, winstring.h and shlobj.h, expressed with
// the locked Win32 type vocabulary instead of including extra SDK headers.
using RoGetActivationFactoryFn = HRESULT (STDMETHODCALLTYPE *)(
    void*, REFIID, void**);
using WindowsGetStringRawBufferFn = const wchar_t* (STDMETHODCALLTYPE *)(
    void*, unsigned int*);
using SHCoCreateInstanceFn = HRESULT (STDMETHODCALLTYPE *)(
    const wchar_t*, const CLSID*, IUnknown*, REFIID, void**);
// RoGetAgileReference(enum AgileReferenceOptions, REFIID, IUnknown*,
//                     IAgileReference**); expressed with SDK vocabulary only.
using RoGetAgileReferenceFn = HRESULT (STDMETHODCALLTYPE *)(
    int, REFIID, IUnknown*, void**);

namespace {

RoGetActivationFactoryFn g_realRoGetActivationFactory = nullptr;
SHCoCreateInstanceFn g_realSHCoCreateInstance = nullptr;
RoGetAgileReferenceFn g_realRoGetAgileReference = nullptr;

void Wrp81LogWideLine(const wchar_t* line) noexcept {
    if (line == nullptr) {
        return;
    }
    char utf8[2048] = {0};
    const int bytes = WideCharToMultiByte(
        CP_UTF8, 0, line, -1, utf8, sizeof(utf8), nullptr, nullptr);
    if (bytes > 1) {
        Wrp81LogMessage(utf8);
    }
}

bool ResolveRealCoCreateInstance(CoCreateInstanceFn& real) noexcept {
    HMODULE ole32 = GetModuleHandleW(L"ole32.dll");
    if (ole32 == nullptr) {
        ole32 = LoadLibraryW(L"ole32.dll");
    }
    if (ole32 == nullptr) {
        return false;
    }
    FARPROC raw = GetProcAddress(ole32, "CoCreateInstance");
    std::memcpy(&real, &raw, sizeof(real));
    return real != nullptr;
}

} // namespace

Wrp81StartMenuCacheProxy::Wrp81StartMenuCacheProxy(IWrp81StartMenuCache* real) noexcept
    : real_(real), refs_(1) {}

HRESULT STDMETHODCALLTYPE Wrp81StartMenuCacheProxy::QueryInterface(
    REFIID riid, void** ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    if (IsEqualIID(riid, IID_Wrp81StartMenuCache81) || IsEqualIID(riid, kIidUnknown)) {
        *ppv = static_cast<IWrp81StartMenuCache*>(this);
        AddRef();
        return S_OK;
    }
    *ppv = nullptr;
    return real_->QueryInterface(riid, ppv);
}

ULONG STDMETHODCALLTYPE Wrp81StartMenuCacheProxy::AddRef() noexcept {
    return refs_.fetch_add(1, std::memory_order_relaxed) + 1;
}

ULONG STDMETHODCALLTYPE Wrp81StartMenuCacheProxy::Release() noexcept {
    const ULONG remaining = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (remaining == 0) {
        real_->Release();
        delete this;
    }
    return remaining;
}

#define WRP81_FORWARD_SLOT(number)                                                   \
    HRESULT STDMETHODCALLTYPE Wrp81StartMenuCacheProxy::Method##number(             \
        ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept {           \
        char message[96];                                                            \
        std::snprintf(message, sizeof(message),                                      \
            "wrp81: start-menu-cache slot=" #number " forwarded\r\n");               \
        Wrp81LogMessage(message);                                                    \
        return real_->Method##number(a1, a2, a3, a4);                                \
    }

WRP81_FORWARD_SLOT(03)
WRP81_FORWARD_SLOT(04)
WRP81_FORWARD_SLOT(05)
WRP81_FORWARD_SLOT(06)
WRP81_FORWARD_SLOT(07)
WRP81_FORWARD_SLOT(08)
WRP81_FORWARD_SLOT(09)
WRP81_FORWARD_SLOT(10)
WRP81_FORWARD_SLOT(11)
WRP81_FORWARD_SLOT(12)

#undef WRP81_FORWARD_SLOT

extern "C" HRESULT Wrp81TryCreateStartMenuCacheProxy(REFCLSID clsid,
    LPUNKNOWN outer, DWORD context, REFIID iid, LPVOID* ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    *ppv = nullptr;
    if (outer != nullptr) {
        return CLASS_E_NOAGGREGATION;
    }

    CoCreateInstanceFn real = nullptr;
    if (!ResolveRealCoCreateInstance(real)) {
        Wrp81LogComFailure(clsid, iid, E_NOTIMPL, L"proxy-ole32-unavailable");
        return E_NOTIMPL;
    }

    IUnknown* raw = nullptr;
    HRESULT hr = real(clsid, nullptr, context, IID_Wrp81StartMenuCache10,
        reinterpret_cast<void**>(&raw));
    if (FAILED(hr) || raw == nullptr) {
        Wrp81LogComFailure(clsid, iid, hr, L"proxy-win10-create-failed");
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    IWrp81StartMenuCache* iface = nullptr;
    hr = raw->QueryInterface(IID_Wrp81StartMenuCache10,
        reinterpret_cast<void**>(&iface));
    raw->Release();
    if (FAILED(hr) || iface == nullptr) {
        Wrp81LogComFailure(clsid, iid, hr, L"proxy-win10-qi-failed");
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    Wrp81StartMenuCacheProxy* proxy = new (std::nothrow) Wrp81StartMenuCacheProxy(iface);
    if (proxy == nullptr) {
        iface->Release();
        Wrp81LogComFailure(clsid, iid, E_OUTOFMEMORY, L"proxy-alloc-failed");
        return E_OUTOFMEMORY;
    }
    *ppv = static_cast<IWrp81StartMenuCache*>(proxy);
    return S_OK;
}

Wrp81SettingSyncTaskProxy::Wrp81SettingSyncTaskProxy(IWrp81SettingSyncTask* real) noexcept
    : real_(real), refs_(1) {}

HRESULT STDMETHODCALLTYPE Wrp81SettingSyncTaskProxy::QueryInterface(
    REFIID riid, void** ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    if (IsEqualIID(riid, IID_Wrp81SettingSyncTask81) || IsEqualIID(riid, kIidUnknown)) {
        *ppv = static_cast<IWrp81SettingSyncTask*>(this);
        AddRef();
        return S_OK;
    }
    *ppv = nullptr;
    return real_->QueryInterface(riid, ppv);
}

ULONG STDMETHODCALLTYPE Wrp81SettingSyncTaskProxy::AddRef() noexcept {
    return refs_.fetch_add(1, std::memory_order_relaxed) + 1;
}

ULONG STDMETHODCALLTYPE Wrp81SettingSyncTaskProxy::Release() noexcept {
    const ULONG remaining = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (remaining == 0) {
        real_->Release();
        delete this;
    }
    return remaining;
}

// Win8.1 explorer calls these vtable slots with four pointer-sized out-args.
// The Win10 ISettingSyncTask object reachable through the replacement IID has
// a different ABI at those slots: forwarding was observed to fault with
// 0xC0000005 inside the Win10/SettingSyncHost side (report section 10m.5).
// This shim therefore satisfies activation and QueryInterface, but reports the
// individual operations as unsupported instead of corrupting that object.
#define WRP81_SETTINGSYNC_STUB_SLOT(number)                                           \
    HRESULT STDMETHODCALLTYPE Wrp81SettingSyncTaskProxy::Method##number(              \
        ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept {             \
        char message[192];                                                            \
        std::snprintf(message, sizeof(message),                                       \
            "wrp81: setting-sync-task slot=" #number " args=%p %p %p %p stub=E_NOTIMPL\r\n", \
            reinterpret_cast<void*>(a1), reinterpret_cast<void*>(a2),                  \
            reinterpret_cast<void*>(a3), reinterpret_cast<void*>(a4));                 \
        Wrp81LogMessage(message);                                                     \
        return E_NOTIMPL;                                                             \
    }

WRP81_SETTINGSYNC_STUB_SLOT(03)
WRP81_SETTINGSYNC_STUB_SLOT(04)
WRP81_SETTINGSYNC_STUB_SLOT(05)
WRP81_SETTINGSYNC_STUB_SLOT(06)
WRP81_SETTINGSYNC_STUB_SLOT(07)
WRP81_SETTINGSYNC_STUB_SLOT(08)
WRP81_SETTINGSYNC_STUB_SLOT(09)

#undef WRP81_SETTINGSYNC_STUB_SLOT

extern "C" HRESULT Wrp81TryCreateTaskbarProxy(REFCLSID clsid,
    LPUNKNOWN outer, DWORD context, REFIID iid, LPVOID* ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    *ppv = nullptr;
    if (outer != nullptr) {
        return CLASS_E_NOAGGREGATION;
    }

    CoCreateInstanceFn real = nullptr;
    if (!ResolveRealCoCreateInstance(real)) {
        Wrp81LogComFailure(clsid, iid, E_NOTIMPL, L"taskbar-proxy-ole32-unavailable");
        return E_NOTIMPL;
    }

    // This CLSID is registered as LocalServer32 only. Production explorer passes
    // CLSCTX_LOCAL_SERVER; OR it in so the factory works for any caller context.
    IUnknown* raw = nullptr;
    HRESULT hr = real(clsid, nullptr, context | CLSCTX_LOCAL_SERVER,
        IID_Wrp81SettingSyncTask10, reinterpret_cast<void**>(&raw));
    if (FAILED(hr) || raw == nullptr) {
        Wrp81LogComFailure(clsid, iid, hr, L"taskbar-proxy-win10-create-failed");
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    IWrp81SettingSyncTask* iface = nullptr;
    hr = raw->QueryInterface(IID_Wrp81SettingSyncTask10,
        reinterpret_cast<void**>(&iface));
    raw->Release();
    if (FAILED(hr) || iface == nullptr) {
        Wrp81LogComFailure(clsid, iid, hr, L"taskbar-proxy-win10-qi-failed");
        return FAILED(hr) ? hr : E_NOINTERFACE;
    }

    Wrp81SettingSyncTaskProxy* proxy =
        new (std::nothrow) Wrp81SettingSyncTaskProxy(iface);
    if (proxy == nullptr) {
        iface->Release();
        Wrp81LogComFailure(clsid, iid, E_OUTOFMEMORY, L"taskbar-proxy-alloc-failed");
        return E_OUTOFMEMORY;
    }
    *ppv = static_cast<IWrp81SettingSyncTask*>(proxy);
    return S_OK;
}

Wrp81ExplorerLauncherProxy::Wrp81ExplorerLauncherProxy() noexcept : refs_(1) {}

HRESULT STDMETHODCALLTYPE Wrp81ExplorerLauncherProxy::QueryInterface(
    REFIID riid, void** ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    if (IsEqualIID(riid, IID_Wrp81ExplorerLauncher81) || IsEqualIID(riid, kIidUnknown)) {
        *ppv = static_cast<IWrp81ExplorerLauncher*>(this);
        AddRef();
        return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
}

ULONG STDMETHODCALLTYPE Wrp81ExplorerLauncherProxy::AddRef() noexcept {
    return refs_.fetch_add(1, std::memory_order_relaxed) + 1;
}

ULONG STDMETHODCALLTYPE Wrp81ExplorerLauncherProxy::Release() noexcept {
    const ULONG remaining = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (remaining == 0) {
        delete this;
    }
    return remaining;
}

// The Win8.1 activation call at explorer+0xa82d3 ignores the method's return
// value and immediately calls IUnknown::Release (slot +0x10). The method
// signatures are private and the Win10 IExplorerLauncher replacement IID has
// no published vtable contract here, so the shim logs the raw x64 arguments
// and returns E_NOTIMPL rather than forwarding into an ABI-incompatible object.
#define WRP81_EXPLORERLAUNCHER_STUB_SLOT(number)                                   \
    HRESULT STDMETHODCALLTYPE Wrp81ExplorerLauncherProxy::Method##number(          \
        ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4,                    \
        ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept {          \
        char message[320];                                                         \
        std::snprintf(message, sizeof(message),                                    \
            "wrp81: explorer-launcher slot=" #number                               \
            " args=%p %p %p %p %p %p %p %p stub=E_NOTIMPL\r\n",                    \
            reinterpret_cast<void*>(a1), reinterpret_cast<void*>(a2),              \
            reinterpret_cast<void*>(a3), reinterpret_cast<void*>(a4),              \
            reinterpret_cast<void*>(a5), reinterpret_cast<void*>(a6),              \
            reinterpret_cast<void*>(a7), reinterpret_cast<void*>(a8));             \
        Wrp81LogMessage(message);                                                  \
        return E_NOTIMPL;                                                          \
    }

WRP81_EXPLORERLAUNCHER_STUB_SLOT(03)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(04)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(05)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(06)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(07)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(08)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(09)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(10)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(11)
WRP81_EXPLORERLAUNCHER_STUB_SLOT(12)

#undef WRP81_EXPLORERLAUNCHER_STUB_SLOT

extern "C" HRESULT Wrp81TryCreateExplorerLauncherProxy(REFCLSID clsid,
    LPUNKNOWN outer, DWORD context, REFIID iid, LPVOID* ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    *ppv = nullptr;
    if (outer != nullptr) {
        return CLASS_E_NOAGGREGATION;
    }

    // Diagnostic only: the Win10 object is probed through the replacement IID
    // found in explorerframe.dll, then released. It is never called or kept.
    CoCreateInstanceFn real = nullptr;
    if (ResolveRealCoCreateInstance(real)) {
        IUnknown* win10 = nullptr;
        const HRESULT probeHr = real(clsid, nullptr, context,
            IID_Wrp81ExplorerLauncher10, reinterpret_cast<void**>(&win10));
        if (win10 != nullptr) {
            win10->Release();
        }
        char message[192] = {0};
        std::snprintf(message, sizeof(message),
            "wrp81: explorer-launcher win10-IID probe hr=0x%08lX\r\n",
            static_cast<unsigned long>(probeHr));
        Wrp81LogMessage(message);
    }

    Wrp81ExplorerLauncherProxy* proxy =
        new (std::nothrow) Wrp81ExplorerLauncherProxy();
    if (proxy == nullptr) {
        Wrp81LogComFailure(clsid, iid, E_OUTOFMEMORY,
            L"explorer-launcher-alloc-failed");
        return E_OUTOFMEMORY;
    }
    *ppv = static_cast<IWrp81ExplorerLauncher*>(proxy);
    return S_OK;
}

HRESULT STDMETHODCALLTYPE Hooked_CoCreateInstance(
    REFCLSID rclsid, LPUNKNOWN outer, DWORD context, REFIID riid, LPVOID* ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    *ppv = nullptr;

    // Windows 8.1 explorer creates the APVisual class inside FUN_14003db44.
    // Windows 10 twinui.dll removed that class factory, so return a minimal
    // in-process COM stub. Only the exact CLSID/IID pair observed by REA is
    // intercepted; every other CoCreateInstance call still forwards.
    if (IsEqualIID(rclsid, wrp81::CLSID_Wrp81ApVisual) &&
        IsEqualIID(riid, wrp81::IID_Wrp81ApVisual)) {
        const HRESULT stubHr = wrp81::Wrp81CreateApVisualStub(riid, ppv);
        Wrp81LogComFailure(rclsid, riid, stubHr, L"apvisual-stub");
        return stubHr;
    }

    if (IsEqualIID(rclsid, CLSID_StartMenuCache81) &&
        IsEqualIID(riid, IID_Wrp81StartMenuCache81)) {
        const HRESULT proxyHr =
            Wrp81TryCreateStartMenuCacheProxy(rclsid, outer, context, riid, ppv);
        Wrp81LogComFailure(rclsid, riid, proxyHr, L"proxy-start-menu-cache");
        return proxyHr;
    }

    if (IsEqualIID(rclsid, CLSID_SettingSyncTask81) &&
        IsEqualIID(riid, IID_Wrp81SettingSyncTask81)) {
        const HRESULT proxyHr =
            Wrp81TryCreateTaskbarProxy(rclsid, outer, context, riid, ppv);
        Wrp81LogComFailure(rclsid, riid, proxyHr, L"taskbar-proxy");
        return proxyHr;
    }

    if (IsEqualIID(rclsid, CLSID_ExplorerLauncher81) &&
        IsEqualIID(riid, IID_Wrp81ExplorerLauncher81)) {
        const HRESULT proxyHr =
            Wrp81TryCreateExplorerLauncherProxy(rclsid, outer, context, riid, ppv);
        Wrp81LogComFailure(rclsid, riid, proxyHr, L"explorer-launcher-proxy");
        return proxyHr;
    }

    CoCreateInstanceFn real = nullptr;
    if (!ResolveRealCoCreateInstance(real)) {
        Wrp81LogComFailure(rclsid, riid, E_NOTIMPL, L"ole32-unavailable");
        return E_NOTIMPL;
    }

    const HRESULT hr = real(rclsid, outer, context, riid, ppv);
    if (Wrp81IsPcshellDiagnosticTarget(&rclsid, &riid)) {
        char line[768] = {0};
        if (Wrp81FormatPcshellCoCreateDiagnostic(&rclsid, &riid, hr,
                "real-CoCreateInstance", line, sizeof(line)) != 0) {
            Wrp81LogMessage(line);
        }
    }
    if (FAILED(hr)) {
        Wrp81LogComFailure(rclsid, riid, hr, L"real-CoCreateInstance");
    }
    return hr;
}

void Wrp81SetRealRoGetActivationFactory(void* real) noexcept {
    std::memcpy(&g_realRoGetActivationFactory, &real,
        sizeof(g_realRoGetActivationFactory));
}

void Wrp81SetRealSHCoCreateInstance(void* real) noexcept {
    std::memcpy(&g_realSHCoCreateInstance, &real,
        sizeof(g_realSHCoCreateInstance));
}

void Wrp81SetRealRoGetAgileReference(void* real) noexcept {
    std::memcpy(&g_realRoGetAgileReference, &real,
        sizeof(g_realRoGetAgileReference));
}

HRESULT STDMETHODCALLTYPE Hooked_RoGetAgileReference(
    int options, REFIID iid, IUnknown* object, void** agileReference) noexcept {
    wchar_t iidText[40] = {0};
    Wrp81FormatGuid(iid, iidText);
    const HRESULT hr = g_realRoGetAgileReference != nullptr
        ? g_realRoGetAgileReference(options, iid, object, agileReference)
        : E_NOTIMPL;
    wchar_t line[512] = {0};
    std::swprintf(line, 512,
        L"wrp81: RoGetAgileReference options=%d IID=%ls obj=%p hr=0x%08lX ctx=real\r\n",
        options, iidText, static_cast<void*>(object),
        static_cast<unsigned long>(hr));
    Wrp81LogWideLine(line);
    return hr;
}

HRESULT STDMETHODCALLTYPE Hooked_RoGetActivationFactory(
    void* activatableClassId, REFIID iid, void** factory) noexcept {
    wchar_t iidText[40] = {0};
    Wrp81FormatGuid(iid, iidText);

    const wchar_t* className = nullptr;
    HMODULE combase = GetModuleHandleW(L"combase.dll");
    if (combase != nullptr) {
        FARPROC raw = GetProcAddress(combase, "WindowsGetStringRawBuffer");
        WindowsGetStringRawBufferFn getRaw = nullptr;
        std::memcpy(&getRaw, &raw, sizeof(getRaw));
        if (getRaw != nullptr) {
            className = getRaw(activatableClassId, nullptr);
        }
    }

    const HRESULT hr = g_realRoGetActivationFactory != nullptr
        ? g_realRoGetActivationFactory(activatableClassId, iid, factory)
        : E_NOTIMPL;

    wchar_t line[1024] = {0};
    std::swprintf(line, 1024,
        L"wrp81: RoGetActivationFactory class=%ls IID=%ls hr=0x%08lX ctx=real\r\n",
        className != nullptr ? className : L"(unresolved)", iidText,
        static_cast<unsigned long>(hr));
    Wrp81LogWideLine(line);
    return hr;
}

HRESULT STDMETHODCALLTYPE Hooked_SHCoCreateInstance(
    const wchar_t* classText, const CLSID* clsid, IUnknown* outer,
    REFIID iid, void** ppv) noexcept {
    wchar_t clsidText[40] = {0};
    wchar_t iidText[40] = {0};
    if (clsid != nullptr) {
        Wrp81FormatGuid(*clsid, clsidText);
    } else {
        std::swprintf(clsidText, 40, L"(null)");
    }
    Wrp81FormatGuid(iid, iidText);

    const HRESULT hr = g_realSHCoCreateInstance != nullptr
        ? g_realSHCoCreateInstance(classText, clsid, outer, iid, ppv)
        : E_NOTIMPL;

    wchar_t line[1024] = {0};
    std::swprintf(line, 1024,
        L"wrp81: SHCoCreateInstance clsid=%ls iid=%ls text=%ls hr=0x%08lX ctx=real\r\n",
        clsidText, iidText,
        classText != nullptr ? classText : L"(null)",
        static_cast<unsigned long>(hr));
    Wrp81LogWideLine(line);
    return hr;
}

namespace {

using GetShellWindowFn = HWND(WINAPI*)();
using FindWindowFn = HWND(WINAPI*)(const wchar_t*, const wchar_t*);
using FindWindowExFn = HWND(WINAPI*)(HWND, HWND, const wchar_t*, const wchar_t*);
using ShowWindowFn = BOOL(WINAPI*)(HWND, int);
using CreateWindowExFn = HWND(WINAPI*)(DWORD, const wchar_t*, const wchar_t*,
    DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void*);
using OpenEventFn = HANDLE(WINAPI*)(DWORD, BOOL, const wchar_t*);
using RegisterWindowMessageFn = UINT(WINAPI*)(const wchar_t*);
using RegisterClassExFn = ATOM(WINAPI*)(const WNDCLASSEXW*);
using RegisterClassFn = ATOM(WINAPI*)(const WNDCLASSW*);
using DefWindowProcFn = LRESULT(WINAPI*)(HWND, UINT, WPARAM, LPARAM);
using SetWindowLongPtrFn = LONG_PTR(WINAPI*)(HWND, int, LONG_PTR);
using CreateWindowInBandFn = HWND(WINAPI*)(DWORD, const wchar_t*,
    const wchar_t*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE,
    void*, DWORD);
using CreateWindowInBandExFn = HWND(WINAPI*)(DWORD, const wchar_t*,
    const wchar_t*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE,
    void*, DWORD);
using TrackPopupMenuExFn = BOOL(WINAPI*)(HMENU, UINT, int, int, HWND,
    LPTPMPARAMS);
using TrackPopupMenuFn = BOOL(WINAPI*)(HMENU, UINT, int, int, int, HWND,
    const RECT*);
using OpenThemeDataFn = HANDLE(WINAPI*)(HWND, const wchar_t*);
using GetThemePartSizeFn = HRESULT(WINAPI*)(HANDLE, HDC, int, int, RECT*,
    int, SIZE*);
using IsThemePartDefinedFn = BOOL(WINAPI*)(HANDLE, int, int);
using GetThemeFilenameFn = HRESULT(WINAPI*)(HANDLE, int, int, int,
    wchar_t*, int);
using GetThemeIntFn = HRESULT(WINAPI*)(HANDLE, int, int, int, int*);
using GetThemeMarginsFn = HRESULT(WINAPI*)(HANDLE, HDC, int, int, int,
    RECT*, Wrp81ThemeMargins*);
using GetThemePropertyOriginFn = HRESULT(WINAPI*)(HANDLE, int, int, int,
    int*);
using FrameWrapperSetWindowBandFn = LONG(WINAPI*)(ULONG_PTR, DWORD,
    ULONG_PTR, ULONG_PTR);
using DestroyWindowFn = BOOL(WINAPI*)(HWND);
using PostMessageFn = BOOL(WINAPI*)(HWND, UINT, WPARAM, LPARAM);
using SendMessageFn = LRESULT(WINAPI*)(HWND, UINT, WPARAM, LPARAM);
using SendMessageTimeoutFn = LRESULT(WINAPI*)(HWND, UINT, WPARAM, LPARAM,
    UINT, UINT, PDWORD_PTR);
using CallWindowProcFn = LRESULT(WINAPI*)(WNDPROC, HWND, UINT, WPARAM, LPARAM);
using DispatchMessageFn = LRESULT(WINAPI*)(const MSG*);
using LoadStringWFn = int(WINAPI*)(HINSTANCE, UINT, LPWSTR, int);

GetShellWindowFn g_realGetShellWindow = nullptr;
FindWindowFn g_realFindWindowW = nullptr;
FindWindowExFn g_realFindWindowExW = nullptr;
ShowWindowFn g_realShowWindow = nullptr;
CreateWindowExFn g_realCreateWindowExW = nullptr;
OpenEventFn g_realOpenEventW = nullptr;
RegisterWindowMessageFn g_realRegisterWindowMessageW = nullptr;
RegisterClassExFn g_realRegisterClassExW = nullptr;
RegisterClassFn g_realRegisterClassW = nullptr;
DefWindowProcFn g_realDefWindowProcW = nullptr;
SetWindowLongPtrFn g_realSetWindowLongPtrW = nullptr;
CreateWindowInBandFn g_realCreateWindowInBand = nullptr;
CreateWindowInBandExFn g_realCreateWindowInBandEx = nullptr;
FrameWrapperSetWindowBandFn g_realFrameWrapperSetWindowBand = nullptr;
ULONG_PTR g_frameWrapperSetWindowBandTargetRva = 0;
// Updated by the installer to the slot RVA that actually validated, so the
// log reports the real layout instead of only the original 0x50EE70 pin.
ULONG_PTR g_frameWrapperSetWindowBandSlotRva = 0x50EE70;

// Class atoms returned by RegisterClassExW live in the window-station atom
// table; GetAtomNameW can return 0 for them. Remember successful registrations
// so an integer atom can be resolved to its exact class name.
struct Wrp81AtomNameEntry {
    ATOM atom;
    wchar_t name[128];
};
static Wrp81AtomNameEntry g_wrp81AtomNames[64];
// Guarded by g_wrp81AtomNameLock; the count is published only after the slot
// is fully initialized so a concurrent resolver never reads a partial entry.
static LONG g_wrp81AtomNameCount = 0;
static std::atomic_flag g_wrp81AtomNameLock = ATOMIC_FLAG_INIT;

static void Wrp81LockAtomMap() noexcept {
    while (g_wrp81AtomNameLock.test_and_set(std::memory_order_acquire)) {
        Sleep(0);
    }
}

static void Wrp81UnlockAtomMap() noexcept {
    g_wrp81AtomNameLock.clear(std::memory_order_release);
}

extern "C" void WINAPI Wrp81RecordClassAtom(ATOM atom,
    const wchar_t* name) noexcept {
    if (atom == 0 || name == nullptr || IS_INTRESOURCE(name)) {
        return;
    }
    Wrp81LockAtomMap();
    for (LONG i = 0; i < g_wrp81AtomNameCount; ++i) {
        if (g_wrp81AtomNames[i].atom == atom) {
            std::wcsncpy(g_wrp81AtomNames[i].name, name,
                ARRAYSIZE(g_wrp81AtomNames[i].name) - 1);
            g_wrp81AtomNames[i].name[ARRAYSIZE(g_wrp81AtomNames[i].name) - 1] = L'\0';
            Wrp81UnlockAtomMap();
            return;
        }
    }
    if (g_wrp81AtomNameCount < static_cast<LONG>(ARRAYSIZE(g_wrp81AtomNames))) {
        Wrp81AtomNameEntry& slot = g_wrp81AtomNames[g_wrp81AtomNameCount];
        slot.atom = atom;
        std::wcsncpy(slot.name, name, ARRAYSIZE(slot.name) - 1);
        slot.name[ARRAYSIZE(slot.name) - 1] = L'\0';
        ++g_wrp81AtomNameCount;
    }
    Wrp81UnlockAtomMap();
}

extern "C" BOOL WINAPI Wrp81ResolveClassAtom(ATOM atom, wchar_t* out,
    DWORD outChars) noexcept {
    if (atom == 0 || out == nullptr || outChars == 0) {
        return FALSE;
    }
    out[0] = L'\0';
    if (GlobalGetAtomNameW(atom, out, outChars) != 0) {
        return TRUE;
    }
    if (GetAtomNameW(atom, out, outChars) != 0) {
        return TRUE;
    }
    Wrp81LockAtomMap();
    const LONG count = g_wrp81AtomNameCount;
    for (LONG i = 0; i < count; ++i) {
        if (g_wrp81AtomNames[i].atom == atom) {
            std::wcsncpy(out, g_wrp81AtomNames[i].name, outChars - 1);
            out[outChars - 1] = L'\0';
            Wrp81UnlockAtomMap();
            return TRUE;
        }
    }
    Wrp81UnlockAtomMap();
    return FALSE;
}

DestroyWindowFn g_realDestroyWindow = nullptr;
PostMessageFn g_realPostMessageW = nullptr;
SendMessageFn g_realSendMessageW = nullptr;
SendMessageTimeoutFn g_realSendMessageTimeoutW = nullptr;
CallWindowProcFn g_realCallWindowProcW = nullptr;
DispatchMessageFn g_realDispatchMessageW = nullptr;
LoadStringWFn g_realLoadStringW = nullptr;
TrackPopupMenuExFn g_realTrackPopupMenuEx = nullptr;
TrackPopupMenuFn g_realTrackPopupMenu = nullptr;
OpenThemeDataFn g_realOpenThemeData = nullptr;
GetThemePartSizeFn g_realGetThemePartSize = nullptr;
IsThemePartDefinedFn g_realIsThemePartDefined = nullptr;
GetThemeFilenameFn g_realGetThemeFilename = nullptr;
GetThemeIntFn g_realGetThemeInt = nullptr;
GetThemeMarginsFn g_realGetThemeMargins = nullptr;
GetThemePropertyOriginFn g_realGetThemePropertyOrigin = nullptr;

// Guards the part-13 side query against observing its own hooked calls.
thread_local bool g_inPart13Diagnostic = false;

template <typename Fn>
void StoreRealApi(void* real, Fn& target) noexcept {
    std::memcpy(&target, &real, sizeof(target));
}

// Theme probe pointers are monotonic: a module without a target slot must not
// clear a pointer an already-patched module still calls through.
template <typename Fn>
void StoreRealThemeApi(void* real, Fn& target) noexcept {
    if (real == nullptr) {
        return;
    }
    StoreRealApi(real, target);
}

template <typename Fn>
void ResolveThemeApiFromExport(const char* name, Fn& target) noexcept {
    if (target != nullptr) {
        return;
    }
    HMODULE uxtheme = GetModuleHandleW(L"uxtheme.dll");
    if (uxtheme == nullptr) {
        return;
    }
    FARPROC proc = GetProcAddress(uxtheme, name);
    if (proc == nullptr) {
        return;
    }
    StoreRealApi(reinterpret_cast<void*>(proc), target);
}

CreateWindowInBandFn ResolveRealCreateWindowInBand() noexcept {
    if (g_realCreateWindowInBand != nullptr) {
        return g_realCreateWindowInBand;
    }
    HMODULE module = GetModuleHandleW(L"user32.dll");
    FARPROC proc = module != nullptr
        ? GetProcAddress(module, "CreateWindowInBand") : nullptr;
    if (proc == nullptr) {
        module = GetModuleHandleW(
            L"api-ms-win-rtcore-ntuser-private-l1-1-0.dll");
        if (module != nullptr) {
            proc = GetProcAddress(module, "CreateWindowInBand");
        }
    }
    if (proc == nullptr) {
        return nullptr;
    }
    CreateWindowInBandFn resolved = nullptr;
    std::memcpy(&resolved, &proc, sizeof(resolved));
    g_realCreateWindowInBand = resolved;
    return resolved;
}

// A Win32 class name argument may be MAKEINTATOM(value) instead of a string.
const wchar_t* SafeClassName(const wchar_t* value) noexcept {
    return value != nullptr && reinterpret_cast<ULONG_PTR>(value) <= 0xFFFF
        ? L"(atom)" : value;
}

} // namespace

void Wrp81SetRealLoadStringW(void* real) noexcept {
    StoreRealApi(real, g_realLoadStringW);
}

extern "C" void Wrp81SetRealCreateWindowInBand(void* real) noexcept {
    StoreRealApi(real, g_realCreateWindowInBand);
}

void Wrp81SetRealApplicationFrameCreateWindowInBandEx(void* real) noexcept {
    StoreRealApi(real, g_realCreateWindowInBandEx);
}

void Wrp81SetRealTrackPopupMenuApis(void* realEx, void* realPlain) noexcept {
    StoreRealApi(realEx, g_realTrackPopupMenuEx);
    StoreRealApi(realPlain, g_realTrackPopupMenu);
}

void Wrp81SetRealThemeProbeApis(void* openThemeData, void* getThemePartSize,
    void* isThemePartDefined, void* getThemeFilename, void* getThemeInt,
    void* getThemeMargins, void* getThemePropertyOrigin) noexcept {
    StoreRealThemeApi(openThemeData, g_realOpenThemeData);
    StoreRealThemeApi(getThemePartSize, g_realGetThemePartSize);
    StoreRealThemeApi(isThemePartDefined, g_realIsThemePartDefined);
    StoreRealThemeApi(getThemeFilename, g_realGetThemeFilename);
    StoreRealThemeApi(getThemeInt, g_realGetThemeInt);
    StoreRealThemeApi(getThemeMargins, g_realGetThemeMargins);
    StoreRealThemeApi(getThemePropertyOrigin, g_realGetThemePropertyOrigin);

    // explorer.exe imports only GetThemeMargins of the four query APIs, so the
    // remaining real entry points are taken from the UxTheme export table that
    // is already loaded for this target.
    ResolveThemeApiFromExport("GetThemeFilename", g_realGetThemeFilename);
    ResolveThemeApiFromExport("GetThemeInt", g_realGetThemeInt);
    ResolveThemeApiFromExport("GetThemeMargins", g_realGetThemeMargins);
    ResolveThemeApiFromExport("GetThemePropertyOrigin",
        g_realGetThemePropertyOrigin);
}

bool Wrp81ThemeDiagReady() noexcept {
    return g_realIsThemePartDefined != nullptr &&
        g_realGetThemeFilename != nullptr && g_realGetThemeInt != nullptr &&
        g_realGetThemeMargins != nullptr &&
        g_realGetThemePropertyOrigin != nullptr;
}

void Wrp81SetRealFrameWrapperSetWindowBand(void* real,
    ULONG_PTR targetRva, ULONG_PTR slotRva) noexcept {
    StoreRealApi(real, g_realFrameWrapperSetWindowBand);
    g_frameWrapperSetWindowBandTargetRva = targetRva;
    g_frameWrapperSetWindowBandSlotRva = slotRva;
}

void Wrp81SetRealShellGuardApis(void* getShellWindow, void* findWindowW,
    void* findWindowExW, void* showWindow, void* createWindowExW,
    void* openEventW, void* registerWindowMessageW, void* registerClassExW,
    void* registerClassW, void* defWindowProcW, void* setWindowLongPtrW,
    void* createWindowInBand, void* destroyWindow, void* postMessageW,
    void* sendMessageW, void* sendMessageTimeoutW, void* callWindowProcW,
    void* dispatchMessageW) noexcept {
    StoreRealApi(getShellWindow, g_realGetShellWindow);
    StoreRealApi(findWindowW, g_realFindWindowW);
    StoreRealApi(findWindowExW, g_realFindWindowExW);
    StoreRealApi(showWindow, g_realShowWindow);
    StoreRealApi(createWindowExW, g_realCreateWindowExW);
    StoreRealApi(openEventW, g_realOpenEventW);
    StoreRealApi(registerWindowMessageW, g_realRegisterWindowMessageW);
    StoreRealApi(registerClassExW, g_realRegisterClassExW);
    StoreRealApi(registerClassW, g_realRegisterClassW);
    StoreRealApi(defWindowProcW, g_realDefWindowProcW);
    StoreRealApi(setWindowLongPtrW, g_realSetWindowLongPtrW);
    StoreRealApi(createWindowInBand, g_realCreateWindowInBand);
    StoreRealApi(destroyWindow, g_realDestroyWindow);
    StoreRealApi(postMessageW, g_realPostMessageW);
    StoreRealApi(sendMessageW, g_realSendMessageW);
    StoreRealApi(sendMessageTimeoutW, g_realSendMessageTimeoutW);
    StoreRealApi(callWindowProcW, g_realCallWindowProcW);
    StoreRealApi(dispatchMessageW, g_realDispatchMessageW);
}

extern "C" int WINAPI Hooked_LoadStringW(HINSTANCE instance, UINT id,
    LPWSTR buffer, int maxChars) noexcept {
    const int result = g_realLoadStringW != nullptr
        ? g_realLoadStringW(instance, id, buffer, maxChars) : 0;
    if (id == 0x358U) {
        wchar_t line[512] = {0};
        std::swprintf(line, 512,
            L"wrp81: diag LoadStringW instance=%p id=0x%X max=%d -> %d err=%lu\r\n",
            reinterpret_cast<void*>(instance), static_cast<unsigned>(id),
            maxChars, result, static_cast<unsigned long>(GetLastError()));
        Wrp81LogWideLine(line);
        if (result == 0 && buffer != nullptr && maxChars > 1) {
            // Sandbox/dist payloads do not include explorer.exe.mui, so Win8.1
            // explorer's overflow "Customize..." resource 0x358 may be unavailable.
            // FUN_14004d210 only needs a non-empty SysLink text; this fallback keeps
            // NotifyIconOverflowWindow WM_CREATE from failing on missing MUI only.
            static constexpr wchar_t kFallback[] = L"<A id=\"customize\">Customize...</A>";
            int i = 0;
            for (; kFallback[i] != L'\0' && i < maxChars - 1; ++i) {
                buffer[i] = kFallback[i];
            }
            buffer[i] = L'\0';
            Wrp81LogWideLine(
                L"wrp81: diag LoadStringW id=0x358 fallback applied\r\n");
            return i;
        }
    }
    return result;
}

extern "C" HWND WINAPI Hooked_GetShellWindow() noexcept {
    const HWND result = g_realGetShellWindow != nullptr
        ? g_realGetShellWindow() : nullptr;
    wchar_t line[256] = {0};
    std::swprintf(line, 256,
        L"wrp81: guard GetShellWindow -> %p\r\n",
        reinterpret_cast<void*>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" HWND WINAPI Hooked_FindWindowW(
    const wchar_t* className, const wchar_t* windowName) noexcept {
    const HWND result = g_realFindWindowW != nullptr
        ? g_realFindWindowW(className, windowName) : nullptr;
    wchar_t line[512] = {0};
    std::swprintf(line, 512,
        L"wrp81: guard FindWindowW class=%ls title=%ls -> %p\r\n",
        SafeClassName(className),
        windowName != nullptr ? windowName : L"(null)",
        reinterpret_cast<void*>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" HWND WINAPI Hooked_FindWindowExW(HWND parent, HWND childAfter,
    const wchar_t* className, const wchar_t* windowName) noexcept {
    const HWND result = g_realFindWindowExW != nullptr
        ? g_realFindWindowExW(parent, childAfter, className, windowName) : nullptr;
    wchar_t line[512] = {0};
    std::swprintf(line, 512,
        L"wrp81: guard FindWindowExW parent=%p after=%p class=%ls title=%ls -> %p\r\n",
        reinterpret_cast<void*>(parent), reinterpret_cast<void*>(childAfter),
        SafeClassName(className),
        windowName != nullptr ? windowName : L"(null)",
        reinterpret_cast<void*>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" BOOL WINAPI Hooked_ShowWindow(HWND window, int command) noexcept {
    const BOOL result = g_realShowWindow != nullptr
        ? g_realShowWindow(window, command) : FALSE;
    wchar_t line[256] = {0};
    std::swprintf(line, 256,
        L"wrp81: guard ShowWindow hwnd=%p cmd=%d visible=%d -> %d\r\n",
        reinterpret_cast<void*>(window), command, IsWindowVisible(window) ? 1 : 0,
        static_cast<int>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" HWND WINAPI Hooked_CreateWindowExW(DWORD exStyle,
    const wchar_t* className, const wchar_t* windowName, DWORD style,
    int x, int y, int width, int height, HWND parent, HMENU menu,
    HINSTANCE instance, void* param) noexcept {
    const ULONG_PTR callerBase = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR callerRet = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const ULONG_PTR callerRva = callerRet >= callerBase ? callerRet - callerBase : 0;

    // Capture the registered class state immediately before creation. If the
    // class was subclassed after RegisterClassW, this shows the actual wndproc
    // that CreateWindowExW will dispatch WM_NCCREATE to.
    if (className != nullptr && SafeClassName(className) == className) {
        WNDCLASSEXW wc;
        std::memset(&wc, 0, sizeof(wc));
        wc.cbSize = sizeof(wc);
        const BOOL found = GetClassInfoExW(GetModuleHandleW(nullptr), className, &wc);
        wchar_t state[512] = {0};
        std::swprintf(state, 512,
            L"wrp81: guard CreateWindowExW class-state class=%ls found=%d wndproc=%p style=0x%08lX extra=%d\\r\\n",
            className, static_cast<int>(found),
            found ? reinterpret_cast<void*>(wc.lpfnWndProc) : nullptr,
            found ? static_cast<unsigned long>(wc.style) : 0UL,
            found ? static_cast<int>(wc.cbWndExtra) : -1);
        Wrp81LogWideLine(state);
    }

    wchar_t before[320] = {0};
    std::swprintf(before, 320,
        L"wrp81: guard CreateWindowExW pre-call rva=0x%llX class=%ls\\r\\n",
        static_cast<unsigned long long>(callerRva),
        className != nullptr ? SafeClassName(className) : L"(null)");
    Wrp81LogWideLine(before);

    HINSTANCE createInstance = instance;
    const wchar_t* safeCreateClass = SafeClassName(className);
    const bool trackedCreate = className != nullptr && safeCreateClass != nullptr &&
        std::wcscmp(safeCreateClass, L"(atom)") != 0 &&
        Wrp81IsDiagnosticWindowClass(className);
    if (trackedCreate) {
        createInstance = GetModuleHandleW(nullptr);
    }

    // Diagnostic-only: clear the thread last-error left by the class-state
    // logger above, so err=183 cannot be a stale OPEN_ALWAYS log-file error.
    const DWORD preError = GetLastError();
    SetLastError(0);
    const HWND result = g_realCreateWindowExW != nullptr
        ? g_realCreateWindowExW(exStyle, className, windowName, style,
            x, y, width, height, parent, menu, createInstance, param) : nullptr;
    // Capture the Win32 failure before any logging call can overwrite it.
    const DWORD postError = GetLastError();
    const DWORD lastError = result == nullptr ? postError : 0;
    if (className != nullptr && !IS_INTRESOURCE(className)) {
        wchar_t probe[384] = {0};
        std::swprintf(probe, 384,
            L"wrp81: guard CreateWindowExW name-probe ptr=%p cmp=%d result=%p\\r\\n",
            className, std::wcscmp(className, L"Shell_TrayWnd") == 0 ? 1 : 0,
            result);
        Wrp81LogWideLine(probe);
    }
    const wchar_t* scopeTag = Wrp81AppFrameScopeActive()
        ? L" scope=appframe" : L"";
    wchar_t line[768] = {0};
    std::swprintf(line, 768,
        L"wrp81: guard CreateWindowExW caller_rva=0x%llX class=%ls name=%ls style=0x%08lX ex=0x%08lX rect=(%d,%d)-(%d,%d) parent=%p lpParam=%p -> %p preErr=%lu err=%lu%s\r\n",
        static_cast<unsigned long long>(callerRva),
        SafeClassName(className),
        windowName != nullptr ? windowName : L"(null)",
        static_cast<unsigned long>(style), static_cast<unsigned long>(exStyle),
        x, y, width, height, reinterpret_cast<void*>(parent), param,
        reinterpret_cast<void*>(result), static_cast<unsigned long>(preError),
        static_cast<unsigned long>(lastError), scopeTag);
    Wrp81LogWideLine(line);

    // explorer+0x1460 branches on the per-object message-map pointer at +0x250.
    // A null value sends WM_NCCREATE to DefWindowProcW; a non-null value calls
    // vtable[+0x20] of that nested object first.
    if (param != nullptr && className != nullptr &&
        SafeClassName(className) == className) {
        wchar_t map[512] = {0};
        if (IsBadReadPtr(param, 0x400) != 0) {
            std::swprintf(map, 320,
                L"wrp81: guard CreateWindowExW object-map class=%ls lpParam=%p unreadable\\r\\n",
                className, param);
        } else {
            void** object = reinterpret_cast<void**>(param);
            void* nested = object[0x250 / sizeof(void*)];
            std::swprintf(map, 512,
                L"wrp81: guard CreateWindowExW object-map class=%ls lpParam=%p map250=%p msg2c0=%lu msg3bc=%lu msg3c0=%lu count3d0=%ld\\r\\n",
                className, param, nested,
                static_cast<unsigned long>(reinterpret_cast<ULONG_PTR>(object[0x2c0 / sizeof(void*)])),
                static_cast<unsigned long>(reinterpret_cast<ULONG_PTR>(object[0x3bc / sizeof(void*)])),
                static_cast<unsigned long>(reinterpret_cast<ULONG_PTR>(object[0x3c0 / sizeof(void*)])),
                static_cast<long>(reinterpret_cast<LONG_PTR>(object[0x3d0 / sizeof(void*)])));
        }
        Wrp81LogWideLine(map);
    }

    // ERROR_ALREADY_EXISTS means a window of this class is still present.
    // Resolve it directly through the saved real pointer to avoid recursion.
    if (result == nullptr && lastError == ERROR_ALREADY_EXISTS &&
        className != nullptr && SafeClassName(className) == className) {
        HWND existing = g_realFindWindowW != nullptr
            ? g_realFindWindowW(className, nullptr) : nullptr;
        wchar_t conflict[320] = {0};
        std::swprintf(conflict, 320,
            L"wrp81: guard CreateWindowExW already-exists class=%ls existing=%p isWindow=%d\r\n",
            className, reinterpret_cast<void*>(existing),
            existing != nullptr && IsWindow(existing) ? 1 : 0);
        Wrp81LogWideLine(conflict);
    }

    // On failure, record the C++ object vtable that the tray wndproc dispatches
    // through (explorer+0x1160 reads CREATESTRUCT.lpCreateParams -> vtable[0]
    // and vtable[+0x10] during WM_NCCREATE/WM_CREATE).
    if (result == nullptr && param != nullptr &&
        className != nullptr && SafeClassName(className) == className) {
        void** vtable = *reinterpret_cast<void***>(param);
        wchar_t vt[320] = {0};
        std::swprintf(vt, 320,
            L"wrp81: guard CreateWindowExW fail-vtable obj=%p vt[0]=%p vt[2]=%p\r\n",
            param, vtable != nullptr ? vtable[0] : nullptr,
            vtable != nullptr ? vtable[2] : nullptr);
        Wrp81LogWideLine(vt);
    }
    return result;
}

extern "C" HANDLE WINAPI Hooked_OpenEventW(DWORD access, BOOL inherit,
    const wchar_t* name) noexcept {
    const HANDLE result = g_realOpenEventW != nullptr
        ? g_realOpenEventW(access, inherit, name) : nullptr;
    wchar_t line[512] = {0};
    std::swprintf(line, 512,
        L"wrp81: guard OpenEventW name=%ls access=0x%08lX -> %p err=%lu\r\n",
        name != nullptr ? name : L"(null)", static_cast<unsigned long>(access),
        reinterpret_cast<void*>(result), static_cast<unsigned long>(GetLastError()));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" UINT WINAPI Hooked_RegisterWindowMessageW(
    const wchar_t* messageName) noexcept {
    const UINT result = g_realRegisterWindowMessageW != nullptr
        ? g_realRegisterWindowMessageW(messageName) : 0;
    wchar_t line[512] = {0};
    std::swprintf(line, 512,
        L"wrp81: guard RegisterWindowMessageW name=%ls -> %u\r\n",
        messageName != nullptr ? messageName : L"(null)",
        static_cast<unsigned>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" ATOM WINAPI Hooked_RegisterClassExW(
    const WNDCLASSEXW* windowClass) noexcept {
    WNDCLASSEXW local;
    const WNDCLASSEXW* wc = windowClass;
    const wchar_t* className = windowClass != nullptr ? SafeClassName(windowClass->lpszClassName) : nullptr;
    const bool tracked = className != nullptr && std::wcscmp(className, L"(atom)") != 0 &&
        Wrp81IsDiagnosticWindowClass(windowClass->lpszClassName);
    HINSTANCE normalized = GetModuleHandleW(nullptr);
    if (tracked && windowClass != nullptr) {
        local = *windowClass;
        if (local.cbSize == sizeof(local)) {
            if ((local.style & CS_GLOBALCLASS) != 0) {
                local.style &= ~static_cast<UINT>(CS_GLOBALCLASS);
            }
            local.hInstance = normalized;
            wc = &local;
        }
    }

    ATOM result = g_realRegisterClassExW != nullptr ? g_realRegisterClassExW(wc) : 0;
    DWORD lastError = result == 0 ? GetLastError() : 0;
    if (result != 0 && windowClass != nullptr &&
        windowClass->lpszClassName != nullptr &&
        !IS_INTRESOURCE(windowClass->lpszClassName)) {
        Wrp81RecordClassAtom(result, windowClass->lpszClassName);
    }

    if (tracked && result == 0 && lastError == ERROR_CLASS_ALREADY_EXISTS &&
        windowClass != nullptr && windowClass->lpszClassName != nullptr &&
        !IS_INTRESOURCE(windowClass->lpszClassName)) {
        WNDCLASSEXW existing;
        std::memset(&existing, 0, sizeof(existing));
        existing.cbSize = sizeof(existing);
        const BOOL found = GetClassInfoExW(normalized, windowClass->lpszClassName, &existing);
        wchar_t recover[512] = {0};
        std::swprintf(recover, 512,
            L"wrp81: guard RegisterClassExW class=%ls already-exists found=%d hInstance=%p style=0x%08lX\\r\\n",
            windowClass->lpszClassName, static_cast<int>(found),
            reinterpret_cast<void*>(normalized),
            static_cast<unsigned long>(wc != nullptr ? wc->style : 0UL));
        Wrp81LogWideLine(recover);
        // Do not fabricate an atom; keep original failure semantics.
    }

    wchar_t line[640] = {0};
    if (windowClass != nullptr) {
        std::swprintf(line, 640,
            L"wrp81: guard RegisterClassExW class=%ls wndproc=%p style=0x%08lX hInstance=%p norm=%d -> %u err=%lu\r\n",
            SafeClassName(windowClass->lpszClassName),
            reinterpret_cast<void*>(windowClass->lpfnWndProc),
            static_cast<unsigned long>(windowClass->style),
            reinterpret_cast<void*>(windowClass->hInstance),
            tracked ? 1 : 0,
            static_cast<unsigned>(result), static_cast<unsigned long>(lastError));
    } else {
        std::swprintf(line, 640, L"wrp81: guard RegisterClassExW class=(null) -> %u err=%lu\r\n",
            static_cast<unsigned>(result), static_cast<unsigned long>(lastError));
    }
    Wrp81LogWideLine(line);
    return result;
}

extern "C" ATOM WINAPI Hooked_RegisterClassW(
    const WNDCLASSW* windowClass) noexcept {
    WNDCLASSW local;
    const WNDCLASSW* wc = windowClass;
    const wchar_t* className = windowClass != nullptr ? SafeClassName(windowClass->lpszClassName) : nullptr;
    const bool tracked = className != nullptr && std::wcscmp(className, L"(atom)") != 0 &&
        Wrp81IsDiagnosticWindowClass(windowClass->lpszClassName);
    HINSTANCE normalized = GetModuleHandleW(nullptr);
    if (tracked && windowClass != nullptr) {
        local = *windowClass;
        if ((local.style & CS_GLOBALCLASS) != 0) {
            local.style &= ~static_cast<UINT>(CS_GLOBALCLASS);
        }
        local.hInstance = normalized;
        wc = &local;
    }

    ATOM result = g_realRegisterClassW != nullptr ? g_realRegisterClassW(wc) : 0;
    DWORD lastError = result == 0 ? GetLastError() : 0;

    if (tracked && result == 0 && lastError == ERROR_CLASS_ALREADY_EXISTS &&
        windowClass != nullptr && windowClass->lpszClassName != nullptr &&
        !IS_INTRESOURCE(windowClass->lpszClassName)) {
        WNDCLASSW existing;
        std::memset(&existing, 0, sizeof(existing));
        const BOOL found = GetClassInfoW(normalized, windowClass->lpszClassName, &existing);
        wchar_t recover[512] = {0};
        std::swprintf(recover, 512,
            L"wrp81: guard RegisterClassW class=%ls already-exists found=%d hInstance=%p style=0x%08lX\\r\\n",
            windowClass->lpszClassName, static_cast<int>(found),
            reinterpret_cast<void*>(normalized),
            static_cast<unsigned long>(wc != nullptr ? wc->style : 0UL));
        Wrp81LogWideLine(recover);
        // Do not fabricate an atom; keep original failure semantics.
    }

    wchar_t line[640] = {0};
    if (windowClass != nullptr) {
        std::swprintf(line, 640,
            L"wrp81: guard RegisterClassW class=%ls wndproc=%p style=0x%08lX hInstance=%p norm=%d -> %u err=%lu\r\n",
            SafeClassName(windowClass->lpszClassName),
            reinterpret_cast<void*>(windowClass->lpfnWndProc),
            static_cast<unsigned long>(windowClass->style),
            reinterpret_cast<void*>(windowClass->hInstance),
            tracked ? 1 : 0,
            static_cast<unsigned>(result), static_cast<unsigned long>(lastError));
    } else {
        std::swprintf(line, 640, L"wrp81: guard RegisterClassW class=(null) -> %u err=%lu\r\n",
            static_cast<unsigned>(result), static_cast<unsigned long>(lastError));
    }
    Wrp81LogWideLine(line);
    return result;
}

extern "C" LRESULT WINAPI Hooked_DefWindowProcW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const LRESULT result = g_realDefWindowProcW != nullptr
        ? g_realDefWindowProcW(window, message, wParam, lParam) : 0;
    wchar_t line[512] = {0};
    std::swprintf(line, 512,
        L"wrp81: guard DefWindowProcW caller_rva=0x%llX hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX -> %lld\\r\\n",
        static_cast<unsigned long long>(ret >= base ? ret - base : 0),
        reinterpret_cast<void*>(window), static_cast<unsigned>(message),
        static_cast<unsigned long long>(wParam),
        static_cast<unsigned long long>(lParam),
        static_cast<long long>(result));
    Wrp81LogWideLine(line);
    if (message == WM_NCCREATE || message == WM_CREATE) {
        wchar_t cls[128] = {0};
        const int length = GetClassNameW(window, cls, ARRAYSIZE(cls));
        if (length > 0 && Wrp81IsDiagnosticWindowClass(cls)) {
            wchar_t marked[384] = {0};
            std::swprintf(marked, ARRAYSIZE(marked),
                L"wrp81: diag create-msg class=%ls hwnd=%p msg=0x%04X entered=1 ret=%lld\\r\\n",
                cls, window, static_cast<unsigned>(message),
                static_cast<long long>(result));
            Wrp81LogWideLine(marked);
        }
    }
    return result;
}

extern "C" LONG_PTR WINAPI Hooked_SetWindowLongPtrW(HWND window, int index,
    LONG_PTR value) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const ULONG_PTR rva = ret >= base ? ret - base : 0;
    const LONG_PTR result = g_realSetWindowLongPtrW != nullptr
        ? g_realSetWindowLongPtrW(window, index, value) : 0;
    wchar_t line[320] = {0};
    std::swprintf(line, 320,
        L"wrp81: guard SetWindowLongPtrW caller_rva=0x%llX hwnd=%p index=%d value=%p -> %lld\\r\\n",
        static_cast<unsigned long long>(rva),
        reinterpret_cast<void*>(window), index,
        reinterpret_cast<void*>(value), static_cast<long long>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" HWND WINAPI Hooked_CreateWindowInBand(DWORD exStyle,
    const wchar_t* className, const wchar_t* windowName, DWORD style,
    int x, int y, int width, int height, HWND parent, HMENU menu,
    HINSTANCE instance, void* param, DWORD band) noexcept {
    const CreateWindowInBandFn realCreate = ResolveRealCreateWindowInBand();
    const HWND result = realCreate != nullptr
        ? realCreate(exStyle, className, windowName, style,
            x, y, width, height, parent, menu, instance, param, band)
        : nullptr;
    const DWORD callError = GetLastError();
    wchar_t atomName[128] = {0};
    const wchar_t* shownClass = SafeClassName(className);
    if (className != nullptr && IS_INTRESOURCE(className)) {
        const ATOM atom = static_cast<ATOM>(reinterpret_cast<ULONG_PTR>(className));
        if (!Wrp81ResolveClassAtom(atom, atomName, ARRAYSIZE(atomName))) {
            std::swprintf(atomName, ARRAYSIZE(atomName), L"atom=%u", atom);
        }
        shownClass = atomName;
    }
    const wchar_t* scopeTag = Wrp81AppFrameScopeActive()
        ? L" scope=appframe" : L"";
    wchar_t line[1024] = {0};
    std::swprintf(line, 1024,
        L"wrp81: guard CreateWindowInBand class=%ls name=%ls style=0x%08lX ex=0x%08lX "
        L"band=%lu x=%d y=%d w=%d h=%d parent=%p menu=%p instance=%p lpParam=%p -> %p err=%lu%s\\r\\n",
        shownClass,
        windowName != nullptr ? windowName : L"(null)",
        static_cast<unsigned long>(style), static_cast<unsigned long>(exStyle),
        static_cast<unsigned long>(band), x, y, width, height,
        reinterpret_cast<void*>(parent), reinterpret_cast<void*>(menu),
        reinterpret_cast<void*>(instance), param,
        reinterpret_cast<void*>(result), static_cast<unsigned long>(callError),
        scopeTag);
    Wrp81LogWideLine(line);

    HWND finalResult = result;
    DWORD finalError = callError;
    if (result == nullptr && callError == ERROR_ACCESS_DENIED) {
        wchar_t decision[256] = {0};
        std::swprintf(decision, ARRAYSIZE(decision),
            L"wrp81: CreateWindowInBand fallback invoked class=%ls band=%lu\\r\\n",
            shownClass, static_cast<unsigned long>(band));
        Wrp81LogWideLine(decision);
        finalResult = Wrp81CreateWindowInBandFallback(nullptr, callError,
            exStyle, className, windowName, style, x, y, width, height,
            parent, menu, instance, param, band);
        // The seam restores the original error for non-matching classes and the
        // retry's own error for an authorized attempt, so always use its result.
        finalError = GetLastError();
    }
    SetLastError(finalError);
    return finalResult;
}

extern "C" size_t WINAPI Wrp81FormatApplicationFrameIatDiagnostic(
    const Wrp81ApplicationFrameIatSnapshot* snapshot, wchar_t* out,
    size_t outChars) noexcept {
    if (snapshot == nullptr || out == nullptr || outChars == 0) {
        return 0;
    }
    out[0] = L'\0';

    wchar_t atomName[64] = {0};
    const wchar_t* shownClass = L"(null)";
    if (snapshot->className != nullptr) {
        if (IS_INTRESOURCE(snapshot->className)) {
            const ATOM atom = static_cast<ATOM>(
                reinterpret_cast<ULONG_PTR>(snapshot->className));
            std::swprintf(atomName, ARRAYSIZE(atomName), L"atom=%u",
                static_cast<unsigned int>(atom));
            shownClass = atomName;
        } else {
            shownClass = snapshot->className;
        }
    }
    const wchar_t* shownName = snapshot->windowName != nullptr
        ? snapshot->windowName : L"(null)";

    const int written = std::swprintf(out, outChars,
        L"wrp81: ApplicationFrame CreateWindowInBandEx tid=%lu scope=%d "
        L"class=%ls name=%ls band=%lu style=0x%08lX ex=0x%08lX "
        L"x=%d y=%d w=%d h=%d parent=%p menu=%p instance=%p lpParam=%p "
        L"-> %p err=%lu rva=0x%llX\r\n",
        static_cast<unsigned long>(snapshot->tid), snapshot->scope,
        shownClass, shownName, static_cast<unsigned long>(snapshot->band),
        static_cast<unsigned long>(snapshot->style),
        static_cast<unsigned long>(snapshot->exStyle),
        snapshot->x, snapshot->y, snapshot->width, snapshot->height,
        reinterpret_cast<void*>(snapshot->parent),
        reinterpret_cast<void*>(snapshot->menu),
        reinterpret_cast<void*>(snapshot->instance), snapshot->param,
        reinterpret_cast<void*>(snapshot->hwnd),
        static_cast<unsigned long>(snapshot->err),
        static_cast<unsigned long long>(snapshot->slotRva));
    if (written <= 0) {
        return 0;
    }
    return static_cast<size_t>(written) < outChars
        ? static_cast<size_t>(written) : outChars - 1;
}

extern "C" HWND WINAPI Hooked_CreateWindowInBandEx(DWORD exStyle,
    const wchar_t* className, const wchar_t* windowName, DWORD style,
    int x, int y, int width, int height, HWND parent, HMENU menu,
    HINSTANCE instance, void* param, DWORD band) noexcept {
    const CreateWindowInBandExFn realCreate = g_realCreateWindowInBandEx;
    const HWND result = realCreate != nullptr
        ? realCreate(exStyle, className, windowName, style,
            x, y, width, height, parent, menu, instance, param, band)
        : nullptr;
    const DWORD callError = GetLastError();

    Wrp81ApplicationFrameIatSnapshot snapshot = {};
    snapshot.tid = static_cast<ULONG>(GetCurrentThreadId());
    snapshot.scope = Wrp81AppFrameScopeActive() ? 1 : 0;
    snapshot.className = className;
    snapshot.windowName = windowName;
    snapshot.band = band;
    snapshot.style = style;
    snapshot.exStyle = exStyle;
    snapshot.x = x;
    snapshot.y = y;
    snapshot.width = width;
    snapshot.height = height;
    snapshot.hwnd = result;
    snapshot.parent = parent;
    snapshot.menu = menu;
    snapshot.instance = instance;
    snapshot.param = param;
    snapshot.err = callError;
    snapshot.slotRva = 0x6AE08;

    wchar_t line[1024] = {0};
    if (Wrp81FormatApplicationFrameIatDiagnostic(&snapshot, line,
            ARRAYSIZE(line)) != 0) {
        Wrp81LogWideLine(line);
    }
    SetLastError(callError);
    return result;
}

extern "C" size_t WINAPI Wrp81FormatTrackPopupMenuDiagnostic(
    const Wrp81TrackPopupMenuSnapshot* snapshot, wchar_t* out,
    size_t outChars) noexcept {
    if (snapshot == nullptr || out == nullptr || outChars == 0) {
        return 0;
    }
    out[0] = L'\0';
    const wchar_t* apiName = snapshot->api == 0
        ? L"TrackPopupMenuEx" : L"TrackPopupMenu";
    const int written = std::swprintf(out, outChars,
        L"wrp81: %ls hwnd=0x%llX hmenu=0x%llX itemCount=%d "
        L"flags=0x%08lX x=%d y=%d ret=%d err=%lu\r\n",
        apiName,
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(snapshot->hwnd)),
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(snapshot->hmenu)),
        snapshot->itemCount,
        static_cast<unsigned long>(snapshot->flags),
        snapshot->x, snapshot->y, static_cast<int>(snapshot->ret),
        static_cast<unsigned long>(snapshot->err));
    if (written <= 0) {
        return 0;
    }
    return static_cast<size_t>(written) < outChars
        ? static_cast<size_t>(written) : outChars - 1;
}

static void Wrp81LogTrackPopupMenu(int api, HWND hwnd, HMENU hmenu,
    int itemCount, UINT flags, int x, int y, BOOL result, DWORD err) noexcept {
    Wrp81TrackPopupMenuSnapshot snapshot = {};
    snapshot.api = api;
    snapshot.hwnd = hwnd;
    snapshot.hmenu = hmenu;
    snapshot.itemCount = itemCount;
    snapshot.flags = flags;
    snapshot.x = x;
    snapshot.y = y;
    snapshot.ret = result;
    snapshot.err = err;

    wchar_t line[512] = {0};
    if (Wrp81FormatTrackPopupMenuDiagnostic(&snapshot, line,
            ARRAYSIZE(line)) != 0) {
        Wrp81LogWideLine(line);
    }
}

extern "C" BOOL WINAPI Hooked_TrackPopupMenuEx(HMENU hmenu, UINT flags,
    int x, int y, HWND hwnd, LPTPMPARAMS params) noexcept {
    const TrackPopupMenuExFn realTrack = g_realTrackPopupMenuEx;
    const BOOL result = realTrack != nullptr
        ? realTrack(hmenu, flags, x, y, hwnd, params)
        : FALSE;
    const DWORD callError = GetLastError();
    const int itemCount = GetMenuItemCount(hmenu);
    Wrp81LogTrackPopupMenu(0, hwnd, hmenu, itemCount, flags, x, y, result,
        callError);
    SetLastError(callError);
    return result;
}

extern "C" BOOL WINAPI Hooked_TrackPopupMenu(HMENU hmenu, UINT flags,
    int x, int y, int reserved, HWND hwnd, const RECT* rect) noexcept {
    const TrackPopupMenuFn realTrack = g_realTrackPopupMenu;
    const BOOL result = realTrack != nullptr
        ? realTrack(hmenu, flags, x, y, reserved, hwnd, rect)
        : FALSE;
    const DWORD callError = GetLastError();
    const int itemCount = GetMenuItemCount(hmenu);
    Wrp81LogTrackPopupMenu(1, hwnd, hmenu, itemCount, flags, x, y, result,
        callError);
    SetLastError(callError);
    return result;
}

// One-shot diagnostic: report the visual style uxtheme considers active in
// this process. This distinguishes "the 8.1 style was rejected" from "the 8.1
// style was never selected at all", which the per-part probe cannot show.
static void Wrp81LogCurrentThemeNameOnce() noexcept {
    static volatile LONG logged = 0;
    if (InterlockedCompareExchange(&logged, 1, 0) != 0) {
        return;
    }
    HMODULE ux = GetModuleHandleW(L"uxtheme.dll");
    if (ux == nullptr) {
        return;
    }
    FARPROC raw = GetProcAddress(ux, "GetCurrentThemeName");
    if (raw == nullptr) {
        return;
    }
    using GetCurrentThemeNameFn =
        HRESULT(WINAPI*)(LPWSTR, int, LPWSTR, int, LPWSTR, int);
    GetCurrentThemeNameFn real = nullptr;
    std::memcpy(&real, &raw, sizeof(real));
    wchar_t style[260] = {0};
    wchar_t color[64] = {0};
    wchar_t size[64] = {0};
    const HRESULT hr = real(style, 260, color, 64, size, 64);
    char styleText[520] = {0};
    char colorText[128] = {0};
    char sizeText[128] = {0};
    WideCharToMultiByte(CP_UTF8, 0, style, -1, styleText,
        static_cast<int>(sizeof(styleText)), nullptr, nullptr);
    WideCharToMultiByte(CP_UTF8, 0, color, -1, colorText,
        static_cast<int>(sizeof(colorText)), nullptr, nullptr);
    WideCharToMultiByte(CP_UTF8, 0, size, -1, sizeText,
        static_cast<int>(sizeof(sizeText)), nullptr, nullptr);
    char line[768] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme current style hr=0x%08lX style=\"%s\" color=\"%s\" "
        "size=\"%s\"\r\n",
        static_cast<unsigned long>(static_cast<unsigned int>(hr)),
        styleText, colorText, sizeText);
    Wrp81LogMessage(line);
}

extern "C" HANDLE WINAPI Hooked_OpenThemeData(HWND window,
    const wchar_t* classList) noexcept {
    // Ensure the signature bypass is in place before uxtheme evaluates a theme
    // file. The attach-time/install-time pass covers already-loaded modules, but
    // this keeps the check idempotent if a theme DLL loaded later.
    Wrp81EnsureThemeSignatureBypass();
    Wrp81LogCurrentThemeNameOnce();
    const OpenThemeDataFn realOpen = g_realOpenThemeData;
    const HANDLE result = realOpen != nullptr
        ? realOpen(window, classList)
        : nullptr;
    const DWORD callError = GetLastError();
    char classText[200] = {0};
    if (classList == nullptr) {
        std::snprintf(classText, sizeof(classText), "(null)");
    } else {
        const int bytes = WideCharToMultiByte(CP_UTF8, 0, classList, -1,
            classText, sizeof(classText), nullptr, nullptr);
        if (bytes <= 0) {
            std::snprintf(classText, sizeof(classText), "(unreadable)");
        }
    }
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme OpenThemeData hwnd=0x%llX class=\"%s\" "
        "ret=0x%llX err=%lu\r\n",
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(window)),
        classText,
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(result)),
        static_cast<unsigned long>(callError));
    Wrp81LogMessage(line);
    SetLastError(callError);
    return result;
}

namespace {

// TMT property ids from vssym32.h; the locked header set does not include it.
constexpr int kThemePart13 = 13;
constexpr int kThemePart13State = 0;
constexpr int kTmtImageCount = 2401;
constexpr int kTmtImageFile = 3001;
constexpr int kTmtSizingMargins = 3601;

// A theme file string is untrusted input; keep the log line one printable row.
void FormatThemeName(char* out, size_t outChars, const wchar_t* text) noexcept {
    if (out == nullptr || outChars == 0) {
        return;
    }
    out[0] = '\0';
    if (text == nullptr) {
        std::snprintf(out, outChars, "?");
        return;
    }
    char utf8[256] = {0};
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, text, -1, utf8,
        static_cast<int>(sizeof(utf8)), nullptr, nullptr);
    if (bytes <= 0) {
        std::snprintf(out, outChars, "(unreadable)");
        return;
    }
    size_t used = 0;
    for (; used + 1 < outChars && utf8[used] != '\0'; ++used) {
        const unsigned char value = static_cast<unsigned char>(utf8[used]);
        if (value < 0x20 || value == 0x7F) {
            out[used] = '?';
        } else {
            out[used] = static_cast<char>(value);
        }
    }
    out[used] = '\0';
}

// Non-reentrant side query: only the stored real pointers are used, so the
// probe never observes its own hooks and never changes the caller's result.
void LogThemePart13Diagnostic(HANDLE theme) noexcept {
    if (g_inPart13Diagnostic) {
        return;
    }
    g_inPart13Diagnostic = true;

    int defined = -1;
    wchar_t file[260] = {0};
    bool fileFound = false;
    int imageCount = -1;
    Wrp81ThemeMargins margins = {-1, -1, -1, -1};
    bool marginsFound = false;
    int origin = -1;

    if (g_realIsThemePartDefined != nullptr) {
        defined = g_realIsThemePartDefined(theme, kThemePart13,
            kThemePart13State) ? 1 : 0;
    }
    if (g_realGetThemeFilename != nullptr &&
        g_realGetThemeFilename(theme, kThemePart13, kThemePart13State,
            kTmtImageFile, file,
            static_cast<int>(sizeof(file) / sizeof(file[0]))) == S_OK) {
        fileFound = true;
    }
    if (g_realGetThemeInt != nullptr &&
        g_realGetThemeInt(theme, kThemePart13, kThemePart13State,
            kTmtImageCount, &imageCount) != S_OK) {
        imageCount = -1;
    }
    if (g_realGetThemeMargins != nullptr &&
        g_realGetThemeMargins(theme, nullptr, kThemePart13, kThemePart13State,
            kTmtSizingMargins, nullptr, &margins) == S_OK) {
        marginsFound = true;
    }
    if (g_realGetThemePropertyOrigin != nullptr &&
        g_realGetThemePropertyOrigin(theme, kThemePart13, kThemePart13State,
            kTmtImageFile, &origin) != S_OK) {
        origin = -1;
    }

    char name[200] = {0};
    FormatThemeName(name, sizeof(name), fileFound ? file : nullptr);
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme part13 diag theme=0x%llX defined=%d file=\"%s\" "
        "count=%d margins=%d,%d,%d,%d origin=%d\r\n",
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(theme)),
        defined, name, imageCount,
        marginsFound ? margins.cxLeftWidth : -1,
        marginsFound ? margins.cyTopHeight : -1,
        marginsFound ? margins.cxRightWidth : -1,
        marginsFound ? margins.cyBottomHeight : -1,
        origin);
    Wrp81LogMessage(line);
    g_inPart13Diagnostic = false;
}

} // namespace

extern "C" HRESULT WINAPI Hooked_GetThemePartSize(HANDLE theme, HDC hdc,
    int part, int state, RECT* rect, int sizeType, SIZE* size) noexcept {
    const GetThemePartSizeFn realPartSize = g_realGetThemePartSize;
    const HRESULT result = realPartSize != nullptr
        ? realPartSize(theme, hdc, part, state, rect, sizeType, size)
        : E_FAIL;
    const DWORD callError = GetLastError();
    const long cx = size != nullptr ? static_cast<long>(size->cx) : -1;
    const long cy = size != nullptr ? static_cast<long>(size->cy) : -1;
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme GetThemePartSize theme=0x%llX hdc=0x%llX part=%d "
        "state=%d sizeType=%d hr=0x%08lX cx=%ld cy=%ld err=%lu\r\n",
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(theme)),
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(hdc)),
        part, state, sizeType, static_cast<unsigned long>(result),
        cx, cy, static_cast<unsigned long>(callError));
    Wrp81LogMessage(line);
    if (SUCCEEDED(result) && size != nullptr && part == kThemePart13 &&
        size->cx == 1 && size->cy == 1) {
        LogThemePart13Diagnostic(theme);
    }
    SetLastError(callError);
    return result;
}

extern "C" BOOL WINAPI Hooked_IsThemePartDefined(HANDLE theme, int part,
    int state) noexcept {
    const IsThemePartDefinedFn realDefined = g_realIsThemePartDefined;
    const BOOL result = realDefined != nullptr
        ? realDefined(theme, part, state)
        : FALSE;
    const DWORD callError = GetLastError();
    char line[320] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme IsThemePartDefined theme=0x%llX part=%d state=%d "
        "ret=%d err=%lu\r\n",
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(theme)),
        part, state, static_cast<int>(result),
        static_cast<unsigned long>(callError));
    Wrp81LogMessage(line);
    SetLastError(callError);
    return result;
}

extern "C" HRESULT WINAPI Hooked_GetThemeFilename(HANDLE theme, int part,
    int state, int prop, wchar_t* file, int maxChars) noexcept {
    const GetThemeFilenameFn realFile = g_realGetThemeFilename;
    const HRESULT result = realFile != nullptr
        ? realFile(theme, part, state, prop, file, maxChars)
        : E_FAIL;
    const DWORD callError = GetLastError();
    char name[200] = {0};
    FormatThemeName(name, sizeof(name), SUCCEEDED(result) ? file : nullptr);
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme GetThemeFilename theme=0x%llX part=%d state=%d "
        "prop=%d hr=0x%08lX file=\"%s\" err=%lu\r\n",
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(theme)),
        part, state, prop, static_cast<unsigned long>(result), name,
        static_cast<unsigned long>(callError));
    Wrp81LogMessage(line);
    SetLastError(callError);
    return result;
}

extern "C" HRESULT WINAPI Hooked_GetThemeInt(HANDLE theme, int part, int state,
    int prop, int* value) noexcept {
    const GetThemeIntFn realInt = g_realGetThemeInt;
    const HRESULT result = realInt != nullptr
        ? realInt(theme, part, state, prop, value)
        : E_FAIL;
    const DWORD callError = GetLastError();
    const int logged = SUCCEEDED(result) && value != nullptr ? *value : -1;
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme GetThemeInt theme=0x%llX part=%d state=%d prop=%d "
        "hr=0x%08lX value=%d err=%lu\r\n",
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(theme)),
        part, state, prop, static_cast<unsigned long>(result), logged,
        static_cast<unsigned long>(callError));
    Wrp81LogMessage(line);
    SetLastError(callError);
    return result;
}

extern "C" HRESULT WINAPI Hooked_GetThemeMargins(HANDLE theme, HDC hdc,
    int part, int state, int prop, RECT* rect,
    Wrp81ThemeMargins* margins) noexcept {
    const GetThemeMarginsFn realMargins = g_realGetThemeMargins;
    const HRESULT result = realMargins != nullptr
        ? realMargins(theme, hdc, part, state, prop, rect, margins)
        : E_FAIL;
    const DWORD callError = GetLastError();
    const bool available = SUCCEEDED(result) && margins != nullptr;
    char line[448] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme GetThemeMargins theme=0x%llX hdc=0x%llX part=%d "
        "state=%d prop=%d hr=0x%08lX l=%d t=%d r=%d b=%d err=%lu\r\n",
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(theme)),
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(hdc)),
        part, state, prop, static_cast<unsigned long>(result),
        available ? margins->cxLeftWidth : -1,
        available ? margins->cyTopHeight : -1,
        available ? margins->cxRightWidth : -1,
        available ? margins->cyBottomHeight : -1,
        static_cast<unsigned long>(callError));
    Wrp81LogMessage(line);
    SetLastError(callError);
    return result;
}

extern "C" HRESULT WINAPI Hooked_GetThemePropertyOrigin(HANDLE theme, int part,
    int state, int prop, int* origin) noexcept {
    const GetThemePropertyOriginFn realOrigin = g_realGetThemePropertyOrigin;
    const HRESULT result = realOrigin != nullptr
        ? realOrigin(theme, part, state, prop, origin)
        : E_FAIL;
    const DWORD callError = GetLastError();
    const int logged = SUCCEEDED(result) && origin != nullptr ? *origin : -1;
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme GetThemePropertyOrigin theme=0x%llX part=%d state=%d "
        "prop=%d hr=0x%08lX origin=%d err=%lu\r\n",
        static_cast<unsigned long long>(
            reinterpret_cast<ULONG_PTR>(theme)),
        part, state, prop, static_cast<unsigned long>(result), logged,
        static_cast<unsigned long>(callError));
    Wrp81LogMessage(line);
    SetLastError(callError);
    return result;
}

extern "C" size_t WINAPI Wrp81FormatFrameWrapperSetWindowBandDiagnostic(
    const Wrp81FrameWrapperSetWindowBandSnapshot* snapshot, wchar_t* out,
    size_t outChars) noexcept {
    if (snapshot == nullptr || out == nullptr || outChars == 0) {
        return 0;
    }
    out[0] = L'\0';
    const int written = std::swprintf(out, outChars,
        L"wrp81: twinui FrameWrapper SetWindowBand tid=%lu "
        L"this=0x%llX vtable=0x%llX band=%lu hwnd=0x%llX "
        L"hr=0x%08lX err=%lu slotRva=0x%llX targetRva=0x%llX "
        L"target=0x%llX\r\n",
        static_cast<unsigned long>(snapshot->tid),
        static_cast<unsigned long long>(snapshot->thisPtr),
        static_cast<unsigned long long>(snapshot->vtable),
        static_cast<unsigned long>(snapshot->band),
        static_cast<unsigned long long>(snapshot->hwnd),
        static_cast<unsigned long>(snapshot->hr),
        static_cast<unsigned long>(snapshot->err),
        static_cast<unsigned long long>(snapshot->slotRva),
        static_cast<unsigned long long>(snapshot->targetRva),
        static_cast<unsigned long long>(snapshot->targetFn));
    if (written <= 0) {
        return 0;
    }
    return static_cast<size_t>(written) < outChars
        ? static_cast<size_t>(written) : outChars - 1;
}

// Log-only replacement for the FrameWrapper vtable slot. The original slot
// value is stored by the installer and called with the same arguments; the
// returned HRESULT and thread error are restored unchanged after logging.
extern "C" LONG WINAPI Hooked_FrameWrapperSetWindowBand(
    ULONG_PTR thisPtr, DWORD band, ULONG_PTR arg3, ULONG_PTR arg4) noexcept {
    const FrameWrapperSetWindowBandFn realFn = g_realFrameWrapperSetWindowBand;
    const LONG hr = realFn != nullptr
        ? realFn(thisPtr, band, arg3, arg4)
        : static_cast<LONG>(HRESULT_FROM_WIN32(ERROR_INVALID_FUNCTION));
    const DWORD callError = GetLastError();

    Wrp81FrameWrapperSetWindowBandSnapshot snapshot = {};
    snapshot.thisPtr = thisPtr;
    snapshot.vtable = thisPtr != 0
        ? *reinterpret_cast<const ULONG_PTR*>(thisPtr) : 0;
    snapshot.slotRva = g_frameWrapperSetWindowBandSlotRva;
    snapshot.targetFn = reinterpret_cast<ULONG_PTR>(realFn);
    snapshot.targetRva = g_frameWrapperSetWindowBandTargetRva;
    snapshot.band = band;
    snapshot.hwnd = thisPtr != 0
        ? *reinterpret_cast<const ULONG_PTR*>(thisPtr + 0x20) : 0;
    snapshot.hr = hr;
    snapshot.err = callError;
    snapshot.tid = static_cast<ULONG>(GetCurrentThreadId());

    wchar_t line[1024] = {0};
    if (Wrp81FormatFrameWrapperSetWindowBandDiagnostic(&snapshot, line,
            ARRAYSIZE(line)) != 0) {
        Wrp81LogWideLine(line);
    }

    // Narrow compat shim: observed Sandbox crash path fails SetWindowBand with
    // E_ACCESSDENIED on band==3, causing TouchKeyboardExperienceManager
    // InitializeViewInfoIfNeeded to FailFast_Hr (0xB07). Override only this
    // exact case to S_OK, preserving original hr/err in diagnostics and the
    // original GetLastError.
    if (hr == static_cast<LONG>(0x80070005U) && band == 3) {
        wchar_t ovLine[1024] = {0};
        const int ovWritten = std::swprintf(ovLine, ARRAYSIZE(ovLine),
            L"wrp81: OVERRIDE FrameWrapper SetWindowBand tid=%lu "
            L"this=0x%llX band=%lu hwnd=0x%llX hr=0x%08lX err=%lu "
            L"returned=S_OK\r\n",
            static_cast<unsigned long>(snapshot.tid),
            static_cast<unsigned long long>(snapshot.thisPtr),
            static_cast<unsigned long>(snapshot.band),
            static_cast<unsigned long long>(snapshot.hwnd),
            static_cast<unsigned long>(snapshot.hr),
            static_cast<unsigned long>(snapshot.err));
        if (ovWritten > 0) {
            Wrp81LogWideLine(ovLine);
        }
        SetLastError(callError);
        return S_OK;
    }

    SetLastError(callError);
    return hr;
}

extern "C" BOOL WINAPI Hooked_DestroyWindow(HWND window) noexcept {
    const BOOL result = g_realDestroyWindow != nullptr
        ? g_realDestroyWindow(window) : FALSE;
    const DWORD lastError = result == FALSE ? GetLastError() : 0;
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    wchar_t line[320] = {0};
    std::swprintf(line, 320,
        L"wrp81: guard DestroyWindow hwnd=%p caller=0x%llX caller_rva=0x%llX -> %d err=%lu\\r\\n",
        reinterpret_cast<void*>(window),
        static_cast<unsigned long long>(ret),
        static_cast<unsigned long long>(ret >= base ? ret - base : 0),
        static_cast<int>(result), static_cast<unsigned long>(lastError));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" BOOL WINAPI Hooked_PostMessageW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const BOOL result = g_realPostMessageW != nullptr
        ? g_realPostMessageW(window, message, wParam, lParam) : FALSE;
    wchar_t line[320] = {0};
    std::swprintf(line, 320,
        L"wrp81: guard PostMessageW caller_rva=0x%llX hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX -> %d\\r\\n",
        static_cast<unsigned long long>(ret >= base ? ret - base : 0),
        reinterpret_cast<void*>(window), static_cast<unsigned>(message),
        static_cast<unsigned long long>(wParam),
        static_cast<unsigned long long>(lParam), static_cast<int>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" void Wrp81CleanupHook(void* object) noexcept {
    void** fields = reinterpret_cast<void**>(object);
    void* hwnd8 = nullptr;
    void* startHwnd428 = nullptr;
    void* field70 = nullptr;
    void* field3b0 = nullptr;
    unsigned long msg2c0 = 0;
    unsigned long msg3c0 = 0;
    if (object != nullptr && IsBadReadPtr(object, 0x430) == 0) {
        hwnd8 = fields[0x8 / sizeof(void*)];
        startHwnd428 = fields[0x428 / sizeof(void*)];
        field70 = fields[0x70 / sizeof(void*)];
        field3b0 = fields[0x3b0 / sizeof(void*)];
        msg2c0 = static_cast<unsigned long>(
            reinterpret_cast<ULONG_PTR>(fields[0x2c0 / sizeof(void*)]));
        msg3c0 = static_cast<unsigned long>(
            reinterpret_cast<ULONG_PTR>(fields[0x3c0 / sizeof(void*)]));
    }
    wchar_t line[448] = {0};
    std::swprintf(line, ARRAYSIZE(line),
        L"wrp81: cleanup-enter object=%p hwnd8=%p startHwnd428=%p field70=%p field3b0=%p msg2c0=%lu msg3c0=%lu\\r\\n",
        object, hwnd8, startHwnd428, field70, field3b0, msg2c0, msg3c0);
    Wrp81LogWideLine(line);

    using CaptureStackFn = USHORT(NTAPI*)(DWORD, DWORD, PVOID*, PDWORD);
    FARPROC rawCaptureStack = GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlCaptureStackBackTrace");
    CaptureStackFn captureStack = nullptr;
    if (rawCaptureStack != nullptr) {
        std::memcpy(&captureStack, &rawCaptureStack, sizeof(captureStack));
    }
    if (captureStack != nullptr) {
        PVOID frames[16] = {0};
        const USHORT count = captureStack(0, 16, frames, nullptr);
        HMODULE module = GetModuleHandleW(nullptr);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
            reinterpret_cast<BYTE*>(module) + dos->e_lfanew);
        const ULONG_PTR imageBase = reinterpret_cast<ULONG_PTR>(module);
        const ULONG_PTR imageEnd = imageBase + nt->OptionalHeader.SizeOfImage;
        wchar_t stackLine[1024] = {0};
        size_t used = 0;
        for (USHORT i = 0; i < count; ++i) {
            const ULONG_PTR address = reinterpret_cast<ULONG_PTR>(frames[i]);
            if (address < imageBase || address >= imageEnd) {
                continue;
            }
            wchar_t part[64] = {0};
            const int n = std::swprintf(part, 64, L" 0x%llX",
                static_cast<unsigned long long>(address - imageBase));
            if (n > 0 && used + static_cast<size_t>(n) + 32 < ARRAYSIZE(stackLine)) {
                std::wcscat(stackLine, part);
                used += static_cast<size_t>(n);
            }
        }
        wchar_t framed[1120] = {0};
        std::swprintf(framed, ARRAYSIZE(framed),
            L"wrp81: cleanup-stack count=%u rvas:%ls\r\n",
            static_cast<unsigned>(count), stackLine);
        Wrp81LogWideLine(framed);

        // Diagnostic-only: resolve every captured frame, including frames in
        // user32/ntdll, so the caller that delivered WM_DESTROY can be located.
        for (USHORT i = 0; i < count; ++i) {
            const ULONG_PTR address = reinterpret_cast<ULONG_PTR>(frames[i]);
            HMODULE frameModule = nullptr;
            wchar_t modulePath[MAX_PATH] = {0};
            const BOOL found = GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(address), &frameModule);
            if (found && frameModule != nullptr) {
                GetModuleFileNameW(frameModule, modulePath, ARRAYSIZE(modulePath));
            }
            const wchar_t* name = modulePath;
            if (const wchar_t* slash = std::wcsrchr(modulePath, L'\\')) {
                name = slash + 1;
            }
            const ULONG_PTR moduleBase = reinterpret_cast<ULONG_PTR>(frameModule);
            wchar_t detail[512] = {0};
            std::swprintf(detail, ARRAYSIZE(detail),
                L"wrp81: cleanup-frame[%u] addr=0x%llX module=%ls base=0x%llX off=0x%llX\r\n",
                static_cast<unsigned>(i),
                static_cast<unsigned long long>(address), name,
                static_cast<unsigned long long>(moduleBase),
                address >= moduleBase && frameModule != nullptr
                    ? static_cast<unsigned long long>(address - moduleBase) : 0ULL);
            Wrp81LogWideLine(detail);
        }
    }

    using CleanupFn = void(WINAPI*)(void*);
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const auto original = reinterpret_cast<CleanupFn>(base + 0x59320);
    original(object);
}

extern "C" void Wrp81DestroyMessageHook(void* object, unsigned int message,
    unsigned long long third, unsigned long long fourth,
    unsigned long long fifth, unsigned long long sixth) noexcept {
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: wm-destroy-branch object=%p msg=0x%X third=0x%llX "
        "fourth=0x%llX fifth=0x%llX sixth=0x%llX\r\n",
        object, static_cast<unsigned>(message),
        static_cast<unsigned long long>(third),
        static_cast<unsigned long long>(fourth),
        static_cast<unsigned long long>(fifth),
        static_cast<unsigned long long>(sixth));
    Wrp81LogMessage(line);
}

using CreateThreadFn = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, SIZE_T,
    LPTHREAD_START_ROUTINE, void*, DWORD, DWORD*);
using PostQuitMessageFn = void(WINAPI*)(int);
using ExitThreadFn = void(WINAPI*)(DWORD);
CreateThreadFn g_realCreateThread = nullptr;
PostQuitMessageFn g_realPostQuitMessage = nullptr;
ExitThreadFn g_realExitThread = nullptr;

void Wrp81SetRealThreadApis(void* createThread, void* postQuitMessage,
    void* exitThread) noexcept {
    std::memcpy(&g_realCreateThread, &createThread, sizeof(g_realCreateThread));
    std::memcpy(&g_realPostQuitMessage, &postQuitMessage,
        sizeof(g_realPostQuitMessage));
    std::memcpy(&g_realExitThread, &exitThread, sizeof(g_realExitThread));
}

extern "C" HANDLE WINAPI Hooked_CreateThread(LPSECURITY_ATTRIBUTES attributes,
    SIZE_T stackSize, LPTHREAD_START_ROUTINE start, void* parameter,
    DWORD flags, DWORD* threadId) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR caller = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const ULONG_PTR startAddress = reinterpret_cast<ULONG_PTR>(start);
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: create-thread caller_rva=0x%llX start_rva=0x%llX param=%p flags=0x%lX\r\n",
        static_cast<unsigned long long>(caller >= base ? caller - base : 0),
        static_cast<unsigned long long>(startAddress >= base ? startAddress - base : 0),
        parameter, static_cast<unsigned long>(flags));
    Wrp81LogMessage(line);
    return g_realCreateThread != nullptr
        ? g_realCreateThread(attributes, stackSize, start, parameter, flags, threadId)
        : nullptr;
}

extern "C" void WINAPI Hooked_PostQuitMessage(int exitCode) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR caller = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    char line[256] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: post-quit caller_rva=0x%llX code=%d\r\n",
        static_cast<unsigned long long>(caller >= base ? caller - base : 0),
        exitCode);
    Wrp81LogMessage(line);

    using CaptureStackFn = USHORT(NTAPI*)(DWORD, DWORD, PVOID*, PDWORD);
    FARPROC raw = GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
        "RtlCaptureStackBackTrace");
    if (raw != nullptr) {
        CaptureStackFn capture = nullptr;
        std::memcpy(&capture, &raw, sizeof(capture));
        PVOID frames[16] = {};
        const USHORT count = capture(0, ARRAYSIZE(frames), frames, nullptr);
        char stack[768] = {0};
        int used = std::snprintf(stack, sizeof(stack),
            "wrp81: post-quit-stack count=%u rvas:",
            static_cast<unsigned>(count));
        for (USHORT i = 0; i < count && used < static_cast<int>(sizeof(stack)) - 32; ++i) {
            const ULONG_PTR address = reinterpret_cast<ULONG_PTR>(frames[i]);
            if (address >= base) {
                used += std::snprintf(stack + used, sizeof(stack) - used,
                    " 0x%llX", static_cast<unsigned long long>(address - base));
            }
        }
        Wrp81LogMessage(stack);
    }
    if (g_realPostQuitMessage != nullptr) {
        g_realPostQuitMessage(exitCode);
    }
}

extern "C" void WINAPI Hooked_ExitThread(DWORD exitCode) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR caller = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    char line[256] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: exit-thread caller_rva=0x%llX code=%lu\r\n",
        static_cast<unsigned long long>(caller >= base ? caller - base : 0),
        static_cast<unsigned long>(exitCode));
    Wrp81LogMessage(line);
    if (g_realExitThread != nullptr) {
        g_realExitThread(exitCode);
    }
}

using NtUserDestroyWindowFn = BOOL(WINAPI*)(HWND);
NtUserDestroyWindowFn g_realNtUserDestroyWindow = nullptr;

void Wrp81SetRealNtUserDestroyWindow(void* real) noexcept {
    std::memcpy(&g_realNtUserDestroyWindow, &real,
        sizeof(g_realNtUserDestroyWindow));
}

extern "C" BOOL WINAPI Hooked_NtUserDestroyWindow(HWND hwnd) noexcept {
    const DWORD installError = GetLastError();
    Wrp81EnsureRaiseFailFastDiagnostic();
    SetLastError(installError);
    const ULONG_PTR caller = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    wchar_t className[64] = {0};
    const int nameLength = hwnd != nullptr
        ? GetClassNameW(hwnd, className, ARRAYSIZE(className)) : 0;
    wchar_t line[512] = {0};
    std::swprintf(line, ARRAYSIZE(line),
        L"wrp81: ntuser-destroy hwnd=%p class=%ls caller=0x%llX\r\n",
        reinterpret_cast<void*>(hwnd), nameLength > 0 ? className : L"(none)",
        static_cast<unsigned long long>(caller));
    Wrp81LogWideLine(line);

    using CaptureStackFn = USHORT(NTAPI*)(DWORD, DWORD, PVOID*, PDWORD);
    FARPROC rawCaptureStack = GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlCaptureStackBackTrace");
    CaptureStackFn captureStack = nullptr;
    if (rawCaptureStack != nullptr) {
        std::memcpy(&captureStack, &rawCaptureStack, sizeof(captureStack));
    }
    if (captureStack != nullptr) {
        PVOID frames[10] = {0};
        const USHORT count = captureStack(0, 10, frames, nullptr);
        wchar_t trace[900] = {0};
        size_t used = 0;
        for (USHORT i = 0; i < count; ++i) {
            HMODULE frameModule = nullptr;
            wchar_t path[MAX_PATH] = {0};
            if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    reinterpret_cast<LPCWSTR>(frames[i]), &frameModule) &&
                frameModule != nullptr) {
                GetModuleFileNameW(frameModule, path, ARRAYSIZE(path));
            }
            const wchar_t* name = path;
            if (const wchar_t* slash = std::wcsrchr(path, L'\\')) {
                name = slash + 1;
            }
            wchar_t part[128] = {0};
            const int n = std::swprintf(part, ARRAYSIZE(part),
                L" %ls+0x%llX", name,
                frameModule != nullptr
                    ? static_cast<unsigned long long>(
                        reinterpret_cast<ULONG_PTR>(frames[i]) -
                        reinterpret_cast<ULONG_PTR>(frameModule)) : 0ULL);
            if (n > 0 && used + static_cast<size_t>(n) + 32 < ARRAYSIZE(trace)) {
                std::wcscat(trace, part);
                used += static_cast<size_t>(n);
            }
        }
        wchar_t framed[1024] = {0};
        std::swprintf(framed, ARRAYSIZE(framed),
            L"wrp81: ntuser-destroy-stack count=%u:%ls\r\n",
            static_cast<unsigned>(count), trace);
        Wrp81LogWideLine(framed);
    }

    return g_realNtUserDestroyWindow != nullptr
        ? g_realNtUserDestroyWindow(hwnd) : FALSE;
}

using NtUserMessageCallFn = LONG_PTR(WINAPI*)(HWND, UINT, WPARAM, LPARAM,
    ULONG_PTR, DWORD, UINT);
NtUserMessageCallFn g_realNtUserMessageCall = nullptr;

void Wrp81SetRealNtUserMessageCall(void* real) noexcept {
    std::memcpy(&g_realNtUserMessageCall, &real,
        sizeof(g_realNtUserMessageCall));
}

extern "C" LONG_PTR WINAPI Hooked_NtUserMessageCall(HWND hwnd, UINT message,
    WPARAM wParam, LPARAM lParam, ULONG_PTR resultInfo, DWORD threadId,
    UINT callType) noexcept {
    if (message == 0x0002 || message == 0x0082 || message == 0x0090 ||
        message == 0x0210) {
        wchar_t className[64] = {0};
        const int nameLength = hwnd != nullptr
            ? GetClassNameW(hwnd, className, ARRAYSIZE(className)) : 0;
        wchar_t line[512] = {0};
        std::swprintf(line, ARRAYSIZE(line),
            L"wrp81: ntuser-msg hwnd=%p class=%ls msg=0x%04X wp=0x%llX lp=0x%llX thread=%lu type=%u\r\n",
            reinterpret_cast<void*>(hwnd), nameLength > 0 ? className : L"(none)",
            static_cast<unsigned>(message),
            static_cast<unsigned long long>(wParam),
            static_cast<unsigned long long>(lParam),
            static_cast<unsigned long>(threadId), static_cast<unsigned>(callType));
        Wrp81LogWideLine(line);

        using CaptureStackFn = USHORT(NTAPI*)(DWORD, DWORD, PVOID*, PDWORD);
        FARPROC rawCaptureStack = GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"), "RtlCaptureStackBackTrace");
        CaptureStackFn captureStack = nullptr;
        if (rawCaptureStack != nullptr) {
            std::memcpy(&captureStack, &rawCaptureStack, sizeof(captureStack));
        }
        if (captureStack != nullptr) {
            PVOID frames[12] = {0};
            const USHORT count = captureStack(0, 12, frames, nullptr);
            wchar_t trace[1100] = {0};
            size_t used = 0;
            for (USHORT i = 0; i < count; ++i) {
                HMODULE frameModule = nullptr;
                wchar_t path[MAX_PATH] = {0};
                if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                        reinterpret_cast<LPCWSTR>(frames[i]), &frameModule) &&
                    frameModule != nullptr) {
                    GetModuleFileNameW(frameModule, path, ARRAYSIZE(path));
                }
                const wchar_t* name = path;
                if (const wchar_t* slash = std::wcsrchr(path, L'\\')) {
                    name = slash + 1;
                }
                wchar_t part[128] = {0};
                const int n = std::swprintf(part, ARRAYSIZE(part),
                    L" %ls+0x%llX", name,
                    frameModule != nullptr
                        ? static_cast<unsigned long long>(
                            reinterpret_cast<ULONG_PTR>(frames[i]) -
                            reinterpret_cast<ULONG_PTR>(frameModule)) : 0ULL);
                if (n > 0 && used + static_cast<size_t>(n) + 32 < ARRAYSIZE(trace)) {
                    std::wcscat(trace, part);
                    used += static_cast<size_t>(n);
                }
            }
            wchar_t framed[1200] = {0};
            std::swprintf(framed, ARRAYSIZE(framed),
                L"wrp81: ntuser-msg-stack count=%u:%ls\r\n",
                static_cast<unsigned>(count), trace);
            Wrp81LogWideLine(framed);
        }
    }

    return g_realNtUserMessageCall != nullptr
        ? g_realNtUserMessageCall(hwnd, message, wParam, lParam,
            resultInfo, threadId, callType) : 0;
}

extern "C" void Wrp81VtableEntryHook(void* object, void* hwnd,
    unsigned int message, unsigned long long wParam,
    unsigned long long lParam, unsigned long long caller) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: vtentry obj=%p hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX caller_rva=0x%llX\r\n",
        object, hwnd, static_cast<unsigned>(message), wParam, lParam,
        static_cast<unsigned long long>(caller >= base ? caller - base : 0));
    Wrp81LogMessage(line);
}

extern "C" LRESULT WINAPI Hooked_SendMessageW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const LRESULT result = g_realSendMessageW != nullptr
        ? g_realSendMessageW(window, message, wParam, lParam) : 0;
    wchar_t line[320] = {0};
    std::swprintf(line, 320,
        L"wrp81: guard SendMessageW caller_rva=0x%llX hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX -> %lld\\r\\n",
        static_cast<unsigned long long>(ret >= base ? ret - base : 0),
        reinterpret_cast<void*>(window), static_cast<unsigned>(message),
        static_cast<unsigned long long>(wParam),
        static_cast<unsigned long long>(lParam), static_cast<long long>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" LRESULT WINAPI Hooked_SendMessageTimeoutW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam, UINT flags, UINT timeout,
    PDWORD_PTR resultValue) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const LRESULT result = g_realSendMessageTimeoutW != nullptr
        ? g_realSendMessageTimeoutW(window, message, wParam, lParam,
            flags, timeout, resultValue) : 0;
    wchar_t line[384] = {0};
    std::swprintf(line, 384,
        L"wrp81: guard SendMessageTimeoutW caller_rva=0x%llX hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX flags=0x%X timeout=%u -> %lld\r\n",
        static_cast<unsigned long long>(ret >= base ? ret - base : 0),
        reinterpret_cast<void*>(window), static_cast<unsigned>(message),
        static_cast<unsigned long long>(wParam),
        static_cast<unsigned long long>(lParam), static_cast<unsigned>(flags),
        static_cast<unsigned>(timeout), static_cast<long long>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" LRESULT WINAPI Hooked_CallWindowProcW(WNDPROC previous, HWND window,
    UINT message, WPARAM wParam, LPARAM lParam) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const LRESULT result = g_realCallWindowProcW != nullptr
        ? g_realCallWindowProcW(previous, window, message, wParam, lParam) : 0;
    wchar_t line[384] = {0};
    std::swprintf(line, 384,
        L"wrp81: guard CallWindowProcW caller_rva=0x%llX prev=%p hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX -> %lld\r\n",
        static_cast<unsigned long long>(ret >= base ? ret - base : 0),
        reinterpret_cast<void*>(previous), reinterpret_cast<void*>(window),
        static_cast<unsigned>(message), static_cast<unsigned long long>(wParam),
        static_cast<unsigned long long>(lParam), static_cast<long long>(result));
    Wrp81LogWideLine(line);
    return result;
}

extern "C" LRESULT WINAPI Hooked_DispatchMessageW(const MSG* message) noexcept {
    LRESULT result = 0;
    if (message != nullptr) {
        char line[320] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: guard DispatchMessageW hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX\\r\\n",
            reinterpret_cast<void*>(message->hwnd),
            static_cast<unsigned>(message->message),
            static_cast<unsigned long long>(message->wParam),
            static_cast<unsigned long long>(message->lParam));
        Wrp81LogMessage(line);
    }
    if (g_realDispatchMessageW != nullptr) {
        result = g_realDispatchMessageW(message);
    }
    return result;
}

Wrp81ClassFactory::Wrp81ClassFactory(REFCLSID clsid) noexcept : clsid_(clsid), refs_(1) {}

HRESULT STDMETHODCALLTYPE Wrp81ClassFactory::QueryInterface(REFIID riid, void** ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    if (IsEqualIID(riid, kIidUnknown) || IsEqualIID(riid, kIidClassFactory)) {
        *ppv = static_cast<IClassFactory*>(this);
        AddRef();
        return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
}

ULONG STDMETHODCALLTYPE Wrp81ClassFactory::AddRef() noexcept {
    return ++refs_;
}

ULONG STDMETHODCALLTYPE Wrp81ClassFactory::Release() noexcept {
    const ULONG remaining = --refs_;
    if (remaining == 0) {
        delete this;
    }
    return remaining;
}

HRESULT STDMETHODCALLTYPE Wrp81ClassFactory::CreateInstance(
    IUnknown* /*outer*/, REFIID riid, void** ppv) noexcept {
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    *ppv = nullptr;
    Wrp81LogComFailure(clsid_, riid, CLASS_E_CLASSNOTAVAILABLE, L"Wrp81ClassFactory");
    return CLASS_E_CLASSNOTAVAILABLE;
}

HRESULT STDMETHODCALLTYPE Wrp81ClassFactory::LockServer(BOOL) noexcept {
    return S_OK;
}
