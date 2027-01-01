#include "com_hooks.h"
#include "apvisual_stub.h"
#include "clock_probe.h"
#include "diagnostic_classes.h"

#include <atomic>
#include <cstdio>
#include <cwchar>
#include <cstring>
#include <new>
#include <servprov.h>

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

const GUID kIidUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
const GUID kIidClassFactory = {0x00000001, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
const GUID kIidServiceProvider = {0x6D5140C1, 0x7436, 0x11CE, {0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA}};

// Unregistered Windows 8.1 shell CLSIDs observed returning REGDB_E_CLASSNOTREG
// (0x80040154) on Windows 10 22H2:
const CLSID kClsidImmersiveShell81 = {0xC2F03A33, 0x21F5, 0x47FA,
    {0xB4, 0xBB, 0x15, 0x63, 0x62, 0xA2, 0xF2, 0x39}};
const CLSID kClsidTaskbandPin81 = {0x90AA3A4E, 0x1CBA, 0x4233,
    {0xB8, 0xBB, 0x53, 0x57, 0x73, 0xD4, 0x84, 0x49}};
const CLSID kClsidShellUnknown81 = {0x7C27A1A1, 0x0DA5, 0x45AC,
    {0xA3, 0xD2, 0x4F, 0xE7, 0xCB, 0x7A, 0x40, 0xE8}};

bool IsUnregWin81ShellStubClsid(REFCLSID rclsid) noexcept {
    return IsEqualIID(rclsid, kClsidImmersiveShell81) ||
           IsEqualIID(rclsid, kClsidShellUnknown81);
}

const CLSID kClsidDestinationList81 = {0x77F10CF0, 0x3DB5, 0x4966,
    {0xB5, 0x20, 0xB7, 0xC5, 0x4F, 0xD3, 0x5E, 0xD6}};
const GUID kIidPinnedList2_Win81 = {0xBBD20037, 0xBC0E, 0x42F1,
    {0x91, 0x3F, 0xE2, 0x93, 0x6B, 0xB0, 0xEA, 0x0C}};
const GUID kIidPinnedList3_Win10 = {0x0DD79AE2, 0xD156, 0x45D4,
    {0x9E, 0xEB, 0x3B, 0x54, 0x97, 0x69, 0xE9, 0x40}};
const GUID kIidCustomDestinationList = {0x6332DEBF, 0x87B5, 0x4670,
    {0x90, 0xC0, 0x5E, 0x57, 0xB4, 0x08, 0xA4, 0x9E}};

static std::atomic<LONG> g_taskbandPinProbeCount{0};
static std::atomic<LONG> g_destListLogCount{0};
static std::atomic<LONG> g_pinnedAdapterSlotLogs{0};

bool IsCurrentHostExplorerCom() noexcept {
    wchar_t path[MAX_PATH] = {0};
    const DWORD n = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    if (n == 0 || n >= ARRAYSIZE(path)) {
        return false;
    }
    const wchar_t* leaf = path;
    for (DWORD i = 0; i < n; ++i) {
        if (path[i] == L'\\' || path[i] == L'/') {
            leaf = path + i + 1;
        }
    }
    return _wcsicmp(leaf, L"explorer.exe") == 0 ||
           _wcsicmp(leaf, L"explorer_wrp.exe") == 0;
}

bool IsTaskbandPinClsid(REFCLSID rclsid) noexcept {
    return IsEqualIID(rclsid, kClsidTaskbandPin81);
}

bool IsDestinationListClsid(REFCLSID rclsid) noexcept {
    return IsEqualIID(rclsid, kClsidDestinationList81);
}

struct Win81PinnedList2Adapter {
    void* const* vtbl;
    std::atomic<ULONG> refCount;
    IUnknown* inner;
};

const char* Wrp81ReadableHrName(HRESULT hr) noexcept {
    switch (hr) {
        case S_OK: return "S_OK";
        case E_NOINTERFACE: return "E_NOINTERFACE";
        case REGDB_E_CLASSNOTREG: return "REGDB_E_CLASSNOTREG";
        case E_FAIL: return "E_FAIL";
        case E_NOTIMPL: return "E_NOTIMPL";
        case E_POINTER: return "E_POINTER";
        case E_INVALIDARG: return "E_INVALIDARG";
        case E_ACCESSDENIED: return "E_ACCESSDENIED";
        case E_OUTOFMEMORY: return "E_OUTOFMEMORY";
        default: return "";
    }
}

const char* Wrp81ReadableGuidName(REFGUID g) noexcept {
    static const GUID kIidShellLinkW = {0x000214F9, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
    static const GUID kIidPropertyStore = {0x886D8EEB, 0x8CF2, 0x4446, {0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99}};
    static const GUID kIidAppDest = {0x12337D35, 0x94C6, 0x48A0, {0xBC, 0xE7, 0x6A, 0x9C, 0x69, 0xD4, 0xD6, 0x00}};
    static const GUID kIidDestListWin81 = {0x03F1EED2, 0x8676, 0x430B, {0xAB, 0xE1, 0x76, 0x5C, 0x1D, 0x8F, 0xE1, 0x47}};
    if (IsEqualIID(g, kIidUnknown)) return "IUnknown";
    if (IsEqualIID(g, kIidServiceProvider)) return "IServiceProvider";
    if (IsEqualIID(g, kIidPinnedList2_Win81)) return "IPinnedList2";
    if (IsEqualIID(g, kIidPinnedList3_Win10)) return "IPinnedList3";
    if (IsEqualIID(g, kIidCustomDestinationList)) return "ICustomDestinationList";
    if (IsEqualIID(g, kIidShellLinkW)) return "IShellLinkW";
    if (IsEqualIID(g, kIidPropertyStore)) return "IPropertyStore";
    if (IsEqualIID(g, kIidAppDest)) return "IApplicationDestinations";
    if (IsEqualIID(g, kIidDestListWin81)) return "DestinationList_Win81";
    if (IsEqualIID(g, kClsidTaskbandPin81)) return "CLSID_TaskbandPin";
    if (IsEqualIID(g, kClsidDestinationList81)) return "CLSID_DestinationList";
    if (IsEqualIID(g, kClsidImmersiveShell81)) return "CLSID_ImmersiveShell";
    return "";
}

void Wrp81FormatGuidUtf8(REFGUID guid, char (&out)[48]) noexcept {
    wchar_t wide[40] = {};
    Wrp81FormatGuid(guid, wide);
    out[0] = '\0';
    WideCharToMultiByte(CP_UTF8, 0, wide, -1, out,
        static_cast<int>(sizeof(out)), nullptr, nullptr);
    out[sizeof(out) - 1] = '\0';
}

struct Wrp81UniqueComFailEntry {
    char caller[32];
    GUID iid;
    HRESULT hr;
};

static Wrp81UniqueComFailEntry g_uniqueComFails[128] = {};
static std::atomic<LONG> g_uniqueComFailCount{0};
static std::atomic_flag g_uniqueComFailLock = ATOMIC_FLAG_INIT;

static void Wrp81LogUniqueComFailure(const char* caller, REFGUID iid,
    HRESULT hr) noexcept {
    if (!FAILED(hr) || !IsCurrentHostExplorerCom()) {
        return;
    }
    const char* useCaller = caller != nullptr ? caller : "?";
    while (g_uniqueComFailLock.test_and_set(std::memory_order_acquire)) {}
    const LONG count = g_uniqueComFailCount.load(std::memory_order_relaxed);
    bool seen = false;
    for (LONG i = 0; i < count; ++i) {
        if (g_uniqueComFails[i].hr == hr &&
            IsEqualIID(g_uniqueComFails[i].iid, iid) &&
            std::strcmp(g_uniqueComFails[i].caller, useCaller) == 0) {
            seen = true;
            break;
        }
    }
    if (!seen && count < static_cast<LONG>(ARRAYSIZE(g_uniqueComFails))) {
        std::strncpy(g_uniqueComFails[count].caller, useCaller,
            sizeof(g_uniqueComFails[count].caller) - 1);
        g_uniqueComFails[count].caller[sizeof(g_uniqueComFails[count].caller) - 1] = '\0';
        g_uniqueComFails[count].iid = iid;
        g_uniqueComFails[count].hr = hr;
        g_uniqueComFailCount.store(count + 1, std::memory_order_relaxed);
    }
    g_uniqueComFailLock.clear(std::memory_order_release);
    if (seen) {
        return;
    }
    wchar_t wGuid[40] = {};
    Wrp81FormatGuid(iid, wGuid);
    char guidUtf8[48] = {};
    WideCharToMultiByte(CP_UTF8, 0, wGuid, -1, guidUtf8,
        static_cast<int>(sizeof(guidUtf8)) - 1, nullptr, nullptr);
    const char* gname = Wrp81ReadableGuidName(iid);
    const char* hname = Wrp81ReadableHrName(hr);
    char line[320] = {};
    std::snprintf(line, sizeof(line),
        "wrp81: com-fail-uniq caller=%s iid=%s%s%s hr=0x%08lX%s%s\r\n",
        useCaller, guidUtf8,
        gname[0] != '\0' ? "(" : "", gname,
        static_cast<unsigned long>(hr),
        hname[0] != '\0' ? " " : "", hname);
    if (gname[0] != '\0') {
        std::snprintf(line, sizeof(line),
            "wrp81: com-fail-uniq caller=%s iid=%s(%s) hr=0x%08lX%s%s\r\n",
            useCaller, guidUtf8, gname,
            static_cast<unsigned long>(hr),
            hname[0] != '\0' ? " " : "", hname);
    }
    Wrp81LogMessage(line);
}

static void LogPinnedAdapterEvent(const char* msg) noexcept {
    const LONG n = g_pinnedAdapterSlotLogs.fetch_add(1, std::memory_order_relaxed);
    if (n < 32 || (n % 200) == 0) {
        Wrp81LogMessage(msg);
    }
}

static void LogPinnedAdapterQiFailure(REFIID riid, HRESULT hr) noexcept {
    char guid[48] = {};
    Wrp81FormatGuidUtf8(riid, guid);
    const char* gname = Wrp81ReadableGuidName(riid);
    const char* hname = Wrp81ReadableHrName(hr);
    char line[320] = {};
    std::snprintf(line, sizeof(line),
        "wrp81: pinnedlist2-adapter QueryInterface iid=%s name=%s "
        "hr=0x%08lX%s%s\r\n",
        guid, gname[0] != '\0' ? gname : "unknown",
        static_cast<unsigned long>(hr),
        hname[0] != '\0' ? " " : "", hname);
    Wrp81LogMessage(line);
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_QueryInterface(
    void* self, REFIID riid, void** ppv) noexcept {
    if (ppv == nullptr) {
        LogPinnedAdapterQiFailure(riid, E_POINTER);
        return E_POINTER;
    }
    *ppv = nullptr;
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    if (IsEqualIID(riid, kIidUnknown) || IsEqualIID(riid, kIidPinnedList2_Win81)) {
        *ppv = obj;
        obj->refCount.fetch_add(1, std::memory_order_relaxed);
        return S_OK;
    }
    const HRESULT qiHr = obj->inner != nullptr ? obj->inner->QueryInterface(riid, ppv) : E_NOINTERFACE;
    if (FAILED(qiHr)) {
        LogPinnedAdapterQiFailure(riid, qiHr);
        Wrp81LogUniqueComFailure("PinnedAdapter::QI", riid, qiHr);
    }
    return qiHr;
}

static ULONG STDMETHODCALLTYPE PinnedAdapter_AddRef(void* self) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    return obj->refCount.fetch_add(1, std::memory_order_relaxed) + 1;
}

static ULONG STDMETHODCALLTYPE PinnedAdapter_Release(void* self) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const ULONG rem = obj->refCount.fetch_sub(1, std::memory_order_acq_rel) - 1;
    if (rem == 0) {
        if (obj->inner != nullptr) {
            obj->inner->Release();
            obj->inner = nullptr;
        }
        delete obj;
    }
    return rem;
}

template<int InnerSlot, typename... Args>
static HRESULT ForwardPinnedList3Slot(void* inner, Args... args) noexcept {
    if (inner == nullptr) {
        return E_POINTER;
    }
    void* const* innerVtbl = *reinterpret_cast<void* const* const*>(inner);
    if (innerVtbl == nullptr) {
        return E_POINTER;
    }
    using Fn = HRESULT (STDMETHODCALLTYPE *)(void*, Args...);
    Fn fn = nullptr;
    std::memcpy(&fn, &innerVtbl[InnerSlot], sizeof(fn));
    if (fn == nullptr) {
        return E_NOTIMPL;
    }
    return fn(inner, args...);
}

static void LogPinnedAdapterForward(int outerSlot, const char* name,
    int innerSlot, HRESULT hr) noexcept {
    char line[160] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: pinnedlist2-adapter slot=%d %s->inner_slot=%d hr=0x%08lX\r\n",
        outerSlot, name, innerSlot, static_cast<unsigned long>(hr));
    LogPinnedAdapterEvent(line);
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_EnumObjects(
    void* self, void** ppv) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    if (ppv != nullptr) {
        *ppv = nullptr;
    }
    const HRESULT hr = ForwardPinnedList3Slot<3>(
        obj != nullptr ? obj->inner : nullptr, ppv);
    LogPinnedAdapterForward(3, "EnumObjects", 3, hr);
    return hr;
}

// Win8.1 IPinnedList2 slot 4 Modify(unpin, pin) has no direct Win10 slot 7
// equivalent in practice: on Windows 10 22H2 LegacyModify (slot 7) is a no-op
// that always returns S_OK, while the active method is slot 16 Modify(unpin,
// pin, caller). Supply PLMC_EXPLORER (4) so explorer-initiated pin changes take
// effect.
static HRESULT STDMETHODCALLTYPE PinnedAdapter_Modify(
    void* self, void* unpin, void* pin) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<16>(
        obj != nullptr ? obj->inner : nullptr, unpin, pin, 4UL);
    const char* hname = Wrp81ReadableHrName(hr);
    char line[320] = {};
    std::snprintf(line, sizeof(line),
        "wrp81: pinnedlist2-adapter slot=4 Modify->inner_slot=16 "
        "pidlUnpin=%p unpinNonNull=%d pidlPin=%p pinNonNull=%d "
        "caller=4(PLMC_EXPLORER) hr=0x%08lX%s%s\r\n",
        unpin, unpin != nullptr ? 1 : 0,
        pin, pin != nullptr ? 1 : 0,
        static_cast<unsigned long>(hr),
        hname[0] != '\0' ? " " : "", hname);
    Wrp81LogMessage(line);
    return hr;
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_GetChangeCount(
    void* self, ULONG* count) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<8>(
        obj != nullptr ? obj->inner : nullptr, count);
    LogPinnedAdapterForward(5, "GetChangeCount", 8, hr);
    return hr;
}

// Win8.1 IPinnedList2 slot 6 is GetPinnableInfo:
//   (IDataObject*, PINNABLEFLAG, IShellItem2**, IShellItem**, PWSTR*, INT*)
// Win10 22H2 IPinnedList3 moved the same 6-argument method to slot 4
// (verified against shell32.dll: slot 4 accepts the same six arguments and
// tolerates NULL optional output pointers; slot 6 is Resolve and dereferences
// its stack output pointer, which caused the 0xC0000005 WRITE 0x0 crash when
// slot 6 was forwarded directly).
extern "C" HRESULT WINAPI Wrp81ForwardPinnedList2Slot6(
    void* inner, void* dataObject, ULONG flags,
    void** shellItem2, void** shellItem, wchar_t** name, int* isPinned) noexcept {
    return ForwardPinnedList3Slot<4>(
        inner, dataObject, flags, shellItem2, shellItem, name, isPinned);
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_Slot6(
    void* self,
    void* a1,
    ULONG a2,
    void** a3,
    void** a4,
    wchar_t** a5,
    int* a6) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = Wrp81ForwardPinnedList2Slot6(
        obj != nullptr ? obj->inner : nullptr, a1, a2, a3, a4, a5, a6);
    char line[224] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: pinnedlist2-adapter slot=6 GetPinnableInfo->inner_slot=4 "
        "hr=0x%08lX a1=%p a2=0x%lX outInt=%d\r\n",
        static_cast<unsigned long>(hr), a1,
        static_cast<unsigned long>(a2), a6 != nullptr ? *a6 : -1);
    LogPinnedAdapterEvent(line);
    return hr;
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_IsPinnable(
    void* self, void* dataObject, ULONG flags) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<5>(
        obj != nullptr ? obj->inner : nullptr, dataObject, flags);
    LogPinnedAdapterForward(7, "IsPinnable", 5, hr);
    return hr;
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_Resolve(
    void* self, HWND hwnd, ULONG flags, const void* pidl, void** outPidl) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<6>(
        obj != nullptr ? obj->inner : nullptr, hwnd, flags, pidl, outPidl);
    LogPinnedAdapterForward(8, "Resolve", 6, hr);
    return hr;
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_IsPinned(
    void* self, const void* pidl) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<9>(
        obj != nullptr ? obj->inner : nullptr, pidl);
    LogPinnedAdapterForward(9, "IsPinned", 9, hr);
    return hr;
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_GetPinnedItem(
    void* self, const void* pidl, void** outPidl) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<10>(
        obj != nullptr ? obj->inner : nullptr, pidl, outPidl);
    LogPinnedAdapterForward(10, "GetPinnedItem", 10, hr);
    return hr;
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_GetAppIDForPinnedItem(
    void* self, const void* pidl, wchar_t** appId) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<11>(
        obj != nullptr ? obj->inner : nullptr, pidl, appId);
    LogPinnedAdapterForward(11, "GetAppIDForPinnedItem", 11, hr);
    return hr;
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_ItemChangeNotify(
    void* self, const void* pidl1, const void* pidl2) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<12>(
        obj != nullptr ? obj->inner : nullptr, pidl1, pidl2);
    LogPinnedAdapterForward(12, "ItemChangeNotify", 12, hr);
    return hr;
}

static HRESULT STDMETHODCALLTYPE PinnedAdapter_UpdateForRemovedItemsAsNecessary(
    void* self) noexcept {
    auto* obj = static_cast<Win81PinnedList2Adapter*>(self);
    const HRESULT hr = ForwardPinnedList3Slot<13>(
        obj != nullptr ? obj->inner : nullptr);
    LogPinnedAdapterForward(13, "UpdateForRemovedItemsAsNecessary", 13, hr);
    return hr;
}

template<int Slot>
static HRESULT STDMETHODCALLTYPE PinnedAdapter_StubSlot(void* /*self*/) noexcept {
    char line[160] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: pinnedlist2-adapter slot=%d -> E_NOTIMPL (unimplemented-stub)\r\n",
        Slot);
    Wrp81LogMessage(line);
    return E_NOTIMPL;
}

static void* const kPinnedList2AdapterVtbl[21] = {
    reinterpret_cast<void*>(&PinnedAdapter_QueryInterface),
    reinterpret_cast<void*>(&PinnedAdapter_AddRef),
    reinterpret_cast<void*>(&PinnedAdapter_Release),
    reinterpret_cast<void*>(&PinnedAdapter_EnumObjects),
    reinterpret_cast<void*>(&PinnedAdapter_Modify),
    reinterpret_cast<void*>(&PinnedAdapter_GetChangeCount),
    reinterpret_cast<void*>(&PinnedAdapter_Slot6),
    reinterpret_cast<void*>(&PinnedAdapter_IsPinnable),
    reinterpret_cast<void*>(&PinnedAdapter_Resolve),
    reinterpret_cast<void*>(&PinnedAdapter_IsPinned),
    reinterpret_cast<void*>(&PinnedAdapter_GetPinnedItem),
    reinterpret_cast<void*>(&PinnedAdapter_GetAppIDForPinnedItem),
    reinterpret_cast<void*>(&PinnedAdapter_ItemChangeNotify),
    reinterpret_cast<void*>(&PinnedAdapter_UpdateForRemovedItemsAsNecessary),
    reinterpret_cast<void*>(&PinnedAdapter_StubSlot<14>),
    reinterpret_cast<void*>(&PinnedAdapter_StubSlot<15>),
    reinterpret_cast<void*>(&PinnedAdapter_StubSlot<16>),
    reinterpret_cast<void*>(&PinnedAdapter_StubSlot<17>),
    reinterpret_cast<void*>(&PinnedAdapter_StubSlot<18>),
    reinterpret_cast<void*>(&PinnedAdapter_StubSlot<19>),
    reinterpret_cast<void*>(&PinnedAdapter_StubSlot<20>),
};

class Win81ServiceProviderStub final : public IServiceProvider {
public:
    Win81ServiceProviderStub() noexcept : refCount_(1) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (ppv == nullptr) {
            return E_POINTER;
        }
        *ppv = nullptr;
        if (IsEqualIID(riid, kIidUnknown) || IsEqualIID(riid, kIidServiceProvider)) {
            *ppv = static_cast<IServiceProvider*>(this);
            AddRef();
            return S_OK;
        }
        Wrp81LogUniqueComFailure("Win81ServiceProviderStub::QI", riid, E_NOINTERFACE);
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() noexcept override {
        return refCount_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() noexcept override {
        const ULONG remaining = refCount_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (remaining == 0) {
            delete this;
        }
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE QueryService(REFGUID /*guidService*/, REFIID riid, void** ppv) noexcept override {
        if (ppv != nullptr) {
            *ppv = nullptr;
        }
        Wrp81LogUniqueComFailure("Win81ServiceProviderStub::QueryService", riid, E_NOINTERFACE);
        return E_NOINTERFACE;
    }

private:
    std::atomic<ULONG> refCount_;
};

static std::atomic<LONG> g_win81StubLogCount{0};

static void LogWin81StubBounded(REFCLSID rclsid, REFIID riid, HRESULT hr) noexcept {
    const LONG n = g_win81StubLogCount.fetch_add(1, std::memory_order_relaxed);
    if (n < 16 || (n % 500) == 0) {
        Wrp81LogComFailure(rclsid, riid, hr, L"win81-shell-stub");
    }
}

HRESULT CreateWin81ServiceProviderStub(REFCLSID rclsid, REFIID riid, LPVOID* ppv) noexcept {
    if (!IsEqualIID(riid, kIidUnknown) && !IsEqualIID(riid, kIidServiceProvider)) {
        LogWin81StubBounded(rclsid, riid, E_NOINTERFACE);
        return E_NOINTERFACE;
    }
    Win81ServiceProviderStub* stub = new (std::nothrow) Win81ServiceProviderStub();
    if (stub == nullptr) {
        LogWin81StubBounded(rclsid, riid, E_OUTOFMEMORY);
        return E_OUTOFMEMORY;
    }
    *ppv = static_cast<IServiceProvider*>(stub);
    LogWin81StubBounded(rclsid, riid, S_OK);
    return S_OK;
}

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

constexpr DWORD kWrp81LogBufferCapacity = 16384u;
HANDLE g_logFileHandle = INVALID_HANDLE_VALUE;
wchar_t g_logFilePath[MAX_PATH] = {};
char g_logBuffer[kWrp81LogBufferCapacity] = {};
DWORD g_logBufferLen = 0u;
int g_logBufferedMode = -1;

bool IsLogBufferedEnabledLocked() noexcept {
    if (g_logBufferedMode < 0) {
        wchar_t val[16] = {0};
        const DWORD len = GetEnvironmentVariableW(
            L"EXPLORER81_LOG_BUFFERED", val, ARRAYSIZE(val));
        g_logBufferedMode = (len > 0 && len < ARRAYSIZE(val) &&
            wrp81::ClockProbeEnvValueEnabled(val)) ? 1 : 0;
    }
    return g_logBufferedMode != 0;
}

HANDLE EnsureLogHandleLocked() noexcept {
    wchar_t path[MAX_PATH] = {0};
    GetLogPath(path);
    if (g_logFileHandle != INVALID_HANDLE_VALUE &&
        std::wcscmp(g_logFilePath, path) == 0) {
        return g_logFileHandle;
    }
    if (g_logFileHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(g_logFileHandle);
        g_logFileHandle = INVALID_HANDLE_VALUE;
        g_logFilePath[0] = L'\0';
    }
    HANDLE file = CreateFileW(path, FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) {
        SetFilePointer(file, 0, nullptr, FILE_END);
        g_logFileHandle = file;
        std::wcsncpy(g_logFilePath, path, MAX_PATH - 1);
        g_logFilePath[MAX_PATH - 1] = L'\0';
    }
    return g_logFileHandle;
}

void FlushLogBufferLocked(bool closeHandle) noexcept {
    if (g_logBufferLen > 0u) {
        HANDLE file = EnsureLogHandleLocked();
        if (file != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(file, g_logBuffer, g_logBufferLen, &written, nullptr);
        }
        g_logBufferLen = 0u;
    }
    if (closeHandle && g_logFileHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(g_logFileHandle);
        g_logFileHandle = INVALID_HANDLE_VALUE;
        g_logFilePath[0] = L'\0';
    }
}

void AppendLogBytes(const char* bytes, DWORD length) {
    if (bytes == nullptr || length == 0u) {
        return;
    }
    LockLog();
    if (!IsLogBufferedEnabledLocked() || length >= kWrp81LogBufferCapacity) {
        FlushLogBufferLocked(false);
        HANDLE file = EnsureLogHandleLocked();
        if (file != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(file, bytes, length, &written, nullptr);
        }
    } else {
        if (g_logBufferLen + length > kWrp81LogBufferCapacity) {
            FlushLogBufferLocked(false);
        }
        std::memcpy(g_logBuffer + g_logBufferLen, bytes, length);
        g_logBufferLen += length;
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
    LockLog();
    FlushLogBufferLocked(false);
    UnlockLog();
}

void Wrp81ShutdownLog() noexcept {
    LockLog();
    FlushLogBufferLocked(true);
    UnlockLog();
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

// ---- Alpha 4: namespace shim, action markers, crash telemetry ------------
namespace {

constexpr const char* kActionMarkerNone = "none";
constexpr const char* kActionMarkers[] = {
    "toolbar_click",
    "overflow_customize",
    "aero_peek",
};
PVOID g_actionMarker = const_cast<char*>(kActionMarkerNone);
HANDLE g_crashLogHandle = INVALID_HANDLE_VALUE;
PVOID g_lastCrashRecord = nullptr;

enum class NamespaceShimMode {
    ExplorerShellNamespace,
    ControlExe,
};

struct NamespaceShimEntry {
    const wchar_t* targetClsid;
    NamespaceShimMode mode;
    const wchar_t* controlArguments;
    const char* actionMarker;
};

const NamespaceShimEntry kNamespaceShimTable[] = {
    // Win8.1 tray overflow "Customize..." sends this legacy Control Panel
    // namespace path; Win10 rejects it with a missing-file dialog
    // (ERROR_FILE_NOT_FOUND). Match on the target CLSID alone so the host
    // namespace prefix (::{26EE0668-...}) never matters.
    {L"05D7B0F4-2121-4EFF-BF6B-ED3F69B894D9",
        NamespaceShimMode::ExplorerShellNamespace, nullptr,
        "overflow_customize"},
    // Extend this table with additional target CLSIDs. ControlExe entries
    // launch control.exe with controlArguments.
};

wchar_t WideLower(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
}

bool IsAsciiHex(wchar_t c) noexcept {
    return (c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') ||
           (c >= L'A' && c <= L'F');
}

bool EqualsIgnoreCase(const wchar_t* a, const wchar_t* b) noexcept {
    if (a == nullptr || b == nullptr) {
        return a == b;
    }
    while (*a != L'\0' && *b != L'\0') {
        if (WideLower(*a) != WideLower(*b)) {
            return false;
        }
        ++a;
        ++b;
    }
    return *a == L'\0' && *b == L'\0';
}

bool StartsWithIgnoreCase(const wchar_t* text, const wchar_t* prefix) noexcept {
    if (text == nullptr || prefix == nullptr) {
        return false;
    }
    while (*prefix != L'\0') {
        if (*text == L'\0' || WideLower(*text) != WideLower(*prefix)) {
            return false;
        }
        ++text;
        ++prefix;
    }
    return true;
}

bool ContainsClsidToken(const wchar_t* text, const wchar_t* clsid) noexcept {
    if (text == nullptr || clsid == nullptr) {
        return false;
    }
    const size_t length = std::wcslen(clsid);
    for (const wchar_t* p = text; *p != L'\0'; ++p) {
        bool matches = true;
        for (size_t i = 0; i < length; ++i) {
            if (p[i] == L'\0' || WideLower(p[i]) != WideLower(clsid[i])) {
                matches = false;
                break;
            }
        }
        if (!matches) {
            continue;
        }
        const wchar_t before = (p == text) ? L'\0' : p[-1];
        const wchar_t after = p[length];
        if (!IsAsciiHex(before) && !IsAsciiHex(after)) {
            return true;
        }
    }
    return false;
}

const NamespaceShimEntry* FindNamespaceShimEntry(const wchar_t* path) noexcept {
    if (path == nullptr || path[0] == L'\0') {
        return nullptr;
    }
    const wchar_t* trimmed = path;
    while (*trimmed == L' ' || *trimmed == L'"' || *trimmed == L'\'') {
        ++trimmed;
    }
    if (StartsWithIgnoreCase(trimmed, L"shell:::")) {
        return nullptr; // Already rewritten; never intercept our own command.
    }
    for (const NamespaceShimEntry& entry : kNamespaceShimTable) {
        if (ContainsClsidToken(path, entry.targetClsid)) {
            return &entry;
        }
    }
    return nullptr;
}

void CopyWideBuffer(wchar_t* out, size_t outChars,
    const wchar_t* in) noexcept {
    if (out == nullptr || outChars == 0) {
        return;
    }
    if (in == nullptr) {
        out[0] = L'\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < outChars && in[i] != L'\0') {
        out[i] = in[i];
        ++i;
    }
    out[i] = L'\0';
}

void WideToUtf8Limited(const wchar_t* in, char* out, size_t outSize) noexcept {
    if (out == nullptr || outSize == 0) {
        return;
    }
    out[0] = '\0';
    if (in == nullptr || in[0] == L'\0') {
        return;
    }
    const int converted = WideCharToMultiByte(CP_UTF8, 0, in, -1, out,
        static_cast<int>(outSize), nullptr, nullptr);
    if (converted <= 0) {
        out[0] = '\0';
    } else {
        out[outSize - 1] = '\0';
    }
}

const char* CanonicalActionMarker(const char* marker) noexcept {
    if (marker == nullptr) {
        return nullptr;
    }
    for (const char* known : kActionMarkers) {
        if (std::strcmp(marker, known) == 0) {
            return known;
        }
    }
    return nullptr;
}

bool IsClickMessage(UINT message) noexcept {
    switch (message) {
        case WM_LBUTTONDOWN:
        case WM_LBUTTONUP:
        case WM_LBUTTONDBLCLK:
        case WM_RBUTTONDOWN:
        case WM_RBUTTONUP:
        case WM_RBUTTONDBLCLK:
        case WM_NCLBUTTONDOWN:
        case WM_NCLBUTTONUP:
        case WM_NCLBUTTONDBLCLK:
            return true;
        default:
            return false;
    }
}

bool IsPeekMessage(UINT message) noexcept {
    return IsClickMessage(message) || message == WM_MOUSEMOVE ||
           message == WM_MOUSEHOVER || message == WM_MOUSELEAVE ||
           message == WM_NCMOUSEMOVE || message == WM_NCMOUSEHOVER ||
           message == WM_NCMOUSELEAVE;
}

void TrackInteractiveMessage(HWND window, UINT message) noexcept {
    if (window == nullptr || window == reinterpret_cast<HWND>(-1)) {
        return;
    }
    const bool click = IsClickMessage(message);
    const bool peek = IsPeekMessage(message);
    if (!click && !peek) {
        return;
    }
    wchar_t className[64] = {};
    const int length = GetClassNameW(window, className, ARRAYSIZE(className));
    if (length <= 0) {
        return;
    }
    if (click && EqualsIgnoreCase(className, L"ToolbarWindow32")) {
        Wrp81SetActionMarker("toolbar_click");
        return;
    }
    if (peek && EqualsIgnoreCase(className, L"TrayShowDesktopButtonWClass")) {
        Wrp81SetActionMarker("aero_peek");
    }
}

const char* NamespaceShimModeName(NamespaceShimMode mode) noexcept {
    return mode == NamespaceShimMode::ExplorerShellNamespace
        ? "explorer-shell" : "control-exe";
}

void LogNamespaceShimIntercept(const char* api, const wchar_t* path,
    const NamespaceShimEntry* entry) noexcept {
    if (entry == nullptr) {
        return;
    }
    char pathUtf8[768] = {};
    char clsidUtf8[64] = {};
    WideToUtf8Limited(path, pathUtf8, sizeof(pathUtf8));
    WideToUtf8Limited(entry->targetClsid, clsidUtf8, sizeof(clsidUtf8));
    char line[1280] = {};
    std::snprintf(line, sizeof(line),
        "wrp81: ns-shim intercept api=%s path='%s' target=%s mode=%s "
        "marker=%s\r\n",
        api != nullptr ? api : "?", pathUtf8, clsidUtf8,
        NamespaceShimModeName(entry->mode),
        entry->actionMarker != nullptr ? entry->actionMarker : "none");
    Wrp81LogMessage(line);
}

void LogNamespaceShimRewriteCommand(const char* api, const wchar_t* original,
    const wchar_t* executableBase, const wchar_t* executablePath,
    const wchar_t* parameters) noexcept {
    char originalUtf8[768] = {};
    char baseUtf8[64] = {};
    char exeUtf8[512] = {};
    char paramsUtf8[512] = {};
    WideToUtf8Limited(original, originalUtf8, sizeof(originalUtf8));
    WideToUtf8Limited(executableBase, baseUtf8, sizeof(baseUtf8));
    WideToUtf8Limited(executablePath, exeUtf8, sizeof(exeUtf8));
    WideToUtf8Limited(parameters, paramsUtf8, sizeof(paramsUtf8));
    char line[1800] = {};
    std::snprintf(line, sizeof(line),
        "wrp81: ns-shim rewrite api=%s command='%s %s' exe='%s' "
        "params='%s' original='%s'\r\n",
        api != nullptr ? api : "?", baseUtf8, paramsUtf8, exeUtf8,
        paramsUtf8, originalUtf8);
    Wrp81LogMessage(line);
}

void LogNamespaceShimResult(const char* api, const char* field,
    bool ok, unsigned long code, unsigned long error) noexcept {
    char line[320] = {};
    std::snprintf(line, sizeof(line),
        "wrp81: ns-shim result api=%s %s=0x%08lX ok=%d err=%lu\r\n",
        api != nullptr ? api : "?", field != nullptr ? field : "code",
        code, ok ? 1 : 0, error);
    Wrp81LogMessage(line);
}

void ResolveShimExecutablePath(const wchar_t* baseName, wchar_t* out,
    size_t outChars) noexcept {
    if (out == nullptr || outChars == 0) {
        return;
    }
    out[0] = L'\0';
    wchar_t directory[MAX_PATH] = {};
    UINT length = 0;
    if (EqualsIgnoreCase(baseName, L"explorer.exe")) {
        length = GetWindowsDirectoryW(directory, MAX_PATH);
    } else if (EqualsIgnoreCase(baseName, L"control.exe")) {
        length = GetSystemDirectoryW(directory, MAX_PATH);
    }
    if (length > 0 && length < MAX_PATH) {
        size_t used = 0;
        while (used + 1 < outChars && directory[used] != L'\0') {
            out[used] = directory[used];
            ++used;
        }
        if (used + 1 < outChars) {
            out[used++] = L'\\';
        }
        size_t index = 0;
        while (baseName != nullptr && baseName[index] != L'\0' &&
               used + 1 < outChars) {
            out[used++] = baseName[index++];
        }
        out[used] = L'\0';
        return;
    }
    CopyWideBuffer(out, outChars, baseName);
}

struct FixedAscii {
    char* buffer = nullptr;
    size_t capacity = 0;
    size_t used = 0;

    void AppendChar(char c) noexcept {
        if (buffer != nullptr && capacity != 0 && used + 1 < capacity) {
            buffer[used++] = c;
        }
    }

    void AppendString(const char* text) noexcept {
        if (text == nullptr) {
            return;
        }
        while (*text != '\0') {
            AppendChar(*text++);
        }
    }

    void AppendHex(unsigned long long value, unsigned minDigits) noexcept {
        static const char kHex[] = "0123456789ABCDEF";
        char digits[16] = {};
        unsigned count = 0;
        if (value == 0) {
            digits[count++] = '0';
        }
        while (value != 0) {
            digits[count++] = kHex[value & 0xFull];
            value >>= 4;
        }
        while (count < minDigits && count < 16) {
            digits[count++] = '0';
        }
        while (count > 0) {
            AppendChar(digits[--count]);
        }
    }

    void AppendUnsigned(unsigned long long value) noexcept {
        char digits[24] = {};
        unsigned count = 0;
        if (value == 0) {
            digits[count++] = '0';
        }
        while (value != 0) {
            digits[count++] = static_cast<char>('0' + (value % 10));
            value /= 10;
        }
        while (count > 0) {
            AppendChar(digits[--count]);
        }
    }

    void Terminate() noexcept {
        if (buffer != nullptr && capacity != 0) {
            buffer[used] = '\0';
        }
    }
};

using ShellExecuteExWFn = BOOL (WINAPI *)(SHELLEXECUTEINFOW*);
using ShellExecuteWFn = HINSTANCE (WINAPI *)(HWND, LPCWSTR, LPCWSTR,
    LPCWSTR, LPCWSTR, INT);
using SHParseDisplayNameFn = HRESULT (WINAPI *)(const wchar_t*, void*, void**,
    unsigned long, unsigned long*);
using SHCreateItemFromParsingNameFn = HRESULT (WINAPI *)(const wchar_t*,
    void*, const GUID*, void**);

ShellExecuteExWFn g_realShellExecuteExW = nullptr;
ShellExecuteWFn g_realShellExecuteW = nullptr;
SHParseDisplayNameFn g_realSHParseDisplayName = nullptr;
SHCreateItemFromParsingNameFn g_realSHCreateItemFromParsingName = nullptr;

bool IsCrashTelemetryCode(DWORD code) noexcept {
    switch (code) {
        case 0xC0000005u: // access violation
        case 0xC000041Du: // fatal user callback exception
        case 0xC0000096u:
        case 0xC000001Du:
        case 0xC0000409u:
        case 0xC00000FDu:
        case 0xC0000374u:
            return true;
        default:
            return false;
    }
}

} // namespace

extern "C" BOOL WINAPI Wrp81RewriteLegacyNamespaceShim(
    const wchar_t* path, wchar_t* executableOut, DWORD executableChars,
    wchar_t* parametersOut, DWORD parametersChars) noexcept {
    if (executableOut != nullptr && executableChars != 0) {
        executableOut[0] = L'\0';
    }
    if (parametersOut != nullptr && parametersChars != 0) {
        parametersOut[0] = L'\0';
    }
    if (path == nullptr || executableOut == nullptr || executableChars == 0 ||
        parametersOut == nullptr || parametersChars == 0) {
        return FALSE;
    }
    const NamespaceShimEntry* entry = FindNamespaceShimEntry(path);
    if (entry == nullptr) {
        return FALSE;
    }
    const wchar_t* executableName =
        entry->mode == NamespaceShimMode::ExplorerShellNamespace
            ? L"explorer.exe" : L"control.exe";
    CopyWideBuffer(executableOut, executableChars, executableName);
    if (entry->mode == NamespaceShimMode::ExplorerShellNamespace) {
        size_t used = 0;
        auto append = [&](const wchar_t* text) {
            if (text == nullptr) {
                return;
            }
            while (*text != L'\0') {
                if (parametersChars != 0 && used + 1 < parametersChars) {
                    parametersOut[used] = *text;
                    ++used;
                }
                ++text;
            }
        };
        append(L"\"shell:::{");
        for (const wchar_t* p = entry->targetClsid;
             p != nullptr && *p != L'\0'; ++p) {
            const wchar_t lower = WideLower(*p);
            if (parametersChars != 0 && used + 1 < parametersChars) {
                parametersOut[used] = lower;
                ++used;
            }
        }
        append(L"}\"");
        if (parametersChars != 0) {
            parametersOut[used] = L'\0';
        }
    } else {
        const wchar_t* arguments = entry->controlArguments != nullptr
            ? entry->controlArguments : entry->targetClsid;
        CopyWideBuffer(parametersOut, parametersChars, arguments);
    }
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81IsKnownActionMarker(
    const char* marker) noexcept {
    return CanonicalActionMarker(marker) != nullptr ? TRUE : FALSE;
}

extern "C" void WINAPI Wrp81SetActionMarker(const char* marker) noexcept {
    const char* canonical = CanonicalActionMarker(marker);
    if (canonical == nullptr) {
        return;
    }
    PVOID previous = InterlockedExchangePointer(&g_actionMarker,
        const_cast<char*>(canonical));
    if (previous != canonical) {
        char line[192] = {};
        std::snprintf(line, sizeof(line),
            "wrp81: ACTION last='%s' marker='%s'\r\n",
            previous != nullptr ? static_cast<const char*>(previous) : "none",
            canonical);
        Wrp81LogMessage(line);
    }
}

extern "C" const char* WINAPI Wrp81GetActionMarker() noexcept {
    const void* current = InterlockedCompareExchangePointer(
        &g_actionMarker, nullptr, nullptr);
    return current != nullptr ? static_cast<const char*>(current)
                              : kActionMarkerNone;
}

extern "C" const char* WINAPI Wrp81CrashExceptionKind(
    unsigned long code) noexcept {
    switch (code) {
        case 0xC0000005ul:
            return "access_violation";
        case 0xC000041Dul:
            return "fatal_user_callback";
        case 0xC0000409ul:
            return "stack_buffer_overrun";
        case 0xC00000FDul:
            return "stack_overflow";
        case 0xC000001Dul:
            return "illegal_instruction";
        case 0xC0000096ul:
            return "privileged_instruction";
        case 0xC0000374ul:
            return "heap_corruption";
        default:
            return "other";
    }
}

extern "C" size_t WINAPI Wrp81FormatCrashTelemetry(
    unsigned long code, unsigned long long exceptionAddress,
    const char* moduleName, unsigned long long moduleOffset,
    const char* lastAction, unsigned long pid, unsigned long tid,
    char* out, size_t outSize) noexcept {
    if (out == nullptr || outSize == 0) {
        return 0;
    }
    FixedAscii writer{out, outSize, 0};
    writer.AppendString("wrp81: CRASH code=0x");
    writer.AppendHex(static_cast<unsigned long long>(code), 8);
    writer.AppendString(" kind=");
    writer.AppendString(Wrp81CrashExceptionKind(code));
    writer.AppendString(" fault=0x");
    writer.AppendHex(exceptionAddress, 16);
    writer.AppendString(" mod=");
    writer.AppendString((moduleName != nullptr && moduleName[0] != '\0')
        ? moduleName : "?");
    writer.AppendString("+0x");
    writer.AppendHex(moduleOffset, 1);
    writer.AppendString(" last_action=");
    writer.AppendString((lastAction != nullptr && lastAction[0] != '\0')
        ? lastAction : kActionMarkerNone);
    writer.AppendString(" pid=");
    writer.AppendUnsigned(pid);
    writer.AppendString(" tid=");
    writer.AppendUnsigned(tid);
    writer.AppendString("\r\n");
    writer.Terminate();
    return writer.used;
}

void Wrp81InitializeCrashTelemetry() noexcept {
    if (g_crashLogHandle != INVALID_HANDLE_VALUE) {
        return;
    }
    wchar_t path[MAX_PATH] = {};
    GetLogPath(path);
    if (path[0] == L'\0') {
        return;
    }
    g_crashLogHandle = CreateFileW(path, FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
}

void Wrp81ShutdownCrashTelemetry() noexcept {
    if (g_crashLogHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(g_crashLogHandle);
        g_crashLogHandle = INVALID_HANDLE_VALUE;
    }
}

void Wrp81WriteCrashTelemetry(const EXCEPTION_POINTERS* info) noexcept {
    if (info == nullptr || info->ExceptionRecord == nullptr) {
        return;
    }
    const DWORD code = info->ExceptionRecord->ExceptionCode;
    if (!IsCrashTelemetryCode(code)) {
        return;
    }
    PVOID record = info->ExceptionRecord;
    PVOID previousRecord = InterlockedExchangePointer(&g_lastCrashRecord,
        record);
    if (previousRecord == record) {
        return; // VEH/UEF or twinui/UEF already recorded this exception.
    }

    const uintptr_t faultAddress =
        reinterpret_cast<uintptr_t>(info->ExceptionRecord->ExceptionAddress);
    char moduleName[96] = "?";
    unsigned long long moduleOffset = 0;
    HMODULE module = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(faultAddress),
                           &module) && module != nullptr) {
        const uintptr_t moduleBase = reinterpret_cast<uintptr_t>(module);
        if (faultAddress >= moduleBase) {
            moduleOffset = static_cast<unsigned long long>(
                faultAddress - moduleBase);
        }
        char modulePath[MAX_PATH] = {};
        const DWORD pathLength = GetModuleFileNameA(module, modulePath,
            MAX_PATH);
        if (pathLength > 0) {
            const char* leaf = modulePath;
            for (DWORD i = 0; i < pathLength && modulePath[i] != '\0'; ++i) {
                if (modulePath[i] == '\\' || modulePath[i] == '/') {
                    leaf = modulePath + i + 1;
                }
            }
            size_t used = 0;
            while (leaf[used] != '\0' && used + 1 < sizeof(moduleName)) {
                moduleName[used] = leaf[used];
                ++used;
            }
            moduleName[used] = '\0';
        }
    }

    char line[512] = {};
    const size_t length = Wrp81FormatCrashTelemetry(
        static_cast<unsigned long>(code),
        static_cast<unsigned long long>(faultAddress), moduleName,
        moduleOffset, Wrp81GetActionMarker(),
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(GetCurrentThreadId()), line,
        sizeof(line));
    if (length == 0 || g_crashLogHandle == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD written = 0;
    WriteFile(g_crashLogHandle, line, static_cast<DWORD>(length), &written,
        nullptr);
    FlushFileBuffers(g_crashLogHandle);
}

// ---- Alpha 4: shell namespace interception hooks ---------------------------
// These hooks only rewrite paths that match the CLSID-keyed shim table. Every
// other call is forwarded untouched. Rewrites go to explorer.exe/control.exe
// with a directly launchable command so the host namespace string (the
// ::{26EE0668-...} prefix that Win10 no longer resolves) is never used again.
void Wrp81SetRealShellExecuteExW(void* real) noexcept {
    g_realShellExecuteExW = reinterpret_cast<ShellExecuteExWFn>(real);
}

void Wrp81SetRealShellExecuteW(void* real) noexcept {
    g_realShellExecuteW = reinterpret_cast<ShellExecuteWFn>(real);
}

void Wrp81SetRealSHParseDisplayName(void* real) noexcept {
    g_realSHParseDisplayName = reinterpret_cast<SHParseDisplayNameFn>(real);
}

void Wrp81SetRealSHCreateItemFromParsingName(void* real) noexcept {
    g_realSHCreateItemFromParsingName =
        reinterpret_cast<SHCreateItemFromParsingNameFn>(real);
}

namespace {

// Shared pre-rewrite bookkeeping: logs the intercepted namespace path and
// stores the matching action marker so a later crash is attributable.
const NamespaceShimEntry* NoteNamespaceIntercept(const char* api,
    const wchar_t* path) noexcept {
    const NamespaceShimEntry* entry = FindNamespaceShimEntry(path);
    if (entry == nullptr) {
        return nullptr;
    }
    LogNamespaceShimIntercept(api, path, entry);
    if (entry->actionMarker != nullptr) {
        Wrp81SetActionMarker(entry->actionMarker);
    }
    return entry;
}

} // namespace

extern "C" BOOL WINAPI Hooked_ShellExecuteExW(
    SHELLEXECUTEINFOW* info) noexcept {
    if (g_realShellExecuteExW == nullptr) {
        return FALSE;
    }
    wchar_t executable[64] = {};
    wchar_t parameters[512] = {};
    if (info == nullptr ||
        !Wrp81RewriteLegacyNamespaceShim(info->lpFile, executable,
            ARRAYSIZE(executable), parameters, ARRAYSIZE(parameters))) {
        return g_realShellExecuteExW(info);
    }

    NoteNamespaceIntercept("ShellExecuteExW", info->lpFile);
    wchar_t executablePath[MAX_PATH] = {};
    ResolveShimExecutablePath(executable, executablePath,
        ARRAYSIZE(executablePath));
    LogNamespaceShimRewriteCommand("ShellExecuteExW", info->lpFile, executable,
        executablePath, parameters);

    SHELLEXECUTEINFOW rewritten = *info;
    rewritten.lpVerb = L"open";
    rewritten.lpFile = executablePath;
    rewritten.lpParameters = parameters;
    rewritten.lpDirectory = nullptr;
    rewritten.fMask &= ~static_cast<ULONG>(SEE_MASK_INVOKEIDLIST |
        SEE_MASK_IDLIST | SEE_MASK_CLASSNAME | SEE_MASK_CLASSKEY);

    const BOOL result = g_realShellExecuteExW(&rewritten);
    const DWORD error = result != FALSE ? 0 : GetLastError();
    LogNamespaceShimResult("ShellExecuteExW", "result", result != FALSE,
        static_cast<unsigned long>(error), static_cast<unsigned long>(error));
    info->hInstApp = rewritten.hInstApp;
    info->hProcess = rewritten.hProcess;
    return result;
}

extern "C" HINSTANCE WINAPI Hooked_ShellExecuteW(HWND window,
    const wchar_t* operation, const wchar_t* file, const wchar_t* parameters,
    const wchar_t* directory, INT showCommand) noexcept {
    if (g_realShellExecuteW == nullptr) {
        return reinterpret_cast<HINSTANCE>(
            static_cast<INT_PTR>(SE_ERR_ACCESSDENIED));
    }
    wchar_t executable[64] = {};
    wchar_t rewrittenParameters[512] = {};
    if (file == nullptr ||
        !Wrp81RewriteLegacyNamespaceShim(file, executable,
            ARRAYSIZE(executable), rewrittenParameters,
            ARRAYSIZE(rewrittenParameters))) {
        return g_realShellExecuteW(window, operation, file, parameters,
            directory, showCommand);
    }

    NoteNamespaceIntercept("ShellExecuteW", file);
    wchar_t executablePath[MAX_PATH] = {};
    ResolveShimExecutablePath(executable, executablePath,
        ARRAYSIZE(executablePath));
    LogNamespaceShimRewriteCommand("ShellExecuteW", file, executable,
        executablePath, rewrittenParameters);

    const HINSTANCE result = g_realShellExecuteW(window, L"open",
        executablePath, rewrittenParameters, nullptr, showCommand);
    const ULONG_PTR code = reinterpret_cast<ULONG_PTR>(result);
    LogNamespaceShimResult("ShellExecuteW", "result", code > 32,
        static_cast<unsigned long>(code), static_cast<unsigned long>(code));
    return result;
}

// Parse-time hooks are observe-only: they record the same legacy namespace path
// before the host resolves it, but never replace the caller's PIDL or item.
extern "C" HRESULT WINAPI Hooked_SHParseDisplayName(const wchar_t* name,
    void* bindContext, void** pidl, unsigned long sfgaoIn,
    unsigned long* sfgaoOut) noexcept {
    if (g_realSHParseDisplayName == nullptr) {
        return E_FAIL;
    }
    const NamespaceShimEntry* entry =
        NoteNamespaceIntercept("SHParseDisplayName", name);
    const HRESULT hr = g_realSHParseDisplayName(name, bindContext, pidl,
        sfgaoIn, sfgaoOut);
    if (entry != nullptr) {
        LogNamespaceShimResult("SHParseDisplayName", "hr", SUCCEEDED(hr),
            static_cast<unsigned long>(hr), 0);
    }
    return hr;
}

extern "C" HRESULT WINAPI Hooked_SHCreateItemFromParsingName(
    const wchar_t* path, void* bindContext, const GUID* riid,
    void** ppv) noexcept {
    if (g_realSHCreateItemFromParsingName == nullptr) {
        return E_FAIL;
    }
    const NamespaceShimEntry* entry =
        NoteNamespaceIntercept("SHCreateItemFromParsingName", path);
    const HRESULT hr = g_realSHCreateItemFromParsingName(path, bindContext,
        riid, ppv);
    if (entry != nullptr) {
        LogNamespaceShimResult("SHCreateItemFromParsingName", "hr",
            SUCCEEDED(hr), static_cast<unsigned long>(hr), 0);
    }
    return hr;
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

static thread_local wrp81::ClsidNegativeCache g_tlsClsidNegCache;

HRESULT STDMETHODCALLTYPE Hooked_CoCreateInstance(
    REFCLSID rclsid, LPUNKNOWN outer, DWORD context, REFIID riid, LPVOID* ppv) noexcept {
    wrp81::LastErrorGuard errGuard;
    if (ppv == nullptr) {
        return E_INVALIDARG;
    }
    *ppv = nullptr;

    if (IsUnregWin81ShellStubClsid(rclsid)) {
        return CreateWin81ServiceProviderStub(rclsid, riid, ppv);
    }

    // Fast-path negative cache: skip repeated registry/ole32 probes on this
    // thread for CLSIDs already observed returning REGDB_E_CLASSNOTREG (0x80040154).
    if (outer == nullptr && g_tlsClsidNegCache.Contains(rclsid)) {
        return REGDB_E_CLASSNOTREG;
    }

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
    if (IsTaskbandPinClsid(rclsid)) {
        if (hr == E_NOINTERFACE && outer == nullptr &&
            IsEqualIID(riid, kIidPinnedList2_Win81) &&
            IsCurrentHostExplorerCom()) {
            Wrp81LogUniqueComFailure("TaskbandPin::initial-IID", riid, hr);
            IUnknown* inner = nullptr;
            const HRESULT pHr = real(rclsid, nullptr, context,
                kIidPinnedList3_Win10, reinterpret_cast<void**>(&inner));
            if (SUCCEEDED(pHr) && inner != nullptr) {
                auto* adapter = new (std::nothrow) Win81PinnedList2Adapter{
                    kPinnedList2AdapterVtbl, 1u, inner};
                if (adapter != nullptr) {
                    *ppv = adapter;
                    const LONG n = g_taskbandPinProbeCount.fetch_add(1, std::memory_order_relaxed);
                    if (n < 8 || (n % 200) == 0) {
                        Wrp81LogComFailure(rclsid, riid, S_OK, L"taskband-pin-adapter-IPinnedList3");
                    }
                    return S_OK;
                }
                inner->Release();
            } else {
                Wrp81LogUniqueComFailure("TaskbandPin::probe-IPinnedList3",
                    kIidPinnedList3_Win10, pHr);
                const LONG n = g_taskbandPinProbeCount.fetch_add(1, std::memory_order_relaxed);
                if (n < 8 || (n % 200) == 0) {
                    Wrp81LogComFailure(rclsid, kIidPinnedList3_Win10, pHr,
                        L"taskband-pin-probe-IPinnedList3");
                }
            }
        }
        const LONG n = g_taskbandPinProbeCount.fetch_add(1, std::memory_order_relaxed);
        if (FAILED(hr)) {
            Wrp81LogUniqueComFailure("TaskbandPin", riid, hr);
        }
        if (n < 8 || (n % 200) == 0) {
            Wrp81LogComFailure(rclsid, riid, hr, L"taskband-pin-real");
        }
        return hr;
    }
    if (IsDestinationListClsid(rclsid)) {
        if (FAILED(hr)) {
            Wrp81LogUniqueComFailure("DestinationList", riid, hr);
        }
        const LONG n = g_destListLogCount.fetch_add(1, std::memory_order_relaxed);
        if (n < 8 || (n % 200) == 0) {
            Wrp81LogComFailure(rclsid, riid, hr, L"jumplist-destlist");
            if (hr == E_NOINTERFACE && outer == nullptr) {
                IUnknown* probe = nullptr;
                const HRESULT pHr = real(rclsid, nullptr, context,
                    kIidCustomDestinationList, reinterpret_cast<void**>(&probe));
                Wrp81LogComFailure(rclsid, kIidCustomDestinationList, pHr,
                    L"jumplist-destlist-probe-ICustomDestList");
                if (probe != nullptr) {
                    probe->Release();
                }
            }
        }
        return hr;
    }
    if (hr == REGDB_E_CLASSNOTREG && outer == nullptr &&
        !IsUnregWin81ShellStubClsid(rclsid)) {
        g_tlsClsidNegCache.Record(rclsid);
    }
    if (Wrp81IsPcshellDiagnosticTarget(&rclsid, &riid)) {
        char line[768] = {0};
        if (Wrp81FormatPcshellCoCreateDiagnostic(&rclsid, &riid, hr,
                "real-CoCreateInstance", line, sizeof(line)) != 0) {
            Wrp81LogMessage(line);
        }
    }
    if (FAILED(hr)) {
        Wrp81LogUniqueComFailure("CoCreateInstance", riid, hr);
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
    // A window-class atom lives in the window-station (user) atom table, but
    // numeric atom ids overlap the global string atom table. Check the class
    // map populated by RegisterClassExW first so a colliding global atom can
    // never mask the real class name.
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
    if (GlobalGetAtomNameW(atom, out, outChars) != 0) {
        return TRUE;
    }
    if (GetAtomNameW(atom, out, outChars) != 0) {
        return TRUE;
    }
    return FALSE;
}

DestroyWindowFn g_realDestroyWindow = nullptr;
PostMessageFn g_realPostMessageW = nullptr;
SendMessageFn g_realSendMessageW = nullptr;
SendMessageTimeoutFn g_realSendMessageTimeoutW = nullptr;
CallWindowProcFn g_realCallWindowProcW = nullptr;
DispatchMessageFn g_realDispatchMessageW = nullptr;
LoadStringWFn g_realLoadStringW = nullptr;

template <typename Fn>
void StoreRealApi(void* real, Fn& target) noexcept {
    std::memcpy(&target, &real, sizeof(target));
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

// These functions are called from dllmain.cpp; linkage matches com_hooks.h.
void Wrp81SetRealLoadStringW(void* real) noexcept {
    StoreRealApi(real, g_realLoadStringW);
}

extern "C" void Wrp81SetRealCreateWindowInBand(void* real) noexcept {
    StoreRealApi(real, g_realCreateWindowInBand);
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
    wchar_t line[768] = {0};
    std::swprintf(line, 768,
        L"wrp81: guard CreateWindowExW caller_rva=0x%llX class=%ls name=%ls style=0x%08lX ex=0x%08lX rect=(%d,%d)-(%d,%d) parent=%p lpParam=%p -> %p preErr=%lu err=%lu\r\n",
        static_cast<unsigned long long>(callerRva),
        SafeClassName(className),
        windowName != nullptr ? windowName : L"(null)",
        static_cast<unsigned long>(style), static_cast<unsigned long>(exStyle),
        x, y, width, height, reinterpret_cast<void*>(parent), param,
        reinterpret_cast<void*>(result), static_cast<unsigned long>(preError),
        static_cast<unsigned long>(lastError));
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

// Bounded budgets for the message/state lines emitted from this translation
// unit. They are independent of the dllmain probe budgets so each category has
// its own hard cap; the lock prevents two explorer threads from overshooting.
static wrp81::ClockProbeBudget g_clockStateBudget = {0, 0};
static wrp81::ClockProbeBudget g_clockSendBudget = {0, 0};
static wrp81::ClockProbeBudget g_clockSendTimeoutBudget = {0, 0};
static wrp81::ClockProbeBudget g_clockDispatchBudget = {0, 0};
static wrp81::ClockProbeBudget g_clockDispatchPaintBudget = {0, 0};
static wrp81::ClockProbeBudget g_clockDefProcBudget = {0, 0};
static wrp81::ClockProbeBudget g_clockPostBudget = {0, 0};
static wrp81::ClockProbeBudget g_clockCallProcBudget = {0, 0};
static SRWLOCK g_clockBudgetLock = SRWLOCK_INIT;

static bool Wrp81ClockMessageBudgetTake(wrp81::ClockProbeBudget& budget,
    unsigned int first, unsigned int stride, unsigned int max) noexcept {
    AcquireSRWLockExclusive(&g_clockBudgetLock);
    const bool emit = wrp81::ClockProbeBudgetShouldEmit(
        budget, first, stride, max);
    ReleaseSRWLockExclusive(&g_clockBudgetLock);
    return emit;
}

static bool Wrp81IsClockClass(HWND window) noexcept {
    if (window == nullptr) {
        return false;
    }
    wchar_t cls[128] = {0};
    const int length = GetClassNameW(window, cls, ARRAYSIZE(cls));
    return length > 0 && std::wcsncmp(cls, L"TrayClock", 9) == 0;
}

extern "C" LRESULT WINAPI Hooked_DefWindowProcW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const LRESULT result = g_realDefWindowProcW != nullptr
        ? g_realDefWindowProcW(window, message, wParam, lParam) : 0;
    if (Wrp81IsClockClass(window) &&
        Wrp81ClockMessageBudgetTake(g_clockDefProcBudget, 16, 256, 32)) {
        char line[448] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: clockprobe DefWindowProcW caller_rva=0x%llX hwnd=%p "
            "msg=0x%04X wp=0x%llX lp=0x%llX -> %lld\r\n",
            static_cast<unsigned long long>(ret >= base ? ret - base : 0),
            reinterpret_cast<void*>(window), static_cast<unsigned>(message),
            static_cast<unsigned long long>(wParam),
            static_cast<unsigned long long>(lParam),
            static_cast<long long>(result));
        Wrp81LogMessage(line);
    }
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
    wchar_t line[1024] = {0};
    std::swprintf(line, 1024,
        L"wrp81: guard CreateWindowInBand class=%ls name=%ls style=0x%08lX ex=0x%08lX "
        L"band=%lu x=%d y=%d w=%d h=%d parent=%p menu=%p instance=%p lpParam=%p -> %p err=%lu\\r\\n",
        shownClass,
        windowName != nullptr ? windowName : L"(null)",
        static_cast<unsigned long>(style), static_cast<unsigned long>(exStyle),
        static_cast<unsigned long>(band), x, y, width, height,
        reinterpret_cast<void*>(parent), reinterpret_cast<void*>(menu),
        reinterpret_cast<void*>(instance), param,
        reinterpret_cast<void*>(result), static_cast<unsigned long>(callError));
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
    if (Wrp81IsClockClass(window) &&
        Wrp81ClockMessageBudgetTake(g_clockPostBudget, 8, 256, 16)) {
        char line[448] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: clockprobe PostMessageW caller_rva=0x%llX hwnd=%p "
            "msg=0x%04X wp=0x%llX lp=0x%llX -> %d\r\n",
            static_cast<unsigned long long>(ret >= base ? ret - base : 0),
            reinterpret_cast<void*>(window), static_cast<unsigned>(message),
            static_cast<unsigned long long>(wParam),
            static_cast<unsigned long long>(lParam), static_cast<int>(result));
        Wrp81LogMessage(line);
    }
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

static void Wrp81LogMenuStruct(const char* source, void* object, HWND hwnd,
    unsigned message, ULONG_PTR lParam, ULONG_PTR caller,
    bool callerRvaHost) noexcept;

void Wrp81SetRealNtUserMessageCall(void* real) noexcept {
    std::memcpy(&g_realNtUserMessageCall, &real,
        sizeof(g_realNtUserMessageCall));
}

extern "C" LONG_PTR WINAPI Hooked_NtUserMessageCall(HWND hwnd, UINT message,
    WPARAM wParam, LPARAM lParam, ULONG_PTR resultInfo, DWORD threadId,
    UINT callType) noexcept {
    if (message == 0x002Bu || message == 0x002Cu) {
        Wrp81LogMenuStruct("menu-send", nullptr, hwnd, static_cast<unsigned>(message),
            static_cast<ULONG_PTR>(lParam),
            reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)), false);
    }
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

static thread_local bool g_wrp81MenuProbeActive = false;

static bool Wrp81ProbeReadableRange(const void* pointer, size_t size) noexcept {
    if (pointer == nullptr || size == 0) {
        return false;
    }
    const ULONG_PTR begin = reinterpret_cast<ULONG_PTR>(pointer);
    if (begin + size < begin) {
        return false;
    }
    MEMORY_BASIC_INFORMATION info = {};
    if (VirtualQuery(pointer, &info, sizeof(info)) != sizeof(info)) {
        return false;
    }
    if (info.State != MEM_COMMIT || (info.Protect & PAGE_GUARD) != 0 ||
        (info.Protect & PAGE_NOACCESS) != 0) {
        return false;
    }
    const DWORD protect = info.Protect & 0xFFu;
    if (protect != PAGE_READONLY && protect != PAGE_READWRITE &&
        protect != PAGE_WRITECOPY && protect != PAGE_EXECUTE_READ &&
        protect != PAGE_EXECUTE_READWRITE &&
        protect != PAGE_EXECUTE_WRITECOPY) {
        return false;
    }
    const ULONG_PTR end =
        reinterpret_cast<ULONG_PTR>(info.BaseAddress) + info.RegionSize;
    return begin + size <= end;
}

static size_t Wrp81ProbeHexDump(const void* pointer, size_t length,
    char* out, size_t outSize) noexcept {
    if (out == nullptr || outSize == 0) {
        return 0;
    }
    out[0] = '\0';
    if (pointer == nullptr || length == 0 ||
        !Wrp81ProbeReadableRange(pointer, length)) {
        std::snprintf(out, outSize, "unreadable");
        return 0;
    }
    const BYTE* raw = reinterpret_cast<const BYTE*>(pointer);
    size_t used = 0;
    for (size_t i = 0; i < length; ++i) {
        if (used + 2 >= outSize) {
            break;
        }
        const int n = std::snprintf(out + used, outSize - used, "%02X",
            static_cast<unsigned>(raw[i]));
        if (n <= 0) {
            break;
        }
        used += static_cast<size_t>(n);
    }
    out[used < outSize ? used : outSize - 1] = '\0';
    return used;
}

static void Wrp81LogMenuStruct(const char* source, void* object, HWND hwnd,
    unsigned message, ULONG_PTR lParam, ULONG_PTR caller,
    bool callerRvaHost) noexcept {
    if ((message != 0x002Bu && message != 0x002Cu) || lParam == 0) {
        return;
    }
    // WM_DRAWITEM (0x002B) carries a 64-byte DRAWITEMSTRUCT; WM_MEASUREITEM
    // (0x002C) carries a 32-byte MEASUREITEMSTRUCT.
    const size_t required = message == 0x002Bu ? 64u : 32u;
    if (!Wrp81ProbeReadableRange(reinterpret_cast<const void*>(lParam),
            required)) {
        return;
    }
    const BYTE* raw = reinterpret_cast<const BYTE*>(lParam);
    char raw64[192] = {0};
    char rawText[256] = {0};
    if (Wrp81ProbeHexDump(raw, 64u, raw64, sizeof(raw64)) > 0) {
        std::snprintf(rawText, sizeof(rawText), "raw64=%s", raw64);
    } else if (Wrp81ProbeHexDump(raw, 32u, raw64, sizeof(raw64)) > 0) {
        std::snprintf(rawText, sizeof(rawText), "raw64=partial32:%s", raw64);
    } else {
        std::snprintf(rawText, sizeof(rawText), "raw64=unreadable");
    }

    char classNarrow[128] = {0};
    wchar_t cls[128] = {0};
    if (hwnd != nullptr && GetClassNameW(hwnd, cls, ARRAYSIZE(cls)) > 0) {
        WideCharToMultiByte(CP_UTF8, 0, cls, -1, classNarrow,
            sizeof(classNarrow), nullptr, nullptr);
        classNarrow[sizeof(classNarrow) - 1] = '\0';
    }
    if (classNarrow[0] == '\0') {
        std::snprintf(classNarrow, sizeof(classNarrow), "(none)");
    }

    unsigned int ctlType = 0;
    unsigned int ctlId = 0;
    unsigned int itemId = 0;
    ULONG_PTR itemData = 0;
    std::memcpy(&ctlType, raw + 0, 4);
    std::memcpy(&ctlId, raw + 4, 4);
    std::memcpy(&itemId, raw + 8, 4);

    char dataSuffix[80] = {0};
    char dataHex[64] = {0};
    const char* detail = nullptr;
    char detailBuf[768] = {0};
    if (message == 0x002Bu) {
        unsigned int itemAction = 0;
        unsigned int itemState = 0;
        std::memcpy(&itemAction, raw + 12, 4);
        std::memcpy(&itemState, raw + 16, 4);
        HWND hwndItem = nullptr;
        HDC hdc = nullptr;
        RECT rc = {0, 0, 0, 0};
        std::memcpy(&hwndItem, raw + 24, sizeof(hwndItem));
        std::memcpy(&hdc, raw + 32, sizeof(hdc));
        std::memcpy(&rc, raw + 40, sizeof(rc));
        std::memcpy(&itemData, raw + 56, sizeof(itemData));
        if (itemData != 0 && Wrp81ProbeHexDump(
                reinterpret_cast<const void*>(itemData), 16u,
                dataHex, sizeof(dataHex)) > 0) {
            std::snprintf(dataSuffix, sizeof(dataSuffix),
                " itemDataHex=%s", dataHex);
        } else {
            std::snprintf(dataSuffix, sizeof(dataSuffix),
                " itemDataHex=unreadable");
        }
        std::snprintf(detailBuf, sizeof(detailBuf),
            "wrp81: %s draw class=%s hwnd=%p struct=%p %s "
            "ctlType=%u ctlId=%u itemId=%u action=0x%X state=0x%X "
            "hwndItem=%p hdc=%p rcItem=(%ld,%ld)-(%ld,%ld) "
            "itemData=0x%llX%s",
            source, classNarrow, reinterpret_cast<void*>(hwnd),
            reinterpret_cast<void*>(lParam), rawText, ctlType, ctlId,
            itemId, itemAction, itemState, reinterpret_cast<void*>(hwndItem),
            reinterpret_cast<void*>(hdc), static_cast<long>(rc.left),
            static_cast<long>(rc.top), static_cast<long>(rc.right),
            static_cast<long>(rc.bottom),
            static_cast<unsigned long long>(itemData), dataSuffix);
        detail = detailBuf;
    } else {
        unsigned int itemWidth = 0;
        unsigned int itemHeight = 0;
        std::memcpy(&itemWidth, raw + 12, 4);
        std::memcpy(&itemHeight, raw + 16, 4);
        std::memcpy(&itemData, raw + 24, sizeof(itemData));
        if (itemData != 0 && Wrp81ProbeHexDump(
                reinterpret_cast<const void*>(itemData), 16u,
                dataHex, sizeof(dataHex)) > 0) {
            std::snprintf(dataSuffix, sizeof(dataSuffix),
                " itemDataHex=%s", dataHex);
        } else {
            std::snprintf(dataSuffix, sizeof(dataSuffix),
                " itemDataHex=unreadable");
        }
        std::snprintf(detailBuf, sizeof(detailBuf),
            "wrp81: %s measure class=%s hwnd=%p struct=%p %s "
            "ctlType=%u ctlId=%u itemId=%u itemWidth=%u itemHeight=%u "
            "itemData=0x%llX%s",
            source, classNarrow, reinterpret_cast<void*>(hwnd),
            reinterpret_cast<void*>(lParam), rawText, ctlType, ctlId,
            itemId, itemWidth, itemHeight,
            static_cast<unsigned long long>(itemData), dataSuffix);
        detail = detailBuf;
    }

    char out[1536] = {0};
    std::snprintf(out, sizeof(out), "%s", detail);
    size_t used = std::strlen(out);
    if (object != nullptr && used + 128 < sizeof(out)) {
        char objInfo[160] = {0};
        if (Wrp81ProbeReadableRange(object, sizeof(ULONG_PTR))) {
            ULONG_PTR vtbl = 0;
            std::memcpy(&vtbl, object, sizeof(vtbl));
            ULONG_PTR slot = 0;
            if (Wrp81ProbeReadableRange(
                    reinterpret_cast<const void*>(vtbl), 0x40u)) {
                std::memcpy(&slot,
                    reinterpret_cast<const void*>(vtbl + 0x38),
                    sizeof(slot));
            }
            std::snprintf(objInfo, sizeof(objInfo),
                " objVtable=%p slot38=%p",
                reinterpret_cast<void*>(vtbl),
                reinterpret_cast<void*>(slot));
        }
        if (objInfo[0] != '\0') {
            const int n = std::snprintf(out + used, sizeof(out) - used,
                "%s", objInfo);
            if (n > 0) {
                used += static_cast<size_t>(n);
                if (used >= sizeof(out)) used = sizeof(out) - 1;
            }
        }
    }
    if (used + 96 < sizeof(out)) {
        if (callerRvaHost) {
            const ULONG_PTR base =
                reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
            std::snprintf(out + used, sizeof(out) - used,
                " caller_rva=0x%llX\r\n",
                static_cast<unsigned long long>(
                    caller >= base ? caller - base : 0));
        } else {
            std::snprintf(out + used, sizeof(out) - used,
                " caller=%p\r\n", reinterpret_cast<void*>(caller));
        }
    }
    Wrp81LogMessage(out);
}

extern "C" void Wrp81VtableEntryHook(void* object, void* hwnd,
    unsigned int message, unsigned long long wParam,
    unsigned long long lParam, unsigned long long caller) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    if (message == 0x0211u) {
        g_wrp81MenuProbeActive = true;
    } else if (message == 0x0212u) {
        g_wrp81MenuProbeActive = false;
    }
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: vtentry obj=%p hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX caller_rva=0x%llX\r\n",
        object, hwnd, static_cast<unsigned>(message), wParam, lParam,
        static_cast<unsigned long long>(caller >= base ? caller - base : 0));
    Wrp81LogMessage(line);

    if (message == 0x002Bu || message == 0x002Cu) {
        Wrp81LogMenuStruct("menu-owner", object,
            reinterpret_cast<HWND>(hwnd), message, lParam, caller, true);
    }
}

// Paint-window marker used by the log-only clock instrumentation in
// dllmain.cpp. Only the calling thread sees it, so nested messages and the
// other explorer threads keep their own state. It is set around messages that
// are dispatched to, or synchronously sent to, a TrayClockWClass window.
static thread_local bool g_wrp81ClockPaintActive = false;

// Phase-2 clock-state probe. Everything here is a read of explorer's own clock
// object plus one log line. The object is 0x170 bytes (allocated at
// 0x14004CDBC: mov $0x170,%ecx) and its pointer is stored in the window's
// extra bytes, so every offset below is inside that allocation. Fields are
// printed by raw offset, not by guessed meaning.
extern "C" void WINAPI Wrp81LogClockState(const char* site, void* hwnd,
    unsigned int message) noexcept {
    HWND window = reinterpret_cast<HWND>(hwnd);
    if (!Wrp81IsClockClass(window)) {
        return;
    }
    if (!Wrp81ClockMessageBudgetTake(g_clockStateBudget, 12, 512, 24)) {
        return;
    }
    const ULONG_PTR object = static_cast<ULONG_PTR>(GetWindowLongPtrW(window, 0));
    char fields[480] = {0};
    if (object == 0) {
        std::snprintf(fields, sizeof(fields), "obj=none");
    } else {
        MEMORY_BASIC_INFORMATION info = {};
        const SIZE_T queried = VirtualQuery(
            reinterpret_cast<LPCVOID>(object), &info, sizeof(info));
        const DWORD protect = info.Protect & 0xFFu;
        const bool readable = protect == PAGE_READONLY ||
            protect == PAGE_READWRITE || protect == PAGE_WRITECOPY ||
            protect == PAGE_EXECUTE_READ || protect == PAGE_EXECUTE_READWRITE ||
            protect == PAGE_EXECUTE_WRITECOPY;
        const ULONG_PTR regionEnd =
            reinterpret_cast<ULONG_PTR>(info.BaseAddress) + info.RegionSize;
        if (queried != sizeof(info) || info.State != MEM_COMMIT ||
            (info.Protect & PAGE_GUARD) != 0 || !readable ||
            object + 0x170 > regionEnd) {
            std::snprintf(fields, sizeof(fields),
                "obj=%p read=blocked state=0x%lX protect=0x%lX queried=%llu",
                reinterpret_cast<void*>(object),
                static_cast<unsigned long>(info.State),
                static_cast<unsigned long>(info.Protect),
                static_cast<unsigned long long>(queried));
        } else {
            unsigned long long q0068 = 0;
            unsigned long d0110 = 0;
            unsigned long d0114 = 0;
            unsigned long long q0130 = 0;
            unsigned long d0158 = 0;
            unsigned long d015c = 0;
            unsigned long long q0160 = 0;
            unsigned long long q0168 = 0;
            std::memcpy(&q0068, reinterpret_cast<const void*>(object + 0x68),
                sizeof(q0068));
            std::memcpy(&d0110, reinterpret_cast<const void*>(object + 0x110),
                sizeof(d0110));
            std::memcpy(&d0114, reinterpret_cast<const void*>(object + 0x114),
                sizeof(d0114));
            std::memcpy(&q0130, reinterpret_cast<const void*>(object + 0x130),
                sizeof(q0130));
            std::memcpy(&d0158, reinterpret_cast<const void*>(object + 0x158),
                sizeof(d0158));
            std::memcpy(&d015c, reinterpret_cast<const void*>(object + 0x15c),
                sizeof(d015c));
            std::memcpy(&q0160, reinterpret_cast<const void*>(object + 0x160),
                sizeof(q0160));
            std::memcpy(&q0168, reinterpret_cast<const void*>(object + 0x168),
                sizeof(q0168));
            std::snprintf(fields, sizeof(fields),
                "obj=%p read=ok q68=0x%llX d110=0x%lX d114=0x%lX "
                "q130=0x%llX b130=%u b131=%u b132=%u b133=%u b134=%u b135=%u "
                "d158=0x%lX d15c=0x%lX q160=0x%llX q168=0x%llX",
                reinterpret_cast<void*>(object), q0068,
                static_cast<unsigned long>(d0110),
                static_cast<unsigned long>(d0114), q0130,
                static_cast<unsigned>(q0130 & 0xFFu),
                static_cast<unsigned>((q0130 >> 8) & 0xFFu),
                static_cast<unsigned>((q0130 >> 16) & 0xFFu),
                static_cast<unsigned>((q0130 >> 24) & 0xFFu),
                static_cast<unsigned>((q0130 >> 32) & 0xFFu),
                static_cast<unsigned>((q0130 >> 40) & 0xFFu),
                static_cast<unsigned long>(d0158),
                static_cast<unsigned long>(d015c), q0160, q0168);
        }
    }
    char line[768] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: clockstate site=%s msg=0x%04X hwnd=%p %s\r\n",
        site != nullptr ? site : "?", message, hwnd, fields);
    Wrp81LogMessage(line);
}

extern "C" bool WINAPI Wrp81ClockPaintActive() noexcept {
    return g_wrp81ClockPaintActive || g_wrp81MenuProbeActive;
}

extern "C" LRESULT WINAPI Hooked_SendMessageW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam) noexcept {
    const bool priorClockPaint = g_wrp81ClockPaintActive;
    const bool clockSend = Wrp81IsClockClass(window);
    const bool logClock = clockSend &&
        Wrp81ClockMessageBudgetTake(g_clockSendBudget, 16, 256, 32);
    if (clockSend) {
        g_wrp81ClockPaintActive = true;
        if (logClock) {
            char enter[256] = {0};
            std::snprintf(enter, sizeof(enter),
                "wrp81: clockprobe SendMessageW msg=0x%04X hwnd=%p "
                "wp=0x%llX lp=0x%llX\r\n",
                static_cast<unsigned>(message), reinterpret_cast<void*>(window),
                static_cast<unsigned long long>(wParam),
                static_cast<unsigned long long>(lParam));
            Wrp81LogMessage(enter);
            Wrp81LogClockState("send-enter", window, message);
        }
    }
    const LRESULT result = g_realSendMessageW != nullptr
        ? g_realSendMessageW(window, message, wParam, lParam) : 0;
    if (clockSend) {
        g_wrp81ClockPaintActive = priorClockPaint;
        if (logClock) {
            char leave[256] = {0};
            std::snprintf(leave, sizeof(leave),
                "wrp81: clockprobe SendMessageW msg=0x%04X hwnd=%p "
                "result=%lld\r\n",
                static_cast<unsigned>(message), reinterpret_cast<void*>(window),
                static_cast<long long>(result));
            Wrp81LogMessage(leave);
            Wrp81LogClockState("send-leave", window, message);
        }
    }
    return result;
}

extern "C" LRESULT WINAPI Hooked_SendMessageTimeoutW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam, UINT flags, UINT timeout,
    PDWORD_PTR resultValue) noexcept {
    const bool priorClockPaint = g_wrp81ClockPaintActive;
    const bool clockSend = Wrp81IsClockClass(window);
    const bool logClock = clockSend &&
        Wrp81ClockMessageBudgetTake(g_clockSendTimeoutBudget, 16, 256, 32);
    if (clockSend) {
        g_wrp81ClockPaintActive = true;
        if (logClock) {
            char enter[256] = {0};
            std::snprintf(enter, sizeof(enter),
                "wrp81: clockprobe SendMessageTimeoutW msg=0x%04X hwnd=%p "
                "wp=0x%llX lp=0x%llX flags=0x%X timeout=%u\r\n",
                static_cast<unsigned>(message), reinterpret_cast<void*>(window),
                static_cast<unsigned long long>(wParam),
                static_cast<unsigned long long>(lParam),
                static_cast<unsigned>(flags), static_cast<unsigned>(timeout));
            Wrp81LogMessage(enter);
            Wrp81LogClockState("sendtimeout-enter", window, message);
        }
    }
    const LRESULT result = g_realSendMessageTimeoutW != nullptr
        ? g_realSendMessageTimeoutW(window, message, wParam, lParam,
            flags, timeout, resultValue) : 0;
    if (clockSend) {
        g_wrp81ClockPaintActive = priorClockPaint;
        if (logClock) {
            char leave[256] = {0};
            std::snprintf(leave, sizeof(leave),
                "wrp81: clockprobe SendMessageTimeoutW msg=0x%04X hwnd=%p "
                "result=%lld\r\n",
                static_cast<unsigned>(message), reinterpret_cast<void*>(window),
                static_cast<long long>(result));
            Wrp81LogMessage(leave);
            Wrp81LogClockState("sendtimeout-leave", window, message);
        }
    }
    return result;
}

extern "C" LRESULT WINAPI Hooked_CallWindowProcW(WNDPROC previous, HWND window,
    UINT message, WPARAM wParam, LPARAM lParam) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR ret = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    const LRESULT result = g_realCallWindowProcW != nullptr
        ? g_realCallWindowProcW(previous, window, message, wParam, lParam) : 0;
    if (Wrp81IsClockClass(window) &&
        Wrp81ClockMessageBudgetTake(g_clockCallProcBudget, 8, 256, 16)) {
        char line[448] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: clockprobe CallWindowProcW caller_rva=0x%llX prev=%p "
            "hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX -> %lld\r\n",
            static_cast<unsigned long long>(ret >= base ? ret - base : 0),
            reinterpret_cast<void*>(previous), reinterpret_cast<void*>(window),
            static_cast<unsigned>(message), static_cast<unsigned long long>(wParam),
            static_cast<unsigned long long>(lParam), static_cast<long long>(result));
        Wrp81LogMessage(line);
    }
    return result;
}

extern "C" int WINAPI Wrp81FormatShellHookNotifyLine(unsigned long long hwnd,
    unsigned int msg, unsigned long long wp, unsigned long long lp,
    char* out, unsigned int outCap);
extern "C" void WINAPI Wrp81SetNotepadHwnd(unsigned long long hwnd) noexcept;
extern "C" BOOL WINAPI Wrp81IsNotepadHwnd(unsigned long long hwnd) noexcept;
extern "C" void Wrp81NotifyClockTimeChange() noexcept;

extern "C" LRESULT WINAPI Hooked_DispatchMessageW(const MSG* message) noexcept {
    LRESULT result = 0;
    const bool priorClockPaint = g_wrp81ClockPaintActive;
    bool clockPaint = false;
    bool clockDispatch = false;
    bool logDispatch = false;
    bool logPaint = false;
    if (message != nullptr) {
        const UINT dispatched = static_cast<UINT>(message->message);
        clockDispatch = Wrp81IsClockClass(message->hwnd);
        clockPaint = (dispatched == WM_PAINT || dispatched == WM_ERASEBKGND ||
            dispatched == WM_NCPAINT || dispatched == WM_PRINT ||
            dispatched == WM_PRINTCLIENT) && clockDispatch;
        if (clockPaint) {
            g_wrp81ClockPaintActive = true;
            logPaint = Wrp81ClockMessageBudgetTake(
                g_clockDispatchPaintBudget, 16, 256, 32);
            if (logPaint) {
                char paintLine[224] = {0};
                std::snprintf(paintLine, sizeof(paintLine),
                    "wrp81: clockprobe dispatch-paint enter msg=0x%04X "
                    "hwnd=%p\r\n",
                    static_cast<unsigned>(dispatched),
                    reinterpret_cast<void*>(message->hwnd));
                Wrp81LogMessage(paintLine);
            }
        }
        logDispatch = clockDispatch && Wrp81ClockMessageBudgetTake(
            g_clockDispatchBudget, 16, 256, 32);
    }
    if (message != nullptr) {
        TrackInteractiveMessage(message->hwnd, message->message);
        if (message->message == WM_TIMECHANGE && !clockDispatch) {
            Wrp81NotifyClockTimeChange();
        }
        if (logDispatch) {
            char line[320] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: clockprobe DispatchMessageW hwnd=%p msg=0x%04X "
                "wp=0x%llX lp=0x%llX\r\n",
                reinterpret_cast<void*>(message->hwnd),
                static_cast<unsigned>(message->message),
                static_cast<unsigned long long>(message->wParam),
                static_cast<unsigned long long>(message->lParam));
            Wrp81LogMessage(line);
            Wrp81LogClockState("dispatch", message->hwnd, message->message);
        }
        // Shellhook notification observability: only for the shellhook message
        // dispatched to the taskband window. Pure logging; no return/argument
        // change and no call-path change.
        if (message->message == 0xC028) {
            const unsigned long long lp =
                static_cast<unsigned long long>(message->lParam);
            const HWND notepad = FindWindowW(L"Notepad", nullptr);
            Wrp81SetNotepadHwnd(
                static_cast<unsigned long long>(
                    reinterpret_cast<ULONG_PTR>(notepad)));
            char notify[320] = {0};
            const int n = Wrp81FormatShellHookNotifyLine(
                static_cast<unsigned long long>(
                    reinterpret_cast<ULONG_PTR>(message->hwnd)),
                static_cast<unsigned int>(message->message),
                static_cast<unsigned long long>(message->wParam), lp,
                notify, static_cast<unsigned int>(sizeof(notify)));
            if (n > 0) {
                char annotated[384] = {0};
                std::snprintf(annotated, sizeof(annotated),
                    "%s notepadMatch=%d notepadHwnd=0x%016llX\r\n",
                    notify, Wrp81IsNotepadHwnd(lp) ? 1 : 0,
                    static_cast<unsigned long long>(
                        reinterpret_cast<ULONG_PTR>(notepad)));
                Wrp81LogMessage(annotated);
            }
        }
    }
    if (g_realDispatchMessageW != nullptr) {
        result = g_realDispatchMessageW(message);
    }
    if (clockPaint) {
        g_wrp81ClockPaintActive = priorClockPaint;
        if (logPaint) {
            char paintLine[256] = {0};
            std::snprintf(paintLine, sizeof(paintLine),
                "wrp81: clockprobe dispatch-paint leave msg=0x%04X hwnd=%p "
                "result=0x%llX\r\n",
                static_cast<unsigned>(message->message),
                reinterpret_cast<void*>(message->hwnd),
                static_cast<unsigned long long>(result));
            Wrp81LogMessage(paintLine);
        }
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

extern "C" BOOL WINAPI Wrp81ApVisualSlot38ShouldShimStartWidth(
    long hr, int value, int* outWidth) {
    return wrp81::Wrp81ApVisualSlot38ShouldShimStartWidth(
        static_cast<HRESULT>(hr), value, outWidth);
}
