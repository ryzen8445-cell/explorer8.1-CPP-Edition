#pragma once

#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <new>
#include <type_traits>

// Minimal COM stub for the Windows 8.1-only APVisual class.
//
// REA (Ghidra) analysis of explorer.exe 6.3.9600.17415 FUN_14003db44 proved:
//   CLSID {61625667-893E-4707-B925-A82B528C00B8} (APVisual, twinui.dll on 8.1)
//   IID   {22B3E85F-7280-49EE-BE04-99394C5DF367}
//   CoCreateInstance at 0x14003dcf7 (IAT 0x1401871b0), CLSCTX_INPROC_SERVER.
//   Returned interface pointer is used at vtable +0x18 (idx 3) and +0x28 (idx 5),
//   and released via the safe-release helper at +0x10 (idx 2).
//   A second call path, FUN_140013ce4, calls vtable +0x38 (idx 7) as
//   (this, bool, uint, int* out) and requires S_OK plus a written output.
//
// Windows 10 twinui.dll no longer implements that class: its DllGetClassObject
// returns CLASS_E_CLASSNOTAVAILABLE (0x80040111) for this CLSID. The store
// helper in explorer also calls RoGetAgileReference on the returned object, so
// QueryInterface must answer IID_IAgileObject in-process to avoid registry
// marshaling of the unregistered private IID.
//
// The interface is undocumented; only the slots listed above were observed.
// Deriving from IUnknown and declaring exactly three further virtual methods
// reproduces those slots in SDK order without inventing or reordering any.
namespace wrp81 {

inline constexpr CLSID CLSID_Wrp81ApVisual = {
    0x61625667, 0x893E, 0x4707, {0xB9, 0x25, 0xA8, 0x2B, 0x52, 0x8C, 0x00, 0xB8}};
inline constexpr IID IID_Wrp81ApVisual = {
    0x22B3E85F, 0x7280, 0x49EE, {0xBE, 0x04, 0x99, 0x39, 0x4C, 0x5D, 0xF3, 0x67}};

// Well-known GUID values, declared locally so the DLL needs no uuid/ole32
// import to compare them. Values are from w64devkit's objbase.h / objidl.h.
inline constexpr IID IID_Wrp81Unknown = {
    0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
inline constexpr IID IID_Wrp81AgileObject = {
    0x94EA2B94, 0xE9CC, 0x49E0, {0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90}};

class IWrp81ApVisual : public IUnknown {
public:
    // +0x18 (slot 3): observed call (this, 0x0d, IUnknown*, IDCompositionVisual*).
    virtual HRESULT STDMETHODCALLTYPE Method03(UINT code, IUnknown* value, void* visual) = 0;
    // +0x20 (slot 4): dummy slot, never called in FUN_14003db44.
    virtual HRESULT STDMETHODCALLTYPE Method04() = 0;
    // +0x28 (slot 5): observed call (this, &struct); no outputs read afterwards.
    virtual HRESULT STDMETHODCALLTYPE Method05(void* data) = 0;
    // +0x30 (slot 6): dummy slot required to keep slot 7 at its observed offset.
    virtual HRESULT STDMETHODCALLTYPE Method06(ULONG_PTR a1, ULONG_PTR a2,
        ULONG_PTR a3) = 0;
    // +0x38 (slot 7): observed call is (this, bool, uint, int* out), so there
    // are exactly three pointer-sized arguments after `this`.
    virtual HRESULT STDMETHODCALLTYPE Method07(ULONG_PTR a1, ULONG_PTR a2,
        ULONG_PTR a3) = 0;
};

static_assert(std::is_base_of_v<IUnknown, IWrp81ApVisual>,
    "IWrp81ApVisual must inherit the SDK IUnknown vtable");

struct ApVisualVtableLayout {
    HRESULT (STDMETHODCALLTYPE* QueryInterface)(IWrp81ApVisual*, REFIID, void**);
    ULONG (STDMETHODCALLTYPE* AddRef)(IWrp81ApVisual*);
    ULONG (STDMETHODCALLTYPE* Release)(IWrp81ApVisual*);
    HRESULT (STDMETHODCALLTYPE* Method03)(IWrp81ApVisual*, UINT, IUnknown*, void*);
    HRESULT (STDMETHODCALLTYPE* Method04)(IWrp81ApVisual*);
    HRESULT (STDMETHODCALLTYPE* Method05)(IWrp81ApVisual*, void*);
    HRESULT (STDMETHODCALLTYPE* Method06)(IWrp81ApVisual*, ULONG_PTR,
        ULONG_PTR, ULONG_PTR);
    HRESULT (STDMETHODCALLTYPE* Method07)(IWrp81ApVisual*, ULONG_PTR,
        ULONG_PTR, ULONG_PTR);
};

static_assert(offsetof(ApVisualVtableLayout, QueryInterface) == 0x00,
    "APVisual QueryInterface must be vtable slot 0");
static_assert(offsetof(ApVisualVtableLayout, AddRef) == 0x08,
    "APVisual AddRef must be vtable slot 1");
static_assert(offsetof(ApVisualVtableLayout, Release) == 0x10,
    "APVisual Release must be vtable slot 2");
static_assert(offsetof(ApVisualVtableLayout, Method03) == 0x18,
    "APVisual Method03 must be vtable slot 3 at +0x18");
static_assert(offsetof(ApVisualVtableLayout, Method04) == 0x20,
    "APVisual Method04 must be vtable slot 4 at +0x20");
static_assert(offsetof(ApVisualVtableLayout, Method05) == 0x28,
    "APVisual Method05 must be vtable slot 5 at +0x28");
static_assert(offsetof(ApVisualVtableLayout, Method06) == 0x30,
    "APVisual Method06 must be vtable slot 6 at +0x30");
static_assert(offsetof(ApVisualVtableLayout, Method07) == 0x38,
    "APVisual Method07 must be vtable slot 7 at +0x38");

// Logging is injected by the DLL so the stub stays linkable by the unit test.
using ApVisualLogFn = void (*)(const char* message) noexcept;

inline ApVisualLogFn g_apVisualLog = nullptr;

inline void SetApVisualLog(ApVisualLogFn fn) noexcept {
    g_apVisualLog = fn;
}

inline void ApVisualLog(const char* message) noexcept {
    if (g_apVisualLog != nullptr) {
        g_apVisualLog(message);
    }
}

// Start sizing path (FUN_140013ce4 -> vtable slot +0x38) passes an int* out
// and expects a non-zero width. The real 8.1 metric is unavailable on this
// host; when the stub would return S_OK with width 0, synthesize a bounded
// Win8.1 Start-button width (54px) while leaving non-zero widths untouched.
inline BOOL Wrp81ApVisualSlot38ShouldShimStartWidth(
    HRESULT hr, int value, int* outWidth) noexcept {
    if (outWidth != nullptr) {
        *outWidth = value;
    }
    if (SUCCEEDED(hr) && value == 0) {
        if (outWidth != nullptr) {
            *outWidth = 54;
        }
        return TRUE;
    }
    return FALSE;
}

class Wrp81ApVisualStub final : public IWrp81ApVisual {
public:
    Wrp81ApVisualStub() noexcept = default;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override {
        if (ppv == nullptr) {
            return E_POINTER;
        }
        *ppv = nullptr;

        const bool accepted = IsEqualIID(riid, IID_Wrp81Unknown) ||
            IsEqualIID(riid, IID_Wrp81ApVisual) ||
            IsEqualIID(riid, IID_Wrp81AgileObject);

        char line[160] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: apvisual QI IID=%08lX-%04X-%04X-%02X%02X... -> %s\r\n",
            static_cast<unsigned long>(riid.Data1),
            static_cast<unsigned int>(riid.Data2),
            static_cast<unsigned int>(riid.Data3),
            static_cast<unsigned int>(riid.Data4[0]),
            static_cast<unsigned int>(riid.Data4[1]),
            accepted ? "S_OK" : "E_NOINTERFACE");
        ApVisualLog(line);

        if (accepted) {
            *ppv = static_cast<IWrp81ApVisual*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() noexcept override {
        return refs_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() noexcept override {
        const ULONG remaining = refs_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (remaining == 0) {
            ApVisualLog("wrp81: apvisual Release -> delete\r\n");
            delete this;
        }
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE Method03(UINT code, IUnknown* value, void* visual) noexcept override {
        char line[192] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: apvisual +0x18 code=0x%X value=%p visual=%p -> S_OK\r\n",
            static_cast<unsigned>(code), static_cast<void*>(value), visual);
        ApVisualLog(line);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Method04() noexcept override {
        ApVisualLog("wrp81: apvisual +0x20 dummy -> E_NOTIMPL\r\n");
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE Method05(void* data) noexcept override {
        char line[128] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: apvisual +0x28 data=%p -> S_OK\r\n", data);
        ApVisualLog(line);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Method06(ULONG_PTR a1, ULONG_PTR a2,
        ULONG_PTR a3) noexcept override {
        char line[192] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: apvisual +0x30 a1=0x%llX a2=0x%llX a3=0x%llX -> E_NOTIMPL\r\n",
            static_cast<unsigned long long>(a1),
            static_cast<unsigned long long>(a2),
            static_cast<unsigned long long>(a3));
        ApVisualLog(line);
        return E_NOTIMPL;
    }

    HRESULT STDMETHODCALLTYPE Method07(ULONG_PTR a1, ULONG_PTR a2,
        ULONG_PTR a3) noexcept override {
        int writtenWidth = 0;
        int resolvedWidth = 0;
        const BOOL shimmed = Wrp81ApVisualSlot38ShouldShimStartWidth(
            S_OK, writtenWidth, &resolvedWidth);
        if (a3 != 0) {
            *reinterpret_cast<int*>(a3) = resolvedWidth;
        }
        char line[256] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: apvisual +0x38 small=%u a2=0x%llX out=%p cx=%d%s -> S_OK\r\n",
            static_cast<unsigned int>(a1 != 0),
            static_cast<unsigned long long>(a2),
            reinterpret_cast<void*>(a3),
            resolvedWidth,
            shimmed ? " shim=StartWidth54" : "");
        ApVisualLog(line);
        return S_OK;
    }

private:
    std::atomic<ULONG> refs_{1};
};

static_assert(std::is_base_of_v<IWrp81ApVisual, Wrp81ApVisualStub>,
    "Wrp81ApVisualStub must inherit the observed APVisual vtable");

// Factory used by the CoCreateInstance hook and by the unit test.
inline HRESULT Wrp81CreateApVisualStub(REFIID iid, void** out) noexcept {
    if (out == nullptr) {
        return E_POINTER;
    }
    *out = nullptr;

    Wrp81ApVisualStub* stub = new (std::nothrow) Wrp81ApVisualStub();
    if (stub == nullptr) {
        ApVisualLog("wrp81: apvisual alloc failed\r\n");
        return E_OUTOFMEMORY;
    }

    void* queried = nullptr;
    const HRESULT hr = stub->QueryInterface(iid, &queried);
    if (SUCCEEDED(hr) && queried != nullptr) {
        // QueryInterface added one reference; drop the factory's own reference
        // so the caller owns exactly one.
        stub->Release();
        *out = queried;
        ApVisualLog("wrp81: apvisual stub created\r\n");
        return S_OK;
    }
    stub->Release();
    ApVisualLog("wrp81: apvisual unsupported IID\r\n");
    return E_NOINTERFACE;
}

}  // namespace wrp81
