// TDD test for the dcomp.dll!ordinal#1017 shim (Option (a), report section 10x).
//
// The break this test catches: the shim resolving "DCompositionCreateDevice"
// (Windows 10 factory mode 0) instead of "DCompositionCreateDevice2" (mode 1).
// A mode-0 device cannot answer QueryInterface for IDCompositionDevice2, which
// is exactly the E_NOINTERFACE observed at explorer.exe+0x3dd59.
//
// No mocks: the shim is called from the real wrp81.dll with a real IDXGIDevice,
// and the returned object's real QueryInterface is inspected. The expected IIDs
// are hand-derived from the REA read_bytes evidence, not from production code.
#include <windows.h>
#include <objbase.h>

#include <cstdio>
#include <cstring>

namespace {

// Hand-derived from explorer.exe REA Evidence (0x140077150/0x140077160 and
// 0x140077140) and w64devkit dcomp.h.
const GUID kIidXgiDevice = {
    0x54EC77FA, 0x1377, 0x44E6, {0x8C, 0x32, 0x88, 0xFD, 0x5F, 0x44, 0xC8, 0x4C}};
const GUID kIidCompositionDevice = {
    0xC37EA93A, 0xE7AA, 0x450D, {0xB1, 0x6F, 0x97, 0x46, 0xCB, 0x04, 0x07, 0xF3}};
const GUID kIidCompositionDevice2 = {
    0x75F6468D, 0x1B8E, 0x447C, {0x9B, 0xC6, 0x75, 0xFE, 0xA8, 0x0B, 0x5B, 0x25}};

using D3D11CreateDeviceFn = long(WINAPI*)(void*, unsigned int, void*, unsigned int,
    const void*, unsigned int, unsigned int, void**, void**, void**);
using ShimFn = long(WINAPI*)(void*, const void*, void**);

int Fail(const char* what, long hr)
{
    std::printf("FAIL: %s hr=0x%08lX\n", what, static_cast<unsigned long>(hr));
    std::printf("DCOMP_SHIM_EXIT=1\n");
    return 1;
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll", static_cast<long>(GetLastError()));
    }

    // The shim is exported as Wrp81DcompOrdinal1017Shim so the test can call
    // the exact production hook (same function the patched IAT calls).
    FARPROC shimProc = GetProcAddress(hooks, "Wrp81DcompOrdinal1017Shim");
    if (shimProc == nullptr) {
        return Fail("shim export Wrp81DcompOrdinal1017Shim missing",
            static_cast<long>(GetLastError()));
    }
    ShimFn shim = nullptr;
    std::memcpy(&shim, &shimProc, sizeof(shim));
    std::printf("SHIM_EXPORT=%p\n", reinterpret_cast<void*>(shimProc));

    HMODULE d3d11 = LoadLibraryW(L"d3d11.dll");
    if (d3d11 == nullptr) {
        return Fail("load d3d11.dll", static_cast<long>(GetLastError()));
    }
    FARPROC createProc = GetProcAddress(d3d11, "D3D11CreateDevice");
    if (createProc == nullptr) {
        return Fail("D3D11CreateDevice export", static_cast<long>(GetLastError()));
    }
    D3D11CreateDeviceFn create = nullptr;
    std::memcpy(&create, &createProc, sizeof(create));

    // Same intent as explorer's FUN_14003db44: NULL adapter, WARP (5),
    // BGRA support (0x20), D3D_FEATURE_LEVEL_11_0, D3D11_SDK_VERSION (7).
    const unsigned int levels[] = {0xB000U};
    void* d3dDevice = nullptr;
    void* featureLevel = nullptr;
    void* context = nullptr;
    const long d3dHr = create(nullptr, 5, nullptr, 0x20, levels, 1, 7,
        &d3dDevice, &featureLevel, &context);
    std::printf("D3D11_HR=0x%08lX DEVICE=%p\n", static_cast<unsigned long>(d3dHr), d3dDevice);
    if (d3dHr < 0 || d3dDevice == nullptr) {
        return Fail("D3D11CreateDevice", d3dHr);
    }

    IUnknown* d3d = static_cast<IUnknown*>(d3dDevice);
    void* dxgiRaw = nullptr;
    const HRESULT dxgiHr = d3d->QueryInterface(kIidXgiDevice, &dxgiRaw);
    std::printf("QI_IDXGIDEVICE_HR=0x%08lX PTR=%p\n",
        static_cast<unsigned long>(dxgiHr), dxgiRaw);
    if (FAILED(dxgiHr) || dxgiRaw == nullptr) {
        return Fail("QueryInterface IDXGIDevice", static_cast<long>(dxgiHr));
    }
    IUnknown* dxgi = static_cast<IUnknown*>(dxgiRaw);

    // The identical 3-argument call explorer makes through ordinal #1017.
    void* out = nullptr;
    const long shimHr = shim(dxgiRaw, &kIidCompositionDevice, &out);
    std::printf("SHIM_HR=0x%08lX OUT=%p\n", static_cast<unsigned long>(shimHr), out);
    if (shimHr < 0 || out == nullptr) {
        return Fail("shim forward", shimHr);
    }
    IUnknown* device = static_cast<IUnknown*>(out);

    void* q1 = nullptr;
    const HRESULT h1 = device->QueryInterface(kIidCompositionDevice, &q1);
    std::printf("QI_IDCOMPOSITIONDEVICE_HR=0x%08lX PTR=%p\n",
        static_cast<unsigned long>(h1), q1);
    if (FAILED(h1) || q1 == nullptr) {
        return Fail("device QI IDCompositionDevice", static_cast<long>(h1));
    }

    // This is the behavior that distinguishes mode 0 from mode 1.
    void* q2 = nullptr;
    const HRESULT h2 = device->QueryInterface(kIidCompositionDevice2, &q2);
    std::printf("QI_IDCOMPOSITIONDEVICE2_HR=0x%08lX PTR=%p\n",
        static_cast<unsigned long>(h2), q2);
    if (FAILED(h2) || q2 == nullptr) {
        return Fail("device QI IDCompositionDevice2 (mode-1 device required)",
            static_cast<long>(h2));
    }

    if (q2 != nullptr) {
        static_cast<IUnknown*>(q2)->Release();
    }
    if (q1 != nullptr) {
        static_cast<IUnknown*>(q1)->Release();
    }
    device->Release();
    dxgi->Release();
    d3d->Release();
    if (context != nullptr) {
        static_cast<IUnknown*>(context)->Release();
    }
    FreeLibrary(d3d11);
    FreeLibrary(hooks);

    std::printf("DCOMP_SHIM_EXIT=0\n");
    return 0;
}
