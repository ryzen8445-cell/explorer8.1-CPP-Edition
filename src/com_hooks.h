#pragma once

#include <windows.h>
#include <objbase.h>
#include <atomic>
#include <cstddef>
#include <type_traits>

// w64devkit's objbase.h provides IClassFactory : public IUnknown with virtual
// STDMETHODCALLTYPE methods when compiling C++ without CINTERFACE. Deriving
// directly gives the exact Windows x64 COM vtable; no ATL/WRL and no hand-built
// vtable are needed.
class Wrp81ClassFactory final : public IClassFactory {
public:
    explicit Wrp81ClassFactory(REFCLSID clsid) noexcept;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override;
    ULONG STDMETHODCALLTYPE AddRef() noexcept override;
    ULONG STDMETHODCALLTYPE Release() noexcept override;
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID riid, void** ppv) noexcept override;
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) noexcept override;

private:
    CLSID clsid_;
    ULONG refs_;
};

static_assert(std::is_base_of_v<IUnknown, Wrp81ClassFactory>,
    "Wrp81ClassFactory must inherit the SDK IUnknown vtable");

// Windows 8.1 explorer requests the Start-menu cache under this CLSID/IID.
// Windows 10 appresolver.dll implements the same 13-slot interface under a
// newer IID; Wrp81StartMenuCacheProxy bridges the two without changing the
// vtable order. The 4 pointer-sized parameters preserve all x64 argument
// registers when forwarding to methods whose exact signatures are private.
extern const CLSID CLSID_StartMenuCache81;
extern const GUID IID_Wrp81StartMenuCache81;
extern const GUID IID_Wrp81StartMenuCache10;

class IWrp81StartMenuCache : public IUnknown {
public:
    virtual HRESULT STDMETHODCALLTYPE Method03(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method04(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method05(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method06(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method07(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method08(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method09(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method10(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method11(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method12(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
};

static_assert(std::is_base_of_v<IUnknown, IWrp81StartMenuCache>,
    "IWrp81StartMenuCache must inherit the SDK IUnknown vtable");

class Wrp81StartMenuCacheProxy final : public IWrp81StartMenuCache {
public:
    explicit Wrp81StartMenuCacheProxy(IWrp81StartMenuCache* real) noexcept;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override;
    ULONG STDMETHODCALLTYPE AddRef() noexcept override;
    ULONG STDMETHODCALLTYPE Release() noexcept override;
    HRESULT STDMETHODCALLTYPE Method03(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method04(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method05(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method06(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method07(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method08(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method09(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method10(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method11(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method12(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;

private:
    IWrp81StartMenuCache* real_;
    std::atomic<ULONG> refs_;
};

extern "C" HRESULT Wrp81TryCreateStartMenuCacheProxy(REFCLSID clsid,
    LPUNKNOWN outer, DWORD context, REFIID iid, LPVOID* ppv) noexcept;

// Windows 8.1 explorer creates the Setting Sync Task under CLSID/IID below.
// The CLSID is registered as LocalServer32 only; on this Windows 10 host the
// implementing object supports ISettingSyncTask under a new IID. The Win8.1
// caller and the Win10 object both use vtable offsets +0x18/+0x20/+0x28/+0x38
// (slots 3, 4, 5, 7), so a 10-slot proxy preserves the observed layout.
extern const CLSID CLSID_SettingSyncTask81;
extern const GUID IID_Wrp81SettingSyncTask81;
extern const GUID IID_Wrp81SettingSyncTask10;

class IWrp81SettingSyncTask : public IUnknown {
public:
    virtual HRESULT STDMETHODCALLTYPE Method03(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method04(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method05(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method06(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method07(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method08(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method09(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) = 0;
};

static_assert(std::is_base_of_v<IUnknown, IWrp81SettingSyncTask>,
    "IWrp81SettingSyncTask must inherit the SDK IUnknown vtable");

class Wrp81SettingSyncTaskProxy final : public IWrp81SettingSyncTask {
public:
    explicit Wrp81SettingSyncTaskProxy(IWrp81SettingSyncTask* real) noexcept;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override;
    ULONG STDMETHODCALLTYPE AddRef() noexcept override;
    ULONG STDMETHODCALLTYPE Release() noexcept override;
    HRESULT STDMETHODCALLTYPE Method03(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method04(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method05(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method06(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method07(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method08(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;
    HRESULT STDMETHODCALLTYPE Method09(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) noexcept override;

private:
    IWrp81SettingSyncTask* real_;
    std::atomic<ULONG> refs_;
};

extern "C" HRESULT Wrp81TryCreateTaskbarProxy(REFCLSID clsid,
    LPUNKNOWN outer, DWORD context, REFIID iid, LPVOID* ppv) noexcept;

// Windows 8.1 explorer creates CLSID_ExplorerLauncher with the old IID below.
// Windows 10 explorerframe.dll still registers the CLSID but renames the
// interface to IExplorerLauncher under a replacement IID. The Win8.1 call site
// (explorer+0xa82c5) uses vtable offset +0x18; the 8 pointer-sized parameters
// preserve every x64 argument register without assuming a private signature.
extern const CLSID CLSID_ExplorerLauncher81;
extern const GUID IID_Wrp81ExplorerLauncher81;
extern const GUID IID_Wrp81ExplorerLauncher10;

class IWrp81ExplorerLauncher : public IUnknown {
public:
    virtual HRESULT STDMETHODCALLTYPE Method03(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method04(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method05(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method06(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method07(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method08(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method09(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method10(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method11(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
    virtual HRESULT STDMETHODCALLTYPE Method12(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) = 0;
};

static_assert(std::is_base_of_v<IUnknown, IWrp81ExplorerLauncher>,
    "IWrp81ExplorerLauncher must inherit the SDK IUnknown vtable");

class Wrp81ExplorerLauncherProxy final : public IWrp81ExplorerLauncher {
public:
    Wrp81ExplorerLauncherProxy() noexcept;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) noexcept override;
    ULONG STDMETHODCALLTYPE AddRef() noexcept override;
    ULONG STDMETHODCALLTYPE Release() noexcept override;
    HRESULT STDMETHODCALLTYPE Method03(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method04(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method05(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method06(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method07(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method08(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method09(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method10(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method11(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;
    HRESULT STDMETHODCALLTYPE Method12(ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, ULONG_PTR a6, ULONG_PTR a7, ULONG_PTR a8) noexcept override;

private:
    std::atomic<ULONG> refs_;
};

extern "C" HRESULT Wrp81TryCreateExplorerLauncherProxy(REFCLSID clsid,
    LPUNKNOWN outer, DWORD context, REFIID iid, LPVOID* ppv) noexcept;

void Wrp81SetModuleHandle(HMODULE module) noexcept;
void Wrp81FormatGuid(REFGUID guid, wchar_t (&out)[40]) noexcept;
void Wrp81LogMessage(const char* message) noexcept;
void Wrp81FlushLog() noexcept;
void Wrp81LogComFailure(REFCLSID clsid, REFIID iid, HRESULT hr, const wchar_t* context) noexcept;

// Diagnostic-only pcshell filter: pure helpers selecting and rendering extra
// CoCreateInstance logging. They never mutate an HRESULT, argument or object.
extern "C" BOOL WINAPI Wrp81IsPcshellDiagnosticTarget(
    const GUID* clsid, const GUID* iid) noexcept;
extern "C" size_t WINAPI Wrp81FormatPcshellCoCreateDiagnostic(
    const GUID* clsid, const GUID* iid, HRESULT hr,
    const char* context, char* out, size_t outSize) noexcept;

HRESULT STDMETHODCALLTYPE Hooked_CoCreateInstance(
    REFCLSID rclsid, LPUNKNOWN outer, DWORD context, REFIID riid, LPVOID* ppv) noexcept;

// WinRT and shell activation hooks. Both only log and forward; they never
// synthesize an activation. Signatures use Win32 types only so no header
// outside the locked windows.h/objbase.h/shlwapi.h set is required.
HRESULT STDMETHODCALLTYPE Hooked_RoGetActivationFactory(
    void* activatableClassId, REFIID iid, void** factory) noexcept;

// Diagnostic log-and-forward hook: records the RoGetAgileReference HRESULT
// used by explorer's APVisual store helper (FUN_140010adc -> FUN_14003e020).
HRESULT STDMETHODCALLTYPE Hooked_RoGetAgileReference(
    int options, REFIID iid, IUnknown* object, void** agileReference) noexcept;

HRESULT STDMETHODCALLTYPE Hooked_SHCoCreateInstance(
    const wchar_t* classText, const CLSID* clsid, IUnknown* outer,
    REFIID iid, void** ppv) noexcept;

void Wrp81SetRealRoGetActivationFactory(void* real) noexcept;
void Wrp81SetRealRoGetAgileReference(void* real) noexcept;
void Wrp81SetRealSHCoCreateInstance(void* real) noexcept;

// Diagnostic log-and-forward hooks for the Win8.1 shell-creation guards.
// They never change an argument or a return value; they only record which
// guard APIs explorer.exe actually calls on the primary startup path.
extern "C" HWND WINAPI Hooked_GetShellWindow() noexcept;
extern "C" HWND WINAPI Hooked_FindWindowW(
    const wchar_t* className, const wchar_t* windowName) noexcept;
extern "C" HWND WINAPI Hooked_FindWindowExW(HWND parent, HWND childAfter,
    const wchar_t* className, const wchar_t* windowName) noexcept;
extern "C" BOOL WINAPI Hooked_ShowWindow(HWND window, int command) noexcept;
extern "C" HWND WINAPI Hooked_CreateWindowExW(DWORD exStyle,
    const wchar_t* className, const wchar_t* windowName, DWORD style,
    int x, int y, int width, int height, HWND parent, HMENU menu,
    HINSTANCE instance, void* param) noexcept;
extern "C" HANDLE WINAPI Hooked_OpenEventW(DWORD access, BOOL inherit,
    const wchar_t* name) noexcept;
extern "C" UINT WINAPI Hooked_RegisterWindowMessageW(
    const wchar_t* messageName) noexcept;
extern "C" ATOM WINAPI Hooked_RegisterClassExW(
    const WNDCLASSEXW* windowClass) noexcept;
extern "C" ATOM WINAPI Hooked_RegisterClassW(
    const WNDCLASSW* windowClass) noexcept;
extern "C" LRESULT WINAPI Hooked_DefWindowProcW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam) noexcept;
extern "C" LONG_PTR WINAPI Hooked_SetWindowLongPtrW(HWND window, int index,
    LONG_PTR value) noexcept;
extern "C" HWND WINAPI Hooked_CreateWindowInBand(DWORD exStyle,
    const wchar_t* className, const wchar_t* windowName, DWORD style,
    int x, int y, int width, int height, HWND parent, HMENU menu,
    HINSTANCE instance, void* param, DWORD band) noexcept;
extern "C" HWND WINAPI Wrp81CreateWindowInBandFallback(HWND originalHwnd,
    DWORD originalError, DWORD exStyle, const wchar_t* className,
    const wchar_t* windowName, DWORD style, int x, int y, int width,
    int height, HWND parent, HMENU menu, HINSTANCE instance, void* param,
    DWORD band) noexcept;
extern "C" BOOL WINAPI Hooked_DestroyWindow(HWND window) noexcept;
extern "C" BOOL WINAPI Hooked_PostMessageW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam) noexcept;
extern "C" LRESULT WINAPI Hooked_SendMessageW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam) noexcept;
extern "C" LRESULT WINAPI Hooked_SendMessageTimeoutW(HWND window, UINT message,
    WPARAM wParam, LPARAM lParam, UINT flags, UINT timeout,
    PDWORD_PTR result) noexcept;
extern "C" LRESULT WINAPI Hooked_CallWindowProcW(WNDPROC previous, HWND window,
    UINT message, WPARAM wParam, LPARAM lParam) noexcept;
extern "C" LRESULT WINAPI Hooked_DispatchMessageW(const MSG* message) noexcept;
extern "C" void Wrp81CleanupHook(void* object) noexcept;
extern "C" void Wrp81VtableEntryHook(void* object, void* hwnd,
    unsigned int message, unsigned long long wParam,
    unsigned long long lParam, unsigned long long caller) noexcept;
extern "C" void Wrp81SetRealNtUserDestroyWindow(void* real) noexcept;
extern "C" BOOL WINAPI Hooked_NtUserDestroyWindow(HWND hwnd) noexcept;
extern "C" BOOL Wrp81EnsureRaiseFailFastDiagnostic() noexcept;
extern "C" void Wrp81SetRealNtUserMessageCall(void* real) noexcept;
extern "C" LONG_PTR WINAPI Hooked_NtUserMessageCall(HWND hwnd, UINT message,
    WPARAM wParam, LPARAM lParam, ULONG_PTR resultInfo, DWORD threadId,
    UINT callType) noexcept;
extern "C" void Wrp81SetRealThreadApis(void* createThread, void* postQuitMessage,
    void* exitThread) noexcept;
extern "C" HANDLE WINAPI Hooked_CreateThread(LPSECURITY_ATTRIBUTES attributes,
    SIZE_T stackSize, LPTHREAD_START_ROUTINE start, void* parameter,
    DWORD flags, DWORD* threadId) noexcept;
extern "C" void WINAPI Hooked_PostQuitMessage(int exitCode) noexcept;
extern "C" void WINAPI Hooked_ExitThread(DWORD exitCode) noexcept;
extern "C" void Wrp81DestroyMessageHook(void* object, unsigned int message,
    unsigned long long third, unsigned long long fourth,
    unsigned long long fifth, unsigned long long sixth) noexcept;
extern "C" int WINAPI Hooked_LoadStringW(HINSTANCE instance, UINT id,
    LPWSTR buffer, int maxChars) noexcept;
void Wrp81SetRealLoadStringW(void* real) noexcept;
extern "C" void Wrp81SetRealCreateWindowInBand(void* real) noexcept;

// Thread-scoped diagnostic tag for window calls made inside the log-only
// AppFrame boundary hooks. These functions only maintain a counter; they never
// change a COM/HRESULT/window call result.
extern "C" void Wrp81AppFrameScopeEnter() noexcept;
extern "C" void Wrp81AppFrameScopeLeave() noexcept;
extern "C" BOOL Wrp81AppFrameScopeActive() noexcept;

// Read-only snapshot consumed by the ApplicationFrame CreateWindowInBandEx log
// formatter. The fixed offsets keep the test contract and DLL ABI identical.
struct Wrp81ApplicationFrameIatSnapshot {
    ULONG tid;
    int scope;
    const wchar_t* className;
    const wchar_t* windowName;
    DWORD band;
    DWORD style;
    DWORD exStyle;
    int x;
    int y;
    int width;
    int height;
    HWND hwnd;
    HWND parent;
    HMENU menu;
    HINSTANCE instance;
    void* param;
    DWORD err;
    ULONG_PTR slotRva;
};

static_assert(sizeof(ULONG_PTR) == 8,
    "ApplicationFrame IAT snapshot is x64-only");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, tid) == 0, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, scope) == 4, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, className) == 8, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, windowName) == 16, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, band) == 24, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, style) == 28, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, exStyle) == 32, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, x) == 36, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, y) == 40, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, width) == 44, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, height) == 48, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, hwnd) == 56, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, parent) == 64, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, menu) == 72, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, instance) == 80, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, param) == 88, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, err) == 96, "layout");
static_assert(offsetof(Wrp81ApplicationFrameIatSnapshot, slotRva) == 104, "layout");

extern "C" size_t WINAPI Wrp81FormatApplicationFrameIatDiagnostic(
    const Wrp81ApplicationFrameIatSnapshot* snapshot, wchar_t* out,
    size_t outChars) noexcept;
extern "C" HWND WINAPI Hooked_CreateWindowInBandEx(DWORD exStyle,
    const wchar_t* className, const wchar_t* windowName, DWORD style,
    int x, int y, int width, int height, HWND parent, HMENU menu,
    HINSTANCE instance, void* param, DWORD band) noexcept;
void Wrp81SetRealApplicationFrameCreateWindowInBandEx(void* real) noexcept;

// Read-only snapshot consumed by the TrackPopupMenu IAT hook log formatter.
// api is 0 for TrackPopupMenuEx and 1 for TrackPopupMenu. Fixed offsets keep
// the test contract and DLL ABI identical.
struct Wrp81TrackPopupMenuSnapshot {
    int api;
    HWND hwnd;
    HMENU hmenu;
    int itemCount;
    DWORD flags;
    int x;
    int y;
    BOOL ret;
    DWORD err;
};

static_assert(sizeof(ULONG_PTR) == 8,
    "TrackPopupMenu IAT snapshot is x64-only");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, api) == 0, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, hwnd) == 8, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, hmenu) == 16, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, itemCount) == 24, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, flags) == 28, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, x) == 32, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, y) == 36, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, ret) == 40, "layout");
static_assert(offsetof(Wrp81TrackPopupMenuSnapshot, err) == 44, "layout");

extern "C" size_t WINAPI Wrp81FormatTrackPopupMenuDiagnostic(
    const Wrp81TrackPopupMenuSnapshot* snapshot, wchar_t* out,
    size_t outChars) noexcept;
extern "C" BOOL WINAPI Hooked_TrackPopupMenuEx(HMENU hmenu, UINT flags,
    int x, int y, HWND hwnd, LPTPMPARAMS params) noexcept;
extern "C" BOOL WINAPI Hooked_TrackPopupMenu(HMENU hmenu, UINT flags,
    int x, int y, int reserved, HWND hwnd, const RECT* rect) noexcept;
void Wrp81SetRealTrackPopupMenuApis(void* realEx, void* realPlain) noexcept;

// Diagnostic log-and-forward UxTheme hooks. HTHEME is an opaque handle and
// THEMESIZE is an int, so no header outside the locked windows.h/objbase.h/
// shlwapi.h set is required. They never change an argument or return value.
extern "C" HANDLE WINAPI Hooked_OpenThemeData(HWND window,
    const wchar_t* classList) noexcept;
extern "C" HRESULT WINAPI Hooked_GetThemePartSize(HANDLE theme, HDC hdc,
    int part, int state, RECT* rect, int sizeType, SIZE* size) noexcept;
extern "C" BOOL WINAPI Hooked_IsThemePartDefined(HANDLE theme, int part,
    int state) noexcept;

// MARGINS-compatible layout (four ints). The locked header set does not
// expose MARGINS, so the out-parameter is described here.
struct Wrp81ThemeMargins {
    int cxLeftWidth;
    int cxRightWidth;
    int cyTopHeight;
    int cyBottomHeight;
};

extern "C" HRESULT WINAPI Hooked_GetThemeFilename(HANDLE theme, int part,
    int state, int prop, wchar_t* file, int maxChars) noexcept;
extern "C" HRESULT WINAPI Hooked_GetThemeInt(HANDLE theme, int part, int state,
    int prop, int* value) noexcept;
extern "C" HRESULT WINAPI Hooked_GetThemeMargins(HANDLE theme, HDC hdc,
    int part, int state, int prop, RECT* rect,
    Wrp81ThemeMargins* margins) noexcept;
extern "C" HRESULT WINAPI Hooked_GetThemePropertyOrigin(HANDLE theme, int part,
    int state, int prop, int* origin) noexcept;

void Wrp81SetRealThemeProbeApis(void* openThemeData, void* getThemePartSize,
    void* isThemePartDefined, void* getThemeFilename, void* getThemeInt,
    void* getThemeMargins, void* getThemePropertyOrigin) noexcept;

// True when every real pointer the part13 side query needs is available, so
// the installer can publish the "diagnostic ready" state bit.
bool Wrp81ThemeDiagReady() noexcept;

// In-process .msstyles signature-verification bypass. The Windows 10 theme
// DLLs delay-import CRYPTSP.dll!CryptVerifySignatureW; the hook accepts that
// check without touching the style bytes. State is 0 before install and 1
// after a successful patch; the reset seam exists for the TDD contract.
extern "C" LONG WINAPI Wrp81GetThemeSignatureBypassState() noexcept;
extern "C" void WINAPI Wrp81ResetThemeSignatureBypassState() noexcept;
extern "C" BOOL WINAPI Wrp81InstallThemeSignatureBypass(
    HMODULE module) noexcept;
extern "C" BOOL WINAPI Wrp81EnableThemeSignatureBypass() noexcept;
bool Wrp81EnsureThemeSignatureBypass() noexcept;

// Read-only snapshot consumed by the FrameWrapper::SetWindowBand log formatter.
// Fixed offsets keep the test contract and DLL ABI identical.
struct Wrp81FrameWrapperSetWindowBandSnapshot {
    ULONG_PTR thisPtr;
    ULONG_PTR vtable;
    ULONG_PTR slotRva;
    ULONG_PTR targetFn;
    ULONG_PTR targetRva;
    DWORD band;
    ULONG_PTR hwnd;
    LONG hr;
    DWORD err;
    DWORD tid;
};

static_assert(sizeof(ULONG_PTR) == 8,
    "FrameWrapper SetWindowBand snapshot is x64-only");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, thisPtr) == 0,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, vtable) == 8,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, slotRva) == 16,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, targetFn) == 24,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, targetRva) == 32,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, band) == 40,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, hwnd) == 48,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, hr) == 56,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, err) == 60,
    "layout");
static_assert(offsetof(Wrp81FrameWrapperSetWindowBandSnapshot, tid) == 64,
    "layout");

extern "C" size_t WINAPI Wrp81FormatFrameWrapperSetWindowBandDiagnostic(
    const Wrp81FrameWrapperSetWindowBandSnapshot* snapshot, wchar_t* out,
    size_t outChars) noexcept;
extern "C" LONG WINAPI Hooked_FrameWrapperSetWindowBand(
    ULONG_PTR thisPtr, DWORD band, ULONG_PTR arg3, ULONG_PTR arg4) noexcept;
void Wrp81SetRealFrameWrapperSetWindowBand(void* real,
    ULONG_PTR targetRva, ULONG_PTR slotRva) noexcept;

extern "C" void WINAPI Wrp81RecordClassAtom(ATOM atom,
    const wchar_t* name) noexcept;
extern "C" BOOL WINAPI Wrp81ResolveClassAtom(ATOM atom, wchar_t* out,
    DWORD outChars) noexcept;
void Wrp81SetRealShellGuardApis(void* getShellWindow, void* findWindowW,
    void* findWindowExW, void* showWindow, void* createWindowExW,
    void* openEventW, void* registerWindowMessageW, void* registerClassExW,
    void* registerClassW, void* defWindowProcW, void* setWindowLongPtrW,
    void* createWindowInBand, void* destroyWindow, void* postMessageW,
    void* sendMessageW, void* sendMessageTimeoutW, void* callWindowProcW,
    void* dispatchMessageW) noexcept;

extern "C" BOOL Wrp81SelfTest();
