#pragma once

#include <windows.h>
#include <objbase.h>
#include <atomic>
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

// Forwards Win8.1 IPinnedList2 slot 6 (GetPinnableInfo) to the Win10 22H2
// IPinnedList3 slot 4 equivalent, preserving the six-argument ABI. Exported so
// the vtable translation can be unit-tested without an explorer host process.
extern "C" HRESULT WINAPI Wrp81ForwardPinnedList2Slot6(
    void* inner, void* dataObject, ULONG flags,
    void** shellItem2, void** shellItem, wchar_t** name,
    int* isPinned) noexcept;

void Wrp81SetModuleHandle(HMODULE module) noexcept;
void Wrp81FormatGuid(REFGUID guid, wchar_t (&out)[40]) noexcept;
void Wrp81LogMessage(const char* message) noexcept;
void Wrp81FlushLog() noexcept;
void Wrp81ShutdownLog() noexcept;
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

// Phase-2 clock-state probe. Read-only and message-free: it returns unless the
// window is a TrayClockWClass window, then reads only bytes inside the
// 0x170-byte object explorer stores in the window's extra bytes, and only after
// VirtualQuery confirms the page is committed, guard-free, readable and large
// enough. It never writes to the object and never sends a window message, so a
// dump cannot change what the clock would otherwise paint.
extern "C" void WINAPI Wrp81LogClockState(const char* site, void* hwnd,
    unsigned int message) noexcept;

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
// Clock paint-path instrumentation (log-only): true while the current thread is
// dispatching WM_PAINT/WM_ERASEBKGND/WM_NCPAINT to a TrayClockWClass window.
// The GDI/theme hooks consult it so they log only the clock's paint window and
// never change an argument or return value.
extern "C" bool WINAPI Wrp81ClockPaintActive() noexcept;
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

// ---- Alpha 4: classic namespace shim, action markers, crash telemetry ----
// The namespace shim is driven by a small table keyed on the target CLSID
// rather than the host namespace prefix. It rewrites known broken legacy
// namespace paths to a directly launchable explorer.exe/control.exe command.
extern "C" BOOL WINAPI Wrp81RewriteLegacyNamespaceShim(
    const wchar_t* path, wchar_t* executableOut, DWORD executableChars,
    wchar_t* parametersOut, DWORD parametersChars) noexcept;

// Interaction breadcrumbs stored allocation-free for the crash handler.
// Only the three Alpha 4 markers are accepted: toolbar_click,
// overflow_customize, aero_peek. Unknown values are ignored.
extern "C" BOOL WINAPI Wrp81IsKnownActionMarker(const char* marker) noexcept;
extern "C" void WINAPI Wrp81SetActionMarker(const char* marker) noexcept;
extern "C" const char* WINAPI Wrp81GetActionMarker() noexcept;

// Pure crash telemetry helpers used by the allocation-free VEH/UEF path.
extern "C" const char* WINAPI Wrp81CrashExceptionKind(unsigned long code) noexcept;
extern "C" size_t WINAPI Wrp81FormatCrashTelemetry(
    unsigned long code, unsigned long long exceptionAddress,
    const char* moduleName, unsigned long long moduleOffset,
    const char* lastAction, unsigned long pid, unsigned long tid,
    char* out, size_t outSize) noexcept;

// Pre-open the log handle at DLL attach and write minimal, allocation-free
// records from VEH/UEF handlers; each record is flushed immediately.
void Wrp81InitializeCrashTelemetry() noexcept;
void Wrp81ShutdownCrashTelemetry() noexcept;
void Wrp81WriteCrashTelemetry(const EXCEPTION_POINTERS* info) noexcept;

extern "C" BOOL WINAPI Hooked_ShellExecuteExW(SHELLEXECUTEINFOW* info) noexcept;
extern "C" HINSTANCE WINAPI Hooked_ShellExecuteW(HWND window,
    const wchar_t* operation, const wchar_t* file,
    const wchar_t* parameters, const wchar_t* directory,
    INT showCommand) noexcept;
extern "C" HRESULT WINAPI Hooked_SHParseDisplayName(const wchar_t* name,
    void* bindContext, void** pidl, unsigned long sfgaoIn,
    unsigned long* sfgaoOut) noexcept;
extern "C" HRESULT WINAPI Hooked_SHCreateItemFromParsingName(
    const wchar_t* path, void* bindContext, const GUID* riid,
    void** ppv) noexcept;
void Wrp81SetRealShellExecuteExW(void* real) noexcept;
void Wrp81SetRealShellExecuteW(void* real) noexcept;
void Wrp81SetRealSHParseDisplayName(void* real) noexcept;
void Wrp81SetRealSHCreateItemFromParsingName(void* real) noexcept;

extern "C" BOOL Wrp81SelfTest();
