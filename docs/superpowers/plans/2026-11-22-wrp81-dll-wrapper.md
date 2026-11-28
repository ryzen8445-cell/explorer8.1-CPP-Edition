# wrp81.dll DLL Wrapper Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a zero-dependency `wrp81.dll` starter with `.def` forwarders, raw COM ABI wrappers, manual IAT patching, and precise logging of failed 8.1 COM activations.

**Architecture:** `wrp81.def` provides name-based forwarders into the real OS DLLs. `src/dllmain.cpp` owns `DllMain`, the exported `InstallWrp81Hooks()`, and a PE IAT patcher that uses `VirtualProtect`. `src/com_hooks.cpp` implements a real `CoCreateInstance` interceptor that calls the original ole32 export and logs CLSID/IID/HRESULT. No third-party code and no C-style adapter from the old project.

**Tech Stack:** w64devkit `g++` (GCC 16.2.0), GNU Make 4.4.1, C++20, raw Win32 PE/COM APIs.

**Spec:** `docs/DESIGN-wrp81.md`

## Global Constraints

- Strictly `g++` from `C:\Users\Ryzen\Desktop\w64devkit\bin` and GNU `Makefile`.
- Only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` (plus standard C++ headers).
- No MinHook, no external libraries, no MSVC `#pragma comment(linker, ...)`, no `.sln`/`.vcxproj`, no ATL/WRL.
- Explicit `wrp81.def` for all exported forwarders: `ExportName = realdll.ExportName`.
- COM wrappers inherit the SDK `IClassFactory : public IUnknown` interface directly, with `STDMETHODCALLTYPE` methods and `override` on every slot. Never define `CINTERFACE`; w64devkit's `objbase.h` gives virtual SDK interfaces in C++ mode.
- Target: x64 only, Windows 10 host, Windows 8.1 x64 `explorer.exe`.
- No git repository in this workspace: skip commit steps; verification is compile + `objdump` + load test.
- Never edit or read `C:\Users\Ryzen\Desktop\WIN81SHELL`.

## Review Focus

- A DLL that loads but installs nothing: the exported `InstallWrp81Hooks()` must log an explicit installed/failed result and `wrp81.log` must exist after it runs.
- Forwarders that look present but are not real forwarders: `objdump -p wrp81.dll` must show `Forwarder RVA` for every `.def` export.
- COM vtable order drift: `static_assert` that the wrapper's vtable layout matches `IClassFactoryVtbl` method order, and that `QueryInterface(IID_IClassFactory)` returns the interface view.
- Bad GUID formatting in logs: formatter output for a known GUID (`IID_IClassFactory`) must match `{00000001-0000-0000-C000-000000000046}`.
- Ordinal patching that silently changes behavior: the ordinal patch helper must log the ordinal and original pointer, and in the starter re-write the same pointer (no functional redirect).

---

### Task 1: Lock the rules and record the recon

**Files:**
- Create: `AGENTS.md`
- Create: `docs/explorer-imports.md`

**Interfaces:**
- Produces: project rules consumed by every later task; import table summary used to choose forwarders.

- [ ] **Step 1: Write `AGENTS.md`** with the Global Constraints verbatim, plus: never use `loader.c` or the old folder; never claim shell success without a real 8.1 `explorer.exe` run; log paths beside the DLL.
- [ ] **Step 2: Write `docs/explorer-imports.md`** containing the recon table from `docs/DESIGN-wrp81.md` (66 SHELL32, 25 SHLWAPI, 21 SHCORE, 8 UxTheme, 7 dwmapi, 6 OLEAUT32, 3 USER32, plus TWINAPI#9, profapi#104, dcomp#1017) and the verified conclusion that all these ordinals exist in Win10's DLLs and in the local 8.1 DLLs present, dwmapi base=100, and no local DLL imports dwmapi#1/uxtheme#6.
- [ ] **Step 3: Verify** both files exist and contain the exact constraints.

### Task 2: Build entry points and forwarders

**Files:**
- Create: `Makefile`
- Create: `wrp81.def`

**Interfaces:**
- Consumes: rules from `AGENTS.md`.
- Produces: `make` target `all` producing `wrp81.dll`; `wrp81.def` exporting forwarders for SHCORE (`IUnknown_QueryService`, `SHCreateStreamOnFileEx`, `SHGetThreadRef`, `SHOpenRegStream2W`, `IStream_Read`, `IStream_Write`, `IStream_Reset`, `SHCreateMemStream`), UxTheme (`OpenThemeData`, `CloseThemeData`, `DrawThemeBackground`, `GetThemeColor`, `DrawThemeParentBackground`, `IsThemeActive`, `IsAppThemed`, `SetWindowTheme`), dwmapi (`DwmSetWindowAttribute`, `DwmIsCompositionEnabled`, `DwmEnableBlurBehindWindow`), and the local hooks `InstallWrp81Hooks`, `Wrp81SelfTest`.
- Note: `CoCreateInstance` is deliberately NOT forwarded; it is intercepted by IAT patch.

- [ ] **Step 1: Write `Makefile`** with `CXX = C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe`, `CXXFLAGS = -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++`, `LDFLAGS = -shared`, rule `all: wrp81.dll`, rule `wrp81.dll: src/dllmain.cpp src/com_hooks.cpp src/com_hooks.h wrp81.def` invoking `$(CXX) $(CXXFLAGS) $(LDFLAGS) -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def`, and `clean` removing `wrp81.dll`.
- [ ] **Step 2: Write `wrp81.def`** with `LIBRARY wrp81`, an `EXPORTS` section, all forwarders in `Name = realdll.Name` form, and the two local exports without `=`.
- [ ] **Step 3: Verify** `make -n all` prints the exact `g++ ... wrp81.def` command and no other tool.

### Task 3: COM wrapper and failure logger

**Files:**
- Create: `src/com_hooks.h`
- Create: `src/com_hooks.cpp`

**Interfaces:**
- Consumes: `windows.h`, `objbase.h`.
- Produces:
  - `class Wrp81ClassFactory final : public IClassFactory` — construction `explicit Wrp81ClassFactory(REFCLSID clsid) noexcept`, with `override` for `QueryInterface`, `AddRef`, `Release`, `CreateInstance`, `LockServer`.
  - `void Wrp81FormatGuid(REFGUID guid, wchar_t (&out)[40]) noexcept;`
  - `void Wrp81LogComFailure(REFCLSID clsid, REFIID iid, HRESULT hr, const wchar_t* context) noexcept;`
  - `HRESULT STDMETHODCALLTYPE Hooked_CoCreateInstance(REFCLSID rclsid, LPUNKNOWN pUnkOuter, DWORD dwClsContext, REFIID riid, LPVOID* ppv) noexcept;`

- [ ] **Step 1: Write the failing self-check** — add `Wrp81SelfTest()` declaration in `src/com_hooks.h` (implemented in Task 4) that formats `IID_IClassFactory`; its expected string in a comment is `{00000001-0000-0000-C000-000000000046}`.
- [ ] **Step 2: Run `make`** and confirm it fails with undefined reference to `Wrp81SelfTest` (proves the header is wired).
- [ ] **Step 3: Implement `Wrp81FormatGuid`** using `swprintf` only; no ole32 GUID helper.
- [ ] **Step 4: Implement `Wrp81LogComFailure`** — build a line `wrp81: CoCreateInstance CLSID={...} IID={...} hr=0x%08X ctx=%s`, append to `<dll dir>\wrp81.log` via `CreateFileW(FILE_APPEND_DATA)` + `WriteFile`, guarded by a `CRITICAL_SECTION`, and call `OutputDebugStringW` with the same line.
- [ ] **Step 5: Implement `Hooked_CoCreateInstance`** — resolve real `CoCreateInstance` from `ole32.dll` via `GetProcAddress` into a function pointer, call it unchanged, and on `FAILED(hr)` call `Wrp81LogComFailure`. Must return the original HRESULT and must not fabricate an object.
- [ ] **Step 6: Implement `Wrp81ClassFactory`** — `IClassFactoryVtbl` static table with `QueryInterface`, `AddRef`, `Release`, `CreateInstance`, `LockServer` in exact SDK order; `AsClassFactory()` returns a pointer whose first member is that table; `CreateInstance` returns `CLASS_E_CLASSNOTAVAILABLE` and logs the CLSID/IID.
- [ ] **Step 7: Add a `static_assert`** that `Wrp81ClassFactory` derives from `IUnknown`; `override` on all five methods makes the compiler check vtable order. The GUID literal check lives in Task 4's `Wrp81SelfTest()`.

### Task 4: DLL lifetime, IAT patching, exports

**Files:**
- Create: `src/dllmain.cpp`

**Interfaces:**
- Consumes: all symbols from Task 3.
- Produces: `BOOL APIENTRY DllMain(HMODULE, DWORD, LPVOID)`, `BOOL STDMETHODCALLTYPE InstallWrp81Hooks()`, `BOOL Wrp81SelfTest()`.

- [ ] **Step 1: Declare `extern "C" __declspec(dllexport) BOOL InstallWrp81Hooks()`** and `Wrp81SelfTest()` so the `.def` entries resolve; `DllMain` must not install hooks automatically.
- [ ] **Step 2: Implement `Wrp81PatchIatByName(HMODULE hMod, const char* dll, const char* func, void* newFn, void** oldFn)`** — parse DOS/NT headers, walk `IMAGE_IMPORT_DESCRIPTOR`, match the DLL case-insensitively, match the import name case-sensitively, `VirtualProtect` the `FirstThunk` slot to `PAGE_READWRITE`, swap the pointer, restore protection, log `name/dll/old/new`.
- [ ] **Step 3: Implement `Wrp81PatchIatByOrdinal(HMODULE hMod, const char* dll, WORD ordinal)`** — same walk but matches `IMAGE_ORDINAL_FLAG`; log the ordinal and original pointer; write the same pointer back through `VirtualProtect` (no behavior change in the starter).
- [ ] **Step 4: Implement `InstallWrp81Hooks()`** — iterate loaded modules with `EnumProcessModules` (Psapi is not allowed; use `CreateToolhelp32Snapshot` from `windows.h`/`tlhelp32.h` if needed; if that header is outside the allowed set, iterate the PEB `Ldr` list instead), patch `CoCreateInstance` in each module that imports it from `ole32.dll`, call `Wrp81PatchIatByOrdinal` for `SHCORE.dll#130`, and return `TRUE` only if at least one `CoCreateInstance` slot was patched.
- [ ] **Step 5: Implement `Wrp81SelfTest()`** — format `IID_IClassFactory`, compare with the expected literal, write `selftest ok` or `selftest FAIL ...` to `wrp81.log`, return the boolean result.
- [ ] **Step 6: In `DllMain`**, only initialize the critical section on `DLL_PROCESS_ATTACH` and log `wrp81: attached`; never call `LoadLibrary` from `DllMain`.

### Task 5: Build and verify

**Files:**
- Modify: none (verification only)

**Interfaces:**
- Consumes: all files above.

- [ ] **Step 1: Clean build** — run `make clean` then `make` from `C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION`. Expected: zero errors, zero warnings.
- [ ] **Step 2: Verify forwarders** — run `objdump -p wrp81.dll` and confirm every exported name from `wrp81.def` appears with `Forwarder RVA` and target DLL/name, and `InstallWrp81Hooks`/`Wrp81SelfTest` appear as local exports.
- [ ] **Step 3: Load test** — build a throwaway harness in `C:\Users\Ryzen\AppData\Local\Temp\opencode` that `LoadLibraryW`s the DLL, calls `Wrp81SelfTest`, calls `InstallWrp81Hooks`, and prints results. Expected: self-test `1`, install result logged, `wrp81.log` present beside the DLL.
- [ ] **Step 4: Report exactly what was verified** — compiler/linker output, export list, self-test result, log contents. No claim that the 8.1 shell renders or that `explorer.exe` works unless the harness actually ran that binary.
