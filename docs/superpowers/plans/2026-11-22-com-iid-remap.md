# Start-menu cache IID-remap forwarding proxy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `explorer_wrp.exe` get past the `0x505` exit by returning a real Win10 Start-menu-cache object under the Windows 8.1 IID that `explorer.exe` requests.

**Architecture:** Win10 `appresolver.dll` implements the interface under `{BA5A92AE-BFD7-4916-854F-6B3A402B84A8}` (13 vtable slots); Win8.1 explorer requests `{934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC}`. A C++20 proxy derives from SDK `IUnknown` with 13 virtual methods, creates the real object with the Win10 IID, accepts the 8.1 IID in `QueryInterface`, and forwards every interface slot to the real object. `Hooked_CoCreateInstance` intercepts only the exact CLSID+IID pair.

**Tech Stack:** C++20, w64devkit g++ 16.2.0, GNU Make 4.4.1, Win32 SDK (`windows.h`, `objbase.h`), direct IAT patching via `VirtualProtect`, no third-party libraries.

**Spec:** `docs/DESIGN-com-iid-remap.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0) and GNU Make 4.4.1 via a `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` (plus standard C++ headers already shipped with w64devkit).
- No MinHook, detours, or any third-party hooking library.
- No ATL, WRL, or other COM framework.
- All hooking is done with direct export overrides plus manual IAT/vtable patching via `VirtualProtect`.
- Every exported forwarder is declared in `wrp81.def` as `ExportName = realdll.ExportName`.
- Never shadow a whole system DLL with an incomplete stub. Forward by name; patch only specific IAT slots.
- `CoCreateInstance` is intercepted, not forwarded.
- COM wrappers are C++ classes with `STDMETHODCALLTYPE` methods, vtables in exact SDK order.
- With C++20 and no `CINTERFACE`, w64devkit's `objbase.h` defines `IClassFactory : public IUnknown` with virtual `STDMETHODCALLTYPE` methods; derive directly from the SDK interface. Never define `CINTERFACE`.
- `override` on every COM method keeps vtable slots checked by the compiler; never invent slots or reorder methods.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- Do not claim the 8.1 shell works unless a real Windows 8.1 x64 `explorer.exe` was run and observed.
- Every verification report must state the exact command and the exact observed output.
- Logs go beside the DLL: `wrp81.log`.

## Review Focus

- **Unsupported IID on the proxy** must delegate to the real object (`{BA5A92AE-...}` returns the real object), never silently return the proxy — pinned by Task 2 test assertion `QI(win10-iid) hr=S_OK ptr!=proxy`.
- **Non-null `pUnkOuter`** must return `CLASS_E_NOAGGREGATION` with no reference leak — pinned by Task 2 assertion `aggregate hr=0x8004011D pv=0`.
- **Release lifetime** must release the real object exactly once when the proxy hits zero and never delete twice — pinned by Task 2 assertions `AddRef n=2`, `Release n=1`, then `Release n=0` followed by a second proxy pointer use through a retained real reference.
- **Factory recursion** must not re-enter the hook (Win10 IID bypass) — pinned by Task 2 assertion that the harness log contains exactly one `ctx=proxy-start-menu-cache` line for a single intercepted call and no nested `ctx=real-CoCreateInstance` line for the Win10 IID.
- **Forwarded activation context** must be the caller's `dwClsContext`, not a hardcoded value — pinned by Task 2 assertion that `CLSCTX_ALL` activation also returns `S_OK`.

---

### Task 1: Declare the 13-slot interface and proxy surface

**Files:**
- Modify: `src/com_hooks.h`
- Create test: `C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.cpp` (test only references the new declarations; compile-only in this task)

**Interfaces:**
- Consumes: SDK `IUnknown` from `objbase.h`.
- Produces: `CLSID_StartMenuCache81`, `IID_Wrp81StartMenuCache81`, `IID_Wrp81StartMenuCache10`, `class IWrp81StartMenuCache : public IUnknown`, `class Wrp81StartMenuCacheProxy final : public IWrp81StartMenuCache`, and `HRESULT Wrp81TryCreateStartMenuCacheProxy(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*) noexcept;`. Method names on the interface are `Method03` through `Method12`, each `STDMETHODCALLTYPE` with four `ULONG_PTR` value parameters and `HRESULT` return.

- [ ] **Step 1: Write the failing compile-only test**

Write `test_com_iid_remap.cpp` that includes `src/com_hooks.h`, declares `extern const GUID k81Iid = IID_Wrp81StartMenuCache81;`, and references `Wrp81TryCreateStartMenuCacheProxy` with the exact signature in Interfaces. It must not contain a `main` function.

- [ ] **Step 2: Run the compile to verify it fails**

Run:
```
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -I"C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\src" -c "C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.cpp" -o "C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.o"
```
Expected: FAIL with `IID_Wrp81StartMenuCache81 was not declared` / `Wrp81TryCreateStartMenuCacheProxy was not declared`.

- [ ] **Step 3: Add declarations to `src/com_hooks.h`**

Add the three GUID constants with the exact values from the Evidence table in the spec, the `IWrp81StartMenuCache` interface with `QueryInterface`/`AddRef`/`Release` inherited plus `Method03`…`Method12` declared in ascending order, a `static_assert(std::is_base_of_v<IUnknown, IWrp81StartMenuCache>)`, and the `Wrp81StartMenuCacheProxy` class with `override` on all thirteen methods and private members `IWrp81StartMenuCache* real_` and `ULONG refs_`.

- [ ] **Step 4: Run the compile to verify it passes**

Run the same command as Step 2. Expected: `EXIT=0`, no diagnostics.

- [ ] **Step 5: Record the result in the ledger**

Append one entry to `docs/superpowers/plans/ledger-wrp81.md` with the exact command and exact output from Steps 2 and 4. Do not claim shell success.

---

### Task 2: Implement the proxy, factory, and hook interception

**Files:**
- Modify: `src/com_hooks.cpp`
- Modify: `C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.cpp` (add runtime assertions and `main`)

**Interfaces:**
- Consumes: Task 1 declarations; existing `Hooked_CoCreateInstance(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*)`.
- Produces: working proxy factory; intercepted exact pair `{660B90C8-...}` + `{934332DD-...}`; log line `wrp81: CoCreateInstance CLSID={660B90C8-...} IID={934332DD-...} hr=0x00000000 ctx=proxy-start-menu-cache`.

- [ ] **Step 1: Extend the test with runtime assertions**

Add `main` that calls `CoInitialize(nullptr)`, loads `wrp81.dll` from the workspace via `LoadLibraryW`, calls `InstallWrp81Hooks` via `GetProcAddress`, then asserts, printing `PASS <name>` / `FAIL <name> hr=0x...`:
  - `intercept`: `CoCreateInstance(CLSID_StartMenuCache81, nullptr, CLSCTX_INPROC_SERVER, IID_Wrp81StartMenuCache81, &pv)` returns `S_OK` and `pv != nullptr`.
  - `qi-81`: `QueryInterface(IID_Wrp81StartMenuCache81)` → `S_OK`, returned pointer equals `pv`.
  - `qi-unknown`: `QueryInterface(kLocalIidUnknown)` → `S_OK`, pointer non-null, where `kLocalIidUnknown` is a locally defined GUID `{00000000-0000-0000-C000-000000000046}` (w64devkit does not export `IID_IUnknown` as a linkable symbol).
  - `qi-win10`: `QueryInterface(IID_Wrp81StartMenuCache10)` → `S_OK`, pointer differs from `pv`.
  - `qi-bad`: `QueryInterface` with a locally defined all-zero-except-final-byte GUID → `0x80004002`.
  - `aggregate`: factory called directly with non-null `outer` → `0x8004011D` and `pv == nullptr`.
  - `clsctx-all`: `CoCreateInstance(..., CLSCTX_ALL, ...)` → `S_OK`.
  - `vtable-13`: first 13 entries of `*(ULONG_PTR**)pv` are all non-null.
  - `lifetime`: `AddRef` returns 2, `Release` returns 1, final `Release` returns 0.
  - `no-recursion`: read `wrp81.log` and count occurrences of `ctx=proxy-start-menu-cache` for this run; exactly one.

- [ ] **Step 2: Build the DLL and run the test to verify it fails**

Run:
```
C:/Users/Ryzen/Desktop/w64devkit/bin/mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" clean
C:/Users/Ryzen/Desktop/w64devkit/bin/mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" wrp81.dll
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -I"C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\src" "C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.cpp" -lole32 -o "C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.exe"
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.exe
```
Expected: `FAIL intercept hr=0x80040154`; harness exit non-zero.

- [ ] **Step 3: Implement the factory and proxy in `src/com_hooks.cpp`**

Implement `Wrp81TryCreateStartMenuCacheProxy` to reject non-null `outer` with `CLASS_E_NOAGGREGATION`, call the real `CoCreateInstance` with `IID_Wrp81StartMenuCache10` and the caller's `context`, then `QueryInterface` that object for `IID_Wrp81StartMenuCache10` and construct `Wrp81StartMenuCacheProxy` with it. Implement proxy `QueryInterface` to return the proxy for the 8.1 IID and `IID_IUnknown`, delegate all other IIDs to `real_`, and add one reference on success. Implement `AddRef`/`Release` with a plain `ULONG`, releasing `real_` and deleting on zero. Implement `Method03`…`Method12` by forwarding all four `ULONG_PTR` parameters to the same-numbered method on `real_` and returning its HRESULT. Add a per-slot debug log line using the existing `Wrp81LogMessage` helper. In `Hooked_CoCreateInstance`, before the existing real call, detect the exact CLSID+IID pair and return `Wrp81TryCreateStartMenuCacheProxy(...)`, logging `ctx=proxy-start-menu-cache` on both success and failure; leave every other activation on the existing path.

- [ ] **Step 4: Rebuild and run the focused test to verify it passes**

Re-run all four commands from Step 2. Expected: `BUILD_EXIT=0`; all ten `PASS` lines; `EXIT=0`.

- [ ] **Step 5: Run the existing regression harnesses**

Run:
```
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_real.exe
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_dllmain_real.exe
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_wrp81_load.exe
```
Expected: all three exit `0`; `test_com_real.exe` prints `PASS guid` and `PASS com-abi`; `test_dllmain_real.exe` prints four `PASS` lines; `test_wrp81_load.exe` prints `PASS load`, `PASS exports`, `selftest=1 install=1`.

- [ ] **Step 6: Record verification in the ledger**

Append an entry to `docs/superpowers/plans/ledger-wrp81.md` with the exact commands and exact observed output from Steps 2, 4, and 5. No git repository exists, so the ledger is the durable record instead of a commit.

---

### Task 3: Real-target verification and documentation

**Files:**
- Modify: `docs/real-target-report.md`
- Modify: `docs/superpowers/plans/ledger-wrp81.md`

**Interfaces:**
- Consumes: built `wrp81.dll` and patched `explorer_wrp.exe` from Task 2.
- Produces: measured `nodebug` / `baseline` results for the new shim, and updated authoritative report.

- [ ] **Step 1: Clean build and patch the real target**

Run:
```
C:/Users/Ryzen/Desktop/w64devkit/bin/mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" clean
C:/Users/Ryzen/Desktop/w64devkit/bin/mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" explorer_wrp.exe
```
Expected: `BUILD_EXIT=0`, `PATCH: ALL_OK`, artifacts `wrp81.dll` ~174718 bytes and `explorer_wrp.exe` ~2.5 MB.

- [ ] **Step 2: Run the real target in `nodebug` mode**

Copy `wrp81.dll` and `explorer_wrp.exe` into `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox` (as `wrp81.dll` and `explorer.exe`), then run:
```
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe nodebug
```
Expected: exact `EXIT_PROCESS` / `FINAL` lines captured verbatim, plus the new `ctx=proxy-start-menu-cache` line; record whether the exit code changed from `0x505`.

- [ ] **Step 3: Run the real target in `baseline` mode**

Run:
```
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe baseline
```
Expected: exact `OEP_REACHED`, `MODULE=explorer.exe`, `EXIT_PROCESS`, and `FINAL` lines captured verbatim; capture the next failing CLSID/IID if the exit code advanced.

- [ ] **Step 4: Update documentation**

Add a new section to `docs/real-target-report.md` containing the exact commands and exact observed output from Steps 1–3, the measured vtable/IID evidence from the spec, and an explicit statement of whether shell success was observed. Append the same evidence to the ledger. Do not claim Windows 8.1 shell success unless a real Windows 8.1 x64 `explorer.exe` session was observed working.
