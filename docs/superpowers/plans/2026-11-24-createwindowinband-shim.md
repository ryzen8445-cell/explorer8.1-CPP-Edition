# CreateWindowInBand fallback shim Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a narrow `CreateWindowInBand` retry that converts the proven `ERROR_ACCESS_DENIED` failure for `ApplicationManager_ImmersiveShellWindow` into a normal-band `CreateWindowExW` window, with TDD and disposable Sandbox evidence.

**Architecture:** `wrp81.dll` registers a loader notification at attach time and patches `twinui.pcshell.dll`'s named `CreateWindowInBand` and `GetProcAddress` imports when that module loads. The patched `CreateWindowInBand` logs every call, forwards first, and retries only the exact target class on NULL + error 5 via `CreateWindowExW`. A pure fallback entry point and the `GetProcAddress` shim are exported for TDD.

**Tech Stack:** C++20, MinGW-w64 g++ 16.2.0, GNU Make 4.4.1, Win32 SDK only, x64 Windows, direct IAT patching via `VirtualProtect`.

**Spec:** `docs/superpowers/specs/2026-11-24-createwindowinband-shim-design.md`; root-cause evidence in `docs/real-target-report.md` §10af.

## Global Constraints

- Build ONLY with `C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe` and GNU Make via `Makefile`; C++20, x64 Windows.
- Use only standard Win32 SDK headers `windows.h`, `objbase.h`, `shlwapi.h` plus shipped standard C++ headers; loader-notification structs are declared locally.
- Zero dependencies: no MinHook/detours/ATL/WRL; no installs.
- Forwarders stay as `ExportName = realdll.ExportName` in `wrp81.def`; new local exports use bare names.
- No fail-fast suppression, context mutation, HRESULT rewriting, or private COM synthesis.
- Never launch the target `explorer.exe` on the host; Sandbox-only runtime verification. No Windows 8.1 shell-success claim.
- Every verification report must state the exact command and exact observed output; logs go beside the DLL as `wrp81.log`.

## Review Focus

- Wrong class must not be retried — test: non-target class with NULL + error 5 returns NULL.
- Successful original call must not be retried — test: non-NULL original HWND returns NULL from the fallback seam.
- Non-5 error must not be retried — test: NULL + `ERROR_FILE_NOT_FOUND` returns NULL.
- Class atoms are not retried — verified during TDD that `GetAtomNameW` returns 0 for the atom from `RegisterClassW`; the traced target call uses a wide string.
- `GetProcAddress` shim must substitute only `CreateWindowInBand` — test: shim returns the wrp81 shim for that name and the real pointer for another name.

---

### Task 1: RED test for the fallback and `GetProcAddress` shim

**Files:**
- Create: `tools/test_createwindowinband_shim.exe` source: `tools/test_createwindowinband_shim.cpp`
- Modify: `Makefile:39-44,68` (add test target, `tests` dependency, `clean` entry)

**Interfaces:**
- Consumes: exported `Wrp81CreateWindowInBandFallback` and `Wrp81CreateWindowInBandProcAddressShim` from `wrp81.dll`.
- Produces: RED output `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1` before production code exists.

- [ ] **Step 1: Write the failing test**

Create `tools/test_createwindowinband_shim.cpp`. It must load `.\\wrp81.dll`, resolve both exports with `GetProcAddress`, and fail if either is missing. Using real registered window classes (no mocks), assert:
  - target class + original NULL + `ERROR_ACCESS_DENIED` -> non-NULL HWND whose `GetClassNameW` is `ApplicationManager_ImmersiveShellWindow`;
  - non-target class + original NULL + error 5 -> NULL;
  - original HWND non-NULL + error 5 -> NULL;
  - NULL + `ERROR_FILE_NOT_FOUND` -> NULL;
  - `Wrp81CreateWindowInBandProcAddressShim(user32, "CreateWindowInBand")` returns a pointer inside `wrp81.dll`, while `Wrp81CreateWindowInBandProcAddressShim(kernel32, "GetLastError")` equals `GetProcAddress(kernel32, "GetLastError")`.
  Destroy every created window. Print `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0` only after all assertions pass; print `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1` and a `FAIL:` line on any failure.

- [ ] **Step 2: Wire the test into the Makefile**

Add a `tools/test_createwindowinband_shim.exe: tools/test_createwindowinband_shim.cpp` target using `$(CXX) $(CXXFLAGS) -o $@ $<`; append it to the `tests` dependency list and to `clean`.

- [ ] **Step 3: Run RED**

Run: `& 'C:/Users/Ryzen/Desktop/w64devkit/bin/make.exe' tools/test_createwindowinband_shim.exe; & '.\\tools\\test_createwindowinband_shim.exe'; 'EXIT=' + $LASTEXITCODE`
Expected: build succeeds; test prints `FAIL: missing Wrp81CreateWindowInBandFallback export`, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1`, `EXIT=1`.

### Task 2: Fallback seam and `GetProcAddress` shim

**Files:**
- Modify: `src/dllmain.cpp:293-435` (add shim globals/exports next to diagnostic hooks), `wrp81.def:29-41`
- Modify: `src/com_hooks.cpp:1137-1166`, `src/com_hooks.h` (consume fallback seam)

**Interfaces:**
- Consumes: `Hooked_CreateWindowInBand` existing signature.
- Produces:
  - `extern "C" HWND WINAPI Wrp81CreateWindowInBandFallback(HWND originalHwnd, DWORD originalError, DWORD exStyle, const wchar_t* className, const wchar_t* windowName, DWORD style, int x, int y, int width, int height, HWND parent, HMENU menu, HINSTANCE instance, void* param, DWORD band) noexcept`
  - `extern "C" FARPROC WINAPI Wrp81CreateWindowInBandProcAddressShim(HMODULE module, LPCSTR name) noexcept`

- [ ] **Step 1: Implement the narrow fallback seam**

In `src/dllmain.cpp`, add the exact signature above. Return NULL unless `originalHwnd == nullptr`, `originalError == ERROR_ACCESS_DENIED`, and the class is exactly `L"ApplicationManager_ImmersiveShellWindow"` (non-atom wide string). On match, call `CreateWindowExW` with the same first 12 arguments; log `wrp81: CreateWindowInBand fallback ... -> hwnd=... err=...`; return the retry HWND. Restore the captured retry error with `SetLastError`.

- [ ] **Step 2: Implement the `GetProcAddress` shim**

In `src/dllmain.cpp`, add a static `FARPROC (WINAPI*)(HMODULE, LPCSTR)` pointer. If `name` is exactly `"CreateWindowInBand"`, log and return `Hooked_CreateWindowInBand`; otherwise forward to the stored real pointer, falling back to the DLL's own `GetProcAddress` import when unset. Preserve the forwarded `GetLastError`.

- [ ] **Step 3: Export both seams**

Add `Wrp81CreateWindowInBandFallback` and `Wrp81CreateWindowInBandProcAddressShim` to `wrp81.def` as bare local exports.

- [ ] **Step 4: Run GREEN**

Run the same two commands as Task 1 Step 3. Expected: no `FAIL:` lines, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0`, `EXIT=0`.

### Task 3: Wire the fallback into `Hooked_CreateWindowInBand`

**Files:**
- Modify: `src/com_hooks.h` (declare fallback seam), `src/com_hooks.cpp:1137-1166`

**Interfaces:**
- Consumes: `Wrp81CreateWindowInBandFallback` from Task 2.
- Produces: `Hooked_CreateWindowInBand` now retries the exact target class and logs all calls.

- [ ] **Step 1: Extend the call log**

Keep the existing `wrp81: guard CreateWindowInBand class=...` shape and add `name`, `x`, `y`, `w`, `h`, `menu`, `instance` fields. Capture `GetLastError()` immediately after the real call regardless of success; restore it before returning.

- [ ] **Step 2: Call the fallback narrowly**

If the real result is NULL, error is 5, and the class matches, call `Wrp81CreateWindowInBandFallback` with the original arguments, log `wrp81: CreateWindowInBand fallback invoked`, and return its HWND. Never call the fallback on success, another class, or another error.

- [ ] **Step 3: Re-run the focused test**

Run the Task 1 Step 3 command. Expected: still `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0`, `EXIT=0`.

### Task 4: Loader notification and `twinui.pcshell.dll` IAT installation

**Files:**
- Modify: `src/dllmain.cpp` (add local loader-notification structs/prototypes, installer, registration), `src/com_hooks.h` / `src/com_hooks.cpp` (add `Wrp81SetRealCreateWindowInBand`)

**Interfaces:**
- Consumes: `PatchImport`, `Hooked_CreateWindowInBand`, `Wrp81CreateWindowInBandProcAddressShim`.
- Produces: `extern "C" BOOL Wrp81InstallTwinuiCreateWindowInBandShim(HMODULE module) noexcept`, invoked at attach and from loader notification.

- [ ] **Step 1: Add the installer**

Implement the signature above. Idempotently patch `module`'s named `CreateWindowInBand` import to `Hooked_CreateWindowInBand`, store the prior pointer with `Wrp81SetRealCreateWindowInBand`, and patch its named `GetProcAddress` import to `Wrp81CreateWindowInBandProcAddressShim`, storing the prior pointer for forwarding. Log both `iat:` lines through `PatchImport`.

- [ ] **Step 2: Register loader notification**

Resolve `LdrRegisterDllNotification` from `ntdll.dll`; define minimal local `UNICODE_STRING` and load/unload notification structs. Register a callback that filters `BaseDllName == L"twinui.pcshell.dll"` case-insensitively and calls the installer. Call the installer immediately at attach if `twinui.pcshell.dll` is already loaded.

- [ ] **Step 3: Re-run focused test and full suite**

Run the Task 1 Step 3 command, then:
`& 'C:/Users/Ryzen/Desktop/w64devkit/bin/make.exe' all tools tests; ... run all test executables ...`
Expected: focused test `EXIT=0`; `make all tools tests` exit 0; every test executable's own exit marker is 0; no new warnings.

### Task 5: Build, patch, Sandbox verification, documentation

**Files:**
- Modify: `docs/real-target-report.md` (new §10ag), `docs/superpowers/plans/ledger-wrp81.md` (new entry 177)
- Read-only: `sandbox/output/wrp81.log`, `sandbox/output/sandbox_summary.txt`

**Interfaces:**
- Consumes: built/patched payloads from Tasks 1-4.
- Produces: exact command/output evidence for RED, GREEN, full suite, build/patch/dist, Sandbox outcome, and hash stability.

- [x] **Step 1: Build/patch/dist chain**

Run exactly:
```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload
```
Expected: `MAKE_TOOLS_EXIT=0`, `PATCH: ALL_OK` / `PE_PATCH_EXIT=0`, `MAKE_DIST_SANDBOX_EXIT=0`.

- [x] **Step 2: Disposable Sandbox run**

Run the existing `sandbox\wrp81_sandbox.wsb` flow only. Never launch the target on the host. Capture exact `sandbox\output\wrp81.log` and `sandbox\output\sandbox_summary.txt` excerpts showing:
  - `iat:` lines for twinui `CreateWindowInBand` and `GetProcAddress`;
  - a `guard CreateWindowInBand` line for the target class and the `CreateWindowInBand fallback` line;
  - whether `raise-fail-fast code=0x80270233 ... hresult=0x80070005` is absent;
  - `LAUNCH_PID` liveness and any Winlogon shell-restart observation.

- [x] **Step 3: Document exactly**

Append §10ag and ledger entry 177 with exact commands, exact observed output, hashes, and the honest verdict. Do not claim Windows 8.1 shell success unless a real Windows 8.1 x64 `explorer.exe` was observed.

## Superseding ruling: runtime class atom (2026-11-24)

Task 1's original note said atoms were not retried because `GetAtomNameW` returned 0 and the traced twinui call passes a wide string. The Sandbox call instead passed `class=atom=49453`; `GetAtomNameW`/`GetAtomNameA` again returned 0, but read-only REA identified that atom as explorer's `L"Worker Window"` registration (`ex=0x8`, `band=0xE`, `FUN_14004fd5c`), not the authorized `ApplicationManager_ImmersiveShellWindow` string. Ruling: keep the fallback restricted to the exact wide-string class; log atoms but never retry them. Cost if wrong: the residual Sandbox `0x5BB` remains; benefit: no unauthorized window class is silently changed. Evidence: `docs/real-target-report.md` §10ag sections 1 and 6; spec section "Core shim" superseding note.

## Final review (2026-11-24)

Fresh-context review: no Critical; three Important; four Minor. `Final: fixed failed-retry error propagation — focused test RED `HOOK_RETRY_ERROR expected=1400 actual=5` → GREEN `expected=1400 actual=1400`, suite 9/9`. `Final: fixed partial-install recursion hazard — focused test RED `SHIM_STATE before=0 afterFail=0 afterRetry=0` → GREEN `before=0 afterFail=3 afterRetry=3`, suite 9/9`. `Final: Ruling: missing secondary lazy trigger — loader notification was observed working (`status=0x00000000`, real `loader notification twinui.pcshell.dll`) on the supported OS; adding installer calls to unrelated lifecycle hooks would expand loader-lock risk without a demonstrated failure — cost: no shim if registration itself fails; benefit: one auditable installation path`. Final hash after fixes: `wrp81.dll` `7CD0235A515848C527A4EBF5062CC033AA15DCE30743F9E95FADCCD3877F2568`; patched explorer unchanged. Exact transcripts: `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_review_fixes_verify_20261124.txt`.

Deferred minors: (1) `fallback invoked` is logged before the exact-class gate, so atoms/non-target classes produce a decision line without a retry; already disclosed in report §10ag §6, changing wording would invalidate archived log excerpts. (2) Focused test now covers hook final-error and installer terminal-state behavior; direct forward-first/log-field matrix remains covered by Sandbox runtime logs rather than a unit test. (3) Forwarded `GetProcAddress` last-error equality is not separately asserted, though the shim tail-forwards unchanged. (4) `<commctrl.h>` is pre-existing and outside the locked header list; fixing it is outside this plan.
