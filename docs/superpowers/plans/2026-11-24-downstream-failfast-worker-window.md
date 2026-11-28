# Downstream Fail-Fast Diagnostic + Worker Window Fallback Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Diagnose the fail-fast inside `windows.immersiveshell.serviceprovider.dll` and allow the one authorized `Worker Window` `CreateWindowInBand` retry.

**Architecture:** Generalize the existing loader notification to dispatch by base-name to two independent installers; add a per-module state machine for serviceprovider hooks. Broaden the existing narrow fallback gate to two exact class names, resolving integer atoms through `GlobalGetAtomNameW`, `GetAtomNameW`, then a map populated by the existing `RegisterClassExW` hook.

**Tech Stack:** C++20, w64devkit GCC 16.2.0, GNU Make 4.4.1, Win32 SDK, direct IAT patching via `VirtualProtect`.

**Spec:** `docs/superpowers/specs/2026-11-24-downstream-failfast-worker-window-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` (plus standard C++ headers shipped with w64devkit).
- No MinHook, detours, third-party hooks, ATL, WRL, or COM frameworks.
- Every exported forwarder stays in `wrp81.def` as `ExportName = realdll.ExportName`; `CoCreateInstance` remains intercepted, not forwarded.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- Do not claim Windows 8.1 shell success unless a real Windows 8.1 x64 `explorer.exe` was run and observed.
- Every verification report must state the exact command and exact observed output.
- Logs go beside the DLL: `wrp81.log`.
- Sandbox only for target launches; never launch target `explorer.exe` on the host.

## Review Focus

- Atom resolution for a class atom where `GetAtomNameW` returns 0 — expect the map to provide `Worker Window` and a retry to be attempted; pinned by Task 1 map/resolution test.
- A non-authorized atom or string (`ForegroundStaging`, `Worker Window` typo) must not retry — pinned by Task 1 negative test.
- A `serviceprovider.dll` load with no `CreateWindowInBand` import must still install `RaiseFailFastException` + `GetProcAddress` and report success, not terminal failure — pinned by Task 2 import-optional test via `Wrp81GetServiceProviderHookState`.
- A partial/failed serviceprovider install must not affect twinui state or self-forward — pinned by Task 2 independence test.
- `RaiseFailFastException` must still forward after logging (no suppression) — pinned by Task 2 forward-preservation review and Sandbox WER evidence.

---

### Task 1: Authoritative class gate and atom resolution

**Files:**
- Modify: `src/com_hooks.cpp` (atom map, resolution helpers, `Hooked_RegisterClassExW`, retry log fields)
- Modify: `src/com_hooks.h` (resolution declarations)
- Modify: `src/dllmain.cpp` (gate uses resolver; seam logs resolved class)
- Modify: `wrp81.def` (bare test seams for atom map)
- Test: `tools/test_createwindowinband_shim.cpp`

**Interfaces:**
- Consumes: existing `Wrp81CreateWindowInBandFallback` signature, `IS_INTRESOURCE`, `RegisterClassExW` hook.
- Produces: `Wrp81RecordClassAtom(ATOM, const wchar_t*)`, `Wrp81ResolveClassAtom(ATOM, wchar_t*, size_t)`, `Wrp81IsAuthorizedFallbackClass(const wchar_t*)`, `Wrp81ClassForLog(const wchar_t*, wchar_t*, size_t)`.

- [x] **Step 1: Write failing tests** in `tools/test_createwindowinband_shim.cpp`
  - Record atom 49464 → `L"Worker Window"` via `Wrp81RecordClassAtom`, assert `Wrp81ResolveClassAtom` returns that name.
  - Call the fallback seam with the integer atom 49464 and an invalid parent; assert retry error `1400` (proves retry).
  - Call with `L"Worker Window"` string; assert a retried window of that exact class.
  - Call with `L"ForegroundStaging"`; assert original error `5` and no retry.
- [x] **Step 2: Run the focused test and observe RED**

Run: `make all tools/test_createwindowinband_shim.exe` then `.\tools\test_createwindowinband_shim.exe`
Observed: `FAIL: missing atom map test exports`, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1`, `TEST_EXIT=1`.

- [x] **Step 3: Implement resolution and broaden the gate**
  - Store up to 64 successful `RegisterClassExW` atom/name pairs; skip integer atoms.
  - Resolve atoms with `GlobalGetAtomNameW`, then `GetAtomNameW`, then map; return a stable display name for logs.
  - Gate: `ApplicationManager_ImmersiveShellWindow` or `Worker Window`, string or resolved atom; keep `originalHwnd == nullptr` and error `5` conditions.
  - Log the resolved class name on the retry line via `Wrp81ClassForLog`.
- [x] **Step 4: Run focused test to GREEN**

Run: same as Step 2. Observed: `ATOM_RESOLVE ok=1 name=Worker Window`, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0`, `TEST_EXIT=0`.

- [x] **Step 5: Run full suite**

Run: `make all tools tests`; run all nine tools with correct arguments. Observed: `NONZERO_TOOLS=0`, `MAKE_ALL_TOOLS_TESTS_EXIT=0`; archive `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_worker_window_task1_20261124.txt` (`OUTPUT_LINES=103`).

### Task 2: Generalized loader notification and serviceprovider installer

**Files:**
- Modify: `src/dllmain.cpp` (base-name predicate, callback dispatch, new installer/state, exports)
- Modify: `wrp81.def` (bare state/installer seams)
- Test: `tools/test_createwindowinband_shim.cpp`
- Fixture: `tools/sp_hook_fixture.dll` from `tools/sp_hook_fixture.cpp`

**Interfaces:**
- Consumes: `Wrp81LdrRegisterDllNotificationFn`, `PatchImport`, `Hooked_RaiseFailFastException`, `Wrp81CreateWindowInBandProcAddressShim`, `Hooked_CreateWindowInBand`.
- Produces: `Wrp81GetServiceProviderHookState()`, `Wrp81ResetServiceProviderHookState()` (bare test seam), `Wrp81InstallServiceProviderHooks(HMODULE)`.

- [x] **Step 1: Write failing tests**
  - Assert `Wrp81GetServiceProviderHookState()` is independent of `Wrp81GetTwinuiShimState()`.
  - Call `Wrp81InstallServiceProviderHooks(nullptr)`; assert `FALSE` and state stays 0.
  - Call installer with a module lacking `RaiseFailFastException` (use `wrp81.dll` itself); assert terminal state 3, twinui state unchanged, no self-forward.
  - Use `tools/sp_hook_fixture.dll` (imports the two required slots, no `CreateWindowInBand`) to assert import-optional success and the explicit absent-import log. Reset the terminal state through the bare test seam between the failure and success cases.
- [x] **Step 2: Run focused test and observe RED**

Observed: `FAIL: missing serviceprovider hook state/install exports`, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1`, `TEST_EXIT=1`; after adding the reset seam to the test, `FAIL: missing serviceprovider hook reset export`, `TEST_EXIT=1`.

- [x] **Step 3: Implement generalized notification/installer**
  - Base-name predicate accepts `twinui.pcshell.dll` or `windows.immersiveshell.serviceprovider.dll`; callback dispatches by name.
  - New installer with its own terminal-failure state: patch `RaiseFailFastException` and `GetProcAddress` (required), attempt `CreateWindowInBand` (optional, logged), reject self-pointers, preserve the first real pointers.
  - Log each patch result explicitly, including `CreateWindowInBand import absent` when applicable.
- [x] **Step 4: Run focused test to GREEN**

Observed: `SERVICE_PROVIDER_NULL before=0 after=0 install=0`, `SERVICE_PROVIDER_SELF state=3 twin=3->3 install=0 gpa=...->...`, `SERVICE_PROVIDER_RESET state=0`, `SERVICE_PROVIDER_FIXTURE install=1 state=1 twin=3 ... absentLog=1`, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0`, `TEST_EXIT=0`.

- [x] **Step 5: Full suite**

Observed: `NONZERO_TOOLS=0`, `MAKE_ALL_TOOLS_TESTS_EXIT=0`; archive `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_worker_window_task2_20261124.txt` (`OUTPUT_LINES=107`). Final post-review archive: `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_worker_window_review_20261124.txt` (`OUTPUT_LINES=108`, adds `SERVICE_PROVIDER_SELF_GPA install=0 state=3`).

### Task 3: Build chain, Sandbox verification, documentation

**Files:**
- Modify: `docs/real-target-report.md`, `docs/superpowers/plans/ledger-wrp81.md`

- [x] **Step 1: Exact build/patch/dist chain**

Run: `make tools; .\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe; make dist sandbox-payload`
Observed after post-review hardening: `MAKE_TOOLS_EXIT=0`, `PATCH: ALL_OK`, `PE_PATCH_EXIT=0`, `MAKE_DIST_SANDBOX_EXIT=0`; transcript `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_build_worker_window_review_20261124.txt` (`OUTPUT_LINES=35`). Final hashes: wrp81.dll/payload `A953705BD05F1F8112B86F760AFFFED7337D52EADD6255417768065139484E55`; patched explorer/payload `28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; harness root/payload `4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F`. The earlier `E3A80FA6...` DLL hash was superseded after review hardening.

- [x] **Step 2: Disposable Sandbox run (never on host)**

Ran the existing `sandbox\wrp81_sandbox.wsb` launcher after archiving old output and clearing `sandbox_summary.txt` / `wrp81.log` / `desktop_capture.bmp`. Final observed: `SANDBOX_LAUNCH_PID=10012`, `SANDBOX_COMPLETE=True`, `SANDBOX_EXIT=0`, `LAUNCH_PID=4932`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `EXPLORER_PROCESS pid=4388 parent=892 cmd=explorer.exe`, `EVENTLOG_COUNT=5`, `WER_FILE_COUNT=2`, `WIN_ENUM TRAY_OWNED_BY_TARGET=0`, `RUN_COMPLETE=1`, `SHUTDOWN_EXIT=0`, `SANDBOX_PROCESSES=0`. Shim lines for both DLLs appeared; `raise-fail-fast code=0x80270233 ... hresult=0x80070005` with `windows.immersiveshell.serviceprovider.dll` stack frames appeared; `Worker Window` (atom `49462` this run) resolved and retried to HWND `0x20154` err=183. Residual `ForegroundStaging` band=16 err=5 is outside the gate. Acceptance still failed; no host `explorer.exe` launch.

- [x] **Step 3: Document exact evidence**

Appended `docs/real-target-report.md` §11 with exact commands and observed output: RED/GREEN, full suite, final hashes, Sandbox summary/counts, install/fallback/fail-fast/WER lines, honest verdict, post-review hardening, and the pre-existing `<commctrl.h>` deviation. Appended ledger entry with the same facts and no Windows 8.1 success claim.

#### Post-review hardening (fresh-context review, no Critical findings)

- Atom map now publishes its count only after the slot is initialized, under `std::atomic_flag`; resolver output is used in guard, `fallback invoked`, and retry lines.
- The real `GetProcAddress` pointer is stored once via `InterlockedCompareExchange`; caller-based dispatch was rejected because it would call `GetModuleHandleEx` under loader lock, and `GetProcAddress` is not caller-affine.
- The atom test derives its atom from `EnsureClass` instead of pinning `49464`; typo and non-authorized-atom negatives added.
- A true `GetProcAddress` self-pointer case was added (`SERVICE_PROVIDER_SELF_GPA install=0 state=3`).
- A present-but-null optional `CreateWindowInBand` slot is logged explicitly.
- Pre-existing `<commctrl.h>`/`-lcomctl32` is recorded as an out-of-scope deviation; no silent compliance claim.
