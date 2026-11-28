# ForegroundStaging Fallback Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Authorize exact `ForegroundStaging` (string or resolved atom) in the existing narrow `CreateWindowInBand` `ERROR_ACCESS_DENIED` → `CreateWindowExW` fallback and prove the result in a disposable Sandbox.

**Architecture:** The fallback gate already accepts two exact class names in both the wide-string and resolved-atom branches of `Wrp81IsAuthorizedFallbackClass`; add the third name in those same two comparisons. Atom resolution stays in `src/com_hooks.cpp` as `GlobalGetAtomNameW` → `GetAtomNameW` → `RegisterClassExW` map. The fail-fast hook remains log-and-forward; no other behavior changes.

**Tech Stack:** C++20, w64devkit GCC 16.2.0, GNU Make 4.4.1, Win32 SDK, x64, zero dependencies.

**Spec:** `docs/superpowers/specs/2026-11-24-foregroundstaging-fallback-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via a `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` (plus standard C++ headers already shipped with w64devkit).
- No MinHook, detours, or third-party hooking library.
- No ATL, WRL, or other COM framework.
- All hooking is direct export overrides plus manual IAT/vtable patching via `VirtualProtect`.
- Every exported forwarder is declared in `wrp81.def` as `ExportName = realdll.ExportName`; forward by name and patch only specific IAT slots.
- `CoCreateInstance` is intercepted, not forwarded.
- COM wrappers use `STDMETHODCALLTYPE` and SDK vtable order with `override` on every method; never define `CINTERFACE`.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- Do not claim the 8.1 shell works unless a real Windows 8.1 x64 `explorer.exe` was run and observed.
- Every verification report must state the exact command and the exact observed output.
- Logs go beside the DLL: `wrp81.log`.
- Run the target only in disposable Windows Sandbox; never launch `explorer.exe` on the host.

## Review Focus

1. Dynamic atom value: `ForegroundStaging` class atoms vary per run; test must derive the atom from `EnsureClass`, not a literal. Pinned in Task 1 Step 1 by deriving `foregroundAtom` from `EnsureClass(kForegroundClass)` and recording/resolving that value.
2. Exact-name matching: near-miss strings must still be rejected. Pinned in Task 1 Step 1 by adding a `ForegroundStagingX` negative asserting `NULL` + original `ERROR_ACCESS_DENIED`.
3. Non-authorized atoms must still be rejected. Pinned in Task 1 Step 1 by keeping the `kOtherClass` atom negative.
4. Precondition must remain `NULL` + `ERROR_ACCESS_DENIED`; a non-null original HWND or a different error must not retry. Pinned by the existing `HOOK_RETRY_ERROR`/original-HWND assertions in `tools/test_createwindowinband_shim.cpp`, re-run in Task 1 Step 5.
5. No band restriction and no fail-fast suppression. Pinned by Task 1 Step 1 using band 16 for `ForegroundStaging` while retaining band 12/14 cases, and by Task 2 Step 4 checking `LOG_RAISE_FAIL_FAST_COUNT` and WER output without changing `Hooked_RaiseFailFastException`.

---

### Task 1: Gate extension with TDD

**Files:**
- Modify: `src/dllmain.cpp` in `Wrp81IsAuthorizedFallbackClass` (wide-string and resolved-atom comparisons)
- Test: `tools/test_createwindowinband_shim.cpp` (replace the old `ForegroundStaging` negative with string/atom positives and new negatives)

**Interfaces:**
- Consumes: `Wrp81ResolveClassAtom(ATOM, wchar_t*, DWORD)` from `src/com_hooks.cpp`; `EnsureClass(const wchar_t*)`, `Wrp81RecordClassAtom`, `Wrp81ResolveClassAtom`, and exported `Wrp81CreateWindowInBandFallback` used by the existing test.
- Produces: `Wrp81IsAuthorizedFallbackClass` accepts `L"ForegroundStaging"` by exact string and by resolved atom; no exported API changes.

- [x] **Step 1: Write the failing test**

In `tools/test_createwindowinband_shim.cpp`:
- Add `const wchar_t kForegroundClass[] = L"ForegroundStaging";`.
- Replace the existing negative case at the current `L"ForegroundStaging"` block (around lines 413-420) with:
  - `const ATOM foregroundAtom = EnsureClass(kForegroundClass);` and assert non-zero.
  - Atom case: call `fallback(nullptr, ERROR_ACCESS_DENIED, 0, reinterpret_cast<const wchar_t*>(static_cast<ULONG_PTR>(foregroundAtom)), nullptr, WS_OVERLAPPEDWINDOW, 0, 0, 0, 0, badParent, nullptr, GetModuleHandleW(nullptr), nullptr, 16)`; assert `NULL` and last error `1400`, proving the atom was authorized and retried.
  - String case: call `CallFallback(fallback, nullptr, ERROR_ACCESS_DENIED, kForegroundClass, 16)`; assert non-null and `ClassNameEquals(..., kForegroundClass)`; destroy the window.
  - Negative string case: `L"ForegroundStagingX"` with `badParent`; assert `NULL` and last error `ERROR_ACCESS_DENIED`.
- Keep the existing `kOtherClass` atom negative unchanged.
- Print a line beginning `FOREGROUND_RETRY` with the atom, string result, and both negative results.

- [x] **Step 2: Run the focused test and observe RED**

Run the exact driver:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools/test_createwindowinband_shim.exe tools/sp_hook_fixture.dll
'BUILD_EXIT=' + $LASTEXITCODE
& '.\tools\test_createwindowinband_shim.exe'
'TEST_EXIT=' + $LASTEXITCODE
```

Observed RED: `BUILD_EXIT=0`, `FOREGROUND_RETRY atom=49463 resolved=1 name=ForegroundStaging atomHwnd=0000000000000000 atomErr=5 stringHwnd=0000000000000000 stringClass=0`, `FAIL: ForegroundStaging atom was not retried`, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1`, `TEST_EXIT=1`. The plan originally predicted a string-path failure message; the atom assertion fires first and is the exact observed RED.

- [x] **Step 3: Implement the minimal gate change**

In `src/dllmain.cpp`, in `Wrp81IsAuthorizedFallbackClass`, add `|| std::wcscmp(className, L"ForegroundStaging") == 0` to the wide-string comparison and the identical comparison to the resolved-atom comparison. Change no other code.

- [x] **Step 4: Run the focused test and observe GREEN**

Run the Step 2 driver. Expected: `BUILD_EXIT=0`, `FOREGROUND_RETRY` showing both authorized retries and both negatives rejected, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0`, `TEST_EXIT=0`. After review, the `FOREGROUND_RETRY` line was expanded to print the negative results too; the line above is from the revised test. The earlier RED line predates only that logging change.

- [x] **Step 5: Run the full suite**

Run `make all tools tests` then the nine test executables with their existing arguments. Expected: `MAKE_ALL_TOOLS_TESTS_EXIT=0`, all nine tools `EXIT=0`, `NONZERO_TOOLS=0`. Archive exact output to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_foregroundstaging_20261124.txt`.

### Task 2: Exact build chain, disposable Sandbox, documentation

**Files:**
- Modify: `docs/real-target-report.md`, `docs/superpowers/plans/ledger-wrp81.md`

**Interfaces:**
- Consumes: Task 1's GREEN build and `sandbox\wrp81_sandbox.wsb`, `sandbox\run_wrp81_sandbox.ps1`, existing payload flow.
- Produces: exact transcripts and SHA-256 hashes; final honest verdict in report and ledger.

- [x] **Step 1: Run the exact build chain and record hashes**

Run exactly:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe
& $make dist sandbox-payload
```

Expected: `MAKE_TOOLS_EXIT=0`, `PATCH: ALL_OK`, `PE_PATCH_EXIT=0`, `MAKE_DIST_SANDBOX_EXIT=0`. Record SHA-256 for `wrp81.dll`, `sandbox\payload\wrp81.dll`, `explorer_wrp.exe`, `sandbox\payload\explorer.exe`, `sandbox\run_wrp81_sandbox.ps1`, `sandbox\payload\run_wrp81_sandbox.ps1`, and archive the exact output to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_build_foregroundstaging_20261124.txt`.

- [x] **Step 2: Run disposable Windows Sandbox only**

Archive the prior `sandbox\output` files, delete `sandbox_summary.txt` / `wrp81.log` / `desktop_capture.bmp`, close any prior Sandbox processes, then launch `C:\Windows\System32\WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb` and wait for exit. Never start `explorer.exe` on the host.

- [x] **Step 3: Extract exact outcome evidence**

From `sandbox\output\sandbox_summary.txt`, capture `LAUNCH_PID`, `TARGET_EXITED`, `EXPLORER_PROCESS`, `WIN_ENUM TRAY_OWNED_BY_TARGET`, `EVENTLOG_COUNT`, `WER_FILE_COUNT`, `RUN_COMPLETE`, `SHUTDOWN_EXIT`, and host `SANDBOX_PROCESSES`. From `sandbox\output\wrp81.log`, split on both real CRLF and literal `\r\n`, then extract the `ForegroundStaging` guard/fallback lines and compute `LOG_RAISE_FAIL_FAST_COUNT`, `LOG_80270233_COUNT`, `LOG_80070005_COUNT`, and any remaining `NULL err=5` calls. Archive to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_foregroundstaging_20261124.txt`.

- [x] **Step 4: Report the result honestly**

Append a new subsection to `docs/real-target-report.md` and a new numbered ledger entry to `docs/superpowers/plans/ledger-wrp81.md`. Both must contain exact commands, exact observed output, the six hashes, and the explicit answer to: did `LOG_RAISE_FAIL_FAST_COUNT` reach 0, and did `LAUNCH_PID` stay alive without a Winlogon stock-shell restart? If acceptance still failed, say so and identify the next observed blocker without broadening the gate further. Do not claim Windows 8.1 shell success.

#### Execution evidence (2026-11-24)

- Task 1 GREEN, same focused driver: `FOREGROUND_RETRY atom=49463 resolved=1 name=ForegroundStaging atomHwnd=0000000000000000 atomErr=1400 stringHwnd=00000000006c0ade stringClass=1 fgTypoHwnd=0000000000000000 fgTypoErr=5 workerTypoHwnd=0000000000000000 workerTypoErr=5 otherAtomHwnd=0000000000000000 otherAtomErr=5`, then `SERVICE_PROVIDER_SELF_GPA install=0 state=3 gpa=00007ffba2c61840->00007ffba2c61840`, `CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0`, `TEST_EXIT=0`. After review, the `FOREGROUND_RETRY` line was expanded to print the negative results too; the line above is from the revised test. The earlier RED line predates only that logging change.
- Task 1 full suite: `MAKE_ALL_TOOLS_TESTS_EXIT=0`, all nine tools `EXIT=0`, `NONZERO_TOOLS=0`; transcript `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_foregroundstaging_20261124.txt`, `OUTPUT_LINES=109`.
- Task 2 build chain: `MAKE_TOOLS_EXIT=0`, `PATCH: TLS_PATCH=OK tls_rva=0x20BC0 callbacks_rva=0x2E000 callbacks_va=0x37A89E000`, `PATCH: ALL_OK`, `PE_PATCH_EXIT=0`, `MAKE_DIST_SANDBOX_EXIT=0`; transcript `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_build_foregroundstaging_20261124.txt`. Hashes: DLL/payload `9656172A89CF513B09D1FD5B96F93218B001DB791E756B48B4299533FA32C8DB`, patched explorer/payload `28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, harness root/payload `4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F`.
- Task 2 Sandbox: `SANDBOX_LAUNCH_PID=11416`, `SANDBOX_EXIT=0`, `LAUNCH_PID=4988`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `EXPLORER_PROCESS pid=3324 parent=2388 cmd=explorer.exe`, `RUN_COMPLETE=1`, `SHUTDOWN_EXIT=0`, `SANDBOX_PROCESSES=0`; transcript `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_foregroundstaging_20261124.txt`.
- Exact foreground evidence: `guard CreateWindowInBand class=ForegroundStaging ... band=16 ... -> 0000000000000000 err=5`, `CreateWindowInBand fallback invoked class=ForegroundStaging band=16`, `CreateWindowInBand fallback class=ForegroundStaging ... -> 0000000000020180 err=183`. All three `NULL err=5` calls were retried; `LOG_NULL_ERR5_COUNT=3`.
- Requested answer: `LOG_RAISE_FAIL_FAST_COUNT=1` did NOT drop to 0. `LOG_80270233_COUNT=1`, `LOG_80070005_COUNT=0`; residual is `raise-fail-fast code=0x80270233 ... hresult=0x80070057` with `windows.immersiveshell.serviceprovider.dll` stack frames. `LAUNCH_PID=4988` did NOT stay alive; Winlogon restarted the stock shell and two Winlogon 1002 records were observed.
- Verdict: authorized fallback behavior proven; Sandbox acceptance FAILED; no further broadening attempted; `RaiseFailFastException` still log-and-forward. No Windows 8.1 shell success claimed and no host `explorer.exe` launch. Exact evidence is in `docs\real-target-report.md` §12 and ledger entry 179.

