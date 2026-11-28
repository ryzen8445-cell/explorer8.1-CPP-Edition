# Narrow WindowManagementEvents ordinal-2564 correction Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Apply the approved narrow `WindowManagementEvents` success override at the USER32 ordinal-2564 boundary and observe the Sandbox result.

**Architecture:** Reuse the existing exported pure decision helper and delay-import hook. The helper becomes the exact predicate; the hook calls the real target first, logs real evidence, then applies `SetLastError(0)` and `return 1` only for the predicate. Other calls remain byte-for-byte forwarded.

**Tech Stack:** C++20, w64devkit GCC 16.2.0, GNU Make 4.4.1, Win32 SDK, direct delay-import IAT patching, Windows Sandbox.

**Spec:** `docs/superpowers/specs/2026-11-26-user32-ordinal2564-correction-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via a `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` plus standard C++ headers shipped with w64devkit.
- No Visual Studio, MSVC, `.sln`, `.vcxproj`, or MSVC `#pragma comment(linker, ...)`.
- No MinHook, detours, third-party hooking library, ATL, WRL, or other COM framework.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- Never shadow a whole system DLL with an incomplete stub; forward by name and patch only specific IAT slots.
- Do not launch `explorer_wrp.exe` on the host. Use only the existing disposable Windows Sandbox workflow.
- No commit or push.
- No Windows 8.1 shell-success claim.
- Logs go beside the DLL: `wrp81.log`.

## Review Focus

- Exact class match: `WindowManagementEventsX` must not override — pinned by the helper test case added in Task 2.
- Low-DWORD semantics: full return `0x0000000100000000` has `ret32==0` and must override — pinned by the helper test case added in Task 2.
- Wrong error or nonzero `ret32` must not override — pinned by the helper test cases added in Task 2.
- Non-target calls must preserve the exact real return and last error — pinned by the passthrough fake hook assertion added in Task 2.
- The ordinary boundary log must still show the real `ret` and real `err`; the override must be a separate line — pinned by the test's two log assertions in Task 2.

---

### Task 1: Record baseline

**Files:**
- Read only: `wrp81.dll`, `wrp81.def`, `src\dllmain.cpp`, `src\diagnostic_classes.h`, `Makefile`, `tools\test_user32_ordinal2564_shim.exe`

- [ ] **Step 1: Verify the locked Make version**

Run:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' --version
```

Expected: `GNU Make 4.4.1`, `Built for x86_64-w64-mingw32`.

- [ ] **Step 2: Record baseline hashes**

Run:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'wrp81.dll','wrp81.def','src\dllmain.cpp','src\diagnostic_classes.h','Makefile','tools\test_user32_ordinal2564_shim.exe' | ForEach-Object { 'HASH=' + $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
```

Expected: unchanged from the observed log-first artifact hashes.

### Task 2: RED test for narrow override

**Files:**
- Modify: `tools\test_user32_ordinal2564_shim.cpp`

**Interfaces:**
- Consumes: exported `Wrp81ShouldOverrideOrdinal2564(const Wrp81Ordinal2564Snapshot*)` and `Wrp81Ordinal2564LogHook(HWND, UINT)`.
- Produces: failing assertion proving the current always-false helper/forwarding hook does not implement the approved override.

- [ ] **Step 1: Change the decision-helper expectations**

Replace the four all-false cases with cases whose expected results are:

```text
TRUE  WindowManagementEvents, ret=0, error=87, opcode=0x67
TRUE  WindowManagementEvents, ret=0x0000000100000000, error=87
TRUE  WindowManagementEvents, ret=0, error=87, opcode=0x01
FALSE WindowManagementEventsX, ret=0, error=87
FALSE Wrp81OtherWindowClass, ret=0, error=87
FALSE WindowManagementEvents, ret=0, error=5
FALSE WindowManagementEvents, ret=1, error=87
```

Set `snapshot.opcode` from each case and compare `shouldOverride(&snapshot)` to `expected`. Print one line `OVERRIDE_CASES_MATCHED=<count>` and fail on the first mismatch.

- [ ] **Step 2: Add a passthrough fake and non-target hook assertion**

Add a fake real function that increments a separate call counter, returns `0x123456789ABCDEF0ULL`, and sets `ERROR_ACCESS_DENIED`. Create a window of a different class, set that fake as the real seam, call the hook with opcode `0x67`, and assert the hook returns the exact fake value and last error `5`. Reset the seam to `nullptr` and destroy the window.

- [ ] **Step 3: Change the target hook assertion**

Keep the existing `WindowManagementEvents` fake that returns `0` and sets `87`. After the call, assert:

```text
g_fakeCalls == 1
hookRet == 1
hookError == 0
log contains ordinary line with class=WindowManagementEvents opcode=0x00000067 ret=0x0000000000000000 ret32=0x00000000 err=87
log contains wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000067 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
```

Print the existing `HOOK_RET/HOOK_ERROR/FAKE_CALLS/FAKE_OPCODE` line and reset the seam at the end.

- [ ] **Step 4: Run RED**

Run:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests
& .\tools\test_user32_ordinal2564_shim.exe
```

Expected: build succeeds; test fails on the first target override case because the current helper returns `FALSE`.

### Task 3: GREEN production change

**Files:**
- Modify: `src\dllmain.cpp:1961-2039`

**Interfaces:**
- Consumes: `Wrp81Ordinal2564Snapshot` and the existing log formatter.
- Produces: exact override predicate and hook return behavior used by Task 2.

- [ ] **Step 1: Implement the exact predicate**

Change `Wrp81ShouldOverrideOrdinal2564` from always-`FALSE` to:

```cpp
snapshot != nullptr &&
std::strcmp(snapshot->className, "WindowManagementEvents") == 0 &&
static_cast<DWORD>(snapshot->ret) == 0 &&
snapshot->error == ERROR_INVALID_PARAMETER
```

No opcode condition. No HRESULT/object/vtable/COM mutation.

- [ ] **Step 2: Apply the override after the ordinary log line**

In `Wrp81Ordinal2564LogHook`, after formatting/logging the ordinary boundary line, call `Wrp81ShouldOverrideOrdinal2564(&snapshot)`. If it returns `TRUE`, log one bounded line with exact prefix `wrp81: ord2564 override applied`, include `class`, `opcode`, `ret32`, `err`, and the final `ret=0x0000000000000001 err=0`, flush, `SetLastError(0)`, and return `1`. Otherwise keep the existing `SetLastError(error); return ret;`.

- [ ] **Step 3: Run GREEN**

Run:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests
& .\tools\test_user32_ordinal2564_shim.exe
```

Expected: build succeeds and test prints `USER32_ORDINAL2564_SHIM_TEST_EXIT=0`. Do not edit the test after RED.

### Task 4: Regression, payload, and disposable Sandbox run

**Files:**
- Build outputs: `wrp81.dll`, `explorer_wrp.exe`, `dist\`, `sandbox\payload\`, `sandbox\output\`

- [ ] **Step 1: Run the full tool suite**

Run the same 15-tool loop used in the log-first phase with `make all tests` first. Expected: `MAKE_ALL_TESTS_EXIT=0`, every tool `EXIT=0`, `NONZERO_TOOLS=0`.

- [ ] **Step 2: Build payload**

Run in order:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools
& .\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload
```

Expected: `PATCH: ALL_OK` and all copy operations succeed. Do not launch `explorer_wrp.exe` on the host.

- [ ] **Step 3: Run exactly one disposable Sandbox session**

Archive and clear prior `sandbox\output` artifacts, then launch only `C:\Windows\System32\WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb`. Expected: `USER=WDAGUtilityAccount`, `GUARD_FAIL_NOT_SANDBOX_COUNT=0`, `RUN_COMPLETE=1`, `SANDBOX_EXIT=0`.

- [ ] **Step 4: Extract the evidence**

From `sandbox\output\wrp81.log`, count and print:

```text
ord2564 hook installed
ord2564 hwnd=
ord2564 override applied
raise-fail-fast code=0x80270233
PerformDelayedInitialization
hr=0x80070057
```

From `sandbox\output\sandbox_summary.txt`, print target pid, command line, exit code, log size, and run-complete lines. Record every line verbatim; absence of a marker is an observed result, not a failure to be hidden.

### Task 5: Documentation and final verification

**Files:**
- Append: `docs\real-target-report.md`
- Append: `docs\superpowers\plans\ledger-wrp81.md`

- [ ] **Step 1: Append exact evidence**

Append a new report subsection and ledger entry `199` with exact baseline, RED, GREEN, regression, payload, Sandbox, log, hash, and verdict outputs. Do not rewrite entries through `198`. Keep OBSERVED, INFERENCE, and UNKNOWN separate.

- [ ] **Step 2: Verify documentation integrity**

Run one stable check that prints subsection/ledger counts, override export presence, absence of debug prints, strict UTF-8 decode for both documents, and final artifact hashes. Expected: new subsection count `1`, ledger `199` count `1`, earlier counts unchanged, `DBG_SOURCE_COUNT=0`, strict UTF-8 OK.

## Acceptance criteria

- RED observed before the production predicate change.
- GREEN observed with no test edits after RED.
- All 15 tool executables still exit `0`.
- Payload build reports `PATCH: ALL_OK`.
- Exactly one disposable Sandbox run completed; no host launch.
- Report and ledger contain exact commands and outputs, and make no Windows 8.1 shell-success claim.
- No commit or push.
