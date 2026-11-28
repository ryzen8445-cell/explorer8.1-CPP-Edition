# Serviceprovider `vtable+0x28` ABI Probe Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move the narrow log-only inline trampoline from the never-reached pcshell call site to the executed `windows.immersiveshell.serviceprovider.dll` `vtable+0x28` call, capture the exact runtime target returning `0x80070057`, decompile it, and document the root cause.

**Architecture:** Add a dedicated serviceprovider probe next to the existing pcshell probe: pure formatter and patch builder, a log-and-forward hook, and an independent loader-notification installer. The six-byte indirect guard-dispatch call is replaced by a near call plus NOP into an `AllocateNearStub` page that jumps to the hook; the hook forwards all incoming registers unchanged. No behavior is suppressed or rewritten.

**Tech Stack:** w64devkit GCC 16.2.0 / GNU Make 4.4.1, C++20, x64 Win32 SDK, REA/Ghidra 12.2, disposable Windows Sandbox.

**Spec:** `docs/superpowers/specs/2026-11-25-serviceprovider-vtable28-probe-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via `Makefile`; C++20; x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h`, plus standard C++ headers shipped with w64devkit.
- No Visual Studio, MSVC, `.sln`, `.vcxproj`, or MSVC `#pragma comment(linker, ...)`.
- Zero dependencies: no MinHook, detours, third-party hooking library, ATL, WRL, or COM framework.
- All code hooking remains direct export overrides plus manual IAT/vtable/code patching via `VirtualProtect`.
- Every exported forwarder in `wrp81.def` stays `ExportName = realdll.ExportName`; no whole-system-DLL shadow stub; `CoCreateInstance` stays intercepted, not forwarded.
- COM wrappers use `STDMETHODCALLTYPE`, SDK vtable order, `override`, and no `CINTERFACE`.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- Do not claim Windows 8.1 shell success unless a real Windows 8.1 x64 `explorer.exe` was run and observed.
- Every verification report states the exact command and exact observed output. Logs go beside the DLL: `wrp81.log`.
- The workspace is not a git repository. Replace all commit/BASE/HEAD steps with file snapshots under the SDD workspace and `git diff --no-index` review packages.
- No host `explorer.exe` launch. The only authorized run is via `C:\Windows\System32\WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb`.
- No suppression, HRESULT rewrite, context mutation, broader class gate, interface synthesis, or unrelated IID proxying.

## Review Focus

- **Exact signature drift.** A wrong byte would patch unrelated code. Task 1 pins `FF 15 A7 5A 08 00` as a literal and checks the replacement opcode/NOP/landing.
- **Unreachable rel32.** A far stub would silently produce a wrong call target. Task 1 uses reachable stub `0x1800196A1` from next-instruction `0x1800096A1`, delta `0x10000`.
- **Wrong runtime attribution.** Printing the wrong module or RVA would send REA to the wrong function. Task 1 pins the exact formatter substrings for `component_this`, `vtable`, `target_fn=module+RVA`, `target`, and `hr`.
- **Terminal signature mismatch.** A failed patch must never be retried or partially applied. Task 3 implements independent state `0/2/1/3`; Task 4 verifies `serviceprovider probe installed` appears exactly once and no mismatch line appears.
- **Wrong decompilation target.** An inferred static address must not be substituted for the logged target. Task 5 parses the runtime `target_fn=<module>+0x<RVA>` line before opening REA and records the exact Evidence IDs.

---

### Task 1: RED test and Makefile target

**Files:**
- Create: `tools/test_serviceprovider_vtable28_probe.cpp`
- Modify: `Makefile`
- Test: `tools/test_serviceprovider_vtable28_probe.exe`

**Interfaces:**
- Consumes: no production exports yet; RED is missing exports.
- Produces: build target `tools/test_serviceprovider_vtable28_probe.exe`; exact test command and expected RED output for later tasks.

- [x] **Step 1: Create the SDD workspace and pre-task snapshots**

Create `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\` with `snapshots\task-1-before\`, `reports\`, and `reviews\`. Snapshot the current `Makefile`, `wrp81.def`, `src\dllmain.cpp`, and `src\diagnostic_classes.h` into `snapshots\task-1-before\` before editing.

- [x] **Step 2: Write the failing test**

Create `tools/test_serviceprovider_vtable28_probe.cpp`. It must mirror this snapshot layout locally:

```cpp
struct Wrp81ServiceProviderProbeSnapshot {
    ULONG_PTR componentThis;
    ULONG_PTR vtable;
    ULONG_PTR targetFn;
    LONG hr;
    char module[128];
    ULONG_PTR moduleRva;
};
```

Assertions, all derived from hand-checked literals:

```cpp
// RED: missing Wrp81FormatServiceProviderProbeDiagnostic export.
// After Task 2: missing Wrp81BuildServiceProviderProbePatch export.
// After Task 3: missing Wrp81InstallServiceProviderProbe export.
// GREEN: SP_PROBE_TEST_EXIT=0.

snapshot.componentThis = 0x1111;
snapshot.vtable = 0x2222;
snapshot.targetFn = 0x18000969B;
snapshot.hr = static_cast<LONG>(0x80070057u);
std::memcpy(snapshot.module, "windows.immersiveshell.serviceprovider.dll",
            sizeof("windows.immersiveshell.serviceprovider.dll"));
snapshot.moduleRva = 0x969B;

// Formatter must contain:
//   component_this=0x0000000000001111
//   vtable=0x0000000000002222
//   target_fn=windows.immersiveshell.serviceprovider.dll+0x969B
//   target=0x000000018000969B
//   -> hr=0x80070057

builder(0x18000969B, 0x1800196A1, expected, replacement);

// expected == { 0xFF, 0x15, 0xA7, 0x5A, 0x08, 0x00 }
// replacement[0] == 0xE8
// replacement[5] == 0x90
// rel32 from replacement+1 == 0x00010001
// 0x18000969B + 5 + rel32 == 0x1800196A1
```

On any failure print `FAIL: <reason>` and `SP_PROBE_TEST_EXIT=1`; on success print `SP_PROBE_TEST_EXIT=0` and return 0.

- [x] **Step 3: Add Makefile target and tests entry**

Add a rule for `tools/test_serviceprovider_vtable28_probe.exe` depending on `tools/test_serviceprovider_vtable28_probe.cpp`, and add it to both `tests` and `clean`.

- [x] **Step 4: Run RED and verify it fails for the right reason**

Run:

```powershell
$ErrorActionPreference = 'Stop'
$make = 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools/test_serviceprovider_vtable28_probe.exe | Out-Null
'BUILD_EXIT=' + $LASTEXITCODE
& '.\tools\test_serviceprovider_vtable28_probe.exe'
'PROBE_TEST_EXIT=' + $LASTEXITCODE
```

Expected output:

```text
BUILD_EXIT=0
FAIL: missing Wrp81FormatServiceProviderProbeDiagnostic export
SP_PROBE_TEST_EXIT=1
PROBE_TEST_EXIT=1
```

- [x] **Step 5: Build review package, review, and record**

Create a fresh reviewer package using `git diff --no-index` against `snapshots\task-1-before`, dispatch a fresh general-purpose reviewer, and save its verdict to `reports\task-1-review.md`. Do not proceed until the reviewer reports no Critical/Important findings that change the test contract.

---

### Task 2: Snapshot struct, formatter, and patch builder

**Files:**
- Modify: `src/diagnostic_classes.h`
- Modify: `src/dllmain.cpp`
- Modify: `wrp81.def`
- Test: `tools/test_serviceprovider_vtable28_probe.exe`

**Interfaces:**
- Consumes: Task 1 test and Makefile target.
- Produces:
  - `struct Wrp81ServiceProviderProbeSnapshot` in `src/diagnostic_classes.h` with fields in this order: `componentThis`, `vtable`, `targetFn`, `hr`, `module[128]`, `moduleRva`.
  - `size_t WINAPI Wrp81FormatServiceProviderProbeDiagnostic(const Wrp81ServiceProviderProbeSnapshot* snapshot, char* out, size_t outSize) noexcept`
  - `void WINAPI Wrp81BuildServiceProviderProbePatch(ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[6], BYTE replacement[6]) noexcept`
  - Exports for both pure helpers in `wrp81.def`.

- [x] **Step 1: Add the production snapshot struct**

Add `Wrp81ServiceProviderProbeSnapshot` to `src/diagnostic_classes.h` with the exact field order above. Keep `Wrp81SiteProbeSnapshot` unchanged.

- [x] **Step 2: Implement the formatter**

In `src/dllmain.cpp`, implement `Wrp81FormatServiceProviderProbeDiagnostic`. It must produce:

```text
wrp81: sp-probe component_this=0x%016llX vtable=0x%016llX target_fn=%s+0x%llX target=0x%016llX -> hr=0x%08lX\r\n
```

Use the same bounded-`snprintf` return convention as `Wrp81FormatSiteProbeDiagnostic`; `%s` uses `snapshot->module`.

- [x] **Step 3: Implement the patch builder**

In `src/dllmain.cpp`, implement `Wrp81BuildServiceProviderProbePatch`:

- expected bytes: `FF 15 A7 5A 08 00`
- replacement: `E8`, little-endian `INT32(stub - (callSite + 5))`, `90` — `callSite + 5` is the E8 displacement base and pushed return address; the trailing `0x90` occupies that address (VEH-corrected; see `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\progress.md`)
- no memory writes, no `VirtualProtect`, no logging.

- [x] **Step 4: Export the two pure helpers**

Add only `Wrp81FormatServiceProviderProbeDiagnostic` and `Wrp81BuildServiceProviderProbePatch` to `wrp81.def`. Do not add the installer yet; Task 2 must remain partial GREEN.

- [x] **Step 5: Run the test and verify partial GREEN**

Run the Task 1 command. Expected output includes:

```text
BUILD_EXIT=0
FAIL: missing Wrp81InstallServiceProviderProbe export
SP_PROBE_TEST_EXIT=1
PROBE_TEST_EXIT=1
```

Also confirm the formatter line contains all five substrings pinned in Task 1 and that no formatter assertion failed first.

- [x] **Step 6: Build review package, review, and record**

Create a fresh reviewer package against `snapshots\task-2-before` (copied from the end state of Task 1), dispatch a fresh reviewer, and save its verdict to `reports\task-2-review.md`.

---

### Task 3: Hook, installer, and loader wiring

**Files:**
- Modify: `src/dllmain.cpp`
- Modify: `wrp81.def`
- Test: `tools/test_serviceprovider_vtable28_probe.exe`

**Interfaces:**
- Consumes: Task 2 snapshot struct, formatter, patch builder, existing `WriteCheckedCodeBytes`, `AllocateNearStub`, `Wrp81LogMessage`, `Wrp81FlushLog`, `Wrp81DllNotification`, and `Wrp81InstallServiceProviderHooks`.
- Produces: `BOOL WINAPI Wrp81InstallServiceProviderProbe(HMODULE module) noexcept` and its export in `wrp81.def`.

- [x] **Step 1: Implement the log-and-forward hook**

Add `static LONG WINAPI Wrp81ServiceProviderProbeHook(ULONG_PTR componentThis, ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4) noexcept`.

It must:

1. Read `vtable = *(ULONG_PTR*)componentThis` and `targetFn = *(ULONG_PTR*)(vtable + 0x28)`.
2. Resolve `targetFn` to `module leaf + RVA` with `GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, ...)` and `GetModuleFileNameA`; initialize `module` to `"?"` and `moduleRva` to 0 when resolution fails.
3. Call the target as a four-argument `LONG (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR)` with `(componentThis, arg2, arg3, arg4)` so `RCX/RDX/R8/R9` are unchanged.
4. Store the returned `LONG` in `snapshot.hr`, emit one formatter line via `Wrp81LogMessage`, call `Wrp81FlushLog`, and return the same value.

No HRESULT rewrite, no exception mutation, no nulling of registers, and no fallback behavior.

- [x] **Step 2: Implement the installer**

Add `extern "C" BOOL WINAPI Wrp81InstallServiceProviderProbe(HMODULE module) noexcept` with independent `static volatile LONG g_serviceProviderProbeState` using `0` untried, `2` in progress, `1` installed, `3` terminal failure.

It must:

1. Return `prior == 1` immediately if state is already non-zero.
2. Fail terminally on `module == nullptr` or `0x969B + 6 > SizeOfImage`.
3. Allocate a near stub with `AllocateNearStub(moduleBase + 0x969B)`.
4. Write the 14-byte absolute jump (`FF 25 00000000` + hook address) into the stub and flush the instruction cache.
5. Build expected/replacement with `Wrp81BuildServiceProviderProbePatch` and call `WriteCheckedCodeBytes` on the six-byte site.
6. On signature mismatch, log `wrp81: serviceprovider probe install FAILED (signature MISMATCH)` and set state `3` without patching.
7. On success, log `wrp81: serviceprovider probe installed stub=%p` and set state `1`.

- [x] **Step 3: Wire the loader notification**

In the `serviceProvider` branch of `Wrp81DllNotification`, call `Wrp81InstallServiceProviderProbe(module)` after `Wrp81InstallServiceProviderHooks(module)`. Do not modify the `twinui` branch or add an already-loaded module path.

- [x] **Step 4: Export the installer**

Add `Wrp81InstallServiceProviderProbe` to `wrp81.def`. Leave all existing forwarders unchanged.

- [x] **Step 5: Run full GREEN**

Run the Task 1 command. Expected output:

```text
BUILD_EXIT=0
PROBE_EXPORT=<non-null formatter> <non-null builder> <non-null installer>
SP_PROBE_TEST_EXIT=0
PROBE_TEST_EXIT=0
```

The exact export-print label is whatever the Task 1 test uses; it must show all three pointers non-null.

- [x] **Step 6: Run the whole test suite**

Run:

```powershell
$ErrorActionPreference = 'Stop'
$make = 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools tests 2>&1 | Out-Null
'MAKE_ALL_TOOLS_TESTS_EXIT=' + $LASTEXITCODE
$tests = @(
    'tools\test_settingsync_policy.exe','tools\test_delay_import_patch.exe',
    'tools\test_desktop_creation_check.exe','tools\test_taskbar_com_proxy.exe',
    'tools\test_apvisual_stub.exe','tools\test_dcomp_create_device.exe',
    'tools\test_diagnostic_classes.exe','tools\test_raise_fail_fast_hook.exe',
    'tools\test_pcshell_site_probe.exe','tools\test_serviceprovider_vtable28_probe.exe',
    'tools\test_createwindowinband_shim.exe'
)
foreach ($t in $tests) {
    if ($t -match 'test_settingsync_policy|test_delay_import_patch|test_desktop_creation_check') {
        $arg = if ($t -match 'settingsync') { 'settingsyncpolicy.dll' } else { 'explorer.exe' }
        & ('.\\' + $t) $arg | Out-Null
    } else {
        & ('.\\' + $t) | Out-Null
    }
    'TEST=' + $t + ' EXIT=' + $LASTEXITCODE
}
```

Expected: `MAKE_ALL_TOOLS_TESTS_EXIT=0` and every `TEST=... EXIT=0`. Record any pre-existing usage-only failure by name if the argument branch is omitted.

- [x] **Step 7: Build review package, review, and record**

Create a fresh reviewer package against `snapshots\task-3-before`, dispatch a fresh reviewer, and save its verdict to `reports\task-3-review.md`. The reviewer must specifically check that the hook forwards all four registers and never changes the returned HRESULT.

---

### Task 4: Build and disposable Sandbox run

**Files:**
- No source changes.
- Create: `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\reports\task-4-report.md`

**Interfaces:**
- Consumes: GREEN DLL from Task 3.
- Produces: authoritative `sandbox\output\wrp81.log`, `sandbox_summary.txt`, payload hashes, and probe line for Task 5.

- [x] **Step 1: Snapshot and build**

Snapshot all Task 3 files into `snapshots\task-4-before`. Run exactly:

```powershell
$ErrorActionPreference = 'Stop'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools | Out-Null
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload | Out-Null
'BUILD_EXIT=' + $LASTEXITCODE
```

Expected: `PATCH: ALL_OK` and `BUILD_EXIT=0`. Record exact patch lines and payload SHA-256 hashes.

- [x] **Step 2: Clear prior Sandbox output**

```powershell
$ErrorActionPreference = 'Stop'
$out = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output'
foreach ($f in @('sandbox_summary.txt','wrp81.log','desktop_capture.bmp')) {
    Remove-Item -LiteralPath (Join-Path $out $f) -Force -ErrorAction SilentlyContinue
}
'OUTPUT_CLEARED=1'
```

- [x] **Step 3: Run only disposable Windows Sandbox**

Run in the foreground with tool timeout `900000` ms:

```powershell
$ErrorActionPreference = 'Stop'
$wsb = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb'
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id
$p.WaitForExit()
'SANDBOX_COMPLETE=' + $p.HasExited
'SANDBOX_EXIT=' + $p.ExitCode
```

Never run wrapped `explorer.exe` on the host.

- [x] **Step 4: Verify guard and probe capture**

```powershell
$ErrorActionPreference = 'Stop'
$out = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output'
$summary = Get-Content -LiteralPath (Join-Path $out 'sandbox_summary.txt')
$log = Get-Content -LiteralPath (Join-Path $out 'wrp81.log')
'GUARD_FAIL_NOT_SANDBOX_COUNT=' + @($summary | Where-Object { $_ -match 'GUARD_FAIL_NOT_SANDBOX=1' }).Count
'RUN_COMPLETE_COUNT=' + @($summary | Where-Object { $_ -match '^RUN_COMPLETE=1$' }).Count
'SP_PROBE_INSTALLED_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: serviceprovider probe installed' }).Count
'SP_PROBE_MISMATCH_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: serviceprovider probe install FAILED' }).Count
'SP_PROBE_LINE_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: sp-probe component_this=' }).Count
'SP_PROBE_EINVAL_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: sp-probe .*-> hr=0x80070057' }).Count
$log | Where-Object { $_ -match 'wrp81: sp-probe component_this=' } | Select-Object -First 8
```

Acceptance: guard `0`, `RUN_COMPLETE_COUNT=1`, `SP_PROBE_INSTALLED_COUNT=1`, `SP_PROBE_MISMATCH_COUNT=0`, and `SP_PROBE_LINE_COUNT>=1`. If `SP_PROBE_LINE_COUNT=0`, report BLOCKED and do not invent a target.

- [x] **Step 5: Record exact evidence and review**

Save exact commands, outputs, hashes, and first probe lines to `reports\task-4-report.md`. Dispatch a fresh reviewer to check that no host launch occurred and that no source file changed.

---

### Task 5: REA decompilation and documentation

**Files:**
- Modify: `docs\real-target-report.md` (append `### 12.13`)
- Modify: `docs\superpowers\plans\ledger-wrp81.md` (append entry `186`)
- Create: `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\reports\task-5-report.md`

**Interfaces:**
- Consumes: first runtime `wrp81: sp-probe ...` line with `target_fn=<module>+0x<RVA>` and `hr` from Task 4.
- Produces: Evidence IDs, snapshot/export paths, section `12.13`, ledger `186`, and a no-claim verdict.

- [x] **Step 1: Parse the logged target without inference**

Run:

```powershell
$ErrorActionPreference = 'Stop'
$log = Get-Content -LiteralPath 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
$line = @($log | Where-Object { $_ -match 'wrp81: sp-probe component_this=' } | Select-Object -First 1)[0]
if ($null -eq $line) { 'PROBE_LINE=MISSING' } else { 'PROBE_LINE=' + $line }
```

If missing, document the negative result exactly as in Task 5 of the prior probe and skip all REA calls. Do not substitute the fail-fast HRESULT.

- [x] **Step 2: Resolve the logged module path and identity**

From the logged leaf, use the corresponding exact path under `C:\Windows\System32\`. Record `Get-FileHash` SHA-256 and version info. If the leaf is not recognized, report UNKNOWN and stop rather than guessing.

- [x] **Step 3: Open the exact target module in REA/Ghidra**

Use Code Mode `execute` with REA tools:

```js
await tools.rea.binary_session({});
await tools.rea.open_binary({path: <resolved path>, provider_id: 'ghidra', snapshot_path: 'C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_rea_snapshot_serviceprovider_target_20261125.json'});
await tools.rea.binary_overview({});
```

Compute `VA = image_base + logged_RVA` and record the observed image base.

- [x] **Step 4: Decompile the exact RVA**

Run `resolve_containing_procedure({address: VA})`, then `procedure_pseudo_code({procedure: <resolved>, detail:'complete'})` and `procedure_assembly({procedure:<resolved>})`. Record every Evidence ID and the exact lines that produce or propagate `0x80070057`. Use `procedure_callers` only if needed; never claim indirect callers are absent when coverage is unknown.

- [x] **Step 5: Export Evidence and close cleanly**

```js
await tools.rea.export_evidence_bundle({path:'C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_evidence_serviceprovider_target_20261125.json', overwrite:true});
await tools.rea.close_binary({snapshot_path:'C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_rea_closed_serviceprovider_target_20261125.json', overwrite:true});
const s = await tools.rea.binary_session({detail:'summary'});
```

Record exact bytes/records and `open=false`, `cleanup_pending=false`.

- [x] **Step 6: Append documentation**

Append `### 12.13` with subsections: scope and exact commands; TDD/build evidence; Sandbox probe capture; REA decompilation and Evidence IDs; Observation / Inference / Unknown labels; root-cause verdict; no-claim statement. Append a single dense ledger entry `186` ending with the no-claim statement. Never claim shell success.

- [x] **Step 7: Verify and review**

Use foreground PowerShell with `$ErrorActionPreference = 'Stop'` to count `SECTION_12_13_COUNT`, `LEDGER_186_COUNT`, key evidence IDs, and source integrity. Dispatch a fresh reviewer to check for invented targets, mislabeled HRESULTs, and shell-success claims. Save verdict to `reports\task-5-review.md`.

---

### Task 6: RED test for `twinui.dll+0x8750E` vtable `+0x38` diagnostic

**Files:** Create `tools/test_twinui_vtable38_probe.cpp`; modify `Makefile`; test `tools/test_twinui_vtable38_probe.exe`.

**Interfaces:** Consumes the REA-observed literal `FF 15 D4 AC 40 00` at `twinui.dll+0x8750E`; produces the pinned RED contract for formatter, patch builder, and installer exports.

- [x] Snapshot `Makefile`, `wrp81.def`, `src\dllmain.cpp`, `src\diagnostic_classes.h` into `snapshots\task-6-before`.
- [x] Write the failing test with hand-derived snapshot layout, formatter substrings, and patch-builder rel32 `0x00010001` for `callSite=0x18008750E`, `stub=0x180097514`.
- [x] Add the Makefile rule, `tests`, and `clean` entries.
- [x] Run RED: `BUILD_EXIT=0`, `FAIL: missing Wrp81FormatTwinuiVtable38ProbeDiagnostic export`, `TWINUI38_PROBE_TEST_EXIT=1`.
- [x] Snapshot `task-6-after` and record exact output in `reports\task-6-report.md`.

### Task 7: Pure helpers, hook, installer, loader wiring, GREEN

**Files:** Modify `src\diagnostic_classes.h`, `src\dllmain.cpp`, `wrp81.def`; test `tools/test_twinui_vtable38_probe.exe`.

**Interfaces:** Consumes Task 6 RED test; produces `Wrp81TwinuiVtable38ProbeSnapshot`, formatter, patch builder, log-and-forward hook, and state-guarded installer with independent `0/2/1/3` state.

- [x] Add the snapshot struct with exact field order and offsets.
- [x] Implement formatter and patch builder; export all three new symbols without changing forwarders.
- [x] Implement hook: read `DAT` from `RCX`, `vtable=[DAT]`, `target=[vtable+0x38]`, resolve `module+RVA`, log `dat/rcx/vtable/target_fn/target/rdx_hwnd/r8/r9/hr`, call target with all four incoming argument registers unchanged, return original `EAX`.
- [x] Add `twinui.dll` recognition to `Wrp81DllNotification` and call the installer from the existing already-loaded module path. Ruling recorded in `progress.md`: necessary because the runtime target is not the already-watched `twinui.pcshell.dll`.
- [x] Run the new test GREEN and the whole suite; every test must exit 0.

### Task 8: Build and disposable Sandbox run

**Files:** No source changes; create `reports\task-8-report.md`.

- [x] Run `make tools`, `.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe`, `make dist sandbox-payload`; record exact patch lines and hashes.
- [x] Clear prior output and run only `WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb`.
- [x] Verify `RUN_COMPLETE=1`, installer line exactly once, no signature mismatch, and at least one `wrp81: twinui38-probe ... -> hr=0x80070057` line with a logged `target_fn=<module>+0x<RVA>`.

### Task 9: Decompile logged target, document, review

**Files:** Modify `docs\real-target-report.md` (append `### 12.15`), `docs\superpowers\plans\ledger-wrp81.md` (append entry `188`), create `reports\task-9-report.md`.

- [x] Parse the logged `target_fn=<module>+0x<RVA>` without inference; resolve exact module path and SHA-256.
- [x] Open that module in REA/Ghidra, decompile resolved procedure and assembly, investigate the `0x80070057` source; exact runtime producer remains Unknown as ledgered in `progress.md`.
- [x] Export Evidence bundle, close session cleanly, record exact commands/outputs/Evidence IDs.
- [x] Append documentation and ledger entry with Observation / Inference / Unknown labels and no shell-success claim.
- [x] Dispatch one fresh whole-work reviewer; fix Critical/Important findings with RED→GREEN, ledger minors.
