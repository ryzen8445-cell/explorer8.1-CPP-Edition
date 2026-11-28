# Twinui 9C670 Subcall Probe Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (recommended here) or superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add signature-checked, log-only probe stubs that reveal which exact sub-call in the pinned `twinui.pcshell.dll` chain returns `0x8007139F`, then prove it with TDD, the locked build, and one disposable Windows Sandbox run.

**Architecture:** Patch eight exact call sites in `twinui.pcshell.dll` with near stubs. Each stub calls the real target first and logs a snapshot; no HRESULT, object, argument, vtable, or COM identity is changed. The `CoCreateInstance` site routes through the existing `Hooked_CoCreateInstance`, whose diagnostic target filter is extended to the exact `CLSID_StdGlobalInterfaceTable`/`IID_IGlobalInterfaceTable` pair.

**Tech Stack:** C++20, `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0), GNU Make 4.4.1, x64 Win32 SDK headers only (`windows.h`, `objbase.h`, `shlwapi.h`), direct `VirtualProtect` code patching, no third-party libraries.

**Spec:** `docs\superpowers\specs\2026-11-27-twinui-9c670-subcall-probe-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0) and GNU Make 4.4.1 via a `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` plus standard C++ headers shipped with w64devkit.
- No Visual Studio, MSVC, `.sln`, `.vcxproj`, or MSVC `#pragma comment(linker, ...)`.
- No MinHook, detours, or any third-party hooking library.
- No ATL, WRL, or other COM framework.
- All hooking uses direct export overrides plus manual IAT/vtable/code patching via `VirtualProtect`.
- Every exported forwarder stays in `wrp81.def` as `ExportName = realdll.ExportName`; `CoCreateInstance` is intercepted, not forwarded.
- COM wrappers use `STDMETHODCALLTYPE`, exact SDK vtable order, and `override`; never define `CINTERFACE`.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- No claim that the 8.1 shell works unless a real Windows 8.1 x64 `explorer.exe` was run and observed.
- Logs go beside the DLL: `wrp81.log`.
- No commit, push, new install, or dependency. There is no Git repository; append ledger entries instead.
- Exactly one new disposable Windows Sandbox run for this cycle. Never launch the payload on the host.

## Review Focus

- **Wrong pinned build:** a modified code byte must cause the installer to refuse all writes. Test: Task 1 fake module with one wrong signature; Task 3 asserts state `3` and all eight sites unchanged.
- **Snapshot layout drift:** the C++ struct and the test mirror must agree exactly. Test: Task 2 static asserts and byte-for-byte `offsetof`/`sizeof` checks.
- **Six-byte CFG call boundary:** replacing `FF 15 rel32` must leave a `0x90` at byte 5 so execution resumes on the original boundary. Test: Task 2 checks `replacement[5] == 0x90` and rel32 landing.
- **GIT CLSID missed on failure or success:** the exact CLSID/IID must be recognized and formatted for both `hr=0x00000000` and `hr=0x8007139F`. Test: Task 2 predicate and formatter assertions.
- **HRESULT/argument mutation:** production hooks must call the real target first and return its exact HRESULT. Test: Task 2 formatter preserves the supplied `hr`; Task 3 code review plus Task 4 Sandbox comparison with the pinned `0x8007139F`.

---

### Task 1: RED contract test and Makefile wiring

**Files:**
- Create: `tools\test_twinui_9c670_subcall_probe.cpp`
- Modify: `Makefile:63-71`, `Makefile:94-95`

**Interfaces:**
- Consumes: none.
- Produces: a standalone test executable that dynamically resolves six new exports from `.\wrp81.dll` and fails before they exist.

- [ ] **Step 1: Write the failing test**

Create a Windows C++ console test. Mirror `Wrp81Twinui9C670SubcallSnapshot` with these exact offsets and size:

```cpp
static_assert(sizeof(ULONG_PTR) == 8);
static_assert(offsetof(Snapshot, siteRva) == 0);
static_assert(offsetof(Snapshot, arg1) == 8);
static_assert(offsetof(Snapshot, arg2) == 16);
static_assert(offsetof(Snapshot, arg3) == 24);
static_assert(offsetof(Snapshot, arg4) == 32);
static_assert(offsetof(Snapshot, targetFn) == 40);
static_assert(offsetof(Snapshot, stateBefore) == 48);
static_assert(offsetof(Snapshot, stateAfter) == 56);
static_assert(offsetof(Snapshot, detail) == 64);
static_assert(offsetof(Snapshot, module) == 72);
static_assert(offsetof(Snapshot, moduleRva) == 200);
static_assert(offsetof(Snapshot, hr) == 208);
static_assert(sizeof(Snapshot) == 216);
```

Assert these exact contracts:

```cpp
LoadLibraryA(".\\wrp81.dll");
GetProcAddress("Wrp81FormatTwinui9C670SubcallProbeDiagnostic") != nullptr;
GetProcAddress("Wrp81BuildTwinui9C670SubcallDirect5Patch") != nullptr;
GetProcAddress("Wrp81BuildTwinui9C670SubcallIndirect6Patch") != nullptr;
GetProcAddress("Wrp81BuildTwinui9C670SubcallNearStub") != nullptr;
GetProcAddress("Wrp81GetTwinui9C670SubcallProbeState") != nullptr;
GetProcAddress("Wrp81InstallTwinui9C670SubcallProbe") != nullptr;
GetProcAddress("Wrp81IsPcshellDiagnosticTarget") != nullptr;
GetProcAddress("Wrp81FormatPcshellCoCreateDiagnostic") != nullptr;
std::printf("TWINUI_SUBCALL_EXPORT_OK=1\n");
```

Formatter assertions with `siteRva=0x352449`, `phase=primary1`,
`arg2=0xFF`, `arg3=0x11`, `stateBefore=0x11`, `stateAfter=0x22`,
`hr=0x8007139F`:

```cpp
Contains(line, "site=twinui.pcshell.dll+0x352449");
Contains(line, "phase=primary1");
Contains(line, "arg2=0x00000000000000FF");
Contains(line, "arg3=0x0000000000000011");
Contains(line, "state_before=0x0000000000000011");
Contains(line, "state_after=0x0000000000000022");
Contains(line, "-> hr=0x8007139F");
```

Phase-table assertions: `0x3530AF -> phase=helper3523b8`,
`0x35246A -> phase=recovery80`, `0x3524A9 -> phase=primary-retry`,
`0x4E717B -> phase=cocreate`, `0x4E71F7 -> phase=git6da0`,
`0x4E6DF3 -> phase=git7394`, `0x4E6E11 -> phase=git-qi`,
`0x1234 -> phase=unknown`.

Builder assertions (each builder receives `callSite`, `stub`, `expected[6]`, `replacement[6]`):

```cpp
Direct5(0x1803530AF, 0x1803A000, e, r);
memcmp(e, "\xE8\x04\xF3\xFF\xFF", 5) == 0;
r[0] == 0xE8 && landing(r, 0x1803530AF) == 0x1803A000;

Indirect6(0x180352449, 0x1803A000, e, r);
memcmp(e, "\xFF\x15\xA9\x0B\x1F\x00", 6) == 0;
r[0] == 0xE8 && r[5] == 0x90 && landing(r, 0x180352449) == 0x1803A000;

Indirect6(0x18035246A, 0x1803A000, e, r);
memcmp(e, "\xFF\x15\x88\x0B\x1F\x00", 6) == 0;

Indirect6(0x1803524A9, 0x1803A000, e, r);
memcmp(e, "\xFF\x15\x49\x0B\x1F\x00", 6) == 0;

Direct5(0x1804E717B, 0x1803A000, e, r);
memcmp(e, "\xE8\xEF\xA1\xBA\xFF", 5) == 0;

Direct5(0x1804E71F7, 0x1803A000, e, r);
memcmp(e, "\xE8\xA4\xFB\xFF\xFF", 5) == 0;

Direct5(0x1804E6DF3, 0x1803A000, e, r);
memcmp(e, "\xE8\x9C\x05\x00\x00", 5) == 0;

Indirect6(0x1804E6E11, 0x1803A000, e, r);
memcmp(e, "\xFF\x15\xE1\xC1\x05\x00", 6) == 0;
```

Near-stub assertions: `FF 25 00 00 00 00` prefix and little-endian 64-bit hook address at bytes 6..13.

GIT predicate/formatter assertions:

```cpp
GIT_CLSID = {00000323-0000-0000-C000-000000000046};
GIT_IID   = {00000146-0000-0000-C000-000000000046};
IsPcshellDiagnosticTarget(&GIT_CLSID, &GIT_IID) == TRUE;
FormatPcshellCoCreateDiagnostic(..., 0x00000000, ...) contains
  "CLSID={00000323-0000-0000-C000-000000000046}" and "hr=0x00000000";
FormatPcshellCoCreateDiagnostic(..., 0x8007139F, ...) contains
  "IID={00000146-0000-0000-C000-000000000046}" and "hr=0x8007139F";
```

Installer failure assertion: build a read-only file mapping named
`.\wrp81_fake_twinui_9c670_subcall.bin`, PE header with
`SizeOfImage=0x200000`, all eight expected signatures present except the byte
at `0x352449` changed from `0xFF` to `0x90`. Call the installer once. Assert
`installResult == FALSE`, `state == 3`, and all eight site byte sequences are
unchanged. Delete the fake file and mapping. Print a single final marker
`TWINUI_SUBCALL_PROBE_TEST_EXIT=0` only if all checks pass; any failure prints
`FAIL: <what>` and `TWINUI_SUBCALL_PROBE_TEST_EXIT=1`.

Add the Makefile target immediately after the existing `9c670` branch probe
target, add the `.exe` to the `tests:` dependency list, and add it to `clean:`.

- [ ] **Step 2: Build and run the test to verify RED**

Run:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_twinui_9c670_subcall_probe.exe
if($LASTEXITCODE -ne 0){ 'BUILD_EXIT=' + $LASTEXITCODE; exit $LASTEXITCODE }
& '.\tools\test_twinui_9c670_subcall_probe.exe'
'TEST_EXIT=' + $LASTEXITCODE
```

Expected: build exit `0`; test prints
`FAIL: missing Wrp81FormatTwinui9C670SubcallProbeDiagnostic export` and
`TWINUI_SUBCALL_PROBE_TEST_EXIT=1`; `TEST_EXIT=1`.

- [ ] **Step 3: Do not implement production code**

Leave all `src\` files and `wrp81.def` unchanged in this task. The failing test
is the deliverable.

---

### Task 2: Pure helper contracts GREEN up to installer

**Files:**
- Modify: `src\diagnostic_classes.h`
- Modify: `src\dllmain.cpp` (pure helpers only)
- Modify: `src\com_hooks.cpp`
- Modify: `wrp81.def`

**Interfaces:**
- Consumes: Task 1 test executable.
- Produces:
  - `size_t WINAPI Wrp81FormatTwinui9C670SubcallProbeDiagnostic(const Wrp81Twinui9C670SubcallSnapshot*, char*, size_t) noexcept`
  - `void WINAPI Wrp81BuildTwinui9C670SubcallDirect5Patch(ULONG_PTR, ULONG_PTR, BYTE*, BYTE*) noexcept`
  - `void WINAPI Wrp81BuildTwinui9C670SubcallIndirect6Patch(ULONG_PTR, ULONG_PTR, BYTE*, BYTE*) noexcept`
  - `void WINAPI Wrp81BuildTwinui9C670SubcallNearStub(ULONG_PTR, BYTE*) noexcept`
  - `LONG WINAPI Wrp81GetTwinui9C670SubcallProbeState() noexcept`
  - extended `Wrp81IsPcshellDiagnosticTarget` recognizing the GIT pair.

- [ ] **Step 1: Run the test and confirm the current failure point**

Run the Task 1 Step 2 command again.

Expected: formatter export missing. If the test advances past a contract that
is not yet implemented, record that exact `FAIL:` line before continuing.

- [ ] **Step 2: Add the snapshot struct and static asserts**

In `src\diagnostic_classes.h`, add `Wrp81Twinui9C670SubcallSnapshot` with the
exact field order, offsets, and 216-byte size from Task 1. Keep all existing
probe structs untouched.

- [ ] **Step 3: Add the pure formatters and byte builders**

In `src\dllmain.cpp`, near the existing `9c670` branch probe section, implement:

- Formatter mapping the eight RVAs to the exact phase names from Task 1.
- `Direct5` builder emitting `E8 rel32` from `stub - (callSite + 5)`.
- `Indirect6` builder emitting the same plus `replacement[5] = 0x90`.
- Near-stub builder emitting `FF 25 00 00 00 00` plus the 64-bit hook address.
- State getter returning `0` until the installer exists.

Use `std::snprintf`, `Wrp81LogMessage` conventions, and the existing truncation
return pattern. Do not add hooks or patch writes.

- [ ] **Step 4: Extend the GIT CoCreate diagnostic filter**

In `src\com_hooks.cpp`, add local `const GUID` constants for
`{00000323-0000-0000-C000-000000000046}` and
`{00000146-0000-0000-C000-000000000046}`. In
`Wrp81IsPcshellDiagnosticTarget`, return `TRUE` when both match. Do not change
`Hooked_CoCreateInstance`; its existing success-or-failure diagnostic block
already logs every target call.

- [ ] **Step 5: Export the new helpers**

Add these names to `wrp81.def` as plain exports (no forwarders):
`Wrp81FormatTwinui9C670SubcallProbeDiagnostic`,
`Wrp81BuildTwinui9C670SubcallDirect5Patch`,
`Wrp81BuildTwinui9C670SubcallIndirect6Patch`,
`Wrp81BuildTwinui9C670SubcallNearStub`,
`Wrp81GetTwinui9C670SubcallProbeState`.

- [ ] **Step 6: Run the test and confirm partial GREEN**

Run the Task 1 Step 2 command.

Expected: all formatter, builder, near-stub, and GIT contract checks pass;
test now fails with `FAIL: missing Wrp81InstallTwinui9C670SubcallProbe export`
and `TWINUI_SUBCALL_PROBE_TEST_EXIT=1`.

---

### Task 3: Hooks, installer, and full GREEN

**Files:**
- Modify: `src\dllmain.cpp`

**Interfaces:**
- Consumes: all Task 2 exports; `Hooked_CoCreateInstance` from `src\com_hooks.h`.
- Produces: `BOOL WINAPI Wrp81InstallTwinui9C670SubcallProbe(HMODULE) noexcept` and eight log-and-forward hooks.

- [ ] **Step 1: Run the test and confirm the remaining failure**

Run the Task 1 Step 2 command.

Expected: `FAIL: missing Wrp81InstallTwinui9C670SubcallProbe export`.

- [ ] **Step 2: Add hook implementations**

Add `static` hooks in `src\dllmain.cpp`:

- `Wrp81SubcallHelperHook(ULONG_PTR rcx, ULONG_PTR rdx, ULONG_PTR r8, ULONG_PTR r9)`: read `stateBefore` from `RCX+0x130`, call `base+0x3523B8` with the same four registers, read `stateAfter`, log `phase=helper3523b8`, return the exact HRESULT.
- `Wrp81SubcallPrimary1Hook`, `Wrp81SubcallRecoveryHook`, `Wrp81SubcallPrimaryRetryHook`: recompute the target as `*(vtable + slot)` from `RCX`, call it with the same four registers, log exact `hr`, and return it. Slots are `0x18`, `0x80`, `0x18`.
- `Wrp81SubcallCoCreateHook(ULONG_PTR clsid, ULONG_PTR outer, ULONG_PTR context, ULONG_PTR iid, ULONG_PTR ppv)`: call `Hooked_CoCreateInstance` with the original arguments, log `phase=cocreate`, return the exact HRESULT. The existing `Hooked_CoCreateInstance` diagnostic emits the GIT CLSID line.
- `Wrp81SubcallGit6da0Hook` and `Wrp81SubcallGit7394Hook`: call real targets `base+0x4E6DA0` and `base+0x4E7394` with the same four registers, log exact `hr`.
- `Wrp81SubcallGitQiHook`: recompute vtable slot `0` from `RCX`, call it with the same four registers, log `phase=git-qi`, return exact `hr`.

Every hook must call the real target before logging, use
`Wrp81FormatTwinui9C670SubcallProbeDiagnostic`, `Wrp81LogMessage`, and
`Wrp81FlushLog`, and must not write state except the state read in the helper
hook.

- [ ] **Step 3: Add the signature-checked installer**

Implement `Wrp81InstallTwinui9C670SubcallProbe(HMODULE)`:

- Use `InterlockedCompareExchange` state `0 -> 2`; terminal failure is `3`.
- Reject null module or `SizeOfImage <= 0x4E7200`.
- Allocate eight near stubs with `AllocateNearStub`.
- Build expected/replacement arrays with Task 2 builders using the exact RVAs and expected bytes from Task 1.
- Compare all eight sites to expected bytes before any write. On any mismatch, log and fail with no writes.
- Write all eight sites with `WriteCheckedCodeBytes`. On any write failure, log and set state `3`.
- Set `g_twinui9C670SubcallModuleBase` before writes, flush instruction caches, log installed sites, set state `1`, return `TRUE`.

Export the installer in `wrp81.def`.

- [ ] **Step 4: Wire loader notifications and the already-loaded path**

Forward-declare the installer before `Wrp81DllNotification`. In the `twinui`
(true pcshell) branch, call it after `Wrp81InstallOrdinal2564LogHook(module)`.
In `DllMain`, after the existing `Wrp81InstallSiteProbe(existingTwinui)` call,
call it with `existingTwinui`.

- [ ] **Step 5: Run the test to GREEN**

Run the Task 1 Step 2 command.

Expected: `TWINUI_SUBCALL_EXPORT_OK=1`, all builder/formatter/GIT checks pass,
installer failure output shows state `3` and unchanged sites,
`TWINUI_SUBCALL_PROBE_TEST_EXIT=0`, `TEST_EXIT=0`.

- [ ] **Step 6: Run the full local build and test suite**

Run:

```powershell
$m='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m all; 'MAKE_ALL_EXIT=' + $LASTEXITCODE
& $m tests; 'MAKE_TESTS_EXIT=' + $LASTEXITCODE
```

Expected: both exit markers `0`; every existing test plus the new test exits
`0`. If any test fails, stop and debug before Task 4.

---

### Task 4: One Sandbox run, evidence, and documentation

**Files:**
- Modify: `docs\real-target-report.md`
- Modify: `docs\superpowers\plans\ledger-wrp81.md`

**Interfaces:**
- Consumes: GREEN DLL, `explorer_wrp.exe`, `dist\`, and `sandbox\wrp81_sandbox.wsb`.

- [ ] **Step 1: Build final payload and verify parity**

```powershell
$m='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m all patch dist sandbox-payload
'MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=' + $LASTEXITCODE
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','sandbox\payload\wrp81.dll','explorer_wrp.exe','sandbox\payload\explorer.exe') | ForEach-Object { 'HASH=' + $_.Path + ' ' + $_.Hash }
```

Expected: exit `0`; root/payload DLL hashes match; root/payload `explorer.exe`
hashes match.

- [ ] **Step 2: Archive prior Sandbox outputs without deleting authoritative docs**

Move `sandbox\output\sandbox_summary.txt`, `sandbox\output\wrp81.log`, and
`sandbox\output\desktop_capture.bmp` to
`C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_subcall_20261127`.
Do not modify any source, plan, or spec. Confirm the output directory contains
no stale copies before the run.

- [ ] **Step 3: Execute exactly one disposable Windows Sandbox run**

```powershell
$base='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox'
$wsb=Join-Path $base 'wrp81_sandbox.wsb'
$p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id
$p.WaitForExit()
'SANDBOX_COMPLETE=' + $p.HasExited
'SANDBOX_EXIT=' + $p.ExitCode
```

Expected: one launch only; no host `explorer.exe`/`explorer_wrp.exe` launch;
`sandbox_summary.txt` and `wrp81.log` are freshly written. Do not retry or
launch a second Sandbox run.

- [ ] **Step 4: Extract exact decisive log lines**

```powershell
$log='sandbox\output\wrp81.log'
$lines=@(Get-Content -LiteralPath $log)
'LOG_LINES=' + $lines.Count
$lines | Select-String -Pattern '9c670-subcall|pcshell-cocreate|9c670-probe|raise-fail-fast' | ForEach-Object { $n=$_.LineNumber; '{0}: {1}' -f $n,$_.Line }
```

Expected: one installed line for the new probe, no signature mismatch line,
subcall lines for the reached phases, a GIT `pcshell-cocreate` line with
`CLSID={00000323-0000-0000-C000-000000000046}` and its exact `hr`, and the
unchanged fail-fast line carrying `hresult=0x8007139F`. Record the exact output
verbatim; do not claim shell success.

- [ ] **Step 5: Append authoritative documentation**

Append a new report section `12.21.13` and ledger entry `204`. Include:

- Exact RED, partial GREEN, full GREEN, build, test-suite, payload, Sandbox launch, and log-extraction commands with exact observed output.
- Exact `9c670-subcall` and `pcshell-cocreate` lines, with line numbers.
- Exact hashes for `wrp81.dll`, `explorer_wrp.exe`, `sandbox\output\wrp81.log`, and `sandbox\output\sandbox_summary.txt`.
- Explicit OBSERVED / INFERENCE / UNKNOWN separation for the failing sub-call.
- Explicit statement that no fix was applied and no Windows 8.1 shell-success claim is made.

- [ ] **Step 6: Final invariant verification**

```powershell
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"SECTION_12_21_13_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.13 ').Count)"
"LEDGER_204_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^204:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
```

Expected: section and ledger counts `1`, `DBG_SOURCE_COUNT=0`, both strict UTF-8 markers `OK`.

No commit or push.
