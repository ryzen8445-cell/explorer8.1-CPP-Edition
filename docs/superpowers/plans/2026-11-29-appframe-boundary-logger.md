# AppFrame Boundary Logger Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a log-only probe that reports the exact HRESULT at six `CreateAppFrameWrapper` call boundaries and tags concurrent window-creation calls, then use it in exactly one disposable Sandbox run.

**Architecture:** Signature-checked 5/6-byte call-site patches in `twinui.pcshell.dll` redirect through near stubs to wrp81 hooks. Each hook recomputes the original CFG-dispatch target from the object vtable, calls it, logs the unchanged HRESULT, and returns it. A thread-local depth counter tags `CreateWindowInBand`/`CreateWindowExW` log lines emitted during those calls.

**Tech Stack:** C++20, w64devkit g++ 16.2.0, GNU Make 4.4.1, Win32 x64 SDK headers only, PowerShell 5.1 harness, x64 CDB 10.0.29680.1004.

**Spec:** `docs/superpowers/specs/2026-11-29-appframe-boundary-logger-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via `Makefile`; C++20; x64 Windows.
- Use only `windows.h`, `objbase.h`, `shlwapi.h` plus standard C++ headers shipped with w64devkit.
- No MinHook, detours, ATL, WRL, third-party library, new install, MSVC project, MSVC `#pragma comment(linker, ...)`.
- Every exported forwarder stays in `wrp81.def` as `ExportName = realdll.ExportName`; `CoCreateInstance` stays intercepted.
- Never use or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or `loader.c`.
- Logs go beside the DLL: `wrp81.log`.
- No behavior mutation: hooks return the original HRESULT; no argument/object/COM identity/fail-fast change.
- Exactly one Sandbox launch after this change; no host `explorer.exe` launch; no Windows 8.1 shell-success claim.
- Every verification report states the exact command and exact observed output.

## Review Focus

- Wrong DLL build: any pinned byte mismatch must leave all six sites untouched. Test: mismatched fake image in Task 1.
- CFG dispatch: the hook must recompute and call the original vtable target directly, never rely on the replaced `RAX` target. Test: Task 2 hook signature/code review + formatter logs `target=`.
- HRESULT mutation: hook must log then return the identical value from the original call. Test: code review in Task 2; run log in Task 3.
- Window-call scope leakage: counter must be thread-local and balanced on every hook path. Test: Task 2 code review + Task 3 log check.
- Prior evidence loss: launcher deletes dumps/analysis; archive before guard clear. Test: Task 3 hash commands.

---

### Task 1: Pure diagnostic contract and TDD test

**Files:**
- Modify: `src/dllmain.cpp` (pure formatter/builders/state near existing probe helpers)
- Modify: `wrp81.def`
- Modify: `Makefile`
- Create: `tools/test_appframe_boundary_probe.cpp`

**Interfaces:**
- Consumes: `WriteCheckedCodeBytes` and `AllocateNearStub` patterns already in `src/dllmain.cpp`.
- Produces:
  - `struct Wrp81AppFrameBoundarySnapshot { ULONG_PTR siteRva; ULONG_PTR thisPtr; ULONG_PTR arg2; ULONG_PTR arg3; ULONG_PTR vtable; ULONG_PTR targetFn; LONG hr; char name[64]; }` with `static_assert`s matching the test.
  - `size_t WINAPI Wrp81FormatAppFrameBoundaryDiagnostic(const Wrp81AppFrameBoundarySnapshot*, char*, size_t)`
  - `void WINAPI Wrp81BuildAppFrameIndirect6Patch(ULONG_PTR site, ULONG_PTR stub, const BYTE* expected, BYTE replacement[6])`
  - `void WINAPI Wrp81BuildAppFrameDirect5Patch(ULONG_PTR site, ULONG_PTR stub, const BYTE* expected, BYTE replacement[5])`
  - `void WINAPI Wrp81BuildAppFrameNearStub(ULONG_PTR hook, BYTE stub[14])`
  - `LONG WINAPI Wrp81GetAppFrameBoundaryProbeState()`
  - `void WINAPI Wrp81ResetAppFrameBoundaryProbeState()`
  - `BOOL WINAPI Wrp81InstallAppFrameBoundaryProbe(HMODULE)` (stub body returning FALSE here; real installer in Task 2)

- [ ] **Step 1: Write the failing test**

Create `tools/test_appframe_boundary_probe.cpp`. It must load `.\\wrp81.dll`, require all seven exports above, verify the snapshot layout with `static_assert`, and check:
  - formatter emits `site=twinui.pcshell.dll+0x3B8607`, `name=CreateFrameWithWrapper`, `this=`, `arg2=`, `vtable=`, `target=`, and `-> hr=0x80070005` for a snapshot with `hr = static_cast<LONG>(0x80070005L)`;
  - formatter emits `name=GetFrame`, `name=GetFrameWindow`, `name=SetShellCloak`, `name=nested159`, `name=nested160` for the corresponding RVAs;
  - `Wrp81BuildAppFrameIndirect6Patch` copies `expected` unchanged and produces `0xE8` + rel32 landing at `stub` + trailing `0x90`;
  - `Wrp81BuildAppFrameDirect5Patch` copies `expected` unchanged and produces `0xE8` + rel32 landing at `stub`;
  - `Wrp81BuildAppFrameNearStub` emits `FF 25 00 00 00 00` followed by the 8-byte hook address;
  - a writable fake image of at least `0x400000` bytes with all six expected byte patterns, but the first byte of the `0x3B8719` site deliberately wrong, is passed to the installer; installer returns FALSE, state becomes `3`, and all six sites remain byte-identical.

Add `tools/test_appframe_boundary_probe.exe: tools/test_appframe_boundary_probe.cpp` and include it in `tests:` in the `Makefile`.

- [ ] **Step 2: Run the RED test**

Run: `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_appframe_boundary_probe.exe` then `& .\tools\test_appframe_boundary_probe.exe`
Expected: build/link failure or test failure naming the first missing `Wrp81FormatAppFrameBoundaryDiagnostic` export.

- [ ] **Step 3: Implement pure contract**

In `src/dllmain.cpp`, define the snapshot struct, the exact pinned arrays (`{0x3B8607, "CreateFrameWithWrapper", FF 15 EB A9 18 00, 6}`, `{0x1F47EC, "nested159", FF 15 06 E8 34 00, 6}`, `{0x1F4844, "nested160", E8 43 FC FF FF, 5}`, `{0x3B8653, "GetFrame", FF 15 9F A9 18 00, 6}`, `{0x3B8678, "GetFrameWindow", FF 15 7A A9 18 00, 6}`, `{0x3B8719, "SetShellCloak", FF 15 D9 A8 18 00, 6}`), the formatter, both builders, the near-stub builder, state get/reset, and a temporary installer returning FALSE. Add all seven exports to `wrp81.def`.

- [ ] **Step 4: Run the GREEN test**

Run: `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests` then run the test directly.
Expected: all formatter/builder/near-stub checks print and `APPFRAME_BOUNDARY_TEST_EXIT=0`; existing tests still pass.

- [ ] **Step 5: Commit**

`git add src/dllmain.cpp wrp81.def Makefile tools/test_appframe_boundary_probe.cpp` and commit `test: add log-only AppFrame boundary probe contract`.

### Task 2: Hooks, installer, and scoped window logging

**Files:**
- Modify: `src/dllmain.cpp` (hooks + installer + loader-notification/InstallWrp81Hooks wiring)
- Modify: `src/com_hooks.h` (scope API declarations)
- Modify: `src/com_hooks.cpp` (scope API + two log-line tags)

**Interfaces:**
- Consumes: Task 1 builders, pinned arrays, formatter, state helpers.
- Produces:
  - `void Wrp81AppFrameScopeEnter() noexcept`, `void Wrp81AppFrameScopeLeave() noexcept`, `BOOL Wrp81AppFrameScopeActive() noexcept` declared in `src/com_hooks.h`.
  - Real `Wrp81InstallAppFrameBoundaryProbe(HMODULE)` replacing the stub; all hooks log via `Wrp81FormatAppFrameBoundaryDiagnostic` and `Wrp81LogMessage`.

- [ ] **Step 1: Extend the failing test**

Add to `tools/test_appframe_boundary_probe.cpp` a check that the fake image with the `0x3B8719` byte restored to `0xFF` is accepted by the installer after `Wrp81ResetAppFrameBoundaryProbeState()`, state becomes `1`, and each site now begins with `0xE8` (with `0x90` at byte 5 of the six-byte sites). Run it RED: expected failure because the stub installer always returns FALSE.

- [ ] **Step 2: Implement hooks and installer**

For each of the five CFG-dispatch sites, write a `static HRESULT WINAPI` hook with parameters `(ULONG_PTR thisPtr, ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4)` that:
  1. reads `vtable = *(ULONG_PTR*)thisPtr` under `IsBadReadPtr` guards,
  2. reads the original slot (`+0x18` for `0x3B8607`/`0x1F47EC`/`0x3B8678`, `+0x20` for `0x3B8653`, `+0x28` for `0x3B8719`),
  3. enters scope, calls the original with the same four register arguments, leaves scope,
  4. formats/logs one line with `siteRva`, `thisPtr`, `arg2`, `vtable`, `targetFn`, and the returned HRESULT, then returns that exact HRESULT.

For `0x1F4844`, write a hook `(ULONG_PTR out, ULONG_PTR frame, ULONG_PTR privileged, ULONG_PTR unused)` that calls `moduleBase + 0x1F448C` with the first three arguments, scopes the call, logs `nested160`, and returns the exact HRESULT.

Implement the installer: state guard `0→2→1/3`; check image size covers `0x3B871F`; allocate one near stub per site with `AllocateNearStub`; build all expected/replacement arrays and verify every expected byte before any write; call `WriteCheckedCodeBytes` for each; on any failure log and set state `3`; on success log `wrp81: appframe-boundary probe installed sites=6 state=1`.

Wire the installer into the `twinui` branch of `Wrp81DllNotification` and the `existingTwinui` branch of `InstallWrp81Hooks`.

- [ ] **Step 3: Implement scoped window logging**

In `src/com_hooks.cpp`, add a `thread_local LONG` counter and the three exported-to-module scope functions. In `Hooked_CreateWindowInBand` and `Hooked_CreateWindowExW`, append ` scope=appframe` to the existing single-line `wrp81: guard ...` summary when `Wrp81AppFrameScopeActive()` is TRUE. Do not change any call, argument, return value, or the existing fallback.

- [ ] **Step 4: Run GREEN tests and static checks**

Run: `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' clean` then `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all tests`.
Expected: exit code `0`; `APPFRAME_BOUNDARY_TEST_EXIT=0`; no C++ compiler errors. Record exact output.

- [ ] **Step 5: Commit**

`git add src/dllmain.cpp src/com_hooks.h src/com_hooks.cpp tools/test_appframe_boundary_probe.cpp` and commit `feat: log AppFrame boundary HRESULTs without changing behavior`.

### Task 3: Build payload, archive prior evidence, one Sandbox run

**Files:**
- Modify: `sandbox/payload/wrp81.dll` and `sandbox/payload/explorer.exe` via build targets (generated artifacts).
- Create: `sandbox/prior_2026-11-29/` (archived prior dump/log/analysis).
- Modify: `docs/real-target-report.md` only after the run (Task 4).

**Interfaces:**
- Consumes: Task 2 DLL.
- Produces: new `sandbox/output/wrp81.log`, new `sandbox/output/sandbox_summary.txt`, new `sandbox/output/dumps/*.dmp`, new `sandbox/output/cdb_analysis_*.txt`.

- [ ] **Step 1: Build and stage payload**

Run: `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' sandbox-payload`
Expected: exit code `0`; `sandbox\payload\wrp81.dll` timestamp/hash changes. Record exact command and output plus SHA-256 before/after.

- [ ] **Step 2: Archive prior authoritative evidence**

Create `sandbox\prior_2026-11-29` and copy `sandbox\output\dumps\explorer.exe.5048.dmp`, `sandbox\output\cdb_analysis_explorer.exe.5048.txt`, `sandbox\output\wrp81.log`, and `sandbox\output\sandbox_summary.txt` into it. Run `Get-FileHash` on all copies. Expected: archived dump SHA-256 equals `4E53F512FF801BA821FEA65F008D4627D6C1C79F502126FF269F7FEBE6A0BACE`; archived analysis SHA-256 equals `EF73B4850EDA904175C514DD81951478F58B658BE5314CA7F61D8664F3347599`.

- [ ] **Step 3: Record host PIDs and clear the guard exactly once**

Run: `Get-Process -Name explorer -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Id`; then `Remove-Item -LiteralPath sandbox\output\.sandbox_run_once -Force`; then confirm `Test-Path` is `False`. Record exact output.

- [ ] **Step 4: Launch exactly one Sandbox pass**

Run: `& .\sandbox\run_sandbox_with_cdb.ps1`
Expected: `SANDBOX_COMPLETE=1`, `ANALYZER_EXIT=0` (or explicitly recorded nonzero), `HOST_CDB_LAUNCH_COMPLETE=1`, one new dump path. Do not relaunch for any reason. Record exact output and exit code.

- [ ] **Step 5: Capture post-run facts**

Run: `Get-Process -Name explorer ...` again; `Get-ChildItem sandbox\output\dumps`; `Get-FileHash` on the new dump and analysis; and `Select-String` on `sandbox\output\wrp81.log` for `appframe-boundary`, `scope=appframe`, `guard CreateWindowInBand`, and `installed sites=6`. Expected: host PIDs unchanged; at least one `appframe-boundary` line per executed boundary; exact HRESULT values recorded verbatim.

- [ ] **Step 6: Commit generated diagnostic artifacts**

`git add sandbox\payload sandbox\prior_2026-11-29 sandbox\output` and commit `diag: capture one AppFrame boundary Sandbox trace`. If a generated file is ignored, report its exact path/hash instead of forcing it.

### Task 4: Report exact observed results

**Files:**
- Modify: `docs/real-target-report.md`
- Modify: `docs/superpowers/plans/ledger-wrp81.md`

**Interfaces:**
- Consumes: Task 3 logs, hashes, dump, and CDB analysis.

- [ ] **Step 1: Write section 12.21.16**

Record exact commands and exact observed output for build, archive, guard clear, Sandbox launch, log markers, dump hash, and CDB analysis. State clearly which HRESULTs came from which boundary and which window call had `err=5`. Separate OBSERVED / INFERENCE / UNKNOWN.

- [ ] **Step 2: Update ledger**

Add one ledger entry naming this diagnostic run, its hash, and the fact that no behavior fix was applied.

- [ ] **Step 3: Verify and commit**

Run `git status --porcelain`, `git diff --check`, and `git log -2 --oneline`; then commit the documentation. Expected: clean tree after commit; report contains exact commands and outputs; no shell-success claim.
