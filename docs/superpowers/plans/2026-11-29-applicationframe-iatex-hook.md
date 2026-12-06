# ApplicationFrame CreateWindowInBandEx IAT Hook Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a strictly log-and-forward hook on `ApplicationFrame.dll`'s `USER32.dll!CreateWindowInBandEx` IAT slot, prove it with a `tools\` TDD contract, then perform exactly one disposable Sandbox run and record the exact trace/dump result.

**Architecture:** Reuse the existing `PatchImport` import walker and loader-notification seam. On `ApplicationFrame.dll` load/attach, find `USER32.dll!CreateWindowInBandEx` by name, assert the slot RVA is `0x6AE08`, replace the slot with a log-only wrapper, and store the original pointer. The wrapper calls the original first, captures `GetLastError()`, logs one wide UTF-8 line, restores `GetLastError()`, and returns the unchanged `HWND`.

**Tech Stack:** C++20, w64devkit g++ 16.2.0, GNU Make 4.4.1, x64 Win32, Win32 SDK headers only, PowerShell 5.1 Sandbox harness, x64 CDB.

**Spec:** `docs/superpowers/specs/2026-11-29-applicationframe-iatex-hook-design.md`

## Task 1: Save and commit planning documents

- [ ] Confirm HEAD is `852d3f4` and only the spec file is untracked.
- [ ] Write this plan file.
- [ ] Commit only:
  - `docs/superpowers/specs/2026-11-29-applicationframe-iatex-hook-design.md`
  - `docs/superpowers/plans/2026-11-29-applicationframe-iatex-hook.md`
- [ ] Exact commit message: `docs: plan ApplicationFrame CreateWindowInBandEx IAT probe`.
- [ ] Verify `git status --porcelain` is empty.

## Task 2: RED — add the failing TDD contract

Files: `tools/test_applicationframe_iat_hook.cpp`, `Makefile`.

- [ ] Add a test source defining the snapshot layout and type aliases for:
  - `Wrp81FormatApplicationFrameIatDiagnostic`
  - `Wrp81FindApplicationFrameIatSlotRva`
  - `Wrp81GetApplicationFrameIatHookState`
  - `Wrp81ResetApplicationFrameIatHookState`
  - `Wrp81InstallApplicationFrameIatHook`
- [ ] Snapshot fields must be fixed x64 layout: `tid` (ULONG), `scope` (int), `class`, `name`, `band`, `style`, `exStyle`, x/y/width/height, parent/menu/instance/param, `hwnd`, `err`, `slotRva`.
- [ ] Build a writable synthetic PE fixture with:
  - DOS/PE/NT headers and `SizeOfImage >= 0x6AE09`
  - Import directory with `USER32.dll` descriptor
  - `OriginalFirstThunk` naming `CreateWindowInBandEx`
  - `FirstThunk` / slot at exactly RVA `0x6AE08`
  - Initial slot value pointing to a test function that returns a known `HWND` and sets `ERROR_ACCESS_DENIED`
- [ ] Assert `Wrp81FindApplicationFrameIatSlotRva(fixture) == 0x6AE08`.
- [ ] Assert formatter output contains exact field labels and values, including `tid`, `scope=0`, `band`, `style`, `ex`, `err`, and `rva=0x6AE08`.
- [ ] Assert install sets state `1`, writes the hook address into the fixture slot, and stores the fixture's original function as the real forwarder.
- [ ] Call the hooked slot directly; assert the known `HWND` is returned and `GetLastError()` remains `ERROR_ACCESS_DENIED` after logging.
- [ ] Assert the log contains a `wrp81: ApplicationFrame CreateWindowInBandEx` line with the exact fixture class/band/error/RVA.
- [ ] Reset state, corrupt the fixture import name, reinstall; assert `FALSE`, terminal state `3`, and slot unchanged.
- [ ] Add `tools/test_applicationframe_iat_hook.exe` to `Makefile`, the `tests` prerequisite list, and `clean`.
- [ ] Build `wrp81.dll` and the test with the locked toolchain.
- [ ] Run `tools\test_applicationframe_iat_hook.exe`; expected RED failure is a missing export.
- [ ] Record exact command and output in a scratch note for later report entry.

## Task 3: GREEN — implement formatter, state, hook, and installer

Files: `src/com_hooks.h`, `src/com_hooks.cpp`, `src/dllmain.cpp`, `wrp81.def`.

- [ ] In `com_hooks.h`, declare:
  - snapshot struct with explicit x64 layout
  - `Wrp81FormatApplicationFrameIatDiagnostic`
  - `Hooked_CreateWindowInBandEx`
  - `Wrp81SetRealApplicationFrameCreateWindowInBandEx`
- [ ] In `com_hooks.cpp`, implement a pure formatter with the exact line shape from the spec and safe handling of null/atom class names.
- [ ] Implement `Hooked_CreateWindowInBandEx`:
  - call stored real pointer with all arguments unchanged
  - capture `GetLastError()` immediately
  - log `tid`, `Wrp81AppFrameScopeActive()`, class/name, band/style/ex-style/geometry, parent/menu/instance/param, returned `HWND`, captured error, and `rva=0x6AE08`
  - restore captured error with `SetLastError`
  - return original `HWND`
  - never call `Wrp81CreateWindowInBandFallback`, never synthesize a window, never change an argument
- [ ] Implement setter for the stored real pointer using `std::memcpy` from a `void*`, matching existing API-pointer code.
- [ ] In `dllmain.cpp`, add ApplicationFrame state (`0` new, `2` installing, `1` installed, `3` terminal failure), getter/reset, and RVA finder.
- [ ] Implement `Wrp81FindApplicationFrameIatSlotRva(HMODULE)` by read-only import walk by `USER32.dll` + `CreateWindowInBandEx`; return the `FirstThunk` RVA or `0`.
- [ ] Implement `Wrp81InstallApplicationFrameIatHook(HMODULE)`:
  - reject null and self-pointer modules
  - use `0 → 2 → 1/3` interlocked state
  - require finder RVA `0x6AE08`
  - call `PatchImport(module, "USER32.dll", "CreateWindowInBandEx", ...)`
  - reject self as previous pointer
  - store previous pointer via `Wrp81SetRealApplicationFrameCreateWindowInBandEx`
  - log install summary or terminal failure
- [ ] Add `Wrp81IsApplicationFrameBaseName` using the existing `Wrp81BaseNameEquals` case-insensitive helper.
- [ ] Extend `Wrp81DllNotification` for `ApplicationFrame.dll` load events.
- [ ] In `InstallWrp81Hooks`, handle already-loaded `ApplicationFrame.dll`.
- [ ] Add all new exports to `wrp81.def` in the local-hooks section.
- [ ] Rebuild and rerun the test; expected GREEN with `APPLICATIONFRAME_IAT_HOOK_TEST_EXIT=0`.
- [ ] Run `make tests` and record exact output/exit.

## Task 4: Build one diagnostic payload

- [ ] Run exact command: `make -o settingsyncpolicy.def -o settingsyncpolicy.dll sandbox-payload`.
- [ ] Record exact command/output/exit.
- [ ] Record SHA-256 of `sandbox\payload\wrp81.dll`, `sandbox\payload\explorer.exe`, and `sandbox\payload\settingsyncpolicy.dll`.
- [ ] Verify payload timestamps changed and `.sandbox_run_once` still contains the prior guard.

## Task 5: Archive prior evidence and prepare single run

- [ ] Create an archive directory under `sandbox\output\` with a fixed timestamped name.
- [ ] Copy and hash prior:
  - `wrp81.log`
  - `sandbox_summary.txt`
  - `dumps\explorer.exe.4988.dmp`
  - `cdb_analysis_explorer.exe.4988.txt`
- [ ] Record host `explorer.exe` PIDs before the run.
- [ ] Remove `.sandbox_run_once` exactly once.
- [ ] Verify guard absence.
- [ ] Launch `sandbox\run_sandbox_with_cdb.ps1` exactly once and record launch PID.
- [ ] Wait for completion; record host launch log tail, analyzer exit, and host PIDs after.
- [ ] Restore `.sandbox_run_once` with a fresh timestamp marker; verify content.

## Task 6: Analyze and report the single run

- [ ] Verify the sandbox guard reports `RUN_ALREADY_PERFORMED=1` when rechecked without launching again.
- [ ] Identify the new dump path and SHA-256; do not overwrite or delete the archived prior dump.
- [ ] Extract exact `CreateWindowInBandEx` lines from `sandbox\output\wrp81.log`.
- [ ] Record whether install state succeeded, RVA pin matched, class/band/hwnd/error values, and whether scope was `0`.
- [ ] Append `docs\real-target-report.md` section `12.21.18` with exact commands, exact observed output, and explicit `OBSERVED / INFERENCE / UNKNOWN` labels.
- [ ] Append ledger entry `209` with one-line status and references.
- [ ] Do not claim Windows 8.1 shell success.
- [ ] Do not implement a fix.

## Task 7: Final verification and commit

- [ ] Run `git diff --check`; record exit.
- [ ] Verify section `12.21.18` count is `1` and ledger `209` count is `1`.
- [ ] Verify guard file content and that no second sandbox launch occurred.
- [ ] Verify hashes of archived prior dump and new dump.
- [ ] Verify `git status --porcelain`.
- [ ] Commit implementation/tests/docs with exact message: `diag: log ApplicationFrame CreateWindowInBandEx IAT`.
- [ ] Do not push.
