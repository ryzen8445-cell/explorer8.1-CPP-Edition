# TrackPopupMenu / TrackPopupMenuEx Log-Only IAT Probe Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add strictly log-and-forward IAT hooks for `USER32.dll!TrackPopupMenuEx` and `USER32.dll!TrackPopupMenu`, prove transparent forwarding plus the requested diagnostic fields with a focused TDD contract, rebuild the Sandbox payload, and commit locally without pushing or launching Sandbox.

**Architecture:** Reuse `PatchImport(module, "USER32.dll", name, ...)` and `WriteIatSlot` in `src\dllmain.cpp`. Store real pointers in `src\com_hooks.cpp`; hooks call the real API first, capture `GetLastError()`, call `GetMenuItemCount(hmenu)`, log one wide line through `Wrp81LogWideLine`, restore the captured error, and return the unchanged `BOOL`. Installation is additive across modules: explorer supplies `TrackPopupMenuEx`; a loaded `twinui.pcshell.dll`/`twinui.dll` may supply `TrackPopupMenu`.

**Tech Stack:** C++20, w64devkit g++ 16.2.0, GNU Make 4.4.1, x64 Win32, Win32 SDK headers only.

**Spec:** `docs/superpowers/specs/2026-11-29-trackpopupmenu-iat-probe-design.md`

**Hard boundaries:** Do not clear `sandbox\output\.sandbox_run_once`; do not launch Windows Sandbox; do not launch `explorer.exe`/`explorer_wrp.exe`; do not push; do not claim Windows 8.1 shell success.

## Task 1: Planning checkpoint and clean baseline

- [ ] Confirm the current worktree is the linked worktree on branch `windbg-dump-capture`, HEAD is `37f99c283ed2002de189a826d65c036d0c1e9aaa`, and the only untracked file is the approved design spec.
- [ ] Write this plan file.
- [ ] Run the baseline regression command from `docs\real-target-report.md` §12.21.11.1 with the current test set and record `MAKE_TESTS_EXIT=0`, every `TEST=... EXIT=0`, and `REGRESSION_FAILURES=0`.
- [ ] Record the exact baseline command and output in the plan workspace ledger.

## Task 2: RED — focused TDD contract

Files: `tools/test_trackpopupmenu_iat_hook.cpp`, `Makefile`.

- [ ] Add a test source defining the fixed x64 snapshot layout with fields `api`, `hwnd`, `hmenu`, `itemCount`, `flags`, `x`, `y`, `ret`, `err` and explicit `offsetof` assertions.
- [ ] Declare function-pointer aliases for `Wrp81FormatTrackPopupMenuDiagnostic`, `Wrp81GetTrackPopupMenuIatHookState`, `Wrp81ResetTrackPopupMenuIatHookState`, `Wrp81InstallTrackPopupMenuIatHook`, `TrackPopupMenuEx`, and `TrackPopupMenu`.
- [ ] Build a writable synthetic PE fixture with one `USER32.dll` import descriptor and both target APIs at non-zero import indices, with unchanged dummy slots before/between them.
- [ ] Fake `TrackPopupMenuEx` returns `TRUE` with `ERROR_ACCESS_DENIED`; fake `TrackPopupMenu` returns `FALSE` with `ERROR_INVALID_PARAMETER`; both capture every argument including `LPTPMPARAMS`, reserved integer, and `const RECT*`.
- [ ] Assert formatter output contains both API names and all requested fields using a real two-item popup menu so `itemCount=2`.
- [ ] Assert install patches only the two matched slots with addresses inside `wrp81.dll`, leaves dummy slots unchanged, and returns state bitmask `3` (`1` Ex + `2` Plain).
- [ ] Call both hooked slots directly and assert exact argument forwarding, exact return values, exact `GetLastError()` restoration, and log lines containing `itemCount=2`, `flags`, `x`, `y`, `ret`, and `err`.
- [ ] Restore slots, reset state, corrupt the fixture DLL name, reinstall, and assert `FALSE`, state `0`, and unchanged slots.
- [ ] Add `tools/test_trackpopupmenu_iat_hook.exe` to the Makefile rule list, `tests` prerequisites, and `clean` target.
- [ ] Exact command: `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests; 'RED_MAKE_EXIT=' + $LASTEXITCODE`. Expected `RED_MAKE_EXIT=0`.
- [ ] Exact command: `& .\tools\test_trackpopupmenu_iat_hook.exe; 'RED_TEST_EXIT=' + $LASTEXITCODE`. Expected RED failure on missing exports and `RED_TEST_EXIT=1`.
- [ ] Do not edit product sources before this RED output is observed.

## Task 3: GREEN — implement hooks and installer

Files: `src/com_hooks.h`, `src/com_hooks.cpp`, `src/dllmain.cpp`, `wrp81.def`.

- [ ] In `com_hooks.h`, add `Wrp81TrackPopupMenuSnapshot`, static layout assertions, the formatter declaration, both `Hooked_*` declarations, and `Wrp81SetRealTrackPopupMenuApis(void*, void*)`.
- [ ] Define state as a bitmask: `0` no hook, bit `1` Ex installed, bit `2` Plain installed, bit `4` installation in progress. `Wrp81GetTrackPopupMenuIatHookState` returns the bitmask; reset clears state and real pointers.
- [ ] Ruling to carry: the bitmask replaces the older single `1/3` state so one `wrp81.dll` can instrument both explorer and a later-loaded twinui module; cost is that this test checks `3` rather than `1` for both APIs installed.
- [ ] In `com_hooks.cpp`, store real API pointers with the existing `StoreRealApi` pattern.
- [ ] Implement the pure formatter with line shapes exactly matching the spec: `wrp81: TrackPopupMenuEx hwnd=0x%llX hmenu=0x%llX itemCount=%d flags=0x%08lX x=%d y=%d ret=%d err=%lu\r\n` and the `TrackPopupMenu` equivalent.
- [ ] Implement both hooks: call real pointer with unchanged arguments; capture `GetLastError()` immediately; call `GetMenuItemCount(hmenu)`; log; restore captured error; return unchanged `BOOL`. A missing real pointer must not synthesize a result or error beyond the native `FALSE` path.
- [ ] In `dllmain.cpp`, implement `Wrp81GetTrackPopupMenuIatHookState`, `Wrp81ResetTrackPopupMenuIatHookState`, and `Wrp81InstallTrackPopupMenuIatHook(HMODULE)` using `PatchImport` and interlocked bits.
- [ ] Call `Wrp81InstallTrackPopupMenuIatHook(host)` from `InstallWrp81Hooks`, and call it for already-loaded and newly-loaded `twinui.pcshell.dll`/`twinui.dll`; do not gate a later module install on bits already set.
- [ ] Log one summary line with `slots ex=%d plain=%d`; absence of either slot must only remove that hook, never change shell behavior.
- [ ] Add exactly four new exports to `wrp81.def`: formatter, getter, reset, installer.
- [ ] Rebuild with `& $make -B tests; 'GREEN_MAKE_EXIT=' + $LASTEXITCODE`; expected `GREEN_MAKE_EXIT=0`.
- [ ] Rerun the focused test; expected `TRACKPOPUPMENU_IAT_HOOK_TEST_EXIT=0` with `STATE=3` and both `FORWARD` lines.
- [ ] Run the full regression command from Task 1; expected every `TEST=... EXIT=0` and `REGRESSION_FAILURES=0`.

## Task 4: Rebuild payload, verify guard, and commit locally

- [ ] Exact command: `& $make -o settingsyncpolicy.def -o settingsyncpolicy.dll sandbox-payload; 'PAYLOAD_MAKE_EXIT=' + $LASTEXITCODE`; expected `PAYLOAD_MAKE_EXIT=0`.
- [ ] Compute SHA-256 of `sandbox\payload\wrp81.dll` and report the exact uppercase value.
- [ ] Verify `sandbox\output\.sandbox_run_once` still equals `SANDBOX_RUN_ONCE=1 AT=2026-11-29T18:29:36.5776954+00:00`.
- [ ] Run `git diff --check`; expected no output and exit `0`.
- [ ] Commit locally, with no push, using message: `diag: log TrackPopupMenu IAT calls`.
- [ ] Verify `git status --porcelain` is empty and report local HEAD.
- [ ] Stop before any Sandbox launch or interactive test.

## Final review focus

Review the whole change range `37f99c2..HEAD` for: (1) any argument, return, or `SetLastError` mutation in either hook; (2) accidental patching of non-target IAT slots; (3) global-state or recursive-install hazards when both explorer and twinui are instrumented; (4) formatter buffer safety and ABI mismatch between header, test, and DLL; (5) any guard clearing, Sandbox launch, push, or behavior-fix drift. The tests do not exercise nested reentrancy, multi-thread installation races, or an actual live context menu; those are explicitly deferred to the future interactive run.
