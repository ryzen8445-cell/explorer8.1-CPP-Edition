# Current debugging todo

## Phase 1 — Root cause investigation
- [x] Read VEH and Sandbox evidence for the reproducible `0xC0000005` at `wrp81.dll+0x20010`.
- [x] Confirm `+0x20010` is read-only typeinfo data, not executable code.
- [x] Interpret the two retained REA evidence records not yet reviewed (not decisive).
- [x] Trace the final `apvisual QI` / vtable / callback path that tries to transfer control to `+0x20010`.
- [x] Decide whether `0xC000041D` is only the `KiUserCallbackDispatcher` wrapper around the shim AV.
- [x] Prove APVisual stub vtable lacked `+0x38`; add `Method06`/`Method07`; verify 3-arg signature.
- [x] Confirm no VEH/fatal exception remains after the final APVisual fix.
- [x] Explain `TARGET_EXITED=1 EXIT_CODE=0x000005BB` after full tray creation: WER/Winlogon restart after target crash in host `twinui.pcshell.dll` (`0x80270233` at `+0x4dc6ec`); `0x5BB` is `ERROR_RESTART_APPLICATION` tied to that path, not proven to be a literal `WinMain` return.
- [x] Explain why post-exit `Shell_TrayWnd`/`Progman` are owned by the restarted Explorer PID, not the target PID.
- [x] Run a stock-`explorer.exe` control in disposable Sandbox with the same kill/restart sequence.

## Phase 2 — Pattern analysis
- [x] Compare the working APVisual call sequence with the final pre-crash sequence.
- [x] Compare source-level vtable layout and hook/probe thunk patterns against the observed registers and stack.
- [x] Compare target exit/window-owner behavior against the stock-explorer control: stock control stays alive and owns the tray; target control crashes, WER logs `twinui.pcshell.dll`, and Winlogon owns the tray after restart.

## Phase 3 — Hypothesis and testing
- [x] State a single causal hypothesis only after the read-only trace.
- [x] Add the smallest diagnostic logging needed, if static evidence is insufficient; no context mutation or exception suppression.
- [x] Test the shell-restart/harness hypothesis with a read-only control, changing no target code.

## Phase 4 — Implementation
- [x] Do not implement a behavioral fix until root cause is proven.
- [x] Reproduce in Windows Sandbox only with hash-verified fresh payloads.
- [x] Decide whether any code change is warranted after the control result: no behavioral target-code change; harness-only WER/XML capture was added with TDD RED/GREEN.
- [x] Use verification-before-completion before any success claim.

## Documentation
- [x] Append exact commands/outputs and Evidence IDs to `docs/real-target-report.md` (section 10ad) and `docs/superpowers\plans\ledger-wrp81.md` (entry 174).
- [x] Fixed `Makefile sandbox-payload` copy failure; stale-payload hazard now fixed too (in-VM runner resets `wrp81.log` and `theme_guard.log` before use, reports `LOG_RESET=`/`THEME_GUARD_LOG_RESET=`, and the wiring test asserts each reset precedes its consumer).
- [x] Fixed WER empty-file evidence inflation: the in-VM WER scan now skips null/whitespace content before the `explorer|twinui|80270233` filter (archived run had counted a 0-byte `WER\Temp` file); the wiring test asserts the guard precedes the filter.
- [x] Fixed structured WER evidence dropping signature values: the in-VM scan now also records `Sig[n].Name=`/`Sig[n].Value=` lines, so exception code and offset are captured as structured `WER_FILE_LINE` entries instead of only inside truncated `content=`.
- [x] Fixed `test_taskbar_com_proxy` loading an external checkout's DLL: the test now derives `wrp81.dll`/`wrp81.log` from its own executable path, and the wiring test fails if any test source hardcodes a `Desktop\WIN81SHELL` path or drops `GetModuleFileNameW`.
- [x] Scoped WER evidence to the current run: the harness records `WER_SCAN_SINCE=` from `$runStart`, skips WER files older than that before reading them, and writes `mtime=` on every `WER_FILE`; the wiring test asserts the timestamp precedes launch and the filter precedes the read (host archive had 11 stale matching reports).
- [x] Scoped event-log evidence to the current run: replaced the relative `StartTime = (Get-Date).AddMinutes(-5)` window with `StartTime = $runStart` plus `TimeCreated -ge $runStart`; the wiring test forbids `AddMinutes(-5)` and asserts the scope precedes `EVENTLOG_COUNT=`.
- [x] Fixed false `EVENTLOG_ERROR` on clean runs: `Get-WinEvent` throws `NoMatchingEventsFound` when the run window has no Application events, which the harness reported as a query error; the harness now treats that specific error as an empty result and emits `EVENTLOG_RAW_COUNT=`, `EVENTLOG_NO_MATCH=`, `EVENTLOG_COUNT=0`.
- [x] Added in-guest PNG screenshots: `Save-Screenshot` uses `System.Drawing`/`CopyFromScreen` and `ImageFormat]::Png` to write `screenshot_shell_1.png` (right after shell launch) and `screenshot_shell_2.png` (after the theme guard settles), logging `SCREENSHOT_1_*`/`SCREENSHOT_2_*` path/size/resolution/error; the launcher clears stale PNGs and `theme_guard.log`, the `.wsb` opts in with `WRP81_THEME_GUARD=1`, and the wiring test pins call ordering, payload byte-identity, and cleanup.
- [x] Maintain: no host target launch, no Windows 8.1 shell success claim.

## Phase 5 — Fail-fast HRESULT pinning (2026-11-24)
- [x] TDD RED/GREEN diagnostic-only `RaiseFailFastException` IAT hook on `twinui.pcshell.dll`.
- [x] Pin exact `ExceptionInformation[0]` = `0x80070005` (`E_ACCESSDENIED`), `NumberParameters=1`, `ExceptionFlags=1`.
- [x] Pin exact runtime caller `twinui.pcshell.dll+0x1C81EE` in `FUN_1801c7fb4`; wrapper call `0x1801C81E9`.
- [x] Pin exact trigger: `QueryInterface` for private IID `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}` on the `FUN_1801cca88` object returns `0x80070005`.
- [x] Prove hook is log-and-forward only; WER/Winlogon still report `0x80270233` and restart Explorer.
- [x] Document exact commands/output/Evidence IDs in report section 10ae and ledger entry 175.

## Phase 6 - Test A: pre-launch 8.1 theme apply (2026-12-03, commit `481f0a6`)
- [x] TDD RED: wiring test asserted pre-launch apply, `START_WIDTH`, `SYS_PAGER_WIDTH`, `TRAYCLOCK_DARK_PIXELS`; observed `EXIT=1` with 8 failures.
- [x] TDD GREEN: harness applies theme before launch, re-applies after, emits layout/clock metrics; wiring gate `PASS`, `EXIT=0`.
- [x] One authorized live Sandbox pass (run `2026-12-03T21:04:45Z`, guest PID `3252`).
- [x] Observed RED: `THEME_PRELAUNCH_APPLIED=1`, guard `ASSET_BUILD=6.3.9600 THEME_OK=1 ACTIVE_OK=1`, but `START_WIDTH=0`, `SYS_PAGER_WIDTH=0`, `TRAYCLOCK_DARK_PIXELS=0`, `TARGET_EXITED=0`.
- [x] Rects: `Shell_TrayWnd` (0,734)-(1520,774); `Start` (0,734)-(0,774); `SysPager` (1405,735)-(1405,735); `TrayClockWClass` (1441,735)-(1511,773).
- [x] Screenshots: both `394832` B, `1520x774`, SHA-256 `77FED627...153802E`; clock rect single colour `255,255,255` (2660 px, ink 0). Prior run's shot had 23 near-white values in the same rect.
- [x] Static: 8.1 `explorer.exe` imports `UxTheme.dll` statically (38 entries); `OpenThemeData` IAT RVA `0x188B70`, `IsThemePartDefined` `0x188AE0`, `GetThemePartSize` `0x188BF0`. `FUN_14003e74c` opens `TaskBand2` and only uses hardcoded fallbacks when `OpenThemeData` returns NULL; a non-NULL handle with zero part metrics yields zero layout.
- [x] Conclusion: registry/file theme application does not make the shell consume 8.1 metrics. Next evidence must come from inside the process.

## Phase 7 - Test B: in-process uxtheme probe (TDD RED first)
- [x] RED: `tools\test_theme_probe.cpp` loads `wrp81.dll`, builds a synthetic `UxTheme.dll` import fixture, and failed with `FAIL: missing theme probe exports` / `THEME_PROBE_TEST_EXIT=1`.
- [x] GREEN: log-and-forward IAT hooks for `OpenThemeData`, `GetThemePartSize`, `IsThemePartDefined`; state/reset/install exports; installer invoked from `InstallWrp81Hooks`.
- [x] Observed GREEN: `INSTALL first=1 state=7 ...`, `FORWARD_OPEN ret=1111222233334444 err=5`, `FORWARD_PART_SIZE hr=0x00000000 cx=70 cy=38 err=87`, `FORWARD_PART_DEFINED ret=1 err=2`, `INSTALL bad=0 state=0 slots_unchanged=1`, `THEME_PROBE_TEST_EXIT=0`.
- [x] Full gate: `make clean/-B all/-B patch/-B tests/dist/sandbox-payload` exit `0`, no warnings; 24/24 tests pass (three need documented arguments); event-XML test PASS; theme guard 22/22; export parity `107/19/0`; forwarder audit `19/19`; TLS patched.
- [x] Evidence target: theme handle non-NULL vs NULL, `TaskBand2`/`Start` part/state queries, returned `SIZE`, and `IsThemePartDefined` answers.
- [x] Live capture (authorized, `RUN_AT=2026-12-04T22:08:37.9414514+00:00`, guest `LAUNCH_PID=4856`): 44 `wrp81: theme` lines. `OpenThemeData` returned non-NULL for `TaskBand2` (0x1000B/0x2000B/0x3000B/0x4000B), `TaskBand2Composited::TaskBand2`, `TaskBar2::TaskBar`, `TaskBar2Composited::TaskBar`, `Clock` (0x10007), `TrayNotify` (3 of 5), `Button`, `Flyout`, `TaskbandExtendedUI`. Every `GetThemePartSize(TaskBand2, part=13, state=0, sizeType=1)` returned `hr=0x00000000 cx=1 cy=1`. `IsThemePartDefined` was never called (0 lines). `class="Start"` never opened.
- [x] Control on host stock theme: `TaskBand2` non-NULL but `IsThemePartDefined(part=13,state=0)=0` and `GetThemePartSize` = `1x1`; `Clock`/`TrayNotify`/`Start` = NULL `0x80070490`. So `1x1` is the "part not defined" sentinel, and the guest style is not wholesale stock (it defines `Clock`/`TrayNotify`).
- [x] Conclusion: hypothesis H confirmed for the mechanism — non-NULL handle skips the NULL-only fallback (`explorer+0x3e7b2 -> 0x1400cdfb0`) and the taskband lays out from a 1x1 part metric. Live layout stayed RED (`START_WIDTH=0`, `SYS_PAGER_WIDTH=0`, `TRAYCLOCK_DARK_PIXELS=0`), screenshots byte-identical to the previous run.
- [ ] Next probe: determine why `TaskBand2` part 13 is undefined in the style the process actually loaded (class present, part absent), without changing behavior.

## Remaining blockers / do not close early
- [ ] Run a real Windows 8.1 x64 `explorer.exe` before claiming Win8.1 shell success. Current host is Windows 10 `10.0.19045`/Sandbox `10.0.19041`.
- [ ] If the private IID `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}` must be satisfied, prove its contract before any behavioral change; no speculative COM stub is justified by the current evidence.
- [ ] If further instrumentation is needed, write the failing test first and keep all changes read-only/diagnostic-only: no context mutation, no exception suppression, no blanket invalid-parent NULL/1400 fix, no `WM_DESTROY`/`0x0090` suppression, no twinui/host patch.
