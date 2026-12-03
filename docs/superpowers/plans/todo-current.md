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

## Remaining blockers / do not close early
- [ ] Run a real Windows 8.1 x64 `explorer.exe` before claiming Win8.1 shell success. Current host is Windows 10 `10.0.19045`/Sandbox `10.0.19041`.
- [ ] If the private IID `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}` must be satisfied, prove its contract before any behavioral change; no speculative COM stub is justified by the current evidence.
- [ ] If further instrumentation is needed, write the failing test first and keep all changes read-only/diagnostic-only: no context mutation, no exception suppression, no blanket invalid-parent NULL/1400 fix, no `WM_DESTROY`/`0x0090` suppression, no twinui/host patch.
