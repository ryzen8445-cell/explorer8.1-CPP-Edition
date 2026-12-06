# Design: log-only ApplicationFrame CreateWindowInBandEx IAT hook and one diagnostic Sandbox run

Date: 2026-11-29

## Intent

Instrument `wrp81.dll` so the next single disposable Windows Sandbox run records the exact `USER32.dll!CreateWindowInBandEx` call made by `ApplicationFrame.dll` on the worker path that produces `0x80070005`. The hook must log class, band, style, ex-style, thread id, `Wrp81AppFrameScopeActive()`, returned `HWND`, and `GetLastError()`, then forward the original call unchanged. No return value, argument, window state, HRESULT, or fail-fast behavior may change.

## Why

Offline dump analysis resolved the logged target `0x00007FFADC74C910` to `ApplicationFrame.dll+0x2C910` and found the only `CreateWindowInBandEx` import at IAT RVA `0x6AE08`, called from `FUN_18000FE20`. The existing `CreateWindowInBand` hook covers a different name, so it produced no `scope=appframe` window line. A single runtime trace is required before any behavior fix is justified.

## Goals

- Add a log-and-forward IAT hook on `ApplicationFrame.dll!USER32.dll::CreateWindowInBandEx`.
- Pin the import slot RVA to `0x6AE08` while still allowing a synthetic PE fixture in `tools\`.
- Preserve `GetLastError()` across logging; never synthesize or rewrite an `HWND`, error, style, parent, band, argument, or exception.
- Log `tid` and `Wrp81AppFrameScopeActive()` exactly as observed; do not propagate scope across the SHCreateThread worker boundary.
- Add a TDD contract in `tools\test_applicationframe_iat_hook.cpp` for install state, RVA pinning, log format, and last-error preservation.
- Build with the locked toolchain, archive prior evidence, clear the guard once, perform exactly one Sandbox pass, restore the guard, and report exact commands and output.

## Non-goals / anti-goals

- No behavior fix, fallback, retry, HRESULT rewrite, COM identity change, or fail-fast suppression.
- No second Sandbox run, no host `explorer.exe` launch, no Windows 8.1 shell-success claim.
- No whole-`USER32.dll` shadow DLL, no MinHook/detours/ATL/WRL/MSVC project, no new install.
- No use of `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.

## Constraints

- Locked toolchain: `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make via `Makefile`; C++20; x64 Win32; `windows.h`/`objbase.h`/`shlwapi.h` plus standard headers.
- All exported forwarders remain in `wrp81.def` as `ExportName = realdll.ExportName`; `CoCreateInstance` stays intercepted.
- `LdrRegisterDllNotification` is already registered in `src\dllmain.cpp`; reuse its `Wrp81DllNotificationData` ABI and add an `ApplicationFrame.dll` branch.
- Logs go beside the DLL: `wrp81.log`.
- Every verification report states the exact command and exact observed output.

## Approaches considered

1. **Whole `USER32.dll` export override.** Rejected: it would shadow a system DLL with an incomplete stub and violate the locked forward-by-name rule.
2. **Extend the existing non-`Ex` `CreateWindowInBand` shim.** Rejected: section 12.21.17 proved the target calls `CreateWindowInBandEx`, so this path is structurally blind.
3. **Targeted `ApplicationFrame.dll` IAT slot patch by name, with pinned RVA assertion.** Chosen: follows `PatchImport` precedent, touches only one specific slot, and remains log-and-forward.

## Chosen design

### Exports and state

Add to `wrp81.def` and implement in `src\dllmain.cpp` / `src\com_hooks.cpp`:

- `Wrp81FormatApplicationFrameIatDiagnostic` — pure wide-string formatter for a snapshot struct.
- `Wrp81FindApplicationFrameIatSlotRva` — read-only import walk returning `0x6AE08` for the real module and the synthetic fixture.
- `Wrp81GetApplicationFrameIatHookState` / `Wrp81ResetApplicationFrameIatHookState` — state seam for TDD; production never reopens a failed state.
- `Wrp81InstallApplicationFrameIatHook(HMODULE)` — state guard `0 → 2 → 1/3`, self-pointer rejection, RVA assertion, then `PatchImport(..., "USER32.dll", "CreateWindowInBandEx", ...)`.

The RVA guard is not an exception for fixtures: the test builds a synthetic PE whose import descriptor places the `CreateWindowInBandEx` `FirstThunk` at exactly `0x6AE08`, and whose `SizeOfImage` covers it. Real modules must match the same pin.

### Hook

`Hooked_CreateWindowInBandEx` mirrors the 13-argument `CreateWindowInBandEx` ABI. It calls the saved original pointer first, captures `GetLastError()` immediately, formats/logs one wide line, then calls `SetLastError(captured)` and returns the original `HWND`. It never invokes `Wrp81CreateWindowInBandFallback`.

Log line shape:

```text
wrp81: ApplicationFrame CreateWindowInBandEx tid=%lu scope=%d class=%ls name=%ls band=%lu style=0x%08lX ex=0x%08lX x=%d y=%d w=%d h=%d parent=%p menu=%p instance=%p lpParam=%p -> %p err=%lu rva=0x6AE08
```

### Installation

- Add `Wrp81IsApplicationFrameBaseName` beside the existing loader-notification name checks.
- Call the installer from the `ApplicationFrame.dll` notification branch and from an already-loaded check in `InstallWrp81Hooks`.
- Log one install summary and one failure line; do not retry a failed state.

### TDD contract

`tools\test_applicationframe_iat_hook.cpp` loads `.\wrp81.dll` and verifies:

1. All five exports exist.
2. Formatter renders the exact field names/values, including `scope=0`, `tid`, `band`, `style`, `ex`, `err`, and `rva=0x6AE08`.
3. A synthetic writable PE with `SizeOfImage >= 0x6AE09`, import descriptor `Name` = `USER32.dll`, `OriginalFirstThunk` carrying a by-name `CreateWindowInBandEx`, and `FirstThunk` = `0x6AE08` yields `Wrp81FindApplicationFrameIatSlotRva == 0x6AE08`.
4. Installer accepts the fixture, state becomes `1`, the slot equals the hook address, and saved real pointer equals the fixture's original slot.
5. Reset state, corrupt the fixture's import name, installer returns FALSE/state `3`, and the slot remains unchanged.
6. A direct call to the hook forwarder with a test real function that returns a known `HWND` and sets `ERROR_ACCESS_DENIED` restores that error after logging and returns the same `HWND` (covered by formatter/state contract plus code review if a callable test seam is not exported).

### Verification and single run

- RED test, then GREEN test, exact commands/output recorded.
- Build: `make -o settingsyncpolicy.def -o settingsyncpolicy.dll sandbox-payload`.
- Archive prior `sandbox\output\dumps\explorer.exe.4988.dmp`, `cdb_analysis_explorer.exe.4988.txt`, `wrp81.log`, and `sandbox_summary.txt` with SHA-256 before clearing the guard.
- Record host `explorer.exe` PIDs, clear `.sandbox_run_once`, launch `sandbox\run_sandbox_with_cdb.ps1` exactly once, record launch PID/completion/exit and analyzer exit.
- Restore/confirm `.sandbox_run_once`, record host PIDs again, new dump path/hash, and exact log lines for `CreateWindowInBandEx`.
- Append report section `12.21.18` and ledger entry `209` with exact commands/output and `OBSERVED / INFERENCE / UNKNOWN`.
