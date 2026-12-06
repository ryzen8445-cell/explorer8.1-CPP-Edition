# Design: log-only `TrackPopupMenuEx` / `TrackPopupMenu` IAT probe

Date: 2026-11-29

## Intent

Instrument `wrp81.dll` so a future interactive Sandbox run records the exact `USER32.dll` menu-tracking call that follows `WM_CONTEXTMENU` on `Shell_TrayWnd`. The probe must log `hwnd`, `hmenu`, `itemCount=GetMenuItemCount(hmenu)`, `flags`, `x`, `y`, `ret`, and `err=GetLastError()` for both `TrackPopupMenuEx` and `TrackPopupMenu`, then forward the original call unchanged. No argument, return value, menu state, `SetLastError` value, window state, HRESULT, or fail-fast behavior may change.

## Why

The interactive log shows `WM_RBUTTONDOWN` (`0x0204`) -> `WM_RBUTTONUP` (`0x0205`) -> `WM_CONTEXTMENU` (`0x007B`) -> `WM_INITMENU` (`0x0116`, `hmenu=0x30195`) -> `WM_INITMENUPOPUP` (`0x0117`) -> `WM_UNINITMENUPOPUP` (`0x0125`) on `Shell_TrayWnd` (`0x30194`). That proves the menu is built and torn down, but the log has no `TrackPopupMenu*`, `IContextMenu`, or post-override `CoCreateInstance` coverage, so the abort point is unknown.

## Recon findings

- `src\dllmain.cpp` `PatchImport(module, dllName, functionName, ...)` walks the by-name import table, swaps one slot under `PAGE_READWRITE`, restores protection, and verifies writeback.
- Existing `USER32` diagnostic hooks (`DefWindowProcW`, `SendMessageW`, `DispatchMessageW`, etc.) are installed through that same `PatchImport` path around lines 4598-4664, with real pointers passed to `src\com_hooks.cpp` via `Wrp81SetRealShellGuardApis`.
- `objdump -p` on the tracked Windows 8.1 `explorer.exe` (`6.3.9600.17415`) shows `USER32.dll!TrackPopupMenuEx` at IAT RVA `0x187DD8` and `USER32.dll!GetMenuItemCount` at `0x188298`. It imports no `TrackPopupMenu` by name.
- The host `C:\Windows\System32\twinui.pcshell.dll` (`10.0.19041.7181`, not the Windows 8.1 binary) imports `USER32.dll!TrackPopupMenu` at `0x541730` and `GetMenuItemCount`. This is supporting evidence only; no Windows 8.1 success claim is made from it.
- `sandbox\output\.sandbox_run_once` must remain untouched. No Sandbox launch is part of this change.

## Goals

- Add log-and-forward IAT hooks for both `TrackPopupMenuEx` and `TrackPopupMenu` on the host module.
- Add a TDD contract in `tools\test_trackpopupmenu_iat_hook.cpp` for install state, argument forwarding, `GetMenuItemCount`, log fields, return value, and `GetLastError` preservation.
- Reuse the existing `PatchImport` mechanism; patch only matched slots and report missing slots without changing behavior.
- Rebuild only the payload with `make -o settingsyncpolicy.def -o settingsyncpolicy.dll sandbox-payload`; commit test, implementation, def, Makefile, and design changes locally; do not push and do not launch Sandbox.

## Non-goals / anti-goals

- No behavior fix, menu retry, HRESULT rewrite, COM identity change, fail-fast suppression, or Start/menu success claim.
- No Sandbox launch, no guard clear or restore, no host `explorer.exe` launch, no push.
- No whole-`USER32.dll` shadow DLL, no MinHook/detours/ATL/WRL/MSVC project, no new install.
- No use of `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.

## Constraints

- Locked toolchain: `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via `Makefile`; C++20; x64 Win32; `windows.h`/`objbase.h`/`shlwapi.h` plus standard headers.
- All exported forwarders stay in `wrp81.def` as `ExportName = realdll.ExportName`; `CoCreateInstance` stays intercepted.
- Logs go beside the DLL: `wrp81.log`.
- Every verification report states the exact command and exact observed output.

## Approaches considered

1. **Hook the window-proc return for `0x007B`/`0x0116`/`0x0117` only.** Rejected: it can show the message outcome but cannot expose the `TrackPopupMenu*` return code or `GetLastError` that the user explicitly needs.
2. **Code-cave/detour patch inside `explorer.exe`.** Rejected: repository rules require direct export overrides plus manual IAT/vtable patching via `VirtualProtect`; no detours or hooking library.
3. **Targeted by-name IAT patch with log-and-forward hooks.** Chosen: follows the established `PatchImport` precedent, patches only the two named slots when present, and is the smallest change that captures the requested fields.

## Chosen design

### Exports and state

Add to `wrp81.def` and implement in `src\dllmain.cpp` / `src\com_hooks.cpp`:

- `Wrp81FormatTrackPopupMenuDiagnostic` — pure wide-string formatter for a fixed-layout snapshot struct.
- `Wrp81GetTrackPopupMenuIatHookState` / `Wrp81ResetTrackPopupMenuIatHookState` — TDD state seam.
- `Wrp81InstallTrackPopupMenuIatHook(HMODULE)` — installs both APIs through `PatchImport(host, "USER32.dll", ...)` and records per-API slot state.

The two APIs share one state object but keep separate `installedEx`/`installedPlain`, `slotRvaEx`/`slotRvaPlain`, and real-function pointers. A missing slot is a diagnostic condition, not a fatal install failure.

### Hook

`Hooked_TrackPopupMenuEx` and `Hooked_TrackPopupMenu` mirror the Win32 ABIs:

```cpp
BOOL TrackPopupMenuEx(HMENU hmenu, UINT flags, int x, int y,
                      HWND hwnd, LPTPM_PARAMS params);
BOOL TrackPopupMenu(HMENU hmenu, UINT flags, int x, int y,
                    int reserved, HWND hwnd, LPRECT rect);
```

Each hook calls the saved original first, captures `GetLastError()` immediately, computes `GetMenuItemCount(hmenu)` after that capture, formats/logs one wide line, calls `SetLastError(captured)`, then returns the original `BOOL`. Logging never changes the return or error.

Log line shape:

```text
wrp81: TrackPopupMenuEx hwnd=0x%llX hmenu=0x%llX itemCount=%d flags=0x%08lX x=%d y=%d ret=%d err=%lu\r\n
wrp81: TrackPopupMenu hwnd=0x%llX hmenu=0x%llX itemCount=%d flags=0x%08lX x=%d y=%d ret=%d err=%lu\r\n
```

Formatting is exported so the test can verify field names/values without relying on string parsing alone.

### Installation

- Add a non-exported `Wrp81SetRealTrackPopupMenuApis(ex, plain)` in `com_hooks.h/.cpp`, called from `InstallWrp81Hooks` after both `PatchImport` calls.
- Log one install summary: `iat: diag TrackPopupMenu slots ex=%d plain=%d`.
- Do not add the new hooks to the existing `guard...` failure gate that logs `one or more shell guard slots not found`; menu tracking is optional and must not weaken required shell hook checks.

### TDD contract

`tools\test_trackpopupmenu_iat_hook.cpp` loads `.\wrp81.dll` and verifies:

1. Required exports exist; RED fails here before implementation.
2. The formatter renders both API names and all requested fields with known values.
3. A synthetic writable PE imports both APIs at non-zero IAT indices with neighboring dummy slots; installer patches only the matched slots and records their RVAs.
4. Direct calls through both hooked slots forward every argument to test real functions, return the known `BOOL`, and restore the known `GetLastError` after logging.
5. The log written since the call contains `itemCount=`, the known `flags`, `x`, `y`, `ret`, and `err=` values for each API.
6. A failed install (corrupted DLL name) leaves both slots unchanged and enters terminal state without changing arguments or errors.

### Verification sequence

- Add the test source and `Makefile` target first, then run `make.exe -B tests` and the focused test to record RED.
- Implement the hooks, rerun the focused test and the full direct test suite to record GREEN and `REGRESSION_FAILURES=0`.
- `git diff --check`, restore CRLF if the edit tool changes line endings, then commit locally.
- Build payload with `make -o settingsyncpolicy.def -o settingsyncpolicy.dll sandbox-payload`, report the new `wrp81.dll` SHA-256, confirm guard unchanged, and stop before Sandbox.
