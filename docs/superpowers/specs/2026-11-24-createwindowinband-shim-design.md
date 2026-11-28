# Design: narrow `CreateWindowInBand` fallback shim (2026-11-24)

## Intent

Fix the observed `twinui.pcshell.dll` fail-fast (`0x80270233` with `ExceptionInformation[0]=0x80070005`) at its proven root cause: `CreateWindowInBand` returns NULL with `ERROR_ACCESS_DENIED` while creating `ApplicationManager_ImmersiveShellWindow`. The shim retries that exact window with standard `CreateWindowExW` in the normal desktop band. This implements Option #1 from `docs/real-target-report.md` §10af.

## Goals

- Hook `twinui.pcshell.dll`'s own `CreateWindowInBand` import and its `GetProcAddress` import when the module loads.
- Log every `CreateWindowInBand` call with class, band, ex-style, style, parent, result HWND, and last error.
- On NULL + `ERROR_ACCESS_DENIED` for the exact target class, retry with `CreateWindowExW` using the same first 12 arguments.
- Preserve all other behavior, including all other classes, successful calls, and other error codes.
- Add a TDD unit test with RED/GREEN evidence and verify in disposable Windows Sandbox.

## Non-goals / anti-goals

- No fail-fast suppression, context mutation, or HRESULT rewriting.
- No private COM interface synthesis.
- No band-privilege/token manipulation.
- No host `explorer.exe` launch.
- No claim of Windows 8.1 shell success; no real Windows 8.1 x64 shell is run.

## Constraints

- Toolchain locked to `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make via `Makefile`, C++20, x64 Windows.
- Zero dependencies; no MinHook/detours/ATL/WRL/third-party library.
- Only standard Win32 SDK headers plus shipped C++ headers; `LdrRegisterDllNotification` will be resolved dynamically from `ntdll.dll` with locally declared minimal structs, not via a new header.
- Forwarders remain `ExportName = realdll.Name` in `wrp81.def`; new local test seam uses the existing bare-export pattern.

## Approaches considered

1. **Extend the existing poll-on-call lazy installer.** Rejected: it only runs from selected window/destroy hooks and can miss the first `twinui.pcshell.dll` call.
2. **Loader notification + IAT patch + narrow `GetProcAddress` hook (chosen).** Catches `twinui.pcshell.dll` at load time, patches the named standard import, and also covers dynamic resolution without changing other `GetProcAddress` results.
3. **Hard-code the observed IAT RVA `0x5425F8`.** Rejected: version-fragile and does not cover `GetProcAddress`.

## Design

### Core shim

Add an exported test seam `Wrp81CreateWindowInBandFallback` in `src/dllmain.cpp`:

- Inputs: original HWND, original last error, ex-style, class pointer/atom, window name, style, x/y/width/height, parent, menu, instance, lpParam, and band.
- Returns the retried HWND or NULL.
- Performs fallback only when: original HWND is NULL, original error is `ERROR_ACCESS_DENIED`, and the class is the exact wide string `ApplicationManager_ImmersiveShellWindow`. **Superseding ruling (2026-11-24):** the static twinui trace does pass that wide string, but the disposable Sandbox also produced `class=atom=49453`. `GetAtomNameW`/`GetAtomNameA` returned 0 for the atom, so no general runtime atom-to-name resolution is added; read-only REA instead identified that atom's registration as `L"Worker Window"` in `explorer.exe` (`ex=0x8`, `band=0xE`), which is outside the authorized class. Atom calls therefore remain logged but are never retried. Cost if wrong: the Sandbox target still exits `0x5BB`; benefit: no unauthorized class is silently changed. Evidence: `docs/real-target-report.md` §10ag, sections 1 and 6.
- Calls `CreateWindowExW(dwExStyle, lpClassName, lpWindowName, dwStyle, x, y, nWidth, nHeight, hWndParent, hMenu, hInstance, lpParam)`.
- Logs a fallback line with the original and retry results.
- Uses a resolved real `CreateWindowExW` pointer so the retry does not recurse through a patched IAT.

### Hook

Modify `Hooked_CreateWindowInBand` in `src/com_hooks.cpp`:

1. Call `g_realCreateWindowInBand` first.
2. Capture `GetLastError()` immediately.
3. Log all calls with class, band, ex-style, style, parent, result HWND, and error.
4. If fallback conditions hold, call `Wrp81CreateWindowInBandFallback`.
5. Restore the last error of the final returned result before returning.

### Loader-time installation

In `src/dllmain.cpp`:

- Resolve `LdrRegisterDllNotification` dynamically from `ntdll.dll` at process attach.
- Define minimal local `LDR_DLL_NOTIFICATION_DATA` and callback types.
- On DLL-load notification for `twinui.pcshell.dll`, patch:
  - `CreateWindowInBand` by name via existing `PatchImport`.
  - `GetProcAddress` by name with a narrow hook that only substitutes `"CreateWindowInBand"`; all other names forward unchanged.
- Make installation idempotent with `InterlockedCompareExchange`.
- ~~Reuse the existing `Wrp81EnsureRaiseFailFastDiagnostic` call sites as a secondary lazy trigger.~~ **Superseded by final-review ruling (2026-11-24):** keep loader notification as the single installation path. The disposable Sandbox observed `LdrRegisterDllNotification status=0x00000000` and a real `loader notification twinui.pcshell.dll`, and the API is available on the supported OS range. Calling the installer from unrelated lifecycle hooks would add installer work under arbitrary loader-lock call sites without a proven failure to repair. Cost if wrong: if registration itself fails, the shim is not installed; benefit: one auditable installation path and no new loader-lock risk.

### Tests

- New `tools/test_createwindowinband_shim.cpp` loads `wrp81.dll` and resolves `Wrp81CreateWindowInBandFallback`.
- RED: missing export fails the test.
- GREEN: a registered test window class is retried successfully when original=NULL/error=5; a different class is not retried; a successful original is not retried; a non-5 error is not retried; the `GetProcAddress` shim substitutes only `CreateWindowInBand`.
- Wire target into `Makefile` `tests` dependency list.

### Verification chain

```text
make tools
test_createwindowinband_shim.exe  (RED before implementation, GREEN after)
make tools; pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe; make dist sandbox-payload
WindowsSandbox.exe sandbox\wrp81_sandbox.wsb  (disposable only)
```

Sandbox acceptance checks: no new `raise-fail-fast code=0x80270233 ... hresult=0x80070005`; fallback line present; `LAUNCH_PID` target stays alive; no Winlogon shell restart caused by the target; exact `wrp81.log` and `sandbox_summary.txt` excerpts recorded.

## Builder calls already made

- Use the existing `PatchImport` helper rather than a new IAT walker.
- Use a local struct declaration for loader notification data because no extra SDK header is permitted.
- Restrict fallback to the exact target class string so other banded windows are unaffected.
- Keep all diagnostics log-only except for the single authorized retry.

## Final review follow-up (2026-11-24)

A fresh-context reviewer found three Important issues. Two were fixed with RED→GREEN tests:

1. `Hooked_CreateWindowInBand` discarded a failed `CreateWindowExW` retry's last error and reported the original `5`. The hook now uses `GetLastError()` unconditionally after the seam; the seam already restores the original error for non-matching classes. RED: `HOOK_RETRY_ERROR expected=1400 actual=5`. GREEN: `expected=1400 actual=1400`.
2. A partial `twinui.pcshell.dll` IAT installation reset state to 0, allowing a retry to store `Hooked_CreateWindowInBand` as its own real pointer. Failure is now terminal state 3, and self-pointer results are rejected. RED: `SHIM_STATE before=0 afterFail=0 afterRetry=0`. GREEN: `before=0 afterFail=3 afterRetry=3`.
3. The missing secondary lazy trigger was declined by the ruling recorded under "Loader-time installation" above.

Tests gained two exported seams for these checks: `Wrp81SetRealCreateWindowInBand` (inject a fake real API) and `Wrp81GetTwinuiShimState` (assert terminal state). Both are bare local exports in `wrp81.def`; they do not change forwarding.
