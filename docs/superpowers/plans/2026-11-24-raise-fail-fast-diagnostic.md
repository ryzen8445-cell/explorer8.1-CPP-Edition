# 2026-11-24 — Diagnostic RaiseFailFastException capture

## Goal

Pin the exact `ExceptionInformation[0]` HRESULT and the runtime caller of the Windows 10 `twinui.pcshell.dll` fail-fast observed with target exit `0x5BB`, without changing exception disposition or any target behavior.

## Constraints

- Disposable Windows Sandbox only; never launch the wrapped target on the host.
- Read-only/log-and-forward only. No exception suppression, no context mutation, no behavioral fix.
- Win32 SDK headers already used by the project; no third-party hooks.
- TDD: write the failing test first.
- Final report must give exact commands and exact observed output, and must not claim Win8.1 shell success.

## Static anchors already established

- Target: `C:\Windows\System32\twinui.pcshell.dll`, SHA-256 `5b741c5bc9b0a74efaa19a292573bcaad570e5532a63b0082e93fab4e1d12142`, image base `0x180000000`.
- `FUN_1804dc634` builds `EXCEPTION_RECORD`: `ExceptionCode=0x80270233`, `ExceptionFlags=1`, `NumberParameters>=1`, `ExceptionInformation[0]` = sign-extended HRESULT parameter.
- `FUN_1804dc26c` is the sole caller of `FUN_1804dc634`; it derives that HRESULT from `dword ptr [RDX]`, zeroes R8/R9, then calls the fail-fast wrapper.
- `twinui.pcshell.dll` imports `RaiseFailFastException` from `api-ms-win-core-errorhandling-l1-1-2.dll`, IAT RVA `0x5419B8` (`VA 0x1805419B8`).
- The call is `CALL qword ptr [0x1805419B8]` at `0x1804DC6E5`; WER reported offset `0x4DC6EC`.

## Tasks

1. [x] Static REA: confirm importer, IAT slot, call site, sole caller, and `ExceptionInformation[0]` provenance.
2. [x] TDD RED: add `tools/test_raise_fail_fast_hook.cpp` and Makefile target; verify it fails because exports/strings are absent. Observed `FAIL: missing Wrp81FormatRaiseFailFastDiagnostic export`, `RAISE_FAIL_FAST_TEST_EXIT=1`.
3. [x] Implement diagnostic-only hook in `src/dllmain.cpp`:
   - exported `Wrp81FormatRaiseFailFastDiagnostic` for exact log-line formatting;
   - exported `Wrp81EnsureRaiseFailFastDiagnostic` to lazily patch `twinui.pcshell.dll`'s `RaiseFailFastException` IAT slot;
   - hook logs code, flags, parameter count, all four `ExceptionInformation` values, low-32 HRESULT, and a module+RVA stack using the existing log/flush path;
   - forwards to the original function unchanged.
4. [x] Call the lazy installer from the existing `Hooked_NtUserDestroyWindow` probe, before forwarding, plus narrow lifecycle hooks as a fallback.
5. [x] Add exports to `wrp81.def`; add Makefile dependencies/targets.
6. [x] TDD GREEN: run the new test plus the full local suite. All eight tools `EXIT=0`; `RAISE_FAIL_FAST_TEST_EXIT=0`.
7. [x] Build `make tools`, `tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe`, `make dist sandbox-payload`; hash-verify payload parity. All exit markers 0; six root/payload hashes match.
8. [x] Run disposable Windows Sandbox; capture `raise-fail-fast` lines, exact HRESULT, caller RVA, WER/Winlogon lines, and no host launch. `SANDBOX_COMPLETE=True`, harness PID 5016.
9. [x] Map captured return addresses to REA procedures and document exact commands/output/Evidence IDs in `docs/real-target-report.md` (section 10ae) and `docs/superpowers/plans/ledger-wrp81.md` (entry 175).
10. [x] Re-run verification gates before any completion claim; no Win8.1 shell success claimed.

## Result (2026-11-24)

- Exact `ExceptionInformation[0]` HRESULT: `0x80070005` (`E_ACCESSDENIED`), sign-extended as `0xFFFFFFFF80070005`; `NumberParameters=1`, `ExceptionFlags=0x00000001`.
- Exact runtime caller: `twinui.pcshell.dll+0x1C81EE` in `FUN_1801c7fb4`; wrapper call at `0x1801C81E9`, source-line immediate `0x1373`.
- Exact trigger: `QueryInterface` on the `FUN_1801cca88` object for private IID `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}` returns `0x80070005`; not a benign code, so `FUN_1804dc26c` fail-fasts.
- Hook is log-and-forward only: WER still records `0x80270233` and Winlogon still restarts Explorer. No behavioral fix applied.

## Done when

The exact `ExceptionInformation[0]` HRESULT and caller RVA are observed in Sandbox, the hook is proven log-and-forward only, and all evidence is recorded without claiming Win8.1 shell success.
