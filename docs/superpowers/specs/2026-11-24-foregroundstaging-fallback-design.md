# Design: Authorize `ForegroundStaging` in the narrow `CreateWindowInBand` fallback

Status: approved 2026-11-24. Size: small change.

## Intent and why

The final disposable Sandbox run showed one unhandled `NULL + ERROR_ACCESS_DENIED` call:

```text
[pid=4932 tid=5036] wrp81: guard CreateWindowInBand class=ForegroundStaging name=(null) style=0x80000000 ex=0x08200088 band=16 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadc900000 lpParam=00000000006c2670 -> 0000000000000000 err=5
```

It was immediately followed by `raise-fail-fast code=0x80270233 ... hresult=0x80070005`. The user authorized adding this exact class to the existing narrow fallback so the retry is attempted with `CreateWindowExW` and the outcome can be observed. This is a diagnostic/compatibility extension only; it is not a claim that the Windows 8.1 shell works.

## Goals

- Accept exact `L"ForegroundStaging"` in both the wide-string path and the integer-atom path of `Wrp81IsAuthorizedFallbackClass` in `src/dllmain.cpp`.
- Keep atom resolution as `GlobalGetAtomNameW` → `GetAtomNameW` → `RegisterClassExW`-derived map (`src/com_hooks.cpp`), unchanged.
- Extend TDD coverage for the string and atom paths, including a resolved class name and exact created class.
- Prove with RED → GREEN, the exact build chain, and a disposable Windows Sandbox run only; record exact commands and outputs in `docs/real-target-report.md` and `docs/superpowers/plans/ledger-wrp81.md`.
- Report whether `LOG_RAISE_FAIL_FAST_COUNT` drops to 0 and whether the target `LAUNCH_PID` stays alive without a Winlogon stock-shell restart.

## Non-goals / anti-goals

- No retry for every `band=16`, every `ERROR_ACCESS_DENIED`, or any other class.
- No band-privilege manipulation, COM synthesis, or HRESULT rewriting.
- No suppression, context mutation, or other change to `Hooked_RaiseFailFastException`; it stays log-and-forward.
- No host launch of `explorer.exe`; no claim of Windows 8.1 shell success.

## Constraints

- AGENTS.md locked toolchain: `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe`, GNU Make, C++20, x64, standard Win32 SDK headers only.
- Zero dependencies; no hooking libraries; direct IAT/vtable patching only.
- Existing forwarders in `wrp81.def` are unchanged.
- Workspace is not a git repository; all work is uncommitted.

## Approaches

1. **Chosen: add the class to the existing gate.** Modify only `Wrp81IsAuthorizedFallbackClass` with `L"ForegroundStaging"` in the wide-string comparison and in the resolved-atom comparison. Smallest surface; reuses the existing `NULL + ERROR_ACCESS_DENIED` precondition, resolver, logging, and retry call.
2. Retrieving all `band=16` calls or all `ERROR_ACCESS_DENIED` calls: rejected as broader than authorized; would retry arbitrary classes.
3. Suppressing or rewriting the fail-fast: rejected by the locked log-and-forward rule.

## Builder decisions already made

- No band restriction; the gate remains class-name based. This matches the earlier `Worker Window` ruling.
- The `ForegroundStaging` test atom will be derived from `EnsureClass(L"ForegroundStaging")` in the test process; no hardcoded atom value.
- Existing negative tests (`Worker Windo` typo, non-authorized atom) remain and must still pass.
- Test-only exports and fixture behavior from the prior work are reused unchanged.

## What is left to the builder

Write the test first and observe RED, implement the two comparisons, observe GREEN and the full suite, run the exact build/patch/dist chain, run the disposable Sandbox, and append exact evidence to the report and ledger. If the Sandbox still fails, report the observed reason rather than broadening the gate further.
