# SETTINGSYNCPOLICY.dll ordinal-3 shim — short design (2026-11-22)

## Intent and why

The Windows 8.1 `explorer.exe` delay-loads `SETTINGSYNCPOLICY.dll` ordinal 3.
On this Windows 10 19045 host that DLL does not exist, so
`LdrResolveDelayLoadedAPI` raises noncontinuable `0x505` and the wrapper target
exits `0x00000505`. The COM IID-remap proxy already succeeds; this DLL
availability mismatch is the remaining blocker. The goal is a minimal local
shim so the real target can be observed past that point. This is a diagnostic
compatibility step, not a claim that the Windows 8.1 shell works.

## Goals

- Satisfy explorer's delay-load import of `SETTINGSYNCPOLICY.dll` ordinal 3.
- Keep the export ordinal-only (`NONAME`), matching the import's
  `IMAGE_ORDINAL_FLAG64 | 3` INT entry.
- Provide a failing-then-passing test that proves the ordinal can be resolved
  and called.
- Record exact commands and observed outputs in the report and ledger.

## Non-goals / anti-goals

- No Windows System32 modification and no KnownDLL changes.
- No change to explorer's PE import or delay-load descriptor.
- No forwarding to `SettingSync.dll` or any other host DLL (no matching export).
- No reading, copying, or adapting anything under
  `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `.gemini` derivatives.
- No claim of Windows 8.1 shell success unless a real Windows 8.1 x64
  `explorer.exe` is run and observed.

## Constraints (locked by AGENTS.md)

- Build only with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0)
  and GNU Make 4.4.1 via `Makefile`; C++20, x64 Windows.
- Only standard Win32 SDK headers (`windows.h`, `objbase.h`, `shlwapi.h`) plus
  standard C++ headers shipped with w64devkit.
- No MinHook, detours, ATL, WRL, Visual Studio, or MSVC project files.
- Logs go beside the DLL: `wrp81.log`; the shim itself only emits one
  `OutputDebugStringA` diagnostic line for harness traceability.

## Approaches considered

1. **Local ordinal-only shim DLL (chosen).** Tiny, isolated, reversible; loaded
   from the sandbox app directory ahead of System32. Does not touch explorer's
   bytes. Cannot reproduce genuine group-policy behaviour, so its return value
   is empirical.
2. **Obtain a genuine Windows 8.1 DLL/PDB and match its export.** Highest
   fidelity but no allowed copy exists; the forbidden tree is off limits.
3. **Patch explorer's delay-load descriptor to skip the import.** Avoids the
   missing DLL but changes the real target and hides the behaviour we want to
   observe; rejected.

## Decided how

- `src/settingsyncpolicy.cpp`: one `extern "C" DWORD` function using the native
  x64 ABI (`DWORD` argument in ECX, `DWORD` result in EAX). It ignores the
  policy id, returns `1` ("allowed"/success), and emits one fixed
  `OutputDebugStringA("wrp81: SETTINGSYNCPOLICY.dll ordinal 3 stub\n")`.
- `settingsyncpolicy.def`: `LIBRARY SETTINGSYNCPOLICY` and
  `Wrp81SettingSyncPolicyOrdinal3 @3 NONAME` — the only export.
- `tools/test_settingsync_policy.cpp`: takes the DLL path, `LoadLibraryA`,
  resolves ordinal 3 with `GetProcAddress(h, reinterpret_cast<LPCSTR>(3))`,
  calls it with `0` and `1`, asserts both results are `1`, prints
  `SETTINGS_SYNC_TEST_EXIT=<n>`.
- `Makefile`: add `settingsyncpolicy.dll`, `tools/test_settingsync_policy.exe`,
  include the DLL in `all`, remove it in `clean`. Do not make the test target
  depend on the DLL so the RED run is possible.
- The return value `1` is a call-site inference: a nonzero ordinal-3 result
  reaches the path that stores `0` and returns `true`; a zero result forces the
  fallback `2` and `false`. It is a hypothesis to be tested against the real
  target, not a proven Win8.1 semantic.

## What is left to the builder

- Write the test first and watch it fail before creating the stub (TDD).
- Build the DLL, confirm with `objdump -p` that ordinal 3 is exported with no
  name, and watch the test pass.
- Copy the DLL into `%TEMP%\opencode\wrp81_sandbox`, run
  `test_explorer_real.exe baseline` and `raise_trace`, and record whether
  `0x505` is gone and what happens next.
- If `1` does not let the target proceed, flip the return value to `0`, re-run
  both tests, and document the comparison. Do not expand the shim beyond this
  single export without a new decision.
