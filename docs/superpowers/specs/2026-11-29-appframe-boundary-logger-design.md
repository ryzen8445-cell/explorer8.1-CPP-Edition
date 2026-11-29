# Design: narrow log-only AppFrame boundary probe and one diagnostic Sandbox run

Date: 2026-11-29

## Intent

Instrument `wrp81.dll` so the **next single disposable Windows Sandbox run** records the exact HRESULT at each `TouchKeyboardExperienceManager::CreateAppFrameWrapper` boundary and tags every `CreateWindowInBand` / `CreateWindowExW` call made while those boundaries are executing. No return value, argument, object, COM identity, HRESULT, or fail-fast behavior may change.

## Why this is the only defensible next step

The prior CDB pass symbolized `+0x3bb81f` to `InitializeViewInfoIfNeeded+0x24b` and proved the failing HRESULT `0x80070005` was returned by `CreateAppFrameWrapper` at WIL line `0xB03`. It could not distinguish which of four HRESULT-returning boundaries produced it because the ComPtr locals were released before the fail-fast. The minidump's `02098740` vtable memory is `????????`. One more runtime trace is required before any behavior fix is justified.

## Scope

### In scope

- New C++ diagnostic code in `src/dllmain.cpp`, `src/com_hooks.cpp`, `src/com_hooks.h`.
- New exported pure helpers/installer in `wrp81.def`.
- New TDD test `tools/test_appframe_boundary_probe.cpp` and Makefile targets.
- Build with the locked w64devkit g++/GNU Make toolchain.
- Copy the rebuilt DLL into `sandbox\payload` via `make sandbox-payload`.
- Archive the existing authoritative dump/analysis/log before the run, then clear `.sandbox_run_once` once and launch exactly one Sandbox pass through `sandbox\run_sandbox_with_cdb.ps1`.
- Report exact commands, exact observed output, exact boundary HRESULTs, and the exact window-call tuple(s).

### Out of scope / anti-goals

- No behavior fix, retry fallback change, HRESULT rewrite, COM proxy, or fail-fast suppression.
- No second Sandbox run, no host `explorer.exe` launch, no Windows 8.1 shell-success claim.
- No use of `WIN81SHELL`, no third-party hooking library, no MSVC project files.
- No claim that `0x80070005` origin is proven before the new log is read.

## Constraints

- Locked toolchain: `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe`, `C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe`, C++20, x64 Win32, `windows.h` / `objbase.h` / `shlwapi.h` plus standard headers.
- Hooking mechanism: direct export overrides plus signature-checked call-site patches to near stubs that tail-jump to wrp81 hooks — the existing project precedent for CFG-dispatch indirect calls. Each hook recomputes the original target from the object's vtable and calls it directly, then returns the **same** HRESULT.
- The exact offline image is `C:\Windows\System32\twinui.pcshell.dll` (SHA-256 `5B741C5B...`), matching the runtime PDB `twinui.pcshell.pdb` SHA-256 `3B937E75...`. All RVAs below are raw-image RVAs from that PDB.
- The launcher deletes prior `sandbox\output\wrp81.log`, `cdb_analysis_*.txt`, and `dumps\*.dmp`; the old evidence must be archived before the run.

## Chosen design

### Probes (all log-and-forward)

| RVA | Boundary | Original bytes | Forward target |
|---|---|---|---|
| `0x3B8607` | outer `FrameFactory::CreateFrameWithWrapper` | `FF 15 EB A9 18 00` | `[this vtable+0x18]` |
| `0x1F47EC` | nested line `0x159` inner factory call | `FF 15 06 E8 34 00` | `[this vtable+0x18]` |
| `0x1F4844` | nested line `0x160` `MakeAndInitialize<FrameWrapper,...>` | `E8 43 FC FF FF` | module base + `0x1F448C` |
| `0x3B8653` | `FrameWrapper::GetFrame` | `FF 15 9F A9 18 00` | `[this vtable+0x20]` |
| `0x3B8678` | `CApplicationFrameWrapper::GetFrameWindow` | `FF 15 7A A9 18 00` | `[this vtable+0x18]` |
| `0x3B8719` | `FrameWrapper::SetShellCloak(1)` | `FF 15 D9 A8 18 00` | `[this vtable+0x28]` |

Each CFG-dispatch site is 6 bytes: replace with `E8 rel32 90` (direct call to a near stub, NOP at the old trailing byte). The direct-call site is 5 bytes: replace with `E8 rel32`. Stubs are `FF 25 00000000 <hook address>` (14 bytes) allocated near the patched site by the existing `AllocateNearStub` helper. All patches are signature-checked first; a mismatch aborts installation before any write.

Each hook logs one line containing:

```text
wrp81: appframe-boundary site=twinui.pcshell.dll+0x%06X name=<boundary>
  this=0x%016llX arg2=0x%016llX arg3=0x%016llX vtable=0x%016llX
  target=0x%016llX -> hr=0x%08lX
```

### Window-call scoping

- A thread-local depth counter is incremented immediately before every hook calls the original and decremented after it returns.
- `Hooked_CreateWindowInBand` and `Hooked_CreateWindowExW` add `scope=appframe` to their existing log lines when that counter is nonzero.
- This is observation only; the existing narrow `CreateWindowInBand` fallback remains unchanged and must not be broadened for this pass.

### Installation

- Call the new installer from the `twinui.pcshell.dll` loader-notification branch and from the already-loaded `twinui.pcshell.dll` case in `InstallWrp81Hooks`.
- Log one install-summary line with the number of patched sites; log a distinct failure line on mismatch so a no-log run is not mistaken for a clean result.

### TDD contract

A new test loads `wrp81.dll` and verifies:

1. Exported formatter and patch builders exist.
2. The formatter renders every boundary name and exact HRESULT.
3. Both patch builders produce a landing address equal to the stub and the expected `E8`/trailing `0x90` shape.
4. The installer writes all six expected byte patterns into a synthetic writable image but writes **nothing** when one pinned byte is deliberately wrong.

## Verification

- RED test before implementation, GREEN after, exact commands and output recorded.
- `make` build exit code and compiler warnings recorded.
- Parse/export checks: `dumpbin`/CDB `x` for new exports if available; at minimum the TDD test resolves them.
- Pre-run archive hashes recorded; guard cleared exactly once with an explicit command.
- One Sandbox launch; record `SANDBOX_LAUNCH_PID`, `SANDBOX_COMPLETE`, `SANDBOX_EXIT`, analyzer exit, new dump path/bytes/SHA-256, and CDB analysis markers.
- Host `explorer.exe` PIDs recorded before and after to prove no host shell was launched.
- Final report separates OBSERVED / INFERENCE / UNKNOWN and makes no shell-success claim.
