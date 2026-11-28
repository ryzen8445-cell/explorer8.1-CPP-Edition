# Narrow pcshell site-vtable ABI probe — design (2026-11-25)

## Intent

The static investigation showed that Windows 8.1 `explorer.exe` has an
`IObjectWithSite` subobject whose `+0x18` slot is a two-argument `SetSite`
forwarder and whose `+0x60` slot is a three-argument `QueryInterface` thunk.
That thunk returns `E_NOINTERFACE` (`0x80004002`) for an unknown IID, not the
observed `E_INVALIDARG` (`0x80070057`). The failing call in
`twinui.pcshell.dll` is therefore likely reaching a different real method.
This change adds a temporary, narrow, log-only probe to identify the exact
runtime target and its return value.

## Goals

- At `twinui.pcshell.dll+0x28BAEC`, capture and log:
  - `site` (`RCX` at the call site, also held in `R9`)
  - `site_vtable` (`[site]`)
  - `target_fn` (`[site_vtable+0x60]`), resolved to `module.dll+0xRVA`
  - `arg2` (`RDX`) and `arg3` (`R8`)
  - the returned `HRESULT` (`EAX`)
- Forward to the original target unchanged, with the same arguments and return
  value. No suppression, HRESULT rewrite, argument mutation, or context
  mutation.
- Install only on the signature-matched `twinui.pcshell.dll` build; on a
  mismatch, log and skip.
- Build and run only the disposable Windows Sandbox payload; never launch the
  wrapped `explorer.exe` on the host.

## Non-goals / anti-goals

- No production fix for the fail-fast and no change to the
  `RaiseFailFastException` log-and-forward behavior.
- No broad CFG-slot patch at `0x180542FF8`; it would intercept unrelated calls.
- No VEH/hardware-debugger approach; debug registers are per-thread and more
  invasive.
- No Windows 8.1 shell-success claim without an observed Sandbox run.

## Constraints

- C++20, x64 Windows, only `w64devkit` `g++.exe` and GNU Make.
- Win32 SDK headers only (`windows.h`, `objbase.h`, `shlwapi.h` plus standard
  C++ headers already shipped with w64devkit).
- No third-party hooking libraries, ATL/WRL, MSVC project files, or
  `#pragma comment(linker, ...)`.
- Use the existing `WriteCheckedCodeBytes` helper for signature-checked code
  patching, and the existing loader-notification path for installation.
- Logs go beside the DLL in `wrp81.log`.

## Approaches considered

1. **Narrow inline trampoline (chosen).** Replace the exact six-byte indirect
   call with a signature-checked near call plus NOP into a nearby executable
   stub; the stub enters a C++ logger that recomputes the target from `site`,
   logs it, calls it unchanged, then logs and returns the HRESULT. Smallest
   blast radius and directly tied to one call site.
2. **VEH + hardware execute breakpoint.** Exact capture but requires per-thread
   debug-register management; higher risk.
3. **Shared CFG slot patch.** Easy but affects every CFG dispatch in the
   module; rejected as too broad.

## Chosen design

- Verify the target bytes at RVA `0x28BAEC` are exactly
  `FF 15 06 75 2B 00`. If not, log a signature mismatch and do not patch.
- Allocate a nearby executable stub with the existing `AllocateNearStub`
  pattern: an absolute indirect jump (`FF 25 00000000 <target64>`) to the C++
  logger.
- Replace the six-byte call site with `E8 <rel32>` to that stub followed by
  `90` (NOP), using `WriteCheckedCodeBytes`.
- The logger receives `(RCX, RDX, R8)` as plain integer arguments, computes
  `site_vtable = [RCX]`, `target_fn = [site_vtable+0x60]`, resolves
  `target_fn` to `leaf+0xRVA` using `GetModuleHandleExA(FROM_ADDRESS)`, logs
  the pre-call state, calls `target_fn(RCX, RDX, R8)`, logs the returned
  `HRESULT`, and returns that exact value.
- Installation is attempted from the existing `twinui.pcshell.dll` loader
  notification and from the already-loaded case in `InstallWrp81Hooks`. Use an
  interlocked state to make install idempotent and to reject a second patch of
  an already-hook indicator.
- Add focused tests for the formatter and the patch-byte generation/signature
  gate before implementation (RED), then implement until GREEN.
- Build with `make tools`, `.\tools\pe_patch.exe wrp81.dll explorer.exe
  explorer_wrp.exe`, and `make dist sandbox-payload`; run the disposable
  Sandbox script only.
- From `wrp81.log`, take the logged `module.dll+RVA`, decompile that exact
  function in REA/Ghidra, and record commands, outputs, Evidence IDs, and
  Observation/Inference/Unknown labels in `docs/real-target-report.md` and
  `docs/superpowers/plans/ledger-wrp81.md`.

## What is left to the builder

- Implement the hook and tests using the project's existing patterns and
  locked toolchain.
- Run the red/green tests and the exact build/Sandbox commands.
- Perform the REA follow-up and update the two documentation files.
