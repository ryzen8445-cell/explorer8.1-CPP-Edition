# Design: serviceprovider `vtable+0x28` ABI probe (2026-11-25)

## Intent and why

The prior narrow probe at `twinui.pcshell.dll+0x28BAEC` installed correctly but never fired; the wrapped shell fail-fasted first on a `windows.immersiveshell.serviceprovider.dll` thread. This change moves the same log-only inline trampoline to the call site that is actually on the captured fail-fast stack, so the unresolved `0x80070057` can be attributed to the exact runtime target instead of inferred statically.

The goal is evidence, not a behavioral fix. No HRESULT is rewritten, no fail-fast is suppressed, no exception record or context is mutated, no COM interface is synthesized, and no unrelated IID is proxied.

## Goals

1. Capture, for each execution of the serviceprovider indirect call, `component_this`, `vtable`, `target_fn` resolved to `module.dll+RVA`, and the returned `hr`.
2. Prove or disprove that the `IImmersiveShellComponent` `vtable+0x28` call in `FUN_180008B30` returns the observed `0x80070057`.
3. Decompile the logged target RVA in REA/Ghidra and document the internal reason for `E_INVALIDARG`, with exact commands and outputs.
4. Preserve the existing pcshell site-probe diagnostic unchanged.

## Non-goals

- No production correction to COM/QI/site state unless a separate, later authorized task proves one is needed.
- No change to `RaiseFailFastException` behavior; it stays log-and-forward.
- No change to the authorized `CreateWindowInBand` class gate.
- No Windows 8.1 shell-success claim.

## Anti-goals

- Suppressing `0x80270233` or `0x80070057`.
- Rewriting returned HRESULTs or exception parameters.
- Patching the CFG/guard-dispatch slot or broad vtable ranges.
- Launching wrapped `explorer.exe` on the host.

## Constraints

- Toolchain: only `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make, C++20, x64 Windows, standard Win32 SDK headers only.
- Zero dependencies: no hooking library, ATL/WRL, or COM framework.
- Signature-checked code writes must use the existing `WriteCheckedCodeBytes`.
- Near-call stubs must come from the existing `AllocateNearStub`.
- Exports remain explicit in `wrp81.def`; no whole-DLL shadow stub.
- Sandbox runs only through the disposable Windows Sandbox payload.

## Static facts already established

- Target module: `C:\Windows\System32\windows.immersiveshell.serviceprovider.dll`, SHA-256 `98FFCFE39F5A80FA50529BA342BCBDF553CED4E871B068B98362EDEA586388D3`, file version `10.0.19041.6159`.
- Exact objdump output for the target call:

```text
180009694: 48 8b 01              mov    rax,QWORD PTR [rcx]
180009697: 48 8b 40 28           mov    rax,QWORD PTR [rax+0x28]
18000969b: ff 15 a7 5a 08 00     call   QWORD PTR [rip+0x85aa7]  # 0x18008f148
1800096a1: 8b f0                mov    esi,eax
```

- VA `0x18000969B`, RVA `0x969B`; next-instruction VA `0x1800096A1`; IAT slot VA `0x18008F148` (`guard_dispatch_icall`).
- `RCX` is `component_this` from `[rsp+0x38]`; the interface pointer is QI'd for `IImmersiveShellComponent {E67AD469-A445-4371-82A5-7A5CEFA85FC4}` immediately before the call.
- PDB evidence identifies method 5 as `CImmersiveShellComponent::PerformDelayedInitialization`, matching `+0x28` on x64. It has no explicit parameters, so `RDX/R8/R9` are leftovers and must be forwarded unchanged.
- After the call, `EAX` is stored in `ESI`; negative values other than `0x8007000E` and `0x8027FFFF` route to `FUN_180065DC8`, then `FUN_1800661A8`, then `RaiseFailFastException`.

## Approaches considered

### A. Dedicated serviceprovider probe (chosen)

Add a new formatter, patch builder, snapshot struct, hook, installer, and state for the serviceprovider call site, wired only into the existing serviceprovider loader-notification branch. This reuses the proven trampoline mechanics without touching the already-reviewed pcshell probe. It is narrow, easy to test, and leaves all existing behavior intact.

### B. Generalize one shared probe installer

Parameterize one installer by module/RVA/vtable offset/slot type and migrate both call sites. This would remove duplication but requires refactoring reviewed, working code and risks changing the pcshell diagnostic while the new call site is still unproven. Rejected for this pass.

### C. Patch the fail-fast or rewrite the HRESULT

Rejected explicitly. It would hide the symptom and cannot establish the root cause.

## Approved design

1. Add `Wrp81ServiceProviderProbeSnapshot` to `src/diagnostic_classes.h` with fields `componentThis`, `vtable`, `targetFn`, `hr`, `module[128]`, and `moduleRva`.
2. Add exported pure helpers in `src/dllmain.cpp`:
   - `Wrp81FormatServiceProviderProbeDiagnostic`
   - `Wrp81BuildServiceProviderProbePatch`
   - `Wrp81InstallServiceProviderProbe`
3. The patch builder writes expected bytes `FF 15 A7 5A 08 00` and replacement `E8 <rel32 to stub> 90`, with rel32 computed from `callSite + 5`. `E8 rel32` is five bytes, so the pushed return address and displacement base are `callSite + 5`; the trailing `90` occupies that return-address byte. Runtime VEH evidence showed that using `callSite + 6` faults at `stub-1`.
4. The hook resolves `vtable = *(ULONG_PTR*)componentThis`, `targetFn = *(ULONG_PTR*)(vtable + 0x28)`, maps `targetFn` to `module.dll+RVA`, calls the target with `RCX/RDX/R8/R9` unchanged, then logs one line and flushes before returning. It must not alter arguments or the returned HRESULT.
5. The installer uses an independent interlocked state (`0` untried, `2` in progress, `1` installed, `3` terminal), verifies the RVA against `SizeOfImage`, allocates a near stub, writes the 14-byte absolute jump to the hook, and calls `WriteCheckedCodeBytes`. A signature mismatch is terminal and never patches.
6. Call `Wrp81InstallServiceProviderProbe(module)` from the serviceprovider branch of `Wrp81DllNotification`, after `Wrp81InstallServiceProviderHooks(module)`. Do not add an already-loaded module path; prior Sandbox logs prove the notification fires for this DLL.
7. Add new exports to `wrp81.def` and a new TDD test plus Makefile target. The test pins the exact signature bytes and a reachable stub (`0x1800196A1`, delta `0x10000` from `0x1800096A1`) so the rel32 assertion proves physical reachability.
8. Verify RED first, then GREEN, then the whole test suite. Build with the exact approved chain and run only in disposable Windows Sandbox. If the probe fires, open the logged target module in REA/Ghidra, decompile the exact RVA, export Evidence, close cleanly, and append the findings to `docs/real-target-report.md` and `docs/superpowers/plans/ledger-wrp81.md`. If it does not fire, document that negative result without inventing a target.

## What is left to the plan

- Exact TDD command sequence and expected RED/GREEN outputs.
- Exact Sandbox launch/wait/copy/verify commands, reusing the prior authorized workflow.
- Task ordering, fresh implementer/reviewer split, and evidence paths.
- Exact REA tool sequence for the logged `module.dll+RVA`.
