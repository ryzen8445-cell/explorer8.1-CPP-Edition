# Design: narrow log-only subcall probe for the pinned `0x8007139F`

Status: draft for human approval. Date: 2026-11-27.

## Intent

The read-only root-cause pass pinned `0x8007139F` to the chain
`twinui.dll!FUN_18009c670 -> twinui.pcshell.dll!FUN_180353090 -> FUN_1803523B8`,
including a literal comparison at `twinui.pcshell.dll+0x352452` and a lazy
`CoCreateInstance(CLSID_StdGlobalInterfaceTable, IID_IGlobalInterfaceTable,
CLSCTX_INPROC_SERVER)` path in `FUN_1804E711C`. It did not establish which exact
sub-call returned the HRESULT. This change adds log-only instrumentation so the
single authorized disposable Windows Sandbox run can identify that sub-call.

This is diagnostic instrumentation, not a fix. It must not change any HRESULT,
object pointer, argument, vtable slot, COM identity, exception behavior, or
fail-fast behavior. It must not be presented as evidence that the Windows 8.1
shell works unless a real Windows 8.1 x64 `explorer.exe` run is observed.

## Goals

- Log, in order, the HRESULTs of these exact sub-calls:
  - `FUN_180353090 -> FUN_1803523B8` at `twinui.pcshell.dll+0x3530AF`, including
  `stateBefore`/`stateAfter` at helper object `+0x130`.
  - primary `vtable+0x18` request at `+0x352449`.
  - recovery `vtable+0x80` request at `+0x35246A`.
  - retried primary `vtable+0x18` request at `+0x3524A9`.
  - `CoCreateInstance` call at `+0x4E717B`, including the exact
    `CLSID_StdGlobalInterfaceTable {00000323-0000-0000-C000-000000000046}`
    on both success and failure through `Hooked_CoCreateInstance`.
  - `FUN_1804E711C -> FUN_1804E6DA0` at `+0x4E71F7`.
  - `FUN_1804E6DA0 -> FUN_1804E7394` at `+0x4E6DF3`.
  - GIT `QueryInterface` at `+0x4E6E11`.
- Log the state dword at helper object `+0x130` (the same physical dword as
  caller object `+0xC8`) at entry to the `FUN_180353090` helper call and after
  that helper returns. This is the state presented to `FUN_1803523B8`; it is
  not the pre-write value from earlier in `FUN_180353090`.
- Keep every patch signature-checked before any write; refuse the whole install
  if any signature does not match.
- Preserve the existing log path `wrp81.log` beside the DLL.
- Prove the pure layout/format/build contracts with TDD RED -> GREEN before the
  build and the one disposable Sandbox run.

## Non-goals and anti-goals

- No fix, retry policy, state repair, HRESULT substitution, or fail-fast
  suppression.
- No behavior-changing success-path edit.
- No host `explorer.exe` or `explorer_wrp.exe` launch outside the single
  disposable Sandbox run.
- No more than one new Sandbox run for this change. The entry-201 Sandbox run
  remains prior evidence only and cannot contain these new log lines. The
  earlier "no second Sandbox run" boundary applied to the read-only follow-up;
  this request explicitly authorizes one new disposable run for this cycle.
- No commit, push, new install, or third-party dependency.
- No claim that the Windows 8.1 shell completed startup.

## Constraints

- Build only with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make
  4.4.1 via `Makefile`, C++20, x64 Windows.
- Only standard Win32 SDK headers already allowed by `AGENTS.md`.
- Forwarders stay in `wrp81.def`; `CoCreateInstance` remains intercepted, not
  forwarded as a whole-DLL stub.
- COM wrappers keep exact SDK vtable order and `STDMETHODCALLTYPE`; this change
  does not define or reorder a COM interface.
- No MinHook, detours, ATL, WRL, or other framework.
- All new patching uses the existing `VirtualProtect` + near-stub mechanism.

## Approaches considered

1. **Function-entry trampolines (rejected).** Overwrite the first bytes of each
   pinned function and execute saved bytes in a trampoline. This would cover
   every call into the function, but it requires reproducing volatile register
   and flag state around arbitrary prologues and is a much higher ABI risk.
2. **Selected call-site near stubs (chosen).** Replace only the eight listed
   call instructions with `E8 rel32` stubs. Each stub jumps to a C++ hook that
   captures the original arguments, calls the real target first, then logs.
   This matches the existing `9c670` branch probe, is signature-checked, and
   touches no other code path.
3. **IAT-only `CoCreateInstance` patch (partial).** Patch the pcshell import slot
   so the GIT CLSID is visible in `Hooked_CoCreateInstance`. This is useful but
   cannot attribute the other HRESULTs, so it is folded into approach 2 by
   routing the `+0x4E717B` site directly through `Hooked_CoCreateInstance`.

The user selected Option 1 (log-only expansion) and named the three target
functions plus GIT CLSID logging. Approach 2 is the chosen implementation shape.

## Design

### Pure data and helper contracts

Add to `src\diagnostic_classes.h`:

```cpp
struct Wrp81Twinui9C670SubcallSnapshot {
    ULONG_PTR siteRva;      // 0
    ULONG_PTR arg1;         // 8,  RCX
    ULONG_PTR arg2;         // 16, RDX
    ULONG_PTR arg3;         // 24, R8
    ULONG_PTR arg4;         // 32, R9
    ULONG_PTR targetFn;     // 40, recomputed CFG/direct target
    ULONG_PTR stateBefore;  // 48, helper object +0x130 at +0x3530AF entry
    ULONG_PTR stateAfter;   // 56, helper object +0x130 after real helper returns
    ULONG_PTR detail;       // 64, CLSID pointer or vtable pointer, by site
    char module[128];       // 72
    ULONG_PTR moduleRva;    // 200
    LONG hr;                // 208
};
```

Static asserts pin every offset and the 216-byte size (x64 alignment), matching
the new TDD test byte-for-byte. The state fields describe the value at entry to
the `FUN_1803523B8` call, not before the earlier write at caller `+0xC8`; the
write has already happened at the patched site. Both values are carried in one
snapshot and rendered on the same log line.

Add exported pure helpers in `src\dllmain.cpp` and declare them in `wrp81.def`:

- `Wrp81FormatTwinui9C670SubcallProbeDiagnostic`
- `Wrp81BuildTwinui9C670SubcallDirect5Patch`
- `Wrp81BuildTwinui9C670SubcallIndirect6Patch`
- `Wrp81BuildTwinui9C670SubcallNearStub`
- `Wrp81InstallTwinui9C670SubcallProbe`
- `Wrp81GetTwinui9C670SubcallProbeState`

Extend `Wrp81IsPcshellDiagnosticTarget` in `src\com_hooks.cpp` to recognize
`CLSID_StdGlobalInterfaceTable` and `IID_IGlobalInterfaceTable`. The existing
`Hooked_CoCreateInstance` logging block then records both success and failure
through `Wrp81FormatPcshellCoCreateDiagnostic` without adding a second
`CoCreateInstance` hook.

### Patch sites and exact signatures

All RVAs are relative to the `twinui.pcshell.dll` image base. All bytes were
observed read-only from the pinned file SHA-256
`5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142`.

| Site | Bytes | Meaning | Hook behavior |
| --- | --- | --- | --- |
| `0x3530AF` | `E8 04 F3 FF FF` | direct call `FUN_1803523B8` | capture state `+0x130`; call real; log state before/after and hr |
| `0x352449` | `FF 15 A9 0B 1F 00` | CFG primary `vtable+0x18` | recompute target from `RCX` vtable; call real with same args; log hr |
| `0x35246A` | `FF 15 88 0B 1F 00` | CFG recovery `vtable+0x80` | recompute target; call real; log hr |
| `0x3524A9` | `FF 15 49 0B 1F 00` | CFG retry primary `vtable+0x18` | recompute target; call real; log hr |
| `0x4E717B` | `E8 EF A1 BA FF` | direct call to CoCreate thunk | call `Hooked_CoCreateInstance` with original 5 args; emit both the existing `pcshell-cocreate` line and a `phase=cocreate` subcall line |
| `0x4E71F7` | `E8 A4 FB FF FF` | direct call `FUN_1804E6DA0` | call real; log hr |
| `0x4E6DF3` | `E8 9C 05 00 00` | direct call `FUN_1804E7394` | call real; log hr |
| `0x4E6E11` | `FF 15 E1 C1 05 00` | CFG `QueryInterface` slot 0 | recompute target; call real; log hr |

Six-byte CFG sites are replaced with `E8 rel32 90`, preserving the original
instruction boundary. Five-byte direct sites are replaced with `E8 rel32`.

Installer order:

1. `InterlockedCompareExchange` state `0 -> 2`; terminal failure is `3`.
2. Reject null module or `SizeOfImage <= 0x4E7200`.
3. Allocate a near stub for each site with `AllocateNearStub`.
4. Build all expected/replacement byte arrays.
5. Compare all eight sites against expected bytes. If any mismatch, log and
   fail without writing anything.
6. Write all eight sites with `WriteCheckedCodeBytes`; if any write fails, log
   and set terminal failure.
7. Log installed sites and set state `1`.

Call the installer from the pcshell loader-notification branch and from the
already-loaded pcshell path in `DllMain`. The state getter is exported for TDD.

### Log lines

The new formatter emits one line per hook, for example:

```text
wrp81: 9c670-subcall site=twinui.pcshell.dll+0x352449 phase=primary1 object=0x... target_fn=twinui.pcshell.dll+0x352EA0 target=0x... arg2=0x00000000000000FF arg3=0x0000000000000011 state_before=0x... state_after=0x... detail=0x... -> hr=0x8007139F
```

The helper line carries the state values explicitly:

```text
wrp81: 9c670-subcall site=twinui.pcshell.dll+0x3530AF phase=helper3523b8 object=0x... target_fn=twinui.pcshell.dll+0x3523B8 target=0x... state_before=0x0000000000000011 state_after=0x0000000000000011 -> hr=0x8007139F
```

The GIT `CoCreateInstance` site emits both lines. The first comes from the
existing `Hooked_CoCreateInstance` formatter and proves the CLSID on success or
failure; the second is the correlated subcall phase:

```text
wrp81: pcshell-cocreate CLSID={00000323-0000-0000-C000-000000000046} IID={00000146-0000-0000-C000-000000000046} hr=0x8007139F ctx=real-CoCreateInstance
wrp81: 9c670-subcall site=twinui.pcshell.dll+0x4E717B phase=cocreate object=0x0000000000000000 target_fn=twinui.pcshell.dll+0x09136F target=0x... arg2=0x0000000000000000 arg3=0x0000000000000001 detail=0x... -> hr=0x8007139F
```

Phase names are `helper3523b8`, `primary1`, `recovery80`, `primary-retry`,
`cocreate`, `git6da0`, `git7394`, and `git-qi`.

## What is left to the builder

- Create the TDD test first and run it RED before implementation.
- Implement the pure helpers, hooks, installer, exports, and GUID predicate.
- Run GREEN, the full local test suite, and the locked build.
- Perform exactly one disposable Windows Sandbox run, collect `wrp81.log`, and
  report observed lines exactly.
- Append evidence to `docs\real-target-report.md` and
  `docs\superpowers\plans\ledger-wrp81.md`; verify final invariants.

## Approval gate

No product code, Makefile, `.def`, test file, build, or Sandbox run may be
created or executed until this design is approved.
