# Design: `twinui.dll!FUN_18009c670` log-only branch probe

Date: 2026-11-26  
Status: proposed for approval

## Intent

The approved ordinal-2564 correction removed the earlier `0x80070057` failure and exposed a later `0x8007139F` (`ERROR_INVALID_STATE`) returned by `twinui.dll+0x9C670`. Static REA evidence identifies two mutually exclusive branches inside that function and one indirect virtual call inside `FUN_18009c728`, but the runtime branch, object fields, inner target, and HRESULT source are unknown. This change adds a narrow, signature-checked, log-only diagnostic to capture those facts without changing any HRESULT, object, argument, vtable, COM identity, or exception behavior.

## Goals

- Log, from the real Sandbox run only:
  - which `FUN_18009c670` branch executed,
  - `*(param_1+0x2b8)`,
  - `*(param_1+0x98)`,
  - the object pointer at `param_1+0xe8`,
  - the resolved inner vtable and its `+0x38` target as `module.dll+RVA`,
  - call arguments and the returned `HRESULT`.
- Forward every intercepted call to the real target with unchanged arguments and unchanged return value.
- Install only through the existing `LdrRegisterDllNotification` path for `twinui.dll`.
- Refuse to patch unless exact expected bytes for this Windows build are present.
- Use only `windows.h`, `objbase.h`, `shlwapi.h`, standard C++ headers, and the existing `VirtualProtect`-based patching pattern.

## Non-goals

- No `0x8007139F` rewrite, fail-fast suppression, sleep, retry, or shell-state mutation.
- No host `explorer_wrp.exe` launch.
- No claim that the Windows 8.1 shell works.
- No commit or push.

## Constraints

- Locked toolchain: `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe`, C++20, GNU Make 4.4.1.
- No MinHook, detours, ATL, WRL, third-party library, or new install.
- The host `C:\Windows\System32\twinui.dll` is a read-only proxy; its SHA-256 is `384CF937D902E01C198FDC1FF877A4DA30B679413F34621B31CBB392E0DE575D`. Equivalence to the Sandbox module is inferred from the same Windows 10 build and matching base/RVA bytes, not from a Sandbox file hash.
- The patch must remain log-and-forward; the first call is the real target, and its exact return value is returned.

## Approaches considered

1. **Patch the two call sites inside `FUN_18009c670` plus the indirect call inside `FUN_18009c728` (chosen).**
   - `twinui.dll+0x9C6BA`: `E8 69 00 00 00` calls `FUN_18009c728`; RCX is `param_1-0x28`, EDX is `*(param_1+0x98)`.
   - `twinui.dll+0x1241F3`: `E8 54 81 2B 00` calls `FUN_1803dc34c`; RBX holds `param_1`.
   - `twinui.dll+0x9C74B`: `FF 15 97 5A 3F 00` is the guarded indirect vtable+`0x38` call.
   - Each site is replaced only after its exact bytes match. A near stub jumps to a C++ log-and-forward hook. The toast hook's stub also moves RBX into R9 so the hook can log `param_1`; R9 is volatile at that call.
   - Tradeoff: three small hooks and one extra fifth-argument shim, but no prologue emulation and no vtable data patching.

2. **Patch the `FUN_18009c670` function entry.**
   - Would give `param_1` once for all branches, but the original prologue bytes would have to be executed in a trampoline before jumping back.
   - Rejected: higher ABI risk and less precise HRESULT attribution than call-site hooks.

3. **Patch the runtime vtable slot `+0x38` itself.**
   - Would intercept every caller of that virtual method, not only the target call site.
   - Rejected: broader surface and writes read-only data used by unrelated shell components.

## How it will be built

- Add `Wrp81Twinui9C670BranchSnapshot` to `src/diagnostic_classes.h`.
- Add pure formatter and pure patch builders in `src/dllmain.cpp`:
  - `Wrp81FormatTwinui9C670BranchProbeDiagnostic`
  - `Wrp81BuildTwinui9C670VtableCallPatch`
  - `Wrp81BuildTwinui9C670ToastCallPatch`
  - `Wrp81BuildTwinui9C728IndirectCallPatch`
- Add one log-and-forward hook per site:
  - vtable-branch hook reconstructs `param_1 = RCX + 0x28`, reads `slot2b8 = *(param_1+0x2b8)`, `slot98 = EDX`, `object = *(RCX+0xe8)`, resolves `[object] + 0x38`, and calls `moduleBase+0x9C728`.
  - toast-branch hook uses `R9 = RBX` from the custom stub, reads the same fields, and calls `moduleBase+0x1803DC34C`.
  - indirect-call hook resolves `[RCX] + 0x38`, logs the exact target and arguments, and calls that target with the incoming four register arguments.
- Add `Wrp81InstallTwinui9C670BranchProbe(HMODULE)` and `Wrp81GetTwinui9C670BranchProbeState()`, with one idempotent 0/1/2/3 state variable.
- Call the installer from the existing `twinui.dll` branch of `Wrp81DllNotification`.
- Add exports to `wrp81.def` only for the pure helpers, installer, and state getter.
- Add `tools/test_twinui_ordinal2564_shim.cpp`-style TDD test `tools/test_twinui_9c670_branch_probe.cpp`; RED before implementation, GREEN after.
- Run: RED test, implementation, GREEN test, full `make tests` regression, `make tools`, `.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe`, `make dist sandbox-payload`, and one disposable Windows Sandbox run. Do not launch the payload on the host.
- After the Sandbox log contains the resolved inner target, decompile that target with REA/objdump using the same host `twinui.dll` proxy and record exact Evidence IDs and outputs.

## Verification

- Exact commands and observed outputs go into `docs/real-target-report.md` and `docs/superpowers/plans/ledger-wrp81.md`.
- Success for this phase means: RED observed before GREEN; all tests pass; payload hashes documented; Sandbox target exits and writes `sandbox\output\wrp81.log`; the log contains branch/field/target/HRESULT lines; no host launch; no Windows 8.1 shell-success claim.
- The probe is successful even if the shell still fails; its purpose is attribution, not repair.
