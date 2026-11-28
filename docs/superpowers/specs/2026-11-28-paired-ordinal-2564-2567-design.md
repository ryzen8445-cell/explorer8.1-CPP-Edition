# Paired USER32 ordinal-2564 / ordinal-2567 fix — design

Date: 2026-11-28
Status: approved by human partner (approach + decisions); implementation authorized

## Intent and why

`wrp81.dll` currently converts a real `USER32#2564` failure (`ret=0`,
`err=87`, class `WindowManagementEvents`) into a synthetic success while
leaving the kernel unregistered. The next call, `USER32#2567`, then fails
with `ERROR_INVALID_STATE` (`0x139F` -> `HRESULT 0x8007139F`) and the shell
fail-fasts with `0x80270233`.

Windows 8.1 `user32.dll` (`6.3.9600.17415`, SHA-256
`DCCD9AF075D1344765015A5C8E6D3E0D2E6B3FB19AAB6EEB178F33BE1241B5EF`) has
970 exports and stops at ordinal `2563`: neither `2564`
(`NtUserRegisterWindowArrangementCallout`) nor `2567`
(`NtUserEnableShellWindowManagementBehavior`) exists there. A correct shim
must therefore present a coherent *pair* of behaviors on both Windows 8.1
(ordinals absent) and Windows 10+ (ordinals present but registration can be
owned/rejected).

The 9c670 subcall probe also mislabels its target: `recovery80` was logged
as `twinui.pcshell.dll+0x3E28B0`, but the runtime target belonged to
`twinui.dll`. That is a diagnostic defect that obscures this analysis and
must be fixed first.

## Goals

1. Log the real resolved owner module (`twinui.dll` vs
   `twinui.pcshell.dll`) in every `9c670-subcall` line, for both the site and
   the target.
2. Provide matched behavior for ordinal `2564` and ordinal `2567`:
   - real `2564` success -> forward `2567` to the real implementation;
   - real `2564` absent or failed for `WindowManagementEvents` ->
     activate per-process emulated registration, make `2564` return success,
     and make `2567` return success while recording its mask/flags;
   - no `2564` ever called -> `2567` fails with `ERROR_INVALID_STATE`
     (`5023` / `0x139F`).
3. Bind `twinui.pcshell.dll`'s delay-import IAT slots for both ordinals
   directly to our handlers even when `GetProcAddress` returns `nullptr`
   (Windows 8.1).
4. Keep all resolution dynamic; no hardcoded Windows 10 addresses.
5. Verify with TDD RED -> GREEN, a full local build/regression, and exactly
   one disposable Windows Sandbox run; update report and ledger; commit and
   push to `origin main`.

## Non-goals

- No mutation of the `WindowManagementEvents` HWND (`SetParent`, style or
  parent changes). The real result is logged; emulation covers the gap.
- No change to HRESULTs, vtable slots, COM identity, GIT behavior, or the
  fail-fast condition except as the direct consequence of the paired
  ordinal behavior.
- No claim of Windows 8.1 shell success. Only the Sandbox (Windows 10) run
  is available.

## Anti-goals (would make this a failure)

- A synthetic success on `2564` without matching `2567` state (today's bug).
- Suppressing `0x8007139F` or `0x80270233` directly.
- Any fix that only works when a Windows 10 address/ordinal is present.
- Writing a broken log label that hides which DLL owns the target.

## Constraints

- Toolchain locked to `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU
  Make, C++20, x64 Windows; only Win32 SDK headers.
- Zero dependencies; direct IAT patching via `VirtualProtect`, no hooking
  library.
- `wrp81.def` exports must be name-for-name; no whole-DLL shadowing.
- Diagnostic snapshots are ABI-checked byte-for-byte by `tools/` tests; any
  layout change must update `static_assert`s and the mirrored test struct.
- Logs go beside the DLL: `wrp81.log`.
- No Visual Studio/MSVC artifacts.

## Approaches considered

1. **Promote the message-only window, then retry the real syscall.**
   Might make `2564` genuinely succeed on Windows 10 and avoid emulation.
   Rejected: mutates a shell-owned HWND, risks message routing, and cannot
   help on Windows 8.1 where the ordinal does not exist.
2. **Paired emulation with no window mutation (chosen).** Resolve both
   ordinals dynamically; patch both delay-import slots regardless of
   resolution; log the real `2564` result; maintain a small per-process
   emulated-registration record; make `2564`/`2567` agree. Lowest risk and
   works identically on Windows 8.1 and Windows 10.

The human partner chose approach 2.

## Decisions made here

- Formatter: keep the 216-byte snapshot ABI; repurpose `module[128]` to hold
  the *target's* resolved owner leaf name (the site is always
  `twinui.pcshell.dll`) and use `%s` for both prefixes. Reuse
  `Wrp81ResolveTwinui9C670Module` for leaf resolution; for targets inside
  `g_twinui9C670SubcallModuleBase`, report `twinui.pcshell.dll` explicitly.
- Emulated state is per-process, guarded by a `SRWLOCK`: `active`,
  `hwnd`, `opcode`, `mask`, `flags`, and a call counter. Writes happen only
  from the `2564`/`2567` hooks.
- Narrow gate retained: emulation activates only for class
  `WindowManagementEvents` with `ret=0` and `err=87` (and for the absent
  ordinal case on that same class). All other `2564` callers pass through
  unchanged.
- `2567` in emulated mode returns `1` with `SetLastError(0)` and stores
  `(mask, flags)`; with no `2564` call it returns `0` with
  `SetLastError(ERROR_INVALID_STATE)`; otherwise it forwards to the real
  ordinal when one exists.
- Both IAT slots are patched with `Wrp81PatchDelayImportOrdinalSlot`; a
  `nullptr` real target is a valid emulated configuration, not an install
  failure.

## Left to the plan/implementation

- Pure, testable decision helpers exported from `wrp81.dll` for the paired
  state machine so RED tests can run without launching a shell.
- A new TDD test executable for the paired ordinal behavior (formatter,
  absent-ordinal path, `err=87` path, never-called path, state storage).
- Extension of the existing subcall-probe test to assert the real module
  label (`twinui.dll` for RVA `0x3E28B0`).
- Full `make all` / `make tests` regression, payload rebuild, one Sandbox
  run, report/ledger entries, and push.
