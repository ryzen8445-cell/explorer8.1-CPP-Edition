# Design: log-first USER32 ordinal-2564 delay-import shim (2026-11-26)

## Intent

Confirm, at runtime and at the exact boundary, whether the `twinui.pcshell.dll!FUN_18029B810` ordinal-2564 call is what produces `0x80070057` (`E_INVALIDARG`). This design deliberately implements a **log-and-forward-only** shim first. It does not clear `GetLastError()` or change the return value. A corrective, narrowly scoped success override is a separate follow-up that requires a new approval after the log evidence is examined.

This follows the user-selected approach “Log-first then fix” and the selected future correction scope “WindowManagementEvents only.”

## Static facts established before this design

- `twinui38-probe` observed `twinui.pcshell.dll+0x1CC9F0 -> hr=0x80070057` with `rdx_hwnd=0x200A6` and a subsequent `ntuser-destroy` of class `WindowManagementEvents` in `sandbox\output\wrp81.log` lines 354–355.
- REA/Ghidra `FUN_1801CC9F0` contains only the tail call `(**(code **)(**(longlong **)(DAT_180652290 + 0x98) + 0x20))()` (Evidence `ev_842162b26a6dfedde3d008dfc4fe1727447aa743ac9c8563e03dc27e6d53e3e5`).
- The fail-fast diagnostic observed that vtable `+0x20` slot as `twinui.pcshell.dll+0x29B810` (`sandbox\output\wrp81.log` line 369), followed by `raise-fail-fast ... hresult=0x80070057` (line 358).
- `FUN_18029B810` calls the delay-import IAT slot `0x18069D990`; REA `inspect_pe_imports` identifies it as `ext-ms-win-ntuser-window-l1-1-4.dll` ordinal `2564`, ILT RVA `0x63ACE8`, IAT RVA `0x69D990`, thunk `0x8000000000000A04` (Evidence `ev_b797fddc88ee326523415433b16e5370417d571038904d62490a146de7552a5c`).
- Ghidra pseudocode names the call `Ordinal_2564(param_2, param_3)`: two caller-supplied arguments, `RCX=HWND` and `EDX=opcode` (32-bit). The caller tests `EAX`; the recovered `FUN_18029B810` return is `undefined4` in `EAX`.
- `user32.dll` export ordinal `2564` is at RVA `0x2DA80`. Its stub executes `movsxd rdx,edx; mov r8d,0x67; jmp [win32u!NtUserCallHwndParam]`. `win32u!NtUserCallHwndParam` is syscall `0x109B` with a 64-bit return in `RAX` (Evidence `ev_d31750541e9faa98f951c9bd22f1e9c01678130ff57260f2c5ad339ef11be894`).
- On `EAX==0`, `FUN_18029B810` calls `FUN_1801AC1E8` → `FUN_1801ABD30` → `FUN_1801AA830`, which reads `GetLastError()` and applies `HRESULT_FROM_WIN32` (`or 0x80070000`).
- OBSERVED: static ABI and the prior `0x80070057` runtime chain. INFERENCE: the syscall returned zero and left `GetLastError()==0x57`. UNKNOWN: the actual `GetLastError()` value and opcode at the ordinal-2564 call site have not yet been logged.

## Goals

1. Add an ordinal-aware PE delay-import patch helper that can target one ordinal slot without changing the existing named-import helper behavior.
2. From the existing `LdrRegisterDllNotification` handler, install a log-and-forward hook on the `twinui.pcshell.dll` delay-import slot for `ext-ms-win-ntuser-window-l1-1-4.dll` ordinal `2564`.
3. Log `hwnd`, resolved class name, opcode, real 64-bit return, low 32-bit return, and `GetLastError()` captured immediately after the real call.
4. Preserve behavior exactly: call the real ordinal target first, return its exact value, and restore the captured last error before returning so `FUN_18029B810` sees the same `GetLastError()` it would have seen without the hook.
5. Add TDD RED → GREEN evidence for the pure PE-slot logic and log formatter/decision helper before production changes.
6. Build with the locked toolchain, prepare `dist`/`sandbox-payload`, and run exactly one disposable Windows Sandbox test. Record exact commands and outputs in `docs\real-target-report.md` and `docs\superpowers\plans\ledger-wrp81.md`.
7. Stop after the log-first Sandbox run. Present the evidence and request explicit approval before enabling any corrective return or `SetLastError(0)` behavior.

## Non-goals / anti-goals

- No corrective override in this phase: no `SetLastError(0)`, no forced `return 1`, no HRESULT/object/argument/vtable/COM-identity mutation.
- No host `explorer.exe` launch and no claim that Windows 8.1 shell initialization succeeds.
- No whole-DLL shadowing, no forwarder name mutation, and no hooking of other ordinals or other modules.
- No new dependencies: only `windows.h`, `objbase.h`, `shlwapi.h`, standard C++ headers, GNU Make, and the locked `w64devkit` `g++`.
- No commit or push.

## Design details

### 1. Ordinal-aware delay-import patching

Generalize the existing delay-import walker in `src\dllmain.cpp` so both named and ordinal imports can be patched through one bounded PE walk:

- Keep `Wrp81PatchDelayImportSlot(HMODULE, const char* dllName, const char* functionName, void*, void**)` unchanged for existing callers.
- Add `Wrp81PatchDelayImportOrdinalSlot(HMODULE, const char* dllName, WORD ordinal, void* newFunction, void** previousFunction)`.
- Match the import thunk high bit (`IMAGE_ORDINAL_FLAG64`) and compare the low ordinal value.
- Validate descriptor bounds, IAT/INT RVAs, and the image size before `VirtualProtect`; use the existing `WriteIatSlot` verification pattern.
- Log the descriptor DLL name, ordinal, IAT RVA, previous slot value, and new hook address; fail closed on malformed or ambiguous tables.

### 2. Hook installation point

- Extend the existing `twinui.pcshell.dll` branch of `Wrp81DllNotification` only.
- Use a one-time `InterlockedCompareExchange` state guard, matching the existing shim/probe pattern.
- Resolve the real ordinal target before patching. Prefer `GetProcAddress` on the loaded API-set contract module; if unavailable, try `user32.dll` with `MAKEINTRESOURCEA(2564)`. Log which module supplied the target. Do not guess or call an unresolved slot.
- Store the resolved real function pointer in a dedicated global, following the existing `StoreRealApi` pattern.
- Patch only IAT RVA `0x69D990` for the matched descriptor.

### 3. Hook body

Declare the hook with the observed ABI and preserve the full return register:

```cpp
ULONG_PTR WINAPI Wrp81Ordinal2564LogHook(HWND hwnd, UINT opcode) noexcept;
```

Behavior:

1. Call the real target first with `(hwnd, opcode)`.
2. Immediately capture `const DWORD err = GetLastError()` and the full `ULONG_PTR ret`.
3. Resolve the class name with `GetClassNameW`; use `(null)` or `(invalid)` when unavailable, without dereferencing an invalid `HWND`.
4. Log one bounded line containing module/RVA, `hwnd`, class, opcode, `ret`, `ret32`, and `err`.
5. Flush the log.
6. Call `SetLastError(err)` before returning.
7. Return `ret` unchanged.

The pure formatter `Wrp81FormatOrdinal2564Diagnostic` and a pure decision helper `Wrp81ShouldOverrideOrdinal2564` will live in a testable location. In this phase the decision helper always returns `false`; the future corrective change will narrow it to `class == WindowManagementEvents && ret32 == 0 && err == ERROR_INVALID_PARAMETER`.

### 4. Preserving last error

Win32 logging calls can clobber `GetLastError()`. The hook must capture the error before any logging call and restore it immediately before returning. TDD will verify the formatter and decision helper directly; the Sandbox log will verify the captured `err` value at runtime.

## TDD plan

### RED

Add `tools\test_user32_ordinal2564_shim.cpp` and a Makefile target. Before production changes, the test must fail because the following seams do not exist:

- exported ordinal-aware delay-import patch helper,
- ordinal-2564 diagnostic formatter,
- decision helper returning `false` in log-first mode.

The test will use a synthetic PE image mapped by RVA, following `tools\test_delay_import_patch.cpp`, and will assert that an ordinal thunk is patched while a named thunk is not affected by the ordinal matcher.

### GREEN

Implement only the seams above, then rerun the same test with no test edits. GREEN evidence must show the exact command and passing output. Existing tests (`make tools`, `make tests`) must still pass.

## Build and Sandbox plan

After GREEN:

1. `make tools`
2. `.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe`
3. `make dist sandbox-payload`
4. Run the existing disposable Windows Sandbox workflow only; do not launch the payload on the host.
5. Verify `sandbox\output\wrp81.log` contains the ordinal-2564 install line and at least one hook line. Compare `err`, `ret32`, class, and opcode with the `0x80070057` hypothesis.

Exact Sandbox command and output will be recorded verbatim in the report and ledger; no success claim will be made unless the observed log establishes it.

## Acceptance criteria for this phase

- RED and GREEN outputs are recorded with exact commands.
- Build and Sandbox commands/outputs are recorded verbatim.
- The hook log shows the real return and `GetLastError()` immediately after the real ordinal call.
- If `err=87` appears on a `WindowManagementEvents` call, that confirms the last-error hypothesis at the exact boundary; otherwise it remains UNKNOWN.
- Behavior is unchanged: no forced success, no cleared last error, no HRESULT mutation, no host launch, no 8.1 success claim.

## Follow-up required before corrective behavior

Only after this log-first phase is recorded will I write a separate design/plan for the narrow correction:

```text
if (class == WindowManagementEvents && ret32 == 0 && err == ERROR_INVALID_PARAMETER)
    SetLastError(0), return 1;
```

That change is explicitly out of scope here and requires a new approval.
