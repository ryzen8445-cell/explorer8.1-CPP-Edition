# Design: narrow WindowManagementEvents ordinal-2564 correction (2026-11-26)

## Intent

The approved log-first phase proved at the exact delay-import boundary that a `WindowManagementEvents` call to `ext-ms-win-ntuser-window-l1-1-4.dll` ordinal `2564` returns zero and leaves `GetLastError()==87`, after which `twinui.pcshell.dll` produces `0x80070057` and fail-fast `0x80270233`. This phase applies the user-approved narrow correction and observes how far the Sandbox `explorer_wrp.exe` progresses.

## Approved behavior

Apply exactly this rule inside `Wrp81Ordinal2564LogHook`, after the real target has been called and the boundary evidence has been logged:

```text
class == WindowManagementEvents && ret32 == 0 && err == 87
    -> SetLastError(0); return 1
```

Every other case must return the real 64-bit value and restore the captured `GetLastError()` unchanged. Opcode is not part of the predicate. No HRESULT, object, argument, vtable, or COM identity is mutated.

## Approaches considered

1. **Extend the existing decision helper and hook (chosen).** `Wrp81ShouldOverrideOrdinal2564` already exists as a pure exported seam and the hook already captures `className`, full `ret`, low 32 bits, and `error`. Changing only the helper predicate and the hook's final return keeps the change testable and confined to the approved call site.
2. Patch `twinui.pcshell.dll!FUN_18029B810` to skip `HRESULT_FROM_WIN32` (rejected). It would mutate a different module's code path, is not narrow to this window class, and would hide other real errors.
3. Replace the ordinal target with a synthetic success stub (rejected). It would bypass the real syscall entirely, destroy the already-proven boundary evidence, and could affect non-target windows.

Approach 1 is the only one that preserves the real call first and changes only the observed failing case.

## Design details

- Compare `className` with the exact UTF-8 byte string `WindowManagementEvents`; prefix, suffix, and different classes do not match.
- Use `static_cast<DWORD>(ret) == 0` so the predicate is on the low 32 bits, matching the `ret32` field observed by the hook and the `EAX` test in `FUN_18029B810`.
- Use `ERROR_INVALID_PARAMETER` (`87`) symbolically, not a bare magic number.
- Log one bounded override line after the ordinary boundary line and before returning. The ordinary line must continue to show the real `ret` and real `err` so the evidence is not rewritten.
- Restore `SetLastError(0)` after all logging calls, then return `1`. In the non-override path, restore the captured error and return the real value.
- Keep all seven existing exports and the existing formatter unchanged; no new export is required.

## TDD

Change `tools\test_user32_ordinal2564_shim.cpp` first. The test must fail against the current always-false helper and forwarding hook. It must then assert:

- `WindowManagementEvents` + `ret32==0` + `err==87` returns `TRUE` from the decision helper, including when bits above the low DWORD are nonzero and when opcode differs.
- Wrong class, wrong error, nonzero `ret32`, and prefix/suffix class names return `FALSE`.
- The hook calls the real target once, returns `1`, sets last error to `0`, and logs the override line for the target case.
- A non-target window still returns the exact fake real value and exact fake last error.

Then make the minimal production change and rerun the same test with no test edits.

## Build and Sandbox

Build only with the locked w64devkit toolchain and run only the existing disposable Windows Sandbox workflow; never launch `explorer_wrp.exe` on the host. Record exact commands and outputs in `docs\real-target-report.md` and `docs\superpowers\plans\ledger-wrp81.md`, preserving OBSERVED, INFERENCE, and UNKNOWN separately.

## Success question

After the run, inspect whether fail-fast `0x80270233` disappeared and how far `explorer_wrp.exe` progressed. Do not claim Windows 8.1 shell success unless a real Windows 8.1 x64 `explorer.exe` was run and observed; this Sandbox uses the existing local payload and is evidence only about that payload.

## Non-goals

- No commit or push.
- No host launch.
- No mutation of other ordinals, imports, HRESULTs, arguments, objects, vtables, or COM identity.
- No claim that Windows 8.1 shell initialization succeeds.
