# Implementation plan: USER32 ordinal-2564 log-first delay-import shim

Date: 2026-11-26
Spec: `docs/superpowers/specs/2026-11-26-user32-ordinal2564-shim-design.md`

## Scope

Implement only the approved **log-and-forward** phase. The shim must call the real ordinal-2564 target first, log the exact boundary evidence, restore `GetLastError()`, and return the real value unchanged. No corrective override is implemented in this plan.

Workspace is not a Git repository, so no commit is created. All verification evidence is appended to `docs/real-target-report.md` and `docs/superpowers/plans/ledger-wrp81.md`.

## Interfaces fixed by this plan

Add to `src/diagnostic_classes.h`:

```cpp
struct Wrp81Ordinal2564Snapshot {
    ULONG_PTR hwnd;
    UINT opcode;
    ULONG_PTR ret;
    DWORD error;
    char className[128];
    char targetModule[128];
    ULONG_PTR iatRva;
};
```

Export these C ABI entry points from `wrp81.dll` through `wrp81.def`:

```cpp
BOOL WINAPI Wrp81PatchDelayImportOrdinalSlot(
    HMODULE module, const char* dllName, WORD ordinal,
    void* newFunction, void** previousFunction);
size_t WINAPI Wrp81FormatOrdinal2564Diagnostic(
    const Wrp81Ordinal2564Snapshot* snapshot, char* out, size_t outSize);
BOOL WINAPI Wrp81ShouldOverrideOrdinal2564(
    const Wrp81Ordinal2564Snapshot* snapshot);
ULONG_PTR WINAPI Wrp81Ordinal2564LogHook(HWND hwnd, UINT opcode);
void WINAPI Wrp81SetRealOrdinal2564(void* realFunction);
BOOL WINAPI Wrp81InstallOrdinal2564LogHook(HMODULE module);
LONG WINAPI Wrp81GetOrdinal2564HookState();
```

Fixed formatter line, including trailing CRLF:

```text
wrp81: ord2564 hwnd=0x%016llX class=%s opcode=0x%08lX ret=0x%016llX ret32=0x%08lX err=%lu iat=0x%llX target=%s\r\n
```

`Wrp81ShouldOverrideOrdinal2564` returns `FALSE` for every snapshot in this phase, including `WindowManagementEvents` with `ret32 == 0` and `error == 87`.

## Tasks

### 1. Record baseline

- Confirm `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' --version` reports GNU Make 4.4.1.
- Record SHA-256 of current `wrp81.dll`, `wrp81.def`, `src/dllmain.cpp`, `src/diagnostic_classes.h`, `Makefile`, and `wrp81.def`.
- Do not modify any file until this baseline is recorded in the working notes.

### 2. Write the RED test

Create `tools/test_user32_ordinal2564_shim.cpp`. It must:

- Load `.\\wrp81.dll` with `LoadLibraryA`.
- Resolve every export above with `GetProcAddress`; a missing export is a test failure.
- Build a synthetic PE32+ image in a `VirtualAlloc` buffer with one RVA-based delay descriptor:
  - DLL name `ext-ms-win-ntuser-window-l1-1-4.dll`
  - ordinal thunk `2564` (`IMAGE_ORDINAL_FLAG64 | 2564`)
  - adjacent named thunk `ShowWindowAsync`
- Assert `Wrp81PatchDelayImportOrdinalSlot`:
  - returns `TRUE` for ordinal `2564`,
  - writes the replacement into only the ordinal slot,
  - reports the previous pointer,
  - leaves the named slot unchanged,
  - returns `FALSE` and changes nothing for a wrong ordinal.
- Assert `Wrp81FormatOrdinal2564Diagnostic` produces the exact fixed line for a hand-checked snapshot.
- Assert `Wrp81ShouldOverrideOrdinal2564` returns `FALSE` for:
  - `WindowManagementEvents`, `ret=0`, `error=87`,
  - an unrelated class, `ret=0`, `error=87`,
  - `WindowManagementEvents`, `ret=0`, `error=5`,
  - `WindowManagementEvents`, `ret=1`, `error=87`.
- Register a real `WindowManagementEvents` window class. Set the real function seam to a fake that sets `ERROR_INVALID_PARAMETER` and returns `0`. Call `Wrp81Ordinal2564LogHook`, then assert:
  - the fake was called exactly once,
  - `GetLastError()` after the hook is still `87`,
  - the hook return is `0`,
  - the log contains a line with `class=WindowManagementEvents`, `opcode=0x00000067`, `ret=0x0000000000000000`, `ret32=0x00000000`, and `err=87`.
- Reset the real seam to `nullptr` at the end so the test never leaves a dangling callback.

Add a Makefile rule:

```make
tools/test_user32_ordinal2564_shim.exe: tools/test_user32_ordinal2564_shim.cpp
	$(CXX) $(CXXFLAGS) -o $@ $<
```

Add that executable to the `tests` dependency list and `clean` rule. Do not add new exports to `wrp81.def` yet.

### 3. Verify RED

Run exactly:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests
& .\tools\test_user32_ordinal2564_shim.exe
```

Expected RED: the test binary builds, then fails at the first missing export (`Wrp81PatchDelayImportOrdinalSlot`). Record the exact command and output in the report/ledger appendix after the GREEN run so both are preserved.

### 4. GREEN: pure seams and patch helper

- Add the snapshot struct to `src/diagnostic_classes.h`.
- In `src/dllmain.cpp`, add a shared bounded delay-descriptor walker used by the existing named helper and the new ordinal helper. preserve the existing `Wrp81PatchDelayImportSlot` signature and behavior exactly.
- Implement `Wrp81PatchDelayImportOrdinalSlot` with ordinal high-bit matching, bound checks, `WriteIatSlot`, and a `delay-iat: <dll>#<ordinal> ...` log line.
- Implement the formatter exactly as fixed above.
- Implement the always-false decision helper.
- Add all seven exports to `wrp81.def`.

### 5. GREEN: hook and installer

- Add a dedicated `static` real-function pointer plus a test-only setter export.
- Implement `Wrp81Ordinal2564LogHook`:
  1. if the real pointer is null, log once and return `0` with unchanged last error;
  2. call the real target first;
  3. immediately capture the full return and `GetLastError()`;
  4. resolve the class name safely into the snapshot;
  5. format, log, and flush;
  6. call `SetLastError(capturedError)`;
  7. return the full real return unchanged.
- Implement `Wrp81InstallOrdinal2564LogHook` with an `InterlockedCompareExchange` state guard (0 = new, 2 = installing, 1 = installed, 3 = failed):
  - resolve the real target from `GetModuleHandleW(L"ext-ms-win-ntuser-window-l1-1-4.dll")` first, then `GetModuleHandleW(L"user32.dll")` with `MAKEINTRESOURCEA(2564)`;
  - never patch if resolution fails or the real pointer equals the hook;
  - call the ordinal delay-slot patch helper for descriptor name `ext-ms-win-ntuser-window-l1-1-4.dll`, ordinal `2564`;
  - log the install result, target module, and previous slot;
  - set terminal failure state on any patch failure.
- Call `Wrp81InstallOrdinal2564LogHook(module)` only from the existing `twinui.pcshell.dll` branch of `Wrp81DllNotification`, after the existing shim/probe installs. Do not modify other notification branches.

### 6. Verify GREEN

Run exactly:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests
& .\tools\test_user32_ordinal2564_shim.exe
```

Expected: all builds succeed and the test prints `USER32_ORDINAL2564_SHIM_TEST_EXIT=0`. If it fails, fix only production code and rerun the same command; do not edit the test to make it pass.

### 7. Build the payload

Run exactly, in order:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools
.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload
```

Do not run `explorer_wrp.exe` on the host.

### 8. Disposable Sandbox run

Use only the existing `sandbox\run_wrp81_sandbox.ps1` workflow. Record the exact command and exact output. If the environment cannot start Windows Sandbox, record that exact failure and do not substitute a host launch.

### 9. Interpret evidence

From `sandbox\output\wrp81.log`, extract the ordinal-2564 install line and every `wrp81: ord2564` line. Classify:

- OBSERVED: exact log lines and static PE/ABI evidence already collected.
- INFERENCE: only if a `WindowManagementEvents` line has `ret32=0x00000000` and `err=87`, state that the last-error hypothesis is confirmed at the exact ordinal boundary.
- UNKNOWN: if no such line exists, state that the boundary value was not observed.

Do not claim Windows 8.1 shell success under any outcome.

### 10. Documentation and cleanup

- Append a new subsection to `docs/real-target-report.md`; do not rewrite earlier sections.
- Append a new ledger entry to `docs/superpowers/plans/ledger-wrp81.md`; do not rewrite entries through 197.
- Record exact commands, exact observed outputs, hashes, RED/GREEN, build, and Sandbox results.
- Verify with one shell command that the new subsection and ledger entry exist exactly once, no earlier entry count changed, and no mojibake was introduced.
- Stop and request approval before any corrective `SetLastError(0)`/`return 1` implementation.

## Acceptance criteria

- RED was observed before production code existed.
- GREEN was observed with no test edits after RED.
- Existing `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests` binaries still build.
- `wrp81.def` contains only intentional new exports; all pre-existing forwarders are unchanged.
- The hook log shows real return and captured error for at least one ordinal-2564 call, or the absence is explicitly recorded.
- No corrective behavior, host launch, 8.1 success claim, commit, or push occurs in this plan.
