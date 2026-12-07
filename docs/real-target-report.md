# Real-target launch report — 8.1 `explorer.exe` on Win10 x64

Date: 2026-11-22. Target: `explorer.exe` 6.3.9600.17415 (winblue_r4.141028-1500),
x64. Host: Windows 10 x64, System32 DLLs 10.0.19041.*. This is the first run of the
real 8.1 binary against this wrapper. **No 8.1 shell success is claimed.**

## 0. Load mechanism — the wrapper is not in the import chain

`objdump -p explorer.exe` (standard **and** delay-load import directories) contains
no `wrp81.dll` and no `loader.dll`. Checks:

- `explorer.exe.local` is a 0-byte file (no redirection mapping content).
- No `*.manifest` in the workspace; `AppInit_DLLs` is empty.
- `CoCreateInstance` is imported from `api-ms-win-core-com-l1-1-1.dll`.

KnownDLLs pins `SHELL32`, `SHCORE`, `SHLWAPI`, `ole32`, `OleAut32`, `USER32`,
`kernel32` to System32, so local copies of those are bypassed. `dwmapi.dll` and
`uxtheme.dll` are **not** KnownDLLs, so local 8.1 copies in the exe directory load
by the default DLL search order — with or without the `.local` marker.

Verdict: nothing in this configuration loads `wrp81.dll` into `explorer.exe`.

## 1. Import/export coverage of `wrp81.dll`

At the time of this section, `wrp81.def` exported 19 forwarders plus
`InstallWrp81Hooks` and `Wrp81SelfTest` (19 `Forwarder RVA` + 2 local
`Export RVA`). After the TLS-callback change in section 6 it exports 19
forwarders plus 3 local exports (`InstallWrp81Hooks`, `Wrp81SelfTest`,
`Wrp81TlsCallbacks`); the patched DLL was 174541 bytes at that stage (174718
bytes after the atom fix in section 9).

All ordinal imports of `explorer.exe` resolve on the host or in local 8.1 DLLs:

| DLL | Ordinals checked | Missing on resolved target |
|---|---|---|
| SHELL32.dll (Win10) | 66 | 0 |
| SHLWAPI.dll (Win10) | 25 | 0 |
| SHCORE.dll (Win10) | 21 | 0 |
| OLEAUT32.dll (Win10) | 6 | 0 |
| USER32.dll (Win10) | 3 | 0 |
| TWINAPI.dll (Win10) | 1 | 0 |
| profapi.dll (Win10) | 1 | 0 |
| dcomp.dll (Win10) | 1 | 0 |
| UxTheme.dll (local 8.1) | 8 | 0 |
| dwmapi.dll (local 8.1) | 7 | 0 |

Named SHCORE imports covered by `wrp81.def`: `IUnknown_QueryService`,
`SHGetThreadRef`, `SHOpenRegStream2W`, `IStream_Reset`, `IStream_Read`,
`SHCreateMemStream`, `SHCreateStreamOnFileEx`, `IStream_Write` (8). UxTheme and
dwmapi named imports are fully covered (6 and 3 forwarders respectively).

## 2. Controlled launches — exact commands and observed output

Harness: `%TEMP%\opencode\test_explorer_real.exe`, built with
`C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe -std=c++20 -Wall -Wextra` →
`HARNESS_BUILD_EXIT=0`. It creates desktop `wrp81_isolated_desktop`, starts the
exe under `DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_PROCESS_GROUP`, and logs every
first-chance exception and DLL load. Sandbox: `%TEMP%\opencode\wrp81_sandbox`.

### 2a. Baseline (local 8.1 dwmapi/uxtheme present)
Command: `test_explorer_real.exe baseline`
Observed (last lines):
```
LOAD_DLL base=...\wrp81_sandbox\dwmapi.dll
LOAD_DLL base=...\wrp81_sandbox\UxTheme.dll
LOAD_DLL base=...\SYSTEM32\TWINAPI.dll
LOAD_DLL base=...\SYSTEM32\dcomp.dll
LOAD_DLL base=...\SYSTEM32\SspiCli.dll
LOAD_DLL base=...\SYSTEM32\USERENV.dll
LOAD_DLL base=...\SYSTEM32\PROPSYS.dll
EXCEPTION first=1 code=0xC0000138 address=0000000000000000 params=0
LOAD_DLL base=...\SYSTEM32\SLC.dll
LOAD_DLL base=...\SYSTEM32\profapi.dll
LOAD_DLL base=...\SYSTEM32\d3d11.dll
EXIT_PROCESS code=3221225784 (0xC0000138)
FINAL exit=0xC0000138 exited=1
```
`wrp81.log`: **absent** (no wrapper in load chain, no COM activation reached).

### 2b. A/B: `.local` marker removed — still local DLLs
Command: rename `explorer.exe.local` → `.bak`, then `test_explorer_real.exe baseline`.
Observed: local 8.1 `dwmapi.dll` and `UxTheme.dll` still load from the exe
directory; same `EXCEPTION first=1 code=0xC0000138`, `FINAL exit=0xC0000138`.
`wrp81.log`: absent. Confirms the marker is not what puts local DLLs in the chain.

### 2c. A/B: local dwmapi/uxtheme removed (System32 used)
Command: move local `dwmapi.dll`/`uxtheme.dll` out, then baseline.
Observed (last lines):
```
LOAD_DLL base=...\SYSTEM32\UxTheme.dll
LOAD_DLL base=...\SYSTEM32\PROPSYS.dll
LOAD_DLL base=...\SYSTEM32\SLC.dll
LOAD_DLL base=...\SYSTEM32\profapi.dll
LOAD_DLL base=...\SYSTEM32\kernel.appcore.dll
LOAD_DLL base=...\SYSTEM32\dxgi.dll
LOAD_DLL base=...\SYSTEM32\sppc.dll
LOAD_DLL base=...\SYSTEM32\SHUNIMPL.DLL
EXCEPTION first=1 code=0x80000003 address=00007ffe756608a0 params=1
  param[0]=0x0000000000000000
EXIT_PROCESS code=3221225794 (0xC0000142)
FINAL exit=0xC0000142 exited=1
```
`wrp81.log`: absent. The process advances much further but dies on an int3
assert then `STATUS_DLL_INIT_FAILED` — still before any wrapped COM activation.

### 2d. Injection attempt
Command: `test_explorer_real.exe inject` (CreateRemoteThread of `LoadLibraryW` at
the initial loader breakpoint, then remote `InstallWrp81Hooks`).
Observed: `INJECT: wrp81.dll not found in debuggee module list`. The initial
breakpoint is taken with the loader lock held by the main thread, so the remote
`LoadLibraryW` thread cannot complete. Process still exits `0xC0000138`.
No real-target `wrp81.log` was produced.

## 3. Root cause of the first failure

Local 8.1 `dwmapi.dll` imports `ntdll.dll#1`; local 8.1 `UxTheme.dll` imports
`ntdll.dll#6` and `ntdll.dll#1`. Exact import lines (`objdump -p`):

```
dwmapi.dll:   00018140      1  <none> <none>
UxTheme.dll:  001181b8      6  <none> <none>
UxTheme.dll:  001181c0      1  <none> <none>
```

Host `C:\Windows\System32\ntdll.dll` has `Ordinal Base 8` (first row
`[0] +base[8]`), so ordinals 1 and 6 do not exist. Those imports fail during
loader initialization with `STATUS_ORDINAL_NOT_FOUND` (`0xC0000138`), before any
`CoCreateInstance` call and before any wrapper code can run. All of
`explorer.exe`'s own ordinal imports resolve; the fault is in the local 8.1
dependency DLLs pulled in by the application directory.

## 4. `wrp81.log` entries from the real target

None. No configuration in this workspace loads `wrp81.dll` into the real
`explorer.exe`, and the process dies in loader initialization before COM. Every
`wrp81.log` line currently in the project tree comes from the synthetic harnesses
in `%TEMP%\opencode\`, not from the 8.1 binary — those lines are not evidence of
a real-target COM activation.

## 5. Disposition

- Exit/crash code (baseline, local 8.1 DLLs): `0xC0000138`, no log.
- Exit code (System32 DLLs): `0xC0000142`, no log.
- No COM activation was observed; no failure CLSID/IID was captured.
- No new COM shims were written, per the standing instruction to report first.
- Next work item is a decision: choose a load mechanism that actually places
  `wrp81.dll` in the target (import rename or a wrapper that exports the missing
  `ntdll` ordinals) before any COM-shim iteration can be validated.

---

## 6. Native import + TLS callback phase (approved 2026-11-22)

Approved design: `docs/superpowers/specs/2026-11-22-native-import-hook-design.md`.
Implementation plan: `docs/superpowers/plans/2026-11-22-native-import-hook.md`.

### 6a. Exact build/patch commands and observed output

Command (GNU Make 4.4.1 via `C:\Users\Ryzen\Desktop\w64devkit\bin\mingw32-make.exe`):
```
mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" clean
mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" all
mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" explorer_wrp.exe
```
Observed (final run):
```
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/pe_patch.exe tools/pe_patch.cpp
.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
PATCH: TLS_PATCH=OK tls_rva=0x10500 callbacks_rva=0x17000 callbacks_va=0x37A887000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
```
Exit codes: `CLEAN_EXIT=0`, `BUILD_DLL_EXIT=0`, `PATCH_EXIT=0`.
`objdump -p explorer_wrp.exe` confirms the first import descriptor is
`DLL Name: wrp81.dll` importing `InstallWrp81Hooks`, followed by all 69 original
descriptors; `objdump -h` shows appended section `.wrp81` at RVA `0x261000`.

### 6b. Two launch blockers found and fixed (root causes)

1. `CreateProcessW failed=193` on the first patched image. A/B of the *same*
   patched bytes with only `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` (0x80)
   cleared in `DllCharacteristics`:
```
=== ORIGINAL (harness_exit=0) ===
MODE=baseline
DESKTOP=wrp81_isolated_desktop created
PROCESS pid=11992 image=...\wrp81_sandbox\explorer.exe
CREATE_PROCESS base=00007ff70dfd0000
OEP_BREAKPOINT set=00007ff70e020cf0
=== PATCHED (harness_exit=1) ===
MODE=baseline
DESKTOP=wrp81_isolated_desktop created
CreateProcessW failed=193
=== PATCHED_NO_FORCE_INTEGRITY (harness_exit=0) ===
MODE=baseline
DESKTOP=wrp81_isolated_desktop created
PROCESS pid=17220 image=...\wrp81_sandbox\explorer.exe
CREATE_PROCESS base=00007ff7e6b10000
OEP_BREAKPOINT set=00007ff7e6b60cf0
```
   The original is signed (`SecurityDir` at file offset `0x25B400`, size
   `0x76F8`) with `DllCharacteristics=0xC1C0`; modification invalidates the hash
   and the loader rejects it. The patcher now clears only bit 0x80
   (`0xC1C0` → `0xC140`) and preserves the original section bytes.

2. `0xC0000005` in ntdll and no callback log on the next patched image. PE32+
   `ImageBase` is 8 bytes; `tools/pe_patch.cpp` read 4, producing
   `AddressOfCallBacks=0x7A887000` instead of `0x37A887000` (unmapped). Corrected
   to a 64-bit read; `nm` shows the real callback at `0x37A871740` and patch
   output now reports `callbacks_va=0x37A887000`.

### 6c. Real-target launch with native import (local dwmapi/uxtheme kept out)

Command: copy `wrp81.dll` and `explorer_wrp.exe` (as `explorer.exe`) into
`%TEMP%\opencode\wrp81_sandbox`, delete `wrp81.log`, then
`test_explorer_real.exe baseline`. Exact observed key lines
(`%TEMP%\opencode\real_import_fixed.txt`):
```
MODE=baseline
DESKTOP=wrp81_isolated_desktop created
PROCESS pid=12268 image=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\explorer.exe
OEP_BREAKPOINT set=00007ff756810cf0
LOAD_DLL base=00007ffe59a10000 name=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\wrp81.dll
EXCEPTION first=1 code=0x80000003 address=00007ffe756608a0 params=1
  MODULE=ntdll.dll base=00007ffe75590000 offset=0xD08A0
OUTPUT_DEBUG_STRING: iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe59a11d10 writeback=ok
OUTPUT_DEBUG_STRING: iat: SHCORE.dll#130 old=00007ffe73eca750 writeback=ok
OUTPUT_DEBUG_STRING: iat: hooks installed
EXIT_PROCESS code=3221225794 (0xC0000142)
FINAL exit=0xC0000142 exited=1 oep_reached=0
```
Exact real-target `wrp81.log` from the sandbox (four lines, in this order):
```
iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe59a11d10 writeback=ok
iat: SHCORE.dll#130 old=00007ffe73eca750 writeback=ok
iat: hooks installed
wrp81: attached
```
`iat: hooks installed` precedes `wrp81: attached` because the PE TLS callback
runs before `DllMain`. Unlike the synthetic harness, `SHCORE.dll#130` was found
and its original pointer written back (`writeback=ok`). No `CoCreateInstance`
failure line was captured: no COM activation happened before the process died.

### 6d. A/B with all local 8.1 DLLs removed

Sandbox contained only `explorer.exe` (2503168 bytes), `explorer.exe.local`
(0 bytes), `wrp81.dll` (174541 bytes). Same command as 6c. Observed
(`%TEMP%\opencode\real_import_stripped.txt`):
```
OEP_BREAKPOINT set=00007ff756810cf0
LOAD_DLL base=00007ffe59a10000 name=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\wrp81.dll
EXCEPTION first=1 code=0x80000003 address=00007ffe756608a0 params=1
  MODULE=ntdll.dll base=00007ffe75590000 offset=0xD08A0
OUTPUT_DEBUG_STRING: iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe59a11d10 writeback=ok
OUTPUT_DEBUG_STRING: iat: SHCORE.dll#130 old=00007ffe73eca750 writeback=ok
OUTPUT_DEBUG_STRING: iat: hooks installed
OUTPUT_DEBUG_STRING: wrp81: attached
EXIT_PROCESS code=3221225794 (0xC0000142)
FINAL exit=0xC0000142 exited=1 oep_reached=0
```
Identical `0xC0000142` and int3 address. Therefore the remaining failure is
intrinsic to the 8.1 `explorer.exe` image on this Win10 loader under the
debugger, not caused by local DLLs or by `wrp81.dll`.

### 6e. Source of the int3 / `0xC0000142`

`C:\Windows\System32\ntdll.dll` has `ImageBase=0x180000000`. Disassembly at the
faulting RVA `0xD08A0` (`objdump -d --start-address=0x1800D0840
--stop-address=0x1800D08D0`), exact instructions:
```
1800d0870: sub    $0x38,%rsp
1800d087a: mov    $0x1,%r9d
1800d0880: lea    0x40(%rsp),%r8
1800d0885: lea    0x10(%r9),%edx        ; 0x11 = ThreadHideFromDebugger
1800d0889: mov    $0xfffffffffffffffe,%rcx
1800d0890: call   0x18009da80
1800d0895: test   %eax,%eax
1800d0897: js     0x1800d08a3
1800d0899: cmpb   $0x0,0x40(%rsp)
1800d089e: jne    0x1800d08a3
1800d08a0: int3
```
The trap fires when `NtQueryInformationThread(GetCurrentThread(),
ThreadHideFromDebugger(17), ...)` succeeds and reports the thread is **not**
hidden from a debugger. Its three call sites (`0x18007602c`, `0x1800d370b`,
`0x1800d3d25`) first compare the PEB `BeingDebugged` byte at offset 2, e.g.:
```
180076027: cmp    %bl,0x2(%rax)
18007602a: je     0x180076031
18007602c: call   0x1800d0870
```
So the int3 is a debugger-detection path reached because the harness uses
`DEBUG_ONLY_THIS_PROCESS`; the nearest named export before the trap is
`LdrInitShimEngineDynamic` (RVA `0xD0540`, 0x360 bytes earlier) but the trap
itself has no public name. All observations here are under that debugger. The
subsequent `0xC0000142` is `STATUS_DLL_INIT_FAILED`; OEP is never reached and
this report does **not** attribute it to a specific DLL's `DllMain`.

## 7. Updated disposition (superseded by section 9)

- Real-target `wrp81.log` now exists: 4 lines shown in 6c, produced by the
  native import + TLS callback in the real 8.1 `explorer.exe`.
- Hooks installed in the real target: `CoCreateInstance` IAT patch and
  `SHCORE.dll#130` ordinal patch, both `writeback=ok`.
- No COM activation was captured; no CLSID/IID failure line exists.
- Exit remains `0xC0000142` with `oep_reached=0` under the debugger, with or
  without local 8.1 DLLs and with or without `wrp81.dll`.
- **No 8.1 shell success is claimed.**
- Section 9 supersedes the `0xC0000142` / `oep_reached=0` disposition below: the
  cause was found and fixed, and OEP is now reached.

## 8. Fresh verification after Makefile fix

`make clean` was silently ineffective: the recipe used `del ... 2>NUL` and make's
cmd shell returned an error that was ignored, so old outputs remained. Fixed to:
```
clean:
	-cmd /c del /Q wrp81.dll explorer_wrp.exe .\tools\pe_patch.exe 2>NUL
```
Fresh verification commands and observed output:
```
C:\...\mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" clean
make: Entering directory 'C:/Users/Ryzen/Desktop/WIN81SHELL CPP EDITION'
cmd /c del /Q wrp81.dll explorer_wrp.exe .\tools\pe_patch.exe 2>NUL
make: Leaving directory 'C:/Users/Ryzen/Desktop/WIN81SHELL CPP EDITION'
CLEAN_EXIT=0
AFTER_CLEAN: wrp81.dll exists=False / explorer_wrp.exe exists=False / tools\pe_patch.exe exists=False

C:\...\mingw32-make.exe -C "... " explorer_wrp.exe
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/pe_patch.exe tools/pe_patch.cpp
.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
PATCH: TLS_PATCH=OK tls_rva=0x10500 callbacks_rva=0x17000 callbacks_va=0x37A887000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
FULL_BUILD_EXIT=0
wrp81.dll 174541 / explorer_wrp.exe 2503168 / pe_patch.exe 445222
```
Regression harnesses after the TLS change (all exit 0):
```
test_com_real.exe:      PASS guid / PASS com-abi
test_dllmain_real.exe:  PASS selftest / PASS selftest-log / PASS install / PASS failure-log
test_wrp81_load.exe:    PASS load / PASS exports / selftest=1 install=1 / CoCreateInstance hr=0x800401F0
```
Final real-target run with the freshly built artifacts (`final_real_target.txt`,
harness exit 0) produced the same four `wrp81.log` lines shown in 6c, the same
`0x80000003` at `ntdll.dll+0xD08A0`, and `EXIT_PROCESS code=3221225794
(0xC0000142)` / `FINAL exit=0xC0000142 exited=1 oep_reached=0`.
`objdump -p explorer_wrp.exe` confirms `DLL Name: wrp81.dll` and
`0026159c  <none>  0000  InstallWrp81Hooks`. Still no 8.1 shell success claim.

---

## 9. Isolating `0xC0000142` before OEP (2026-11-22, second phase)

### 9a. Harness modes added

`%TEMP%\opencode\test_explorer_real.cpp` gained three modes:
- `nodebug` — launches on the isolated desktop **without**
  `DEBUG_ONLY_THIS_PROCESS`, waits 5000 ms, prints the exit code and dumps
  `%TEMP%\opencode\wrp81_sandbox\wrp81.log`.
- `snaps` — temporarily writes `GlobalFlag=2` (`FLG_SHOW_LOADER_SNAPS`) to
  `HKCU\...\Image File Execution Options\explorer.exe`, with a destructor that
  always restores/deletes the value.
- `dlltrace` — arms an INT3 at every DLL PE entry point as it loads, then at the
  return address (`ntdll+0x19A1D`), and prints `RAX` at the return so a `DllMain`
  returning `FALSE` is visible.

Build command and result:
```
C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe -std=c++20 -Wall -Wextra test_explorer_real.cpp -o test_explorer_real.exe
HARNESS_BUILD_EXIT=0
```

### 9b. `nodebug` A/B — the anti-debug trap was not the cause

Command: `test_explorer_real.exe nodebug`. Output before any atom fix (blank
lines separating the CRLF-terminated log records are collapsed here):
```
MODE=nodebug
DESKTOP=wrp81_isolated_desktop created
PROCESS pid=16644 image=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\explorer.exe
NODEBUG_WAIT_RESULT=0x0
EXIT_PROCESS code=3221225794 (0xC0000142)
NODEBUG_LOG_PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\wrp81.log
NODEBUG_LOG_BEGIN
iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe59a11d10 writeback=ok
iat: SHCORE.dll#130 old=00007ffe73eca750 writeback=ok
iat: hooks installed
wrp81: attached
NODEBUG_LOG_END
FINAL exit=0xC0000142 exited=1 oep_reached=0
```
`HARNESS_EXIT=0`. With `PEB->BeingDebugged = 0` the `ntdll+0xD08A0` trap is not
reached, yet the exit is still `0xC0000142` — so the trap was a symptom, not the
cause.

### 9c. Loader Snaps could not be enabled here

Command: `test_explorer_real.exe snaps`. Exact guard output:
```
SNAPS: enabled GlobalFlag=2 (had_old=0 old=0x0)
...
SNAPS: IFEO restored=0
```
No loader-snap trace appeared; the 61-line log contains only the harness's own
`LOAD_DLL` lines. The session is not elevated (`IS_ADMIN=False`) and
`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\explorer.exe`
does not exist, so HKLM IFEO could not be used. The guard restored HKCU cleanly
(the `GlobalFlag` value was deleted; only the empty key remains).

### 9d. DllMain entry/return tracing identifies the failing DLL

Command: `test_explorer_real.exe dlltrace`, run twice. Relevant exact lines from
both runs:
```
DLLTRACE_RETURN module=C:\Windows\System32\profapi.dll rax=0x1
DLLTRACE_RETURN module=C:\Windows\SYSTEM32\SHUNIMPL.DLL rax=0x0
EXIT_PROCESS code=3221225794 (0xC0000142)
FINAL exit=0xC0000142 exited=1 oep_reached=0
```
Every earlier DLL returned `rax=0x1`; `SHUNIMPL.DLL` is the last DLL whose
entry point runs and the only one returning `0`. It is immediately followed by
the failing exit. (One nested-call sample, `kernel.appcore.dll`,
showed a garbage `RAX`; the final `SHUNIMPL.DLL` result is independently
corroborated by 9e and 9f, so it is not an INT3 artifact.)

### 9e. Why `SHUNIMPL.DLL` returns FALSE

`C:\Windows\System32\SHUNIMPL.DLL` is `10.0.19041.1`, PE entry RVA `0x3440`
(a CRT `_DllMainCRTStartup` that tail-jumps to `0x3484`). Its user DllMain at
`0x1008` disassembles as:
```
180001008: sub    $0x28,%rsp
18000100c: cmp    $0x1,%edx
18000100f: jne    0x180001059
180001011: call   *0x180004168          ; DisableThreadLibraryCalls
18000101d: lea    0x180004b70,%rcx      ; L"FailObsoleteShellAPIs"
180001024: call   *0x180004128          ; FindAtomW
180001030: test   %ax,%ax
180001033: jne    0x180001059           ; atom exists -> return TRUE
180001049: call   *0x180004238          ; EtwEventWriteNoRegistration
180001055: xor    %eax,%eax             ; atom absent  -> return FALSE
180001059: mov    $0x1,%eax
```
The atom string at RVA `0x4b70` is UTF-16 `FailObsoleteShellAPIs`. SHUNIMPL
expects the AppCompat shim engine to have created that atom; the 8.1 explorer
has no matching shim on this host, so the atom is absent and DllMain returns
`FALSE` → `STATUS_DLL_INIT_FAILED`.

Corroboration that this is not caused by the debugger or the wrapper — exact
output of `%TEMP%\opencode\shunimpl_load_test.exe` (plain `LoadLibraryW` in a
normal process, and the same binary copied as `explorer.exe`):
```
LoadLibrary(SHUNIMPL) h=0000000000000000 err=1114
```
`1114` is `ERROR_DLL_INIT_FAILED`. Renaming the test process to `explorer.exe`
produced the identical line, ruling out a process-name check.

### 9f. Causality proof — the atom alone controls the load

Exact output of `%TEMP%\opencode\shunimpl_atom_test.exe`:
```
BEFORE_ADDATOM: FindAtom=0 LoadLibrary h=0000000000000000 err=1114
AddAtomW=49152 FindAtomAfter=49152
AFTER_ADDATOM: FindAtom=49152 LoadLibrary h=00007ffe6d1f0000 err=0
```
`BUILD_EXIT=0`, `RUN_EXIT=0`. Creating only that atom changes the load from
failure to success.

### 9g. Fix applied and verified in the real target

`src/dllmain.cpp` now calls `AddAtomW(L"FailObsoleteShellAPIs")` in the TLS
callback, before the loader reaches SHUNIMPL. Fresh build (same commands as 6a):
```
PATCH: TLS_PATCH=OK tls_rva=0x10580 callbacks_rva=0x17000 callbacks_va=0x37A887000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
BUILD_EXIT=0
```
`test_explorer_real.exe nodebug` (`HARNESS_EXIT=0`) now reports (blank lines
between CRLF log records collapsed):
```
MODE=nodebug
NODEBUG_WAIT_RESULT=0x0
EXIT_PROCESS code=1285 (0x00000505)
...
tls: FailObsoleteShellAPIs atom present
iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe59a11d40 writeback=ok
iat: SHCORE.dll#130 old=00007ffe73eca750 writeback=ok
iat: hooks installed
wrp81: attached
wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x80040154 ctx=real-CoCreateInstance
FINAL exit=0x00000505 exited=1 oep_reached=0
```
`test_explorer_real.exe baseline` (`HARNESS_EXIT=0`) now reaches the entry point:
```
OEP_BREAKPOINT set=00007ff65fcf0cf0
OUTPUT_DEBUG_STRING: tls: FailObsoleteShellAPIs atom present
OUTPUT_DEBUG_STRING: iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe59a11d40 writeback=ok
OUTPUT_DEBUG_STRING: iat: SHCORE.dll#130 old=00007ffe73eca750 writeback=ok
OUTPUT_DEBUG_STRING: iat: hooks installed
OUTPUT_DEBUG_STRING: wrp81: attached
OEP_REACHED at=00007ff65fcf0cf0
  MODULE=explorer.exe base=00007ff65fca0000 offset=0x50CF0
OUTPUT_DEBUG_STRING: pcshell\shell\appresolver\lib\appresolver.cpp(2364)\appresolver.dll!00007FFE2882826E: (caller: 00007FFE735C7D74) ReturnHr(1) tid(4638) 80004002 No such interface supported
OUTPUT_DEBUG_STRING: wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x80040154 ctx=real-CoCreateInstance
EXCEPTION first=1 code=0x00000505 address=00007ffe73215369 params=2
  MODULE=KERNELBASE.dll base=00007ffe731f0000 offset=0x25369
EXIT_PROCESS code=1285 (0x00000505)
FINAL exit=0x00000505 exited=1 oep_reached=1
```
Registry lookup shows the CLSID **is** registered: `Start menu cache`,
`InprocServer32 = C:\Windows\System32\appresolver.dll`, `ThreadingModel=Both`.
appresolver logs `80004002 No such interface supported` for the requested IID,
so the remaining issue is an 8.1↔Win10 COM interface mismatch, not a missing
DLL. Duplicate `tls:`/`iat:`/`attached` blocks in the on-disk log come from
explorer child processes appending to the same file.

### 9h. Updated disposition

- `0xC0000142` is fully explained and fixed: `SHUNIMPL.DLL`'s DllMain returns
  `FALSE` because the `FailObsoleteShellAPIs` atom is absent.
- The real 8.1 explorer now reaches OEP (`oep_reached=1`) and makes a real
  `CoCreateInstance` call captured by the wrapper.
- It still exits with `0x505` because of the COM interface mismatch above.
- **No 8.1 shell success is claimed.**

## 10. Start-menu cache IID-remap proxy (2026-11-22)

Design: `docs/DESIGN-com-iid-remap.md`. Plan:
`docs/superpowers/plans/2026-11-22-com-iid-remap.md`.

### 10a. Evidence for the versioned IID

- Failing call site in `explorer.exe`: `+0x582DF` (verified with a debugger
  breakpoint at post-call `+0x582FD`, `rax=0x80040154`). On success the code
  calls vtable slots 4 (`[vtab+0x20]`, one argument), 5 (`+0x28`) and 10
  (`+0x50`).
- `CoCreateInstance(CLSID_StartMenuCache, IID_IUnknown)` succeeds in Win10
  `appresolver.dll`; `QueryInterface({934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC})`
  returns `0x80004002`, while
  `QueryInterface({BA5A92AE-BFD7-4916-854F-6B3A402B84A8})` returns `S_OK` with
  the same pointer. The real object has 13 populated vtable slots.
- Conclusion: the 8.1 IID is an older version of the same interface; it is not
  a shifted vtable.

### 10b. Exact commands and observed output

Clean build and patch:

```
C:/Users/Ryzen/Desktop/w64devkit/bin/mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" clean
CLEAN_EXIT=0
C:/Users/Ryzen/Desktop/w64devkit/bin/mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" explorer_wrp.exe
BUILD_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x11860 callbacks_rva=0x19000 callbacks_va=0x37A889000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
wrp81.dll 186319
explorer_wrp.exe 2503168
pe_patch.exe 445222
SANDBOX_COPY=OK
```

Focused COM regression:

```
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.exe
GREEN_EXIT=0
PASS coinit
PASS load-dll
PASS install-symbol
PASS install-hooks
PASS factory-symbol
PASS intercept
PASS no-recursion
PASS qi-81
PASS qi-unknown
PASS qi-win10
PASS qi-bad
PASS vtable-13
PASS aggregate
PASS addref
PASS release-1
PASS release-0
PASS clsctx-all
RESULT failures=0
```

Existing regressions (exact commands and outputs):

```
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_real.exe
exit=0 lines=PASS guid | PASS com-abi
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_dllmain_real.exe
exit=0 lines=PASS selftest | PASS selftest-log | PASS install | PASS failure-log
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_wrp81_load.exe
exit=0 lines=PASS load | PASS exports | selftest=1 install=1 | CoCreateInstance hr=0x800401F0
```

Real target, `nodebug` mode:

```
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe nodebug
NODEBUG_EXIT=0
MODE=nodebug
EXIT_PROCESS code=1285 (0x00000505)
tls: FailObsoleteShellAPIs atom present
wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x00000000 ctx=proxy-start-menu-cache
wrp81: start-menu-cache slot=04 forwarded
FINAL exit=0x00000505 exited=1 oep_reached=0
```

Real target, `baseline` mode:

```
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe baseline
BASELINE_EXIT=0
  MODULE=explorer.exe base=00007ff7ff9a0000 offset=0x50CF0
OEP_REACHED at=00007ff7ff9f0cf0
OUTPUT_DEBUG_STRING: wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x00000000 ctx=proxy-start-menu-cache
OUTPUT_DEBUG_STRING: wrp81: start-menu-cache slot=04 forwarded
EXCEPTION first=1 code=0x00000505 address=00007ffe73215369 params=2
EXCEPTION first=0 code=0x00000505 address=00007ffe73215369 params=2
EXIT_PROCESS code=1285 (0x00000505)
FINAL exit=0x00000505 exited=1 oep_reached=1
```

Address resolution (exact command and output):

```
C:\Users\Ryzen\AppData\Local\Temp\opencode\resolve_addr.exe 7ffe73215369
address=0x7FFE73215369 module=C:\Windows\System32\KERNELBASE.dll offset=0x25369
```

### 10c. Disposition

The COM interface mismatch is fixed: the exact CLSID/IID pair now returns
`S_OK` through the local proxy, and explorer calls vtable slot 4 on it. No
further `CoCreateInstance` failure or appresolver `E_NOINTERFACE` line was
observed. The process still exits `0x505` via a `KERNELBASE.dll+0x25369`
exception, so this is now a non-COM shell initialization failure. **No Windows
8.1 shell success is claimed.**

### 10d. Post-review fix: thread-safe proxy refcount (2026-11-22)

A fresh independent review graded one Important finding: the proxy's
`refs_` was a non-atomic `ULONG` while the CLSID is registered
`ThreadingModel=Both`, so concurrent `AddRef`/`Release` could lose updates.
No Critical findings. Fixed with `std::atomic<ULONG>` and
`fetch_add(relaxed)` / `fetch_sub(acq_rel)` (`src/com_hooks.h`,
`src/com_hooks.cpp`).

RED (non-atomic), exact command and output:

```
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.exe
RED_EXIT=1
FAIL threaded-refcount observed=4210 expected=4098
FAIL addref hr=0x80004005
FAIL release-1 hr=0x80004005
FAIL release-0 hr=0x80004005
RESULT failures=4
```

GREEN (atomic), exact command and output:

```
C:\Users\Ryzen\Desktop\w64devkit\bin\mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" clean
C:\Users\Ryzen\Desktop\w64devkit\bin\mingw32-make.exe -C "C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION" explorer_wrp.exe
BUILD_EXIT=0
PATCH: ALL_OK
C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.exe
GREEN_EXIT=0
PASS threaded-refcount observed=4098 expected=4098
RESULT failures=0
```

Full suite after the fix: `test_com_real.exe`, `test_dllmain_real.exe`,
`test_wrp81_load.exe` all exit 0; `test_explorer_real.exe nodebug` and
`baseline` both exit 0 with `hr=0x00000000 ctx=proxy-start-menu-cache`,
`start-menu-cache slot=04 forwarded`, and final exit `0x00000505`.
Four Minor findings were deferred (see ledger entries 52-55). No Windows
8.1 shell success is claimed.

### 10e. Root cause of the remaining `0x505` exception (2026-11-22)

The harness `test_explorer_real.cpp` gained a `raise_trace` mode: it logs the
full `EXCEPTION_RECORD`, resolves the exception address and each parameter to
module+offset/nearest export, reads the faulting thread's `RSP`, scans the
stack window for call-return addresses, arms an INT3 on
`KERNELBASE!RaiseException`, and prints the incoming x64 arguments plus the
return address. Build and run (exact commands and observed output):

```
$t='C:\Users\Ryzen\AppData\Local\Temp\opencode'; $g='C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe'; & $g -std=c++20 -Wall -Wextra "$t\test_explorer_real.cpp" -o "$t\test_explorer_real.exe" > "$t\raise_build5.txt" 2>&1; 'BUILD_EXIT=' + $LASTEXITCODE
BUILD_EXIT=0
& "$t\test_explorer_real.exe" raise_trace > "$t\raise_trace5.txt" 2>&1; 'RAISE_EXIT=' + $LASTEXITCODE
RAISE_EXIT=0
```

Captured exception/call record (from `raise_trace5.txt`):

```
RAISE_CALL code=0x00000505 flags=0x00000001 nparams=2 args_ptr=0000000003a5ede0 ret=00007ffe732c4326 ret_desc=KERNELBASE.dll+0xD4326 [TlsGetValue+0x1D106]
  RAISE_ARG[0]=0x00007FF61F9E06D0 desc=explorer.exe+0x1606D0
  RAISE_ARG[1]=0x0000000000000003 desc=<unmapped:0x0000000000000003>
```

The `[TlsGetValue+0x1D106]` label is only the nearest named export below the
address; `.pdata` gives the real function boundary. Exact command and output:

```
$f='C:\Windows\System32\KERNELBASE.dll'; ... parse .pdata at file offset 0x2b5c00 ...
ENTRY start=0x0D42EE end=0x0D432D unwind=0x2973FC
ENTRIES=5486
```

`KERNELBASE.dll` disassembly around the return address; this is a deliberate
noncontinuable `RaiseException`, not an access violation or registry call:

```
C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe -d --start-address=0x1800d4304 --stop-address=0x1800d432d -M intel C:\Windows\System32\KERNELBASE.dll
1800d4304: ba 01 00 00 00        mov    edx,0x1
1800d4309: 48 89 7c 24 20        mov    QWORD PTR [rsp+0x20],rdi
1800d430e: 4c 8d 4c 24 20        lea    r9,[rsp+0x20]
1800d4313: 48 89 5c 24 28        mov    QWORD PTR [rsp+0x28],rbx
1800d4318: b9 05 05 00 00        mov    ecx,0x505
1800d431d: 44 8d 42 01           lea    r8d,[rdx+0x1]
1800d4321: e8 da 0f f5 ff        call   0x180025300
1800d4326: 33 c0                 xor    eax,eax
```

So the two exception parameters are the incoming `rdi` and `rbx`. Its caller
`KERNELBASE+0x70C50` is the delay-load failure callback: it lowercases the
module-name string, binary-searches a 1640-entry table at `KERNELBASE+0x133398`,
and raises `0x505` when the lookup returns null:

```
180070c50: 48 89 5c 24 08        mov    QWORD PTR [rsp+0x8],rbx
180070c5a: 48 8b da              mov    rbx,rdx
180070c5d: 48 8b f9              mov    rdi,rcx
180070c60: 48 8d 15 31 27 0c 00  lea    rdx,[rip+0xc2731]  # 0x180133398
180070c67: e8 e0 00 00 00        call   0x180070d4c
180070c6c: 48 85 c0              test   rax,rax
180070c6f: 0f 84 8f 36 06 00     je     0x1800d4304
180070c75: 48 81 fb 00 00 01 00  cmp    rbx,0x10000
180070c7c: 0f 82 6c 36 06 00     jb     0x1800d42ee
```

`KERNELBASE+0x79930` passes this callback address to
`LdrResolveDelayLoadedAPI`:

```
18007993a: 4c 8d 0d 0f 73 ff ff  lea    r9,[rip+0xffffffffffff730f]  # 0x180070c50
18007995b: 48 ff 15 26 b2 16 00  call   QWORD PTR [rip+0x16b226]  # 0x1801e4b88  (LdrResolveDelayLoadedAPI)
```

The string in `RAISE_ARG[0]` is read from the debuggee at
`explorer.exe+0x1606D0`:

```
SETTINGSYNCPOLICY.dll
```

It is the `rvaDLLName` of explorer's delay-load import descriptor at RVA
`0x16044C` (file offset `0x15F84C`):

```
grAttrs=1
rvaDLLName=0x1606D0   -> "SETTINGSYNCPOLICY.dll"
rvaHmod=0x172580
rvaIAT=0x190190
rvaINT=0x1609C0
```

The first INT entry at RVA `0x1609C0` is `0x8000000000000003`, i.e.
`IMAGE_ORDINAL_FLAG64 | 3`: the import is **ordinal 3**, which matches
`RAISE_ARG[1]=3`. The exact explorer call site that triggers the delay-load
resolution is:

```
C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe -d --start-address=0x14007d70f --stop-address=0x14007d717 -M intel <sandbox>\explorer.exe
14007d70f: 8b cf                 mov    ecx,edi
14007d711: ff 15 79 2a 11 00     call   QWORD PTR [rip+0x112a79]  # 0x140190190
```

Host environment check (exact command and output):

```
$os=Get-CimInstance Win32_OperatingSystem; ...; 'SETTINGSYNCPOLICY_EXISTS=' + (Test-Path 'C:\Windows\System32\SETTINGSYNCPOLICY.dll'); Get-ChildItem 'C:\Windows\System32' -Filter 'SettingSync*' | Select-Object -ExpandProperty Name
OS=Microsoft Windows 10 Pro VERSION=10.0.19045 BUILD=19045
KERNELBASE_FILE_VERSION=10.0.19041.7725 (WinBuild.160101.0800)
SETTINGSYNCPOLICY_EXISTS=False
SettingSync.dll
SettingSyncCore.dll
SettingSyncDownloadHelper.dll
SettingSyncHost.exe
```

**Root cause:** the Windows 8.1 `explorer.exe` has a delay-load import for
`SETTINGSYNCPOLICY.dll` ordinal 3. On this Windows 10 19045 host that DLL does
not exist; `LdrResolveDelayLoadedAPI` cannot resolve the delay-load import and
KERNELBASE's failure callback deliberately raises noncontinuable exception
`0x505` with `(DLL-name pointer, 3)`, which the debugger reports as
`EXIT_PROCESS code=1285 (0x00000505)`. This is an OS-version DLL-availability
mismatch, not a COM/IID failure and not a registry call. Per the user's
instruction, no next shim is designed here; a compatibility decision is
required first. **No Windows 8.1 shell success is claimed.**

### 10f. Ordinal-3 semantics investigation (user-directed, 2026-11-22)

Only public sources and the already-allowed sandbox image were used. A whole-disk
search was run to see whether a legitimate copy of the DLL exists on this
machine (exact command and observed output):

```
$found=@(); Get-ChildItem -Path 'C:\' -Filter 'SettingSyncPolicy*' -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object { $found += $_.FullName }; 'COUNT=' + $found.Count; $found | Select-Object -First 20
COUNT=8
C:\Users\Ryzen\.gemini\antigravity\brain\4c87b9a5-58ca-47e9-938e-2498e346871f\scratch\settingsyncpolicy.c
C:\Users\Ryzen\.gemini\antigravity\brain\4c87b9a5-58ca-47e9-938e-2498e346871f\scratch\settingsyncpolicy.def
C:\Users\Ryzen\Desktop\WIN81SHELL\settingsyncpolicy.def
C:\Users\Ryzen\Desktop\WIN81SHELL\settingsyncpolicy.dll
C:\Users\Ryzen\Desktop\WIN81SHELL\settingsyncpolicy_loader.c
C:\Users\Ryzen\Desktop\WIN81SHELL\settingsyncpolicy_loader.def
C:\Users\Ryzen\Desktop\WIN81SHELL\settingsyncpolicy_new.dll
C:\Users\Ryzen\Desktop\WIN81SHELL\settingsyncpolicy_orig.dll
```

Ruling: four hits are inside the explicitly forbidden
`C:\Users\Ryzen\Desktop\WIN81SHELL` tree, and the two `.gemini` scratch files are
derivatives of the same work. Per AGENTS.md none of these were opened, read,
copied, or adapted. No shim is based on them.

Public evidence:

1. `webfetch https://windows10dll.nirsoft.net/settingsyncpolicy_dll.html`
   observed a Windows 10 `SettingSyncPolicy.dll` report (file version
   `10.0.10130.0`, 18 named exports) whose export list includes
   `SettingSync_IsAllowedByGroupPolicy`.
2. Search query `"SettingSync_IsAllowedByGroupPolicy" "explorer.exe" IAT`
   observed the public scan snippet:
   `SettingSync_IsAllowedByGroupPolicy : C:\WINDOWS\SYSTEM32\SETTINGSYNCPOLICY.dll @ 0x7ffc112c2e44 [iAT:Addr] (explorer.exe ...)`.
3. The allowed sandbox image has exactly one delay-load import from
   `SETTINGSYNCPOLICY.dll`: the INT at RVA `0x1609C0` contains one entry,
   `0x8000000000000003` (ordinal 3), followed by an all-zero terminator.

Inference (not proven from an allowed genuine Win8.1 DLL/PDB): ordinal 3 is
**strongly indicated** to be `SettingSync_IsAllowedByGroupPolicy`. The ordinal
cannot be mapped with certainty from allowed artifacts alone.

Call-site signature inference from the patched explorer (`objdump -d -M intel`):

```
1400569b1: 33 c9                 xor    ecx,ecx
1400569b3: ff 15 d7 97 13 00     call   QWORD PTR [rip+0x1397d7]  # 0x140190190
1400569b9: 85 c0                 test   eax,eax
1400569bb: 0f 84 4e 6d 02 00     je     0x14007d70f
14007d70f: 8b cf                 mov    ecx,edi
14007d711: ff 15 79 2a 11 00     call   QWORD PTR [rip+0x112a79]  # 0x140190190
14007d717: 85 c0                 test   eax,eax
```

This is a 32-bit-in/32-bit-out function: `DWORD/BOOL f(DWORD policyId)` in the
x64 Windows ABI (ECX argument, EAX return), called with policy id `0` and with
another id in `EDI`; both zero and nonzero returns are handled by the caller.

No shim was designed. A decision is still needed: implement a stub/forwarder on
this inferred signature, or obtain a legitimate Windows 8.1 export list/DLL
before implementation. **No Windows 8.1 shell success is claimed.**

### 10g. SETTINGSYNCPOLICY.dll ordinal-3 shim (2026-11-22)

The user approved an inferred stub. Design/spec and plan:
`docs/superpowers/specs/2026-11-22-settingsyncpolicy-ordinal3-design.md` and
`docs/superpowers/plans/2026-11-22-settingsyncpolicy-ordinal3.md`. The shim is
`src/settingsyncpolicy.cpp` plus `settingsyncpolicy.def`, exporting only ordinal
3 (`@3 NONAME`). It ignores the policy id, emits one `OutputDebugStringA` line,
and returns `1` — chosen because a nonzero ordinal-3 result reaches explorer's
success path, while a zero result forces the fallback value `2` and `false`.

RED test (exact command and observed output):

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools\test_settingsync_policy.exe tools\test_settingsync_policy.cpp; 'TEST_BUILD_EXIT=' + $LASTEXITCODE; & '.\tools\test_settingsync_policy.exe' 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\settingsyncpolicy.dll'; 'RED_EXIT=' + $LASTEXITCODE
TEST_BUILD_EXIT=0
LOAD_FAILED=126
SETTINGS_SYNC_TEST_EXIT=1
RED_EXIT=1
```

Build and export-table check (exact commands and observed output):

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o settingsyncpolicy.dll src\settingsyncpolicy.cpp settingsyncpolicy.def; 'DLL_BUILD_EXIT=' + $LASTEXITCODE
DLL_BUILD_EXIT=0
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p settingsyncpolicy.dll
The Export Tables (interpreted .edata section contents)
Name                    000000000000802c SETTINGSYNCPOLICY.dll
Ordinal Base            3
Export Address Table    00000001
[Name Pointer/Ordinal] Table    00000000
[   0] +base[   3] 00001330 Export RVA
[Ordinal/Name Pointer] Table -- Ordinal Base 3
```

GREEN test and suite (exact commands and observed output):

```
& '.\tools\test_settingsync_policy.exe' '.\settingsyncpolicy.dll'; 'GREEN_EXIT=' + $LASTEXITCODE
RESULT policy0=1 policy1=1
SETTINGS_SYNC_TEST_EXIT=0
GREEN_EXIT=0
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all; 'MAKE_ALL_EXIT=' + $LASTEXITCODE
make: Nothing to be done for 'all'.
MAKE_ALL_EXIT=0
```

The four existing regressions (`test_com_iid_remap.exe`, `test_com_real.exe`,
`test_dllmain_real.exe`, `test_wrp81_load.exe`) all exited `0` with
`RESULT failures=0` and their usual PASS lines.

Real target, `baseline` mode (exact command and key observed output):

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' baseline > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\settingsync_baseline.txt' 2>&1; 'BASELINE_EXIT=' + $LASTEXITCODE
BASELINE_EXIT=0
OEP_REACHED at=00007ff61f8d0cf0
OUTPUT_DEBUG_STRING: wrp81: SETTINGSYNCPOLICY.dll ordinal 3 stub
OUTPUT_DEBUG_STRING: wrp81: SETTINGSYNCPOLICY.dll ordinal 3 stub
OUTPUT_DEBUG_STRING: wrp81: SETTINGSYNCPOLICY.dll ordinal 3 stub
EXCEPTION first=1 code=0x00000505 address=00007ffe73215369 params=2
EXIT_PROCESS code=1285 (0x00000505)
FINAL exit=0x00000505 exited=1 oep_reached=1
```

Real target, `raise_trace` mode (exact command and key observed output):

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' raise_trace > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\settingsync_raise.txt' 2>&1; 'RAISE_EXIT=' + $LASTEXITCODE
RAISE_EXIT=0
RAISE_CALL code=0x00000505 flags=0x00000001 nparams=2 args_ptr=000000000097ede0 ret=00007ffe732c4326 ret_desc=KERNELBASE.dll+0xD4326 [TlsGetValue+0x1D106]
  RAISE_ARG[0]=0x00007FF61F9E0620 desc=explorer.exe+0x160620
  RAISE_ARG[1]=0x00007FF61F9E0B9E desc=explorer.exe+0x160B9E
RAISE first=1 code=0x00000505 flags=0x00000001 address=00007ffe73215369 params=2 desc=KERNELBASE.dll+0x25369 [RaiseException+0x69]
EXIT_PROCESS code=1285 (0x00000505)
FINAL exit=0x00000505 exited=1 oep_reached=1
```

**Correction (2026-11-22, ledger entries 88-92):** the first reading of these
parameters used `file offset = RVA - 0x1000`, which is wrong for this image.
The `.rdata` section has VA `0x1000` and raw pointer `0x400`, so the correct
mapping is `file offset = RVA - 0xC00`. With the correct mapping:

- RVA `0x160620` → file offset `0x15FA20` → ASCII `Bcp47Langs.dll`
- RVA `0x160B9E` → file offset `0x15FF9E` → ASCII `SqmLanguageProfileData`

The string `api-ms-win-service-winsvc-l1-2-0.dll` is really at RVA `0x1607A0`
(offset `0x15FBA0`); it is a separate delay-load descriptor and is **not** an
argument of this exception. See section 10h.

**Outcome:** the original `SETTINGSYNCPOLICY.dll` ordinal-3 `0x505` is gone —
the stub was resolved and called three times. A **different** `0x505` now
terminates the target, carrying the DLL name `Bcp47Langs.dll` and the function
name `SqmLanguageProfileData`. Per the approved plan the return value stays `1`
and no second shim is added. **No Windows 8.1 shell success is claimed.**

### 10h. Correction: the next blocker is Bcp47Langs.dll!SqmLanguageProfileData

Section-header and byte-read verification (exact command and observed output):

```
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); ... read explorer.exe section headers and strings ...
SECTION_RDATA=VA=0x1000 VS=0x16E314 RAWPTR=0x400
RVA=0x160620 FILE=0x15FA20 STR=Bcp47Langs.dll
RVA=0x160B9E FILE=0x15FF9E STR=SqmLanguageProfileData
RVA=0x1607A0 FILE=0x15FBA0 STR=api-ms-win-service-winsvc-l1-2-0.dll
```

Corrected full delay-import dump confirms `DESC[5] name=Bcp47Langs.dll
IAT=0x190080 INT=0x1608B0` with exactly three entries:
`SqmLanguageProfileData`, `Bcp47GetNlsForm`, `GetUserLanguagesForUser`.
`DESC[19] name=api-ms-win-service-winsvc-l1-2-0.dll IAT=0x190228 INT=0x160A58`
has exactly one entry, `QueryServiceStatus`.

The requested API-set shim was rejected after a direct loader probe. Exact
command and observed output (probe source
`%TEMP%\opencode\probe_load_export.cpp`, built with the locked w64devkit g++):

```
& '...\g++.exe' -std=c++20 -O2 -Wall -Wextra -o '...\probe_load_export.exe' '...\probe_load_export.cpp'; 'PROBE_BUILD_EXIT=' + $LASTEXITCODE
PROBE_BUILD_EXIT=0
& $p 'api-ms-win-service-winsvc-l1-2-0.dll' 'QueryServiceStatus'
LOAD=00007ffe74c20000 LAST_ERROR=0
PROC=00007ffe74c27d80 LAST_ERROR=0
APISET_PROBE_EXIT=0
& $p 'Bcp47Langs.dll' 'SqmLanguageProfileData'
LOAD=00007ffe54320000 LAST_ERROR=2
PROC=0000000000000000 LAST_ERROR=127
SYS_BCP47_PROBE_EXIT=0
& $p 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\Bcp47Langs.dll' 'SqmLanguageProfileData'
LOAD=00007ffe590f0000 LAST_ERROR=2
PROC=00007ffe591009e0 LAST_ERROR=2
SANDBOX_BCP47_PROBE_EXIT=0
```

`api-ms-win-service-winsvc-l1-2-0.dll` therefore already resolves on this
Windows 10 host through the loader's API-set schema (`LoadLibrary` and
`GetProcAddress` both succeed). Adding a local DLL with that name would shadow
a working system contract with a one-export stub, which AGENTS.md forbids; no
such shim was built.

The real failure is a module-name collision: `settingsync_baseline.txt` line
108 loads `C:\Windows\System32\Bcp47Langs.dll` at startup (base
`00007ffe54320000`), immediately after `OEP_REACHED` at line 105. That Win10
DLL exports `Bcp47GetNlsForm` and `GetUserLanguagesForUser` but **not**
`SqmLanguageProfileData` (`ERROR_PROC_NOT_FOUND`, 127), so explorer's later
delay-load resolves the already-loaded module by name and raises `0x505`.
The sandbox's pre-existing Win8.1 `Bcp47Langs.dll` (file version
`6.3.9600.17415`) does export `SqmLanguageProfileData`, but is not selected
because the System32 module is already loaded under the same base name. It is
not a KnownDLL, so the collision is load-order, not a KnownDLL override.

Mounted ISO check (exact command and observed output):

```
foreach($c in 65..90){ ... sources\install.wim / sources\install.esd ... }
ISO_FOUND=E:\sources\install.wim SIZE=3688781133
ISO_SCAN_DONE
```

The ISO is available read-only as reference, but no Win8.1 system DLL was
copied or used; the sandbox's Win8.1 `Bcp47Langs.dll` predates this work and
was only inspected read-only. **No Windows 8.1 shell success is claimed.**

### 10i. Bcp47Langs.dll!SqmLanguageProfileData IAT-slot shim

Root cause recap: the Win10 `C:\Windows\System32\Bcp47Langs.dll` is loaded before
explorer's delay-load runs. It exports `Bcp47GetNlsForm` and
`GetUserLanguagesForUser`, but not `SqmLanguageProfileData`, so the later
delay-load raises `0x00000505`. A same-named local DLL cannot win that lookup,
so the fix redirects explorer's delay-import IAT slot instead.

Semantics were established before implementation. The genuine Win8.1 export
(sandbox file version `6.3.9600.17415`) was inspected read-only; its body takes
no arguments and returns the saved 32-bit `EAX` status. Direct probe source
`%TEMP%\opencode\probe_sqm_return.cpp`, exact command and observed output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -Wall -Wextra -o "$t\probe_sqm_return.exe" "$t\probe_sqm_return.cpp"; 'PROBE_BUILD_EXIT=' + $LASTEXITCODE; & "$t\probe_sqm_return.exe" "$t\wrp81_sandbox\Bcp47Langs.dll"; 'SQM_PROBE_EXIT=' + $LASTEXITCODE
PROBE_BUILD_EXIT=0
LOAD=00007ffe59090000 LAST_ERROR=2
PROC=00007ffe590a09e0 LAST_ERROR=2
SQM_RESULT=0 (0x00000000) LAST_ERROR=2
SQM_PROBE_EXIT=0
```

Explorer call site in the sandbox image (`objdump -d`):

```
   14003d9ac: ff 15 ce 26 15 00    call   *0x1526ce(%rip)        # 0x140190080
```

Delay descriptor `DESC[5]` maps `Bcp47Langs.dll` to IAT `0x190080`, whose first
entry is `SqmLanguageProfileData`. The unit test
`tools/test_delay_import_patch.cpp` maps a PE by RVA and checks that exactly
that slot changes while `0x190088` and `0x190090` do not.

TDD RED. The test and Makefile target were written before the production
function existed. Exact command and observed output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools\test_delay_import_patch.exe tools\test_delay_import_patch.cpp; 'TEST_BUILD_EXIT=' + $LASTEXITCODE; & '.\tools\test_delay_import_patch.exe' '.\explorer.exe'; 'RED_EXIT=' + $LASTEXITCODE
TEST_BUILD_EXIT=0
PATCH_EXPORT_MISSING=127
DELAY_PATCH_EXIT=1
RED_EXIT=1
```

Implementation: `src/dllmain.cpp` gained a generic
`Wrp81PatchDelayImportSlot(HMODULE, const char*, const char*, void*, void**)`
that walks `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`, matches the named DLL and
function, swaps the slot under `VirtualProtect`, and reads it back. The local
`Wrp81SqmLanguageProfileDataStub()` returns `0`, matching the probed genuine
export. `InstallWrp81Hooks()` calls the patcher for
`Bcp47Langs.dll!SqmLanguageProfileData`; `wrp81.def` exports both new symbols.
No local `Bcp47Langs.dll` was created. `Bcp47GetNlsForm` and
`GetUserLanguagesForUser` continue to resolve from the already-loaded Win10
System32 module, so no forwarding shim is needed.

TDD GREEN. Exact command and observed output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools\test_delay_import_patch.exe tools\test_delay_import_patch.cpp; 'TEST_BUILD_EXIT=' + $LASTEXITCODE; & '.\tools\test_delay_import_patch.exe' '.\explorer.exe'; 'PATCH_TEST_EXIT=' + $LASTEXITCODE
TEST_BUILD_EXIT=0
PATCH_RESULT=1 BEFORE=000000014003d640 PREVIOUS=000000014003d640 AFTER=00007ff731fd1490
NEIGHBORS_UNCHANGED=1
DELAY_PATCH_EXIT=0
PATCH_TEST_EXIT=0
```

Build-artifact detour (root cause before further changes): copying the freshly
compiled `wrp81.dll` directly into the sandbox skipped `pe_patch.exe`'s TLS
callback-pointer rewrite. The real target then failed before OEP because the
`FailObsoleteShellAPIs` atom was never created:

```
Copy-Item '.\wrp81.dll' 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\wrp81.dll' -Force; ... & "$t\test_explorer_real.exe" baseline > "$t\bcp47_baseline.txt" 2>&1; 'BASELINE_EXIT=' + $LASTEXITCODE; ...
BASELINE_EXIT=0
EXIT_PROCESS code=3221225794 (0xC0000142)
FINAL exit=0xC0000142 exited=1 oep_reached=0
```

The sandbox log showed only `OUTPUT_DEBUG_STRING: wrp81: attached`, with no
`tls: FailObsoleteShellAPIs atom present` line. Fresh `make patch` restored the
TLS pointer before the DLL was copied again. Exact command and observed output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' patch; 'PATCH_EXIT=' + $LASTEXITCODE
.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
PATCH: TLS_PATCH=OK tls_rva=0x11940 callbacks_rva=0x19000 callbacks_va=0x37A889000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PATCH_EXIT=0
```

Final real-target baseline. Exact command and observed output (filtered to the
decisive lines; the full capture is `%TEMP%\opencode\bcp47_baseline2.txt`):

```
$t='C:\Users\Ryzen\AppData\Local\Temp\opencode'; Copy-Item '.\wrp81.dll' "$t\wrp81_sandbox\wrp81.dll" -Force; Copy-Item '.\explorer_wrp.exe' "$t\wrp81_sandbox\explorer.exe" -Force; Remove-Item "$t\wrp81_sandbox\wrp81.log" -ErrorAction SilentlyContinue; & "$t\test_explorer_real.exe" baseline > "$t\bcp47_baseline2.txt" 2>&1; 'BASELINE_EXIT=' + $LASTEXITCODE
PATCH_EXIT=0
COPY_EXIT=0
BASELINE_EXIT=0
OUTPUT_DEBUG_STRING: tls: FailObsoleteShellAPIs atom present
OUTPUT_DEBUG_STRING: delay-iat: Bcp47Langs.dll!SqmLanguageProfileData old=00007ff735c6d640 new=00007ffe5d5b1330 writeback=ok
OUTPUT_DEBUG_STRING: iat: hooks installed
OEP_REACHED at=00007ff735c80cf0
OUTPUT_DEBUG_STRING: wrp81: SETTINGSYNCPOLICY.dll ordinal 3 stub
OUTPUT_DEBUG_STRING: wrp81: Bcp47Langs.dll!SqmLanguageProfileData stub
OUTPUT_DEBUG_STRING: clientcore\windows\dwm\dwmapi\attribute.cpp(185)\dwmapi.dll!00007FFE70002BA7: (caller: 00007FF735C6C2CE) ReturnHr(1) tid(4b08) 80070057 The parameter is incorrect.
EXIT_PROCESS code=1 (0x00000001)
FINAL exit=0x00000001 exited=1 oep_reached=1
```

`raise_trace` likewise reached OEP and called the stub with no `0x505`. Exact
command and observed counts:

```
& "$t\test_explorer_real.exe" raise_trace > "$t\bcp47_raise.txt" 2>&1; 'RAISE_EXIT=' + $LASTEXITCODE; ...
RAISE_EXIT=0
BASELINE_505_COUNT=0
RAISE_505_COUNT=0
RAISE_SQM_COUNT=1
```

Full suite after the change. Exact command and observed output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all; 'MAKE_ALL_EXIT=' + $LASTEXITCODE; & 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_com_iid_remap.exe'; ... & '.\tools\test_settingsync_policy.exe' '.\settingsyncpolicy.dll'; ... & '.\tools\test_delay_import_patch.exe' '.\explorer.exe'; ...
MAKE_ALL_EXIT=0
RESULT failures=0
COM_IID_EXIT=0
PASS guid
PASS com-abi
COM_REAL_EXIT=0
PASS selftest
PASS selftest-log
PASS install
PASS failure-log
DLLMAIN_EXIT=0
PASS load
PASS exports
selftest=1 install=1
CoCreateInstance hr=0x800401F0
LOAD_EXIT=0
RESULT policy0=1 policy1=1
SETTINGS_SYNC_TEST_EXIT=0
SETTINGSYNC_EXIT=0
PATCH_RESULT=1 BEFORE=000000014003d640 PREVIOUS=000000014003d640 AFTER=00007ff731fd1490
NEIGHBORS_UNCHANGED=1
DELAY_PATCH_EXIT=0
```

Outcome: the `Bcp47Langs.dll!SqmLanguageProfileData` `0x505` blocker is removed;
the stub is observed in both `baseline` and `raise_trace`, and neither capture
contains `0x00000505`. The real target now exits `0x00000001` after a dwmapi
`80070057 The parameter is incorrect` debug message, which is a new remaining
failure and was not changed by this work. The host is Windows 10; **no Windows
8.1 shell success is claimed.**

Post-review refinement (fresh read-only reviewer: 0 Critical, 0 Important, 4
Minor). The two test-accuracy minors were fixed: the test now resolves and
calls the real `Wrp81SqmLanguageProfileDataStub` export, and derives the delay
slot from the mapped PE instead of hard-coded RVAs. The assumption that the
target uses MSVC RVA-based delay descriptors is now documented in
`src/dllmain.cpp`. The remaining minors (full malformed-PE bounds validation,
ignored `VirtualProtect` restore failure) are deferred: neither can occur for
this well-formed target and both are outside the selected shim's scope.
Fresh rebuild/repatch/retest exact command and observed output:

```
& '...\make.exe' all; 'MAKE_ALL_EXIT=' + $LASTEXITCODE; & '...\g++.exe' ... -o tools\test_delay_import_patch.exe tools\test_delay_import_patch.cpp; ... & '.\tools\test_delay_import_patch.exe' '.\explorer.exe'; ... & '...\make.exe' patch; ... $t='...\opencode'; Copy-Item ...; & "$t\test_explorer_real.exe" baseline > "$t\bcp47_final_baseline.txt" 2>&1; ... & "$t\test_explorer_real.exe" raise_trace > "$t\bcp47_final_raise.txt" 2>&1; ...
MAKE_ALL_EXIT=0
TEST_BUILD_EXIT=0
STUB_EXPORT=00007ffe68b01330 STUB_RESULT=0
PATCH_RESULT=1 BEFORE=000000014003d640 PREVIOUS=000000014003d640 AFTER=00007ffe68b01330
NEIGHBORS_UNCHANGED=1
DELAY_PATCH_EXIT=0
PATCH_TEST_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x11940 callbacks_rva=0x19000 callbacks_va=0x37A889000
PATCH: ALL_OK
PATCH_EXIT=0
COPY_EXIT=0
BASELINE_EXIT=0
OUTPUT_DEBUG_STRING: delay-iat: Bcp47Langs.dll!SqmLanguageProfileData old=00007ff7995ed640 new=00007ffe68b01330 writeback=ok
OEP_REACHED at=00007ff799600cf0
OUTPUT_DEBUG_STRING: wrp81: Bcp47Langs.dll!SqmLanguageProfileData stub
EXIT_PROCESS code=1 (0x00000001)
FINAL exit=0x00000001 exited=1 oep_reached=1
RAISE_EXIT=0
FINAL_505_COUNT=0
```

The full suite was re-run after the test refinement and remained green:
`MAKE_ALL_EXIT=0`, `PATCH_TEST_EXIT=0`, `COM_IID_EXIT=0`,
`COM_REAL_EXIT=0`, `DLLMAIN_EXIT=0`, `LOAD_EXIT=0`, `SETTINGSYNC_EXIT=0`.

## 10j. DWM `0x80070057` ruled out as the fatal cause; exit `0x1` traced (diagnostic only, no production change)

Skill loaded before any action: `systematic-debugging` (root cause before fix).
All instrumentation below was added only to the temporary harness
`%TEMP%\opencode\test_explorer_real.cpp`; no project source, DLL, `.def`, or
`Makefile` was changed in this section.

### 10j.1 The failing DWM call is `DwmSetWindowAttribute(hwnd, 8, &1, 4)`

Exact command (IAT slot map, read-only):

```
& powershell -NoProfile -ExecutionPolicy Bypass -File 'C:\Users\Ryzen\AppData\Local\Temp\opencode\map_iat.ps1' | Select-String -Pattern '0x190108|0x188C28|0x187330|WSTR'
```

Exact observed output (relevant lines):

```
SLOT 0x187330 => msvcrt.dll!NAME=ExitProcess
SLOT 0x188C28 => GDI32.dll!NAME=DwmSetWindowAttribute
SLOT 0x188C28 => SHCORE.dll!NAME=DwmSetWindowAttribute
SLOT 0x188C28 => SHLWAPI.dll!NAME=DwmSetWindowAttribute
SLOT 0x188C28 => SHELL32.dll!NAME=DwmSetWindowAttribute
SLOT 0x188C28 => UxTheme.dll!NAME=DwmSetWindowAttribute
SLOT 0x188C28 => dwmapi.dll!NAME=DwmSetWindowAttribute
WSTR at 0xB8648 = d
WSTR bytes = 64 00 75 00 69 00 37 00 30 00 00 00 ...
```

The wide string is `dui70`. Exact disassembly command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d --start-address=0x14003c2b0 --stop-address=0x14003c2e0 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\explorer.exe'
```

Exact observed output:

```
   14003c2c8:	ff 15 5a c9 14 00    	call   *0x14c95a(%rip)        # 0x140188c28
```

The runtime failure is only an `OutputDebugStringA` message, observed verbatim:

```
OUTPUT_DEBUG_STRING: clientcore\windows\dwm\dwmapi\attribute.cpp(185)\dwmapi.dll!00007FFE70002BA7: (caller: 00007FF7074CC2CE) ReturnHr(1) tid(3b14) 80070057 The parameter is incorrect.
```

Ruling: Windows 10 `dwmapi.dll` rejects attribute `8` with `E_INVALIDARG`, but no
fatal branch consumes that HRESULT. **No dwmapi IAT shim was built**, because the
evidence does not support causality. A shim returning `S_OK` there would be a
symptom fix, not a root-cause fix.

### 10j.2 The fatal exit is explorer's own `ExitProcess(1)` path

Exact command:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' exit_trace > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\dwmapi_exit_trace3.txt' 2>&1
```

Exact observed output (filtered):

```
MODE=exit_trace
OEP_REACHED at=00007ff7074e0cf0
EXIT_BP armed=00007ffe755eeee0 ntdll=00007ffe75590000 rva=0x5EEE0 desc=ntdll.dll+0x5EEE0 [RtlExitUserProcess+0x0]
OUTPUT_DEBUG_STRING: clientcore\windows\dwm\dwmapi\attribute.cpp(185)\dwmapi.dll!00007FFE70002BA7: (caller: 00007FF7074CC2CE) ReturnHr(1) tid(1724) 80070057 The parameter is incorrect.
EXITPROCESS_HIT requested=0x1 ret=00007ffe739de6ab ret_desc=KERNEL32.DLL+0x1E6AB [FatalExit+0xB]
RAISE_STACK[00] rsp+0x000 = 0x00007FFE739DE6AB KERNEL32.DLL ret=1 desc=KERNEL32.DLL+0x1E6AB [FatalExit+0xB]
RAISE_STACK[04] rsp+0x020 = 0x00007FF707601100 explorer.exe ret=0 desc=explorer.exe+0x171100
RAISE_STACK[06] rsp+0x030 = 0x00007FF70753842C explorer.exe ret=1 desc=explorer.exe+0xA842C
EXIT_PROCESS code=1 (0x00000001)
FINAL exit=0x00000001 exited=1 oep_reached=1
```

Breakpoints at explorer RVA `0x5E632` and `0xA8426`, armed at
`CREATE_PROCESS_DEBUG_EVENT` (before OEP), produced exact output:

```
FATAL_BP armed cmp(pre-OEP)=00007ff7074ee632
FATAL_BP armed call(pre-OEP)=00007ff707538426
FATAL_HIT site=0x5e632 rcx=0x1120000 rdx=0x1120000 r8=0xFFFFFFFF r9=0x1 r12=0x1 r15=0x0 global=0x1 ret=0000000000080000 ret_desc=<unmapped:0x0000000000080000>
FATAL_HIT site=0xa8426 rcx=0x1 rdx=0x0 r8=0x73BBC0 r9=0xFF r12=0x1 r15=0x0 global=0x1 ret=00007ffe31520000 ret_desc=dui70.dll+0x0
```

Exact disassembly command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d --start-address=0x14005e62b --stop-address=0x14005e640 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\explorer.exe'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d --start-address=0x1400a840b --stop-address=0x1400a842c 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\explorer.exe'
```

Exact observed output:

```
   14005e62b:	48 89 3d ce 2a 11 00 	mov    %rdi,0x112ace(%rip)        # 0x140171100
   14005e632:	44 39 3d 03 2a 11 00 	cmp    %r15d,0x112a03(%rip)        # 0x14017103c
   14005e639:	0f 85 cc 9d 04 00    	jne    0x1400a840b
...
   1400a840b:	48 8d 0d 36 02 01 00 	lea    0x10236(%rip),%rcx        # 0x1400b8648
   1400a8412:	ff 15 d8 f1 0d 00    	call   *0xdf1d8(%rip)        # 0x1401875f0
   1400a8418:	48 85 c0             	test   %rax,%rax
   1400a841b:	74 06                	je     0x1400a8423
   1400a841d:	ff 15 e5 7c 0e 00    	call   *0xe7ce5(%rip)        # 0x140190108
   1400a8423:	41 8b cc             	mov    %r12d,%ecx
   1400a8426:	ff 15 04 ef 0d 00    	call   *0xdef04(%rip)        # 0x140187330
```

`0x1401875F0` is `GetModuleHandleW`, `0x140190108` is a delay-import slot, and
`0x140187330` is `ExitProcess`. The wide string at `0x1400B8648` is `dui70`.

### 10j.3 Why the flag is set, and why clearing it alone is not enough

Exact command and observed output for the only static writer:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\explorer.exe' | Select-String -Pattern '17103c'
   14005a93f:	44 89 05 f6 66 11 00 	mov    %r8d,0x1166f6(%rip)        # 0x14017103c
   14005e632:	44 39 3d 03 2a 11 00 	cmp    %r15d,0x112a03(%rip)        # 0x14017103c
```

That writer is a COM vtable method (slot at RVA `0x6F838`, in the table whose
base is `0x6F104`); it never executed in the captured run, so it cannot be the
source of the runtime value. A hardware write-watchpoint armed at
`CREATE_PROCESS_DEBUG_EVENT` never fired, and the initial value read at that
event was already `0x1`:

```
GLOBAL_INITIAL at=00007ff70760103c value=0x1
HW_WRITE armed addr=00007ff70760103c dr7=0xD0001
```

Correction: an earlier read of `0x00000000` used file offset `0x16F83C`;
the correct mapping is `.data` VA `0x171000` / RAW `0x16E800`, so RVA
`0x17103C` is file offset **`0x16E83C`**, whose byte is `01`. Exact observed:

```
BEFORE=0x01
AFTER=0x00
NODEBUG_EXIT=0
FINAL exit=0x00000001 exited=1 oep_reached=0
```

That diagnostic patched a temporary copy of the sandbox image, ran `nodebug`,
and restored the original byte (`RESTORED=0x01`). With the flag zero, the
`0xA8426` exit is gone, but the target still exits `1`. Exact command and
observed output for the new path:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' fatal_trace > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\flagzero_fatal_trace4.txt' 2>&1
MODE=fatal_trace
OEP_REACHED at=00007ff6350e0cf0
EXITCALL_BP armed msvcrt+0x3A14F=00007ffe748aa14f
EXITCALL_BP armed msvcrt.dll+3A0D0=00007ffe748aa0d0
EXITCALL_BP armed KERNEL32.dll+1E6A0=00007ffe739de6a0
FATAL_HIT site=0x5e632 rcx=0x5D0000 rdx=0x5D0000 r8=0xFFFFFFFF r9=0x1 r12=0x1 r15=0x0 global=0x0 ret=0000000000080000 ret_desc=<unmapped:0x0000000000080000>
EXITCALL_HIT site=msvcrt!_exit+0x85 code=0x1 arg=0x0 ret=00007ff635203990 ret_desc=explorer.exe+0x173990
EXITCALL_HIT site=KERNEL32!FatalExit code=0x1 arg=0x0 ret=00007ffe748aa155 ret_desc=msvcrt.dll+0x3A155 [_exit+0x85]
EXIT_PROCESS code=1 (0x00000001)
FINAL exit=0x00000001 exited=1 oep_reached=1
```

RVA `0x173990` is in explorer's `.data` section and its bytes are all zero, so
the return address captured at `_exit` is not executable code; the `_exit(1)`
call chain needs separate root-cause work. No production shim was added for
either exit path in this section.

Outcome: the dwmapi `80070057` message is a benign Windows 10 compatibility
log, not the blocking failure. The blocking failure is explorer's own exit-1
logic, with at least two distinct paths. Host is Windows 10 Pro `10.0.19045`;
**no Windows 8.1 shell success is claimed.**

### 10k. Desktop-creation guard: root cause, minimal in-memory patch, and regression fix

#### 10k.1 The guard, not `SHCreateDesktop`, is wrong on this host

`sub_3BA04` returns `0` because `sub_3C13C` returns `0`; `SHCreateThread`
itself returns `1` and the thread proc runs, but `[explorer+0x171678]` stays
`0`. Exact command and observed highlights:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' fatal_trace > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\flagzero_scthread_trace1.txt' 2>&1
BYTE_BEFORE=0x01
BYTE_RESTORED=0x01
HARNESS_BUILD_EXIT=0
FLOW_IAT SHCreateThread=00007ffe73ed6100
FLOW_HIT site=explorer!0x3c15b ... r8=0x282A
FLOW_HIT site=explorer!0x3c161 ... rax=0x1
FLOW_HIT site=explorer!0x3ba6c ... rax=0x0
FLOW_GLOBALS site=explorer!0x3ba6c g138=0000000000000000 g130=0000000000000000 g678=0000000000000000 p798=00007ff608c79200
EXIT_PROCESS code=1
FINAL exit=0x00000001
```

Baseline (`byte=1`) has the same `g678=0` and `0x3BA04 -> 0`, so the global is
not the differentiator. Forcing the guard's conditional jump to fall through
proved that the desktop call then succeeds. Exact diagnostic command and
observed output (temporary bytes restored immediately after the run):

```
$t='C:\Users\Ryzen\AppData\Local\Temp\opencode'; $f="$t\wrp81_sandbox\explorer.exe"; $b=[IO.File]::ReadAllBytes($f); $orig=($b[0x3AE6C..0x3AE6F] | ForEach-Object { $_.ToString('X2') }) -join ' '; 'PATCH_BYTES_BEFORE=' + $orig; 'FLAG_BYTE_BEFORE=0x{0:X2}' -f $b[0x16E83C]; if($orig -ne '85 C0 74 54' -or $b[0x16E83C] -ne 1){ 'UNEXPECTED abort'; exit 9 }; $b[0x3AE6C]=0x90; $b[0x3AE6D]=0x90; $b[0x3AE6E]=0x90; $b[0x3AE6F]=0x90; [IO.File]::WriteAllBytes($f,$b); & "$t\test_explorer_real.exe" fatal_trace > "$t\force_desktop_diag1.txt" 2>&1; 'RUN_EXIT=' + $LASTEXITCODE; Start-Sleep -Milliseconds 1000; $r=[IO.File]::ReadAllBytes($f); $r[0x3AE6C]=0x85; $r[0x3AE6D]=0xC0; $r[0x3AE6E]=0x74; $r[0x3AE6F]=0x54; $r[0x16E83C]=1; [IO.File]::WriteAllBytes($f,$r); $c=[IO.File]::ReadAllBytes($f); 'RESTORED_BYTES=' + (($c[0x3AE6C..0x3AE6F] | ForEach-Object { $_.ToString('X2') }) -join ' '); 'RESTORED_FLAG=0x{0:X2}' -f $c[0x16E83C]

PATCH_BYTES_BEFORE=85 C0 74 54
FLAG_BYTE_BEFORE=0x01
RUN_EXIT=0
RESTORED_BYTES=85 C0 74 54
RESTORED_FLAG=0x01
FLOW_HIT site=explorer!0x5837f ... ret_desc=explorer.exe+0x6EB10
FLOW_HIT site=explorer!0x3ba6c ... rax=0x0
FLOW_HIT site=explorer!0x3baa0 ... rax=0x0
FLOW_HIT site=shell32!SHCreateDesktop ... ret_desc=explorer.exe+0x3BAA6
```

The two-byte production patch is therefore scoped to `explorer+0x3BA6E`,
changing `74 54` (`je 0x3BAC4`) to `90 90` in memory only. The on-disk image is
not modified by the shim; file offset `0x3AE6C` remains `85 C0 74 54`.

#### 10k.2 TDD RED/GREEN for the patch itself

New test `tools/test_desktop_creation_check.exe <explorer-image>` maps a private
RVA image, calls `Wrp81PatchDesktopCreationCheck`, and asserts only the two jump
bytes change.

RED before the export existed:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_desktop_creation_check.exe; 'BUILD_EXIT=' + $LASTEXITCODE; & '.\tools\test_desktop_creation_check.exe' '.\explorer.exe'; 'RED_EXIT=' + $LASTEXITCODE
BUILD_EXIT=0
PATCH_EXPORT_MISSING=127
DESKTOP_CHECK_EXIT=1
RED_EXIT=1
```

GREEN after adding the export and signature-checked writer:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all tools/test_desktop_creation_check.exe; 'BUILD_EXIT=' + $LASTEXITCODE; & '.\tools\test_desktop_creation_check.exe' '.\explorer.exe'; 'GREEN_EXIT=' + $LASTEXITCODE
BUILD_EXIT=0
PATCH_RESULT=1 BEFORE=74 54 AFTER=90 90
NEIGHBORS_UNCHANGED=1
DESKTOP_CHECK_EXIT=0
GREEN_EXIT=0
```

#### 10k.3 Regression found: unmapped RVA in non-explorer hosts

The first implementation called the fixed-RVA patcher from
`InstallWrp81Hooks()` using `GetModuleHandleW(nullptr)`. That is correct only
when the host process is the wrapped explorer. Existing harnesses crashed:

```
COM_IID_EXIT=-1073741819
LOAD_EXIT=-1073741819
```

`-1073741819` is `0xC0000005`. Exact diagnostic command and observed output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O0 -g -o "$t\diag_install_crash.exe" "$t\diag_install_crash.cpp"; & "$t\diag_install_crash.exe"
HOST=00007ff6dee50000 SIZE_OF_IMAGE=0x1C000 TARGET=00007ff6dee8ba6e IN_IMAGE=0
VIRTUAL_QUERY=48 STATE=0x10000 PROTECT=0x1 BASE=00007ff6dee8b000
VEH code=0xC0000005 address=00007ffe5a7e1879
LOAD_LIBRARY=00007ffe5a7e0000 error=183
RUN_EXIT=-1073741819
```

Runtime `wrp81.dll+0x1879` maps to the new function's first dereference:

```
000000037a871870 <Wrp81PatchDesktopCreationCheck>:
   37a871879:	0f b7 81 6e ba 03 00 	movzwl 0x3ba6e(%rcx),%eax
```

`test_com_iid_remap.exe` has `SIZE_OF_IMAGE=0x3A000` and
`test_wrp81_load.exe` has `0x1A000`; both are smaller than `0x3BA70`.
Root cause: signature comparison read the target before any `VirtualProtect`,
and the target was unmapped in those hosts.

#### 10k.4 Regression test and single fix

The test was extended to call `Wrp81PatchDesktopCreationCheck(GetModuleHandleW(nullptr))`
directly. With the bounds check temporarily removed, the final test shape was
RED:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_desktop_creation_check.exe | Out-Null; & '.\tools\test_desktop_creation_check.exe' '.\explorer.exe'; 'RED_EXIT=' + $LASTEXITCODE
PATCH_RESULT=1 BEFORE=74 54 AFTER=90 90
NEIGHBORS_UNCHANGED=1
CHECKING_NON_EXPLORER_HOST=00007ff759020000
RED_EXIT=-1073741819
```

Production fix: `Wrp81PatchDesktopCreationCheck` now calls `GetNtHeaders(host)`
and requires `rva + 2 <= SizeOfImage` before dereferencing or patching. The
real explorer and the mapped-image test both pass that check; other hosts get
`FALSE` and a log line instead of an access violation. GREEN:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all tools/test_desktop_creation_check.exe; 'BUILD_EXIT=' + $LASTEXITCODE; & '.\tools\test_desktop_creation_check.exe' '.\explorer.exe'; 'GREEN_EXIT=' + $LASTEXITCODE
BUILD_EXIT=0
PATCH_RESULT=1 BEFORE=74 54 AFTER=90 90
NEIGHBORS_UNCHANGED=1
CHECKING_NON_EXPLORER_HOST=00007ff759020000
NON_EXPLORER_PATCH_RESULT=0
CALLING_INSTALL host=00007ff759020000
NON_EXPLORER_INSTALL_RESULT=0
DESKTOP_CHECK_EXIT=0
GREEN_EXIT=0
```

#### 10k.5 Fresh verification

Full suite after the fix:

```
& $make all; 'MAKE_ALL_EXIT=' + $LASTEXITCODE; & "$t\test_com_iid_remap.exe" | Select-String -Pattern 'RESULT'; 'COM_IID_EXIT=' + $LASTEXITCODE; & "$t\test_com_real.exe" | Select-String -Pattern 'PASS|FAIL|RESULT'; 'COM_REAL_EXIT=' + $LASTEXITCODE; & "$t\test_dllmain_real.exe" | Select-String -Pattern 'PASS|FAIL|RESULT'; 'DLLMAIN_EXIT=' + $LASTEXITCODE; & "$t\test_wrp81_load.exe" | Select-String -Pattern 'PASS|FAIL|RESULT|selftest|install|hr='; 'LOAD_EXIT=' + $LASTEXITCODE; & '.\tools\test_settingsync_policy.exe' '.\settingsyncpolicy.dll' | Select-String -Pattern 'RESULT|PASS|FAIL'; 'SETTINGSYNC_EXIT=' + $LASTEXITCODE; & '.\tools\test_delay_import_patch.exe' '.\explorer.exe' | Select-String -Pattern 'PATCH_RESULT|NEIGHBORS|DELAY_PATCH_EXIT'; 'PATCH_TEST_EXIT=' + $LASTEXITCODE; & '.\tools\test_desktop_creation_check.exe' '.\explorer.exe' | Select-String -Pattern 'PATCH_RESULT|NEIGHBORS|NON_EXPLORER|DESKTOP_CHECK_EXIT'; 'DESKTOP_CHECK_EXIT=' + $LASTEXITCODE

make: Nothing to be done for 'all'.
MAKE_ALL_EXIT=0
RESULT failures=0
COM_IID_EXIT=0
PASS guid
PASS com-abi
COM_REAL_EXIT=0
PASS selftest
PASS selftest-log
PASS install
PASS failure-log
DLLMAIN_EXIT=0
PASS load
PASS exports
selftest=1 install=1
CoCreateInstance hr=0x800401F0
LOAD_EXIT=0
RESULT policy0=1 policy1=1
SETTINGSYNC_EXIT=0
PATCH_RESULT=1 BEFORE=000000014003d640 PREVIOUS=000000014003d640 AFTER=00007ffe5a7e1330
NEIGHBORS_UNCHANGED=1
DELAY_PATCH_EXIT=0
PATCH_TEST_EXIT=0
PATCH_RESULT=1 BEFORE=74 54 AFTER=90 90
NEIGHBORS_UNCHANGED=1
CHECKING_NON_EXPLORER_HOST=00007ff759020000
NON_EXPLORER_PATCH_RESULT=0
NON_EXPLORER_INSTALL_RESULT=0
DESKTOP_CHECK_EXIT=0
DESKTOP_CHECK_EXIT=0
```

Fresh `make patch`, artifact copy, and real-target run:

```
& $make all patch; 'MAKE_PATCH_EXIT=' + $LASTEXITCODE; Copy-Item "$repo\wrp81.dll" "$t\wrp81_sandbox\wrp81.dll" -Force; Copy-Item "$repo\explorer_wrp.exe" "$t\wrp81_sandbox\explorer.exe" -Force; ... & "$t\test_explorer_real.exe" fatal_trace > "$t\final_fixed_fatal_trace1.txt" 2>&1; 'REAL_RUN_EXIT=' + $LASTEXITCODE; ...

make: Nothing to be done for 'all'.
.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
PATCH: TLS_PATCH=OK tls_rva=0x12A00 callbacks_rva=0x1A000 callbacks_va=0x37A88A000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
MAKE_PATCH_EXIT=0
SANDBOX_FLAG_BYTE=0x01
SANDBOX_CODE_BYTES=85 C0 74 54
REAL_RUN_EXIT=0
OEP_REACHED at=00007ff788ce0cf0
FLOW_HIT site=explorer!0x3ba6c ... rax=0x0
FLOW_HIT site=explorer!0x3baa0 ... rax=0x0
FLOW_HIT site=shell32!SHCreateDesktop ... ret_desc=explorer.exe+0x3BAA6
FLOW_HIT site=explorer!0x58384 ... rax=0x2D381A0
FLOW_HIT site=explorer!0x583ed ... rax=0x1
TIMEOUT: terminating pid=12572
FINAL exit=0xFFFFFFF0 exited=0 oep_reached=1
```

No `FATAL_HIT`, no `EXIT_PROCESS`, and no access violation appeared. The
sandbox `explorer.exe` byte at file offset `0x16E83C` is restored to `0x01`,
and its on-disk guard bytes remain `85 C0 74 54`; the patch is applied in memory
by `wrp81.dll`. Sandbox log confirms:
`code: explorer+0x3BA6E patched (before=74 54 after=90 90)`.

Outcome: on this Windows 10 Pro `10.0.19045` host, the wrapped Win8.1 explorer
reaches OEP, passes the desktop-creation guard, calls `SHCreateDesktop`, and
remains alive until the harness's 30-second timeout terminates it. That removes
the traced `exit(1)`/`ExitProcess(1)` startup blocker; it is **not** a Windows
8.1 shell-success claim.

### 10l. Evidence-only visual check of the isolated desktop

#### 10l.1 TDD RED: `visual_check` mode absent

Exact command:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_visual_check.ps1'; 'TEST_SCRIPT_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```
RUN_EXIT=0
BMP_EXISTS=False
BMP_SIZE=0
BMP_SIGNATURE_OK=False
MISSING=MODE=visual_check
MISSING=VISUAL_DESKTOP_ENUM_BEGIN
MISSING=VISUAL_DESKTOP_ENUM_END
MISSING=VISUAL_CLASS Progman=
MISSING=VISUAL_CLASS Shell_TrayWnd=
MISSING=VISUAL_CLASS WorkerW=
MISSING=VISUAL_CLASS Start=
MISSING=VISUAL_CLASS Button=
MISSING=VISUAL_CAPTURE_THREAD_SWITCH=1
MISSING=VISUAL_CAPTURE_THREAD_RESTORE=1
MISSING=VISUAL_CAPTURE_FILE=
MISSING=VISUAL_COM_ACTIVATIONS_BEGIN
MISSING=VISUAL_COM_ACTIVATIONS_END
MISSING=FINAL visual_check exit=
VISUAL_TEST_EXIT=1
TEST_SCRIPT_EXIT=1
```

#### 10l.2 Harness build: GDI imports require the standard Win32 import library

First build attempt, exact command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -Wall -Wextra -o "$t\test_explorer_real_no_gdi.exe" "$t\test_explorer_real.cpp" > "$t\build_no_gdi.txt" 2>&1
'BUILD_NO_GDI_EXIT=' + $LASTEXITCODE
Get-Content -LiteralPath "$t\build_no_gdi.txt" -Encoding UTF8
```

Exact observed output (`BUILD_NO_GDI_EXIT=1`):

```
g++.exe : C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.cpp:151:6: warning: 'bool 
{anonymous}::RemoteExportRva(HANDLE, ULONG_PTR, const char*, ULONG_PTR*)' defined but not used [-Wunused-function]
At line:5 char:1
+ & $g -std=c++20 -Wall -Wextra -o "$t\test_explorer_real_no_gdi.exe" " ...
+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : NotSpecified: (C:\Users\Ryzen\...nused-function]:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
 
  151 | bool RemoteExportRva(HANDLE process, ULONG_PTR moduleBase, const char* exportName,
      |      ^~~~~~~~~~~~~~~
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x31c5): undefined reference to 
`__imp_CreateCompatibleDC'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x3212): undefined reference to 
`__imp_CreateCompatibleBitmap'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x3268): undefined reference to 
`__imp_GetDeviceCaps'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x3286): undefined reference to 
`__imp_GetDeviceCaps'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x32bf): undefined reference to 
`__imp_CreateCompatibleBitmap'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x32e7): undefined reference to 
`__imp_DeleteObject'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x330f): undefined reference to 
`__imp_SelectObject'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x3341): undefined reference to 
`__imp_GetObjectA'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x339f): undefined reference to 
`__imp_BitBlt'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x3486): undefined reference to 
`__imp_BitBlt'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x3588): undefined reference to 
`__imp_GetDIBits'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x3878): undefined reference to 
`__imp_SelectObject'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x38fc): undefined reference to 
`__imp_DeleteObject'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: 
C:\Users\Ryzen\AppData\Local\Temp\cciAtNmU.o:test_explorer_real.cpp:(.text+0x3919): undefined reference to 
`__imp_DeleteDC'
collect2.exe: error: ld returned 1 exit status
```

Ruling: `-lgdi32` links the standard Win32 GDI import library supplied by
w64devkit. It is not an external dependency and does not violate the
zero-third-party-dependency rule. Final build command and exact output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -Wall -Wextra -o "$t\test_explorer_real.exe" "$t\test_explorer_real.cpp" -lgdi32 > "$t\build_with_gdi.txt" 2>&1
'HARNESS_BUILD_EXIT=' + $LASTEXITCODE
Get-Content -LiteralPath "$t\build_with_gdi.txt" -Encoding UTF8
```

```
HARNESS_BUILD_EXIT=0
g++.exe : C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.cpp:151:6: warning: 'bool 
{anonymous}::RemoteExportRva(HANDLE, ULONG_PTR, const char*, ULONG_PTR*)' defined but not used [-Wunused-function]
At line:5 char:1
+ & $g -std=c++20 -Wall -Wextra -o "$t\test_explorer_real.exe" "$t\test ...
+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    + CategoryInfo          : NotSpecified: (C:\Users\Ryzen\...nused-function]:String) [], RemoteException
    + FullyQualifiedErrorId : NativeCommandError
 
  151 | bool RemoteExportRva(HANDLE process, ULONG_PTR moduleBase, const char* exportName,
      |      ^~~~~~~~~~~~~~~
```

#### 10l.3 Capture failure and root cause: the thread was not attached to the isolated desktop

The first implementation called `SwitchDesktop` but not `SetThreadDesktop`.
It enumerated windows correctly but could not write the BMP. Exact command and
result from the test script:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_visual_check.ps1'
'TEST_SCRIPT_EXIT=' + $LASTEXITCODE
```

```
RUN_EXIT=0
BMP_EXISTS=False
BMP_SIZE=0
BMP_SIGNATURE_OK=False
VISUAL_TEST_EXIT=1
TEST_SCRIPT_EXIT=1
```

Diagnostic probes proved the source DC and bitmap were individually valid, but
the selected full-size destination bitmap made `BitBlt` fail with
`ERROR_INVALID_HANDLE` (`6`). Exact observed diagnostic lines:

```
VISUAL_CAPTURE_PROBE root=0x10010 screen=0x2010C88 memory=0xFFFFFFFFDC01083F bitmap=0x17050DD9 full=0xFFFFFFFFCB0114E1 width=1920 height=1080 full_width=1920 full_height=1080 screen_probe=1 screen_probe_err=0 dc_probe=1 dc_probe_err=0 window_probe=1 window_probe_err=0
VISUAL_CAPTURE_ERROR_STAGE=7
VISUAL_CAPTURE_ERROR=6
```

```
VISUAL_CAPTURE_SELECT sized=0x18051E20 previous=0x85000F bm=1920x1080 planes=1 bits=32 probe=0 probe_err=6
VISUAL_CAPTURE_ERROR_STAGE=7
VISUAL_CAPTURE_ERROR=6
```

Root cause: `SwitchDesktop` activates the desktop but does not attach the
calling thread to it. `GetDesktopWindow()` still returned the default desktop
window `0x10010`, so `GetDC(nullptr)`/`BitBlt` operated against the wrong
desktop state. The fix calls `SetThreadDesktop(context->desktop)` before capture
and `SetThreadDesktop(original)` before restoring the input desktop. After the
fix, `GetDesktopWindow()` returned the isolated-desktop window `0x70806` and the
capture succeeded. Exact observed lines:

```
VISUAL_CAPTURE_ROOT=0x70806
VISUAL_CAPTURE_SELECT sized=0xFFFFFFFFAB050A56 previous=0x85000F bm=1920x1080 planes=1 bits=32 probe=1 probe_err=0
VISUAL_CAPTURE_THREAD_WAIT=0x0
VISUAL_CAPTURE_THREAD_SWITCH=1
VISUAL_CAPTURE_THREAD_DESKTOP_SET=1
VISUAL_CAPTURE_THREAD_DESKTOP_RESTORE=1
VISUAL_CAPTURE_THREAD_RESTORE=1
VISUAL_CAPTURE_THREAD_EXIT=0x0
VISUAL_CAPTURE_STAGE=13
VISUAL_CAPTURE_ERROR_STAGE=0
VISUAL_CAPTURE_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\desktop_capture.bmp
VISUAL_CAPTURE_BYTES=8294454
VISUAL_CAPTURE_ERROR=0
```

Test script GREEN after the fix:

```
RUN_EXIT=0
BMP_EXISTS=True
BMP_SIZE=8294454
BMP_SIGNATURE_OK=True
VISUAL_TEST_EXIT=0
TEST_SCRIPT_EXIT=0
```

#### 10l.4 Final exact `visual_check` evidence run

Exact command:

```
$t='C:\Users\Ryzen\AppData\Local\Temp\opencode'
$f=Join-Path $t 'wrp81_sandbox\explorer.exe'
$b=[IO.File]::ReadAllBytes($f)
'FLAG_BYTE_BEFORE=0x{0:X2}' -f $b[0x16E83C]
'CODE_BYTES_BEFORE=' + (($b[0x3AE6C..0x3AE6F] | ForEach-Object { $_.ToString('X2') }) -join ' ')
& "$t\test_explorer_real.exe" visual_check > (Join-Path $t 'visual_check_final.txt') 2>&1
'REAL_VISUAL_EXIT=' + $LASTEXITCODE
$r=[IO.File]::ReadAllBytes($f)
'FLAG_BYTE_AFTER=0x{0:X2}' -f $r[0x16E83C]
'CODE_BYTES_AFTER=' + (($r[0x3AE6C..0x3AE6F] | ForEach-Object { $_.ToString('X2') }) -join ' ')
$bmp=Join-Path $t 'wrp81_sandbox\desktop_capture.bmp'
$d=[IO.File]::ReadAllBytes($bmp)
'BMP_SIGNATURE=' + (($d[0..1] | ForEach-Object { $_.ToString('X2') }) -join ' ')
'BMP_SIZE=' + $d.Length
& "$t\analyze_bmp.exe" $bmp
'ANALYZE_EXIT=' + $LASTEXITCODE
```

Exact observed pre/post checks and BMP analysis:

```
FLAG_BYTE_BEFORE=0x01
CODE_BYTES_BEFORE=85 C0 74 54
REAL_VISUAL_EXIT=0
FLAG_BYTE_AFTER=0x01
CODE_BYTES_AFTER=85 C0 74 54
BMP_SIGNATURE=42 4D
BMP_SIZE=8294454
FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\desktop_capture.bmp
SIZE=1920x1080 BPP=32 COMPRESSION=0
TOTAL_PIXELS=2073600 NONBLACK=0 NONWHITE=2073600
UNIQUE_COLORS=1
NONBLACK_BBOX=(1920,1080)-(-1,-1)
ANALYZE_EXIT=0
```

Exact observed `visual_check` output (`visual_check_final.txt`):

```
MODE=visual_check
DESKTOP=wrp81_isolated_desktop created
PROCESS pid=18132 image=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\explorer.exe
VISUAL_WAIT_RESULT=0x102
VISUAL_STILL_RUNNING=1 after 8000ms
VISUAL_DESKTOP_ENUM_BEGIN desktop=wrp81_isolated_desktop
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x1D041C class=tooltips_class32 title= visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x18051C class=Win7ActionCenterNotifyClass title= visible=0 rect=(0,0)-(280,72) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x1004D0 class=WorkerW title= visible=0 rect=(0,0)-(136,39) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x1704D2 class=WorkerW title= visible=0 rect=(0,0)-(136,39) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x120AC0 class=DDEMLEvent title= visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x150AA8 class=DDEMLMom title= visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0xF050A class=Win7ActionCenterTrayMsgClass title= visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x220466 class=GDI+ Hook Window Class title=GDI+ Window (explorer.exe) visible=0 rect=(0,0)-(1,1) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x1404AE class=Progman title=Program Manager visible=0 rect=(0,0)-(1920,1080) rect_ok=1
VISUAL_WINDOW level=1 parent=0x1404AE hwnd=0x2504A4 class=SHELLDLL_DefView title= visible=0 rect=(0,0)-(1920,1080) rect_ok=1
VISUAL_WINDOW level=1 parent=0x1404AE hwnd=0x1304CA class=SysListView32 title=FolderView visible=0 rect=(0,0)-(1920,1080) rect_ok=1
VISUAL_WINDOW level=1 parent=0x1404AE hwnd=0x250ADC class=SysHeader32 title= visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x1C0ACA class=IME title=Default IME visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x1A0AB8 class=IME title=Default IME visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x130A9A class=IME title=Default IME visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_WINDOW level=0 parent=0x0 hwnd=0xF0A5C class=IME title=Default IME visible=0 rect=(0,0)-(0,0) rect_ok=1
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_CLASS WorkerW=FOUND
VISUAL_CLASS Start=ABSENT
VISUAL_CLASS Button=ABSENT
VISUAL_ENUM_COUNTS top=13 child=3
VISUAL_DESKTOP_ENUM_END
VISUAL_CAPTURE_ROOT=0x70806
VISUAL_CAPTURE_SELECT sized=0xFFFFFFFFDB051BC3 previous=0x85000F bm=1920x1080 planes=1 bits=32 probe=1 probe_err=0
VISUAL_CAPTURE_THREAD_WAIT=0x0
VISUAL_CAPTURE_THREAD_SWITCH=1
VISUAL_CAPTURE_THREAD_DESKTOP_SET=1
VISUAL_CAPTURE_THREAD_DESKTOP_RESTORE=1
VISUAL_CAPTURE_THREAD_RESTORE=1
VISUAL_CAPTURE_THREAD_EXIT=0x0
VISUAL_CAPTURE_STAGE=13
VISUAL_CAPTURE_ERROR_STAGE=0
VISUAL_CAPTURE_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\desktop_capture.bmp
VISUAL_CAPTURE_BYTES=8294454
VISUAL_CAPTURE_ERROR=0
VISUAL_COM_ACTIVATIONS_BEGIN path=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\wrp81.log
VISUAL_COM_LOG [1] iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe59522d60 writeback=ok
VISUAL_COM_LOG [2] iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe59522d60 writeback=ok
VISUAL_COM_LOG [3] wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x00000000 ctx=proxy-start-menu-cache
VISUAL_COM_LOG [4] wrp81: CoCreateInstance CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474} IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D} hr=0x80004002 ctx=real-CoCreateInstance
VISUAL_COM_LOG [5] wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x00000000 ctx=proxy-start-menu-cache
VISUAL_COM_ACTIVATIONS_END count=5
VISUAL_TERMINATED=1
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=13
```

#### 10l.5 Full regression after the harness work

Exact command:

```
& $make all; 'MAKE_ALL_EXIT=' + $LASTEXITCODE; & "$t\test_com_iid_remap.exe" | Select-String -Pattern 'RESULT'; 'COM_IID_EXIT=' + $LASTEXITCODE; & "$t\test_com_real.exe" | Select-String -Pattern 'PASS|FAIL|RESULT'; 'COM_REAL_EXIT=' + $LASTEXITCODE; & "$t\test_dllmain_real.exe" | Select-String -Pattern 'PASS|FAIL|RESULT'; 'DLLMAIN_EXIT=' + $LASTEXITCODE; & "$t\test_wrp81_load.exe" | Select-String -Pattern 'PASS|FAIL|RESULT|selftest|install|hr='; 'LOAD_EXIT=' + $LASTEXITCODE; & '.\tools\test_settingsync_policy.exe' '.\settingsyncpolicy.dll' | Select-String -Pattern 'RESULT|PASS|FAIL'; 'SETTINGSYNC_EXIT=' + $LASTEXITCODE; & '.\tools\test_delay_import_patch.exe' '.\explorer.exe' | Select-String -Pattern 'PATCH_RESULT|NEIGHBORS|DELAY_PATCH_EXIT'; 'PATCH_TEST_EXIT=' + $LASTEXITCODE; & '.\tools\test_desktop_creation_check.exe' '.\explorer.exe' | Select-String -Pattern 'PATCH_RESULT|NEIGHBORS|NON_EXPLORER|DESKTOP_CHECK_EXIT'; 'DESKTOP_CHECK_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```
make: Nothing to be done for 'all'.
MAKE_ALL_EXIT=0
RESULT failures=0
COM_IID_EXIT=0
PASS guid
PASS com-abi
COM_REAL_EXIT=0
PASS selftest
PASS selftest-log
PASS install
PASS failure-log
DLLMAIN_EXIT=0
PASS load
PASS exports
selftest=1 install=1
CoCreateInstance hr=0x800401F0
LOAD_EXIT=0
RESULT policy0=1 policy1=1
SETTINGSYNC_EXIT=0
PATCH_RESULT=1 BEFORE=000000014003d640 PREVIOUS=000000014003d640 AFTER=00007ffe59521330
NEIGHBORS_UNCHANGED=1
DELAY_PATCH_EXIT=0
PATCH_TEST_EXIT=0
PATCH_RESULT=1 BEFORE=74 54 AFTER=90 90
NEIGHBORS_UNCHANGED=1
CHECKING_NON_EXPLORER_HOST=00007ff759020000
NON_EXPLORER_PATCH_RESULT=0
NON_EXPLORER_INSTALL_RESULT=0
DESKTOP_CHECK_EXIT=0
DESKTOP_CHECK_EXIT=0
```

#### 10l.6 Exact findings

- The wrapped explorer stayed alive for the full 8-second wait:
  `VISUAL_STILL_RUNNING=1 after 8000ms`.
- `EnumDesktopWindows` found **13 top-level windows** and `EnumChildWindows`
  found **3 children** on `wrp81_isolated_desktop`.
- `Progman` is **FOUND** (`Program Manager`, rect `(0,0)-(1920,1080)`), with
  children `SHELLDLL_DefView`, `SysListView32` (`FolderView`), and `SysHeader32`.
- `WorkerW` is **FOUND** twice (rect `(0,0)-(136,39)` each).
- `Shell_TrayWnd`, `Start`, and `Button` are **ABSENT**.
- **Every enumerated window reports `visible=0`.** No visible shell UI was
  observed by Win32 visibility state.
- The screenshot is a valid 32-bit BMP: `42 4D`, `1920x1080`, 8,294,454 bytes.
  Pixel analysis is decisive: `NONBLACK=0`, `UNIQUE_COLORS=1`, so the captured
  isolated desktop is a **uniform black frame**. No rendered desktop content was
  observed.
- Fresh `wrp81.log` contains 5 `CoCreateInstance` lines: two IAT writeback
  records, two `proxy-start-menu-cache` activations with `hr=0x00000000`, and one
  `real-CoCreateInstance` with `hr=0x80004002`.
- Sandbox `explorer.exe` flag byte remains `0x01` and on-disk guard bytes remain
  `85 C0 74 54` before and after the run.

Conclusion: on this Windows 10 Pro `10.0.19045` host, `explorer_wrp.exe` creates
real desktop/window objects (`Progman`, `WorkerW`, folder view) on the isolated
desktop and performs fresh COM activations, but within the 8-second observation
window no window reports visible and the real screenshot is uniformly black.
This is evidence of window creation, **not** evidence of a rendered or usable
Windows 8.1 shell. No Windows 8.1 shell success is claimed.

### 10m. Taskbar COM proxy and direct-launch runtime work

#### 10m.1 Plan setup and TDD RED

This workspace is not a git repository, so the executing-plans worktree scripts
cannot be used. The durable record remains
`docs/superpowers/plans/ledger-wrp81.md`; no commits are claimed. The taskbar
work is governed by `docs/superpowers/specs/2026-11-22-taskbar-com-proxy-design.md`
and `docs/superpowers/plans/2026-11-22-taskbar-com-proxy.md`.

A new regression test was written at `tools/test_taskbar_com_proxy.cpp` before
any production COM code was changed. It targets the exact observed GUIDs:

```
CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474}
IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D}
```

The first build attempt used `make` from `PATH` and did not reach the compiler.
Exact command:

```
& make tools/test_taskbar_com_proxy.exe
'BUILD_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```
& : The term 'make' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the 
spelling of the name, or if a path was included, verify that the path is correct and try again.
At line:3 char:3
+ & make tools/test_taskbar_com_proxy.exe
+   ~~~~
    + CategoryInfo          : ObjectNotFound: (make:String) [], CommandNotFoundException
    + FullyQualifiedErrorId : CommandNotFoundException
 
BUILD_EXIT=
```

Ruling: use the locked GNU Make executable
`C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe`. Cost if wrong: no reproducible
build evidence.

The second attempt without `-lole32` failed to link. Exact observed output:

```
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: ... undefined reference to `__imp_CoInitialize'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: ... undefined reference to `__imp_CoCreateInstance'
C:/Users/Ryzen/Desktop/w64devkit/bin/ld.exe: ... undefined reference to `__imp_CoUninitialize'
collect2.exe: error: ld returned 1 exit status
make: *** [Makefile:28: tools/test_taskbar_com_proxy.exe] Error 1
BUILD_EXIT=2
```

Ruling: `-lole32` is the standard Win32 COM import library supplied by
w64devkit; it was added to this test target only. Cost if wrong: the regression
test cannot link.

Final RED command:

```
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools/test_taskbar_com_proxy.exe
'BUILD_EXIT=' + $LASTEXITCODE
& .\tools\test_taskbar_com_proxy.exe
'TEST_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_taskbar_com_proxy.exe tools/test_taskbar_com_proxy.cpp -lole32
BUILD_EXIT=0
PASS coinit
PASS load-dll
PASS install-symbol
PASS install-hooks
FAIL taskbar-factory-symbol hr=0x8007007F
FAIL taskbar-proxy-intercept hr=0x80040154
FAIL taskbar-proxy-no-recursion hr=0x80004005
RESULT failures=3
TEST_EXIT=1
```

The RED failure is the missing `Wrp81TryCreateTaskbarProxy` export and the
absence of an interception branch for the taskbar CLSID/IID; no production COM
code had been changed at this point.

#### 10m.2 Direct-launch ordinal failure and `dist` target

A read-only comparison of the project root and the working sandbox found the
exact differentiator. The decisive exact commands were:

```
$root='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION'
$sandbox='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox'
$r=Get-ChildItem -LiteralPath $root -File | ForEach-Object { $_.Name }
$s=Get-ChildItem -LiteralPath $sandbox -File | ForEach-Object { $_.Name }
'ROOT_ONLY:'
($r | Where-Object { $s -notcontains $_ }) -join "`n"
'SANDBOX_ONLY:'
($s | Where-Object { $r -notcontains $_ }) -join "`n"
'COMMON_HASH_MISMATCHES:'
foreach($n in ($r | Where-Object { $s -contains $_ })) {
  $rh=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $root $n)).Hash
  $sh=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $sandbox $n)).Hash
  if($rh -ne $sh){ "$n root=$rh sandbox=$sh" }
}
```

Exact observed output:

```
ROOT_ONLY:
...
dwmapi.dll
...
uxtheme.dll
...
SANDBOX_ONLY:
desktop_capture.bmp
COMMON_HASH_MISMATCHES:
explorer.exe root=72BAC2F0DD3A84E4AA587D6F2DBFCAE485E3CB0E26DDA75BDA206626B2361450 sandbox=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
wrp81.log root=63248D1AB23AD2022D6BA2E16325F5989B4A4D195F084BDBFF66E954320D5CD0 sandbox=E02293EA1FFBBE494521B97A9D990C5D81E0B7702F84002B9CD04E333F5B8CEB
```

`explorer_wrp.exe` and sandbox `explorer.exe` are byte-identical
(`SHA256=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`).
`wrp81.dll` and `settingsyncpolicy.dll` are also byte-identical between root and
sandbox.

Exact command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer_wrp.exe' | Select-String -Pattern 'The Import Tables' -Context 0,120
```

Relevant exact output:

```
> The Import Tables (interpreted .wrp81 section contents)
   vma:            Hint    Time      Forward  DLL       First
                   Table   Stamp     Chain    Name      Thunk
   00261000	0026158c 00000000 00000000 002615c0 0026159c
  
  	DLL Name: wrp81.dll
  	vma:     Ordinal  Hint  Member-Name  Bound-To
  	0026159c  <none>  0000  InstallWrp81Hooks
```

A PE import parser reported the relevant delay imports:

```
DLL: SETTINGSYNCPOLICY.dll names=0 ordinals=1
  ORDINAL 3
```

This is satisfied in both root and sandbox by `settingsyncpolicy.dll`, whose
`.def` is:

```
LIBRARY SETTINGSYNCPOLICY

EXPORTS
    Wrp81SettingSyncPolicyOrdinal3 @3 NONAME
```

The failing local DLLs were identified with `objdump`. Exact commands and
relevant output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\dwmapi.dll' | Select-String -Pattern 'DLL Name: ntdll.dll' -Context 0,60
...
  	00018140      1  <none> <none>
```

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\uxtheme.dll' | Select-String -Pattern 'DLL Name: ntdll.dll' -Context 0,80
...
  	001181b8      6  <none> <none>
  	001181c0      1  <none> <none>
```

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'C:\Windows\System32\ntdll.dll' | Select-String -Pattern 'The Export Tables|Ordinal Base|\[\s*[0-9]+\]' | Select-Object -First 20
...
Ordinal Base 			8
```

```
Get-Item -LiteralPath 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\dwmapi.dll','C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\uxtheme.dll','C:\Windows\System32\ntdll.dll' | ForEach-Object { "{0}`tFileVersion={1}`tProductVersion={2}" -f $_.FullName, $_.VersionInfo.FileVersion, $_.VersionInfo.ProductVersion }
...
FileVersion=6.3.9600.17415 (winblue_r4.141028-1500)
...
FileVersion=10.0.19041.7725 (WinBuild.160101.0800)
```

No `*.mui` files and no `en-US` directory exist in either tree. Ruling: the
project-root ordinal dialog is caused by raw Win8.1 `dwmapi.dll`/`uxtheme.dll`
importing `ntdll.dll` ordinals `1` and `6`, which do not exist in the host
`ntdll.dll` whose ordinal base is `8`. It is not a missing `wrp81.dll` export,
a missing `settingsyncpolicy.dll` ordinal, or missing MUI resources.

`dist` target RED check command and output:

```
$root='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION'
$dist=Join-Path $root 'dist'
'DIST_EXISTS=' + (Test-Path -LiteralPath $dist)
'DIST_EXPLORER_EXISTS=' + (Test-Path -LiteralPath (Join-Path $dist 'explorer_wrp.exe'))
'RED_CHECK_EXIT=' + $(if (Test-Path -LiteralPath (Join-Path $dist 'explorer_wrp.exe')) { 1 } else { 0 })
```

```
DIST_EXISTS=False
DIST_EXPLORER_EXISTS=False
RED_CHECK_EXIT=0
```

GREEN command and exact output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist
'MAKE_DIST_EXIT=' + $LASTEXITCODE
Get-ChildItem -LiteralPath '.\dist' -File | ForEach-Object { '{0}`t{1}' -f $_.Name, $_.Length }
```

```
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
MAKE_DIST_EXIT=0
explorer.exe`t2503168
explorer.exe.local`t0
explorer_wrp.exe`t2503168
settingsyncpolicy.dll`t38888
wrp81.dll`t187457
wrp81.log`t561
```

All staged binary hashes matched their source inputs.

A temporary Win32 verifier was built and run on an isolated desktop. Exact
commands:

```
$g='C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe'
& $g -std=c++20 -Wall -Wextra -municode -o "$t\test_dist_launch.exe" "$t\test_dist_launch.cpp" -luser32
& "$t\test_dist_launch.exe" $dist 'explorer_wrp.exe'
& "$t\test_dist_launch.exe" $dist 'explorer.exe'
```

Exact observed `explorer_wrp.exe` result:

```
DIST_DESKTOP_CREATE=1
DIST_PROCESS_CREATE=1 exe=C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\dist\explorer_wrp.exe
DIST_WAIT_RESULT=0x0
DIST_STILL_RUNNING=0 exit=0x1
DIST_WINDOW_COUNT=0
DIST_ORDINAL_DIALOG=0
DIST_LOG_EXISTS=1
DIST_LOG_TLS=1
DIST_LOG_IAT=1
FINAL dist_launch exit=1
```

Fresh `dist\wrp81.log` from that run:

```
tls: FailObsoleteShellAPIs atom present
iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe2ac22d60 writeback=ok
iat: SHCORE.dll#130 old=00007ffe73eca750 writeback=ok
delay-iat: Bcp47Langs.dll!SqmLanguageProfileData old=00007ff78cf6d640 new=00007ffe2ac21330 writeback=ok
code: explorer+0x3BA6E patched (before=74 54 after=90 90)
iat: hooks installed
wrp81: attached
wrp81: CoCreateInstance CLSID={1F849CCE-2546-4B9F-B03E-4004781BDC40} IID={5AC8C8F7-1CC7-46CB-8D7D-3CF14B64868C} hr=0x80004002 ctx=real-CoCreateInstance
```

Exact observed staged `explorer.exe` result:

```
DIST_DESKTOP_CREATE=1
DIST_PROCESS_CREATE=1 exe=C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\dist\explorer.exe
DIST_WAIT_RESULT=0x102
DIST_STILL_RUNNING=1 exit=0x0
DIST_WINDOW_COUNT=13
DIST_ORDINAL_DIALOG=0
DIST_LOG_EXISTS=1
DIST_LOG_TLS=1
DIST_LOG_IAT=1
FINAL dist_launch exit=0
```

The 13 windows are the same classes observed in the original sandbox:
`tooltips_class32`, `Win7ActionCenterNotifyClass`, two `WorkerW`, `DDEMLEvent`,
`DDEMLMom`, `Win7ActionCenterTrayMsgClass`, `GDI+ Hook Window Class`, `Progman`,
and four `IME`. Ruling: the `dist` staging removes the ordinal dialog for both
names. The `explorer_wrp.exe` name still exits `1` through a separate COM
`E_NOINTERFACE` for `{1F849CCE-…}`/`{5AC8C8F7-…}`; the staged `explorer.exe`
name stays alive for 8 seconds. No Windows 8.1 shell success is claimed.

#### 10m.3 Taskbar CLSID: registry, GUID bytes, call sites, and vtable slots

The read-only investigation first inspected the **project-root** `wrp81.log`,
not the `visual_check` sandbox log. Its exact command and output were:

```
Select-String -LiteralPath 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\wrp81.log' -Pattern '4AA0A5C4|B00F21CD|SettingSync|E_NOINTERFACE' -CaseSensitive:$false | Select-Object LineNumber,Line | Format-Table -AutoSize | Out-String -Width 240
```

```
LineNumber Line
---------- ----
       240 wrp81: CoCreateInstance CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474} IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D} hr=0x80040154 ctx=real-CoCreateInstance
```

`0x80040154` is `REGDB_E_CLASSNOTREG` (“Class not registered”), while the
`visual_check` sandbox log previously showed `0x80004002`. That discrepancy is
recorded as an open verification item; the exact sandbox log is being checked
separately before the proxy is implemented.

Registry evidence, exact commands and output:

```
reg query "HKCR\CLSID\{4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474}" /s /reg:64
reg query "HKCR\CLSID\{4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474}" /s /reg:32
```

```
HKEY_CLASSES_ROOT\CLSID\{4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474}
    (Default)    REG_SZ    Setting Sync Task
    AppID    REG_SZ    {bcbb3f8c-2889-474f-8fb7-904d4a416145}

HKEY_CLASSES_ROOT\CLSID\{4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474}\LocalServer32
    (Default)    REG_EXPAND_SZ    %SystemRoot%\system32\SettingSyncHost.exe
```

There is no `InprocServer32`. The old IID is not registered:

```
reg query "HKCR\Interface\{B00F21CD-FE89-47C7-9EB0-29348EAF996D}" /s /reg:64
reg query "HKCR\Interface\{B00F21CD-FE89-47C7-9EB0-29348EAF996D}" /s /reg:32
```

```
ERROR: The system was unable to find the specified registry key or value.
```

A raw GUID byte search produced:

```
FILE C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer.exe
  OLD_B00F21CD hits=1: 0x00086298
  CLSID_4AA0A5C4 hits=1: 0x00086288
FILE C:\Windows\System32\SettingSyncHost.exe
  OLD_B00F21CD hits=0:
  NEW_9C0CE862 hits=1: 0x000B9010
  CLSID_4AA0A5C4 hits=2: 0x000B4BD8, 0x000B90D0
FILE C:\Windows\System32\SettingSync.dll
  OLD_B00F21CD hits=0:
FILE C:\Windows\System32\SettingSyncCore.dll
  OLD_B00F21CD hits=0:
  NEW_9C0CE862 hits=1: 0x000C6480
```

The current IID was decoded as `{9C0CE862-0B63-46BC-B252-03904D16286B}` and
registered as `ISettingSyncTask`:

```
{9C0CE862-0B63-46BC-B252-03904D16286B} = ISettingSyncTask
```

`objdump -d` located five old-IID `CoCreateInstance` call sites through the IAT
thunk `0x140001e30`:

```
14007da23: call   0x140001e30
14009b813: call   0x140001e30
14009bd5a: call   0x140001e30
14009dede: call   0x140001e30
1400a87d4: call   0x140001e30
```

All used `r8d=4` (`CLSCTX_LOCAL_SERVER`). The post-creation vtable offsets
called by Win8.1 explorer were:

```
14009b83d: mov    0x20(%rax),%rsi
14009bdb0: mov    0x18(%rax),%rdi
14009defa: mov    0x28(%rax),%rdi
1400a8721: mov    0x38(%rcx),%rdi
```

These are vtable slots 3, 4, 5, and 7. The regression test was updated to
require those slots to be non-null before production code was written; it
remains RED with `RESULT failures=3`, `TEST_EXIT=1`.

Ruling so far: the target is a `LocalServer32` Setting Sync Task, not a
`twinui.dll`/`explorerframe.dll` in-process class. `{9C0CE862-…}` is the likely
Win10 `ISettingSyncTask` replacement, but semantic compatibility of slots 3, 4,
5, and 7 is not yet proven, so no production proxy was written in this step.

#### 10m.4 Sandbox log, live activation, and proxy-vs-stub ruling

The follow-up first confirmed the two logs are different artifacts. Exact
command (abbreviated here only in its loop scaffolding) inspected both files;
exact observed sandbox output lines 15-19 were:

```
15: wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x00000000 ctx=proxy-start-menu-cache
16: wrp81: start-menu-cache slot=04 forwarded
17: wrp81: CoCreateInstance CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474} IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D} hr=0x80004002 ctx=real-CoCreateInstance
18: wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x00000000 ctx=proxy-start-menu-cache
19: wrp81: start-menu-cache slot=09 forwarded
```

`sandbox_sha256=E02293EA1FFBBE494521B97A9D990C5D81E0B7702F84002B9CD04E333F5B8CEB`;
`root_sha256=B6ED0CAC1F37D1376F2F095A664C66E44A74FD08539A8AB9FAE3FED0A693E619`.
`winerror.h` confirms `E_NOINTERFACE 0x80004002` and
`REGDB_E_CLASSNOTREG 0x80040154`. The sandbox run shows hooks installed;
the root run shows `iat: CoCreateInstance slot not found`. Ruling: both HRESULTs
are observed facts from different runs with different hook state; the exact
causal mechanism of the difference is not established by the logs alone.

A temporary out-of-process COM probe in
`C:\Users\Ryzen\AppData\Local\Temp\opencode\com_probe` called only
`CoInitializeEx`, `CoCreateInstance`, `QueryInterface`, and `Release`, and read
raw vtable pointers. Exact build/run command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' -C 'C:\Users\Ryzen\AppData\Local\Temp\opencode\com_probe' all
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\com_probe\com_probe.exe'
```

Exact observed output:

```
CoInitializeEx hr=0x00000000
NEW_9C0CE862 hr=0x00000000
NEW_9C0CE862 object=0000021de8a155e8 vtable=00007ffe56ed2ae0
NEW_9C0CE862 module=C:\Windows\System32\OneCoreUAPCommonProxyStub.dll base=00007ffe56cb0000 vtable_rva=0x222ae0
NEW_9C0CE862 slot=0 ptr=00007ffe56cc7210 nonnull=yes slot_rva=0x17210
NEW_9C0CE862 slot=1 ptr=00007ffe56cc70a0 nonnull=yes slot_rva=0x170a0
NEW_9C0CE862 slot=2 ptr=00007ffe56cc7120 nonnull=yes slot_rva=0x17120
NEW_9C0CE862 slot=3 ptr=00007ffe56cc7270 nonnull=yes slot_rva=0x17270
NEW_9C0CE862 slot=4 ptr=00007ffe56cc74c0 nonnull=yes slot_rva=0x174c0
NEW_9C0CE862 slot=5 ptr=00007ffe56cc7480 nonnull=yes slot_rva=0x17480
NEW_9C0CE862 slot=6 ptr=00007ffe56cc7150 nonnull=yes slot_rva=0x17150
NEW_9C0CE862 slot=7 ptr=00007ffe56cc7280 nonnull=yes slot_rva=0x17280
NEW_9C0CE862 slot=8 ptr=00007ffe56cc7290 nonnull=yes slot_rva=0x17290
NEW_9C0CE862 slot=9 ptr=00007ffe56cc72f0 nonnull=yes slot_rva=0x172f0
NEW_9C0CE862_QI_OLD_B00F21CD hr=0x80004002
OLD_B00F21CD hr=0x80004002
OLD_B00F21CD object=0000000000000000
probe_exit=0
```

`OneCoreUAPCommonProxyStub.dll` vtable-slot resolution showed slots 0-2 as
`IUnknown_{QueryInterface,AddRef,Release}_Proxy` and slots 3-9 as
`ObjectStublessClient3` through `ObjectStublessClient9` (10 entries total).
Disassembly of the host `SettingSyncHost.exe` and `SettingSyncCore.dll` showed
the same CLSID and new IID being used with vtable offsets `+0x18`, `+0x20`,
`+0x28`, `+0x38` that the Win8.1 explorer uses with the old IID.

Final ruling: a raw one-line IID remap is insufficient because
`CoCreateInstance` and `QueryInterface` for the old IID both return
`E_NOINTERFACE`. A hand-written old-IID proxy that creates the Win10 object
with `{9C0CE862-…}` and forwards the observed slots is required. Slot ordinals
are proven compatible; method names, signatures, and side effects are not, and
those methods were deliberately not called by the probe. Cost if wrong: a
signature mismatch could produce wrong behavior in the out-of-process Setting
Sync host, but cannot crash the wrapped explorer directly. That cost estimate
was **wrong**; section 10m.5 corrects it with live crash evidence. No Windows
8.1 shell success is claimed.

### 10m.5 Forwarding-proxy crash, root cause, and final activation shim

#### 10m.5.1 Regression: forwarding the observed slots crashed explorer

After implementing the forwarding proxy (ledger 128), the DLL/image were
rebuilt, patched, staged, and checked with this exact command:

```
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
$t='C:\Users\Ryzen\AppData\Local\Temp\opencode'
$repo='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION'
& $make all patch
Copy-Item "$repo\wrp81.dll" "$t\wrp81_sandbox\wrp81.dll" -Force
Copy-Item "$repo\explorer_wrp.exe" "$t\wrp81_sandbox\explorer.exe" -Force
Remove-Item "$t\wrp81_sandbox\wrp81.log" -ErrorAction SilentlyContinue
& "$t\test_explorer_real.exe" visual_check > (Join-Path $t 'visual_check_taskbar.txt') 2>&1
```

Exact observed output (selected lines from `visual_check_taskbar.txt`):

```
MAKE_PATCH_EXIT=0
FLAG_BYTE_BEFORE=0x01
CODE_BYTES_BEFORE=85 C0 74 54
REAL_VISUAL_EXIT=0
VISUAL_WAIT_RESULT=0x0
EXIT_PROCESS code=3221225477 (0xC0000005)
VISUAL_DESKTOP_ENUM_FAILED=2
VISUAL_CLASS Progman=ABSENT
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_ENUM_COUNTS top=0 child=0
FINAL visual_check exit=0xC0000005 exited=1 windows=0
FLAG_BYTE_AFTER=0x01
CODE_BYTES_AFTER=85 C0 74 54
```

The fresh `wrp81.log` ended with `wrp81: CoCreateInstance CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474} IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D} hr=0x00000000 ctx=taskbar-proxy` followed by `wrp81: setting-sync-task slot=03 forwarded`. Adding an after-call log line produced no `returned hr=...` line, and removing the logging entirely still produced `0xC0000005`. The fault is therefore inside the forwarded call into the Win10 object, not in proxy construction, `QueryInterface`, or the logging.

#### 10m.5.2 Isolation experiment: no-forward stub

The forwarding macro was temporarily changed to log the four raw arguments and
return `E_NOTIMPL` without touching the Win10 object, then rebuilt/patched and
run with the same command shape (output file `visual_check_noforward.txt`).
Exact observed output:

```
MAKE_PATCH_EXIT=0
VISUAL_WAIT_RESULT=0x102
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x60780 class=Progman title=Program Manager visible=0 rect=(0,0)-(1920,1080) rect_ok=1
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_ENUM_COUNTS top=13 child=3
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=13
```

Exact fresh log lines:

```
wrp81: CoCreateInstance CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474} IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D} hr=0x00000000 ctx=taskbar-proxy
wrp81: setting-sync-task slot=03 args=000000000307f970 000000000307f960 000000000307f800 000000000307f998 (no-forward)
wrp81: CoCreateInstance CLSID={660B90C8-73A9-4B58-8CAE-355B7F55341B} IID={934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} hr=0x00000000 ctx=proxy-start-menu-cache
```

Explorer passed four valid stack-buffer pointers to slot 3 and continued to
later activations. This isolates the root cause: the Win8.1 four-out-arg slot
ABI is not compatible with the Win10 `ISettingSyncTask` object at the same
slot index. A web search for the interface definition returned no method
signatures; the live probe resolved slots 3-9 to `ObjectStublessClient3`-`9`
in `OneCoreUAPCommonProxyStub.dll`. Correct forwarding cannot be established
from available evidence.

#### 10m.5.3 Final shim and GREEN test

The proxy was finalized as an activation shim: `Wrp81TryCreateTaskbarProxy`
still creates the Win10 object with `{9C0CE862-...}` and returns the old-IID
view (removing the `E_NOINTERFACE`), but each exposed method logs its four raw
args and returns `E_NOTIMPL` instead of forwarding. `tools/test_taskbar_com_proxy.cpp`
gained `taskbar-called-slots-safe`, which invokes vtable slots 3, 4, 5, and 7
with benign pointers and asserts `E_NOTIMPL`.

Exact command:

```
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all
& $make tools/test_taskbar_com_proxy.exe
& .\tools\test_taskbar_com_proxy.exe
```

Exact observed output:

```
MAKE_ALL_EXIT=0
BUILD_TEST_EXIT=0
PASS coinit
PASS load-dll
PASS install-symbol
PASS install-hooks
PASS taskbar-factory-symbol
PASS taskbar-proxy-intercept
PASS taskbar-proxy-no-recursion
PASS taskbar-qi-81
PASS taskbar-qi-unknown
PASS taskbar-qi-bad
PASS taskbar-vtable-0-through-7
PASS taskbar-called-slots-present
PASS taskbar-called-slots-safe
RESULT failures=0
TEST_EXIT=0
```

Full regression rerun with the corrected arguments gave `MAKE_ALL_EXIT=0`,
`COM_IID_EXIT=0`, `COM_REAL_EXIT=0`, `DLLMAIN_EXIT=0`, `LOAD_EXIT=0`,
`SETTINGSYNC_EXIT=0`, `PATCH_TEST_EXIT=0`, `DESKTOP_CHECK_EXIT=0`, and
`TASKBAR_EXIT=0`.

#### 10m.5.4 Final live visual evidence with the shim

Exact command (same shape as 10l.4, output file `visual_check_taskbar_final.txt`):

```
& $make all patch
Copy-Item "$repo\wrp81.dll" "$t\wrp81_sandbox\wrp81.dll" -Force
Copy-Item "$repo\explorer_wrp.exe" "$t\wrp81_sandbox\explorer.exe" -Force
Remove-Item "$t\wrp81_sandbox\wrp81.log" -ErrorAction SilentlyContinue
& "$t\test_explorer_real.exe" visual_check > (Join-Path $t 'visual_check_taskbar_final.txt') 2>&1
$bmp=Join-Path $t 'wrp81_sandbox\desktop_capture.bmp'
& "$t\analyze_bmp.exe" $bmp
```

Exact observed output:

```
MAKE_PATCH_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x12D40 callbacks_rva=0x1A000 callbacks_va=0x37A88A000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
FLAG_BYTE_BEFORE=0x01
CODE_BYTES_BEFORE=85 C0 74 54
REAL_VISUAL_EXIT=0
FLAG_BYTE_AFTER=0x01
CODE_BYTES_AFTER=85 C0 74 54
BMP_SIGNATURE=42 4D
BMP_SIZE=8294454
SIZE=1920x1080 BPP=32 COMPRESSION=0
TOTAL_PIXELS=2073600 NONBLACK=0 NONWHITE=2073600
UNIQUE_COLORS=1
NONBLACK_BBOX=(1920,1080)-(-1,-1)
ANALYZE_EXIT=0
```

Exact selected lines from `visual_check_taskbar_final.txt`:

```
VISUAL_WAIT_RESULT=0x102
VISUAL_STILL_RUNNING=1 after 8000ms
VISUAL_WINDOW level=0 parent=0x0 hwnd=0x60780 class=Progman title=Program Manager visible=0 rect=(0,0)-(1920,1080) rect_ok=1
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_CLASS WorkerW=FOUND
VISUAL_CLASS Start=ABSENT
VISUAL_CLASS Button=ABSENT
VISUAL_ENUM_COUNTS top=13 child=3
VISUAL_COM_LOG [4] wrp81: CoCreateInstance CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474} IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D} hr=0x00000000 ctx=taskbar-proxy
VISUAL_COM_ACTIVATIONS_END count=5
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=13
```

Comparison to the baseline in 10l.4: `top=13`, `child=3`, `Progman` found but
`visible=0`, `Shell_TrayWnd` absent, `NONBLACK=0`, `UNIQUE_COLORS=1` —
unchanged. The only difference is that the taskbar CLSID/IID activation now
reports `hr=0x00000000 ctx=taskbar-proxy` instead of `hr=0x80004002`.

#### 10m.5.5 Re-staged `dist` and direct-launch verification

Exact command:

```
& $make dist
$t='C:\Users\Ryzen\AppData\Local\Temp\opencode'
$dist='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\dist'
& "$t\test_dist_launch.exe" $dist 'explorer.exe'
& "$t\test_dist_launch.exe" $dist 'explorer_wrp.exe'
```

Exact observed output (selected):

```
MAKE_DIST_EXIT=0
DIST_FILE explorer.exe 2503168
DIST_FILE explorer.exe.local 0
DIST_FILE explorer_wrp.exe 2503168
DIST_FILE settingsyncpolicy.dll 38888
DIST_FILE wrp81.dll 192848
DIST_WAIT_RESULT=0x102
DIST_STILL_RUNNING=1 exit=0x0
DIST_WINDOW_COUNT=13
DIST_ORDINAL_DIALOG=0
FINAL dist_launch exit=0
DIST_EXPLORER_EXIT=0
DIST_WAIT_RESULT=0x0
DIST_STILL_RUNNING=0 exit=0x1
DIST_WINDOW_COUNT=0
DIST_ORDINAL_DIALOG=0
FINAL dist_launch exit=1
DIST_WRP_EXIT=1
```

The `dist\wrp81.log` after the `explorer_wrp.exe` run contained
`wrp81: CoCreateInstance CLSID={1F849CCE-2546-4B9F-B03E-4004781BDC40} IID={5AC8C8F7-1CC7-46CB-8D7D-3CF14B64868C} hr=0x80004002 ctx=real-CoCreateInstance`,
which is the separate pre-existing exit-1 path, not the taskbar CLSID.
`DIST_LOG_SETTINGSYNC=0` reflects the harness checking for an older
`SETTINGSYNCPOLICY.dll ordinal 3 stub` marker that this build does not emit.

Final ruling: the Setting Sync Task activation blocker is shimmed and the
forwarding crash is root-caused and avoided, but no window is visible and the
capture is uniformly black. `Shell_TrayWnd` is still absent on Windows 10 Pro
`10.0.19045`. **No Windows 8.1 shell success is claimed.**

#### 10n. ExplorerLauncher activation blocker: registry, disassembly, hooks, and shim

##### 10n.1 Registry and binary evidence for `{1F849CCE-...}`

Exact commands (read-only, no Windows 8.1 DLL was copied into an execution directory):

```
reg query "HKCR\CLSID\{1F849CCE-2546-4B9F-B03E-4004781BDC40}" /s /reg:64
reg query "HKCR\CLSID\{1F849CCE-2546-4B9F-B03E-4004781BDC40}" /s /reg:32
reg query "HKCR\Interface\{5AC8C8F7-1CC7-46CB-8D7D-3CF14B64868C}" /s /reg:64
reg query "HKCR\Interface\{5AC8C8F7-1CC7-46CB-8D7D-3CF14B64868C}" /s /reg:32
reg query "HKCR\Interface\{9B25C299-03B6-4A14-827D-095485D0C022}" /s /reg:64
```

Exact observed output (selected):

```
HKEY_CLASSES_ROOT\CLSID\{1F849CCE-2546-4B9F-B03E-4004781BDC40}
    (Default)    REG_SZ    CLSID_ExplorerLauncher

HKEY_CLASSES_ROOT\CLSID\{1F849CCE-2546-4B9F-B03E-4004781BDC40}\InProcServer32
    (Default)    REG_EXPAND_SZ    %SystemRoot%\system32\explorerframe.dll
    ThreadingModel    REG_SZ    Apartment

ERROR: The system was unable to find the specified registry key or value.
ERROR: The system was unable to find the specified registry key or value.

HKEY_CLASSES_ROOT\Interface\{9B25C299-03B6-4A14-827D-095485D0C022}
    (Default)    REG_SZ    IExplorerLauncher

HKEY_CLASSES_ROOT\Interface\{9B25C299-03B6-4A14-827D-095485D0C022}\ProxyStubClsid32
    (Default)    REG_SZ    {95E15D0A-66E6-93D9-C53C-76E6219D3341}
```

The old IID `{5AC8C8F7-1CC7-46CB-8D7D-3CF14B64868C}` has no registry key in
either view. The replacement IID `{9B25C299-03B6-4A14-827D-095485D0C022}` is
registered as `IExplorerLauncher`. CLSID bytes exist in Win10
`explorerframe.dll` at file offset `0x1E7C30` and `shell32.dll` at `0x676C18`;
the old IID bytes exist only in Win8.1 `explorer.exe` at `0xB7A38`.

Exact command and output for the Win8.1 activation call site:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1400a8270 --stop-address=0x1400a8380 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer.exe'
```

```
   1400a82c5: 4c 8d 0d 6c 03 01 00 lea r9,[rip+0x1036c]   # 0x1400b8638  (old IID)
   1400a82cc: 4c 8d 0d 95 03 01 00 lea rcx,[rip+0x10395]  # 0x1400b8668  (CLSID)
   1400a82d3: ff 15 d7 ee 0d 00     call QWORD PTR [rip+0xdeed7]  # 0x1401871b0 (CoCreateInstance)
   1400a82d9: 85 c0                 test eax,eax
   1400a831b: 48 8b 58 18           mov rbx,QWORD PTR [rax+0x18]   (vtable slot +0x18)
   1400a834d: ff d3                 call rbx
   1400a834f: ...                  common cleanup, calls IUnknown::Release at slot +0x10
```

The method return value is not tested; execution falls through to `Release`.
`RoGetActivationFactory` is imported from
`api-ms-win-core-winrt-l1-1-0.dll` (IAT `0x140188e00`) with a different IID
(`{1E1862E3-...}`), and `SHCoCreateInstance` is not imported at all
(`API SHCoCreateInstance count=0`).

##### 10n.2 `RoGetActivationFactory` and `SHCoCreateInstance` logging hooks

Added `Hooked_RoGetActivationFactory` and `Hooked_SHCoCreateInstance` in
`src/com_hooks.cpp`, setters for the real function pointers, and IAT patching in
`src/dllmain.cpp`. Both hooks only log and forward; they never synthesize an
activation. `SHCoCreateInstance` is tried by name and by shell32 ordinals 102
and 866.

Exact command:

```
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all patch
```

Exact observed output from `dist\wrp81.log` after launching `explorer_wrp.exe`:

```
iat: api-ms-win-core-com-l1-1-1.dll!CoCreateInstance old=00007ffe735819a0 new=00007ffe68953db0 writeback=ok
iat: api-ms-win-core-winrt-l1-1-0.dll!RoGetActivationFactory old=00007ffe73583720 new=00007ffe68954050 writeback=ok
iat: SHCoCreateInstance slot not found
```

Ruling: the WinRT hook is installed and working, but no
`RoGetActivationFactory` call occurs during either startup path; there is no
`SHCoCreateInstance` import slot to patch, and no `WindowsGetStringRawBuffer`
activation is observed. These hooks therefore record absence, not a new
blocker.

##### 10n.3 C++20 ExplorerLauncher IID-remap shim and GREEN test

Added `CLSID_ExplorerLauncher81`, `IID_Wrp81ExplorerLauncher81`,
`IID_Wrp81ExplorerLauncher10`, `IWrp81ExplorerLauncher` (3 IUnknown slots + 10
method slots), `Wrp81ExplorerLauncherProxy`, exported
`Wrp81TryCreateExplorerLauncherProxy`, and a `Hooked_CoCreateInstance` branch
logging `ctx=explorer-launcher-proxy`. The factory probes the Win10 replacement
IID once for the log and releases that object; it never forwards into it,
because the method signatures are private and the earlier ABI-mismatched
forwarding of another shell interface faulted (section 10m.5). Methods log all
eight raw x64 argument registers and return `E_NOTIMPL`.

Extended `tools/test_taskbar_com_proxy.cpp` with factory/QI/vtable/called-slot
checks. Exact command:

```
& $make all tests patch dist
& .\tools\test_taskbar_com_proxy.exe
```

Exact observed output: `MAKE_EXIT=0`, 22 `PASS` lines, including
`PASS explorer-launcher-intercept`, `PASS explorer-launcher-qi-81`,
`PASS explorer-launcher-vtable-0-through-12`, and
`PASS explorer-launcher-called-slot-safe`; `RESULT failures=0`, `TEST_EXIT=0`.

##### 10n.4 Live activation: the E_NOINTERFACE is gone

Exact command:

```
& "$t\test_dist_launch.exe" $dist 'explorer_wrp.exe'
```

Exact observed output:

```
DIST_WAIT_RESULT=0x0
DIST_STILL_RUNNING=0 exit=0x1
DIST_WINDOW_COUNT=0
DIST_ORDINAL_DIALOG=0
FINAL dist_launch exit=1
DIST_WRP_EXIT=1
```

Exact `dist\wrp81.log` lines:

```
wrp81: explorer-launcher win10-IID probe hr=0x00000000
wrp81: CoCreateInstance CLSID={1F849CCE-2546-4B9F-B03E-4004781BDC40} IID={5AC8C8F7-1CC7-46CB-8D7D-3CF14B64868C} hr=0x00000000 ctx=explorer-launcher-proxy
wrp81: explorer-launcher slot=03 args=00007ff684a18658 0000000000d3c380 0000000000000000 0000000000000000 000000000000000a 0000000000000000 00007ff684ad2e00 0000000000000110 stub=E_NOTIMPL
```

The first argument `00007ff684a18658` matches the static string VA
`explorer+0xb8658` used at `explorer+0xa833a`; the fifth argument is `0xa`,
matching the static `mov DWORD PTR [rbp+0x30],0x68` / `lea r8d,[rdx+0x60]`
setup. The remap fixed the activation, but the process still exits 1 with zero
windows. An A/B build changing only the stub return from `E_NOTIMPL` to `S_OK`
produced identical `DIST_STILL_RUNNING=0 exit=0x1`, `DIST_WINDOW_COUNT=0`; that
temporary change was reverted and the final build uses `E_NOTIMPL`.

##### 10n.5 Final `visual_check` and staged `dist` evidence

Exact commands:

```
(Get-Item -LiteralPath "$repo\src\com_hooks.cpp").LastWriteTime = Get-Date
& $make all tests patch dist
& "$repo\tools\test_taskbar_com_proxy.exe"
Copy-Item "$repo\wrp81.dll" "$t\wrp81_sandbox\wrp81.dll" -Force
Copy-Item "$repo\explorer_wrp.exe" "$t\wrp81_sandbox\explorer.exe" -Force
& "$t\test_explorer_real.exe" visual_check
& "$t\analyze_bmp.exe" "$t\wrp81_sandbox\desktop_capture.bmp"
& "$t\test_dist_launch.exe" $dist 'explorer_wrp.exe'
Remove-Item -LiteralPath (Join-Path $dist 'wrp81.log')
& "$t\test_dist_launch.exe" $dist 'explorer.exe'
```

Exact observed output (selected):

```
MAKE_EXIT=0
PROXY_TEST_EXIT=0
VISUAL_CHECK_EXIT=0
VISUAL_WAIT_RESULT=0x102
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_CLASS WorkerW=FOUND
VISUAL_ENUM_COUNTS top=13 child=3
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=13
SIZE=1920x1080 BPP=32 COMPRESSION=0
TOTAL_PIXELS=2073600 NONBLACK=0 NONWHITE=2073600
UNIQUE_COLORS=1
ANALYZE_EXIT=0
DIST_WRP_EXIT=1
DIST_WAIT_RESULT=0x102
DIST_STILL_RUNNING=1 exit=0x0
DIST_WINDOW_COUNT=13
DIST_ORDINAL_DIALOG=0
FINAL dist_launch exit=0
DIST_EXPLORER_EXIT=0
```

The sandbox and staged `explorer.exe` paths still report `Progman` with
`visible=0`, no `Shell_TrayWnd`, and a uniformly black capture. The sandbox log
contains no `explorer-launcher` line because that process is named
`explorer.exe`; the `explorer_wrp.exe` name takes the launcher code path which
now succeeds at activation but still exits 1.

Final ruling: the `{1F849CCE-...}` `E_NOINTERFACE` is shimmed and the exact
`explorer+0xa82d3` slot is reached safely, but neither `Shell_TrayWnd` appears
nor does `Progman` become visible. **No Windows 8.1 shell success is claimed.**

#### 10o. Tray teardown root cause: host `user32`/`win32k` destroys the window in-call

This section closes the teardown investigation that began in 10n. The target
question was whether a wrapper-side usermode hook can keep the first
`Shell_TrayWnd` alive, or whether the destruction is performed by the Windows 10
host itself.

##### 10o.1 USER32 indirect-call mapping (rules out the `NtUserMessageCall` theory)

Exact command used to map the `USER32` import pointers observed in the
`SendMessageTimeoutW`/`CallWindowProcW` stacks:

```
$od='C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe'
$out=& $od -p 'C:\Users\Ryzen\AppData\Local\Temp\opencode\user32_host.dll' 2>$null
foreach($a in @('00094108','00093cf0')){
  'ADDR ' + $a
  $out | Select-String -Pattern $a -Context 0,2 | ForEach-Object { $_.Line.Trim() }
}
```

Exact observed output:

```
ADDR 00094108
00094108  <none>  0439  NtUserMessageCall
ADDR 00093cf0
00093cf0  <none>  0330  NtUserCreateWindowEx
```

The `SendMessageTimeoutW` and `CallWindowProcW` call sites both load
`QWORD PTR [rip+...] # 0x180094CB0` (`USER32+0x94CB0`), not the `NtUserMessageCall`
slot at `USER32+0x94108`. This explains why the installed `NtUserMessageCall`
probe logged `NTMSG_COUNT=0`: the message path goes through a different pointer.

##### 10o.2 The `USER32+0x94CB0` pointer is `ntdll!RtlRetrieveNtUserPfn`; patching it is unsafe

A temporary log-only thunk was installed at `USER32+0x94CB0` after the file image
suggested it pointed to `USER32+0x39440`. At runtime the slot actually held
`ntdll.dll+0x8CD10`. Exact command used to resolve that address:

```
$od='C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe'
$out=& $od -p "$env:WINDIR\System32\ntdll.dll" 2>$null
# export-table scan mapped 0x8CD10 to RtlRetrieveNtUserPfn
```

Exact observed hook lines from the crashed run:

```
iat: USER32+0x94CB0 callback old=0x7FFE7561CD10 (ntdll.dll+0x8CD10)
iat: USER32+0x94CB0 callback probe installed
```

and the resulting `VISUAL_EXIT=0`, `VISUAL_WAIT_RESULT=0x0`, `Progman=ABSENT`,
`FINAL visual_check exit=0xC0000005 exited=1 windows=0`. Patching a runtime
`ntdll` function-pointer slot corrupted the syscall thunk path and crashed the
process before any window existed. Ruling: `USER32+0x94CB0` is the
`RtlRetrieveNtUserPfn` indirection used to fetch win32k syscall entry points,
not a message callback. The whole probe was reverted; a clean rebuild reported
`MAKE_EXIT=0`, `ERRORS=0`, `WARNINGS=0`. No production code retains this change.

##### 10o.3 `SHCORE+0x2BE70` is a task/async wrapper, not a second creator

Exact command:

```
$od='C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe'
& $od -d -M intel --start-address=0x18002BBD0 --stop-address=0x18002BEB0 "$env:WINDIR\System32\SHCORE.dll"
```

The frame at `SHCORE+0x2BE70` is inside the unnamed code region beginning at
`SHCORE+0x2BBD0`, which loops over an array calling an indirect worker
(`call QWORD PTR [rip+...] # 0x180083798`) and calling `FreeLibraryAndExitThread`
(`0x1800830B8`). It is a shell task/async dispatch wrapper beneath
`explorer+0x3BC36`, not a distinct tray-creation site.

##### 10o.4 Decisive runtime evidence (clean reverted build, fresh log)

Exact commands:

```
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new()
$t='C:\Users\Ryzen\AppData\Local\Temp\opencode'
$repo='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION'
Copy-Item "$repo\wrp81.dll" "$t\wrp81_sandbox\wrp81.dll" -Force
Copy-Item "$repo\explorer_wrp.exe" "$t\wrp81_sandbox\explorer.exe" -Force
Remove-Item -LiteralPath "$t\wrp81_sandbox\wrp81.log" -ErrorAction SilentlyContinue
& "$t\test_explorer_real.exe" visual_check > (Join-Path $t 'baseline_visual.txt') 2>&1
```

Host taskbar check (same session, exact command):

```
Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices;
  public class W {
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string n);
    [DllImport("user32.dll")] public static extern IntPtr GetShellWindow();
  }'
'HOST_FINDTRAY=' + [W]::FindWindow('Shell_TrayWnd',$null)
'HOST_SHELLWINDOW=' + [W]::GetShellWindow()
```

Exact observed output:

```
HOST_FINDTRAY=65850
HOST_SHELLWINDOW=65936
```

Fresh `visual_check` output (selected):

```
VISUAL_WAIT_RESULT=0x102
VISUAL_STILL_RUNNING=1 after 8000ms
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_CLASS WorkerW=FOUND
VISUAL_CLASS Start=ABSENT
VISUAL_CLASS Button=ABSENT
VISUAL_ENUM_COUNTS top=13 child=3
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=13
```

Fresh sandbox log, exact teardown sequence (pid=6348 tid=10736), verbatim:

```
wrp81: guard CreateWindowExW class-state class=Shell_TrayWnd found=49373 wndproc=00007ff751231160 style=0x00000008 extra=8
wrp81: guard CreateWindowExW pre-call rva=0x5FAC5 class=Shell_TrayWnd
wrp81: guard CreateWindowExW object-map class=Start lpParam=00007ff7513a1a90 ...
wrp81: vtentry obj=... hwnd=0000000000240644 msg=0x0090 wp=0x0 lp=0x0 caller_rva=0x11DA
wrp81: guard DefWindowProcW caller_rva=0x12FFC hwnd=0000000000240644 msg=0x0090 wp=0x0 lp=0x0 -> 0
wrp81: vtentry obj=... hwnd=0000000000240644 msg=0x0002 wp=0x0 lp=0x0 caller_rva=0x11DA
wrp81: wm-destroy-branch object=... msg=0x2 sixth=0x240644
wrp81: cleanup-enter object=... hwnd8=0000000000240644 startHwnd428=0000000000040658 ...
wrp81: cleanup-stack count=16 rvas: 0x5930D 0x11DA 0x5FAC5 0x3C503 0x3BC36
wrp81: ntuser-destroy hwnd=0000000000040658 class=Start caller=...
wrp81: guard DestroyWindow hwnd=0000000000040658 caller_rva=0x596D6 -> 1 err=0
wrp81: post-quit caller_rva=0x59742 code=0
```

The `NtUserDestroyWindow` hook in the same run logged `Start`, `WorkerW`, and
`OleMainThreadWndClass`, but never `Shell_TrayWnd`, and no usermode
`DestroyWindow(Shell_TrayWnd)` appears anywhere in the trace.

##### 10o.5 Ruling

`0x0090` is `WM_UAHDESTROYWINDOW`, a pre-destroy notification handled by
`DefWindowProcW` (web references retained in the checklist). It is a symptom,
not the trigger: a prior experiment suppressed `0x0090` on `Shell_TrayWnd` and
`WM_DESTROY` still followed (`UAH_SUPPRESS_COUNT=1`,
`WM_DESTROY_BRANCH_COUNT=1`, `CLEANUP_COUNT=1`), and that experiment was
reverted. The current fresh log shows the window receives `0x0090` and
`WM_DESTROY` synchronously inside the first `CreateWindowExW` at
`explorer+0x5FAC5`, with no usermode destroy call from the wrapped explorer.

Conclusion: the Windows 10 Pro `10.0.19045` host's `user32`/`win32k` window
manager destroys the Win8.1 explorer's `Shell_TrayWnd` internally during
`CreateWindowExW`, most likely because a taskbar/shell window already exists on
the host (`FindWindow("Shell_TrayWnd")=65850`, `GetShellWindow()=65936`). The
wrapped explorer's usermode cleanup (`0x140059320`) is downstream of that
`WM_DESTROY` and only tears down the `Start` child and quits the message loop.

Because the destruction originates inside the host kernel/user32 and is not
cancelled by the window procedure's return value, **there is no safe minimal
usermode hook point that can keep this window alive**. Patching `USER32`
internals was attempted and crashed the process; suppressing `0x0090` did not
help. No production fix is applied for the tray. The wrapper's verified scope
remains: Win8.1 explorer loads, reaches OEP, creates `Progman`/`WorkerW`
objects, and survives on the isolated desktop with all COM activation blockers
shimmed. On this Windows 10 host it does **not** render a visible taskbar or
desktop UI, and **no Windows 8.1 shell success is claimed**. A real Windows 8.1
x64 `explorer.exe` run would be required to test the shell on its native
`user32`/`win32k`, and none was performed.

---

#### 10p. Tray guard disassembly and live thread stacks at t=5000ms (2026-11-23)

##### 10p.1 Scope

This section closes the guard-condition question raised at the end of 10o and
records the live thread-stack sample requested for `visual_check`. The target
is the Win8.1 `explorer.exe` at `C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer.exe`.
No production source, DLL, `.def`, or `Makefile` was changed. Host is Windows
10 Pro `10.0.19045`; no Windows 8.1 shell success is claimed.

##### 10p.2 Static guard map (exact commands and observed outputs)

Full disassembly command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer.exe' > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\explorer_disasm.txt'
(Get-Content 'C:\Users\Ryzen\AppData\Local\Temp\opencode\explorer_disasm.txt').Count
(Get-Item 'C:\Users\Ryzen\AppData\Local\Temp\opencode\explorer_disasm.txt').Length
```

Observed:

```
DISASM_LINES=441312
DISASM_BYTES=50269926
```

UTF-16 string locator command (helper `find_utf16.ps1`) and result:

```
Shell_TrayWnd OFFSET=0x75218 RVA=0x75E18 VA=0x140075E18
Progman       OFFSET=0x78880 RVA=0x79480 VA=0x140079480
```

`Shell_TrayWnd` has six xrefs; `Progman` has one. The tray-creation chain is:

```
14003ba5e: cmp  QWORD PTR [rip+0x1356d3],rbx        # 0x140171138
14003ba67: call 0x14003c13c
14003ba6c: test eax,eax
14003ba6e: je   0x14003bac4                        <-- desktop-creation gate (already patched 74 54 -> 90 90)
14003ba99: lea  rcx,[rip+0x135cf8]                  # 0x140171798
14003baa0: call QWORD PTR [rip+0x14ce8a]            # 0x140188930 = SHELL32.dll!ordinal#200
14003bc31: call 0x14003c378
...        -> 0x14005FAC5 CreateWindowExW wrapper (class=Shell_TrayWnd)
```

Exact IAT map lines from `explorer_iat_map.txt`:

```
0x1401871B0 api-ms-win-core-com-l1-1-1.dll!CoCreateInstance
0x140187DF8 USER32.dll!UpdateWindow
0x140187E58 USER32.dll!ShowWindow
0x140187F40 USER32.dll!FindWindowW
0x140188030 USER32.dll!PostMessageW
0x1401885C0 SHCORE.dll!SHCreateThread
0x140188930 SHELL32.dll!ordinal#200
```

Ruling on the two candidate gates:

1. `0x14003BA6E` is the desktop-creation gate after `call 0x14003C13C`
   (`SHCORE!SHCreateThread`). It was already patched in earlier work
   (`74 54` -> `90 90`) and is proven to reach `shell32!SHCreateDesktop`; it is
   not the tray's visibility gate. Do not re-fix it.
2. `0x14003AA25` is `FindWindowW(L"Shell_TrayWnd", NULL)` followed by
   `PostMessageW(hwnd, 0x5BD, 0, 0)` (IAT `0x140187F40` / `0x140188030`). It is
   a notification lookup, not a creation gate:

```
14003aa25: lea  rcx,[rip+0x3b3ec]        # 0x140075e18  ("Shell_TrayWnd")
14003aa2c: xor  edx,edx
14003aa2e: call QWORD PTR [rip+0x14d50c] # 0x140187f40  FindWindowW
14003aa3f: mov  edx,0x5bd
14003aa47: call QWORD PTR [rip+0x14d5e3] # 0x140188030  PostMessageW
```

##### 10p.3 COM-guard ruling (ShowWindow flag, not visibility)

The `CoCreateInstance` at `0x14003BCFD` was resolved by decoding the two GUID
arguments at RVAs `0x767D8` (IID, `r9`) and `0x767E8` (CLSID, `rcx`). Exact
command and output:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\read_guid.ps1' -Path 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer.exe' -RVAs '767d8','767e8'
RVA=767d8 OFFSET=0x75BD8 GUID={D4DA5E6A-1A6C-4F28-B49E-BAE0ADAD3889} BYTES=6A 5E DA D4 6C 1A 28 4F B4 9E BA E0 AD AD 38 89
RVA=767e8 OFFSET=0x75BE8 GUID={7C27A1A1-0DA5-45AC-A3D2-4FE7CB7A40E8} BYTES=A1 A1 27 7C A5 0D AC 45 A3 D2 4F E7 CB 7A 40 E8
```

CLSID `{7C27A1A1-...}` is the "Immersive Settings Cache Standalone" object
(`twinui.dll` on Win8.1). Its registry key is absent on this host:
`reg query "HKCR\CLSID\{7C27A1A1-0DA5-45AC-A3D2-4FE7CB7A40E8}" /s /reg:64`
returned `ERROR: The system was unable to find the specified registry key or value.`

Exact disassembly at and after the call:

```
14003bcfd: call QWORD PTR [rip+0x14b4ad]   # 0x1401871b0 CoCreateInstance
14003bd03: test eax,eax
14003bd05: js   0x14003bd2c
14003bd1f: call rdi                        ; vtable slot 3 of the returned object
14003bd21: test eax,eax
14003bd23: sete cl
14003bd26: mov  BYTE PTR [rsi+0x3a6],cl     ; only this byte is set
14003bd2c: cmp  BYTE PTR [rsi+0x3a6],r12b
14003bd33: jne  0x14005bfb7                 ; -> edx=8 (SW_SHOWNA)
14003bd39: test BYTE PTR [rsi+0x78],0x2
14003bd3d: mov  edx,0x5                     ; SW_SHOW
14003bd42: jne  0x14005bfb7                 ; -> edx=8
14003bd48: mov  rcx,QWORD PTR [rsi+0x8]     ; hwnd
14003bd4c: call QWORD PTR [rip+0x14c106]   # 0x140187e58 ShowWindow
14005bfb7: mov  edx,0x8
14005bfbc: jmp  0x14003bd48
```

Ruling: the slot-3 result selects `ShowWindow(hwnd, 5)` (`SW_SHOW`) versus
`ShowWindow(hwnd, 8)` (`SW_SHOWNA`). Both are show commands on an existing
window; neither gates whether the window exists or is rendered. This is not a
tray creation/visibility gate. The COM shims remain stubs returning
`E_NOTIMPL`; forwarding previously produced `0xC0000005` (entry 129).

##### 10p.4 Live thread-stack sampler at t=5000ms

The harness `%TEMP%\opencode\test_explorer_real.cpp` was extended with a
`stacks` mode. At 5000ms it enumerates explorer threads via
`NtQuerySystemInformation(SystemProcessInformation)`, opens each with
`THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME`, calls `SuspendThread` +
`GetThreadContext(CONTEXT_FULL)`, reads 64 `RSP` slots and up to 16 `RBP`
frames with `ReadProcessMemory`, maps every RIP/return address to
`module+RVA` using `CreateToolhelp32Snapshot`, and always calls
`ResumeThread`. The 8000ms wait is split into 5000ms + 3000ms; the strict
timeout and `TerminateProcess` cleanup are unchanged.

Exact build command and output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -o 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.cpp' -lgdi32 -ladvapi32 -luser32 -lkernel32
BUILD_EXIT=0
```

Exact run command and output:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' visual_check stacks > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\thread_stacks_visual2.txt' 2>&1
RUN_EXIT=0
```

Selected exact observed lines:

```
MODE=visual_check
STACKS_ENABLED=1 CLEAN_NAME=0
PROCESS pid=12104 image=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\explorer.exe
VISUAL_SAMPLE_POINT=5000ms still_running=1
STACK_SAMPLE_BEGIN pid=12104 tick=64658046
STACK_SAMPLE_MODULES count=120
STACK_SAMPLE_END threads=21 sampled=21
VISUAL_WAIT_RESULT=0x102
VISUAL_STILL_RUNNING=1 after 8000ms
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_CLASS WorkerW=FOUND
VISUAL_ENUM_COUNTS top=13 child=3
VISUAL_TERMINATED=1
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=13
```

Representative sampled threads (verbatim):

```
STACK tid=22388 state=5 wait=13 prev_suspend=0 rip=0x00007FFE72C411C4 rip_desc=win32u.dll+0x11C4 [NtUserWaitMessage+0x14] rsp=0x000000000067F398 rbp=0x000000000067F4C0 rbx=0x00000000007EFB10 rsi=0x00000000007EFB10 rdi=0x0000000000000000 r12=0x0000000000000001
STACK_RSP tid=22388 idx=00 rsp+0x000 value=0x00007FFE74037B4C ret=1 desc=SHELL32.dll+0x77B4C
STACK_RSP tid=22388 idx=22 rsp+0x0B0 value=0x00007FF6E8CC8498 ret=1 desc=explorer.exe+0x58498
STACK tid=15620 state=5 wait=6 prev_suspend=0 rip=0x00007FFE72C4A124 rip_desc=win32u.dll+0xA124 [NtUserMsgWaitForMultipleObjectsEx+0x14] rsp=0x000000000240F998 rbp=0x0000000000000000 r12=0x0000000000000000
STACK_RSP tid=10832 idx=17 rsp+0x088 value=0x00007FF6E8CAD360 ret=0 desc=explorer.exe+0x3D360
STACK_RSP tid=10832 idx=20 rsp+0x0A0 value=0x00007FF6E8CA92AE ret=1 desc=explorer.exe+0x392AE
STACK_RSP tid=3340 idx=06 rsp+0x030 value=0x00007FF6E8CA84F3 ret=1 desc=explorer.exe+0x384F3
STACK_RSP tid=3340 idx=14 rsp+0x070 value=0x00007FF6E8CADB36 ret=1 desc=explorer.exe+0x3DB36
```

Ruling on the sample: all 21 threads are in `state=5` (waiting) at t=5000ms.
The main UI thread (tid 22388) is in `NtUserWaitMessage` with `SHELL32.dll`
return addresses; the other threads are in `ZwWaitForWorkViaWorkerFactory`,
`NtUserMsgWaitForMultipleObjectsEx`, `ZwDelayExecution`, or
`ZwWaitForSingleObject`. **No thread has RIP or a call-return address in
`explorer+0x3Cxxx` (tray creation) or `explorer+0x5FAC5` (`CreateWindowExW`)
at 5000ms.** The tray creation/teardown therefore completed during startup,
well before the sample point, consistent with 10o. This sample found no live
gating check to patch.

##### 10p.5 Windhawk injection confound (new finding)

The module list from the same sample shows that the wrapped process is named
`explorer.exe`, so the host's Windhawk installation injects into it. Exact
observed lines include:

```
STACK_SAMPLE_MODULE [00] explorer.exe base=0x00007FF6E8C70000 size=0x262000
STACK_SAMPLE_MODULE [06] wrp81.dll base=0x00007FFE3ADA0000 size=0x2D000
STACK_SAMPLE_MODULE [21] SHELL32.dll base=0x00007FFE73FC0000 size=0x771000
STACK_SAMPLE_MODULE [38] windhawk.dll base=0x00007FFE36CC0000 size=0xF2000
STACK_SAMPLE_MODULE [39] win7-action-center-recreation_2.2.0_323982.dll base=0x00007FFE55310000 size=0x53000
STACK_SAMPLE_MODULE [56] local@cpl-reborn_1.1.3_463250.dll base=0x00007FFE57E40000 size=0x1A000
STACK_SAMPLE_MODULE [59] win7-display-control-panel-restorer_1.1.0_906781.dll base=0x00007FFE2A4D0000 size=0xF6000
STACK_SAMPLE_MODULE [64] win8-network-flyout-restorer_1.0.0_725634.dll base=0x00007FFE53B00000 size=0x44000
STACK_SAMPLE_MODULE [69] win8-charms-bar-recreation_1.0.0_169628.dll base=0x00007FFE2E120000 size=0x7E000
STACK_SAMPLE_MODULE [82] OldNewExplorer64.dll base=0x00007FFE36510000 size=0x44000
```

A control run was attempted with the target copied to `wrp81_target.exe` to
avoid name-based injection. Exact command and selected output:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' visual_check stacks clean_name > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\clean_name_stacks.txt' 2>&1
RUN_EXIT=0

MODE=visual_check
STACKS_ENABLED=1 CLEAN_NAME=1
PROCESS pid=4288 image=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\wrp81_target.exe
VISUAL_WAIT_RESULT=0x0
EXIT_PROCESS code=1 (0x00000001)
VISUAL_ENUM_COUNTS top=0 child=0
FINAL visual_check exit=0x00000001 exited=1 windows=0
```

The renamed target exits with code 1 before creating any window, so it is not
a valid Windhawk-free control. Disabling injection would require changing
Windhawk's host configuration (registry/file), which is outside the allowed
scope. `Get-WindowsOptionalFeature` for Windows Sandbox returned
`The requested operation requires elevation`, so an unprivileged Sandbox
control was not available. This confound is recorded as a limitation: the
10o teardown evidence still shows no usermode `DestroyWindow(Shell_TrayWnd)`
and a caller stack composed only of `explorer.exe` RVAs
(`0x5930D 0x11DA 0x5FAC5 0x3C503 0x3BC36`), but an injected module cannot be
excluded as an indirect influence on the host window manager.

##### 10p.6 Ruling

No gating check that controls tray creation or `ShowWindow(Progman, SW_SHOW)`
remains. The desktop-creation gate (`0x14003BA6E`) was already patched; the
`FindWindowW`/`PostMessageW` site (`0x14003AA25`) is a notification; and the
`CoCreateInstance` guard (`0x14003BCFD`) only selects `SW_SHOW` vs `SW_SHOWNA`.
The t=5000ms sample shows no thread in the creation path, confirming teardown
happened during startup. Per systematic-debugging Phase 4.5 (three prior
attempts: USER32 thunk patch crashed, `0x0090` suppression was inert, desktop
gate patch reached `SHCreateDesktop` but left the tray absent), the architecture
of forcing a Win8.1 shell to render on this Win10 host is not sound. **No
minimal production fix is applied. No Windows 8.1 shell success is claimed.**

#### 10q. Windhawk paused: narrow tray lifecycle hooks and fresh isolation evidence

This section records the four requested steps after the host reported that
Windhawk had been paused. All live execution stayed inside
`test_explorer_real.exe`'s isolated `CreateDesktop` desktop under
`C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\`. No host service,
`C:\Windows`, `System32`, or registry value was modified.

##### 10q.1 Step 1 — `windhawk.dll` absent, warning retained for `OldNewExplorer64.dll`

Read-only host process check. Exact command:

```
Get-Process -Name 'windhawk*' -ErrorAction SilentlyContinue | Select-Object Id,ProcessName,Path | Format-Table -AutoSize; if(-not (Get-Process -Name 'windhawk*' -ErrorAction SilentlyContinue)){ 'NO_WINDHAWK_PROCESS' }
```

Exact observed output:

```
NO_WINDHAWK_PROCESS
```

The same check was repeated after all live runs; exact output again:

```
NO_WINDHAWK_PROCESS
```

Live confirmation with the narrow-hook DLL built below. Exact command:

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' visual_check stacks > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\windhawk_final_stacks.txt' 2>&1
```

Exact selected output:

```
RUN_EXIT=0
MODE=visual_check
STACKS_ENABLED=1 CLEAN_NAME=0
VISUAL_SAMPLE_POINT=5000ms still_running=1
STACK_SAMPLE_MODULES count=95
STACK_SAMPLE_END threads=14 sampled=14
VISUAL_WAIT_RESULT=0x102
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_CLASS WorkerW=FOUND
VISUAL_CLASS Start=ABSENT
VISUAL_CLASS Button=ABSENT
VISUAL_ENUM_COUNTS top=8 child=3
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=8
```

Exact module-filter output for Windhawk-related names:

```
STACK_SAMPLE_MODULE [47] OldNewExplorer64.dll base=0x00007FFE36510000 size=0x44000
```

Ruling on step 1: `windhawk.dll`, `win7-action-center-recreation`,
`local@cpl-reborn`, `win7-display-control-panel-restorer`,
`win8-network-flyout-restorer`, and `win8-charms-bar-recreation` are gone from
`STACK_SAMPLE_MODULES` (120 modules in 10p → 95 now). `Shell_TrayWnd` is still
`ABSENT` with the same `VISUAL_WAIT_RESULT=0x102`, `top=8 child=3` shape as the
pre-hook run. **Warning, not action:** `OldNewExplorer64.dll` is still injected
into any process named `explorer.exe`, so this is not a fully injection-free
control. Per the host-protection rules, no host service or Windhawk/OldNewExplorer
configuration was changed to remove it.

##### 10q.2 Step 2 — narrow log-and-forward IAT hooks added

`src/dllmain.cpp` lines 146-313 add three log-only IAT hooks:
`Wrp81LifecycleCreateWindowExW` (line 223), `Wrp81LifecycleShowWindow`
(line 258), and `Wrp81LifecycleDestroyWindow` (line 286). Each resolves its
caller return address with `GetModuleHandleW` + `GetNtHeaders` to
`explorer.exe+0x...`, `shell32.dll+0x...`, `explorerframe.dll+0x...`,
`user32.dll+0x...`, or `wrp81.dll+0x...`; logs only when `lpClassName` (create)
or `GetClassNameW(hwnd)` (show/destroy) is exactly `L"Shell_TrayWnd"` or
`L"Progman"`; captures `GetLastError()` immediately after the real API; and
returns the real result unchanged. The create hook also records `preErr` after
`SetLastError(0)` before the real call so `err=183` cannot be a stale value.
Lines 922-961 install these hooks in place of the previous verbose guard hooks
for the same three slots; the true pointers still go to
`Wrp81SetRealShellGuardApis`, so all other diagnostics are unchanged. This is
instrumentation only — no window is created, hidden, or destroyed differently.

Exact build command and observed output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all tests patch 2>&1
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def
make: Nothing to be done for 'tests'.
.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
PATCH: TLS_PATCH=OK tls_rva=0x1A4C0 callbacks_rva=0x23000 callbacks_va=0x37A893000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
MAKE_ALL_TESTS_PATCH_EXIT=0
```

No compiler warning or error was emitted. `wrp81.def` and `Makefile` were not
changed.

##### 10q.3 Step 3 — fresh `visual_check` and exact window lifecycle

Exact staging/run command:

```
$repo='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION'; $t='C:\Users\Ryzen\AppData\Local\Temp\opencode'; $s=Join-Path $t 'wrp81_sandbox';
Copy-Item (Join-Path $repo 'wrp81.dll') (Join-Path $s 'wrp81.dll') -Force;
Copy-Item (Join-Path $repo 'explorer_wrp.exe') (Join-Path $s 'explorer.exe') -Force;
Remove-Item -LiteralPath (Join-Path $s 'wrp81.log') -ErrorAction SilentlyContinue;
& (Join-Path $t 'test_explorer_real.exe') visual_check > (Join-Path $t 'lifecycle_final_visual.txt') 2>&1
```

Exact observed `visual_check` output:

```
RUN_EXIT=0
MODE=visual_check
VISUAL_WAIT_RESULT=0x102
VISUAL_STILL_RUNNING=1 after 8000ms
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_CLASS WorkerW=FOUND
VISUAL_CLASS Start=ABSENT
VISUAL_CLASS Button=ABSENT
VISUAL_ENUM_COUNTS top=8 child=3
VISUAL_CAPTURE_ERROR_STAGE=2
VISUAL_CAPTURE_ERROR=87
VISUAL_COM_ACTIVATIONS_BEGIN path=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\wrp81.log
VISUAL_COM_ACTIVATIONS_END count=5
VISUAL_TERMINATED=1
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=8
```

The capture attempt in this final run failed at stage 2 with error 87 and wrote
`VISUAL_CAPTURE_BYTES=0`; the immediately preceding run of the same rebuilt DLL
captured `desktop_capture.bmp` with `VISUAL_CAPTURE_BYTES=8294454`,
`VISUAL_CAPTURE_ERROR=0` (still `NONBLACK=0`, `UNIQUE_COLORS=1` as in 10l/10m).
This is a harness capture failure, not evidence of rendered UI.

Exact lifecycle lines copied from `wrp81.log` (selected):

```
[pid=16892 tid=17332] wrp81: guard RegisterClassW class=Shell_TrayWnd wndproc=00007ff7b77b1160 style=0x00000008 -> 49373 err=0
[pid=16892 tid=17332] wrp81: vtentry obj=00007ff7b7921670 hwnd=0000000000030340 msg=0x0090 wp=0x0 lp=0x0 caller_rva=0x11DA
[pid=16892 tid=17332] wrp81: guard DefWindowProcW caller_rva=0x12FFC hwnd=0000000000030340 msg=0x0090 wp=0x0 lp=0x0 -> 0
[pid=16892 tid=17332] wrp81: vtentry obj=00007ff7b7921670 hwnd=0000000000030340 msg=0x0002 wp=0x0 lp=0x0 caller_rva=0x11DA
[pid=16892 tid=17332] wrp81: wm-destroy-branch object=00007ff7b7921670 msg=0x2 third=0x2 fourth=0x0 fifth=0x0 sixth=0x30340
[pid=16892 tid=17332] wrp81: cleanup-enter object=00007ff7b7921670 hwnd8=0000000000030340 startHwnd428=00000000000500fe msg2c0=49376 msg3c0=49375
[pid=16892 tid=17332] wrp81: cleanup-stack count=16 rvas: 0x5930D 0x11DA 0x5FAC5 0x3C503 0x3BC36
[pid=16892 tid=17332] wrp81: lifecycle CREATE class=Shell_TrayWnd hwnd=0000000000000000 style=0x82000000 ex=0x00000180 caller=explorer.exe+0x5FAC5 preErr=183 err=183
[pid=16892 tid=17332] wrp81: ntuser-destroy hwnd=00000000000500fe class=Start caller=0x7FFE39F01E54
[pid=16892 tid=17332] wrp81: ntuser-destroy hwnd=00000000000600fe class=WorkerW caller=0x7FFE7403808C
[pid=16892 tid=17332] wrp81: ntuser-destroy hwnd=0000000000090122 class=OleMainThreadWndClass caller=0x7FFE73615681
[pid=16892 tid=9368] wrp81: guard CreateWindowInBand class=atom=49444 name=(null) style=0x80000000 ex=0x00000008 band=14 parent=0000000000000000 lpParam=00000000009dfcb0 -> 0000000000000000 err=5
```

Exact lifecycle line counts from the same log:

```
lifecycle CREATE=1
lifecycle SHOW=0
lifecycle DESTROY=0
```

The same fresh `visual_check stacks` run in 10q.1 produced the identical single
line with a different process/thread id:

```
[pid=368 tid=7072] wrp81: lifecycle CREATE class=Shell_TrayWnd hwnd=0000000000000000 style=0x82000000 ex=0x00000180 caller=explorer.exe+0x5FAC5 preErr=183 err=183
```

Interpretation, kept strictly to the evidence: pausing Windhawk alone did **not**
let `Shell_TrayWnd` survive. `RegisterClassW(L"Shell_TrayWnd")` succeeds and a
tray window object exists (`hwnd=0x30340` receives `0x0090` then `0x0002` and
drives the same `cleanup-stack` as 10o), but the narrow hook sees only one
`CreateWindowExW` retry: `caller=explorer.exe+0x5FAC5`, `hwnd=NULL`,
`preErr=183 err=183` (`ERROR_ALREADY_EXISTS`). There are no `lifecycle SHOW` or
`lifecycle DESTROY` lines because that retry never returns a usable tracked
hwnd. `NtUserDestroyWindow` still logs `Start`, `WorkerW`, and
`OleMainThreadWndClass`, never `Shell_TrayWnd`, matching 10o. The initial
successful creation of the tray object was reported by the pre-existing guard
probes (`RegisterClassW`, wndproc/vtentry messages, cleanup stack), **not** by a
second narrow `lifecycle CREATE` line; the narrow hook captured the retry only,
so it is not claimed to be a complete creation-to-teardown trace.

##### 10q.4 Step 4 — regression and ruling

Fresh full-suite verification after the hook change. Exact command:

```
$t='C:\Users\Ryzen\AppData\Local\Temp\opencode'; & 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all | Select-String -Pattern 'error|warning'; 'MAKE_ALL_EXIT=' + $LASTEXITCODE; & "$t\test_com_iid_remap.exe" | Select-String -Pattern 'RESULT'; 'COM_IID_EXIT=' + $LASTEXITCODE; & "$t\test_com_real.exe" | Select-String -Pattern 'PASS|FAIL|RESULT'; 'COM_REAL_EXIT=' + $LASTEXITCODE; & "$t\test_dllmain_real.exe" | Select-String -Pattern 'PASS|FAIL|RESULT'; 'DLLMAIN_EXIT=' + $LASTEXITCODE; & "$t\test_wrp81_load.exe" | Select-String -Pattern 'PASS|FAIL|RESULT|selftest|install|hr='; 'LOAD_EXIT=' + $LASTEXITCODE; & '.\tools\test_settingsync_policy.exe' '.\settingsyncpolicy.dll' | Select-String -Pattern 'RESULT|PASS|FAIL'; 'SETTINGSYNC_EXIT=' + $LASTEXITCODE; & '.\tools\test_delay_import_patch.exe' '.\explorer.exe' | Select-String -Pattern 'PATCH_RESULT|NEIGHBORS|DELAY_PATCH_EXIT'; 'PATCH_TEST_EXIT=' + $LASTEXITCODE; & '.\tools\test_desktop_creation_check.exe' '.\explorer.exe' | Select-String -Pattern 'PATCH_RESULT|NEIGHBORS|NON_EXPLORER|DESKTOP_CHECK_EXIT'; 'DESKTOP_CHECK_EXIT=' + $LASTEXITCODE; & '.\tools\test_taskbar_com_proxy.exe' | Select-String -Pattern 'PASS|FAIL|RESULT'; 'TASKBAR_EXIT=' + $LASTEXITCODE
```

Exact observed gate output:

```
MAKE_ALL_EXIT=0
RESULT failures=0
COM_IID_EXIT=0
PASS guid
PASS com-abi
COM_REAL_EXIT=0
PASS selftest
PASS selftest-log
PASS install
PASS failure-log
DLLMAIN_EXIT=0
PASS load
PASS exports
selftest=1 install=1
CoCreateInstance hr=0x800401F0
LOAD_EXIT=0
RESULT policy0=1 policy1=1
SETTINGSYNC_EXIT=0
PATCH_RESULT=1 BEFORE=000000014003d640 PREVIOUS=000000014003d640 AFTER=00007ffe34f714a0
NEIGHBORS_UNCHANGED=1
DELAY_PATCH_EXIT=0
PATCH_TEST_EXIT=0
PATCH_RESULT=1 BEFORE=74 54 AFTER=90 90
NEIGHBORS_UNCHANGED=1
CHECKING_NON_EXPLORER_HOST=00007ff6f2d40000
NON_EXPLORER_PATCH_RESULT=0
NON_EXPLORER_INSTALL_RESULT=0
DESKTOP_CHECK_EXIT=0
PASS coinit
PASS load-dll
PASS install-symbol
PASS install-hooks
PASS taskbar-factory-symbol
PASS taskbar-proxy-intercept
PASS taskbar-proxy-no-recursion
PASS taskbar-qi-81
PASS taskbar-qi-unknown
PASS taskbar-qi-bad
PASS taskbar-vtable-0-through-7
PASS taskbar-called-slots-present
PASS taskbar-called-slots-safe
PASS explorer-launcher-factory-symbol
PASS explorer-launcher-intercept
PASS explorer-launcher-no-recursion
PASS explorer-launcher-qi-81
PASS explorer-launcher-qi-unknown
PASS explorer-launcher-qi-bad
PASS explorer-launcher-vtable-0-through-12
PASS explorer-launcher-called-slot-present
PASS explorer-launcher-called-slot-safe
RESULT failures=0
TASKBAR_EXIT=0
```

Ruling: Windhawk is confirmed absent from the target process and its Win7/Win8
UI mods are gone, but `Shell_TrayWnd` remains absent and the only new caller
RVA for its failed `CreateWindowExW` retry is `explorer.exe+0x5FAC5` with
`err=183`. This adds no new usermode gate to patch, so no behavioral fix was
made; only the requested log-only instrumentation was added. Cost if wrong:
claiming a complete narrow lifecycle trace, or claiming an injection-free
control while `OldNewExplorer64.dll` is still loaded, would overstate the
evidence. **No Windows 8.1 shell success is claimed; host is Windows 10 Pro
`10.0.19045`.**

## 10r. WM_CREATE teardown and the D3D11 ruling (2026-11-23)

Static address map from the preserved disassembly artifacts
`explorer_disasm.txt`, `wmcreate_disasm.txt`, `wmcreate_disasm2.txt`,
`wmcreate_handler.txt`, `vtable_wndproc.txt`, `comcreate_b340.txt`,
`other_callers.txt`, `de50_all.txt`, `shutdown_seq.txt`, `db44_full.txt`, and
`failtargets.txt`:

- `RegisterClassW(L"Shell_TrayWnd")` is at `0x14003C378`; the class stores
  `lpfnWndProc=0x140001160`.
- The WndProc thunk `0x140001160` handles `WM_NCCREATE` at `0x14003C31D`.
  `WM_CREATE` (`msg==1`) dispatches at `0x14003C361` to `0x14003C190`.
- Handler `0x14003C190` calls `0x14003DE50`.
- `0x14003DE50` computes its return value at `0x14003DFB1` from `[rdi+0x3B0]`:
  `0` produces `-1`, nonzero produces `1`. The early failure target
  `0x1400C43FA` is `or rax,-1; jmp 0x14003DFC5`.
- `0x14003DFDC` calls `0x14003E0A8` and then `0x14003DB44`.
  `0x14003DB44` contains the `D3D11CreateDevice` call at `0x14003DBC6`.
- The tray `WM_DESTROY` path is `0x140059305` → cleanup `0x140059320`;
  `PostQuitMessage(0)` appears at `0x140059634` and `0x14005973C`.
- `0x14004CB20` creates a child window and sends `0x43F`, `0x401`, `0x417`;
  no caller to it appears in the captured stacks.

Exact evidence-gathering command:

```
Select-String -LiteralPath 'C:\Users\Ryzen\AppData\Local\Temp\opencode\d3dprobe_wrp81.log' -Pattern 'D3D11CreateDevice hooked|d3d11-create|cleanup-enter|post-quit|CREATE-FAIL-PROBE|create-fail-stack|lifecycle CREATE' | ForEach-Object { $_.Line }
```

The same command against
`C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\wrp81.log` produced
the same decisive lines. Exact observed output (pid=16000 tid=22344):

```
iat: D3D11CreateDevice hooked
wrp81: d3d11-create adapter=0000000000000000 driverType=5 flags=0x20 levels=0 sdk=7 hr=0x00000000 device=0000000003364e68 context=0000000000000000
wrp81: cleanup-enter object=00007ff735b71670 hwnd8=0000000000050240 startHwnd428=0000000000040346 field70=0000000000000000 field3b0=0000000000000000 msg2c0=49376 msg3c0=49375
wrp81: cleanup-stack count=16 rvas: 0x5930D 0x11DA 0x5FAC5 0x3C503 0x3BC36
wrp81: post-quit caller_rva=0x5963A code=0
wrp81: post-quit caller_rva=0x59742 code=0
wrp81: lifecycle CREATE class=Shell_TrayWnd name=(null) hwnd=0000000000000000 style=0x82000000 ex=0x00000180 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ff735a00000 param=00007ff735b71670 caller=explorer.exe+0x5FAC5 preErr=183 err=183
wrp81: lifecycle CREATE-FAIL-PROBE classFound=49511 classErr=183 wndProc=00007ff735a01160 classStyle=0x00000008 found=0000000000000000 findErr=183
wrp81: create-fail-stack count=7 rvas: wrp81.dll+0x1FC9 explorer.exe+0x5FAC5 explorer.exe+0x3C503 explorer.exe+0x3BC36 unmapped+0x7FFE73EDBE70 unmapped+0x7FFE739D7124 unmapped+0x7FFE755DCC91
```

The `D3D11CreateDevice` probe returned `hr=0x00000000` with a non-null device,
so that specific call is ruled out as the failing check. `field70=0` and
`field3b0=0` at cleanup entry prove `0x14003DE50` reached a failure path that
leaves `[obj+0x3B0]==0`; the earlier assumption that `0x14004DAE0` returned
NULL remains unproven. The `create-fail-stack` and `cleanup-stack` share the
same `0x5FAC5 → 0x3C503 → 0x3BC36` chain. `err=183` is still not decisive:
`SetLastError(0)` is called before the real `CreateWindowExW`, yet `postErr=183`
persists.

Exact final visual result after installing the log-only D3D11 hook:

```
VISUAL_WAIT_RESULT=0x102
VISUAL_CLASS Progman=FOUND
VISUAL_CLASS Shell_TrayWnd=ABSENT
VISUAL_ENUM_COUNTS top=15 child=5
VISUAL_CAPTURE_BYTES=8294454
VISUAL_CAPTURE_ERROR=0
FINAL visual_check exit=0xFFFFFFF0 exited=0 windows=15
```

Ruling: the exact failing API/check inside `0x14003DE50` / `0x14003DFDC` is
still unproven. D3D11 is eliminated; the remaining unexcluded region is the
later call sequence in `0x14003DB44` or the `0x14003E0A8` branch. No behavioral
fix is applied. Cost if wrong: claiming D3D11 as the root cause, or claiming a
complete creation-to-teardown trace from the narrow lifecycle hooks, would
misstate the evidence. **No Windows 8.1 shell success is claimed; host is
Windows 10 Pro `10.0.19045`.**

## 10s. Windows Sandbox workflow and clean-room reproduction (2026-11-23)

### 10s.1 Enablement status

Exact command:

```
$p='C:\Windows\System32\WindowsSandbox.exe'; 'SANDBOX_EXE_EXISTS=' + (Test-Path -LiteralPath $p); if(Test-Path -LiteralPath $p){ $i=Get-Item -LiteralPath $p; 'SANDBOX_EXE_SIZE=' + $i.Length; 'SANDBOX_EXE_VERSION=' + $i.VersionInfo.FileVersion }; try { $f=Get-WindowsOptionalFeature -Online -FeatureName 'Containers-DisposableClientVM' -ErrorAction Stop; 'FEATURE_STATE=' + $f.State } catch { 'FEATURE_QUERY_ERROR=' + $_.Exception.Message }
```

Exact observed output:

```
SANDBOX_EXE_EXISTS=True
SANDBOX_EXE_SIZE=846240
SANDBOX_EXE_VERSION=10.0.19041.4957 (WinBuild.160101.0800)
FEATURE_QUERY_ERROR=The requested operation requires elevation.
```

`dism.exe /Online /Get-FeatureInfo /FeatureName:Containers-DisposableClientVM`
also required elevation: `Error: 740`, `Elevated permissions are required to run
DISM.`, `DISM_EXIT=740`. Read-only CBS query found six
`Containers-DisposableClientVM*` packages, all `CurrentState=112` (installed);
`CmService Status=Running StartType=Automatic`, `HvHost Status=Running
StartType=Manual`; `systeminfo` reported `Hyper-V Requirements: A hypervisor has
been detected.` A minimal `.wsb` with a writable mapped folder and a logon
command created `MIN_SANDBOX_OK` in the mapped folder. Ruling: Windows Sandbox
is enabled in practice; no feature enablement or reboot was needed.

### 10s.2 Prepared files and build

Created `sandbox/wrp81_sandbox.wsb` mapping
`sandbox\payload` → `C:\wrp81_test` and `sandbox\output` → `C:\wrp81_out`,
both writable. Created `sandbox/run_wrp81_sandbox.ps1`, which is guarded by
`$env:USERNAME -ne 'WDAGUtilityAccount'`, stops Sandbox's own `explorer.exe`,
launches `C:\wrp81_test\explorer.exe`, kills any restarted stock explorer PIDs
that are not the target, enumerates windows with owner PIDs, captures the
screen, copies `wrp81.log`, and requests a clean sandbox shutdown. Added a
`sandbox-payload` Makefile target that copies only `explorer.exe`,
`wrp81.dll`, `settingsyncpolicy.dll`, and the runner script from `dist\`.

The first `.wsb` used `<Command>C:\wrp81_test\run_wrp81_sandbox.ps1</Command>`;
the launcher exited `0x800700C1` (`ERROR_BAD_EXE_FORMAT`) and no summary file
was written. The minimal `.wsb` proved the VM itself worked, so the command was
changed to `powershell.exe -NoProfile -ExecutionPolicy Bypass -File
C:\wrp81_test\run_wrp81_sandbox.ps1`; the full run then completed.

Exact build command:

```
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'; & $make dist; 'MAKE_DIST_EXIT=' + $LASTEXITCODE; & $make sandbox-payload; 'MAKE_SANDBOX_PAYLOAD_EXIT=' + $LASTEXITCODE
```

Exact observed output includes `MAKE_DIST_EXIT=0`, `MAKE_SANDBOX_PAYLOAD_EXIT=0`,
and payload inventory `explorer.exe 2503168`, `run_wrp81_sandbox.ps1 7503`,
`settingsyncpolicy.dll 38888`, `wrp81.dll 245028`. XML parse:
`WSB_XML_PARSE=1`, `MAPPED_FOLDERS=2`, `LOGON_COMMAND=powershell.exe -NoProfile
-ExecutionPolicy Bypass -File C:\wrp81_test\run_wrp81_sandbox.ps1`. Script
parse: `SCRIPT_PARSE_ERRORS=0`.

### 10s.3 Final sandbox run

Exact launch command:

```
$out='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output'; foreach($f in @('sandbox_summary.txt','desktop_capture.bmp','wrp81.log')){ Remove-Item -LiteralPath (Join-Path $out $f) -Force -ErrorAction SilentlyContinue }; $p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb"') -PassThru; ... wait for RUN_COMPLETE=1 ...
```

Exact observed output:

```
SANDBOX_LAUNCH_PID=7476
SANDBOX_COMPLETE=True
SANDBOX_HOST_STILL_RUNNING=1
```

The launcher subsequently exited; no Sandbox VM process remained. Exact
`sandbox_summary.txt` key lines:

```
SANDBOX_EXPLORER_BEFORE=3680
SANDBOX_EXPLORER_AFTER=
LAUNCH_PID=4800
OTHER_EXPLORER_PIDS=
TARGET_EXITED=0
WIN_ENUM ENUM_COUNTS top=22 child=3 visible_top=0 visible_child=0 target_windows=12
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=ABSENT
WIN_ENUM TRAY_OWNED_BY_TARGET=0
WIN_ENUM CLASS WorkerW=FOUND
CAPTURE_RESOLUTION=1520x774
CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp
CAPTURE_BYTES=4705974
CAPTURE_ERROR=0
LOG_COPY_BYTES=17939
TARGET_STOPPED=1
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
SHUTDOWN_REQUESTED=1
```

Exact `wrp81.log` key lines from the same run:

```
[pid=4800 tid=4804] iat: D3D11CreateDevice hooked
[pid=4800 tid=4888] wrp81: guard RegisterClassW class=Shell_TrayWnd wndproc=00007ff76a711160 style=0x00000008 -> 49296 err=0
[pid=4800 tid=4888] wrp81: d3d11-create adapter=0000000000000000 driverType=5 flags=0x20 levels=0 sdk=7 hr=0x00000000 device=00000000029d0958 context=0000000000000000
[pid=4800 tid=4888] wrp81: cleanup-enter object=00007ff76a881670 hwnd8=0000000000020114 startHwnd428=000000000003019e field70=0000000000000000 field3b0=0000000000000000 msg2c0=49284 msg3c0=49283
[pid=4800 tid=4888] wrp81: cleanup-stack count=16 rvas: 0x5930D 0x11DA 0x5FAC5 0x3C503 0x3BC36
[pid=4800 tid=4888] wrp81: post-quit caller_rva=0x5963A code=0
[pid=4800 tid=4888] wrp81: post-quit caller_rva=0x59742 code=0
[pid=4800 tid=4888] wrp81: lifecycle CREATE class=Shell_TrayWnd name=(null) hwnd=0000000000000000 style=0x82000000 ex=0x00000180 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ff76a710000 param=00007ff76a881670 caller=explorer.exe+0x5FAC5 preErr=183 err=183
[pid=4800 tid=4888] wrp81: lifecycle CREATE-FAIL-PROBE classFound=49296 classErr=183 wndProc=00007ff76a711160 classStyle=0x00000008 found=0000000000000000 findErr=183
[pid=4800 tid=4888] wrp81: create-fail-stack count=7 rvas: wrp81.dll+0x1FC9 explorer.exe+0x5FAC5 explorer.exe+0x3C503 explorer.exe+0x3BC36 ...
```

Exact BMP analysis command used `System.Drawing.Bitmap.GetPixel` over all
pixels; observed output:

```
BMP_SIZE=1520x774
UNIQUE_COLORS=1
NONBLACK_PIXELS=0
TOTAL_PIXELS=1176480
```

Ruling: a clean disposable Windows Sandbox, without host Windhawk or host
`sihost.exe`, reproduces the exact failure chain: tray class registers, the
tray window object is destroyed during the original `CreateWindowExW`, D3D11
succeeds, the retry returns NULL with `err=183`, `Shell_TrayWnd` is absent, and
the capture is uniformly black. This removes the host-injection confound but
does not identify the failing check. No behavioral fix is applied. Cost if
wrong: treating the first early run's stock-Sandbox `Shell_TrayWnd` as the
target's window would have been false; the owner-PID field now proves
`TRAY_OWNED_BY_TARGET=0` in that case and `Shell_TrayWnd=ABSENT` in the clean
run. **No Windows 8.1 shell success is claimed; no real Windows 8.1 x64
`explorer.exe` environment was available.**

## 10t. Proven root cause: dcomp ordinal drift (2026-11-23)

### 10t.1 Exact failing check

The missing `Shell_TrayWnd` is caused by a Windows 8.1 → Windows 10 import
ordinal drift. Windows 8.1 `explorer.exe` passes `DCompositionCreateDevice`-
shaped arguments through `dcomp.dll!ordinal#1017`. On the host's Windows 10
`dcomp.dll`, ordinal 1017 is a different function, which rejects the arguments
with `E_INVALIDARG (0x80070057)`. The negative HRESULT is tested at
`explorer.exe+0x14003DC34` (`test eax,eax; js 0x14003DCBC`) inside the
`Shell_TrayWnd` `WM_CREATE` handler, propagates as `-1` from `WM_CREATE`, and
makes `CreateWindowExW` destroy the just-created window and return NULL.

Static call chain (image base `0x140000000`, target `6.3.9600.17415`):

```
0x14003C2A7 call 0x14003DE50          ; WM_CREATE tray init
0x14003DE80 call 0x14003DFDC
0x14003DFF1 call 0x14003DB44          ; D3D/DXGI/DComp path
0x14003DBC6 call d3d11.dll!D3D11CreateDevice   ; succeeds, hr=0
0x14003DC04 call [vtable] QueryInterface(IID_IDXGIDevice) ; succeeds
0x14003DC2A call [0x140188CA0] dcomp.dll!ordinal#1017
             rcx=IDXGIDevice*, rdx=IID_IDCompositionDevice, r8=&out
0x14003DC34 test eax,eax; js 0x14003DCBC       ; hr=0x80070057 -> FAIL
0x14003DDEA -> ... -> 0x1400C43FA or rax,-1
0x14003C2F9 rax=-1                     ; WM_CREATE returns -1
```

### 10t.2 Fresh static verification (exact commands and output)

IAT slot check (current `dist\explorer.exe`):

```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\map_iat.ps1' -Path '...\dist\explorer.exe' -Addresses @('140188c90','140188ca0')
```

```
IMAGEBASE=0x140000000 STANDARD_DESCRIPTORS=70
0x140188c90 => d3d11.dll!D3D11CreateDevice
0x140188ca0 => dcomp.dll!ordinal#1017
```

Local `dcomp.dll` export table:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'C:\Windows\System32\dcomp.dll'
```

```
Ordinal Base 			1017
	[   0] +base[1017] 000b2130 Export RVA
	[   1] +base[1018] 000b21a0 Export RVA
	[   3] +base[1020] 00007d20 Export RVA
	[   4] +base[1021] 000664a0 Export RVA
	[   5] +base[1022] 0001ac90 Export RVA
	[   0] +base[1017]  0000 DCompositionAttachMouseDragToHwnd
	[   1] +base[1018]  0001 DCompositionAttachMouseWheelToHwnd
	[   3] +base[1020]  0002 DCompositionCreateDevice
	[   4] +base[1021]  0003 DCompositionCreateDevice2
	[   5] +base[1022]  0004 DCompositionCreateDevice3
```

Binary identity: `EXPLORER_FILEVERSION=6.3.9600.17415 (winblue_r4.141028-1500)`,
`DCOMP_FILEVERSION=10.0.19041.7802 (WinBuild.160101.0800)`.

Wrong function body at `0x1800B2130` (`DCompositionAttachMouseDragToHwnd`):

```
1800b214d: lea rdx,[rip+0xd401c]  # 0x180186170   ; IID_IDCompositionVisual
1800b2157: call QWORD PTR [rip+0xcd873]           ; QueryInterface
1800b215f: js 0x1800b2189
1800b2189: mov eax,0x80070057                     ; E_INVALIDARG
1800b2198: ret
```

GUID at `0x180186170` =
`F2011FDF-3A34-4EC6-AE59-2DDD1BC9B6A1` (`IID_IDCompositionVisual`), confirming
the first argument (`IDXGIDevice*`) is queried for the wrong interface. The
GUID passed by explorer at `explorer+0x77160` is
`C37EA93A-E7AA-450D-B16F9746CB0407F3` (`IID_IDCompositionDevice`), which is
exactly what the log records for the runtime call.

### 10t.3 Fresh runtime verification (exact commands and output)

I added a log-only IAT probe for `dcomp.dll!ordinal#1017` in `src/dllmain.cpp`
(`Hooked_DCompositionOrdinal1017`); it records the IID and HRESULT and forwards
the original call without changing behavior. Fresh build:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all patch dist sandbox-payload 2>&1
'MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=' + $LASTEXITCODE
```

```
MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0
SCRIPT_PARSE_ERRORS=0
```

Probe strings confirmed present in the rebuilt `sandbox\payload\wrp81.dll`
(`dcomp-ordinal-1017=True`, `dcomp.dll#1017 hooked=True`, `d3d11-create=True`).
Fresh sandbox launch (same `.wsb`, clean output dir):

```
'SANDBOX_LAUNCH_PID=' + $p.Id
'SANDBOX_COMPLETE=' + $complete
```

```
SANDBOX_LAUNCH_PID=20440
SANDBOX_COMPLETE=True
```

Decisive `wrp81.log` lines from PID 4796 (same run):

```
[pid=4796 tid=4800] iat: dcomp.dll#1017 old=00007ffae5b42130 writeback=ok
[pid=4796 tid=4800] iat: dcomp.dll#1017 hooked
[pid=4796 tid=4860] wrp81: guard RegisterClassW class=Shell_TrayWnd ... -> 49444 err=0
[pid=4796 tid=4860] wrp81: guard RegisterClassW class=Start ... -> 49445 err=0
[pid=4796 tid=4860] wrp81: d3d11-create ... hr=0x00000000 device=000000000358b1d8 context=0000000000000000
[pid=4796 tid=4860] wrp81: dcomp-ordinal-1017 device=000000000358a9e8 iid=C37EA93A-E7AA-450D-B16F9746CB0407F3 hr=0x80070057 out=0000000000000000
[pid=4796 tid=4860] wrp81: cleanup-enter ... field70=0000000000000000 field3b0=0000000000000000
[pid=4796 tid=4860] wrp81: cleanup-stack count=16 rvas: 0x5930D 0x11DA 0x5FAC5 0x3C503 0x3BC36
[pid=4796 tid=4860] wrp81: post-quit caller_rva=0x5963A code=0
[pid=4796 tid=4860] wrp81: lifecycle CREATE class=Shell_TrayWnd ... hwnd=0000000000000000 caller=explorer.exe+0x5FAC5 preErr=183 err=183
[pid=4796 tid=4860] wrp81: lifecycle CREATE-FAIL-PROBE classFound=49444 ... findErr=183
```

`sandbox_summary.txt` from the same run:

```
LAUNCH_PID=4796
OTHER_EXPLORER_PIDS=
TARGET_EXITED=0
WIN_ENUM ENUM_COUNTS top=22 child=3 visible_top=0 visible_child=0 target_windows=12
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=ABSENT
WIN_ENUM TRAY_OWNED_BY_TARGET=0
WIN_ENUM CLASS WorkerW=FOUND
CAPTURE_BYTES=4705974
CAPTURE_ERROR=0
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
SHUTDOWN_REQUESTED=1
```

### 10t.4 Ruling

The exact failing check is proven, not merely inferred: the runtime log shows
`D3D11CreateDevice` succeeding (`hr=0x00000000`) and the very next DirectComposition
call — `dcomp.dll!ordinal#1017` with `IID_IDCompositionDevice` — returning
`0x80070057` (`E_INVALIDARG`), immediately followed by the synchronous tray
`WM_DESTROY` cleanup, `CreateWindowExW` returning NULL, and `Shell_TrayWnd` absent
in a clean disposable Sandbox. The static ABI analysis identifies the mechanism:
ordinal 1017 on the host resolves to `DCompositionAttachMouseDragToHwnd`, which
queries its first argument for `IID_IDCompositionVisual` and fails, instead of
the intended `DCompositionCreateDevice` (ordinal 1020 on this host). `err=183` is
an artifact: the hook records `preErr=183` before the call, explicitly clears
last error, and the final `183` is left by the failing create/destroy path — it
is not the cause. Microsoft's archived `CreateWindowEx` troubleshooting article
confirms a `-1` `WM_CREATE` return destroys the window and that `GetLastError`
may be unrelated.

No behavioral fix has been applied; the probe is log-only. A fix would require
a deliberate decision on redirecting the ordinal-1017 import to the correct
`DCompositionCreateDevice` target, which changes behavior and is out of scope
for this root-cause task. **No Windows 8.1 shell success is claimed; the target
binary is Windows 8.1 `6.3.9600.17415` executed on Windows 10 `10.0.19045`
inside Windows Sandbox, not a real Windows 8.1 system.**

## 10u. REA-guided dcomp fix and second failure (2026-11-23)

### 10u.1 REA static analysis (Ghidra 12.2)

Target opened in REA: `explorer.exe`, SHA-256
`72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450`,
PE x86-64, file version `6.3.9600.17415`. Ghidra reported PDB `explorer.pdb`
(GUID `a3b18852-d76c-4ed3-9b4f-9cbaf751913b`, age 2) with load state unknown;
original symbols may be missing.

**Import inventory.** `inspect_pe_imports` (Evidence
`ev_876be73d9b04c2ee36853a430b674d551f49dac55847c9b06841767e67e87426`)
found exactly **one** `dcomp.dll` import and zero delay dcomp imports:

```
dll=dcomp.dll  ILT RVA=0x18b938  IAT RVA=0x188ca0
  function: ordinal=1017  name=null  iat_va=0x140188CA0
```

There is no secondary ordinal-only dcomp import to fix. 69 standard DLLs and
23 delay-load DLLs were inventoried.

**Export comparison.** `inspect_native_exports` on local
`C:\Windows\System32\dcomp.dll` (SHA-256
`810c376cda7092f614cdad4e3124b0f7dc21937df92232cd850dff31ce30a9b4`,
Evidence `ev_4dbd099775b2d569240bb1d75874be07a240679a14504b3190fd1bd7c6d8b098`)
returned, among 32 exports:

```
ordinal 1017 -> DCompositionAttachMouseDragToHwnd  @ 0x1800b2130
ordinal 1018 -> DCompositionAttachMouseWheelToHwnd @ 0x1800b21a0
ordinal 1019 -> forwarder win32u.NtCreateCompositionInputSink
ordinal 1020 -> DCompositionCreateDevice           @ 0x180007d20
ordinal 1021 -> DCompositionCreateDevice2          @ 0x1800664a0
ordinal 1022 -> DCompositionCreateDevice3          @ 0x18001ac90
```

**Caller verification.** `xrefs` (Evidence
`ev_1fd6bb465281a59c1f655e2bb1ac6e1d5c7d763fc222c5d7e96f0c598d5f95d4`)
returned a single reference to the IAT slot: `0x14003dc2a`.
`inspect_address_context` placed it in `FUN_14003db44` (body
`0x14003db44`–`0x14003de21`). `procedure_assembly` (Evidence
`ev_161728d726b86108790e3480ee69d2efd626f12eeeb8dd59bbecd72f8c7a7d26`)
showed the exact x64 fastcall setup:

```
0x14003dc1c: MOV R8, [RBP-0x29]              ; out pointer
0x14003dc1f: LEA RDX, [0x140077160]          ; IID_IDCompositionDevice
0x14003dc26: MOV RCX, [RBP-0x29]             ; IDXGIDevice*
0x14003dc2a: CALL [0x140188ca0]              ; dcomp.dll ordinal 1017
0x14003dc32: TEST EAX,EAX
0x14003dc34: JS 0x14003dcbc                  ; negative HRESULT -> failure
```

`procedure_pseudo_code` (Evidence
`ev_ffdbf8fa9102ce26e335e096de5f2d04743fc0844513f8c223cfdb7c5f58cadb`)
independently named the slot `DCompositionAttachMouseDragToHwnd(local_88,
&LAB_140077160, puVar1)` and showed the downstream chain: three
DirectComposition vtable calls (offsets `+0x30`, `+0x38`, `+0x18`), then
`CoCreateInstance(&DAT_140077170, 0, 1, &DAT_140073ec8, &local_88)`.

### 10u.2 Behavioral fix implemented

`src/dllmain.cpp`: replaced the log-only ordinal-1017 forwarder with a
behavioral shim. `ResolveDCompositionCreateDevice()` obtains
`GetModuleHandleW(L"dcomp.dll")` (falling back to `LoadLibraryW`) and caches
`GetProcAddress(hDcomp, "DCompositionCreateDevice")`. `Hooked_DCompositionOrdinal1017`
forwards the same 3-argument call to that name-resolved target and logs the
resolved address, IID, HRESULT and out pointer. The install block logs both
the drifted ordinal target and the by-name target. The IAT slot is still
patched at `0x140188CA0`; no whole DLL is shadowed and no other import is
changed, consistent with §10u.1 finding no other dcomp import.

Exact build command and output:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all patch dist sandbox-payload 2>&1
'MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=' + $LASTEXITCODE
```

```
PATCH: TLS_PATCH=OK tls_rva=0x1B880 callbacks_rva=0x24000 callbacks_va=0x37A894000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0
```

Rebuilt `wrp81.dll` size `245755`, with strings `DCompositionCreateDevice`,
`dcomp-ordinal-1017 -> DCompositionCreateDevice@`, and `patched drifted=`
all present.

### 10u.3 Sandbox runtime result — dcomp fixed, tray still fails

Fresh disposable Sandbox run (`SANDBOX_LAUNCH_PID=2684`,
`SANDBOX_COMPLETE=True`), target PID 4844. Exact `wrp81.log` lines:

```
[pid=4844 tid=4848] iat: dcomp.dll#1017 old=00007ffae5bd2130 writeback=ok
[pid=4844 tid=4848] iat: dcomp.dll#1017 patched drifted=00007ffae5bd2130 createDevice=00007ffae5b27d20
[pid=4844 tid=4848] iat: dcomp.dll#1017 hooked
[pid=4844 tid=4904] wrp81: d3d11-create ... hr=0x00000000 device=0000000002c3ed58
[pid=4844 tid=4904] wrp81: dcomp-ordinal-1017 -> DCompositionCreateDevice@00007ffae5b27d20 device=0000000002c3e568 iid=C37EA93A-E7AA-450D-B16F9746CB0407F3 hr=0x00000000 out=0000000002c71c20
[pid=4844 tid=4904] wrp81: cleanup-enter ... field70=0000000000000000 field3b0=0000000000000000
[pid=4844 tid=4904] wrp81: cleanup-stack count=16 rvas: 0x5930D 0x11DA 0x5FAC5 0x3C503 0x3BC36
[pid=4844 tid=4904] wrp81: lifecycle CREATE class=Shell_TrayWnd ... hwnd=0000000000000000 caller=explorer.exe+0x5FAC5 preErr=183 err=183
[pid=4844 tid=4904] wrp81: lifecycle CREATE-FAIL-PROBE classFound=49430 ... findErr=183
wrp81: CoCreateInstance CLSID={61625667-893E-4707-B925-A82B528C00B8} IID={22B3E85F-7280-49EE-BE04-99394C5DF367} hr=0x80040111 ctx=real-CoCreateInstance
```

`sandbox_summary.txt`:

```
LAUNCH_PID=4844
OTHER_EXPLORER_PIDS=
TARGET_EXITED=0
WIN_ENUM ENUM_COUNTS top=22 child=3 visible_top=0 visible_child=0 target_windows=12
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=ABSENT
WIN_ENUM TRAY_OWNED_BY_TARGET=0
CAPTURE_BYTES=4705974
CAPTURE_ERROR=0
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
```

**The specific §10t fix is verified**: the ordinal-1017 call now resolves
`DCompositionCreateDevice@0x...7d20` by name and returns `hr=0x00000000`
(previously `0x80070057`). **However, `Shell_TrayWnd` creation still fails.**
The next failing check is now exposed: the `CoCreateInstance` at decompiler
line 69 of `FUN_14003db44` returns `0x80040111`
(`CLASS_E_CLASSNOTAVAILABLE`) for CLSID
`{61625667-893E-4707-B925-A82B528C00B8}` (`APVisual`, implemented by
`C:\Windows\system32\twinui.dll`, read-only registry query) with IID
`{22B3E85F-7280-49EE-BE04-99394C5DF367}`. That negative HRESULT propagates
through the same `WM_CREATE = -1` path. A secondary, later failure
`CLSID={C2F03A33-...} IID={6D5140C1-...} hr=0x80040154`
(`REGDB_E_CLASSNOTREG`) also appears after the failed create.

Ruling: the dcomp ordinal-drift fix is correct and verified, but it is **not
sufficient** to make the Windows 8.1 shell work on this Windows 10 host. A
second compatibility break must be addressed before any shell-success claim.
No fix for the `APVisual` failure is applied. Cost if wrong: claiming shell
success from the dcomp HRESULT alone would be false — the observed window
enumeration and `lifecycle CREATE` line both show the tray still absent.
**No Windows 8.1 shell success is claimed; no real Windows 8.1 x64 system was
used.**

## 10v. APVisual CoCreateInstance failure — read-only REA investigation (2026-11-23)

Scope: read-only analysis only. No code, registry, or binary was modified. No
behavioral change was implemented in this pass.

### 10v.1 Full call chain in `FUN_14003db44` (Ghidra 12.2)

Evidence: `procedure_pseudo_code`
`ev_ffdbf8fa9102ce26e335e096de5f2d04743fc0844513f8c223cfdb7c5f58cadb` (112
lines); `procedure_assembly`
`ev_161728d726b86108790e3480ee69d2efd626f12eeeb8dd59bbecd72f8c7a7d26` (196
lines). The active target was `explorer.exe` SHA-256
`72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450`.

**Exactly one `CoCreateInstance` call exists in this function**, at
`0x14003dcf7`, through IAT slot `0x1401871b0` (REA import Evidence
`ev_876be73d9b04c2ee36853a430b674d551f49dac55847c9b06841767e67e87426` maps it
to `api-ms-win-core-com-l1-1-1.dll!CoCreateInstance`). A count of all
`CALL qword ptr [0x1401871b0]` instructions in the function body returned one
line. The later logged failure (`CLSID={C2F03A33-...}`, `hr=0x80040154`) is
therefore from a different call site outside `FUN_14003db44`.

Exact x64 call setup:

```
0x14003dce3: LEA R9, [0x140073ec8]        ; REFIID (out interface)
0x14003dcea: XOR EDX, EDX                 ; pUnkOuter = NULL
0x14003dcec: LEA R8D, [RDX+0x1]           ; dwClsContext = 1 (CLSCTX_INPROC_SERVER)
0x14003dcf0: LEA RCX, [0x140077170]       ; rclsid
0x14003dcf7: CALL qword ptr [0x1401871b0] ; CoCreateInstance
0x14003dcff: TEST EAX,EAX
0x14003dd01: JS 0x14003dde0               ; negative HRESULT -> failure
0x14003dcde: MOV [RSP+0x20], RAX          ; 5th arg: ppv = &local_88 ([RBP-0x29])
```

**GUIDs decoded from raw bytes** (`read_bytes`, 16 bytes at each data address;
GUID = Data1/Data2/Data3 little-endian, Data4 verbatim):

```
0x140077170 : 67 56 62 61 3e 89 07 47 b9 25 a8 2b 52 8c 00 b8
            = CLSID {61625667-893E-4707-B925-A82B528C00B8}  (APVisual)
0x140073ec8 : 5f e8 b3 22 80 72 ee 49 be 04 99 39 4c 5d f3 67
            = IID   {22B3E85F-7280-49EE-BE04-99394C5DF367}  (full IID recovered)
0x140077140 : 8d 46 f6 75 8e 1b 7c 44 9b c6 75 fe a8 0b 5b 25
            = IID   {75F6468D-1B8E-447C-9BC6-75FEA80B5B25}  (QI on dcomp device)
0x140077150 : fa 77 ec 54 77 13 e6 44 8c 32 88 fd 5f 44 c8 4c
            = IID   {54EC77FA-1377-44E6-8C32-88FD5F44C84C}  (IID_IDXGIDevice)
0x140077160 : 3a a9 7e c3 aa e7 0d 45 b1 6f 97 46 cb 04 07 f3
            = IID   {C37EA93A-E7AA-450D-B16F9746CB0407F3}  (IID_IDCompositionDevice)
```

The full requested IID is therefore
`{22B3E85F-7280-49EE-BE04-99394C5DF367}`. It matches the runtime log exactly.
No public documentation for this IID was found (two web searches); it is an
undocumented/internal Windows interface.

**Every vtable slot called on the returned interface `local_88`** (the
`APVisual` object), in execution order:

| Slot | Address | Arguments | Notes |
|------|---------|-----------|-------|
| indirect QI | via `RoGetAgileReference` in `FUN_14003e020` | see below | store helper, not a direct slot call |
| `+0x18` (index 3) | `0x14003dd88` `CALL RSI`, `RSI=[vtable+0x18]` | `(this, 0x0d, qiResult, IDCompositionVisual*)` | `RCX=local_88`, `RDX=0xd`, `R8=local_80`, `R9=*(param_1+0x68)` |
| `+0x28` (index 5) | `0x14003ddd2` `CALL RDI`, `RDI=[vtable+0x28]` | `(this, &local_60)` | input struct `local_60..local_48=0`, `local_40=0x1f`; no outputs read afterwards |
| `+0x10` (index 2, Release) | `0x14003dde4` via `FUN_140010820` | `(this)` | helper sets pointer to NULL then calls `[vtable+0x10]` |

Slot `+0x20` (index 4) is never called in this function but must exist as a
filler to preserve vtable layout.

The intervening calls before the `+0x18` method are on **other** objects, not
on `local_88`:

```
0x14003dd1c: CALL 0x140010adc  ; store helper (param_1+0x50, IID, local_88, 2)
0x14003dd59: CALL RBX          ; [vtable+0x00] on IDCompositionDevice:
                               ;   QueryInterface(IID 75F6468D-..., &local_80)
0x14003dd88: CALL RSI          ; APVisual vtable +0x18
0x14003ddd2: CALL RDI          ; APVisual vtable +0x28
```

**Critical hidden dependency.** `FUN_140010adc` → `FUN_140010b24` →
`FUN_140010b78` → `FUN_140010a08` (Evidence
`ev_63421c8703e9cdedadc91b49f184af969161c3a8f35a1d9cfbb1d6bc5f4418d7`,
`ev_cdfefe0f387bc71a31b4da78f00e41d83d64330b8c9d8604626496db7b1007cd`,
`ev_dad77d729db3aac5618b1255d40ebe0d61ef705fe26d56e3f642868516ad43c1`) with
flag `2` calls `FUN_14003e020`, which invokes
`RoGetAgileReference(0, IID, local_88, &agileRef)` (Evidence
`ev_663d1e07408532123780f7e863aada868c1ff0ba3dfb3b3d5d0c5d6ed6bf2522`). Its
HRESULT is returned all the way to `FUN_14003db44` and checked by
`if (-1 < iVar6)` at pseudo-code line 73. So making `CoCreateInstance` succeed
is necessary but **not sufficient**: `RoGetAgileReference` must also succeed
on the returned object. `FUN_140010820` (Evidence
`ev_0f5ef72cf578252a8dd61edeaebba3e56bd2fa8546f38efd785e709ed101108f`) is the
safe-release helper that calls `[vtable+0x10]`.

### 10v.2 Host registry and binaries

Exact command (read-only PowerShell) and observed output:

```powershell
foreach($g in @('{61625667-...}','{22B3E85F-...}',...)) {
  Test-Path "Registry::HKEY_CLASSES_ROOT\CLSID\$g"
  Test-Path "Registry::HKEY_CLASSES_ROOT\Interface\$g"
}
```

```
CLSID {61625667-893E-4707-B925-A82B528C00B8} EXISTS=True  DEFAULT=APVisual
       InProcServer32 DEFAULT=C:\Windows\system32\twinui.dll  ThreadingModel=Apartment
CLSID {22B3E85F-7280-49EE-BE04-99394C5DF367} EXISTS=False
CLSID {75F6468D-1B8E-447C-9BC6-75FEA80B5B25} EXISTS=False
HKCR\Interface: all five queried GUIDs EXISTS=False
```

Local `twinui` binaries (file metadata, exact observed):

```
C:\Windows\System32\twinui.dll          size=6341120  ver=10.0.19041.3636  sha256=384CF937...DE575D
C:\Windows\System32\twinui.appcore.dll  size=659968   ver=10.0.19041.7291  sha256=FA5B7296...77A7E75
C:\Windows\System32\twinui.pcshell.dll  size=6997504  ver=10.0.19041.7181  sha256=5B741C5B...1D12142
```

All three export `DllGetClassObject` (REA `inspect_native_exports` Evidence
`ev_cbe6a6d5482a572bffb0c203604ce7a992d8fee5dc2fc026f9f81908180e208b`,
`ev_2adfb3255a8a7d01f4cf0c03e4c157fe6aeeca6c9702451ef5c3e94c60288b86`,
`ev_3d2c9dc24b77f3db5dfd9e1ca94746788293512ceaea7058fd96bd9fc21e4743`).

**Byte-pattern search** for the 16-byte CLSID and the requested IID (PowerShell
Latin-1 string search over every byte):

```
System32\twinui.dll           : APVisual_CLSID=False  IID_22B3E85F=False
System32\twinui.appcore.dll   : APVisual_CLSID=False  IID_22B3E85F=False
System32\twinui.pcshell.dll   : APVisual_CLSID=False  IID_22B3E85F=False
                                (IID_75F6468D present at file offset 0x560D10)
scanned_file_count=3672  (entire C:\Windows\System32\*.dll)
  -> HIT lines for APVisual_CLSID / IID_22B3E85F: none
WinSxS twinui.dll 10.0.19041.7802 : APVisual_CLSID=False  IID_22B3E85F=False
```

The registered CLSID has no implementation in any local Windows 10 binary — it
is a stale Windows 8.1 registry entry. A web search confirmed `APVisual`
`{61625667-...}` is documented as a Windows 8.1 `twinui.dll` class.

**Windows 8.1 twinui.dll availability.** None in the project workspace or
`sandbox/payload`/`dist`. A read-only filesystem search found
`C:\Users\Ryzen\Desktop\WIN81SHELL\orig_win81_dumps\twinui.dll` version
`6.3.9600.17415` — but that path is inside the directory that AGENTS.md
explicitly forbids using/copying/adapting. It was NOT opened, copied, or used,
and option (b) below is therefore unavailable within the project rules.

### 10v.3 Why `hr=0x80040111` — Win10 twinui.dll proof

REA/Ghidra on `C:\Windows\System32\twinui.dll` SHA-256
`384cf937...de575d`. `DllGetClassObject` at `0x180054c80` (Evidence
`ev_696c441f89e1fb0d1a5ee6c86582f7a335ad4694c830c669da14dfbadf95e352`,
assembly `ev_4bc37326b68b6e7faca9fa12ef625335ca2b7831acfe1caad0cd1599b852d658`):

```
0x180054c8f: MOV RAX, [RCX]              ; rclsid first 8 bytes
0x180054c95: SUB RAX, [0x1804a4be0]      ; known-CLSID #1
0x180054ca4: MOV RAX, [RCX+0x8]          ; rclsid Data4 (last 8 bytes)
0x180054ca8: SUB RAX, [0x1804a4be8]      ; known-CLSID #2
0x180054cb2: JZ 0x1801124e0              ; match -> known factory path
0x180054cb8: CALL 0x18008d028            ; no match -> generic factory list
0x180054ccb: CALL 0x18006e954            ; search list for rclsid
```

Constants read with `read_bytes`:

```
0x1804a4be0 = c3 ec 32 2b bb c3 01 47  -> CLSID prefix {2B32ECC3-C3BB-4701-...}
0x1804a4be8 = 82 bb eb 7f e3 70 d9 99  -> any CLSID with Data4 = 82BBEB7FE370D999
```

APVisual's bytes (`67 56 62 61 3e 89 07 47 b9 25 a8 2b 52 8c 00 b8`) match
neither constant. `FUN_18006e954` (Evidence
`ev_5ccacad01af7e09710ebaa146daf14e9488e37e26f6ce38c8373a6410d7baf6c`)
scans the factory list and, on exhaustion, returns exactly:

```
return 0x80040111;   // CLASS_E_CLASSNOTAVAILABLE
```

That is the runtime HRESULT. Static conclusion: Win10 `twinui.dll` removed
the APVisual class factory; the 8.1 registry entry remains.

### 10v.4 Fix options (proposal only — nothing implemented)

**(a) Minimal stub COM object in `wrp81.dll`'s `CoCreateInstance` hook.**
Intercept only `rclsid == {61625667-...}` + `riid == {22B3E85F-...}` and return
a singleton object with:

- `QueryInterface` accepting `IID_IUnknown`, the requested IID
  `{22B3E85F-...}`, and **`IID_IAgileObject`
  `{94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90}`** (confirmed present in
  `w64devkit\include\objidl.h:1102`). The last one is required so
  `RoGetAgileReference` succeeds without registry-based marshaling — the IID
  is absent from `HKCR\Interface`.
- `AddRef`/`Release` with consistent counting; Release must not free a
  process-lifetime singleton prematurely.
- vtable `+0x18` (index 3): `(this, 0x0d, IUnknown*, IDCompositionVisual*)`
  returning `S_OK`.
- vtable `+0x20` (index 4): filler returning `E_NOTIMPL`.
- vtable `+0x28` (index 5): `(this, &struct)` returning `S_OK`; no output is
  read by `FUN_14003db44` after this call.

Pros: self-contained, no external binary, survives any host update, smallest
change. Cons: the two methods' real semantics are unknown (the interface is
undocumented), so the tray window may be created but visually/behaviorally
incomplete; later code paths outside this function may use the stored agile
reference. Risk is bounded but nonzero.

**(b) Redirect to an 8.1 `twinui.dll` `DllGetClassObject`.**
The only 8.1 copy is in the AGENTS.md-forbidden legacy directory, so this
cannot be shipped under the locked project rules. Even if it could, side-by-side
loading an 8.1 shell DLL into a Win10 explorer risks loader conflicts and
8.1-only API dependencies; the Win10 host also lacks the IID marshaling
registration. Not recommended.

**Recommendation:** option (a), as a targeted CLSID+IID-only interception with
the `IAgileObject` marker, after explicit user authorization. It is the only
option that satisfies the zero-dependency/SDK-only constraints and the
AGENTS.md scope rule. This pass intentionally made **no behavioral change**.
**No Windows 8.1 shell success is claimed; no real Windows 8.1 x64 system was
used.**

## 10w. APVisual stub implementation, build, and Sandbox verification (2026-11-23)

User authorized Option (a) from section 10v. This pass implemented it with
TDD (test-first), built with the locked toolchain, and verified only in the
disposable Windows Sandbox. No host `explorer.exe` was launched.

### 10w.1 Implementation (behavioral change, scope-limited)

New file `src/apvisual_stub.h`: `wrp81::Wrp81ApVisualStub` derives from
`IWrp81ApVisual : IUnknown`, producing exactly the observed SDK vtable order:

```
+0x00 QueryInterface  +0x08 AddRef  +0x10 Release
+0x18 Method03(this, UINT code, IUnknown*, void*) -> S_OK   (logged)
+0x20 Method04() -> E_NOTIMPL (dummy filler)                (logged)
+0x28 Method05(this, void* data) -> S_OK                    (logged)
```

Compile-time `offsetof` static_asserts pin all six slots. `QueryInterface`
returns S_OK with AddRef for `IID_IUnknown`, the requested
`{22B3E85F-...}`, and `IID_IAgileObject {94EA2B94-...}`; all are defined as
local `constexpr GUID` values so the DLL needs no `uuid`/`ole32` import.
`AddRef`/`Release` use `std::atomic<ULONG>` (`relaxed` add, `acq_rel` subtract,
delete at zero). Factory `Wrp81CreateApVisualStub` returns the requested IID
with exactly one caller-owned reference.

Wiring in `src/com_hooks.cpp`: `Hooked_CoCreateInstance` intercepts **only**
`rclsid == {61625667-...} && riid == {22B3E85F-...}` and returns the stub;
`Wrp81SetModuleHandle` installs `Wrp81LogMessage` as the stub's logger. Every
other CLSID/IID still forwards to the real `CoCreateInstance`.

Diagnostics added (log-and-forward only, no behavior change):
- `Hooked_RoGetAgileReference` (IAT patch, import exists at ILT `0x1877C0` /
  IAT `0x1877C8`, REA import Evidence
  `ev_876be73d9b04c2ee36853a430b674d551f49dac55847c9b06841767e67e87426`):
  logs options/IID/HRESULT.
- DCompositionCreateDevice hook probes the returned device for
  `{75F6468D-...}` and logs the HRESULT (releases any returned reference).

### 10w.2 TDD evidence (test first, watched RED, then GREEN)

RED — `tools/test_apvisual_stub.cpp` against the staging header returned:

```
FAIL: factory returns S_OK for requested IID
FAIL: factory returns non-null interface pointer
TEST_EXIT=1
```

GREEN — after implementing the stub:

```
PASS: vtable slot +0x18 (idx 3) present
PASS: vtable slot +0x20 (idx 4) present
PASS: vtable slot +0x28 (idx 5) present
PASS: QueryInterface(IID_IUnknown) -> S_OK, same object
PASS: QueryInterface(requested IID) -> S_OK, same object
PASS: QueryInterface(IID_IAgileObject) -> S_OK, same object
PASS: QueryInterface(unknown IID) -> E_NOINTERFACE, out nulled
PASS: AddRef increments from 1 to 2 atomically
PASS: Release decrements from 2 to 1 atomically
PASS: vtable +0x18 method returns S_OK
PASS: vtable +0x20 dummy does not claim success
PASS: vtable +0x28 method returns S_OK
PASS: final Release brings refcount to zero
PASS: 0 failure(s)
TEST_EXIT=0
```

Full suite on the final build — exact command and observed output:

```
& $make tests
make: Nothing to be done for 'tests'.
MAKE_TESTS_EXIT=0
test_settingsync_policy.exe: RESULT policy0=1 policy1=1 / SETTINGS_SYNC_TEST_EXIT=0
test_delay_import_patch.exe:  PATCH_RESULT=1 NEIGHBORS_UNCHANGED=1 DELAY_PATCH_EXIT=0
test_desktop_creation_check.exe: PATCH_RESULT=1 NEIGHBORS_UNCHANGED=1 DESKTOP_CHECK_EXIT=0
test_taskbar_com_proxy.exe:  RESULT failures=0 / EXIT=0
test_apvisual_stub.exe:      0 failure(s) / EXIT=0
```

### 10w.3 Build evidence

Exact command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all patch dist sandbox-payload
```

Observed (final build):

```
PATCH: TLS_PATCH=OK tls_rva=0x1CB00 callbacks_rva=0x26000 callbacks_va=0x37A896000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
        1 file(s) copied.   (dist\explorer.exe, wrp81.dll, settingsyncpolicy.dll,
                             sandbox\payload\explorer.exe/wrp81.dll/settingsyncpolicy.dll)
MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0
```

### 10w.4 Sandbox verification (disposable; no host launch)

Windows Sandbox wsb: `sandbox\wrp81_sandbox.wsb`; launch PID `14160`.
`sandbox_summary.txt` observed: `RUN_COMPLETE=1`, `TARGET_STOPPED=1`,
`SHUTDOWN_EXIT=0`, `SHUTDOWN_REQUESTED=1`.

APVisual stub result — original 0x80040111 blocker is **fixed**:

```
wrp81: CoCreateInstance CLSID={61625667-893E-4707-B925-A82B528C00B8} IID={22B3E85F-7280-49EE-BE04-99394C5DF367} hr=0x00000000 ctx=apvisual-stub
wrp81: apvisual stub created
wrp81: apvisual QI IID=22B3E85F-7280-49EE-BE04... -> S_OK
wrp81: apvisual QI IID=ECC8691B-C1DB-4DC0-855E... -> E_NOINTERFACE   (IID_INoMarshal)
wrp81: apvisual QI IID=0000001B-0000-0000-C000... -> E_NOINTERFACE
wrp81: apvisual QI IID=00000039-0000-0000-C000... -> E_NOINTERFACE
wrp81: apvisual QI IID=0000001B-0000-0000-C000... -> E_NOINTERFACE
wrp81: apvisual QI IID=94EA2B94-E9CC-49E0-C0FF... -> S_OK            (IAgileObject)
wrp81: RoGetAgileReference options=0 IID={22B3E85F-...} obj=... hr=0x00000000 ctx=real
wrp81: apvisual Release -> delete
```

`RoGetAgileReference` succeeded with the stub's `IAgileObject` marker — the
hidden dependency identified in section 10v is satisfied. The dcomp ordinal
fix still holds: `dcomp-ordinal-1017 -> DCompositionCreateDevice ... hr=0x00000000`.

**But `FUN_14003db44` did not complete:** `APVISUAL_METHOD_CALLS=0` — neither
`+0x18` nor `+0x28` was invoked. REA assembly (Evidence
`ev_161728d726b86108790e3480ee69d2efd626f12eeeb8dd59bbecd72f8c7a7d26`) shows
the gate at `0x14003dd59`: QI on the dcomp device (`R14+0x58`) for IID
`{75F6468D-1B8E-447C-9BC6-75FEA80B5B25}`, with `JS 0x14003ddd6` on failure
skipping both APVisual method calls. The diagnostic probe proved the failure:

```
wrp81: dcomp-device-QI 75F6468D hr=0x80004002 ptr=0000000000000000
```

`0x80004002` = `E_NOINTERFACE`. Windows 10's `dcomp.dll`
(SHA-256 prefix `...`, size 2005312) contains the IID bytes at file offset
`0x184A20`, but the live `IDCompositionDevice` object returned by
`DCompositionCreateDevice` does not implement that interface. This is the
**next blocker**, distinct from the fixed APVisual CLSID failure.

Tray result:

```
WIN_ENUM CLASS Shell_TrayWnd=ABSENT
WIN_ENUM TRAY_OWNED_BY_TARGET=0
RUN_COMPLETE=1
wrp81: lifecycle CREATE class=Shell_TrayWnd ... hwnd=0000000000000000 ... err=183
```

`err=183` is `ERROR_INVALID_PARAMETER`. The tray creation call site resolves
to `FUN_14005fa10` (`explorer.exe+0x5FAC5`, REA Evidence
`ev_a41ccbf5d7283c9e4dff34da071e869aa71e73fb23b15a78e61b0499479217b0`), a
`CreateWindowExW` wrapper — separate from `FUN_14003db44`.

### 10w.5 Ruling and cost

Option (a) is implemented, builds clean, passes all tests, and removes the
`0x80040111` APVisual failure. It is **not sufficient**: the tray is still
absent because the Win10 dcomp device lacks `{75F6468D-...}`. Cost if wrong:
the APVisual method semantics are undocumented, but the stub only answers the
exact observed CLSID/IID pair and the new blocker is proven by HRESULT, not
inferred. No fix for the dcomp-device interface gap is applied in this pass.
**No Windows 8.1 shell success is claimed; no real Windows 8.1 x64 system was
used.**

## 10x. Read-only REA investigation of the dcomp-device `E_NOINTERFACE` blocker (2026-11-23)

### 10x.0 Scope, toolchain, and constraints

Strictly read-only REA/Ghidra analysis. **No source, binary, registry, or
runtime behavior was changed** in this pass; no build and no Sandbox run were
performed. Targets were opened with `tools.rea.open_binary({path, provider_id:
"ghidra"})`:

```
explorer.exe  sha256=72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450
dcomp.dll     sha256=810c376cda7092f614cdad4e3124b0f7dc21937df92232cd850dff31ce30a9b4
              (C:\Windows\System32\dcomp.dll, Windows 10 10.0.19041.7802)
```

Analysis calls used: `procedure_pseudo_code`, `procedure_assembly`,
`read_bytes`, `inspect_pe_imports`, `inspect_native_exports`, `binary_overview`.
Checklist:
`docs/superpowers/plans/2026-11-23-dcomp-device-interface-investigation-checklist.md`.

### 10x.1 GUID extraction and identification (explorer.exe)

Bytes read directly from the target (all 16/16 returned):

| Address | Bytes (hex, on-disk order) | GUID | Meaning |
|---|---|---|---|
| `0x140077140` | `8d46f6758e1b7c449bc675fea80b5b25` | `{75F6468D-1B8E-447C-9BC6-75FEA80B5B25}` | **IDCompositionDevice2** |
| `0x140077150` | `fa77ec547713e6448c3288fd5f44c84c` | `{54EC77FA-1377-44E6-8C32-88FD5F44C84C}` | `IID_IDXGIDevice` |
| `0x140077160` | `3aa97ec3aae70d45b16f9746cb0407f3` | `{C37EA93A-E7AA-450D-B16F-9746CB0407F3}` | `IID_IDCompositionDevice` |
| `0x140077170` | `675662613e890747b925a82b528c00b8` | `{61625667-893E-4707-B925-A82B528C00B8}` | APVisual CLSID |
| `0x140073ec8` | `5fe8b3228072ee49be0499394c5df367` | `{22B3E85F-7280-49EE-BE04-99394C5DF367}` | requested APVisual IID |

Evidence IDs: `ev_865534c619e23d4906e955e2aed70e29e878aaa60957ffaa5fee348f9d073c20`,
`ev_2cd1c06b437187f7963c8f9fddc4f3795bff365595e808c0ef161ef6ca26fdf3`,
`ev_109f68c1639f7f19fd1fcd3385d8af98da7c88b4f9ac4b7aedbd0b4c34f6f05a`,
`ev_3213a3daa604ce8c872d1fb2f2e3fce3b22d4fbb3afc2b3ae2925ab69e56adca`,
`ev_e547d76e896c51b66c2448723e848512304183551b81e3738ac4e685731212f1`.

`{75F6468D-...}` is **IDCompositionDevice2**, not `IDCompositionDesktopDevice`.
Local SDK `w64devkit\include\dcomp.h:455` declares
`DECLARE_INTERFACE_IID_(IDCompositionDevice2, IUnknown, "75F6468D-1B8E-447C-9BC6-75FEA80B5B25")`;
`IDCompositionDesktopDevice` at line 487 is `{5F4633FE-1E08-4CB8-8C75-CE24333F5602}`
and derives from `IDCompositionDevice2`. `IDCompositionDevice3` is
`{0987CB06-F916-48BF-8D35-CE7641781BD9}` (line 649).

### 10x.2 Complete vtable-call map in `FUN_14003db44`

Full decompilation Evidence `ev_ffdbf8fa9102ce26e335e096de5f2d04743fc0844513f8c223cfdb7c5f58cadb`
(112 lines); assembly Evidence `ev_161728d726b86108790e3480ee69d2efd626f12eeeb8dd59bbecd72f8c7a7d26`
(196 lines). PE imports Evidence `ev_1e0ae54d0327a5b815f8d7eb3d5e4dcc6c496954ddc9df16c60057318a80e344`
shows the dcomp create is **`dcomp.dll!ordinal#1017`** (ILT RVA `0x1620280`,
IAT RVA `0x1608864`); Ghidra labels it `DCompositionAttachMouseDragToHwnd`
because ordinal 1017 has that name on this Windows 10 host, but its actual
arguments are `(IDXGIDevice*, IID_IDCompositionDevice, out)` — i.e. the Windows
8.1 `DCompositionCreateDevice` call already handled by the ordinal shim.

| # | Object (slot) | SDK method | Call site / arguments | Evidence |
|---|---|---|---|---|
| 1 | D3D11 device (`+0x00`) | `QueryInterface(IID_IDXGIDevice)` | `(*pcVar3)(dev,&DAT_140077150,&local_88)` → `local_88` = IDXGIDevice | pseudo/ASM |
| 2 | ordinal-1017 import | `DCompositionCreateDevice(IDXGIDevice, IID_IDCompositionDevice, &param_1+0x58)` | stores dcomp device at `param_1+0x58` | imports ASM |
| 3 | dcomp device (`+0x30`) | `IDCompositionDevice::CreateTargetForHwnd(HWND, FALSE, IDCompositionTarget**)` | `(*pcVar3)(dev,*(param_1+8),0,&param_1+0x60)` | pseudo/ASM |
| 4 | dcomp device (`+0x38`) | `IDCompositionDevice::CreateVisual(IDCompositionVisual**)` | `(*pcVar3)(dev,&param_1+0x68)` | pseudo/ASM |
| 5 | IDCompositionTarget (`+0x18`) | `IDCompositionTarget::SetRoot(IDCompositionVisual*)` | `(*pcVar3)(target,*(param_1+0x68))` | pseudo/ASM |
| 6 | APVisual (`+0x00`) via `CoCreateInstance` | `QueryInterface` done by COM | CLSID `0x140077170`, IID `0x140073ec8`, out `local_88` | pseudo/ASM |
| 7 | APVisual (`+0x18`) | `Method03(UINT code, IUnknown* p0, void* p1)` | `0x14003dd88`: `code=0x0d`, `p0`=QI'd IDCompositionDevice2 (`local_80`), `p1`=visual (`param_1+0x68`) | `ev_161728d...` |
| 8 | APVisual (`+0x28`) | `Method05(struct*)` | `0x14003ddd2`: `&local_60` = 4 QWORDs zeroed + `DWORD 0x1f` at `+0x20` | `ev_161728d...` |

Release helpers `FUN_140010820` (`ev_0f5ef72cf578252a8dd61edeaebba3e56bd2fa8546f38efd785e709ed101108f`)
and `FUN_140010734` (`ev_632c080dc46bca7e9312f8f21d839310e429f3799ca3424779aa9f600708ca50`)
both call vtable slot `+0x10` (`Release`) and null the holding slot; the agile
reference is stored by `FUN_140010adc`
(`ev_37dddfbc365d3396e0dff52a64c15026787897c8aaf988bf78cc6ed323560ccc`) at
`param_1+0x50`.

**The failing gate:** `0x14003dd3c MOV RDI,[R14+0x58]` (dcomp device),
`0x14003dd3f/0x14003dd45` load slot `+0x00` (QueryInterface),
`0x14003dd4f LEA RDX,[0x140077140]` (IID_IDCompositionDevice2),
`0x14003dd56 MOV RCX,RDI`, `0x14003dd59 CALL RBX`,
`0x14003dd5d TEST EAX,EAX`, `0x14003dd5f JS 0x14003ddd6`. On failure the
function skips both APVisual calls (7 and 8) — exactly matching the observed
`APVISUAL_METHOD_CALLS=0`.

**No direct vtable call is made on the QI'd IDCompositionDevice2 pointer
inside `FUN_14003db44` or its analyzed callees**: `local_80` is only passed as
the second argument of APVisual `+0x18`. The interface must nevertheless be a
real, callable `IDCompositionDevice2`, since the original Windows 8.1
`twinui.dll` APVisual implementation would consume it.

### 10x.3 Windows 10 dcomp.dll root cause

Exports Evidence `ev_4dbd099775b2d569240bb1d75874be07a240679a14504b3190fd1bd7c6d8b098`:
`DCompositionCreateDevice` ordinal **1020** @ `0x180007d20`,
`DCompositionCreateDevice2` ordinal **1021** @ `0x1800664a0`,
`DCompositionCreateDevice3` ordinal **1022** @ `0x18001ac90`.
Overview Evidence `ev_458e9513ef5a27f44d02a0b7f719f1b79165e45604b102cbd373b858d82d5f6c`.

Both APIs share one factory implementation but pass a different mode flag:

```
DCompositionCreateDevice  (ev_d009014e37fa2c69be8b09597ae4f1ae00fc4744895a6309afb1d695b9723b2e):
    accepts ONLY {C37EA93A-...}   -> FUN_180047548(0, 0, dxgiDevice, &factory)
    factory->QueryInterface(iid, out); factory->Release()

DCompositionCreateDevice2 (ev_cc8713c60bf7cd492424cc3304b97d6856dd6221e5e9b4de4fdeeb696a944cf3,
                           asm ev_a5e113fedb6c78b936937cc3753301937c1b54fa55a20afb07752ba44a0dd9ff):
    accepts {C37EA93A-...}, {5F4633FE-...}, {D14B6158-C3FA-4BCE-9C1F-B61D8665EAB0}
    -> FUN_180047548(0, 1, dxgiDevice, &factory)
    factory->QueryInterface(iid, out); factory->Release()
    any other IID (INCLUDING {75F6468D-...}) -> 0x80004002 E_NOINTERFACE at the validation gate
```

Accepted-IID constants read from the binary: `0x1801863c0` =
`3aa97ec3aae70d45b16f9746cb0407f3`, `0x180186400` =
`fe33465f081eb84c8c75ce24333f5602`, `0x180186440` =
`58614bd1fac3ce4b9c1fb61d8665eab0` (Evidence
`ev_055a86035d17af556e1c04cd984ea351835c81d433f58ed05ef0f62cb2178b3e`,
`ev_85df0de4a7631c6ca6f8a9dc8e75f29da1933349ff8f4459ec6b7915d7c78ecb`,
`ev_604dfa5048aab6f737594fe91deea1503ec52fd7a99cd21bd2c5b83ea51f5717`).
`D14B6158-...` is an un-named private DWM interface (PDB symbol only).

`FUN_180047548` (`ev_c03ecd2e0186dc962eb787202df79300465d784e137601a901e22206178d509b`)
allocates `0x308` bytes and calls `FUN_180047dec`
(`ev_47b3c1d324508785fb7c6f1f7b69644aa36f82bb26c23c82611f1d3507b229c3`),
which installs vptrs at `+0x00`, `+0x08`, `+0x10` and stores the mode at byte
offset **`+0x158`**; then `FUN_1800475dc`
(`ev_92e8b82c16234f117b9cc26238b92e3e159ab4d9e2d8e55633081032246438fd`)
creates the DWM channel.

The factory's `QueryInterface` is `0x18001dce0` (slot-0 pointer read at
`0x180161808` = `e0dc018001000000`, Evidence
`ev_c783f93930b46eb39b3e167e91e8689ecfc3f3625c08e5bdb2dfb84059ca34f0`);
pseudo Evidence `ev_f1d88619509846c91f8d5eca1c53a891f56de6cb61559ffcf0d720b070627873`,
assembly Evidence `ev_4c5ad7ad1948d8ff384bd02e8d9981fef17da34089d5ef66d411aedb2133e47d`.
Its dispatch is:

| Requested IID | Returned interface slot | Mode condition |
|---|---|---|
| `{C37EA93A-...}` IDCompositionDevice | factory `+0x00` | **none** (always S_OK) |
| `{75F6468D-...}` IDCompositionDevice2 | factory `+0x10` | `[rcx+0x158] > 0` |
| `{5F4633FE-...}` IDCompositionDesktopDevice | factory `+0x10` | `[rcx+0x158] > 0` |
| `{D14B6158-...}` (private) | factory `+0x10` | none |
| `{0987CB06-...}` IDCompositionDevice3 | factory `+0x08` | `[rcx+0x158] > 1` |

Assembly confirmation: `0x18001dec1 CMP dword ptr [RCX + 0x158], 0x1`.

**Conclusion:** `DCompositionCreateDevice` sets mode `0`, so the returned
device's `QueryInterface({75F6468D-...})` returns `E_NOINTERFACE` — exactly the
observed `0x80004002`. `DCompositionCreateDevice2` sets mode `1`, so the same
device object supports **both** `IID_IDCompositionDevice` (`+0x00`,
unconditional) and `IID_IDCompositionDevice2` (`+0x10`, gated on mode `> 0`).

### 10x.4 Fix options (proposal only — nothing implemented)

**Option (a) — recommended: redirect the ordinal-1017 shim to
`DCompositionCreateDevice2`, keeping the original arguments.**

`DCompositionCreateDevice2(IUnknown*, REFIID, void**)` has the identical x64
signature to `DCompositionCreateDevice`, and `IID_IDCompositionDevice`
(`{C37EA93A-...}`, the value already at `explorer.exe+0x377160`) is its first
accepted IID. The existing `Hooked_dcomp_ordinal_1017` in `src/dllmain.cpp`
therefore only needs to resolve the export name `DCompositionCreateDevice2`
instead of `DCompositionCreateDevice`; no changes to the patched IAT slot, the
3-argument call, or explorer.exe are required. The device returned is natively
both `IDCompositionDevice` and `IDCompositionDevice2`, so `FUN_14003db44`'s
QI at `0x14003dd59` succeeds and its `+0x30`/`+0x38`/`+0x18` calls all hit the
same underlying device. Crucially, **passing `IID_IDCompositionDevice2`
directly to `DCompositionCreateDevice2` would fail** its validation gate with
`E_NOINTERFACE`; the IID argument must remain `IID_IDCompositionDevice`.

**Option (b) — rejected: COM wrapper delegating `IDCompositionDevice2` to a
second `DCompositionCreateDevice2` device.**

This would hand APVisual an `IDCompositionDevice2` belonging to a *different*
device/channel than the `IDCompositionVisual` created at `param_1+0x68` by the
original mode-0 device — an invalid cross-device pairing. A correct wrapper
would have to forward the full `IDCompositionDevice` vtable (~20 methods) to
the mode-1 device while preserving object identity, which is far more code and
risk than option (a) and is unnecessary because the mode-1 device already
exposes both IIDs natively.

**Recommendation: option (a)** — one-line export-name change in the existing
zero-dependency shim, SDK-only (`dcomp.h` declares `DCompositionCreateDevice2`
at line 425), no new COM plumbing. This pass deliberately applied **neither**
option. Cost if option (a) is wrong: mode `1` may alter DWM channel behavior
versus the 8.1 original; that can only be established by a subsequent
build + disposable-Sandbox run, which is out of scope here.

### 10x.5 Ruling

The earlier `dcomp-device-QI 75F6468D hr=0x80004002` result is now explained
mechanistically: it is a **creation-API version mismatch**, not a missing
interface. Windows 8.1 `DCompositionCreateDevice` returned a device that
supported `IDCompositionDevice2`; Windows 10 split that capability into
`DCompositionCreateDevice2` (mode flag 1). The APVisual stub itself is correct
and remains in place. **No Windows 8.1 shell success is claimed; no real Windows
8.1 x64 system was used; no behavioral change was made in this pass.**

## 10y. Option (a) implementation — TDD, build, and Sandbox verification (2026-11-23)

User authorized Option (a) from section 10x. This pass changed one production
behavior: the ordinal-1017 shim now resolves `DCompositionCreateDevice2` by
name. Checklist:
`docs/superpowers/plans/2026-11-23-dcomp-create-device2-implementation-checklist.md`.

### 10y.1 Change

`src/dllmain.cpp`: `ResolveDCompositionCreateDevice2()` now calls
`GetProcAddress(dcomp, "DCompositionCreateDevice2")` (was
`"DCompositionCreateDevice"`) and caches the result in
`g_realDCompositionCreateDevice2`. `Hooked_DCompositionOrdinal1017` still
forwards the **identical** 3-argument call `(IDXGIDevice*, IID_IDCompositionDevice
= {C37EA93A-...}, void**)` through the same patched IAT slot; only the resolved
export name and the log text (`-> DCompositionCreateDevice2@...`) changed. The
function is `extern "C"` and exported as `Wrp81DcompOrdinal1017Shim` in
`wrp81.def` so the test can exercise the exact production hook. The existing
dcomp-device `{75F6468D-...}` QI probe and APVisual stub are unchanged.

### 10y.2 TDD evidence (test written first; two REDs watched)

New test `tools/test_dcomp_create_device.cpp` loads the real `wrp81.dll`, calls
the real shim with a real WARP D3D11 device's `IDXGIDevice`, and inspects the
real returned object. IIDs are hand-derived from the 10x REA `read_bytes`
Evidence, not from production code; no mocks. Makefile target and `tests`
dependency added.

RED #1 — export seam missing (exact observed output):

```
FAIL: shim export Wrp81DcompOrdinal1017Shim missing hr=0x0000007F
DCOMP_SHIM_EXIT=1
TEST_EXIT=1
```

RED #2 — after adding only the export seam and fixing the test's D3D11 feature
level, the old resolver still produced a mode-0 device (exact observed output):

```
SHIM_EXPORT=00007ffb966e18a0
D3D11_HR=0x00000000 DEVICE=000002ae3cd05208
QI_IDXGIDEVICE_HR=0x00000000 PTR=000002ae3cd04a18
SHIM_HR=0x00000000 OUT=000002ae3cd0d6b0
QI_IDCOMPOSITIONDEVICE_HR=0x00000000 PTR=000002ae3cd0d6b0
QI_IDCOMPOSITIONDEVICE2_HR=0x80004002 PTR=0000000000000000
FAIL: device QI IDCompositionDevice2 (mode-1 device required) hr=0x80004002
DCOMP_SHIM_EXIT=1
TEST_EXIT=1
```

GREEN — after the one-line resolver change (exact observed output):

```
SHIM_EXPORT=00007ffb969018a0
D3D11_HR=0x00000000 DEVICE=000001f13c01f208
QI_IDXGIDEVICE_HR=0x00000000 PTR=000001f13c01ea18
SHIM_HR=0x00000000 OUT=000001f13c053a50
QI_IDCOMPOSITIONDEVICE_HR=0x00000000 PTR=000001f13c053a50
QI_IDCOMPOSITIONDEVICE2_HR=0x00000000 PTR=000001f13c053a60
DCOMP_SHIM_EXIT=0
TEST_EXIT=0
```

Full suite on the final build (`& $make all tests`, then each executable):
`test_settingsync_policy.exe` `RESULT policy0=1 policy1=1`, `SETTINGS_SYNC_TEST_EXIT=0`;
`test_delay_import_patch.exe` `PATCH_RESULT=1 NEIGHBORS_UNCHANGED=1`,
`DELAY_PATCH_EXIT=0`; `test_desktop_creation_check.exe` `PATCH_RESULT=1
NEIGHBORS_UNCHANGED=1`, `DESKTOP_CHECK_EXIT=0`; `test_taskbar_com_proxy.exe`
`RESULT failures=0`; `test_apvisual_stub.exe` `0 failure(s)`;
`test_dcomp_create_device.exe` `DCOMP_SHIM_EXIT=0`; **all six EXIT=0**.

### 10y.3 Build evidence

Exact command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all patch dist sandbox-payload
```

Observed:

```
PATCH: TLS_PATCH=OK tls_rva=0x1CB40 callbacks_rva=0x26000 callbacks_va=0x37A896000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
        1 file(s) copied.   (dist\explorer.exe, wrp81.dll, settingsyncpolicy.dll,
                             sandbox\payload\explorer.exe/wrp81.dll/settingsyncpolicy.dll)
MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0
```

### 10y.4 Sandbox verification (disposable; no host launch)

`C:\Windows\System32\WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb`;
launch PID `4468`, `SANDBOX_COMPLETE=True`, `sandbox_summary.txt`:
`TARGET_STOPPED=1`, `RUN_COMPLETE=1`. No host `explorer.exe` was launched.

Both requested gates passed (exact observed lines):

```
wrp81: dcomp-ordinal-1017 -> DCompositionCreateDevice2@00007ffae6a364a0 device=0000000003143e28 iid=C37EA93A-E7AA-450D-B16F9746CB0407F3 hr=0x00000000 out=000000000310fc30
wrp81: dcomp-device-QI 75F6468D hr=0x00000000 ptr=000000000310fc40
wrp81: apvisual +0x18 code=0xD value=000000000310fc40 visual=0000000003d40030 -> S_OK
wrp81: apvisual +0x28 data=00000000033bde48 -> S_OK
APVISUAL_METHOD_CALLS=2
```

The APVisual `+0x18` receives the exact QI'd device2 pointer
(`value=000000000310fc40` = `ptr=000000000310fc40`), confirming the object
identity chain. `RoGetAgileReference ... hr=0x00000000` and the APVisual stub
`CoCreateInstance ... hr=0x00000000 ctx=apvisual-stub` still hold.

**`Shell_TrayWnd` still does not appear** (exact observed output):

```
WIN_ENUM CLASS Shell_TrayWnd=ABSENT
WIN_ENUM TRAY_OWNED_BY_TARGET=0
RUN_COMPLETE=1
wrp81: lifecycle CREATE class=Shell_TrayWnd name=(null) hwnd=0000000000000000 style=0x82000000 ex=0x00000180 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ff616610000 param=00007ff616781670 caller=explorer.exe+0x5FAC5 preErr=183 err=183
wrp81: lifecycle CREATE-FAIL-PROBE classFound=49440 classErr=183 wndProc=00007ff616611160 classStyle=0x00000008 found=0000000000000000 findErr=183
wrp81: create-fail-stack count=7 rvas: wrp81.dll+0x2399 explorer.exe+0x5FAC5 explorer.exe+0x3C503 explorer.exe+0x3BC36 ...
```

**Next blocker:** the `CreateWindowExW` wrapper `FUN_14005fa10`
(`explorer.exe+0x5FAC5`, REA Evidence
`ev_a41ccbf5d7283c9e4dff34da071e869aa71e73fb23b15a78e61b0499479217b0`) still
returns a NULL HWND. The class *is* registered (`atom=49440`, valid wndproc,
style `0x8`) and `RegisterClassW ... -> 49440 err=0` succeeded, so this is not
a class-registration failure. `preErr=183` equals `err=183`, meaning
`ERROR_INVALID_PARAMETER` was already set before the call and may be stale.
No fix for this next blocker is applied.

### 10y.5 Ruling and cost

Option (a) is a complete success for its stated goal: it removes the
`E_NOINTERFACE` at `FUN_14003db44+0x59`, allows both APVisual method calls, and
is verified by a real unit test plus a disposable Sandbox run with a locked
toolchain and no new dependencies. It is **not sufficient** for a visible
taskbar: `CreateWindowExW` for `Shell_TrayWnd` is the next blocker. Cost if
wrong: mode 1 changes the DWM channel behavior versus the 8.1 original, but
the observed result is strictly additive here (both old and new IIDs succeed,
all prior tests remain green). **No Windows 8.1 shell success is claimed; no
real Windows 8.1 x64 system was used.**

---

### 10z. Read-only REA/Ghidra trace of the `Shell_TrayWnd` NULL return

This section is a **read-only investigation**. No source, `.def`, `Makefile`,
binary or registry state was changed. Target:
`C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer.exe`, SHA-256
`72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450`,
Ghidra 12.2, ephemeral import. Runtime correlation used the existing
`sandbox\output\wrp81.log` from the Sandbox run in 10y (host PID 4836,
UI tid 4900). No host `explorer.exe` was launched for this section.

#### 10z.1 All 12 `CreateWindowExW` arguments at `explorer.exe+0x5FAC5`

REA: `procedure_pseudo_code("FUN_14005fa10", detail:"complete")` →
`ev_2273b576ff648c4c446a38b4506df6f2bb7a0ebda72beede4c2dbd0670ff2cc8`;
`procedure_assembly("FUN_14005fa10")` →
`ev_88d0fcb1f487b73a081c9d450f998771ce1fa874d89556132fd13ea1d10fe279`.
Incoming refs →
`ev_b130dcc5c0805a05b34e7541eba399e8e8824d590a8e7bf2ef0c891b6b278635`.

The call is at `0x14005fabf` (`CALL qword ptr [0x140188278]`), return site
`0x14005fac5` = RVA `0x5FAC5`. The 12 stack/register arguments (Ghidra
`param_1..param_12`) are:

| # | Win32 name | Value / expression |
|---|------------|--------------------|
| 1 | `dwExStyle` | observed `0x180`; expression `-(uint)(FUN_1400176f0()!=0) & 0x400000 \| 0x180` → `0x180` or `0x400180` |
| 2 | `lpClassName` | `L"Shell_TrayWnd"` at `0x140075e18` |
| 3 | `lpWindowName` | `NULL` |
| 4 | `dwStyle` | `0x82000000` |
| 5 | `x` | `0` |
| 6 | `y` | `0` |
| 7 | `nWidth` | `0` |
| 8 | `nHeight` | `0` |
| 9 | `hWndParent` | `NULL` |
| 10 | `hMenu` | `NULL` |
| 11 | `hInstance` | `DAT_140171128` |
| 12 | `lpParam` | caller object pointer (runtime `00007ff616781670`) |

Call chain: `FUN_14003bb38` → `FUN_14003c378` (call `0x14003c4fe`, return
`0x14003c503`, matching the Sandbox stack `explorer.exe+0x3C503`) →
`FUN_14005fa10` (return `explorer.exe+0x5FAC5`). `FUN_14003bb38` pseudo →
`ev_0e002dd680588bf32191f4dadb94ac6a1f33492d91d4233c253becf038ccefd7`,
dossier → `ev_fa05d98b52522f9d6b194ae35c1a2742dc9554ed4be7a07093f4aa9df6b86cff`;
xrefs to `FUN_14003c378` →
`ev_460de54d2c0024175b60b4c211dcb9f063e5263945461c6ed60a7db3e23370cc`.
`FUN_14003c378` also registers the class: `lpfnWndProc = FUN_140001160`
(`0x140001160`), `style=8`, `cbWndExtra=8`, `hbrBackground=(HBRUSH)0x10`,
`lpszClassName=L"Shell_TrayWnd"`.

**Correction to 10y.4:** 183 is `ERROR_ALREADY_EXISTS`, not
`ERROR_INVALID_PARAMETER` (which is 87). Because the hook calls
`SetLastError(0)` immediately before the real API (`src/dllmain.cpp:278-284`),
the logged `err=183` was set during the create call; it may still be a stale
value left by an inner successful Win32 call that does not clear last-error.

#### 10z.2 `WM_NCCREATE` / `WM_CREATE` are entered — prior hypothesis disproved

REA on the registered WndProc `FUN_140001160`: pseudo →
`ev_1eeb622bbe15831905c842ea5903f335a578b9790bc97f6cf9a29b8d128e63de`,
assembly → `ev_7de9bdce5835512b555bf314c00b0a8736a9c2360c3f82af0b632578f2a9e609`,
callees → `ev_8ee83077e55bd4dba79644f2a7de0e048b748b49fb5d6805856972f2b6b7fdbb`,
raw bytes → `ev_590ea18be646d4ad938ac22db5e5c5c49bc4b13d93b4c31df84dd7a241c82337`.

* `WM_NCCREATE (0x81)`: if `CREATESTRUCT.lpCreateParams` is NULL → return 0.
  Otherwise store the object into `GWLP_USERDATA`, set `object[1] = hwnd`,
  call `*(code**)(*object + 0x10)(object, hwnd, 0x81, wParam, lParam)` and
  return that result directly.
* Other messages (including `WM_CREATE`): `GetWindowLongPtrW(hwnd,0)`, then
  `vtable[0]`, then `vtable+0x10`, clear USERDATA on `0x82`, `vtable+8`, and
  return `FUN_140001201()` (an empty function, statically confirmed).

The `vtable+0x10` dispatcher `FUN_140001460` falls through to `DefWindowProcW`
for `WM_NCCREATE` (returns 1) and returns `FUN_14003c190(object)` directly for
`WM_CREATE`. `FUN_14003c190` initializes its result to
`0xffffffffffffffff` (-1) and only replaces it after `FUN_14003de50(object)`
succeeds.

Sandbox log correlation — exact command:

```powershell
$log='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
Select-String -LiteralPath $log -Pattern 'msg=0x0081|msg=0x0001' | ForEach-Object { $_.Line } | Select-Object -First 30
```

Exact observed lines (excerpt):

```
wrp81: guard SetWindowLongPtrW caller_rva=0x3C338 hwnd=0000000000040024 index=0 value=00007ff616781670 -> 0
wrp81: vtentry obj=00007ff616781670 hwnd=0000000000040024 msg=0x0081 wp=0x0 lp=0x33BE480 caller_rva=0x3C35B
wrp81: guard DefWindowProcW caller_rva=0x12FFC hwnd=0000000000040024 msg=0x0081 wp=0x0 lp=0x33BE480 -> 1
wrp81: vtentry obj=00007ff616781670 hwnd=0000000000040024 msg=0x0083 wp=0x0 lp=0x33BE4F0 caller_rva=0x11DA
wrp81: guard DefWindowProcW caller_rva=0x12FFC hwnd=0000000000040024 msg=0x0083 wp=0x0 lp=0x33BE4F0 -> 0
wrp81: vtentry obj=00007ff616781670 hwnd=0000000000040024 msg=0x0001 wp=0x0 lp=0x33BE480 caller_rva=0x11DA
```

Ruling: `CreateWindowExW` did **not** fail before entering the WndProc.
`WM_NCCREATE` returned 1, `WM_CREATE` was entered, and the class object
(`00007ff616781670`) and `lpParam` matched the logged create line.

#### 10z.3 Exact failing gate chain

`FUN_14003de50` assembly (`ev_9b56b7d815b52c2a5da3e5ae1c1bb94f0853d6b4c6c3846165ae1ad399f983fc`):

```
0x14003de80: CALL 0x14003dfdc
0x14003de85: XOR ESI, ESI
0x14003de87: TEST EAX, EAX
0x14003de89: JS 0x1400c43fa          ; negative -> return -1
0x14003de8f: MOV RCX, RDI
0x14003de92: CALL 0x14004cb20
0x14003de97: TEST EAX, EAX
0x14003de99: JZ 0x1400c43fa          ; zero -> return -1
```

`FUN_14004cb20` (pseudo and assembly recovered in this session) computes
`FUN_14004cbb0(object + 0x4a8, *(object + 8))`, stores the returned HWND into
`object + 0xe0`, sends `0x43F`, `0x401`, `0x417` to it, and returns
`*(object + 0xe0) != 0`. `FUN_14004cbb0` pseudo →
`ev_fb5ceafabfc3eb5c6f253e8493736e8c519d5d2cd143cf9b60e774560fd81287`,
assembly → `ev_b0cfdfd3bfa5b7ca787bcfa8f902fadd4c444ec75d0b560d723f53deac463fe2`,
callees → `ev_ccb5dde8b7eeda961a95596f1f8a7c836d39504acce949d99f23a2019a5f29cf`.
It registers `TrayNotifyWnd`, `TrayClockWClass`,
`TrayShowDesktopButtonWClass`, `TrayInputIndicatorWClass` and then calls the
same `FUN_14005fa10` wrapper to create a `TrayNotifyWnd` child
(`dwStyle=0x56000000`, `hMenu=0x12F`, `lpParam = object + 0x4a8`).
Xrefs: `FUN_14004cb20` ← `0x14003de92`, vtable `0x140178990`
(`ev_862a722afda14544fb15d028327fe61aa4d9548b9ebb363870b4589d1a240012`);
`FUN_14004cbb0` ← `0x14004cb34`, vtable `0x14017899c`
(`ev_56d7b3e5335b4ee8f16b23a46b02a3e5caf81f7e39f0601a3fa9c491fd6d0ba0`);
vtable bytes → `ev_6844a6140ffb6b792a0e3fa7309bd814ec4829d61f5b33f0666e6809d427f32a`.

Sandbox log correlation — exact command:

```powershell
$log='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
foreach($p in '0x4CB58','0x4CB70','0x4CB8F'){ $m=@(Select-String -LiteralPath $log -Pattern "caller_rva=$p "); "$p count=$($m.Count)"; $m | ForEach-Object { '  '+$_.LineNumber+': '+$_.Line } }
```

Exact observed output (each pattern occurred exactly **once**):

```
0x4CB58 count=1
  114: ... wrp81: guard SendMessageW caller_rva=0x4CB58 hwnd=0000000000000000 msg=0x043F wp=0x0 lp=0x0 -> 0
0x4CB70 count=1
  114: ... wrp81: guard SendMessageW caller_rva=0x4CB70 hwnd=0000000000000000 msg=0x0401 wp=0x0 lp=0x0 -> 0
0x4CB8F count=1
  114: ... wrp81: guard SendMessageW caller_rva=0x4CB8F hwnd=0000000000000000 msg=0x0417 wp=0x0 lp=0x0 -> 0
```

Those return RVAs are exactly the three `SendMessageW` sites in
`FUN_14004cb20` (`0x14004cb58`, `0x14004cb70`, `0x14004cb8f`). The guard hook
logs the by-value `hwnd` argument unmodified (`src/com_hooks.cpp:1424-1438`),
so `object + 0xe0` was NULL at that point. Therefore:

```
FUN_14004cb20 returns 0
  -> FUN_14003de50 returns -1        (0x14003de99 gate)
  -> FUN_14003c190 returns -1
  -> WM_CREATE returns -1
  -> CreateWindowExW destroys hwnd=0x40024 and returns NULL
```

This is the **exact failing gate** observable from static analysis plus the
existing Sandbox log. It is downstream of the dcomp/APVisual fixes and
explains why those fixes did not produce a visible taskbar.

#### 10z.4 Additional candidate gate inside the create wrapper

`FUN_14005fa10` is not a pure pass-through. `procedure_pseudo_code`
(`ev_2273b576ff648c4c446a38b4506df6f2bb7a0ebda72beede4c2dbd0670ff2cc8`) shows:

```c
local_18[0] = 0;
iVar1 = FUN_14005fb20(local_18);
if (iVar1 == 0) { pHVar2 = NULL; }       // early gate: CreateWindowExW not called
else {
    if (DAT_140173880 != -3) FUN_14005faf8();
    pHVar2 = CreateWindowExW(...);
    if (local_18[0] != 0) DeactivateActCtx(0, local_18[0]);
}
```

`FUN_14005fb20` pseudo →
`ev_ba6139671ec1d34fc50d74be72b5c3d1dec2c36bc326c1c60474e45782d4c3b2`,
assembly → `ev_91dd9c53a655b7d3cc9687e2813f4ed5761c2e9539ac3e5a9b431dc88faa99f8`,
callees → `ev_c8bd595f7b68ab083f46f770155030ab2c6a54bc0af53b976f5445942da8cc30`.
It returns 0 when activation-context state `DAT_140173888 == -1` (creation
failed sentinel); otherwise it calls `ActivateActCtx`. `FUN_14005faf8` pseudo →
`ev_ccddf7549413e2b7f033de6e8a848bad93af799cfd6b51056faeb75dffe483ab`.
This is a second, SDK-observable candidate for a nested create returning NULL
without ever reaching `user32!CreateWindowExW`.

#### 10z.5 What remains unresolved (stated as unknown, not inferred)

Exact command:

```powershell
$log='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
Select-String -LiteralPath $log -Pattern 'TrayNotifyWnd' | ForEach-Object { $_.Line }
```

Exact observed output:

```
wrp81: guard RegisterClassExW class=TrayNotifyWnd wndproc=00007ff616611160 style=0x00000008 -> 49442 err=0
```

The log also shows a window `hwnd=000000000002019a` receiving `lpParam`
`00007ff616781b18` (= `object 00007ff616781670 + 0x4a8`, the exact value
`FUN_14004cbb0` passes as `lpParam`), and `WM_PARENTNOTIFY`
`wp=0x12F0002 lp=0x2019A` on the tray — consistent with a successfully created
`TrayNotifyWnd`. That window is then destroyed before the three NULL-HWND
sends. Only one `TrayNotifyWnd` registration, one `WM_NCCREATE` for the tray,
one `WM_CREATE`, one `lifecycle CREATE`, and one `cleanup-enter` exist in the
log.

A final read-only pass narrowed this but did **not** resolve it. Full
`FUN_14004cb20` assembly →
`ev_9c4ccd58d5d8eac0d9a492f794636795377417085f17196c9f738a84fa59a70a`:

```
0x14004cb34: CALL 0x14004cbb0
0x14004cb4b: MOV qword ptr [RBX + 0xe0], RAX
0x14004cb52: CALL qword ptr [0x140188078]   ; SendMessageW(0x43F)
...
0x14004cb98: CMP qword ptr [RBX + 0xe0], RAX
0x14004cb9f: SETNZ AL
```

There is no intervening write to `object+0xe0`, so the NULL is exactly the
`RAX` returned by `FUN_14004cbb0`. `FUN_14004cbb0` is annotated `void` by the
decompiler, but its assembly calls `FUN_14005fa10` at `0x14004cd7c` and leaves
`RAX` untouched through its epilogue; the full `FUN_14005fa10` tail
(`ev_88d0fcb1f487b73a081c9d450f998771ce1fa874d89556132fd13ea1d10fe279`)
preserves the `CreateWindowExW` result in `RBX` and restores it to `RAX`.
Therefore the `void` annotation is a decompiler artifact; `RAX` should be the
nested child HWND.

Exact command for the decisive runtime ordering:

```powershell
$log='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
foreach($p in '00007ff616781b18','caller_rva=0x4CB58','caller_rva=0x58EE1'){
  "=== $p ==="
  Select-String -LiteralPath $log -Pattern $p | ForEach-Object { $_.LineNumber.ToString()+': '+$_.Line }
}
```

Exact observed excerpt (line numbers and values verbatim):

```
=== 00007ff616781b18 ===
102: ... SetWindowLongPtrW caller_rva=0x3C338 hwnd=000000000002019a index=0 value=00007ff616781b18 -> 0
102: ... DefWindowProcW caller_rva=0x13647 hwnd=000000000002019a msg=0x0081 ... -> 1
102: ... DefWindowProcW caller_rva=0x13647 hwnd=000000000002019a msg=0x0083 ... -> 0
102: ... DefWindowProcW caller_rva=0x13647 hwnd=000000000002019a msg=0x0210 wp=0x12F0001 lp=0x20190 -> 0
=== caller_rva=0x4CB58 ===
114: ... SetWindowLongPtrW caller_rva=0x58EE1 hwnd=00000000000201a0 index=0 value=0 -> 51654960
114: ... DefWindowProcW caller_rva=0x13647 hwnd=000000000002019a msg=0x0082 ... -> 0
114: ... SetWindowLongPtrW caller_rva=0x58EE1 hwnd=000000000002019a index=0 value=0 -> 140694915652376
114: ... SendMessageW caller_rva=0x4CB58 hwnd=0000000000000000 msg=0x043F ... -> 0
114: ... SendMessageW caller_rva=0x4CB70 hwnd=0000000000000000 msg=0x0401 ... -> 0
114: ... SendMessageW caller_rva=0x4CB8F hwnd=0000000000000000 msg=0x0417 ... -> 0
=== caller_rva=0x58EE1 ===
106: ... DefWindowProcW caller_rva=0x1381F hwnd=00000000000201a0 msg=0x0002 ... -> 0
114: ... SetWindowLongPtrW caller_rva=0x58EE1 hwnd=00000000000201a0 index=0 value=0 -> 51654960
114: ... DefWindowProcW caller_rva=0x13647 hwnd=000000000002019a msg=0x0082 ... -> 0
114: ... SetWindowLongPtrW caller_rva=0x58EE1 hwnd=000000000002019a index=0 value=0 -> 140694915652376
```

Decimal `140694915652376` is hex `00007ff616781b18`, proving the child's
`USERDATA` was cleared during `WM_NCDESTROY`. There is exactly one
`0x4CB58`/`0x4CB70`/`0x4CB8F` sequence in the log. Static analysis still
cannot decide why that single returned `RAX` was NULL while a matching child
existed and was later destroyed: (a) a re-entrant/cleanup invocation of the
vtable-exposed `FUN_14004cb20` (`0x140178990`) whose nested create failed, or
(b) the activation-context early gate in `FUN_14005fb20` returning NULL for a
second nested create whose class registration was cached. Both are
hypotheses; neither is asserted as fact. Resolving this requires the new
log-and-forward instrumentation in option 1 below.

#### 10z.6 Minimal SDK-only fix options (proposals only — none applied)

All options use only `VirtualProtect` code/IAT/vtable patching and Win32 SDK
headers already permitted by `AGENTS.md`. No third-party hooking library,
no MSVC, no new dependency.

1. **Diagnostic-first (recommended next step, behavior-preserving).** Extend
   the existing IAT hooks so `Wrp81LifecycleCreateWindowExW` logs *all*
   `Tray*`/child class names with `parent`, `lpParam` and result (currently
   `IsTrackedClass` at `src/dllmain.cpp:197-201` logs only `Shell_TrayWnd` and
   `Progman`), and log the `FUN_14005fb20` result / `DAT_140173880` /
   `DAT_140173888` state at each `FUN_14005fa10` entry. This directly resolves
   10z.5 without changing behavior; then choose option 2-4 from evidence.
   Cost: higher log volume and one more narrow code probe; risk of perturbing
   timing is low but must be checked by a fresh Sandbox run.

2. **Activation-context repair (conditional on option 1).** If the early gate
   is the cause (`DAT_140173888 == -1`), patch that global to `0` ("no actctx")
   via `VirtualProtect`, or supply the required manifest activation context.
   Cost: visual-style/theme behavior may differ from the 8.1 original; only a
   Sandbox run can establish the visible effect.

3. **Parent-HWND substitution (conditional on option 1).** If the nested
   `TrayNotifyWnd` create has `hWndParent == NULL`, have the existing IAT hook
   substitute the captured `Shell_TrayWnd` HWND for that class only. Cost:
   z-order/ownership could change; narrow class-name guard limits blast radius.

4. **Bypass the notification-area gate (not recommended without 1-3).** Change
   the two bytes at `0x14003de99` (`74 ...` / `TEST EAX,EAX; JZ`) to skip the
   `return -1` path when `FUN_14004cb20` returns 0. This is a minimal
   `VirtualProtect` code patch, but downstream code still sends
   `0x402`/`0x416` to `object + 0xe0` (NULL), so a partially initialized tray
   is the likely result. Cost: possible null-dereference inside explorer;
   reject unless options 1-3 prove the child HWND can be made valid.

5. **Message suppression at `0x0090`/`WM_DESTROY` (rejected).** Already tried
   and recorded in ledger entries 139/140; it did not prevent the in-call
   teardown. Repeating it would be a known-inert change.

#### 10z.7 Evidence inventory and lifecycle

Target SHA-256
`72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450`.
Evidence produced in the earlier part of this same investigation:
`ev_2273b576ff648c4c446a38b4506df6f2bb7a0ebda72beede4c2dbd0670ff2cc8`,
`ev_88d0fcb1f487b73a081c9d450f998771ce1fa874d89556132fd13ea1d10fe279`,
`ev_b130dcc5c0805a05b34e7541eba399e8e8824d590a8e7bf2ef0c891b6b278635`,
`ev_590ea18be646d4ad938ac22db5e5c5c49bc4b13d93b4c31df84dd7a241c82337`,
`ev_1eeb622bbe15831905c842ea5903f335a578b9790bc97f6cf9a29b8d128e63de`,
`ev_7de9bdce5835512b555bf314c00b0a8736a9c2360c3f82af0b632578f2a9e609`,
`ev_8ee83077e55bd4dba79644f2a7de0e048b748b49fb5d6805856972f2b6b7fdbb`,
`ev_460de54d2c0024175b60b4c211dcb9f063e5263945461c6ed60a7db3e23370cc`,
`ev_0e002dd680588bf32191f4dadb94ac6a1f33492d91d4233c253becf038ccefd7`,
`ev_fa05d98b52522f9d6b194ae35c1a2742dc9554ed4be7a07093f4aa9df6b86cff`.
Evidence produced in this pass:
`ev_9b56b7d815b52c2a5da3e5ae1c1bb94f0853d6b4c6c3846165ae1ad399f983fc`,
`ev_fb5ceafabfc3eb5c6f253e8493736e8c519d5d2cd143cf9b60e774560fd81287`,
`ev_b0cfdfd3bfa5b7ca787bcfa8f902fadd4c444ec75d0b560d723f53deac463fe2`,
`ev_ccb5dde8b7eeda961a95596f1f8a7c836d39504acce949d99f23a2019a5f29cf`,
`ev_862a722afda14544fb15d028327fe61aa4d9548b9ebb363870b4589d1a240012`,
`ev_56d7b3e5335b4ee8f16b23a46b02a3e5caf81f7e39f0601a3fa9c491fd6d0ba0`,
`ev_6844a6140ffb6b792a0e3fa7309bd814ec4829d61f5b33f0666e6809d427f32a`,
`ev_ba6139671ec1d34fc50d74be72b5c3d1dec2c36bc326c1c60474e45782d4c3b2`,
`ev_91dd9c53a655b7d3cc9687e2813f4ed5761c2e9539ac3e5a9b431dc88faa99f8`,
`ev_ccddf7549413e2b7f033de6e8a848bad93af799cfd6b51056faeb75dffe483ab`,
`ev_c8bd595f7b68ab083f46f770155030ab2c6a54bc0af53b976f5445942da8cc30`.

Evidence produced in the final read-only pass:
`ev_9c4ccd58d5d8eac0d9a492f794636795377417085f17196c9f738a84fa59a70a`,
`ev_2f5781f80d02abec5a5d93d8d821b1dba7bfc1377c928aea11e8916727d4e760`,
`ev_c87838aca28fb9280bc037c8d0439f08317f560f1cbb91095940ac919497d795`,
`ev_a2ee2602e576a00a60d537cf3ef1371cd2f4a7507941c4fee7cbae97e8c0139c`,
`ev_7bdf85d27412b11c8be9b23d3ffdda5a446c5dad50212b3397a6e4b06144ad9f`,
`ev_b0895c33df604fe0093881f551559a387df71ec18924050b1a466da72b0abe9c`,
`ev_0407905af1f9fd23bc55f7bf386b7ace25c6c9df698d094e404da65403d629a0`,
`ev_4ba7c7f14392252f49e55f4f3eb540b6d48cfebf915aaf7ab2ed78269b6921d3`,
`ev_752e83bc7ecef43e49579991b686ac3ad88fd8d57efa1a6dfadcb9221119052f`,
`ev_8b8c2f26bda27b9fd770cd6b642cdfd74b6af0735dd6d98bc027dd7f6496dfe2`,
`ev_662228cf5d0b46f5b8365d5aefe3695fdd28c8800df08c0d8f8880ef53c0b4f3`.

Some intermediate calls returned inline records without an exposed evidence ID;
their complete, byte-stable set is preserved in the exported bundles.

Exact export commands (REA tool calls) and observed output:
`tools.rea.export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_create_failure_investigation.json", overwrite:true})`
→ `{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_create_failure_investigation.json","bytes":1362619,"records":54,"unknowns":0}`.
`tools.rea.export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_create_failure_investigation_final.json", overwrite:true})`
→ `{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_create_failure_investigation_final.json","bytes":1439757,"records":68,"unknowns":0}`.

REA session lifecycle commands and observed output:
`tools.rea.close_binary({})` → `{"result":null}`.
`tools.rea.reset_investigation({save_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_create_failure_reset_checkpoint.json",overwrite:true})`
→ `{"cleared_evidence_records":68,"cleared_unknown_revisions":0,"cleared_unknown_heads":0,"retained_target":false,"saved_bundle":{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_create_failure_reset_checkpoint.json","bytes":1439757,"records":68,"unknowns":0}}`.

Ruling: the failing gate is now localized to the `WM_CREATE` return path
(`FUN_14003de50` → `FUN_14004cb20` → `object+0xe0 == NULL`), and an additional
activation-context early gate is documented. **No behavioral fix was applied
in this pass. No Windows 8.1 shell success is claimed; no real Windows 8.1 x64
system was used.** Cost if wrong: the 10z.5 contradiction is reported as an
explicit unknown rather than resolved by inference, so no speculative patch
was justified.


## 10aa. Authorized diagnostic-only probe of the Shell_TrayWnd NULL return (2026-11-23)

This pass is strictly additive and diagnostic. No behavioral fix was applied or
attempted, and no host `explorer.exe` was launched. All runtime evidence came
from the disposable Windows Sandbox workflow in section 10o/10y. The target is
the same `explorer.exe` SHA-256
`72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450`.

### 10aa.1 Quick REA/Ghidra return-path check

REA 12.2/Ghidra was used read-only to enumerate every return path that can put
NULL into `object+0xe0`. Exact open command:

```
tools.rea.open_binary({path:"C:\\Users\\Ryzen\\Desktop\\WIN81SHELL CPP EDITION\\explorer.exe",provider_id:"ghidra"})
```

observed `{"path":"...explorer.exe","sha256":"72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450","kind":"executable","format":"pe","architecture":"x86_64"}`.

Findings:

* `FUN_14004cbb0` has exactly one `RET` (`0x14004cda1`). It calls
  `FUN_14005fa10` at `0x14004cd7c` (`MOV RSP,R11` at `0x14004cd99`) and leaves
  `RAX` untouched through the epilogue. The decompiler `void` annotation is an
  artifact; `RAX` is the nested child HWND. Assembly Evidence
  `ev_b0cfdfd3bfa5b7ca787bcfa8f902fadd4c444ec75d0b560d723f53deac463fe2`;
  pseudocode Evidence `ev_fb5ceafabfc3eb5c6f253e8493736e8c519d5d2cd143cf9b60e774560fd81287`.
* `FUN_14004cbb0` registers `TrayNotifyWnd`, `TrayClockWClass`,
  `TrayShowDesktopButtonWClass` and `TrayInputIndicatorWClass`, then calls
  `FUN_14005fa10(0,L"TrayNotifyWnd",0,0x56000000,0,0,0,0,param_2,0x12f,pHVar1,param_1)`.
  Forward call-graph Evidence
  `ev_8fe0da6243e17a84ed4de266de46e3652dd41ba36a7472e7c9ad050415058f3d`.
* `FUN_14005fa10` has exactly two NULL-producing paths. (a) The activation
  gate: `0x14005fa38 CALL FUN_14005fb20`, `0x14005fa3d TEST EAX,EAX`,
  `0x14005fa3f JZ 0x1400c406c`, `0x1400c406c XOR EAX,EAX`,
  `0x1400c406e JMP 0x14005fad9` — `CreateWindowExW` is never called. (b) The
  real `CreateWindowExW` at `0x14005fabf` returns NULL; `0x14005faca MOV RBX,RAX`
  and `0x14005fad6 MOV RAX,RBX` preserve that result. Assembly Evidence
  `ev_88d0fcb1f487b73a081c9d450f998771ce1fa874d89556132fd13ea1d10fe279`;
  pseudocode Evidence `ev_2273b576ff648c4c446a38b4506df6f2bb7a0ebda72beede4c2dbd0670ff2cc8`.
* `FUN_14005fb20` returns 0 without calling anything when
  `DAT_140173880 == (HANDLE)-1 && DAT_140173888 == -1`; otherwise it returns 0
  when `DAT_140173880 != -1` or `ActivateActCtx(DAT_140173880,param_1)` fails.
  `0x140188d98` is `PTR_ActivateActCtx_140188d98` and `0x140188d90` is
  `PTR_DeactivateActCtx_140188d90`. Assembly Evidence
  `ev_91dd9c53a655b7d3cc9687e2813f4ed5761c2e9539ac3e5a9b431dc88faa99f8`;
  pseudocode Evidence `ev_ba6139671ec1d34fc50d74be72b5c3d1dec2c36bc326c1c60474e45782d4c3b2`.
  `inspect_pe_imports` confirmed `ActivateActCtx`, `DeactivateActCtx`,
  `CreateActCtxW` and `ReleaseActCtx` are real named imports (not delay-only).
* `FUN_140102564` pseudocode Evidence
  `ev_4e5a7b5748f286c1fca563dea3ebb36a9fc229a44474bf8c012bdba0a895916a`
  covers creation/caching of the activation context behind `DAT_140173880`.

Evidence lifecycle (exact outputs):

```
tools.rea.export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_null_diagnostic_pass.json", overwrite:true})
-> {"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_null_diagnostic_pass.json","bytes":509967,"records":59,"unknowns":0}
tools.rea.close_binary({}) -> {"result":null}
tools.rea.reset_investigation({save_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_null_diagnostic_reset_checkpoint.json",overwrite:true})
-> {"cleared_evidence_records":59,"cleared_unknown_revisions":0,"cleared_unknown_heads":0,"retained_target":false,"saved_bundle":{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_tray_null_diagnostic_reset_checkpoint.json","bytes":509967,"records":59,"unknowns":0}}
```

New per-call assembly Evidence captured in this pass:
`ev_b0cfdfd3bfa5b7ca787bcfa8f902fadd4c444ec75d0b560d723f53deac463fe2`,
`ev_88d0fcb1f487b73a081c9d450f998771ce1fa874d89556132fd13ea1d10fe279`,
`ev_91dd9c53a655b7d3cc9687e2813f4ed5761c2e9539ac3e5a9b431dc88faa99f8`,
`ev_cff8c4b7942697dcd808fc74e99d947130b8e91668faf232ba9bb293ab40428c`,
`ev_663b54b4eb46f79152595ae6e44834975858bb2b2444d963e45d67409c72c46e`.

### 10aa.2 Diagnostic-only instrumentation and TDD

Added `src/diagnostic_classes.h` with the pure predicate
`Wrp81IsDiagnosticWindowClass`, now used by `IsTrackedClass` in
`src/dllmain.cpp`. The set is `Shell_TrayWnd`, `Progman`, any `Tray*` class,
`SysPager` and `ToolbarWindow32`. Added log-and-forward IAT probes for
`CreateActCtxW`, `ActivateActCtx` and `DeactivateActCtx` (all restore
`GetLastError` before returning), a `iat: diag actctx slots ...` install line,
and a class-tagged `wrp81: diag create-msg ... entered=1 ret=...` line in
`Hooked_DefWindowProcW` for `WM_NCCREATE`/`WM_CREATE`. No argument, return value,
call order or message is changed.

TDD RED command and output (baseline predicate, new classes still absent):

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_diagnostic_classes.exe 2>&1
& '.\tools\test_diagnostic_classes.exe'
```

```
PASS: Shell_TrayWnd is diagnostic
PASS: Progman is diagnostic
FAIL: TrayNotifyWnd is diagnostic
FAIL: TrayClockWClass is diagnostic
FAIL: TrayShowDesktopButtonWClass is diagnostic
FAIL: TrayInputIndicatorWClass is diagnostic
FAIL: SysPager is diagnostic
FAIL: ToolbarWindow32 is diagnostic
PASS: Start is not diagnostic
PASS: WorkerW is not diagnostic
PASS: null class is not diagnostic
PASS: integer-resource class is not diagnostic
RESULT failures=6
TEST_EXIT=1
```

TDD GREEN after extending the predicate (exact output):

```
PASS: Shell_TrayWnd is diagnostic
PASS: Progman is diagnostic
PASS: TrayNotifyWnd is diagnostic
PASS: TrayClockWClass is diagnostic
PASS: TrayShowDesktopButtonWClass is diagnostic
PASS: TrayInputIndicatorWClass is diagnostic
PASS: SysPager is diagnostic
PASS: ToolbarWindow32 is diagnostic
PASS: Start is not diagnostic
PASS: WorkerW is not diagnostic
PASS: null class is not diagnostic
PASS: integer-resource class is not diagnostic
RESULT failures=0
TEST_EXIT=0
```

### 10aa.3 Build and test verification

Exact build command:

```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all patch dist sandbox-payload 2>&1
```

Observed (exact):

```
make: Nothing to be done for 'all'.
.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
PATCH: TLS_PATCH=OK tls_rva=0x1CD80 callbacks_rva=0x26000 callbacks_va=0x37A896000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
```

followed by all five `1 file(s) copied.` lines for `dist` and `sandbox\payload`,
then `MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0`, `WRP81_DLL_BYTES=256539`.
UTF-16 byte scans confirmed the wide probes are embedded:
`WIDE[diag create-msg]=True`, `WIDE[ToolbarWindow32]=True`. Narrow scans
confirmed `STRING[diag ActivateActCtx]=True`,
`STRING[diag DeactivateActCtx]=True`, `STRING[diag CreateActCtxW]=True`,
`STRING[iat: diag actctx slots]=True`.

Full suite (three legacy tools require an image/dll argument; running them with
no argument correctly prints `USAGE=...` and exits 1):

```
tools\test_settingsync_policy.exe .\settingsyncpolicy.dll -> SETTINGSYNC_EXIT=0, RESULT policy0=1 policy1=1
tools\test_delay_import_patch.exe .\explorer.exe          -> DELAY_PATCH_EXIT=0, NEIGHBORS_UNCHANGED=1
tools\test_desktop_creation_check.exe .\explorer.exe      -> DESKTOP_CHECK_EXIT=0, NON_EXPLORER_INSTALL_RESULT=0
tools\test_taskbar_com_proxy.exe                          -> TASKBAR_EXIT=0, RESULT failures=0
tools\test_apvisual_stub.exe                              -> APVISUAL_EXIT=0, PASS: 0 failure(s)
tools\test_dcomp_create_device.exe                        -> DCOMP_SHIM_EXIT=0, QI_IDCOMPOSITIONDEVICE2_HR=0x00000000
tools\test_diagnostic_classes.exe                         -> TEST_EXIT=0, RESULT failures=0
```

### 10aa.4 Disposable Sandbox run

Exact launch command:

```
Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList '"C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb"' -PassThru
```

Observed `SANDBOX_LAUNCH_PID=5612`, `SANDBOX_COMPLETE=True`. No host
`explorer.exe` was launched. `sandbox_summary.txt` key lines:

```
RUN_AT=2026-11-23T20:12:16.8951219+00:00
USER=WDAGUtilityAccount
SANDBOX_EXPLORER_BEFORE=3716
SANDBOX_EXPLORER_AFTER=
LAUNCH_PID=4916
OTHER_EXPLORER_PIDS=
TARGET_EXITED=0
WIN_ENUM ENUM_COUNTS top=22 child=3 visible_top=0 visible_child=0 target_windows=12
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=ABSENT
WIN_ENUM TRAY_OWNED_BY_TARGET=0
WIN_ENUM CLASS WorkerW=FOUND
CAPTURE_RESOLUTION=1520x774
CAPTURE_BYTES=4705974
CAPTURE_ERROR=0
LOG_COPY_BYTES=36639
TARGET_STOPPED=1
RUN_COMPLETE=1
```

### 10aa.5 Decisive diagnostic trace

`sandbox\output\wrp81.log` (PID 4916, tid 4980). The log writes the literal four
characters `\r\n` between records, so the normalization used for exact
extraction was
`$raw.Replace('\r\n',"\n").Replace("\r","") -split "\n" | Where-Object { $_ -match '\[pid=' }`,
which yielded `RECORDS=283`.

Activation-context gate hooks were installed and produced failure-code lines
only at install time:

```
[pid=4916 tid=4920] iat: api-ms-win-core-sidebyside-l1-1-0.dll!ActivateActCtx old=00007ffaf3c34a50 new=00007ffae3c21460 writeback=ok
[pid=4916 tid=4920] iat: api-ms-win-core-sidebyside-l1-1-0.dll!DeactivateActCtx old=00007ffaf3c34aa0 new=00007ffae3c214f0 writeback=ok
[pid=4916 tid=4920] iat: api-ms-win-core-sidebyside-l1-1-0.dll!CreateActCtxW old=00007ffaf3c3d200 new=00007ffae3c21580 writeback=ok
[pid=4916 tid=4920] iat: diag actctx slots create=1 activate=1 deactivate=1
```

Exact count: `ACTCTX_CALL_RECORDS=0`. No `diag ActivateActCtx`,
`diag DeactivateActCtx` or `diag CreateActCtxW` call line exists anywhere in the
trace.

All nested `lifecycle CREATE` records:

```
class=TrayClockWClass            hwnd=0000000000030198 parent=000000000004002c menu=0x12f   preErr=183   err=183
class=TrayShowDesktopButtonWClass hwnd=000000000003019e parent=000000000004002c menu=0x133   preErr=183   err=183
class=TrayInputIndicatorWClass    hwnd=00000000000201a4 parent=000000000004002c menu=0x134   preErr=15105 err=183
class=SysPager                    hwnd=000000000003018a parent=000000000004002c menu=0       preErr=183   err=183
class=ToolbarWindow32             hwnd=00000000000201b0 parent=000000000003018a menu=0x5e0   preErr=183   err=6
class=ToolbarWindow32             hwnd=0000000000000000 parent=000000000002018a menu=0x5e0   preErr=183   err=1400
class=ToolbarWindow32             hwnd=0000000000020182 parent=000000000004002c menu=0x5e0   preErr=183   err=183
class=TrayNotifyWnd               hwnd=0000000000000000 parent=00000000000301a2 menu=0x12f   preErr=183   err=183
class=Shell_TrayWnd               hwnd=0000000000000000 parent=0000000000000000 menu=0       preErr=183   err=183
```

Creation-message entry/return lines (`diag create-msg`, exact records):

```
diag create-msg class=Shell_TrayWnd               hwnd=00000000000301a2 msg=0x0081 entered=1 ret=1
diag create-msg class=TrayNotifyWnd               hwnd=000000000004002c msg=0x0081 entered=1 ret=1
diag create-msg class=TrayClockWClass             hwnd=0000000000030198 msg=0x0001 entered=1 ret=0
diag create-msg class=TrayShowDesktopButtonWClass hwnd=000000000003019e msg=0x0081 entered=1 ret=1
diag create-msg class=TrayInputIndicatorWClass    hwnd=00000000000201a4 msg=0x0081 entered=1 ret=1
diag create-msg class=TrayInputIndicatorWClass    hwnd=00000000000201a4 msg=0x0001 entered=1 ret=0
```

The decisive ordered sequence at normalized records 227-233:

```
227: guard SetWindowLongPtrW caller_rva=0x58EE1 hwnd=00000000000201a4 index=0 value=0000000000000000 -> 50563008
228: guard DefWindowProcW caller_rva=0x13647 hwnd=000000000004002c msg=0x0082 wp=0x0 lp=0x0 -> 0
229: guard SetWindowLongPtrW caller_rva=0x58EE1 hwnd=000000000004002c index=0 value=0000000000000000 -> 140702933392152
230: lifecycle CREATE class=TrayNotifyWnd name=(null) hwnd=0000000000000000 style=0x56000000 ex=0x00000000 x=0 y=0 w=0 h=0 parent=00000000000301a2 menu=000000000000012f instance=00007ff7f4460000 param=00007ff7f45d1b18 caller=explorer.exe+0x5FAC5 preErr=183 err=183
231: guard SendMessageW caller_rva=0x4CB58 hwnd=0000000000000000 msg=0x043F wp=0x0 lp=0x0 -> 0
232: guard SendMessageW caller_rva=0x4CB70 hwnd=0000000000000000 msg=0x0401 wp=0x0 lp=0x0 -> 0
```

### 10aa.6 Ruling

1. The `FUN_14005fb20` `ActivateActCtx` failure path did **not** execute: zero
   activation-context calls were logged although all three IAT slots were
   patched successfully. Further, the failing `TrayNotifyWnd` create produced a
   `lifecycle CREATE` line, which is emitted only after the real
   `CreateWindowExW` was entered; therefore the activation-context early-return
   path (`0x1400c406c: XOR EAX,EAX`) was not taken for it. This removes the
   activation-context hypothesis raised in section 10z.
2. The NULL stored into `object+0xe0` is the **second** `TrayNotifyWnd` create,
   not the first. The first (`hwnd=0x4002c`, parent NULL) succeeded and received
   `WM_NCCREATE` with `ret=1`. The failing one has
   `parent=00000000000301a2`, which is the live `Shell_TrayWnd` (proved by the
   `diag create-msg class=Shell_TrayWnd hwnd=00000000000301a2 msg=0x0081`
   record), and `menu=0x12f`, matching `param_10=0x12f` of the
   `FUN_14004cbb0` call. It occurs immediately after `WM_NCDESTROY` of the first
   `TrayNotifyWnd` (`0x4002c`) and its `USERDATA` clear.
3. The failing create produced **no** `diag create-msg` line, so user32 never
   dispatched `WM_NCCREATE`/`WM_CREATE` for it. `err=183` was already set before
   the call (`preErr=183`) and is stale; it is not the failure reason. A sibling
   failure with the same shape (`ToolbarWindow32 hwnd=0 parent=0x2018a err=1400`,
   `ERROR_INVALID_WINDOW_HANDLE`, also with no creation-message record) suggests
   user32 rejected a child whose parent was being destroyed.
4. Remaining explicit unknown: the exact usermode/kernel32 reason user32
   rejected that child cannot be observed from the instrumented IAT layer; the
   parent-destroyed/invalid-parent explanation is strongly correlated but not
   proven. No speculative patch was applied.

No behavioral fix was applied in this pass. **No Windows 8.1 shell success is
claimed; no real Windows 8.1 x64 system was used; no host `explorer.exe` was
launched.** Cost if wrong: treating the stale `err=183` as causal, or applying a
blind parent-HWND substitution, would be unjustified by this trace; the
instrumentation is behavior-preserving and all seven tests are green.



## 10ab. RegisterClass/CreateWindow normalization pass (Proposal 1+3) â€” no fix

**Date:** 2026-11-24 (local). **No host `explorer.exe` launched. No Windows 8.1 shell success claimed.**

### 1) Existing log evidence reviewed (no new Sandbox run for this step)

Source: `sandbox/output/wrp81.log` from the 10aa run, PID 4916, tid 4980.

| Record | Exact observed line (trimmed) | Note |
|---|---|---|
| RegisterClassW | `wrp81: guard RegisterClassW class=Shell_TrayWnd wndproc=00007ff7f4461160 style=0x00000008 -> 49430 err=0` | Old logger did not record `hInstance`; style had no `CS_GLOBALCLASS` bit. |
| RegisterClassExW | `wrp81: guard RegisterClassExW class=TrayNotifyWnd wndproc=00007ff7f4461160 style=0x00000008 -> 49391 err=0` | Same wndproc as Shell_TrayWnd; style `0x8=CS_DBLCLKS`. |
| RegisterClassW | `TrayClockWClass style=0x3 -> 49383`, `TrayShowDesktopButtonWClass style=0xB -> 49307`, `TrayInputIndicatorWClass style=0x3 -> 49290` | Tray child classes registered by explorer. |
| SysPager/ToolbarWindow32 | No `RegisterClass*` log lines for `SysPager` or `ToolbarWindow32` | Expected: common controls classes are registered by comctl32, not by explorer through our RegisterClass hooks. |

TrayNotifyWnd create #1 (`hwnd=0x4002c`) had no `lifecycle CREATE` success line in the filtered scan because the lifecycle hook logs after real CreateWindowExW returns; the success was evidenced by `diag create-msg class=TrayNotifyWnd hwnd=000000000004002c msg=0x0081 entered=1 ret=1`. Create #2: `lifecycle CREATE class=TrayNotifyWnd name=(null) hwnd=0000000000000000 style=0x56000000 ex=0x00000000 x=0 y=0 w=0 h=0 parent=00000000000301a2 menu=000000000000012f instance=00007ff7f4460000 param=00007ff7f45d1b18 caller=explorer.exe+0x5FAC5 preErr=183 err=183`.

**SysPager `0x2018a` destruction context (PID 4916):** after `ToolbarWindow32 hwnd=0 parent=000000000002018a menu=0x5e0 ... preErr=183 err=1400`, explorer sent `TB_BUTTONCOUNT (0x0418)` to `0x201b0`, `0x0`, `0x20182` (`caller_rva=0x6A014`), then `wrp81: ntuser-destroy hwnd=000000000002018a class=(none) caller=0x7FFAE3B5317C` with stack `wrp81.dll+0xA5C7 wrp81.dll+0x317C explorer.exe+0x59C1F explorer.exe+0x59B84 explorer.exe+0x11DA USER32.dll+0xEF5C USER32.dll+0xE8CC USER32.dll+0x21303 ntdll.dll+0xA1474`. This is explorer cleanup, not a wrp81-initiated destroy.

**Correction to §10aa:** the lifecycle logger captures `preError=GetLastError()` *before* `SetLastError(0)`, calls real CreateWindowExW, then logs `err=<postError>`. Therefore `preErr=183 err=183` on the failing TrayNotifyWnd #2 create means the post-call GetLastError was 183 after an explicit pre-call clear; 183 is a real post-call value, not proof of stale pre-hook state. It remains ambiguous as a user32/create-path reason because it can be set by internal Win32 operations; it is not by itself a sufficient root-cause diagnosis.

### 2) Implementation (Proposal 1 + Proposal 3, conservative)

Files changed: `src/dllmain.cpp`, `src/com_hooks.cpp`, `Makefile`.

- **Proposal 1 (InitCommonControlsEx):** `DllMain PROCESS_ATTACH` now calls `InitCommonControlsEx` with `ICC_BAR_CLASSES|ICC_COOL_CLASSES|ICC_TAB_CLASSES|ICC_STANDARD_CLASSES|ICC_WIN95_CLASSES` (`0x000044FF`) and logs `wrp81: InitCommonControlsEx icc=... ok=... err=...`. `-lcomctl32` added to `wrp81.dll` link.
- **Proposal 3 (RegisterClass normalization):** `Hooked_RegisterClassExW/W` for tracked diagnostic classes (`Wrp81IsDiagnosticWindowClass`) copy the class struct, strip `CS_GLOBALCLASS` when present, normalize `hInstance` to `GetModuleHandleW(NULL)`, log `hInstance` and `norm=1`. On `ERROR_CLASS_ALREADY_EXISTS`, probe `GetClassInfoExW/W` for the normalized module and log `already-exists found=...`; original failure semantics are preserved (no fabricated ATOM returned). `Hooked_CreateWindowExW` and `Wrp81LifecycleCreateWindowExW` normalize `hInstance` to `GetModuleHandleW(NULL)` for tracked class creates.
- **Not applied:** Proposal 2 (invalid-parent NULL+1400 guard) â€” skipped per user direction because it replicates the observed real CreateWindowExW failure mode.

### 3) Build / tests / Sandbox

Commands:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all patch dist sandbox-payload
# exit 0; patch: "dll: ALL_OK"; dist/sandbox payload copied

& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools
& '.\tools\test_diagnostic_classes.exe'
# RESULT failures=0, DIAG_EXIT=0
```

Disposable Windows Sandbox (no host explorer): `Start-Process C:\Windows\System32\WindowsSandbox.exe -ArgumentList '"...\sandbox\wrp81_sandbox.wsb"'` (PID 8156). Summary: `LAUNCH_PID=4896`, `TARGET_EXITED=0`, `TARGET_STOPPED=1`, `WIN_ENUM CLASS Shell_TrayWnd=ABSENT`, `WIN_ENUM TRAY_OWNED_BY_TARGET=0`, `CAPTURE_ERROR=0`, `LOG_COPY_BYTES=36736`, `RUN_COMPLETE=1`.

### 4) Sandbox result â€” no improvement

| Check | Result |
|---|---|
| `InitCommonControlsEx` | `[pid=4896 tid=4900] wrp81: InitCommonControlsEx icc=0x000044FF ok=1 err=183` |
| Shell_TrayWnd RegisterClassW | `class=Shell_TrayWnd wndproc=00007ff6af3f1160 style=0x00000008 hInstance=00007ff6af3f0000 norm=1 -> 49307 err=0` |
| TrayNotifyWnd RegisterClassExW | `class=TrayNotifyWnd wndproc=00007ff6af3f1160 style=0x00000008 hInstance=00007ff6af3f0000 norm=1 -> 49428 err=0` |
| SysPager/ToolbarWindow32 RegisterClass | No explorer RegisterClass lines; common-control classes (expected). |
| TrayNotifyWnd #1 | `hwnd=00000000000301a8` created; `diag create-msg ... msg=0x0081 entered=1 ret=1`. |
| ToolbarWindow32 invalid-parent failure | `lifecycle CREATE class=ToolbarWindow32 ... hwnd=0000000000000000 ... parent=0000000000020188 menu=00000000000005e0 ... preErr=183 err=1400` |
| SysPager 0x20188 destroy | `ntuser-destroy hwnd=0000000000020188 class=(none) caller=0x7FFAE3F6317C`, stack includes `wrp81.dll+0xA5C7 wrp81.dll+0x317C explorer.exe+0x59C1F ...` |
| TrayNotifyWnd #2 | `lifecycle CREATE class=TrayNotifyWnd ... hwnd=0000000000000000 ... parent=00000000000301a0 menu=000000000000012f instance=00007ff6af3f0000 param=00007ff6af561b18 caller=explorer.exe+0x5FAC5 preErr=183 err=183` â€” **no WM_NCCREATE**. |
| Shell_TrayWnd after #2 | `Shell_TrayWnd hwnd=00000000000301a0` receives `WM_NCDESTROY`; `lifecycle CREATE class=Shell_TrayWnd ... hwnd=0000000000000000 ... err=183`; `WIN_ENUM CLASS Shell_TrayWnd=ABSENT`. |

### 5) Conclusion

Proposal 1+3 did **not** change the decisive failure. Tracked shell classes were already registered with `style=0x8` (no `CS_GLOBALCLASS`) and explorer-module-consistent hInstance; normalization was applied but not the active mismatch. The same cascade remains: `ToolbarWindow32 err=1400` on dead/invalid SysPager parent -> explorer destroys SysPager -> TrayNotifyWnd #1 NCDESTROY -> TrayNotifyWnd #2 pre-WM_NCCREATE `err=183` with live Shell_TrayWnd parent -> Shell_TrayWnd teardown/retry failure. The TrayNotifyWnd #2 `err=183` user32 rejection remains **unresolved** and requires below-IAT evidence (NtUserCreateWindowEx/user32 create-path trace) or a targeted explorer-path fix after proving the reinit caller.


## 10ac. SysPager 0x20188/0x30188 handle-reuse and stale-parent ToolbarWindow32 err=1400 (read-only)

**Date:** 2026-11-24 (local). **No host `explorer.exe` launched. No new Sandbox run. No Windows 8.1 shell success claimed.**

### Evidence (`sandbox/output/wrp81.log`, PID 4896, tid 4976)

| Line | Event | Interpretation |
|---:|---|---|
| 110 | `hwnd=0000000000020188 msg=0x0024/0x0081/0x0083`, `SetWindowLongPtrW ... hwnd=0000000000020188 index=-21 value=00007ff6af561b78` (caller_rva 0x4B599/0x4B5B2, explorer.exe), then `msg=0x0090/0x0082` on `0x20188`; parent `0x301a8` receives `WM_PARENTNOTIFY wp=0x1 lp=0x30188`; `lifecycle CREATE class=SysPager ... hwnd=0000000000030188 style=0x56010001 ... parent=00000000000301a8 ... caller=explorer.exe+0x5FAC5 preErr=183 err=183` | Same handle slot `0x0188` observed as `0x00020188` (short-lived window, NCCREATE->NCDESTROY inside explorer `rva 0x4B599/0x4B5B2/0x13109`) and then reused as `0x00030188` for the successful SysPager create. SysPager `0x30188` was live. |
| 111 | `lifecycle CREATE class=ToolbarWindow32 ... hwnd=0000000000020180 ... parent=0000000000030188 menu=0x00000000000005e0 ... err=6` | ToolbarWindow32 `menu=0x5e0` created OK under live SysPager `0x30188`. |
| 112 | TB_* init messages to `0x20180`; then `lifecycle CREATE class=ToolbarWindow32 ... hwnd=0000000000000000 ... parent=0000000000020188 menu=00000000000005e0 ... preErr=183 err=1400` | Second ToolbarWindow32 create used **stale parent `0x00020188`** (old reuse counter, destroyed slot) instead of live `0x00030188`. `ERROR_INVALID_WINDOW_HANDLE` is explained by stale HWND. |
| 113 | `lifecycle CREATE class=ToolbarWindow32 ... hwnd=0000000000020184 ... parent=00000000000301a8 menu=0x5e0 ... err=183` | Third ToolbarWindow32 created OK under TrayNotifyWnd `0x301a8`. |
| 115-116 | `TB_BUTTONCOUNT 0x0418` to `0x20180,0x0,0x20184` (`caller_rva=0x6A014`); `ntuser-destroy hwnd=0000000000020188 class=(none) caller=0x7FFAE3F6317C`; stack `wrp81.dll+... explorer.exe+0x59C1F explorer.exe+0x59B84 explorer.exe+0x11DA USER32.dll+...` | Explorer tray cleanup destroyed `0x20188` handle object after the err=1400 failure/cascade. `FUN_140059b90` (`0x140059c1f`) destroys tray HWND `param_1+0x60` and clears tray state. |

### REA (read-only)

- `FUN_14005fa10` (`0x14005fac5`, Evidence `ev_c77d481819ae917bfec71c75c6896dff03a30f811ef480155395b1a292ea6545`): actctx-gated `CreateWindowExW` wrapper.
- `FUN_14004bf08` (`0x14004bf08`, Evidence `ev_...` from procedure_pseudo_code): creates `ToolbarWindow32` with `menu=0x5e0` (`local_b0=0x5e0`), parent from `param_2` (`local_b8=param_2`), stores HWND in `*param_1`, initializes TB metrics/styles. Caller: `0x14004b8a4`.
- `FUN_14004b8a4` (`0x14004b8a4`): creates SysPager `*(param_1+0x38)=FUN_14005fa10(...,"SysPager",...,0x56010001,...)`, then calls `FUN_14004bf08(pLVar1,*(param_1+0x38))`, `FUN_14004bf08(puVar11,*(param_1+0x60))`, `FUN_14004bf08(param_1+0x148,*(param_1+0x20))`. The three observed ToolbarWindow32 creates map by menu=0x5e0 and parents, but the second call receiving stale `0x20188` is **not explained by decompile alone** (decompile shows `*(param_1+0x60)` as second parent, while runtime shows `0x20188` then `0x301a8` as third). This requires runtime arg capture or deeper callsite disassembly.
- `FUN_140059b90` (`0x140059c1f`, Evidence `ev_0dfdd0d59b1716700bb456585b8028f476f6a4be3d1101f31abf1f48980f14e1`): tray teardown; `DestroyWindow(*(HWND*)(param_1+0x60))` explains descendant SysPager destruction in explorer cleanup stack.
- `FUN_140069fe4` (`0x14006a014`, Evidence `ev_e2009a4de3f6b2402efd79a7cf7d46532237fc992f7705e0d63e1a9cac0871db`): `TB_BUTTONCOUNT` sender.

### Assessment

- **Confirmed:** failing ToolbarWindow32 create used stale parent `0x00020188` while live SysPager was `0x00030188`; `err=1400` is expected for stale/destroyed HWND. Same slot, different reuse counter.
- **Confirmed source of stale handle:** line 110 shows `NotifyIconOverflowWindow` wndproc `FUN_140013010` (rva 0x4B599/0x4B5B2/0x13109) creating hwnd `0x20188`, setting `GWLP_USERDATA`, then receiving `0x0090/WM_NCDESTROY` with no WM_CREATE/lifecycle success — CreateWindowEx for NotifyIconOverflowWindow returned NULL. `FUN_1400472ec` (ev `ev_b8d90db3a0fa7b32e0fdfed604402a73c7fb61cf80d820e946aa11fb32e77458`) on failure does `*(param_1+8)=0; return iVar5;` but **does not clear `*(param_1+0)`**; wndproc already stored hwnd at object+0. `FUN_14004b8a4` then passes stale `*(param_1+0x60)` as parent to `FUN_14004bf08` (ToolbarWindow32 menu=0x5e0), producing err=1400.
- **Not fully proven:** why `FUN_14004d210` (NotifyIconOverflowWindow WM_CREATE, ev `ev_ec0fce20b8e0da974755ca4275eab215bb7e3c1f25e68cfed813b99a75bb0125`) returned -1 on Win10. Decompile shows it requires SysLink child (`L"SysLink"`, 0x40000001) and tooltips_class32 child; success only when both non-null. `ICC_LINK_CLASS` (0x8000) was not included in wrp81's InitCommonControlsEx (0x44FF). SysLink/tooltips_class32 creates are not lifecycle-tracked, so log cannot directly confirm their failure; ICC_LINK_CLASS omission is a strong, unproven candidate.
- **Not proven:** resource 0x358 load / string build failure in `FUN_1400475b0` (ev `ev_e87e37516d47c1d70de4163e76f1fb4c8106538ba002399ce0c34942e3148bca`) as alternate cause.

### Minimal SDK-only fix proposal (not applied)

1. **Primary candidate (small, SDK-only):** add `ICC_LINK_CLASS` to InitCommonControlsEx in `DllMain` (e.g. `icc=...|ICC_LINK_CLASS`, 0xC4FF). Rationale: `FUN_14004d210` requires SysLink; SysLink class requires ICC_LINK_CLASS initialization on comctl32 v6. Verify by rebuilding, disposable Sandbox, and checking NotifyIconOverflowWindow/SysLink creation. No behavior change outside common-controls registration.
2. **Diagnostic (safe, first/additive):** temporarily track `SysLink`/`tooltips_class32`/`NotifyIconOverflowWindow` in lifecycle/diagnostic class logging, or log SysLink CreateWindowExW outcome around FUN_14004d210 via targeted hook, to prove the exact failing child. No behavior change.
3. **Defensive stale-handle guard (secondary, after proof):** on tracked `ToolbarWindow32 menu==0x5e0` create failure with `err==1400` and `!IsWindow(parent)`, log and optionally retry only with proven-correct live SysPager; do not apply without proof. Do not clear explorer object memory.
4. **Do not** return NULL/1400 early as a blanket rule (Proposal 2 rejected). No WM_DESTROY/0x0090 suppression.

**Status:** stale-handle propagation path confirmed; NotifyIconOverflowWindow WM_CREATE failure is the proximate cause; exact Win10-incompatibility inside FUN_14004d210 is strongly suspected ICC_LINK_CLASS omission but not log-proven. No code fix applied.

## 10ad. Residual `0x5BB`: WER/Winlogon restart and host `twinui.pcshell.dll` fail-fast (2026-11-24)

**Date:** 2026-11-24 (local). **No host `explorer.exe` launch. No real Windows 8.1 x64 `explorer.exe` run. No Windows 8.1 shell success claimed.** Production shim behavior was not changed in this section; only the disposable-Sandbox harness script and a harness-only test were extended.

### 1. Harness-only diagnostic extension, TDD RED/GREEN

A failing harness test was written first at `tools\test_sandbox_event_xml.ps1`. RED against the archived pre-XML summary, then GREEN against the new Sandbox summary:

Exact command:
```powershell
& '.\tools\test_sandbox_event_xml.ps1' -SummaryPath 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_prev_0x5bb_before_events\sandbox_summary.txt'; 'RED_EXIT=' + $LASTEXITCODE; & '.\tools\test_sandbox_event_xml.ps1'; 'GREEN_EXIT=' + $LASTEXITCODE
```

Exact observed output after the regex fix:
```text
FAIL no EVENTLOG_XML line in sandbox summary
RED_EXIT=1
PASS sandbox summary contains EVENTLOG_XML and WER_FILE diagnostics
GREEN_EXIT=0
```

The final test asserts that the summary contains `EVENTLOG_XML`, `WER_FILE`, and `WER_FILE_COUNT>=1`. An intermediate, stronger assertion for `ExceptionInformation` was removed because the surfaced WER event XML and `Report.wer` do **not** expose `ExceptionInformation[0]`; that internal HRESULT remains unpinned. This is a harness-only change; no target code, hook, context, or exception disposition was modified.

`sandbox\run_wrp81_sandbox.ps1` was extended to emit:
- `EVENTLOG_XML ...` from `Get-WinEvent` plus `ToXml()` for matching Application events.
- `WER_FILE ...` and `WER_FILE_LINE ...` from `LOCALAPPDATA\...\WER\ReportQueue`, `LOCALAPPDATA\...\WER\ReportArchive`, `C:\ProgramData\Microsoft\Windows\WER\ReportQueue`, `C:\ProgramData\Microsoft\Windows\WER\ReportArchive`, and `C:\ProgramData\Microsoft\Windows\WER\Temp`.

Exact harness copy/hash command:
```powershell
$errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath 'sandbox\run_wrp81_sandbox.ps1').Path,[ref]$null,[ref]$errors); 'SCRIPT_PARSE_ERRORS=' + @($errors).Count; $make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'; & $make sandbox-payload; 'MAKE_SANDBOX_PAYLOAD_EXIT=' + $LASTEXITCODE; Get-FileHash -Algorithm SHA256 -LiteralPath @('sandbox\run_wrp81_sandbox.ps1','sandbox\payload\run_wrp81_sandbox.ps1') | ForEach-Object { $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
```

Exact observed output:
```text
SCRIPT_PARSE_ERRORS=0
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c if not exist sandbox\payload mkdir sandbox\payload
cmd /c del /Q sandbox\payload\*.* 2>NUL
cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
        1 file(s) copied.
cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
MAKE_SANDBOX_PAYLOAD_EXIT=0
sandbox\run_wrp81_sandbox.ps1 A7D01E2EF3BFC2D0E56A11E2A72F81E9D71F919ADB87886A9477A0891F0C18B4
sandbox\payload\run_wrp81_sandbox.ps1 A7D01E2EF3BFC2D0E56A11E2A72F81E9D71F919ADB87886A9477A0891F0C18B4
```

Two later harness-only edits added the ProgramData WER roots and `WER_FILE_LINE` extraction. Final hash verification command:
```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','sandbox\payload\wrp81.dll','explorer_wrp.exe','sandbox\payload\explorer.exe','sandbox\run_wrp81_sandbox.ps1','sandbox\payload\run_wrp81_sandbox.ps1') | ForEach-Object { $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
```

Exact observed output:
```text
wrp81.dll 602036F77E76A160D37FD4D9C6F7539D292BE6D13F1476255E09BFDEDA1E3005
sandbox\payload\wrp81.dll 602036F77E76A160D37FD4D9C6F7539D292BE6D13F1476255E09BFDEDA1E3005
explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
sandbox\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
sandbox\payload\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
```

### 2. Final disposable Sandbox run

Exact launch command:
```powershell
$errors=$null; [void][System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath 'sandbox\run_wrp81_sandbox.ps1').Path,[ref]$null,[ref]$errors); 'SCRIPT_PARSE_ERRORS=' + @($errors).Count; $make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'; & $make sandbox-payload | Select-Object -Last 2; 'MAKE_EXIT=' + $LASTEXITCODE; $base='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox'; $out=Join-Path $base 'output'; Remove-Item -LiteralPath (Join-Path $out 'sandbox_summary.txt'),(Join-Path $out 'wrp81.log'),(Join-Path $out 'desktop_capture.bmp') -Force -ErrorAction SilentlyContinue; $p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + (Join-Path $base 'wrp81_sandbox.wsb') + '"') -PassThru; 'SANDBOX_LAUNCH_PID=' + $p.Id; $p.WaitForExit(); 'SANDBOX_COMPLETE=' + $p.HasExited; 'SANDBOX_EXIT=' + $p.ExitCode; Get-Content -LiteralPath (Join-Path $out 'sandbox_summary.txt') -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(TARGET_EXITED|EXPLORER_PROCESS|WER_FILE_LINE|WER_FILE_COUNT|RUN_COMPLETE|SHUTDOWN_EXIT)' } | Select-Object -First 24
```

Exact observed output:
```text
SCRIPT_PARSE_ERRORS=0
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
MAKE_EXIT=0
SANDBOX_LAUNCH_PID=14292
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=2516 parent=2484 cmd=explorer.exe
WER_FILE_LINE path=C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_explorer.exe_9cf6d1870b94b9b4590c0345eb22328a05556_541e3791_e1277b7f-59bd-4f27-9444-9afec6d351d5\Report.wer line=Sig[6].Name=Exception Code
WER_FILE_LINE path=C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_explorer.exe_9cf6d1870b94b9b4590c0345eb22328a05556_541e3791_e1277b7f-59bd-4f27-9444-9afec6d351d5\Report.wer line=Sig[7].Name=Exception Offset
WER_FILE_COUNT=2
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
```

Exact process/command lines from the same summary:
```text
LAUNCH_PID=5004
TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe" 
TARGET_PARENT_PID=4324
```

Exact decisive event-log lines (flattened by the harness; the `EVENTLOG_XML` lines carry the same `EventData` values):
```text
EVENTLOG time=2026-11-24T17:54:29.2282715+00:00 provider=Application Error id=1000 level=Error msg=Faulting application name: explorer.exe, version: 6.3.9600.17415, time stamp: 0x54503a3a Faulting module name: twinui.pcshell.dll, version: 10.0.19041.7663, time stamp: 0x5c984af3 Exception code: 0x80270233 Fault offset: 0x00000000004dc6ec Faulting process id: 0x138c Faulting application start time: 0x01dd7c3cd9770746 Faulting application path: C:\wrp81_test\explorer.exe Faulting module path: C:\Windows\system32\twinui.pcshell.dll Report Id: f9c8e2d2-dcef-4342-ae70-97ede4043149 Faulting package full name: Faulting package-relative application ID: 
EVENTLOG time=2026-11-24T17:54:30.1037087+00:00 provider=Microsoft-Windows-Winlogon id=1002 level=Information msg=The shell stopped unexpectedly and explorer.exe was restarted.
EVENTLOG time=2026-11-24T17:54:31.9167684+00:00 provider=Windows Error Reporting id=1001 level=Information msg=Fault bucket 1628526004816133739, type 4 Event Name: APPCRASH Response: Not available Cab Id: 0 Problem signature: P1: explorer.exe P2: 6.3.9600.17415 P3: 54503a3a P4: twinui.pcshell.dll P5: 10.0.19041.7663 P6: 5c984af3 P7: 80270233 P8: 00000000004dc6ec P9: P10: Attached files: \\?\C:\ProgramData\Microsoft\Windows\WER\Temp\WERACE9.tmp.WERInternalMetadata.xml These files may be available here: \\?\C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_explorer.exe_9cf6d1870b94b9b4590c0345eb22328a05556_541e3791_e1277b7f-59bd-4f27-9444-9afec6d351d5 Analysis symbol: Rechecking for solution: 0 Report Id: f9c8e2d2-dcef-4342-ae70-97ede4043149 Report Status: 268435456 Hashed bucket: ef680c9cd0f
EVENTLOG_COUNT=5
```

Exact `Report.wer` signature fields observed in the `WER_FILE` line:
```text
Sig[6].Name=Exception Code Sig[6].Value=80270233 Sig[7].Name=Exception Offset Sig[7].Value=00000000004dc6ec
```

No `ExceptionInformation` / `ExceptionInformation[0]` was present in the captured event XML or `Report.wer`; there is no runtime evidence for the internal HRESULT that reached the fail-fast wrapper.

### 3. Stock-Explorer control (same kill/restart sequence)

Exact command:
```powershell
$base='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox'; $p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + (Join-Path $base 'wrp81_control.wsb') + '"') -PassThru; 'SANDBOX_LAUNCH_PID=' + $p.Id; $p.WaitForExit(); 'SANDBOX_COMPLETE=' + $p.HasExited; 'SANDBOX_EXIT=' + $p.ExitCode; Get-Content -LiteralPath (Join-Path $base 'controlout\stock_control_summary.txt') -ErrorAction SilentlyContinue
```

Exact observed output (key lines):
```text
SANDBOX_LAUNCH_PID=20720
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
SANDBOX_EXPLORER_BEFORE=3936
SANDBOX_EXPLORER_AFTER=
STOCK_EXE=C:\Windows\explorer.exe
LAUNCH_PID=4980
OTHER_EXPLORER_PIDS=
TARGET_EXITED=0
SANDBOX_EXPLORER_AFTER_SLEEP=4980
WIN_ENUM WINDOW hwnd=0x301A6 pid=4980 class=Shell_TrayWnd visible=1 target=1
WIN_ENUM WINDOW hwnd=0x2016E pid=4980 class=Progman visible=1 target=1
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
SHUTDOWN_REQUESTED=1
```

Control ruling: the harness kill/restart sequence alone does not produce `TARGET_EXITED=1`, `0x5BB`, WER `0x80270233`, or non-target taskbar ownership.

### 4. Static `twinui.pcshell.dll` analysis (read-only REA/Ghidra 12.2)

Target: `C:\Windows\System32\twinui.pcshell.dll`, SHA-256 `5b741c5bc9b0a74efaa19a292573bcaad570e5532a63b0082e93fab4e1d12142`, image base `0x180000000`.

The final `ntuser-destroy-stack` frames from the target log mapped as follows:
| Runtime return address | Procedure | Evidence |
|---|---|---|
| `twinui.pcshell.dll+0x1CCD86` | `FUN_1801ccd68` | `ev_7573a7b0ac12d3cfe48a048ce7d406769b8f87bf3763e9bfdc9214efb74fd2ed` |
| `twinui.pcshell.dll+0x1CCE85` | `FUN_1801cce54` | `ev_a3bf0d26a8cdab27256b8b03005110aef7e41180de1f2119b82e72e179b4fae3` |
| `twinui.pcshell.dll+0x1CD7A1` | `FUN_1801cd770` | `ev_598912d2ba14ef9c527d7d3e3d8638e1ea5c6cbc8924644598eb7e2202cc7abf` |
| `twinui.pcshell.dll+0x1CCB0F` | `FUN_1801cca88` | `ev_7a6e575b3f29452efbd2cf15a543a1826c1ae5b70cf8a536b0b1991e368e6cd1` |
| `twinui.pcshell.dll+0x1C8184` | `FUN_1801c7fb4` | `ev_83f1f1f3b657aaac6f7fbcd8f2d992e865904d34d1efbc9d230cfb6b37d633a6` |
| `twinui.pcshell.dll+0x1C0B00` | `FUN_1801c06d0` | `ev_2e4035972c3417dddcc5fb248b8498724e4152a62537c9fffa0e286aff0f1e2c` |
| `twinui.pcshell.dll+0x1B4090` | `FUN_1801b403c` | `ev_15cd3c25e30cbd1490945dd9e10cfe9eed9d065ebda157d07a8901ca46552c1d` |
| `twinui.pcshell.dll+0x1B98A5` | `FUN_1801b9860` | `ev_aba0585be5feab51e43e0d279df87c6b56a6735218e7e324f4eaa30130ed11f0` |
| `twinui.pcshell.dll+0x1A9CE7` | `FUN_1801a9c70` | `ev_dfdb055d8e1771af00ecb39596951be99e749cff489523f7b96ea816af2f5df3` |

Fail-fast mechanism:
- `FUN_1804dc26c` receives an `HRESULT*` in `RDX` and writes `0x8027ffff` on return: pseudo `ev_b11019d5ed03b42bfa378f31a0ca23c412fd7ffaac65b99e229b78d9c7cec7e5`, assembly `ev_a1f225e11e36286c605d9c56d53fb5d24187722f2ba70cf02952e235110096ca`; callers `ev_7b68d690c815f1c8d63af9a83e9aaafce8c1c5d0a989d861eb9d6416fda63e6e`, xrefs `ev_a668851a362168d8c5725334fa1cbf9219f7933e8b7eaac7531cf96b60d7b0c7`.
- `FUN_1804dc634` uses `DAT_1806479e4` bytes `33 02 27 80` = `0x80270233` as `ExceptionCode` and places the HRESULT in `ExceptionInformation[0]` before raising fail-fast: pseudo `ev_b6a5cb2f7c161758c9dac97bcbfc45c1c91f687fdab9183cbf012e869b04a51b`, assembly `ev_c8c3d8e4900a211f8046d38f0293e24c6bbcae8589afaabb3623a0b9d9bce560`, data bytes `ev_d1a42591c242ae6583747dc18f38fbf351994c46be434143f6c10b3bd3d92a5d`, symbol `ev_cf4155c615c8eb1497ea7c9d50942740a54c05cb7100843043b79f9fe39a471b`; callers `ev_fcbb888530764ef381f23780ef73d16b9566db5020ea0a444f133491a0836941`, xrefs `ev_98a659da077e874ffa236a1a77ac9d3064ce0b433c946c0435e8602ba6f5f335`.
- Fault offset `0x4dc6ec` is a NOP after `RaiseFailFastException`: instruction `ev_94024d3c5f9af7449c47bc780af6198c35c0ea3f9b5dc8d60e3450138e6e5a2a`, containment lookup `ev_6679b4c60a516afa2e170a8774cfdce30e0fbb6dc8f99088c27e4aa9aed8cb69`.

Candidate wrapper call sites (enumerated, not selected):
- `FUN_1801c7fb4`: assembly `ev_5452e978630c2f1ef7ed824e006b5ea6d4143b154c1ed4ee0d46972e2ffd8189`, pseudo `ev_a77f2f5475a64edcfde9585c8a3e6634094251b7377eeab34e1c4b73ebb87f55`; source-line immediates `0x1363`, `0x1369`, `0x136c`, `0x1373`, `0x1376`, `0x137e`, `0x1381`, `0x1389`, `0x138c`, `0x1394`, `0x139e`, `0x13a5`, `0x13a8`, `0x13b0`.
- `FUN_1801c06d0`: assembly `ev_e8263810ca8ba10b06f3ab73da9138a660a41e3883d4f7b4ca06adab24d51be0`, pseudo `ev_e4dad76fead016d54b93ef773822ceff100897b17d63da4009ff97c5f6062671`; source-line immediates `0x12f0`, `0x12f3`, `0x12f6`, `0x12fe`, `0x130d`, `0x1316`, `0x1336`, `0x133c`, `0x1359`.
- Helper `FUN_1801cca88`: assembly `ev_f75482731d3ad49b212ec22bb2f90208ef28c903e28750d224801aaa4316f56e`, pseudo `ev_59d915a440b80c8a692ad5ad72aa8aa65b7cab5ebcf29b96aa1827c344d1a8dc`.
- GUID constants read near the candidate path include `743bc0bd-69f0-4f28-8401-047ae0c0ffee` (`ev_e4d43f81bfcb9428a1d14b0f5af6413cc76e9ff583423d2be8c06141780d9655`), `a98c0472-db38-4f6d-ba6f-6bf60514f600` (`ev_75b8069b096ad62b58286d2f92fbdd27e555eaa735fef79f01b0356bd9b9f7b5`), `abda261c-6cda-4269-9160-4a16fbc0ffee` (`ev_208a6ab57f5142d7311a5c9e6aa69370437f1504d3ce1549733c665e59f8f455`), and `f89b0985-7620-4f91-ad6d-a2ab45c0ffee` (`ev_8c154bb47d171c25f7bc6e78a1fe19124d63721fcdb115a3ccb5afee80d87afd`).

Evidence persistence:
```text
export_evidence_bundle path=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_evidence_residual_0x5bb.json bytes=18318761 records=242 unknowns=0
close_binary snapshot_path=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_rea_snapshot_residual_0x5bb.json bytes=7135049 primitive_entries=1 workflow_entries=0 evidence_records=62
```

### 5. Ruling

- `0x80270233` is `IMSC_E_SHELL_COMPONENT_STARTUP_FAILURE`. WER and Winlogon prove the **target PID 5004 really crashed inside host `twinui.pcshell.dll`** and that Winlogon restarted Explorer as PID 2516. This supersedes the earlier harness-only explanation for `0x5BB`.
- `0x5BB` is statically `ERROR_RESTART_APPLICATION` (1467). Its runtime appearance is tied to the WER/Winlogon restart path; this evidence does **not** prove it is a literal `WinMain` return constant. Static target evidence `ev_93c72564616fb45bd518373d0651337e706a3745af235f749a4389f2e67c4983` shows `FUN_14006e390` posting `0x5bb`, and `ev_d64661307db5648e3278092dc157571d52d1d6100f54edee62450deaf5d77b3d` shows a WNF state related to restart; neither changes the WER ruling.
- Post-exit `Shell_TrayWnd`/`Progman` ownership by restarted PID 2516 is expected after Winlogon restart; it is not evidence that the target created a visible shell.
- The exact internal HRESULT/interface that reaches `FUN_1804dc634` remained unknown **at the time section 10ad was written** because WER does not expose `ExceptionInformation[0]`. Section 10ae below supplies it via a diagnostic hook. No shim context mutation or exception suppression was added.
- No real Windows 8.1 x64 `explorer.exe` was run; Windows 8.1 shell success remains unclaimed.

## 10ae. Exact fail-fast HRESULT and caller pinned by diagnostic hook (2026-11-24)

**Date:** 2026-11-24 (local). **No host `explorer.exe` launch. No real Windows 8.1 x64 `explorer.exe` run. No Windows 8.1 shell success claimed.** This section supersedes the "internal HRESULT remains unpinned" statement in 10ad parts 1 and 5. The only production change is a read-only, log-and-forward diagnostic; it changes no COM result, exception disposition, context, or target behavior.

### 1. TDD RED then GREEN

A failing test was written first at `tools\test_raise_fail_fast_hook.cpp`. Exact command and observed output before implementation:

```powershell
& '.\tools\test_raise_fail_fast_hook.exe'; 'RAISE_FAIL_FAST_TEST_EXIT=' + $LASTEXITCODE
```
```text
FAIL: missing Wrp81FormatRaiseFailFastDiagnostic export
RAISE_FAIL_FAST_TEST_EXIT=1
```

Production implementation (all diagnostic-only): `src\dllmain.cpp` exports `Wrp81FormatRaiseFailFastDiagnostic` (formats code, flags, parameter count, `ExceptionInformation[0..3]`, low-32 HRESULT, module+RVA stack) and `Wrp81EnsureRaiseFailFastDiagnostic` (lazily patches only `twinui.pcshell.dll`'s `api-ms-win-core-errorhandling-l1-1-2.dll!RaiseFailFastException` IAT slot); `Hooked_RaiseFailFastException` logs, flushes, then calls the original with unchanged arguments. The lazy installer is called from the existing `Hooked_NtUserDestroyWindow` probe and from narrow lifecycle hooks. Exports added to `wrp81.def`; Makefile targets `tools`, `tests`, and the new test added. `src\com_hooks.cpp` line 1408 calls the installer before forwarding `NtUserDestroyWindow`.

Exact GREEN command (full local suite, output archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_failfast_20261124.txt`):

```powershell
$log = 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_failfast_20261124.txt'
$tests = @(
  @{ Name='test_settingsync_policy.exe'; Args=@('.\settingsyncpolicy.dll') },
  @{ Name='test_delay_import_patch.exe'; Args=@('.\explorer.exe') },
  @{ Name='test_desktop_creation_check.exe'; Args=@('.\explorer.exe') },
  @{ Name='test_taskbar_com_proxy.exe'; Args=@() },
  @{ Name='test_apvisual_stub.exe'; Args=@() },
  @{ Name='test_dcomp_create_device.exe'; Args=@() },
  @{ Name='test_diagnostic_classes.exe'; Args=@() },
  @{ Name='test_raise_fail_fast_hook.exe'; Args=@() }
)
$lines = @()
foreach ($t in $tests) {
  $out = & (Join-Path '.\tools' $t.Name) @($t.Args) 2>&1
  $exitCode = $LASTEXITCODE
  $lines += "TOOL=$($t.Name) EXIT=$exitCode"
  foreach ($line in $out) { $lines += "  $line" }
}
$lines | Set-Content -LiteralPath $log -Encoding UTF8
```

Exact observed output for the new test (archive lines 87-91):

```text
TOOL=test_raise_fail_fast_hook.exe EXIT=0
  FORMATTER_EXPORT=00007ffb97292b20 INSTALLER_EXPORT=00007ffb97293030
  FORMATTER_USED=185 LINE=raise-fail-fast code=0x80270233 flags=0x00000001 n=4 hresult=0x80070490 p0=0xFFFFFFFF80070490 p1=0x0000000000000011 p2=0x0000000000000022 p3=0x0000000000000033 record=00000072455ffb30
  
  RAISE_FAIL_FAST_TEST_EXIT=0
```

All eight tools reported `EXIT=0` (`TOOL=test_settingsync_policy.exe` through `TOOL=test_raise_fail_fast_hook.exe`); `RESULT failures=0`, `0 failure(s)`, `DCOMP_SHIM_EXIT=0` all present in the archive. `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests` returned `make: Nothing to be done for 'tests'.` because the test binaries were already current.

### 2. Exact build/patch/dist/hash chain

Exact command (archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_build_failfast_20261124.txt`):

```powershell
$make = 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe
& $make dist sandbox-payload
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','sandbox\payload\wrp81.dll','explorer_wrp.exe','sandbox\payload\explorer.exe','sandbox\run_wrp81_sandbox.ps1','sandbox\payload\run_wrp81_sandbox.ps1') | ForEach-Object { $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
```

Exact observed output (archive lines 1-34, exit markers added by the runner):

```text
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x1F5A0 callbacks_rva=0x29000 callbacks_va=0x37A899000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
MAKE_DIST_SANDBOX_EXIT=0
wrp81.dll 2A3D8D7B44BCB4B6E12A80279A384080C177F555EA4874A5E5D8B01A2D1D6E3D
sandbox\payload\wrp81.dll 2A3D8D7B44BCB4B6E12A80279A384080C177F555EA4874A5E5D8B01A2D1D6E3D
explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
sandbox\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
sandbox\payload\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
```

Root and payload hashes match for all six files. Pre-run backup: `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_before_failfast_20261124-181538`.

### 3. Disposable Sandbox run (no host launch)

Exact launch command:

```powershell
Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList '"C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb"' -PassThru
```

Exact observed outcome: `SANDBOX_COMPLETE=True`, `POLL_ITERATIONS=4`, `SANDBOX_LAUNCH_PID=10752`. `sandbox\output\sandbox_summary.txt` key lines (exact):

```text
USER=WDAGUtilityAccount
LAUNCH_PID=5016
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=4828 parent=2504 cmd=explorer.exe
EVENTLOG time=2026-11-24T18:15:52.3761028+00:00 provider=Application Error id=1000 level=Error msg=Faulting application name: explorer.exe, version: 6.3.9600.17415, time stamp: 0x54503a3a Faulting module name: wrp81.dll, version: 0.0.0.0, time stamp: 0x00000000 Exception code: 0x80270233 Fault offset: 0x0000000000002f50 Faulting process id: 0x1398 Faulting application start time: 0x01dd7c3fd631b64e Faulting application path: C:\wrp81_test\explorer.exe Faulting module path: C:\wrp81_test\wrp81.dll Report Id: b36b3871-17c0-4c06-80eb-c0e60fc21add
EVENTLOG time=2026-11-24T18:15:53.3450788+00:00 provider=Microsoft-Windows-Winlogon id=1002 level=Information msg=The shell stopped unexpectedly and explorer.exe was restarted.
EVENTLOG_COUNT=5
WER_FILE_COUNT=2
CAPTURE_ERROR=0
LOG_COPY_BYTES=116436
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
```

The faulting module changed from `twinui.pcshell.dll+0x4dc6ec` (section 10ad) to `wrp81.dll+0x2f50` **only because the forwarded `RaiseFailFastException` call now passes through the shim hook**; the raising instruction inside `twinui.pcshell.dll` is unchanged. The two `Winlogon` 1002 events are the target crash and the restart of Explorer as PID 4828.

### 4. Exact diagnostic capture from `sandbox\output\wrp81.log`

Exact command:

```powershell
Select-String -LiteralPath 'sandbox\output\wrp81.log' -Pattern 'raise-fail-fast code=|raise-fail-fast-context|raise-fail-fast-stack|iat: api-ms-win-core-errorhandling|raise-fail-fast diagnostic installed|ntuser-destroy hwnd=0000000000000000' | ForEach-Object { $_.Line }
```

Exact observed output:

```text
[pid=5016 tid=5084] iat: api-ms-win-core-errorhandling-l1-1-2.dll!RaiseFailFastException old=00007ffaf3cec3b0 new=00007ffae3582c40 writeback=ok
[pid=5016 tid=5084] wrp81: raise-fail-fast diagnostic installed
[pid=5016 tid=4232] wrp81: ntuser-destroy hwnd=0000000000000000 class=(none) caller=0x7FFADCFECD86
[pid=5016 tid=4232] raise-fail-fast code=0x80270233 flags=0x00000001 n=1 hresult=0x80070005 p0=0xFFFFFFFF80070005 p1=0x0000000000000000 p2=0x0000000000000000 p3=0x0000000000000000 record=00000000072af930
[pid=5016 tid=4232] wrp81: raise-fail-fast-context context=0000000000000000 flags=0x00000001
[pid=5016 tid=4232] raise-fail-fast-stack[0]=00007ffae3582daa wrp81.dll+0x2DAA
[pid=5016 tid=4232] raise-fail-fast-stack[1]=00007ffadd2fc6ec twinui.pcshell.dll+0x4DC6EC
[pid=5016 tid=4232] raise-fail-fast-stack[2]=00007ffadd2fc31c twinui.pcshell.dll+0x4DC31C
[pid=5016 tid=4232] raise-fail-fast-stack[3]=00007ffadcfe81ee twinui.pcshell.dll+0x1C81EE
[pid=5016 tid=4232] raise-fail-fast-stack[4]=00007ffadcfe0b00 twinui.pcshell.dll+0x1C0B00
[pid=5016 tid=4232] raise-fail-fast-stack[5]=00007ffadcfd4090 twinui.pcshell.dll+0x1B4090
[pid=5016 tid=4232] raise-fail-fast-stack[6]=00007ffadcfd98a5 twinui.pcshell.dll+0x1B98A5
[pid=5016 tid=4232] raise-fail-fast-stack[7]=00007ffadcfc9ce7 twinui.pcshell.dll+0x1A9CE7
[pid=5016 tid=4232] raise-fail-fast-stack[8]=00007ffadd0a38a2 twinui.pcshell.dll+0x2838A2
[pid=5016 tid=4232] raise-fail-fast-stack[9]=00007ffadd0a3787 twinui.pcshell.dll+0x283787
[pid=5016 tid=4232] raise-fail-fast-stack[10]=00007ffadd948e0e windows.immersiveshell.serviceprovider.dll+0x8E0E
[pid=5016 tid=4232] raise-fail-fast-stack[11]=00007ffadd948901 windows.immersiveshell.serviceprovider.dll+0x8901
[pid=5016 tid=4232] raise-fail-fast-stack[12]=00007ffadd965444 windows.immersiveshell.serviceprovider.dll+0x25444
[pid=5016 tid=4232] raise-fail-fast-stack[13]=00007ffadd964f30 windows.immersiveshell.serviceprovider.dll+0x24F30
[pid=5016 tid=4232] raise-fail-fast-stack[14]=00007ffaf5087124 KERNEL32.DLL+0x17124
[pid=5016 tid=4232] raise-fail-fast-stack[15]=00007ffaf621cc91 ntdll.dll+0x4CC91
```

**Exact `ExceptionInformation[0]` HRESULT = `0x80070005` (`E_ACCESSDENIED`)**, sign-extended in `ExceptionInformation[0]` as `0xFFFFFFFF80070005`; `NumberParameters=1`, `ExceptionFlags=0x00000001`, `ContextRecord=NULL`. `0x5BB` still accompanies the WER/Winlogon restart as documented in 10ad.

### 5. Static mapping of the captured stack (read-only REA/Ghidra 12.2)

Target: `C:\Windows\System32\twinui.pcshell.dll`, SHA-256 `5b741c5bc9b0a74efaa19a292573bcaad570e5532a63b0082e93fab4e1d12142`, image base `0x180000000`, `evidence_records=265` at analysis close.

| Runtime return address | Procedure / meaning | Evidence |
|---|---|---|
| `twinui.pcshell.dll+0x4DC6EC` | `FUN_1804dc634`, NOP after `RaiseFailFastException` | `ev_6679b4c60a516afa2e170a8774cfdce30e0fbb6dc8f99088c27e4aa9aed8cb69`, `ev_94024d3c5f9af7449c47bc780af6198c35c0ea3f9b5dc8d60e3450138e6e5a2a` |
| `twinui.pcshell.dll+0x4DC31C` | `FUN_1804dc26c` | `ev_9abd061f44e4835aa98d9007f289a3799eea863d8055632d04798178f5eb2ab0` |
| `twinui.pcshell.dll+0x1C81EE` | `FUN_1801c7fb4` (runtime caller) | `ev_d3486b2f6eabc758e524dad77acdee9ed286b87ecafe87eb6bc0239ab093c3e1` |
| `twinui.pcshell.dll+0x1C0B00` | `FUN_1801c06d0` | `ev_2e4035972c3417dddcc5fb248b8498724e4152a62537c9fffa0e286aff0f1e2c` |
| `twinui.pcshell.dll+0x1B4090` | `FUN_1801b403c` | `ev_15cd3c25e30cbd1490945dd9e10cfe9eed9d065ebda157d07a8901ca46552c1d` |
| `twinui.pcshell.dll+0x1B98A5` | `FUN_1801b9860` | `ev_aba0585be5feab51e43e0d279df87c6b56a6735218e7e324f4eaa30130ed11f0` |
| `twinui.pcshell.dll+0x1A9CE7` | `FUN_1801a9c70` | `ev_dfdb055d8e1771af00ecb39596951be99e749cff489523f7b96ea816af2f5df3` |
| `twinui.pcshell.dll+0x2838A2` | `FUN_1802837f0` | `ev_537ec1fe3d50d3be14d018d1f8af66a194f389a1ed28b7a43fd7b744151cafb3` |
| `twinui.pcshell.dll+0x283787` | `FUN_180283700` | `ev_ba7553300deab5191c166736afb7ea30ba72e17f57c9828f4f71a37b551781ab` |

Static anchors already established in 10ad are unchanged: sole caller of `FUN_1804dc634` is `FUN_1804dc26c` (`ev_fcbb888530764ef381f23780ef73d16b9566db5020ea0a444f133491a0836941`); callers of `FUN_1804dc26c` include `FUN_1801c7fb4` (`ev_7b68d690c815f1c8d63af9a83e9aaafce8c1c5d0a989d861eb9d6416fda63e6e`); `FUN_1804dc634` sets `ExceptionCode=0x80270233` and writes the HRESULT into `ExceptionInformation[0]` (`ev_b6a5cb2f7c161758c9dac97bcbfc45c1c91f687fdab9183cbf012e869b04a51b`, `ev_c8c3d8e4900a211f8046d38f0293e24c6bbcae8589afaabb3623a0b9d9bce560`); the IAT slot is `0x1805419B8` (`ev_81c6da4d4361faad40ed091a78ae7ef5e0918d91c2c97379dfd2793ee1b58272`).

### 6. Exact failing COM operation

`FUN_1801c7fb4` assembly `ev_5452e978630c2f1ef7ed824e006b5ea6d4143b154c1ed4ee0d46972e2ffd8189` around the runtime call site:

```text
0x1801c817f: CALL 0x1801cca88                       ; create internal COM object (size 0x88)
0x1801c8184: MOV EBX, EAX
0x1801c8186: TEST EAX, EAX
0x1801c8188: JS 0x1801c81a6
0x1801c818a: MOV RCX, qword ptr [RBP + 0x60]        ; this
0x1801c818e: MOV RAX, qword ptr [RCX]               ; vtable
0x1801c8191: MOV R8, RSI                            ; out
0x1801c8194: LEA RDX, [0x18055ae30]                 ; REFIID {743BC0BD-69F0-4F28-8401-047AE0C0FFEE}
0x1801c819b: MOV RAX, qword ptr [RAX]               ; slot 0 = QueryInterface
0x1801c819e: CALL qword ptr [0x180542ff8]           ; guard_dispatch_icall -> QI
0x1801c81a4: MOV EBX, EAX                           ; HRESULT = 0x80070005 (observed)
0x1801c81af: MOV dword ptr [RBP + 0x48], EBX
0x1801c81bb: LEA RDX, [RBP + 0x48]
0x1801c81bf: CALL 0x1804dc1f8                        ; first-stage HRESULT gate
0x1801c81ce: TEST EBX, EBX
0x1801c81d0: JNS 0x1801c81f9
0x1801c81d2: CMP EBX, R13D                          ; benign E_OUTOFMEMORY 0x8007000E
0x1801c81d5: JZ 0x1801c81f1
0x1801c81d7: CMP EBX, R15D                          ; benign 0x80280001
0x1801c81da: JZ 0x1801c81f1
0x1801c81dc: MOV R9D, 0x1373                        ; source-line diagnostic constant
0x1801c81e2: MOV R8, R14
0x1801c81e5: LEA RDX, [RBP + 0x48]
0x1801c81e9: CALL 0x1804dc26c                       ; FAIL-FAST wrapper
0x1801c81ee: MOV EBX, dword ptr [RBP + 0x48]        ; runtime return address in stack[3]
```

The object's QueryInterface implementation is `FUN_1801cd6f0` (vtable slot 0 pointer read from `0x18050c4b0`: `ev_f1bcd4028b68ca58bb11564a599dcb12c08d9f9832c1e13f3a3d12fe889aeca8`, procedure `ev_ad915707ab86c6be08dd653c289c23ec469d358c1d91fa544cb5e95f71d28e88`, pseudo `ev_b263d4ec2596365a7c2b1e5c9a0f5f42260e994c7c4d591a8ebe74723e321b42`). It answers only:
- `IID_IUnknown` `{00000000-0000-0000-C000-000000000046}` at `DAT_180555e48` (`ev_70a2f660dd013d81489d5c2e6b8189b547fedf9475d82630eecf898b31cc3630`) → returns self with AddRef;
- a second IID handled by `FUN_1801ccfbc` (`ev_467334ea29e570a16cdbe38ea31d811a290acb6a5acb4c7cf2d33b5ecac187ac`) → `{FC4801A3-2BA9-11CF-A229-00AA003D7352}` plus two nested IIDs at `DAT_18055ae60`/its follow-on.

The requested IID `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}` (`DAT_18055ae30`, bytes `ev_e4d43f81bfcb9428a1d14b0f5af6413cc76e9ff583423d2be8c06141780d9655`) is not one of them, so QI returns `E_ACCESSDENIED` (`0x80070005`), the two benign-HRESULT comparisons fail, and `FUN_1804dc26c` raises the fail-fast with that HRESULT in `ExceptionInformation[0]`. The GUID does not resolve in public SDK headers, the registry, or a web search; it is a private shell interface. This is a host-version incompatibility inside Win10 `twinui.pcshell.dll`, not a failure induced by the shim.

### 7. Ruling

- **Exact HRESULT:** `ExceptionInformation[0] = 0xFFFFFFFF80070005`, low 32 bits `0x80070005` = `E_ACCESSDENIED`; `NumberParameters=1`; `ExceptionCode=0x80270233`.
- **Exact runtime caller:** `twinui.pcshell.dll+0x1C81EE` in `FUN_1801c7fb4`; the fail-fast wrapper is called at `0x1801C81E9` with source-line constant `0x1373`.
- **Exact trigger:** QueryInterface on the `FUN_1801cca88` object for private IID `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}` returns `E_ACCESSDENIED`.
- The hook is proven log-and-forward only: it logs the unmodified record and context, flushes, and calls the original pointer captured from the IAT. No exception was suppressed; WER still records `0x80270233` and Winlogon still restarts Explorer.
- No behavioral target-code change was made for this path. Identifying the private IID is necessary but not sufficient to synthesize a safe replacement; doing so would require proving the interface contract, which is out of scope here.
- No real Windows 8.1 x64 `explorer.exe` was run; Windows 8.1 shell success remains unclaimed.

### 8. Evidence persistence (REA cleanup)

Exact observed output:

```text
export_evidence_bundle path=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_evidence_failfast_20261124.json bytes=18677378 records=281 unknowns=0
close_binary snapshot_path=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_rea_snapshot_failfast_20261124.json bytes=7493666 primitive_entries=1 workflow_entries=0 evidence_records=101
reset_investigation save_path=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_reset_failfast_20261124.json bytes=18677378 records=281 unknowns=0 cleared_evidence_records=281 cleared_unknown_revisions=0 cleared_unknown_heads=0 retained_target=false
```

### 9. Final verification gates (verification-before-completion)

Exact command (output archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_final_gates_20261124.txt`):

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools
& '.\tools\test_settingsync_policy.exe' '.\settingsyncpolicy.dll'
& '.\tools\test_delay_import_patch.exe' '.\explorer.exe'
& '.\tools\test_desktop_creation_check.exe' '.\explorer.exe'
& '.\tools\test_taskbar_com_proxy.exe'
& '.\tools\test_apvisual_stub.exe'
& '.\tools\test_dcomp_create_device.exe'
& '.\tools\test_diagnostic_classes.exe'
& '.\tools\test_raise_fail_fast_hook.exe'
& $make tests
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','sandbox\payload\wrp81.dll','explorer_wrp.exe','sandbox\payload\explorer.exe','sandbox\run_wrp81_sandbox.ps1','sandbox\payload\run_wrp81_sandbox.ps1') | ForEach-Object { $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
MAKE_ALL_TOOLS_EXIT=0
make: Nothing to be done for 'all'.
make: Nothing to be done for 'tools'.
ERRORS=0
WARNINGS=0
TOOL=test_settingsync_policy.exe EXIT=0
  SETTINGS_SYNC_TEST_EXIT=0
TOOL=test_delay_import_patch.exe EXIT=0
TOOL=test_desktop_creation_check.exe EXIT=0
TOOL=test_taskbar_com_proxy.exe EXIT=0
  RESULT failures=0
TOOL=test_apvisual_stub.exe EXIT=0
  PASS: 0 failure(s)
TOOL=test_dcomp_create_device.exe EXIT=0
  DCOMP_SHIM_EXIT=0
TOOL=test_diagnostic_classes.exe EXIT=0
  RESULT failures=0
TOOL=test_raise_fail_fast_hook.exe EXIT=0
  FORMATTER_USED=185 LINE=raise-fail-fast code=0x80270233 flags=0x00000001 n=4 hresult=0x80070490 p0=0xFFFFFFFF80070490 p1=0x0000000000000011 p2=0x0000000000000022 p3=0x0000000000000033 record=00000043a45ff600
  RAISE_FAIL_FAST_TEST_EXIT=0
MAKE_TESTS_TARGET=make: Nothing to be done for 'tests'.
wrp81.dll 2A3D8D7B44BCB4B6E12A80279A384080C177F555EA4874A5E5D8B01A2D1D6E3D
sandbox\payload\wrp81.dll 2A3D8D7B44BCB4B6E12A80279A384080C177F555EA4874A5E5D8B01A2D1D6E3D
explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
sandbox\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
sandbox\payload\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
```

All gates pass; payload hashes are unchanged from the build chain in part 2. **No Windows 8.1 shell success claimed; no host `explorer.exe` launch.**



## 10af. Focused read-only REA/Ghidra inspection: the `0x80070005` is a failed banded window creation, **not** the private-IID `QueryInterface` (2026-11-24)

**This section supersedes the QI attribution in 10ae section 6.** The captured HRESULT and caller RVA remain exactly as reported in 10ae; only the *source* of `E_ACCESSDENIED` is corrected. No production behavior was changed.

### 1. Exact target/session and commands

Target: `C:\Windows\System32\twinui.pcshell.dll`, SHA-256 `5b741c5bc9b0a74efaa19a292573bcaad570e5532a63b0082e93fab4e1d12142`, reopened from `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_rea_snapshot_failfast_20261124.json` with Ghidra 12.2. Read-only operations only: `search_bytes`, `procedure_pseudo_code`, `procedure_assembly`, `procedure_callers`, `resolve_containing_procedure`, `read_bytes`, `inspect_pe_imports`, `inspect_native_exports`, `inspect_native_instruction`.

### 2. Decompiled call chain and the exact HRESULT source

Caller chain (static xrefs + runtime stack agree):

```text
DllGetActivationFactory (export, 0x1801adaa0) / DllGetClassObject (export, 0x1801adae0)
  -> ... -> FUN_1801b9860 -> FUN_1801b403c -> FUN_1801c06d0 -> FUN_1801c7fb4
FUN_1801c7fb4 (0x1801c817f) -> FUN_1801cca88 -> FUN_1801cd7cc -> FUN_1801cd37c -> CreateWindowInBand
```

Evidence: `ev_2fbe04ba1aec118644d72a10c60f1af041ea968444c523b98c404bf8cf14c3f5` (`FUN_1801b403c` pseudo: allocates 0x420 object, calls `FUN_1801c06d0`, then QI for `IID_IUnknown`), `ev_710b56fdf89e8102c07848f679f54762da1dbcbb804373e75096c321225363dd` (`FUN_1801b9860` caller of `FUN_1801b403c`), `ev_f888a11ca5e55c51353c10fa07f03580d4a2fe5aa34b5bf4d16c9e0e6ac56e5c` (`FUN_1801c06d0` caller = `FUN_1801b403c`), `ev_75d02f348c87ebd433f81d7c0ef5f7b82ee49846332a377f280ba30616296bac` (`FUN_1801cca88` sole caller = `FUN_1801c7fb4`), `ev_9ed1ad12907b966c3873175542b107f730c2e03beaa053663de81b54757e2156` (`FUN_1801b9860` has no further static callers), `ev_3d2c9dc24b77f3db5dfd9e1ca94746788293512ceaea7058fd96bd9fc21e4743` (only three exports: `DllCanUnloadNow`, `DllGetActivationFactory`, `DllGetClassObject`). No `explorer.exe` frame appears in the runtime stack: activation travels through `windows.immersiveshell.serviceprovider.dll` frames recorded in 10ae section 4.

`FUN_1801cca88` (`ev_59d915a440b80c8a692ad5ad72aa8aa65b7cab5ebcf29b96aa1827c344d1a8dc` pseudo, `ev_f75482731d3ad49b212ec22bb2f90208ef28c903e28750d224801aaa4316f56e` assembly) allocates a 0x88-byte object, initializes its vtables with `FUN_1801cccf4`, calls `FUN_1801cd7cc`, and **only on success** performs the internal QI for `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}`. It then releases the internal object unconditionally.

`FUN_1801cd7cc` (`ev_b516cbc8253a85d36a977c1823c7fffd8eff130ee6fc283601505dc3c0ca59e7` pseudo, `ev_f34c836449982acb233fd868d660a3a81980febd4f2f273abaef95ececa0cb4f` assembly) is decisive:

```text
0x1801cd80a: CALL FUN_1801cd37c          ; create ApplicationManager_ImmersiveShellWindow
0x1801cd80f: MOV EDI, EAX                ; EDI = returned HRESULT
0x1801cd811: TEST EAX, EAX
0x1801cd813: JS 0x1801cd8c2              ; FAILURE: skip SetPropW/ShowWindow, service call, RoGetActivationFactory
0x1801cd819: ... SetPropW / ShowWindow
0x1801cd867: CALL service->vtable[0x18]   ; only reached when window creation succeeded
0x1801cd8a0: CALL FUN_1801b395c          ; RoGetActivationFactory("Windows.Internal.Shell.Holographic.ContextIdentifier")
0x1801cd8c2: MOV EAX, EDI                ; return EDI
```

`FUN_1801cd37c` (`ev_00a31b3af81166d8015c9c1023b1ba342613f1a3ef1a4302f39b6d9c3a0f1b37` pseudo, `ev_6393f80d5d6a93aa90f743f8628e420404314f7ca49d5ce6b181ce351e6386a9` assembly) registers class `L"ApplicationManager_ImmersiveShellWindow"` (string bytes at `0x1805a74d0`: `ev_e69112fb54c5206d2bc9a623148e4657a6167ee4e7197a2fb0cd0c02329c01e1`) and calls `CreateWindowInBand(0x8200000, class, ..., style=0x80000000, cbWndExtra=8, hInstance=image base, lpParam=this+0x18)`. On a NULL return it calls `FUN_1801c0504`.

`FUN_1801c0504` (`ev_78075016d106259c58de58568ca2e19b91e049606c932961e64ebe4e4ad1eafa` pseudo, `ev_03722f38ce036567ea1b36afa691e0295518d7fb788f95ff283f62a05eabf165` assembly):

```text
DWORD FUN_1801c0504(void) {
  DWORD e = GetLastError();
  if (e > 0) e = (e & 0xffff) | 0x80070000;
  if (e >= 0) e = 0x80004005;   // E_FAIL when no Win32 error
  return e;
}
```

`GetLastError() == 5` (`ERROR_ACCESS_DENIED`) therefore produces **exactly `0x80070005`**. `CreateWindowInBand` is a real import (import inventory `ev_e90d1c041088a6d401ffafc080b687e588c8692ce78a93738acd21818d1380ce`, named import `CreateWindowInBand`, IAT RVA `0x5425F8` / decimal `5514744`, in `api-ms-win-rtcore-ntuser-private-l1-1-0.dll`).

Runtime corroboration from `sandbox\output\wrp81.log`. The class is logged only as an atom, so the identity of this exact window is inferred from the matching static call shape and the immediately following NULL-handle destroy stack; the log still establishes that banded creation is denied with `ERROR_ACCESS_DENIED` in this wrapped Win8.1 Sandbox.

Exact command:

```powershell
Get-Content -LiteralPath 'sandbox\output\wrp81.log' | ForEach-Object { if (($_ -match 'CreateWindowInBand|ntuser-destroy hwnd=0000000000000000') -or (($_ -match 'ntuser-destroy-stack') -and ($_ -match 'twinui'))) { $_ -replace '\\r\\n.*$','' } }
```

Exact observed output:

```text
[pid=5016 tid=5020] iat: USER32.dll!CreateWindowInBand old=00007ffaf4ec58b0 new=00007ffae358a9d0 writeback=ok
[pid=5016 tid=5020] wrp81: guard CreateWindowInBand class=atom=49298 name=(null) style=0x80000000 ex=0x00000008 band=14 parent=0000000000000000 lpParam=0000000000bff730 -> 0000000000000000 err=5
[pid=5016 tid=4232] wrp81: ntuser-destroy hwnd=0000000000000000 class=(none) caller=0x7FFADCFECD86
[pid=5016 tid=4232] wrp81: ntuser-destroy-stack count=10: wrp81.dll+0xB7DF twinui.pcshell.dll+0x1CCD86 twinui.pcshell.dll+0x1CCE85 twinui.pcshell.dll+0x1CD7A1 twinui.pcshell.dll+0x1CCB0F twinui.pcshell.dll+0x1C8184 twinui.pcshell.dll+0x1C0B00 twinui.pcshell.dll+0x1B4090 twinui.pcshell.dll+0x1B98A5 twinui.pcshell.dll+0x1A9CE7
```

`resolve_containing_procedure` maps those in-flight return addresses: `0x1801ccd86` = `FUN_1801ccd68`, `0x1801cce85` = `FUN_1801cce54`, `0x1801cd7a1` = `FUN_1801cd770`, `0x1801ccb0f` = `FUN_1801cca88` (the Release call at `0x1801ccb09`), `0x1801c8184` = `FUN_1801c7fb4`, `0x1801c0b00` = `FUN_1801c06d0` (`ev_7573a7b0ac12d3cfe48a048ce7d406769b8f87bf3763e9bfdc9214efb74fd2ed`, `ev_a3bf0d26a8cdab27256b8b03005110aef7e41180de1f2119b82e72e179b4fae3`, `ev_598912d2ba14ef9c527d7d3e3d8638e1ea5c6cbc8924644598eb7e2202cc7abf`, `ev_7a6e575b3f29452efbd2cf15a543a1826c1ae5b70cf8a536b0b1991e368e6cd1`, `ev_83f1f1f3b657aaac6f7fbcd8f2d992e865904d34d1efbc9d230cfb6b37d633a6`, `ev_2e4035972c3417dddcc5fb248b8498724e4152a62537c9fffa0e286aff0f1e2c`). `FUN_1801ccd68` calls `DestroyWindow((HWND)param_1[2])` (`ev_6210070befcdcf036a9f130c3e5718aecf97605a2ee1c75ae079f9808cfcf361`, `ev_2a8083b435935ab9198ee476dc569f568b49997de6b25c1705a338ce064af6f8`); `param_1 = this+0x18`, so the handle is the one stored at `this+0x28` by `FUN_1801cd37c`. The logged handle is **NULL**, which means the window was never created. The service call at `0x1801cd867` and the WinRT activation at `0x1801cd8a0` were skipped by the `JS` at `0x1801cd813`, so they cannot be the source of the HRESULT.

**Ruling on origin:** `0x80070005` is produced inside `FUN_1801cd37c`/`FUN_1801c0504` by a failed `CreateWindowInBand` for the `ApplicationManager_ImmersiveShellWindow` class (`GetLastError()=5`). It is **not** returned by `FUN_1801cd6f0`'s `QueryInterface`, and it is **not** a site/service/broker access check. The private-IID QI never executed on the failing run because `FUN_1801cca88` returned the window-creation HRESULT and `FUN_1801c7fb4` took the `JS 0x1801c81a6` branch at `0x1801c8188`, bypassing the QI at `0x1801c819e`.

### 3. Why the private-IID QI would NOT return `E_ACCESSDENIED`

`FUN_1801cd6f0` (`ev_c2027efb980f2e20fddf3e5761affefcda85077ade63717436eb4d6ef01585b3` pseudo, `ev_9eea9b8d2f83395300b1b943c496ed9a19a55dd18b17aae2784f848263cb1b29` assembly) uses `FUN_180043060`, an `IsEqualIID`-style helper returning **1 on match** (`ev_0fbd5d85440e20cdeee11874ccdeee5e0ece790c78f64f5eaeac4e898b61c85e`, `ev_15fc15aaff63b4f2d599712dc355e96290b29da066617d5746c95256912c4286`). For `IID_IUnknown` it returns self with `S_OK`; otherwise it calls `FUN_1801ccfbc`.

`FUN_1801ccfbc` (`ev_467334ea29e570a16cdbe38ea31d811a290acb6a5acb4c7cf2d33b5ecac187ac` pseudo, `ev_dfc1e11e121df4917f12abe65792f8dd9838df0954ecc00e07425b3f06b69d6a` assembly) resolves:
- `{FC4801A3-2BA9-11CF-A229-00AA003D7352}` (`IObjectWithSite`) -> self, `S_OK`;
- `{5FF8CFFD-E4E2-6544-A2C5-810D6EC0FFEE}` (`DAT_18055ae60`, `ev_6c2988b7ace6f7309f72e0c6519c24d4a431f0400d42a52851b4d68052cb26c6`) -> sub-object at `this+0x18`, `S_OK`;
- `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}` (`DAT_18055ae30`, `ev_e4d43f81bfcb9428a1d14b0f5af6413cc76e9ff583423d2be8c06141780d9655`) -> sub-object at `this+0x48`, `S_OK`;
- any other IID -> nested `FUN_1801ccf4c` at `this+0x50`, whose only failure is `0x80004002` (`E_NOINTERFACE`) (`ev_3aacae108a79365e6e10c41bc879da13d56f4626e5f8410db32b1ef5875e47b9`, `ev_6587564dbb14f900eedb0a1d0c2e1bc5315dd777011bdbaf68724ecff5a5dde4`).

There is no `0x80070005` return anywhere in that QI chain. The one-time registry "FakeFailure" gate `FUN_1804dc1f8` (`ev_472de42281f6a27982d05da7c7a9a990f5a629ce2b22a040117b954ce5bcc8a7`) only injects `0x87654321`, `0x87654322`, `0x80010012`, or `0x80070776` for registry values 2-5; it never injects `0x80070005`.

### 4. Vtable slots that would be invoked if QI succeeded

Object layout from `FUN_1801cccf4` (`ev_85610294cffbfeeda12bbf5e0976843d15cacd71b1cc0ce24c00816dda707667`, `ev_1676162acc6f9991705a1ee3809f8803b1ba3e5ed78820aa753e8168d7f3b000`):

```text
this+0x00 -> vtable 0x18050c4b0  (primary: QI / AddRef / Release / ...)
this+0x18 -> vtable 0x18050c5d8
this+0x48 -> vtable 0x18050c568  (the {743BC0BD-...} interface returned by QI)
this+0x50 -> vtable 0x18050c5b0
this+0x58 -> vtable 0x18050c510
this+0x60 -> vtable 0x18050c548
```

Primary vtable `0x18050c4b0` (`ev_838f20f53dcbc42e6bb7b4ce0e04be8b030d492a4d7d81492337c9301d5b0276`): slot `+0x00` = `0x1801cd6f0` (QI), `+0x08` = `0x1801ccf40` (AddRef), `+0x10` = `0x1801cd770` (Release -> `FUN_1801cce54` -> `FUN_1801ccd68` -> `DestroyWindow`), `+0x18` = `0x1801c010` (not present in the static snapshot; `ev_927e502e6b3810e5922ee5e5735132cddd5ef2fdf7a2f06af8c1d541112a48a9` reports `outside-memory`, `ev_056cbd1d667a37ab5a8c80433b995bfdd28c61c6bdeecc686fdd77bf6e92d1f9` returns 0 bytes).

Private-IID vtable `0x18050c568` (`ev_318b4cffc7906be6636ad40e17895fce4ba354c699f1d82a6c4ba7976bcf6700`):

| Slot | Target | Meaning / Evidence |
|---|---|---|
| `+0x00` | `0x180162140` | thunk `SUB RCX,0x48; JMP FUN_1801cd6f0` = QueryInterface (`ev_e3ca80db41546e445c425588f562e033f55a3549859361725e1281e1682117b5`) |
| `+0x08` | `0x1801620f0` | thunk `SUB RCX,0x48; JMP FUN_1801ccf40` = AddRef (`ev_f1934de78b0ad24f0f35ac7e713886b868951515cae1d4b48219c95f98402045`) |
| `+0x10` | `0x180162190` | thunk `SUB RCX,0x48; JMP FUN_1801cd770` = Release (`ev_051cfe13affbf5577f4f1f4cbdf75e832c17826cdd301028c547af4465c49df6`) |
| `+0x18` | `0x1801cd050` | method: queries a nested service for a context then invokes its `+0x18` (`ev_b138601bf277ec852059df6de8ed1938deff2f0eb71e0d7e6970d41924f8da60`) |
| `+0x20` | `0x1801cd9b0` | method: QI for `DAT_18055af10`, calls slot `+0x20`, removes `UIA_WindowVisibilityOverridden` (`ev_2e9fe07058d3f59c78d654dfd375a0549e8638fa30dd64a9e303d30505bb67cd`) |
| `+0x28` | `0x1801ccf00` | method: `SetForegroundWindow`; returns `0x80070005` when it fails (`ev_6185504faa972744d04182441b69d85b072175b5bbfc471157825180a1958826`) |
| `+0x30` | `0x1801cd8f0` | method: mode change via `DAT_180652290+0x80` slot `+0x38`; rejects values other than 1/2 with `0x80070057` (`ev_f2970618f5a6dcf2457937128597ce80734906303525cf1bbe43abbb3e2d0fdf`) |
| `+0x38` | `0x1801cd630` | method: `FUN_180050e98(this+0x30)` then `FUN_1801cdbe4(this, param)` (`ev_0a2279dd32a4d0c72641c0c26f73b53f86d9e4caa3eb5b5b71a829cf7037ea4b`) |

What `FUN_1801c7fb4` actually calls on the private interface pointer (assembly `ev_5452e978630c2f1ef7ed824e006b5ea6d4143b154c1ed4ee0d46972e2ffd8189`):

```text
0x1801c819b: MOV RAX, qword ptr [RAX]      ; private vtable slot +0x00 (QueryInterface)
0x1801c819e: CALL qword ptr [0x180542ff8]  ; CFG guard dispatch to RAX, with RDX=&IID, R8=&out
0x1801c81ff: CALL qword ptr [0x18069d468]  ; delay-import IUnknown_SetSite(out, appManager)
```

The QI at `0x1801c819e` uses the `guard_dispatch_icall` IAT slot at `0x180542ff8`; the target in `RAX` is private-vtable slot `+0x00`. On the failing run, `JS 0x1801c81a6` at `0x1801c8188` bypasses it.

The delay-import at IAT RVA `0x69D468` resolves to **`IUnknown_SetSite`** (import inventory `ev_e90d1c041088a6d401ffafc080b687e588c8692ce78a93738acd21818d1380ce`, `iat_rva=6935656`). By the public COM helper contract, it QIs its first argument for `IID_IObjectWithSite` (`{FC4801A3-2BA9-11CF-A229-00AA003D7352}`). On this object that QI enters private-vtable slot `+0x00`, whose thunk subtracts `0x48` and reaches `FUN_1801cd6f0`; `FUN_1801ccfbc` maps that IID to the **primary** object with `S_OK`. The helper then invokes primary-vtable slot `+0x18` (`0x1801c010`) as `IObjectWithSite::SetSite(appManager)` and slot `+0x10` (`0x1801cd770`) as Release. The body of `0x1801c010` could not be decoded from the static snapshot (`outside-memory`, `ev_927e502e6b3810e5922ee5e5735132cddd5ef2fdf7a2f06af8c1d541112a48a9`; 0 bytes, `ev_056cbd1d667a37ab5a8c80433b995bfdd28c61c6bdeecc686fdd77bf6e92d1f9`). None of the five private methods at `+0x18`..`+0x38` is called directly by `FUN_1801c7fb4`.

Therefore the user's `IObjectWithSite::SetSite` hypothesis is directionally right about *where the site is applied*, but the site call is downstream of the QI and never ran: the `E_ACCESSDENIED` is upstream, from `CreateWindowInBand`.

### 5. Other references to `{743BC0BD-69F0-4F28-8401-047AE0C0FFEE}`

Exact command (REA `search_bytes`, complete scan covering all loaded segments, 7,031,888 bytes):

```text
search_bytes(pattern="bdc03b74f069284f8401047ae0c0ffee", detail="complete")
```

Exact observed result (`ev_14e9a507b354f8ff0408eda4010b48522e3c99ab052dcec1031c880386d36578`):

```text
matches: 1
  address: 0x18055ae30, segment: .rdata, file_offset: 5612080, procedure: null
complete: true, next_cursor: null
```

Cross-reference search on that constant (`ev_33fcbbde6c6e1b2fa75ffd3d3c439ea00f39c3c7afdcea7099e8c52ffc212282`) found exactly three code references: `0x1801c8194`, `0x1801ccae5`, `0x1801cd011`. There is **no** CLSID, activation-factory registration, or `CoCreateInstance` path for this IID in `twinui.pcshell.dll`; it is an internal, heap-allocated, vtable-only object created by `FUN_1801cca88` (allocation size `0x88`, `ev_59d915a440b80c8a692ad5ad72aa8aa65b7cab5ebcf29b96aa1827c344d1a8dc`). The only three exports are `DllCanUnloadNow`, `DllGetActivationFactory`, and `DllGetClassObject` (`ev_3d2c9dc24b77f3db5dfd9e1ca94746788293512ceaea7058fd96bd9fc21e4743`), so no public named class implements this IID in this module.

### 6. Minimal SDK-only fix options (proposed only â€” none applied)

1. **Normalize the banded window creation (root-cause, narrowest).** Patch only `twinui.pcshell.dll`'s `CreateWindowInBand` import/IAT slot (the PE import is `CreateWindowInBand`, IAT RVA `0x5425F8`) with a shim that recognizes the exact class string `ApplicationManager_ImmersiveShellWindow` and, when the original returns NULL with `GetLastError()==5`, retries with `CreateWindowExW` (standard SDK) preserving `style=0x80000000`, `cbWndExtra=8`, `hInstance=image base`, and `lpParam=this+0x18`. This keeps `FUN_1801cd7cc` on its success path, lets the private-IID QI and `IUnknown_SetSite` execute, and makes no change to the COM contract. Required proof before applying: verify that a non-banded or differently-banded hidden message-only-style window satisfies `FUN_1801cd7cc`'s `SetPropW`/`ShowWindow` calls and the later service registration; otherwise the failure moves later.
2. **Pre-authorize the band (root-cause, likely not SDK-only).** Investigate whether the wrapped Win8.1 `explorer.exe` lacks a shell band privilege/token state that a real Win10 shell has. `SetWindowBand`/band APIs are not public SDK contracts, so this is not a clean SDK-only fix and is not recommended without evidence.
3. **Synthesize the private-IID object (downstream, not a root-cause fix).** Build an SDK-only COM object with the eight-slot vtable documented in section 4 and hand it back from a QI hook. This cannot fix the observed failure because the QI is never reached; it would only be relevant *after* option 1 succeeds and a later QI failure appears. Contract still unproven.
4. **Suppress/redirect the fail-fast (rejected).** Converting `0x80070005` to a benign HRESULT or suppressing `RaiseFailFastException` would hide the failed window creation and leave the shell in an invalid state. Still prohibited by the diagnostic-only rule.
5. **Run a real Windows 8.1 x64 `explorer.exe` (only definitive validation).** No such binary has been run; no Win8.1 shell success may be claimed until one is.

**No code was changed for any of these options.** `wrp81.dll`, `explorer_wrp.exe`, and the Sandbox payload hashes remain those recorded in 10ae section 9.

### 7. REA cleanup for this read-only session

The target was reopened from the 10ae snapshot; all operations were read-only. Final `binary_session` state before cleanup was `open=true`, `evidence_records=161`, `unknown_revisions=0`, `unknown_heads=0`, `cleanup_pending=false`. Exact cleanup calls and observed results:

```text
export_evidence_bundle(path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_evidence_10af_20261124.json", overwrite=true)
  -> bytes=8005239 records=161 unknowns=0

close_binary(snapshot_path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_rea_snapshot_10af_20261124.json", overwrite=true)
  -> bytes=8015103 primitive_entries=1 workflow_entries=0 evidence_records=161

reset_investigation(save_path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_reset_10af_20261124.json", overwrite=true)
  -> cleared_evidence_records=161 cleared_unknown_revisions=0 cleared_unknown_heads=0 retained_target=false
     saved_bundle bytes=8005239 records=161 unknowns=0

binary_session(detail="summary") after reset
  -> open=false evidence_records=0 cleanup_pending=false
```

All 52 `ev_...` tokens in this section were checked against the exported bundle's 161 evidence records; none is missing. The corrected vtable evidence ID is `ev_838f20f53dcbc42e6bb7b4ce0e04be8b030d492a4d7d81492337c9301d5b0276`.

**No native Windows 8.1 x64 OS was used; the Windows 8.1 `explorer.exe` binary was run only in disposable Sandbox and Windows 8.1 shell success remains unclaimed. No host `explorer.exe` launch.**


## 10ag. Authorized narrow `CreateWindowInBand` fallback shim: implemented, TDD-green, Sandbox acceptance FAILED (2026-11-24)

### 1. Scope and implementation

Implemented the authorized Option #1 from §10af with the approved hook shape:

- `src/dllmain.cpp` registers `LdrRegisterDllNotification` at attach; on load of `twinui.pcshell.dll` it patches that module's named `CreateWindowInBand` and `GetProcAddress` imports through the existing `PatchImport` helper.
- `src/com_hooks.cpp` logs every `CreateWindowInBand` call, forwards first, and calls the narrow fallback only on `NULL` + `ERROR_ACCESS_DENIED`.
- `Wrp81CreateWindowInBandFallback` retries only the exact wide-string class `L"ApplicationManager_ImmersiveShellWindow"` with `CreateWindowExW` and the same first 12 arguments. It resolves `CreateWindowExW` directly through `user32.dll!GetProcAddress` to avoid an IAT recursion path.
- `Wrp81CreateWindowInBandProcAddressShim` substitutes only the literal name `"CreateWindowInBand"`; all other names forward unchanged.
- All three seams are bare exports in `wrp81.def`. No fail-fast suppression, context mutation, HRESULT rewriting, COM synthesis, or band-privilege manipulation was added.
- No class atoms are retried. During TDD, `GetAtomNameW` and `GetAtomNameA` both returned 0 for the atom returned by `RegisterClassW`, so atom identity could not be proven safely at that point. A later REA pass identified the observed atom as `L"Worker Window"` (section 6); broadening the fallback to it is outside the authorization.

Design: `docs/superpowers/specs/2026-11-24-createwindowinband-shim-design.md`. Plan: `docs/superpowers/plans/2026-11-24-createwindowinband-shim.md`.

### 2. TDD RED

First run hit a test-fixture compile error, not the intended RED signal:

```powershell
& 'C:/Users/Ryzen/Desktop/w64devkit/bin/make.exe' tools/test_createwindowinband_shim.exe
'MAKE_RED_EXIT=' + $LASTEXITCODE
& '.\tools\test_createwindowinband_shim.exe'
'EXIT=' + $LASTEXITCODE
```

Observed (after correcting `MAKEINTATOM(targetAtom)` to `reinterpret_cast<const wchar_t*>(MAKEINTATOM(targetAtom))` and later removing that atom case when atom resolution proved untestable):

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_createwindowinband_shim.exe tools/test_createwindowinband_shim.cpp
MAKE_RED_EXIT=0
FAIL: missing Wrp81CreateWindowInBandFallback export
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1
EXIT=1
```

### 3. TDD GREEN and full suite

Exact focused command:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools/test_createwindowinband_shim.exe
'FOCUSED_BUILD_EXIT=' + $LASTEXITCODE
& '.\tools\test_createwindowinband_shim.exe'
'FOCUSED_TEST_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32
make: 'tools/test_createwindowinband_shim.exe' is up to date.
FOCUSED_BUILD_EXIT=0
FALLBACK_EXPORT=00007ffb972942c0 PROC_SHIM_EXPORT=00007ffb97291460
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
FOCUSED_TEST_EXIT=0
```

Full suite was captured to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_createwindowinband_20261124.txt`. Exact driver shape: `make all tools tests`, then each of the nine test executables with its required argument. Exact observed summary:

```text
OUTPUT_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_createwindowinband_20261124.txt
OUTPUT_LINES=98
TOOL=test_settingsync_policy.exe EXIT=0
TOOL=test_delay_import_patch.exe EXIT=0
TOOL=test_desktop_creation_check.exe EXIT=0
TOOL=test_taskbar_com_proxy.exe EXIT=0
TOOL=test_apvisual_stub.exe EXIT=0
TOOL=test_dcomp_create_device.exe EXIT=0
TOOL=test_diagnostic_classes.exe EXIT=0
TOOL=test_raise_fail_fast_hook.exe EXIT=0
TOOL=test_createwindowinband_shim.exe EXIT=0
NONZERO_TOOLS=0
FAIL_MARKERS=3
```

The three `FAIL_MARKERS` lines are `RESULT failures=0` twice and `PASS: 0 failure(s)` once, not test failures. The focused test's final lines were:

```text
FALLBACK_EXPORT=00007ffb972942c0 PROC_SHIM_EXPORT=00007ffb97291460
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
TOOL=test_createwindowinband_shim.exe EXIT=0
```

### 4. Exact build/patch/payload chain

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools
'MAKE_TOOLS_EXIT=' + $LASTEXITCODE
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe
'PE_PATCH_EXIT=' + $LASTEXITCODE
& $make dist sandbox-payload
'MAKE_DIST_SANDBOX_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```text
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x20900 callbacks_rva=0x2A000 callbacks_va=0x37A89A000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c if not exist sandbox\payload mkdir sandbox\payload
cmd /c del /Q sandbox\payload\*.* 2>NUL
cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
        1 file(s) copied.
cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
MAKE_DIST_SANDBOX_EXIT=0
```

Exact hash command output:

```text
wrp81.dll A5A14E36FCE5DE6EF2CC747B0EB0364387966C49B76A93E4F4B8DFF2A8F9B3D0
sandbox\payload\wrp81.dll A5A14E36FCE5DE6EF2CC747B0EB0364387966C49B76A93E4F4B8DFF2A8F9B3D0
explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
sandbox\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
sandbox\payload\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
```

The DLL hash changed from the pre-implementation `2A3D8D7B...` to `A5A14E36...`; the patched explorer hash is unchanged. Root and payload hashes match.

### 5. Disposable Windows Sandbox run (host `explorer.exe` never launched)

Prior `sandbox\output` files were archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_shim_20261124`, then the existing configuration was launched only through:

```powershell
$base='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox'
$wsb=Join-Path $base 'wrp81_sandbox.wsb'
$p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
```

Exact observed launch/summary output:

```text
SANDBOX_LAUNCH_PID=14576
SANDBOX_COMPLETE=False
SANDBOX_EXIT=STILL_RUNNING
WRP81_SANDBOX_RUN_BEGIN
RUN_AT=2026-11-24T18:53:57.5122868+00:00
USER=WDAGUtilityAccount
COMPUTER=5CDFABB9-FBF8-4
SANDBOX_EXPLORER_BEFORE=4040
SANDBOX_EXPLORER_AFTER=
LAUNCH_PID=5016
TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe"
TARGET_PARENT_PID=4360
OTHER_EXPLORER_PIDS=
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=1960 parent=2500 cmd=explorer.exe
EVENTLOG_COUNT=5
WER_FILE_COUNT=2
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=FOUND
WIN_ENUM CLASS WorkerW=FOUND
CAPTURE_RESOLUTION=1520x774
CAPTURE_BYTES=4705974
CAPTURE_ERROR=0
LOG_COPY_BYTES=115981
TARGET_STOPPED=0_ALREADY_EXITED
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
SHUTDOWN_REQUESTED=1
```

The launcher/client processes were closed after the run (`Stop-Process -Id 14576,13352 -Force`), leaving `REMAINING_SANDBOX_PROCESSES=0`. No target `explorer.exe` was launched on the host.

Fresh `sandbox\output\wrp81.log` confirms loader-time installation and the authorized fallback:

```text
[pid=5016 tid=5020] wrp81: LdrRegisterDllNotification status=0x00000000
[pid=5016 tid=5020] iat: USER32.dll!CreateWindowInBand old=00007ffaf4ec58b0 new=00007ffae41eb130 writeback=ok
[pid=5016 tid=5084] wrp81: loader notification twinui.pcshell.dll
[pid=5016 tid=5084] iat: api-ms-win-rtcore-ntuser-private-l1-1-0.dll!CreateWindowInBand old=00007ffaf4ec58b0 new=00007ffae41eb130 writeback=ok
[pid=5016 tid=5084] iat: api-ms-win-core-libraryloader-l1-2-0.dll!GetProcAddress old=00007ffaf3bf3080 new=00007ffae41e1460 writeback=ok
[pid=5016 tid=5084] wrp81: twinui CreateWindowInBand shim installed
[pid=5016 tid=5084] iat: api-ms-win-core-errorhandling-l1-1-2.dll!RaiseFailFastException old=00007ffaf3cec3b0 new=00007ffae41e2cb0 writeback=ok
[pid=5016 tid=4128] wrp81: guard CreateWindowInBand class=ApplicationManager_ImmersiveShellWindow name=(null) style=0x80000000 ex=0x08200000 band=12 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadcdd0000 lpParam=00000000042d3358 -> 0000000000000000 err=5
[pid=5016 tid=4128] wrp81: CreateWindowInBand fallback invoked class=ApplicationManager_ImmersiveShellWindow band=12
[pid=5016 tid=4128] wrp81: CreateWindowInBand fallback class=ApplicationManager_ImmersiveShellWindow style=0x80000000 ex=0x08200000 band=12 parent=0000000000000000 -> 000000000002016c err=1400
```

The `0x5BB` crash did **not** occur in the previously hooked twinui fail-fast path: `LOG_80270233_COUNT=0`, `LOG_80070005_COUNT=0`, and no `raise-fail-fast code=` line was logged. WER still records `0x80270233`, and Winlogon restarted stock shell:

```text
EVENTLOG time=2026-11-24T18:54:00.7451741+00:00 provider=Microsoft-Windows-Winlogon id=1002 level=Information msg=The shell stopped unexpectedly and explorer.exe was restarted.
EVENTLOG time=2026-11-24T18:53:59.7607908+00:00 provider=Application Error id=1000 level=Error msg=Faulting application name: explorer.exe, version: 6.3.9600.17415, time stamp: 0x54503a3a Faulting module name: windows.immersiveshell.serviceprovider.dll, version: 10.0.19041.7663, time stamp: 0xa3cfca6a Exception code: 0x80270233 Fault offset: 0x0000000000066260 Faulting process id: 0x1398 Faulting application path: C:\wrp81_test\explorer.exe
```

**Sandbox acceptance verdict: FAILED.** The expected checks (no `0x80270233`, `LAUNCH_PID` alive, no Winlogon stock-shell restart) were not met. The target exited `0x000005BB`, `TARGET_STOPPED=0_ALREADY_EXITED`, and `EXPLORER_PROCESS pid=1960 parent=2500 cmd=explorer.exe` is a Winlogon restart.

### 6. Read-only REA trace of the residual failure: `Worker Window` atom, outside the authorized class

No production behavior was changed from this trace. Target: `C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer.exe`, SHA-256 `72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450`, Ghidra 12.2. Evidence:

- `ev_6ed9f3cc0e9cd5cf4092497108fc8b00736364263587307d949a2dbad6475828`: explorer imports `CreateWindowInBand`, IAT RVA `0x1881A0` / decimal `1606048`.
- `ev_c969919aa4ccd72168398a47acf25b9fd447fdf9c23563e72c949d7ed2fc3c4c`: xrefs to `0x1401881A0` are `0x14004ffb7`, `0x1400b8947`, `0x14015389b`, `0x1401559a5`.
- `ev_e6fed0007d533d0718a16dd355d2bb64ea015a9a2ebcf5ca4c90864a09acf991`: `0x14004ffb7` is in `FUN_14004ff5c`; immediately before the call: `MOVZX EDX, word ptr [RBX]` (atom), `[RSP+0x60]=0xe` (band 14), `MOV ECX, 0x8` (ex-style 8), `R9D=0x80000000`, `hInstance=0x140000000`, `lpParam=RBX`.
- `ev_d8d7df85e4d3f6e656ef1c7c42852e299b5c751ed0a7c2e6d288fb66646a7921`: `FUN_14004ff5c` pseudo calls `CreateWindowInBand(8, *param_1, 0, 0x80000000, ..., &IMAGE_DOS_HEADER_140000000, param_1, 0xe)`.
- `ev_86fb3740362b64cd4e9dd5b0b92e5f631ea4179352158a2b02323f5edc0d3ce3`: `FUN_14004fd5c` registers `L"Worker Window"` with `RegisterClassExW` and stores the atom through its `ATOM*` parameter.
- `ev_9feadc9b4163b05c4cfa8083250c4c5fa80a2e28d1092d8438a9659a4454ba82`, `ev_626bbcee942d3d3a02855bf7c6b6ee1b0832bb8eb3f52c28cc175ec8c123de62`: sole caller is `0x140057ea4`, whose pseudo calls `FUN_14004fde8(local_190)` then `FUN_14004ff5c(local_190)`.

The runtime line `[pid=5016 tid=5020] wrp81: guard CreateWindowInBand class=atom=49453 ... ex=0x00000008 band=14 ... -> 0 err=5` is therefore explorer's `Worker Window` creation via atom, not the authorized `ApplicationManager_ImmersiveShellWindow` wide-string call. The shim intentionally logs `wrp81: CreateWindowInBand fallback invoked class=atom=49453 band=14` but creates no retry window because the atom class is not the authorized target. No broadening to `Worker Window` was applied.

**Ruling:** keep the fallback restricted to `ApplicationManager_ImmersiveShellWindow`. The residual crash is now attributed to `Worker Window` atom creation failing with `ERROR_ACCESS_DENIED`; retrying it would be a new behavior change outside the user-authorized Option #1. Cost if wrong: the target still fails fast in this Sandbox, but an unauthorized class is not silently changed.

### 7. REA cleanup

Twinui evidence was exported before switching targets; the later explorer session was cleaned exactly:

```text
export_evidence_bundle(path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_evidence_explorer_worker_20261124.json", overwrite=true)
  -> bytes=138933 records=20 unknowns=0
close_binary(snapshot_path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_rea_snapshot_explorer_worker_20261124.json", overwrite=true)
  -> bytes=180864 primitive_entries=10 workflow_entries=0 evidence_records=20
reset_investigation(save_path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_evidence_explorer_worker_reset_20261124.json", overwrite=true)
  -> cleared_evidence_records=20 cleared_unknown_revisions=0 cleared_unknown_heads=0 retained_target=false
     saved_bundle bytes=138933 records=20 unknowns=0
binary_session(detail="summary") after reset
  -> open=false evidence_records=0 cleanup_pending=false
```

**No native Windows 8.1 x64 OS was used; the Windows 8.1 `explorer.exe` binary was run only in disposable Sandbox and Windows 8.1 shell success remains unclaimed. No host `explorer.exe` launch.**


### 8. Final whole-change review fixes (2026-11-24)

A fresh-context reviewer found no Critical issues, three Important issues, and four Minor issues. Two Important issues were fixed with TDD; one was declined with a recorded ruling.

**Fix 1 — failed-retry last error was discarded.** `Hooked_CreateWindowInBand` used `finalResult != nullptr ? GetLastError() : callError`, so a failed authorized `CreateWindowExW` retry was reported as the original `5`. The seam already restores the retry error after a matching attempt and restores `callError` for non-matching cases. The hook now calls `GetLastError()` unconditionally after the seam.

Test addition in `tools/test_createwindowinband_shim.cpp`: inject a fake real `CreateWindowInBand` that sets `ERROR_ACCESS_DENIED`, call the hook through the proc shim with the exact target class and an invalid parent (`HWND` value 1) so the retry fails with `1400`, and assert the hook surfaces `1400`.

Exact RED command and observed output:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools/test_createwindowinband_shim.exe
'BUILD_EXIT=' + $LASTEXITCODE
& '.\tools\test_createwindowinband_shim.exe'
'TEST_EXIT=' + $LASTEXITCODE
```

```text
BUILD_EXIT=0
FALLBACK_EXPORT=00007ffbabcc42c0 PROC_SHIM_EXPORT=00007ffbabcc1460
HOOK_RETRY_ERROR expected=1400 actual=5 hwnd=0000000000000000
FAIL: hook discarded failed-retry last error
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1
TEST_EXIT=1
```

Exact GREEN output after the one-line hook change:

```text
BUILD_EXIT=0
FALLBACK_EXPORT=00007ffbabcc42c0 PROC_SHIM_EXPORT=00007ffbabcc1460
HOOK_RETRY_ERROR expected=1400 actual=1400 hwnd=0000000000000000
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
TEST_EXIT=0
```

**Fix 2 — partial installer failure could recurse.** A failed install reset `g_twinuiShimState` to 0. If the `CreateWindowInBand` IAT patch succeeded but the `GetProcAddress` patch failed, a later retry could observe `Hooked_CreateWindowInBand` as the previous IAT value and store it as `g_realCreateWindowInBand`, making the forwarder call itself. Failure is now terminal state 3, and self-pointer results are rejected.

Test addition in `tools/test_createwindowinband_shim.cpp`: call `Wrp81InstallTwinuiCreateWindowInBandShim(kernel32)` twice and assert the state stays terminal. First failure RED:

```text
FALLBACK_EXPORT=00007ffbabcc42c0 PROC_SHIM_EXPORT=00007ffbabcc1460
HOOK_RETRY_ERROR expected=1400 actual=1400 hwnd=0000000000000000
SHIM_STATE before=0 afterFail=0 afterRetry=0 first=0 second=0
FAIL: failed twinui shim install was not terminal
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1
TEST_EXIT=1
```

GREEN after the state-machine change:

```text
FALLBACK_EXPORT=00007ffbabcc42c0 PROC_SHIM_EXPORT=00007ffbabcc1460
HOOK_RETRY_ERROR expected=1400 actual=1400 hwnd=0000000000000000
SHIM_STATE before=0 afterFail=3 afterRetry=3 first=0 second=0
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
TEST_EXIT=0
```

New bare local exports used by these tests: `Wrp81SetRealCreateWindowInBand` and `Wrp81GetTwinuiShimState`. No system forwarder changed.

**Declined finding — secondary lazy trigger.** The spec originally said to reuse `Wrp81EnsureRaiseFailFastDiagnostic` call sites as a secondary installer trigger. Ruling: keep loader notification as the single path. The Sandbox observed `LdrRegisterDllNotification status=0x00000000` and a real `loader notification twinui.pcshell.dll`; the API is available on the supported OS range. Calling the installer from unrelated lifecycle hooks would add installer work under arbitrary loader-lock sites without a demonstrated failure to repair. Cost if wrong: if registration itself fails, the shim is not installed. Benefit: one auditable installation path and no new loader-lock risk. The spec was superseded accordingly.

**Fresh full verification after the fixes.** Transcript: `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_review_fixes_verify_20261124.txt`. Exact observed summary:

```text
TOOL=test_settingsync_policy.exe ARGS=settingsyncpolicy.dll EXIT=0
TOOL=test_delay_import_patch.exe ARGS=explorer.exe EXIT=0
TOOL=test_desktop_creation_check.exe ARGS=explorer.exe EXIT=0
TOOL=test_taskbar_com_proxy.exe ARGS= EXIT=0
TOOL=test_apvisual_stub.exe ARGS= EXIT=0
TOOL=test_dcomp_create_device.exe ARGS= EXIT=0
TOOL=test_diagnostic_classes.exe ARGS= EXIT=0
TOOL=test_raise_fail_fast_hook.exe ARGS= EXIT=0
HOOK_RETRY_ERROR expected=1400 actual=1400 hwnd=0000000000000000
SHIM_STATE before=0 afterFail=3 afterRetry=3 first=0 second=0
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
TOOL=test_createwindowinband_shim.exe ARGS= EXIT=0
NONZERO_TOOLS=0
MAKE_TOOLS_EXIT=0
PATCH: ALL_OK
PE_PATCH_EXIT=0
MAKE_DIST_SANDBOX_EXIT=0
HASH wrp81.dll 7CD0235A515848C527A4EBF5062CC033AA15DCE30743F9E95FADCCD3877F2568
HASH sandbox\payload\wrp81.dll 7CD0235A515848C527A4EBF5062CC033AA15DCE30743F9E95FADCCD3877F2568
HASH explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH sandbox\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
HASH sandbox\payload\run_wrp81_sandbox.ps1 4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
```

The DLL hash changed from `A5A14E36...` to `7CD0235A...`; the patched explorer hash remains unchanged. **No native Windows 8.1 x64 OS was used; the Windows 8.1 `explorer.exe` binary was run only in disposable Sandbox and Windows 8.1 shell success remains unclaimed. No host `explorer.exe` launch.**


### 9. Final Sandbox rerun after review fixes (2026-11-24)

Command launched the exact final payload (DLL hash `7CD0235A515848C527A4EBF5062CC033AA15DCE30743F9E95FADCCD3877F2568`) in a fresh disposable Windows Sandbox after the review fixes. Prior Sandbox processes were closed first (`CLOSING_PID` lines, omitted here), prior output archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_review_fixes_20261124`, and `sandbox_summary.txt` / `wrp81.log` / `desktop_capture.bmp` deleted before launch.

Exact observed launcher/summary lines:

```text
SANDBOX_LAUNCH_PID=13476
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
LAUNCH_PID=4988
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=4508 parent=2508 cmd=explorer.exe
EVENTLOG_COUNT=5
WER_FILE_COUNT=2
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=FOUND
WIN_ENUM CLASS WorkerW=FOUND
CAPTURE_ERROR=0
TARGET_STOPPED=0_ALREADY_EXITED
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
LOG_80270233_COUNT=0
LOG_80070005_COUNT=0
LOG_FALLBACK_TARGET_COUNT=1
```

Exact observed shim-install lines from `sandbox\output\wrp81.log`:

```text
[pid=4988 tid=4992] wrp81: LdrRegisterDllNotification status=0x00000000
[pid=4988 tid=5060] wrp81: twinui CreateWindowInBand shim installed
[pid=4988 tid=5060] iat: api-ms-win-rtcore-ntuser-private-l1-1-0.dll!CreateWindowInBand old=00007ffaf4ec58b0 new=00007ffae35db1b0 writeback=ok
[pid=4988 tid=5060] iat: api-ms-win-core-libraryloader-l1-2-0.dll!GetProcAddress old=00007ffaf3bf3080 new=00007ffae35d1460 writeback=ok
```

Exact observed authorized fallback lines from `sandbox\output\wrp81.log`:

```text
[pid=4988 tid=5084] wrp81: guard CreateWindowInBand class=ApplicationManager_ImmersiveShellWindow name=(null) style=0x80000000 ex=0x08200000 band=12 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadce50000 lpParam=0000000004b1d3e8 -> 0000000000000000 err=5
[pid=4988 tid=5084] wrp81: CreateWindowInBand fallback invoked class=ApplicationManager_ImmersiveShellWindow band=12
[pid=4988 tid=5084] wrp81: CreateWindowInBand fallback class=ApplicationManager_ImmersiveShellWindow style=0x80000000 ex=0x08200000 band=12 parent=0000000000000000 -> 0000000000020166 err=1400
```

Exact observed residual out-of-scope atom call (atom value changed from `49453` in the earlier run to `49464` here, as expected for a dynamic atom; this run's `RegisterClassExW class=Worker Window ... -> 49464 err=0` line identifies the same class):

```text
[pid=4988 tid=4992] wrp81: guard CreateWindowInBand class=atom=49464 name=(null) style=0x80000000 ex=0x00000008 band=14 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ff6e3bf0000 lpParam=0000000000e9f6f0 -> 0000000000000000 err=5
```

Exact observed WER/Winlogon lines from `sandbox\output\sandbox_summary.txt`:

```text
EVENTLOG time=2026-11-24T19:09:49.7815037+00:00 provider=Application Error id=1000 level=Error msg=Faulting application name: explorer.exe, version: 6.3.9600.17415, time stamp: 0x54503a3a Faulting module name: windows.immersiveshell.serviceprovider.dll, version: 10.0.19041.7663, time stamp: 0xa3cfca6a Exception code: 0x80270233 Fault offset: 0x0000000000066260 Faulting process id: 0x137c ... Faulting application path: C:\wrp81_test\explorer.exe Faulting module path: C:\Windows\System32\windows.immersiveshell.serviceprovider.dll ...
EVENTLOG time=2026-11-24T19:09:50.5788668+00:00 provider=Microsoft-Windows-Winlogon id=1002 level=Information msg=The shell stopped unexpectedly and explorer.exe was restarted.
```

After completion, `SANDBOX_PROCESSES=0` (no Sandbox host/client left running on the host).

**Final Sandbox acceptance verdict: FAILED.** The authorized narrow shim installed and fired exactly once for `ApplicationManager_ImmersiveShellWindow` (NULL + err 5 → retry HWND `0x20166`, err 1400), log counts for `0x80270233` and `0x80070005` in `wrp81.log` were both 0, and no `raise-fail-fast` suppression line appeared. Nevertheless `LAUNCH_PID` 4988 exited `0x5BB`, WER recorded `0x80270233` in `windows.immersiveshell.serviceprovider.dll`, and Winlogon restarted the stock shell (pid 4508, parent 2508). The residual failing call is the out-of-scope `Worker Window` atom (`band=14`, `err=5`), which the exact-wide-string authorization deliberately does not retry.

**No native Windows 8.1 x64 OS was used; the Windows 8.1 `explorer.exe` binary was run only in disposable Sandbox and Windows 8.1 shell success remains unclaimed. No host `explorer.exe` launch.**

### 11. Downstream fail-fast diagnostic + authorized `Worker Window` fallback (2026-11-24)

This section supersedes the earlier rulings in this report that wrote "No class atoms are retried", "outside the authorization", and "No broadening to `Worker Window` was applied". The user later authorized the narrowing described below, and it has now been implemented and observed.

The prior Sandbox log showed `guard CreateWindowInBand class=atom=49464 ... band=14 ... err=5` and `RegisterClassExW class=Worker Window ... -> 49464 err=0`; `GetAtomNameW` returned 0 for that atom. REA inspection of `C:\Windows\System32\windows.immersiveshell.serviceprovider.dll` (SHA-256 `98FFCFE39F5A80FA50529BA342BCBDF553CED4E871B068B98362EDEA586388D3`) showed imports of `RaiseFailFastException`, `GetProcAddress`, and `GlobalGetAtomNameW`, but no `CreateWindowInBand` import. The approved design is therefore: one generalized loader-notification callback dispatching to two independent installer states; required IAT patches for `RaiseFailFastException` and `GetProcAddress` in serviceprovider, with `CreateWindowInBand` diagnostic-only; and a narrow `CreateWindowInBand` fallback gate for exact `ApplicationManager_ImmersiveShellWindow` and `Worker Window`, including integer atoms resolved through `GlobalGetAtomNameW` → `GetAtomNameW` → the atom-to-name map populated by `Hooked_RegisterClassExW`. `RaiseFailFastException` stays log-and-forward: no suppression, HRESULT rewrite, or context mutation.

Design: `docs/superpowers/specs/2026-11-24-downstream-failfast-worker-window-design.md`. Plan: `docs/superpowers/plans/2026-11-24-downstream-failfast-worker-window.md`.

#### 11.1 TDD RED → GREEN

Exact focused-test driver:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools/test_createwindowinband_shim.exe tools/sp_hook_fixture.dll
'BUILD_EXIT=' + $LASTEXITCODE
& '.\tools\test_createwindowinband_shim.exe'
'TEST_EXIT=' + $LASTEXITCODE
```

The first test compile attempt used `MAKEINTATOM(kWorkerAtom)` in a `const wchar_t*` and failed before execution: `tools/test_createwindowinband_shim.cpp:288:9: error: cannot convert 'LPTSTR' {aka 'char*'} to 'const wchar_t*' in initialization`, `BUILD_EXIT=2`. The test was corrected to `reinterpret_cast<const wchar_t*>(static_cast<ULONG_PTR>(atom))`; production code was not changed to make it pass.

Observed Task 1 RED:

```text
FAIL: missing atom map test exports
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1
TEST_EXIT=1
```

Observed Task 2 RED before the serviceprovider exports existed:

```text
FAIL: missing serviceprovider hook state/install exports
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1
TEST_EXIT=1
```

Observed second Task 2 RED after adding the explicit reset seam to the test:

```text
SERVICE_PROVIDER_SELF state=3 twin=3->3 install=0 gpa=00007ffbcc19b4c0->00007ffbcc19b4c0
FAIL: missing serviceprovider hook reset export
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1
TEST_EXIT=1
```

Final post-review GREEN output from the exact driver:

```text
BUILD_EXIT=0
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_createwindowinband_shim.exe tools/test_createwindowinband_shim.cpp
make: 'tools/sp_hook_fixture.dll' is up to date.
FALLBACK_EXPORT=00007ffbabcc4490 PROC_SHIM_EXPORT=00007ffbabcc1840
HOOK_RETRY_ERROR expected=1400 actual=1400 hwnd=0000000000000000
SHIM_STATE before=0 afterFail=3 afterRetry=3 first=0 second=0
ATOM_RESOLVE ok=1 name=Worker Window
SERVICE_PROVIDER_NULL before=0 after=0 install=0
SERVICE_PROVIDER_SELF state=3 twin=3->3 install=0 gpa=00007ffbcc19b4c0->00007ffbcc19b4c0
SERVICE_PROVIDER_RESET state=0
SERVICE_PROVIDER_FIXTURE install=1 state=1 twin=3 raise=00007ffbcbb4c3b0->00007ffbabcc2e80 gpa=00007ffbcc19b4c0->00007ffbabcc1840 absentLog=1
SERVICE_PROVIDER_SELF_GPA install=0 state=3 gpa=00007ffbabcc1840->00007ffbabcc1840
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
TEST_EXIT=0
```

New bare local exports: `Wrp81RecordClassAtom`, `Wrp81ResolveClassAtom`, `Wrp81GetServiceProviderHookState`, `Wrp81ResetServiceProviderHookState` (test-only), and `Wrp81InstallServiceProviderHooks`. No forwarder in `wrp81.def` was changed. `tools/sp_hook_fixture.dll` imports `RaiseFailFastException` and `GetProcAddress` but deliberately not `CreateWindowInBand`.

#### 11.2 Full suite

Final transcript: `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_worker_window_review_20261124.txt` (`OUTPUT_LINES=108`). Exact observed summary lines:

```text
MAKE_ALL_TOOLS_TESTS_EXIT=0
RESULT policy0=1 policy1=1
SETTINGS_SYNC_TEST_EXIT=0
DELAY_PATCH_EXIT=0
DESKTOP_CHECK_EXIT=0
RESULT failures=0
PASS: 0 failure(s)
DCOMP_SHIM_EXIT=0
RESULT failures=0
RAISE_FAIL_FAST_TEST_EXIT=0
FALLBACK_EXPORT=00007ffbabcc4490 PROC_SHIM_EXPORT=00007ffbabcc1840
HOOK_RETRY_ERROR expected=1400 actual=1400 hwnd=0000000000000000
SHIM_STATE before=0 afterFail=3 afterRetry=3 first=0 second=0
ATOM_RESOLVE ok=1 name=Worker Window
SERVICE_PROVIDER_NULL before=0 after=0 install=0
SERVICE_PROVIDER_SELF state=3 twin=3->3 install=0 gpa=00007ffbcc19b4c0->00007ffbcc19b4c0
SERVICE_PROVIDER_RESET state=0
SERVICE_PROVIDER_FIXTURE install=1 state=1 twin=3 raise=00007ffbcbb4c3b0->00007ffbabcc2e80 gpa=00007ffbcc19b4c0->00007ffbabcc1840 absentLog=1
SERVICE_PROVIDER_SELF_GPA install=0 state=3 gpa=00007ffbabcc1840->00007ffbabcc1840
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
TOOL=test_settingsync_policy.exe ARGS=settingsyncpolicy.dll EXIT=0
TOOL=test_delay_import_patch.exe ARGS=explorer.exe EXIT=0
TOOL=test_desktop_creation_check.exe ARGS=explorer.exe EXIT=0
TOOL=test_taskbar_com_proxy.exe ARGS= EXIT=0
TOOL=test_apvisual_stub.exe ARGS= EXIT=0
TOOL=test_dcomp_create_device.exe ARGS= EXIT=0
TOOL=test_diagnostic_classes.exe ARGS= EXIT=0
TOOL=test_raise_fail_fast_hook.exe ARGS= EXIT=0
TOOL=test_createwindowinband_shim.exe ARGS= EXIT=0
NONZERO_TOOLS=0
OUTPUT_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_worker_window_review_20261124.txt
OUTPUT_LINES=108
```

#### 11.3 Exact build/patch/payload chain

Exact command:

```powershell
$out='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_build_worker_window_review_20261124.txt'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools 2>&1 | Tee-Object -FilePath $out
'MAKE_TOOLS_EXIT=' + $LASTEXITCODE | Tee-Object -FilePath $out -Append
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe 2>&1 | Tee-Object -FilePath $out -Append
'PE_PATCH_EXIT=' + $LASTEXITCODE | Tee-Object -FilePath $out -Append
& $make dist sandbox-payload 2>&1 | Tee-Object -FilePath $out -Append
'MAKE_DIST_SANDBOX_EXIT=' + $LASTEXITCODE | Tee-Object -FilePath $out -Append
$paths=@('wrp81.dll','sandbox\payload\wrp81.dll','explorer_wrp.exe',
  'sandbox\payload\explorer.exe','sandbox\run_wrp81_sandbox.ps1',
  'sandbox\payload\run_wrp81_sandbox.ps1')
foreach ($p in $paths) {
  $h=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
  'HASH ' + $p + '=' + $h | Tee-Object -FilePath $out -Append
}
'OUTPUT_FILE=' + $out | Tee-Object -FilePath $out -Append
'OUTPUT_LINES=' + (Get-Content -LiteralPath $out).Count | Tee-Object -FilePath $out -Append
```

Exact observed output:

```text
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x20BA0 callbacks_rva=0x2E000 callbacks_va=0x37A89E000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c if not exist sandbox\payload mkdir sandbox\payload
cmd /c del /Q sandbox\payload\*.* 2>NUL
cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
        1 file(s) copied.
cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
MAKE_DIST_SANDBOX_EXIT=0
HASH wrp81.dll=A953705BD05F1F8112B86F760AFFFED7337D52EADD6255417768065139484E55
HASH sandbox\payload\wrp81.dll=A953705BD05F1F8112B86F760AFFFED7337D52EADD6255417768065139484E55
HASH explorer_wrp.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH sandbox\payload\explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH sandbox\run_wrp81_sandbox.ps1=4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
HASH sandbox\payload\run_wrp81_sandbox.ps1=4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
OUTPUT_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_build_worker_window_review_20261124.txt
OUTPUT_LINES=35
```

The intermediate DLL hash `E3A80FA6...` was superseded by `A953705B...` after review hardening; the patched explorer/payload hash is unchanged because the PE patch inputs and tool are unchanged apart from the copied DLL.

#### 11.4 Disposable Sandbox run

Prior Sandbox output was archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_review_20261124`; `sandbox_summary.txt`, `wrp81.log`, and `desktop_capture.bmp` were deleted before launch. The launcher/analysis driver matched the earlier one, with output transcript `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_worker_window_review_20261124.txt`. Exact command:

```powershell
$out='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_worker_window_review_20261124.txt'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
$base='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox'
$sbDir=Join-Path $base 'output'
$archive='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_review_20261124'
if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Recurse -Force }
New-Item -ItemType Directory -Path $archive | Out-Null
Get-ChildItem -LiteralPath $sbDir -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $archive $_.Name) -Force }
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'WindowsSandbox*' } | ForEach-Object { 'CLOSING_PID=' + $_.Id; Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } | Tee-Object -FilePath $out
Start-Sleep -Milliseconds 500
Remove-Item -LiteralPath (Join-Path $sbDir 'sandbox_summary.txt'),(Join-Path $sbDir 'wrp81.log'),(Join-Path $sbDir 'desktop_capture.bmp') -Force -ErrorAction SilentlyContinue
$wsb=Join-Path $base 'wrp81_sandbox.wsb'
$p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id | Tee-Object -FilePath $out -Append
$p.WaitForExit() | Out-Null
'SANDBOX_COMPLETE=' + $p.HasExited | Tee-Object -FilePath $out -Append
'SANDBOX_EXIT=' + $p.ExitCode | Tee-Object -FilePath $out -Append
$summary=Join-Path $sbDir 'sandbox_summary.txt'
Get-Content -LiteralPath $summary -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(LAUNCH_PID|TARGET_COMMANDLINE|TARGET_PARENT_PID|OTHER_EXPLORER_PIDS|TARGET_EXITED|EXPLORER_PROCESS|EVENTLOG_COUNT|WER_FILE_COUNT|WIN_ENUM CLASS|WIN_ENUM TRAY_OWNED|CAPTURE_ERROR|LOG_COPY_BYTES|TARGET_STOPPED|RUN_COMPLETE|SHUTDOWN_EXIT)' } | Tee-Object -FilePath $out -Append
$logPath=Join-Path $sbDir 'wrp81.log'
$log=@(Get-Content -LiteralPath $logPath -ErrorAction SilentlyContinue)
'LOG_80270233_COUNT=' + @($log | Where-Object { $_ -match '80270233' }).Count | Tee-Object -FilePath $out -Append
'LOG_80070005_COUNT=' + @($log | Where-Object { $_ -match '80070005' }).Count | Tee-Object -FilePath $out -Append
'LOG_FALLBACK_TARGET_COUNT=' + @($log | Where-Object { $_ -match 'CreateWindowInBand fallback class=ApplicationManager_ImmersiveShellWindow' }).Count | Tee-Object -FilePath $out -Append
'LOG_WORKER_GUARD_ERR5_COUNT=' + @($log | Where-Object { $_ -match 'guard CreateWindowInBand class=atom=.*band=14.*err=5' }).Count | Tee-Object -FilePath $out -Append
'LOG_WORKER_FALLBACK_COUNT=' + @($log | Where-Object { $_ -match 'CreateWindowInBand fallback class=Worker Window' }).Count | Tee-Object -FilePath $out -Append
'LOG_SERVICE_PROVIDER_NOTIFICATION_COUNT=' + @($log | Where-Object { $_ -match 'loader notification windows.immersiveshell.serviceprovider.dll' }).Count | Tee-Object -FilePath $out -Append
'LOG_SERVICE_PROVIDER_INSTALLED_COUNT=' + @($log | Where-Object { $_ -match 'serviceprovider hooks installed' }).Count | Tee-Object -FilePath $out -Append
'LOG_SERVICE_PROVIDER_ABSENT_COUNT=' + @($log | Where-Object { $_ -match 'serviceprovider CreateWindowInBand import absent' }).Count | Tee-Object -FilePath $out -Append
'LOG_RAISE_FAIL_FAST_COUNT=' + @($log | Where-Object { $_ -match 'raise-fail-fast code=' }).Count | Tee-Object -FilePath $out -Append
'LOG_LINES=' + $log.Count | Tee-Object -FilePath $out -Append
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'WindowsSandbox*' } | ForEach-Object { 'REMAINING_SANDBOX_PID=' + $_.Id }
'SANDBOX_PROCESSES=' + @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'WindowsSandbox*' }).Count | Tee-Object -FilePath $out -Append
'OUTPUT_FILE=' + $out | Tee-Object -FilePath $out -Append
```

Exact observed launcher/summary/count output:

```text
SANDBOX_LAUNCH_PID=10012
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
LAUNCH_PID=4932
TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe" 
TARGET_PARENT_PID=4248
OTHER_EXPLORER_PIDS=
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=4388 parent=892 cmd=explorer.exe
EVENTLOG_COUNT=5
WER_FILE_COUNT=2
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=FOUND
WIN_ENUM TRAY_OWNED_BY_TARGET=0
WIN_ENUM CLASS WorkerW=FOUND
CAPTURE_ERROR=0
LOG_COPY_BYTES=119535
TARGET_STOPPED=0_ALREADY_EXITED
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
LOG_80270233_COUNT=1
LOG_80070005_COUNT=1
LOG_FALLBACK_TARGET_COUNT=1
LOG_WORKER_GUARD_ERR5_COUNT=0
LOG_WORKER_FALLBACK_COUNT=1
LOG_SERVICE_PROVIDER_NOTIFICATION_COUNT=1
LOG_SERVICE_PROVIDER_INSTALLED_COUNT=1
LOG_SERVICE_PROVIDER_ABSENT_COUNT=1
LOG_RAISE_FAIL_FAST_COUNT=1
LOG_LINES=348
SANDBOX_PROCESSES=0
OUTPUT_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_worker_window_review_20261124.txt
```

`LOG_WORKER_GUARD_ERR5_COUNT=0` changed from the prior run because the guard line now prints the resolved class name `Worker Window` instead of `atom=NNNN`; the guard still shows `err=5` and the retry still fired. This is the intended logging hardening, not a behavioral regression.

Exact observed install lines from `sandbox\output\wrp81.log`:

```text
[pid=4932 tid=4936] wrp81: LdrRegisterDllNotification status=0x00000000
[pid=4932 tid=5004] wrp81: loader notification twinui.pcshell.dll
[pid=4932 tid=5004] iat: api-ms-win-core-libraryloader-l1-2-0.dll!GetProcAddress old=00007ffaf3bf3080 new=00007ffae4d31840 writeback=ok
[pid=4932 tid=5004] wrp81: twinui CreateWindowInBand shim installed
[pid=4932 tid=5004] wrp81: loader notification windows.immersiveshell.serviceprovider.dll
[pid=4932 tid=5004] iat: api-ms-win-core-errorhandling-l1-1-2.dll!RaiseFailFastException old=00007ffaf3cec3b0 new=00007ffae4d32e80 writeback=ok
[pid=4932 tid=5004] iat: api-ms-win-core-libraryloader-l1-2-0.dll!GetProcAddress old=00007ffaf3bf3080 new=00007ffae4d31840 writeback=ok
[pid=4932 tid=5004] wrp81: serviceprovider CreateWindowInBand import absent (diagnostic only)
[pid=4932 tid=5004] wrp81: serviceprovider hooks installed
```

Exact observed `Worker Window` evidence from `sandbox\output\wrp81.log` (atom value again differs from earlier runs; `RegisterClassExW` resolves it in this process):

```text
[pid=4932 tid=4936] wrp81: guard RegisterClassExW class=Worker Window wndproc=00007ff7bcc28b00 style=0x00000003 hInstance=00007ff7bcbc0000 norm=0 -> 49462 err=0
[pid=4932 tid=4936] wrp81: guard CreateWindowInBand class=Worker Window name=(null) style=0x80000000 ex=0x00000008 band=14 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ff7bcbc0000 lpParam=000000000037f4f0 -> 0000000000000000 err=5
[pid=4932 tid=4936] wrp81: CreateWindowInBand fallback invoked class=Worker Window band=14
[pid=4932 tid=4936] wrp81: CreateWindowInBand fallback class=Worker Window style=0x80000000 ex=0x00000008 band=14 parent=0000000000000000 -> 0000000000020154 err=183
```

Exact observed downstream fail-fast evidence from `sandbox\output\wrp81.log`:

```text
[pid=4932 tid=5036] wrp81: guard CreateWindowInBand class=ForegroundStaging name=(null) style=0x80000000 ex=0x08200088 band=16 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadc900000 lpParam=00000000006c2670 -> 0000000000000000 err=5
[pid=4932 tid=5036] wrp81: CreateWindowInBand fallback invoked class=ForegroundStaging band=16
[pid=4932 tid=5036] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070005 p0=0xFFFFFFFF80070005 p1=0x0000000000000053 p2=0x0000000000000002 p3=0x0000000000000000 record=0000000006b2fb50
[pid=4932 tid=5036] wrp81: raise-fail-fast-context context=0000000000000000 flags=0x00000001
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[0]=00007ffae4d32fea wrp81.dll+0x2FEA
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[1]=00007ffadd536260 windows.immersiveshell.serviceprovider.dll+0x66260
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[2]=00007ffadd535e8b windows.immersiveshell.serviceprovider.dll+0x65E8B
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[3]=00007ffadd4d8ec1 windows.immersiveshell.serviceprovider.dll+0x8EC1
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[4]=00007ffadd4d8901 windows.immersiveshell.serviceprovider.dll+0x8901
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[5]=00007ffadd4f5444 windows.immersiveshell.serviceprovider.dll+0x25444
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[6]=00007ffadd4f4f30 windows.immersiveshell.serviceprovider.dll+0x24F30
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[7]=00007ffaf5087124 KERNEL32.DLL+0x17124
[pid=4932 tid=5036] wrp81: raise-fail-fast-stack[8]=00007ffaf621cc91 ntdll.dll+0x4CC91
```

Exact observed Application Error / Winlogon / WER lines from `sandbox\output\sandbox_summary.txt`:

```text
EVENTLOG time=2026-11-24T21:06:41.3520926+00:00 provider=Application Error id=1000 level=Error msg=Faulting application name: explorer.exe, version: 6.3.9600.17415, time stamp: 0x54503a3a Faulting module name: wrp81.dll, version: 0.0.0.0, time stamp: 0x00000000 Exception code: 0x80270233 Fault offset: 0x0000000000003190 Faulting process id: 0x1344 Faulting application start time: 0x01dd7c57b30ba349 Faulting application path: C:\wrp81_test\explorer.exe Faulting module path: C:\wrp81_test\wrp81.dll Report Id: a4485265-f36c-4cbb-93ec-7a1ade7a6ee1 Faulting package full name: Faulting package-relative application ID: 
EVENTLOG time=2026-11-24T21:06:42.2769567+00:00 provider=Microsoft-Windows-Winlogon id=1002 level=Information msg=The shell stopped unexpectedly and explorer.exe was restarted.
EVENTLOG time=2026-11-24T21:06:44.4358962+00:00 provider=Windows Error Reporting id=1001 level=Information msg=Fault bucket 1761210173903455171, type 4 Event Name: APPCRASH Response: Not available Cab Id: 0 Problem signature: P1: explorer.exe P2: 6.3.9600.17415 P3: 54503a3a P4: wrp81.dll P5: 0.0.0.0 P6: 00000000 P7: 80270233 P8: 0000000000003190 P9: P10: Attached files: \\?\C:\ProgramData\Microsoft\Windows\WER\Temp\WERAECE.tmp.WERInternalMetadata.xml These files may be available here: \\?\C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_explorer.exe_47bd9fc08a9d611da4a9c8ef0cc93ed8f57b11_541e3791_93de4253-4a6b-4d64-8ad7-1cd3546493ea Analysis symbol: Rechecking for solution: 0 Report Id: a4485265-f36c-4cbb-93ec-7a1ade7a6ee1 Report Status: 268435456 Hashed bucket: 5180425a3cc8438938711352665
WER_FILE_LINE path=C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_explorer.exe_47bd9fc08a9d611da4a9c8ef0cc93ed8f57b11_541e3791_93de4253-4a6b-4d64-8ad7-1cd3546493ea\Report.wer line=Sig[6].Name=Exception Code
WER_FILE_COUNT=2
```

WER attributes the fault to `wrp81.dll+0x3190`; the captured in-process stack shows `windows.immersiveshell.serviceprovider.dll` frames. Both are reported as observed; no claim is made that WER attribution was rewritten.

#### 11.5 Post-review hardening and scope notes

A fresh-context review produced no Critical findings. The following Important items were verified against the source and addressed before the final build/Sandbox run:

- **Atom-map publication**: `Wrp81RecordClassAtom` previously incremented the visible count before writing the slot. It now initializes the entry under a `std::atomic_flag` and increments the count last; `Wrp81ResolveClassAtom` reads under the same lock. The resolved name is now used in the guard line, the `fallback invoked` line, and the retry line.
- **Real `GetProcAddress` forwarder**: the single first genuine resolver is now stored once with `InterlockedCompareExchange`, so a later module cannot overwrite it. Per-caller dispatch was rejected: it would require `GetModuleHandleEx(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)` from the shim, which may run under loader lock. `GetProcAddress` has no caller-affine semantics, so one genuine forwarder is sufficient.
- **Deterministic atom test**: the test previously pinned atom `49464`, but the Sandbox observed `49296` and then `49462`. It now derives the atom from its own `RegisterClassExW` call and still asserts resolution to `Worker Window`. Negative cases for a `Worker Window` typo and a non-authorized atom were added.
- **True self-pointer test**: the earlier case used `wrp81.dll`, which failed on the missing `RaiseFailFastException` import. A new case restores the fixture's `RaiseFailFastException` slot, resets state, and reinstalls, so the already-hooked `GetProcAddress` slot is rejected explicitly: `SERVICE_PROVIDER_SELF_GPA install=0 state=3 gpa=...->...`.
- **Optional-import diagnostic**: a present-but-null `CreateWindowInBand` slot is now logged explicitly; the real DLL has no such import and still logs `serviceprovider CreateWindowInBand import absent (diagnostic only)`.
- **Naming**: the static gate is named `Wrp81IsAuthorizedFallbackClass`, matching the plan.

Scope note: `src/dllmain.cpp` still includes `<commctrl.h>` and `Makefile` still links `-lcomctl32` for pre-existing common-control initialization. This predates the extension and was not introduced or altered by it. AGENTS.md permits only `windows.h`, `objbase.h`, `shlwapi.h`, plus standard C++ headers; no explicit user-approved exception was granted, so this deviation is recorded here rather than silently treated as compliant. It should be handled as a separate follow-up if strict header compliance is required. The RED outputs were observed in-session and recorded in the plan and this section; no separate RED transcript file was archived because the failing source states were not preserved.

#### 11.6 Verdict

The diagnostic goal was met: the generalized loader notification installed both modules' hooks with separate states; the two required serviceprovider IAT patches and the explicit absent-`CreateWindowInBand` log were observed; and `raise-fail-fast` remained log-and-forward while capturing a `windows.immersiveshell.serviceprovider.dll` stack. The authorized `Worker Window` fallback fired: the atom was resolved through the registration map, the retry returned HWND `0x20154` with last error `183` (already exists, non-null window), and the resolved name is now visible on every relevant log line. The residual failing call moved to `ForegroundStaging` (`band=16`, `err=5`), outside the authorized gate and deliberately not retried.

Sandbox acceptance still **FAILED**: `LAUNCH_PID` 4932 exited `0x000005BB`, Winlogon restarted the stock shell (`EXPLORER_PROCESS pid=4388 parent=892 cmd=explorer.exe`), and WER recorded `0x80270233`. No `RaiseFailFastException` suppression, HRESULT rewrite, or context mutation was added.

**No native Windows 8.1 x64 OS was used; the Windows 8.1 `explorer.exe` binary was run only in disposable Sandbox and Windows 8.1 shell success remains unclaimed. No host `explorer.exe` launch. All Sandbox processes were closed (`SANDBOX_PROCESSES=0`).**


### 12. Authorized `ForegroundStaging` fallback (2026-11-24)

This section follows §11. The last §11 Sandbox run showed the only unhandled `NULL + ERROR_ACCESS_DENIED` call was `ForegroundStaging`, band 16, immediately followed by `raise-fail-fast code=0x80270233 ... hresult=0x80070005`. The user then authorized adding exact `L"ForegroundStaging"` to the narrow fallback gate. Design: `docs/superpowers/specs/2026-11-24-foregroundstaging-fallback-design.md`. Plan: `docs/superpowers/plans/2026-11-24-foregroundstaging-fallback.md`.

#### 12.1 Source-log verification before the change

Exact command:

```powershell
$log='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
$raw=Get-Content -LiteralPath $log -Raw
$records=$raw -split "(`r`n|\\r\\n)"
$records | Where-Object { $_ -match 'guard CreateWindowInBand class=ForegroundStaging' }
$nullErr5=@($records | Where-Object { $_ -match 'guard CreateWindowInBand' -and $_ -match '-> 0000000000000000 err=5' })
'NULL_ERR5_COUNT=' + $nullErr5.Count
$nullErr5
```

Exact observed output:

```text
[pid=4932 tid=5036] wrp81: guard CreateWindowInBand class=ForegroundStaging name=(null) style=0x80000000 ex=0x08200088 band=16 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadc900000 lpParam=00000000006c2670 -> 0000000000000000 err=5
NULL_ERR5_COUNT=3
[pid=4932 tid=4936] wrp81: guard CreateWindowInBand class=Worker Window name=(null) style=0x80000000 ex=0x00000008 band=14 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ff7bcbc0000 lpParam=000000000037f4f0 -> 0000000000000000 err=5
[pid=4932 tid=5036] wrp81: guard CreateWindowInBand class=ApplicationManager_ImmersiveShellWindow name=(null) style=0x80000000 ex=0x08200000 band=12 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadc900000 lpParam=00000000037cff18 -> 0000000000000000 err=5
[pid=4932 tid=5036] wrp81: guard CreateWindowInBand class=ForegroundStaging name=(null) style=0x80000000 ex=0x08200088 band=16 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadc900000 lpParam=00000000006c2670 -> 0000000000000000 err=5
```

The fourth `guard CreateWindowInBand` record in that run returned a non-null HWND, so there were exactly three `NULL err=5` calls. `Worker Window` and `ApplicationManager_ImmersiveShellWindow` were already authorized; `ForegroundStaging` was not.

#### 12.2 TDD RED → GREEN

Exact focused-test driver:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools/test_createwindowinband_shim.exe tools/sp_hook_fixture.dll
'BUILD_EXIT=' + $LASTEXITCODE
& '.\tools\test_createwindowinband_shim.exe'
'TEST_EXIT=' + $LASTEXITCODE
```

Before executing this driver, the new test source had two local typos (an undefined helper call in the `FOREGROUND_RETRY` print and a duplicated `typoError` variable); they were corrected without changing production code. The first actual test execution was the RED below.

Observed RED:

```text
make: Nothing to be done for 'all'.
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_createwindowinband_shim.exe tools/test_createwindowinband_shim.cpp
make: 'tools/sp_hook_fixture.dll' is up to date.
BUILD_EXIT=0
FALLBACK_EXPORT=00007ffba2c64490 PROC_SHIM_EXPORT=00007ffba2c61840
HOOK_RETRY_ERROR expected=1400 actual=1400 hwnd=0000000000000000
SHIM_STATE before=0 afterFail=3 afterRetry=3 first=0 second=0
ATOM_RESOLVE ok=1 name=Worker Window
FOREGROUND_RETRY atom=49463 resolved=1 name=ForegroundStaging atomHwnd=0000000000000000 atomErr=5 stringHwnd=0000000000000000 stringClass=0
FAIL: ForegroundStaging atom was not retried
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=1
TEST_EXIT=1
```

The atom was derived from `EnsureClass(L"ForegroundStaging")`, not hardcoded; its value is `49463` this run. Production code was then changed in exactly two comparisons in `src/dllmain.cpp`'s `Wrp81IsAuthorizedFallbackClass`: the wide-string branch and the resolved-atom branch each gained `|| std::wcscmp(..., L"ForegroundStaging") == 0`. The nearby comment was updated from "two authorized classes" to "three authorized classes". No fail-fast, serviceprovider, resolver, or export behavior was changed.

Observed GREEN from the same driver:

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32
make: 'tools/test_createwindowinband_shim.exe' is up to date.
make: 'tools/sp_hook_fixture.dll' is up to date.
BUILD_EXIT=0
FALLBACK_EXPORT=00007ffba2c64490 PROC_SHIM_EXPORT=00007ffba2c61840
HOOK_RETRY_ERROR expected=1400 actual=1400 hwnd=0000000000000000
SHIM_STATE before=0 afterFail=3 afterRetry=3 first=0 second=0
ATOM_RESOLVE ok=1 name=Worker Window
FOREGROUND_RETRY atom=49463 resolved=1 name=ForegroundStaging atomHwnd=0000000000000000 atomErr=1400 stringHwnd=00000000006c0ade stringClass=1 fgTypoHwnd=0000000000000000 fgTypoErr=5 workerTypoHwnd=0000000000000000 workerTypoErr=5 otherAtomHwnd=0000000000000000 otherAtomErr=5
SERVICE_PROVIDER_NULL before=0 after=0 install=0
SERVICE_PROVIDER_SELF state=3 twin=3->3 install=0 gpa=00007ffbcc19b4c0->00007ffbcc19b4c0
SERVICE_PROVIDER_RESET state=0
SERVICE_PROVIDER_FIXTURE install=1 state=1 twin=3 raise=00007ffbcbb4c3b0->00007ffba2c62e80 gpa=00007ffbcc19b4c0->00007ffba2c61840 absentLog=1
SERVICE_PROVIDER_SELF_GPA install=0 state=3 gpa=00007ffba2c61840->00007ffba2c61840
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
TEST_EXIT=0
```

After the fresh-context review, the `FOREGROUND_RETRY` print was expanded to include the three negative results; the GREEN line above is from that revised test. The RED line above predates only this logging change; its assertions and failure were unchanged. The negative cases (`ForegroundStagingX`, `Worker Windo`, and a non-authorized atom) still pass; their results are now visible in the same `FOREGROUND_RETRY` line as `fgTypoErr=5`, `workerTypoErr=5`, and `otherAtomErr=5`.

#### 12.3 Full suite

Exact command:

```powershell
$out='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_foregroundstaging_20261124.txt'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools tests 2>&1 | Tee-Object -FilePath $out
'MAKE_ALL_TOOLS_TESTS_EXIT=' + $LASTEXITCODE | Tee-Object -FilePath $out -Append
$tests=@(
  @{exe='test_settingsync_policy.exe'; args=@('settingsyncpolicy.dll')},
  @{exe='test_delay_import_patch.exe'; args=@('explorer.exe')},
  @{exe='test_desktop_creation_check.exe'; args=@('explorer.exe')},
  @{exe='test_taskbar_com_proxy.exe'; args=@()},
  @{exe='test_apvisual_stub.exe'; args=@()},
  @{exe='test_dcomp_create_device.exe'; args=@()},
  @{exe='test_diagnostic_classes.exe'; args=@()},
  @{exe='test_raise_fail_fast_hook.exe'; args=@()},
  @{exe='test_createwindowinband_shim.exe'; args=@()}
)
$nonzero=0
foreach ($t in $tests) {
  & (Join-Path 'tools' $t.exe) @($t.args) 2>&1 | Tee-Object -FilePath $out -Append
  $code=$LASTEXITCODE
  if ($code -ne 0) { $nonzero++ }
  'TOOL=' + $t.exe + ' ARGS=' + ($t.args -join ' ') + ' EXIT=' + $code | Tee-Object -FilePath $out -Append
}
'NONZERO_TOOLS=' + $nonzero | Tee-Object -FilePath $out -Append
'OUTPUT_FILE=' + $out | Tee-Object -FilePath $out -Append
'OUTPUT_LINES=' + (Get-Content -LiteralPath $out).Count | Tee-Object -FilePath $out -Append
```

Exact observed summary lines:

```text
MAKE_ALL_TOOLS_TESTS_EXIT=0
RESULT policy0=1 policy1=1
SETTINGS_SYNC_TEST_EXIT=0
TOOL=test_settingsync_policy.exe ARGS=settingsyncpolicy.dll EXIT=0
DELAY_PATCH_EXIT=0
TOOL=test_delay_import_patch.exe ARGS=explorer.exe EXIT=0
DESKTOP_CHECK_EXIT=0
TOOL=test_desktop_creation_check.exe ARGS=explorer.exe EXIT=0
RESULT failures=0
TOOL=test_taskbar_com_proxy.exe ARGS= EXIT=0
PASS: 0 failure(s)
TOOL=test_apvisual_stub.exe ARGS= EXIT=0
DCOMP_SHIM_EXIT=0
TOOL=test_dcomp_create_device.exe ARGS= EXIT=0
RESULT failures=0
TOOL=test_diagnostic_classes.exe ARGS= EXIT=0
RAISE_FAIL_FAST_TEST_EXIT=0
TOOL=test_raise_fail_fast_hook.exe ARGS= EXIT=0
FOREGROUND_RETRY atom=49463 resolved=1 name=ForegroundStaging atomHwnd=0000000000000000 atomErr=1400 stringHwnd=00000000001f0b82 stringClass=1 fgTypoHwnd=0000000000000000 fgTypoErr=5 workerTypoHwnd=0000000000000000 workerTypoErr=5 otherAtomHwnd=0000000000000000 otherAtomErr=5
CREATE_WINDOW_IN_BAND_SHIM_TEST_EXIT=0
TOOL=test_createwindowinband_shim.exe ARGS= EXIT=0
NONZERO_TOOLS=0
OUTPUT_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_tests_foregroundstaging_20261124.txt
OUTPUT_LINES=109
```

The complete 109-line transcript is the named file; the lines above are the exact observed exit/status lines from it.

#### 12.4 Exact build/patch/payload chain

Exact command:

```powershell
$out='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_build_foregroundstaging_20261124.txt'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools 2>&1 | Tee-Object -FilePath $out
'MAKE_TOOLS_EXIT=' + $LASTEXITCODE | Tee-Object -FilePath $out -Append
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe 2>&1 | Tee-Object -FilePath $out -Append
'PE_PATCH_EXIT=' + $LASTEXITCODE | Tee-Object -FilePath $out -Append
& $make dist sandbox-payload 2>&1 | Tee-Object -FilePath $out -Append
'MAKE_DIST_SANDBOX_EXIT=' + $LASTEXITCODE | Tee-Object -FilePath $out -Append
$paths=@('wrp81.dll','sandbox\payload\wrp81.dll','explorer_wrp.exe',
  'sandbox\payload\explorer.exe','sandbox\run_wrp81_sandbox.ps1',
  'sandbox\payload\run_wrp81_sandbox.ps1')
foreach ($p in $paths) {
  $h=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
  'HASH ' + $p + '=' + $h | Tee-Object -FilePath $out -Append
}
'OUTPUT_FILE=' + $out | Tee-Object -FilePath $out -Append
'OUTPUT_LINES=' + (Get-Content -LiteralPath $out).Count | Tee-Object -FilePath $out -Append
```

Exact observed output:

```text
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x20BC0 callbacks_rva=0x2E000 callbacks_va=0x37A89E000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c if not exist sandbox\payload mkdir sandbox\payload
cmd /c del /Q sandbox\payload\*.* 2>NUL
cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
        1 file(s) copied.
cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
MAKE_DIST_SANDBOX_EXIT=0
HASH wrp81.dll=9656172A89CF513B09D1FD5B96F93218B001DB791E756B48B4299533FA32C8DB
HASH sandbox\payload\wrp81.dll=9656172A89CF513B09D1FD5B96F93218B001DB791E756B48B4299533FA32C8DB
HASH explorer_wrp.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH sandbox\payload\explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH sandbox\run_wrp81_sandbox.ps1=4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
HASH sandbox\payload\run_wrp81_sandbox.ps1=4FC880C7221971B3563B182A6739883AE2C0B1DAE95DBCF78BA0576710E7663F
OUTPUT_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_build_foregroundstaging_20261124.txt
OUTPUT_LINES=35
```

The DLL hash `A953705B...` from §11 is superseded by `9656172A...`. The patched explorer/payload hash is unchanged in this run. The reported TLS RVA changed from `0x20BA0` to `0x20BC0`; both values are recorded as observed rather than reconciled by inference.

#### 12.5 Disposable Windows Sandbox run

Prior Sandbox output was archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_foregroundstaging_20261124`; `sandbox_summary.txt`, `wrp81.log`, and `desktop_capture.bmp` were deleted before launch. No host `explorer.exe` launch occurred. Transcript: `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_foregroundstaging_20261124.txt`.

Exact command:

```powershell
$out='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_foregroundstaging_20261124.txt'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force }
$base='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox'
$sbDir=Join-Path $base 'output'
$archive='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_foregroundstaging_20261124'
if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Recurse -Force }
New-Item -ItemType Directory -Path $archive | Out-Null
Get-ChildItem -LiteralPath $sbDir -File -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $archive $_.Name) -Force }
$prior=@(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'WindowsSandbox*' })
foreach ($proc in $prior) { 'CLOSING_PID=' + $proc.Id | Tee-Object -FilePath $out; Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue }
Start-Sleep -Milliseconds 500
Remove-Item -LiteralPath (Join-Path $sbDir 'sandbox_summary.txt'),(Join-Path $sbDir 'wrp81.log'),(Join-Path $sbDir 'desktop_capture.bmp') -Force -ErrorAction SilentlyContinue
$wsb=Join-Path $base 'wrp81_sandbox.wsb'
$p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id | Tee-Object -FilePath $out -Append
$p.WaitForExit() | Out-Null
'SANDBOX_COMPLETE=' + $p.HasExited | Tee-Object -FilePath $out -Append
'SANDBOX_EXIT=' + $p.ExitCode | Tee-Object -FilePath $out -Append
$summary=Join-Path $sbDir 'sandbox_summary.txt'
Get-Content -LiteralPath $summary -ErrorAction SilentlyContinue | Where-Object { $_ -match '^(LAUNCH_PID|TARGET_COMMANDLINE|TARGET_PARENT_PID|OTHER_EXPLORER_PIDS|TARGET_EXITED|EXPLORER_PROCESS|EVENTLOG_COUNT|WER_FILE_COUNT|WIN_ENUM CLASS|WIN_ENUM TRAY_OWNED|CAPTURE_ERROR|LOG_COPY_BYTES|TARGET_STOPPED|RUN_COMPLETE|SHUTDOWN_EXIT)' } | Tee-Object -FilePath $out -Append
$logPath=Join-Path $sbDir 'wrp81.log'
$raw=Get-Content -LiteralPath $logPath -Raw -ErrorAction SilentlyContinue
$records=@($raw -split "(`r`n|\\r\\n)" | Where-Object { $_ })
'LOG_RECORDS=' + $records.Count | Tee-Object -FilePath $out -Append
'=== FOREGROUND RECORDS ===' | Tee-Object -FilePath $out -Append
$records | Where-Object { $_ -match 'ForegroundStaging' } | Tee-Object -FilePath $out -Append
'=== REMAINING CREATEWINDOWINBAND NULL ERR5 ===' | Tee-Object -FilePath $out -Append
$nullErr5=@($records | Where-Object { $_ -match 'guard CreateWindowInBand' -and $_ -match '-> 0000000000000000 err=5' })
$nullErr5 | Tee-Object -FilePath $out -Append
'LOG_RAISE_FAIL_FAST_COUNT=' + @($records | Where-Object { $_ -match 'raise-fail-fast code=' }).Count | Tee-Object -FilePath $out -Append
'LOG_80270233_COUNT=' + @($records | Where-Object { $_ -match '80270233' }).Count | Tee-Object -FilePath $out -Append
'LOG_80070005_COUNT=' + @($records | Where-Object { $_ -match '80070005' }).Count | Tee-Object -FilePath $out -Append
'LOG_GUARD_CREATE_WINDOW_IN_BAND_COUNT=' + @($records | Where-Object { $_ -match 'guard CreateWindowInBand' }).Count | Tee-Object -FilePath $out -Append
'LOG_NULL_ERR5_COUNT=' + $nullErr5.Count | Tee-Object -FilePath $out -Append
'LOG_FOREGROUND_GUARD_ERR5_COUNT=' + @($records | Where-Object { $_ -match 'guard CreateWindowInBand class=ForegroundStaging' -and $_ -match '-> 0000000000000000 err=5' }).Count | Tee-Object -FilePath $out -Append
'LOG_FOREGROUND_INVOKED_COUNT=' + @($records | Where-Object { $_ -match 'CreateWindowInBand fallback invoked class=ForegroundStaging' }).Count | Tee-Object -FilePath $out -Append
'LOG_FOREGROUND_RETRY_COUNT=' + @($records | Where-Object { $_ -match 'CreateWindowInBand fallback class=ForegroundStaging' }).Count | Tee-Object -FilePath $out -Append
'LOG_SERVICE_PROVIDER_NOTIFICATION_COUNT=' + @($records | Where-Object { $_ -match 'loader notification windows.immersiveshell.serviceprovider.dll' }).Count | Tee-Object -FilePath $out -Append
'LOG_SERVICE_PROVIDER_INSTALLED_COUNT=' + @($records | Where-Object { $_ -match 'serviceprovider hooks installed' }).Count | Tee-Object -FilePath $out -Append
'LOG_SERVICE_PROVIDER_ABSENT_COUNT=' + @($records | Where-Object { $_ -match 'serviceprovider CreateWindowInBand import absent' }).Count | Tee-Object -FilePath $out -Append
'LOG_WORKER_RETRY_COUNT=' + @($records | Where-Object { $_ -match 'CreateWindowInBand fallback class=Worker Window' }).Count | Tee-Object -FilePath $out -Append
'LOG_LINES=' + $records.Count | Tee-Object -FilePath $out -Append
$remaining=@(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like 'WindowsSandbox*' })
foreach ($proc in $remaining) { 'REMAINING_SANDBOX_PID=' + $proc.Id }
'SANDBOX_PROCESSES=' + $remaining.Count | Tee-Object -FilePath $out -Append
'OUTPUT_FILE=' + $out | Tee-Object -FilePath $out -Append
```

Exact observed launcher/summary/count output:

```text
SANDBOX_LAUNCH_PID=11416
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
LAUNCH_PID=4988
TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe" 
TARGET_PARENT_PID=4324
OTHER_EXPLORER_PIDS=
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=3324 parent=2388 cmd=explorer.exe
EVENTLOG_COUNT=5
WER_FILE_COUNT=2
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=FOUND
WIN_ENUM TRAY_OWNED_BY_TARGET=0
WIN_ENUM CLASS WorkerW=FOUND
CAPTURE_ERROR=0
LOG_COPY_BYTES=120662
TARGET_STOPPED=0_ALREADY_EXITED
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
LOG_RECORDS=1964
=== FOREGROUND RECORDS ===
[pid=4988 tid=748] wrp81: guard CreateWindowInBand class=ForegroundStaging name=(null) style=0x80000000 ex=0x08200088 band=16 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadcaa0000 lpParam=0000000002986be0 -> 0000000000000000 err=5
[pid=4988 tid=748] wrp81: CreateWindowInBand fallback invoked class=ForegroundStaging band=16
[pid=4988 tid=748] wrp81: CreateWindowInBand fallback class=ForegroundStaging style=0x80000000 ex=0x08200088 band=16 parent=0000000000000000 -> 0000000000020180 err=183
=== REMAINING CREATEWINDOWINBAND NULL ERR5 ===
[pid=4988 tid=4992] wrp81: guard CreateWindowInBand class=Worker Window name=(null) style=0x80000000 ex=0x00000008 band=14 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ff6b9ef0000 lpParam=000000000032f530 -> 0000000000000000 err=5
[pid=4988 tid=748] wrp81: guard CreateWindowInBand class=ApplicationManager_ImmersiveShellWindow name=(null) style=0x80000000 ex=0x08200000 band=12 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadcaa0000 lpParam=00000000058c1578 -> 0000000000000000 err=5
[pid=4988 tid=748] wrp81: guard CreateWindowInBand class=ForegroundStaging name=(null) style=0x80000000 ex=0x08200088 band=16 x=0 y=0 w=0 h=0 parent=0000000000000000 menu=0000000000000000 instance=00007ffadcaa0000 lpParam=0000000002986be0 -> 0000000000000000 err=5
LOG_RAISE_FAIL_FAST_COUNT=1
LOG_80270233_COUNT=1
LOG_80070005_COUNT=0
LOG_GUARD_CREATE_WINDOW_IN_BAND_COUNT=4
LOG_NULL_ERR5_COUNT=3
LOG_FOREGROUND_GUARD_ERR5_COUNT=1
LOG_FOREGROUND_INVOKED_COUNT=1
LOG_FOREGROUND_RETRY_COUNT=1
LOG_SERVICE_PROVIDER_NOTIFICATION_COUNT=1
LOG_SERVICE_PROVIDER_INSTALLED_COUNT=1
LOG_SERVICE_PROVIDER_ABSENT_COUNT=1
LOG_WORKER_RETRY_COUNT=1
LOG_LINES=1964
SANDBOX_PROCESSES=0
OUTPUT_FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_foregroundstaging_20261124.txt
```

All three `NULL err=5` calls were authorized and retried in this run. Exact observed retry lines from `sandbox\output\wrp81.log`:

```text
[pid=4988 tid=4992] wrp81: CreateWindowInBand fallback class=Worker Window style=0x80000000 ex=0x00000008 band=14 parent=0000000000000000 -> 0000000000020156 err=183
[pid=4988 tid=748] wrp81: CreateWindowInBand fallback class=ApplicationManager_ImmersiveShellWindow style=0x80000000 ex=0x08200000 band=12 parent=0000000000000000 -> 000000000002016c err=1400
[pid=4988 tid=748] wrp81: CreateWindowInBand fallback class=ForegroundStaging style=0x80000000 ex=0x08200088 band=16 parent=0000000000000000 -> 0000000000020180 err=183
```

Residual fail-fast exact records:

```text
[pid=4988 tid=5056] wrp81: raise-fail-fast diagnostic installed
[pid=4988 tid=748] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=0000000006adf5c0
[pid=4988 tid=748] wrp81: raise-fail-fast-context context=0000000000000000 flags=0x00000001
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[0]=00007ffae3f72fea wrp81.dll+0x2FEA
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[1]=00007ffaddfb6260 windows.immersiveshell.serviceprovider.dll+0x66260
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[2]=00007ffaddfb5e8b windows.immersiveshell.serviceprovider.dll+0x65E8B
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[3]=00007ffaddf59754 windows.immersiveshell.serviceprovider.dll+0x9754
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[4]=00007ffaddf58901 windows.immersiveshell.serviceprovider.dll+0x8901
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[5]=00007ffaddf75444 windows.immersiveshell.serviceprovider.dll+0x25444
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[6]=00007ffaddf74f30 windows.immersiveshell.serviceprovider.dll+0x24F30
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[7]=00007ffaf5087124 KERNEL32.DLL+0x17124
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[8]=00007ffaf621cc91 ntdll.dll+0x4CC91
```

The `hresult=0x80070005` observed in §11 is gone in this run, but the fail-fast itself is not: code remains `0x80270233` with `hresult=0x80070057` (E_INVALIDARG). The immediate preceding log records were `ntuser-destroy` for `WorkerW` and `WindowManagementEvents`, not another unauthorized `CreateWindowInBand` call; no causal claim is made beyond that ordering.

Exact observed Application Error, Winlogon, and WER lines from `sandbox\output\sandbox_summary.txt`:

```text
EVENTLOG time=2026-11-24T21:16:58.9663472+00:00 provider=Application Error id=1000 level=Error msg=Faulting application name: explorer.exe, version: 6.3.9600.17415, time stamp: 0x54503a3a Faulting module name: wrp81.dll, version: 0.0.0.0, time stamp: 0x00000000 Exception code: 0x80270233 Fault offset: 0x0000000000003190 Faulting process id: 0x137c Faulting application start time: 0x01dd7c5923276c87 Faulting application path: C:\wrp81_test\explorer.exe Faulting module path: C:\wrp81_test\wrp81.dll Report Id: e56b6f9f-d35b-4bb4-86db-8060ba8293c4 Faulting package full name: Faulting package-relative application ID: 
EVENTLOG time=2026-11-24T21:16:56.7475930+00:00 provider=Microsoft-Windows-Winlogon id=1002 level=Information msg=The shell stopped unexpectedly and explorer.exe was restarted.
EVENTLOG time=2026-11-24T21:16:59.9830824+00:00 provider=Microsoft-Windows-Winlogon id=1002 level=Information msg=The shell stopped unexpectedly and explorer.exe was restarted.
EVENTLOG time=2026-11-24T21:17:02.1727634+00:00 provider=Windows Error Reporting id=1001 level=Information msg=Fault bucket 1761210173903455171, type 4 Event Name: APPCRASH Response: Not available Cab Id: 0 Problem signature: P1: explorer.exe P2: 6.3.9600.17415 P3: 54503a3a P4: wrp81.dll P5: 0.0.0.0 P6: 00000000 P7: 80270233 P8: 0000000000003190 P9: P10: Attached files: \\?\C:\ProgramData\Microsoft\Windows\WER\Temp\WERB025.tmp.WERInternalMetadata.xml These files may be available here: \\?\C:\ProgramData\Microsoft\Windows\WER\ReportArchive\AppCrash_explorer.exe_47bd9fc08a9d611da4a9c8ef0cc93ed8f57b11_541e3791_cbbebb8e-4c85-4a0e-a8c4-9acb9527f9d3 Analysis symbol: Rechecking for solution: 0 Report Id: e56b6f9f-d35b-4bb4-86db-8060ba8293c4 Report Status: 268435456 Hashed bucket: 5180425a3cc8438938711352665
WER_FILE_COUNT=2
```

WER again attributes the fault to `wrp81.dll+0x3190`; the captured in-process stack has `windows.immersiveshell.serviceprovider.dll` frames. Both are reported as observed; no claim is made that WER attribution was rewritten.

#### 12.6 Verdict

Authorized change proven in TDD and Sandbox: exact `ForegroundStaging` now retries on `NULL + ERROR_ACCESS_DENIED` by both wide-string and resolved-atom paths. In the final Sandbox, all three `NULL err=5` calls were authorized and retried; the `ForegroundStaging` retry produced HWND `0x0000000000020180` with `err=183`.

Direct answer to the requested checks:

- `LOG_RAISE_FAIL_FAST_COUNT` did **not** drop to 0: it is `1`. `LOG_80270233_COUNT=1`, but `LOG_80070005_COUNT=0` because the residual fail-fast now carries `hresult=0x80070057`.
- `LAUNCH_PID=4988` did **not** survive: `TARGET_EXITED=1 EXIT_CODE=0x000005BB`. Winlogon restarted the stock shell (`EXPLORER_PROCESS pid=3324 parent=2388 cmd=explorer.exe`) and two Winlogon 1002 records were observed.

Sandbox acceptance remains **FAILED**. The next observed blocker is a different fail-fast invocation with `hresult=0x80070057`, preceded by window-destroy records and reached through `windows.immersiveshell.serviceprovider.dll` frames. No further gate broadening was attempted; `RaiseFailFastException` remains log-and-forward with no suppression, HRESULT rewrite, or context mutation.

**No native Windows 8.1 x64 OS was used; the Windows 8.1 `explorer.exe` binary was run only in disposable Sandbox and Windows 8.1 shell success remains unclaimed. No host `explorer.exe` launch. All Sandbox processes were closed (`SANDBOX_PROCESSES=0`).**

---

#### 12.7 Read-only REA trace of residual `0x80070057` fail-fast

This pass was investigation and documentation only. No source file, build output, Sandbox, or host process was changed or launched. The canonical Evidence bundle is `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json`; the live REA session was already closed before this append. Labels are explicit: **Observation** = directly returned by a tool or log, **Inference** = conclusion drawn from those observations, **Unknown** = not established by the available evidence.

Pre-append document line counts, exact command and output:

```text
(Get-Content 'docs\real-target-report.md').Count; (Get-Content 'docs\superpowers\plans\ledger-wrp81.md').Count
```

```text
7397
269
```

##### 12.7.1 Evidence bundle and module identity

Exact command:

```powershell
$b = Get-Content -Raw 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json' | ConvertFrom-Json; $b.PSObject.Properties.Name; 'BYTES=' + (Get-Item 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json').Length; 'RECORDS=' + @($b.records).Count; 'UNKNOWNS=' + @($b.unknowns).Count; $b.records | Group-Object operation | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Count)" }
```

Observed output:

```text
artifacts
captures
environments
evidence_format
providers
records
scenarios
unknowns
BYTES=1039865
RECORDS=154
UNKNOWNS=0
address_name 13
binary_overview 2
inspect_analysis_view 47
inspect_native_data_type 1
inspect_native_instruction 4
inspect_pe_imports 3
procedure_assembly 9
procedure_callers 9
procedure_pseudo_code 9
read_binary_inventory_summary 2
read_bytes 8
resolve_containing_procedure 38
search_bytes 2
search_procedures 1
xrefs 6
```

**Observation:** The canonical bundle contains 154 records and zero recorded Unknown revisions. It contains the assembly, pseudocode, caller, xref, byte, import, and resolve records cited below.

Exact module identity command:

```powershell
Get-Item 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll','C:\Windows\System32\twinui.pcshell.dll' | ForEach-Object { $v = $_.VersionInfo; 'PATH=' + $_.FullName; 'BYTES=' + $_.Length; 'SHA256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash; 'FILE_VERSION=' + $v.FileVersion; 'PRODUCT_VERSION=' + $v.ProductVersion }
```

Observed output:

```text
PATH=C:\Windows\System32\windows.immersiveshell.serviceprovider.dll
BYTES=739328
SHA256=98FFCFE39F5A80FA50529BA342BCBDF553CED4E871B068B98362EDEA586388D3
FILE_VERSION=10.0.19041.6159 (WinBuild.160101.0800)
PRODUCT_VERSION=10.0.19041.6159
PATH=C:\Windows\System32\twinui.pcshell.dll
BYTES=6997504
SHA256=5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142
FILE_VERSION=10.0.19041.7181 (WinBuild.160101.0800)
PRODUCT_VERSION=10.0.19041.7181
```

**Observation:** The faulting-stack module is `windows.immersiveshell.serviceprovider.dll` version `10.0.19041.6159`; the IID-bearing module inspected separately is `twinui.pcshell.dll` version `10.0.19041.7181`. Their versions differ; no same-build pairing is claimed.

##### 12.7.2 Fail-fast stack and immediate call site

Exact log command:

```powershell
Select-String -LiteralPath 'sandbox\output\wrp81.log' -Pattern 'raise-fail-fast code=','raise-fail-fast-stack\[' | Where-Object { $_.Line -match 'pid=4988' } | Select-Object -Last 10 | ForEach-Object { $_.Line }
```

Observed output:

```text
[pid=4988 tid=748] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=0000000006adf5c0
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[0]=00007ffae3f72fea wrp81.dll+0x2FEA
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[1]=00007ffaddfb6260 windows.immersiveshell.serviceprovider.dll+0x66260
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[2]=00007ffaddfb5e8b windows.immersiveshell.serviceprovider.dll+0x65E8B
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[3]=00007ffaddf59754 windows.immersiveshell.serviceprovider.dll+0x9754
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[4]=00007ffaddf58901 windows.immersiveshell.serviceprovider.dll+0x8901
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[5]=00007ffaddf75444 windows.immersiveshell.serviceprovider.dll+0x25444
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[6]=00007ffaddf74f30 windows.immersiveshell.serviceprovider.dll+0x24F30
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[7]=00007ffaf5087124 KERNEL32.DLL+0x17124
[pid=4988 tid=748] wrp81: raise-fail-fast-stack[8]=00007ffaf621cc91 ntdll.dll+0x4CC91
```

Exact assembly/import command:

```powershell
$b = Get-Content -Raw 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json' | ConvertFrom-Json; foreach ($id in @('ev_1fec2ecd85b221f3272b9be5490267aa5fe07101a4009bf1fdc02cab8445c1c1','ev_e7fbbe199ce6d86dbffac0c22fceebb92e7e36766726bb2fa7056659b9574477')) { $r = $b.records | Where-Object evidence_id -eq $id | Select-Object -First 1; "EVIDENCE=$id OP=$($r.operation) PARAMS=$($r.parameters | ConvertTo-Json -Compress)"; ([string]$r.normalized_result) -split "`r?`n" | Select-String -Pattern '0x180066253:|0x180066255:|0x180066259:|0x180066260:|0x180009674:|0x180009681:|0x180009687:|0x180009694:|0x180009697:|0x18000969b:|0x1800096a1:|0x1800096a3:|0x18000971c:|0x18000971e:|0x180009720:|0x180009726:|0x180009728:|0x18000972e:|0x18000974f:|0x180009754:' | ForEach-Object { $_.Line } }
```

Observed output:

```text
EVIDENCE=ev_1fec2ecd85b221f3272b9be5490267aa5fe07101a4009bf1fdc02cab8445c1c1 OP=procedure_assembly PARAMS={"procedure":"0x1800661a8"}
0x180066253: XOR EDX, EDX
0x180066255: LEA RCX, [RBP + -0x59]
0x180066259: CALL qword ptr [0x18008e940]
0x180066260: NOP dword ptr [RAX + RAX*0x1]
EVIDENCE=ev_e7fbbe199ce6d86dbffac0c22fceebb92e7e36766726bb2fa7056659b9574477 OP=procedure_assembly PARAMS={"procedure":"0x180008b30"}
0x180009674: LEA RDX, [0x180091358]
0x180009681: CALL qword ptr [0x18008f148]
0x180009687: TEST EAX, EAX
0x180009694: MOV RAX, qword ptr [RCX]
0x180009697: MOV RAX, qword ptr [RAX + 0x28]
0x18000969b: CALL qword ptr [0x18008f148]
0x1800096a1: MOV ESI, EAX
0x1800096a3: MOV dword ptr [RSP + 0x30], EAX
0x18000971c: TEST ESI, ESI
0x18000971e: JNS 0x180009758
0x180009720: CMP ESI, 0x8007000e
0x180009726: JZ 0x180009758
0x180009728: CMP ESI, 0x8027ffff
0x18000972e: JZ 0x180009758
0x18000974f: CALL 0x180065dc8
0x180009754: MOV ESI, dword ptr [RSP + 0x30]
```

Exact IAT identity command:

```powershell
$b = Get-Content -Raw 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json' | ConvertFrom-Json; foreach ($r in $b.records) { if ($r.operation -eq 'inspect_pe_imports') { foreach ($d in $r.normalized_result.imports) { foreach ($f in $d.functions) { $h = '{0:X}' -f [int]$f.iat_rva; if ($h -in @('8E888','8E940','8F148')) { "EVIDENCE=$($r.evidence_id) IAT_RVA=0x$h NAME=$($f.name) DLL=$($d.name)" } } } } }
```

Observed output:

```text
EVIDENCE=ev_1cfe5d8bd7995438b56ac21b6b73e70e86a24ce3ad6dd9de1935981cd26591c6 IAT_RVA=0x8E888 NAME=CoCreateInstance DLL=api-ms-win-core-com-l1-1-0.dll
EVIDENCE=ev_1cfe5d8bd7995438b56ac21b6b73e70e86a24ce3ad6dd9de1935981cd26591c6 IAT_RVA=0x8E940 NAME=RaiseFailFastException DLL=api-ms-win-core-errorhandling-l1-1-2.dll
EVIDENCE=ev_78e2654cc0d50304dab62f0c41aff4221c813852864c192b78b75a3790d5f81b IAT_RVA=0x8E888 NAME=CoCreateInstance DLL=api-ms-win-core-com-l1-1-0.dll
EVIDENCE=ev_78e2654cc0d50304dab62f0c41aff4221c813852864c192b78b75a3790d5f81b IAT_RVA=0x8E940 NAME=RaiseFailFastException DLL=api-ms-win-core-errorhandling-l1-1-2.dll
EVIDENCE=ev_d95577513d3096c6e3ec1c2ef685806a923ca2f06c6f62e1726530db7c78d67f IAT_RVA=0x8E888 NAME=CoCreateInstance DLL=api-ms-win-core-com-l1-1-0.dll
EVIDENCE=ev_d95577513d3096c6e3ec1c2ef685806a923ca2f06c6f62e1726530db7c78d67f IAT_RVA=0x8E940 NAME=RaiseFailFastException DLL=api-ms-win-core-errorhandling-l1-1-2.dll
```

**Observation:** The stack return address after `wrp81.dll+0x2FEA` is `windows.immersiveshell.serviceprovider.dll+0x66260`. Static resolution puts that return address at `0x180066260`, immediately after `CALL qword ptr [0x18008e940]`, and `0x18008e940` is the PE import slot for `RaiseFailFastException` (Evidence `ev_1fec2ecd85b221f3272b9be5490267aa5fe07101a4009bf1fdc02cab8445c1c1`, `ev_78e2654cc0d50304dab62f0c41aff4221c813852864c192b78b75a3790d5f81b`, `ev_1cfe5d8bd7995438b56ac21b6b73e70e86a24ce3ad6dd9de1935981cd26591c6`).

**Inference:** The fail-fast caller of interest is `windows.immersiveshell.serviceprovider.dll+0x66260`, i.e. `FUN_1800661A8`, not `twinui.pcshell.dll`. The call uses `EDX=0` and a stack `EXCEPTION_RECORD*` in `RCX`, matching the observed hook record. The caller passes no explicit arguments to `RaiseFailFastException`; the record fields are already populated upstream.

**Unknown:** The internal origin of `hresult=0x80070057` was not observed at runtime. Static data flow pins it to the indirect call described in §12.7.3, but no execution trace of that call was collected in this pass.

##### 12.7.3 Static call chain to the HRESULT source

Exact resolve/caller command:

```powershell
$b = Get-Content -Raw 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json' | ConvertFrom-Json; foreach ($id in @('ev_300583caa7b4d4940ab01c7736ec12c2bfc90041e30133e3de1cc155d5198d8e','ev_86d965bd589996e7c4c2899d316eb32c02f8d45d18eed3ebc0de9b330e57a305')) { $r = $b.records | Where-Object evidence_id -eq $id | Select-Object -First 1; "EVIDENCE=$id OP=$($r.operation) PARAMS=$($r.parameters | ConvertTo-Json -Compress)"; $r.normalized_result | ConvertTo-Json -Depth 6 -Compress }; foreach ($id in @('ev_bb642926e2d31de659039d3f2a7cd4c09dd111124d865ffbca4b7426dfe91be6','ev_e2386ca215807c29d99857542006e511453004a2e14f3e1addb7c3613d8a95a9','ev_be2c0d4164dd9f792ba1a39a9b51f2408019f6401f516e71b61942a0aabd2b67','ev_afa642b7763f86dcf7545d7d4eaa28cd90d3781b390be4bad5ba139737ee4d83','ev_5027548b367b40a1bb4913b9778af91cff5bef1b1bc490f9165b783c8081fe5e','ev_39ca72d63302204ce54718317f1b14caf831bde6408d482c5d8d791c322a051a')) { $r = $b.records | Where-Object evidence_id -eq $id | Select-Object -First 1; $n = @($r.normalized_result); "EVIDENCE=$id OP=$($r.operation) PARAMS=$($r.parameters | ConvertTo-Json -Compress) COUNT=$(@($n).Count)"; foreach ($c in $n) { "CALLER=" + ($c | ConvertTo-Json -Compress) } }
```

Observed output (wrapped for readability; values are unchanged):

```text
EVIDENCE=ev_300583caa7b4d4940ab01c7736ec12c2bfc90041e30133e3de1cc155d5198d8e OP=resolve_containing_procedure PARAMS={"address":"0x180066260","document":"target-98ffcfe39f5a.dll"}
{"found":true,"procedure":{"address":"0x1800661a8","body":{"available":true,"contains_entry":true,"non_contiguous":false,"provenance":"ghidra-function-body-address-set","ranges":[{"end":"0x180066289","start":"0x1800661a8"}],"span_bytes":226,"total_bytes":226},"classification":{"external":false,"provenance":"ghidra-function-manager","thunk":false,"thunk_target":null},"name":"FUN_1800661a8","symbol":{"dynamic":false,"external":false,"primary":true,"source":"default","type":"function"}},"query_address":"0x180066260"}
EVIDENCE=ev_86d965bd589996e7c4c2899d316eb32c02f8d45d18eed3ebc0de9b330e57a305 OP=resolve_containing_procedure PARAMS={"address":"0x180065e8b"}
{"found":true,"procedure":{"address":"0x180065dc8","body":{"available":true,"contains_entry":true,"non_contiguous":false,"provenance":"ghidra-function-body-address-set","ranges":[{"end":"0x180065eab","start":"0x180065dc8"}],"span_bytes":228,"total_bytes":228},"classification":{"external":false,"provenance":"ghidra-function-manager","thunk":false,"thunk_target":null},"name":"FUN_180065dc8","symbol":{"dynamic":false,"external":false,"primary":true,"source":"default","type":"function"}},"query_address":"0x180065e8b"}
EVIDENCE=ev_bb642926e2d31de659039d3f2a7cd4c09dd111124d865ffbca4b7426dfe91be6 OP=procedure_callers PARAMS={"procedure":"0x1800661a8"} COUNT=1
CALLER="0x180065dc8"
EVIDENCE=ev_e2386ca215807c29d99857542006e511453004a2e14f3e1addb7c3613d8a95a9 OP=procedure_callers PARAMS={"procedure":"0x180065dc8"} COUNT=1
CALLER="0x180008b30"
EVIDENCE=ev_be2c0d4164dd9f792ba1a39a9b51f2408019f6401f516e71b61942a0aabd2b67 OP=procedure_callers PARAMS={"procedure":"0x180008b30"} COUNT=1
CALLER="0x1800086ec"
EVIDENCE=ev_afa642b7763f86dcf7545d7d4eaa28cd90d3781b390be4bad5ba139737ee4d83 OP=procedure_callers PARAMS={"procedure":"0x1800086ec"} COUNT=1
CALLER="0x1800253a8"
EVIDENCE=ev_5027548b367b40a1bb4913b9778af91cff5bef1b1bc490f9165b783c8081fe5e OP=procedure_callers PARAMS={"procedure":"0x1800253a8"} COUNT=1
CALLER="0x180024f00"
EVIDENCE=ev_39ca72d63302204ce54718317f1b14caf831bde6408d482c5d8d791c322a051a OP=procedure_callers PARAMS={"procedure":"0x180024f00"} COUNT=0
```

Exact guard-dispatch pseudo-code command:

```powershell
$b = Get-Content -Raw 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json' | ConvertFrom-Json; foreach ($id in @('ev_3b7821eb2b776b0e0640464046499118bd9aaf798209373797a66f121ceedc65','ev_3cb7a27460000af3e66f297c99ec6d311720274a4f643a85662de010521e34ef','ev_8159ae211bcac794deb4981c21852a8ee28c1e3aa2ab948622c7cba86adcfcae')) { $r = $b.records | Where-Object evidence_id -eq $id | Select-Object -First 1; "EVIDENCE=$id OP=$($r.operation) PARAMS=$($r.parameters | ConvertTo-Json -Compress)"; (([string]$r.normalized_result) -split "`r?`n" | Select-String -Pattern 'guard_dispatch_icall' | Select-Object -First 1).Line }
```

Observed output:

```text
EVIDENCE=ev_3b7821eb2b776b0e0640464046499118bd9aaf798209373797a66f121ceedc65 OP=procedure_pseudo_code PARAMS={"procedure":"0x180008b30"}
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */
EVIDENCE=ev_3cb7a27460000af3e66f297c99ec6d311720274a4f643a85662de010521e34ef OP=procedure_pseudo_code PARAMS={"procedure":"0x180024f00"}
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */
EVIDENCE=ev_8159ae211bcac794deb4981c21852a8ee28c1e3aa2ab948622c7cba86adcfcae OP=procedure_pseudo_code PARAMS={"procedure":"0x1800086ec"}
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */
```

**Observation:** `0x180065e8b` (stack frame 2) resolves to `FUN_180065dc8`; its sole static caller is `0x180008b30`. `0x180008b30` is called by `0x1800086ec`, which is called by `0x1800253a8`, which is called by `0x180024f00`; `0x180024f00` has no further static caller in this bundle. Ghidra pseudocode warns that `_guard_dispatch_icall` was replaced with `guard_dispatch_icall`, so the `CALL qword ptr [0x18008f148]` sites are indirect dispatch through `RAX`.

**Inference:** The `E_INVALIDARG` value observed in the fail-fast record is the `ESI` result of the indirect call at `0x18000969b`: after QI for `0x180091358`, the code loads `vtable+0x28` into `RAX`, calls through guard dispatch, stores `EAX` into `ESI` and `RSP+0x30`, tests `ESI`, and routes failures other than `0x8007000E`/`0x8027FFFF` to `FUN_180065dc8`, which calls `FUN_1800661A8`. That is the path that reaches the observed `RaiseFailFastException`. The fact that `vtable+0x28` is method 5 is corroborated by the PDB symbol dump below.

**Unknown:** The runtime target loaded into `RAX` for `0x18008f148` was not observed. The implementation behind that vtable slot was not decompiled, so the internal reason it returned `0x80070057` remains unknown.

##### 12.7.4 COM interface, GUID, and vtable-provider evidence

Exact GUID/byte/search command:

```powershell
$b = Get-Content -Raw 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json' | ConvertFrom-Json; foreach ($id in @('ev_c0435eac3a54dbb0e81efaab2bb7cd9564570ef3486ffd5eeb71518f42f30ddd','ev_d02cc553f947e7fd03060d84b3f8b46883d53003cb8aa0cafc4d189aa13d1664','ev_b8e765065287a08e8c27ca35acba8dc0c8e274047b5b4be41f17dee1fff5d683','ev_79da2e678efbc4895e7752775c708a8cde1edf8a726b3b7d50e36c85aef96673')) { $r = $b.records | Where-Object evidence_id -eq $id | Select-Object -First 1; "EVIDENCE=$id ADDRESS=$($r.normalized_result.address) BYTES=$($r.normalized_result.bytes_hex)" }; foreach ($id in @('ev_839213453a4f697d19c9546077d5a80dd0837ab7a6f4075d6a983b9b76ca1d0e','ev_839b40af37d91f0af01832f28bc4ed3b1092d7232358d0f092b5aeb7ba033b74','ev_59db548784d9a713970b9105d1454b294d5c26ffc5fd8bec18922914e586c04c')) { $r = $b.records | Where-Object evidence_id -eq $id | Select-Object -First 1; $n = $r.normalized_result; "EVIDENCE=$id PARAMS=$($r.parameters | ConvertTo-Json -Compress) MATCHES=$(@($n.matches).Count) NEXT=$($n.next_cursor) SCANNED=$($n.searched.bytes) REFS=$(@($n).Count) FIRST=$((@($n.matches) | Select-Object -First 2 | ForEach-Object { $_.address }) -join ',')" }
```

Observed output:

```text
EVIDENCE=ev_c0435eac3a54dbb0e81efaab2bb7cd9564570ef3486ffd5eeb71518f42f30ddd ADDRESS=0x180091358 BYTES=69d47ae645a4714382a57a5cefa85fc4
EVIDENCE=ev_d02cc553f947e7fd03060d84b3f8b46883d53003cb8aa0cafc4d189aa13d1664 ADDRESS=0x1800913c8 BYTES=333af0c2f521fa47b4bb156362a2f239
EVIDENCE=ev_b8e765065287a08e8c27ca35acba8dc0c8e274047b5b4be41f17dee1fff5d683 ADDRESS=0x180091468 BYTES=c140516d3674ce11803400aa006009fa
EVIDENCE=ev_79da2e678efbc4895e7752775c708a8cde1edf8a726b3b7d50e36c85aef96673 ADDRESS=0x1805bfdf8 BYTES=69d47ae645a4714382a57a5cefa85fc4
EVIDENCE=ev_839213453a4f697d19c9546077d5a80dd0837ab7a6f4075d6a983b9b76ca1d0e PARAMS={"limit":50,"pattern":"69d47ae645a4714382a57a5cefa85fc4"} MATCHES=2 NEXT= SCANNED=7031888 REFS=1 FIRST=0x180555fa8,0x1805bfdf8
EVIDENCE=ev_839b40af37d91f0af01832f28bc4ed3b1092d7232358d0f092b5aeb7ba033b74 PARAMS={"address":"0x180555fa8"} MATCHES=1 NEXT= SCANNED= REFS=27 FIRST=
EVIDENCE=ev_59db548784d9a713970b9105d1454b294d5c26ffc5fd8bec18922914e586c04c PARAMS={"address":"0x1805bfdf8"} MATCHES=1 NEXT= SCANNED= REFS=6 FIRST=
```

Clean xref counts, exact command:

```powershell
$b = Get-Content -Raw 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json' | ConvertFrom-Json; foreach ($id in @('ev_839b40af37d91f0af01832f28bc4ed3b1092d7232358d0f092b5aeb7ba033b74','ev_59db548784d9a713970b9105d1454b294d5c26ffc5fd8bec18922914e586c04c')) { $r = $b.records | Where-Object evidence_id -eq $id | Select-Object -First 1; $n = @($r.normalized_result); "EVIDENCE=$id PARAMS=$($r.parameters | ConvertTo-Json -Compress) REFS=$(@($n).Count) FIRST=$((@($n) | Select-Object -First 4) -join ',')" }
```

Observed output:

```text
EVIDENCE=ev_839b40af37d91f0af01832f28bc4ed3b1092d7232358d0f092b5aeb7ba033b74 PARAMS={"address":"0x180555fa8"} REFS=27 FIRST=0x180040888,0x180040c14,0x1800429b2,0x180043e94
EVIDENCE=ev_59db548784d9a713970b9105d1454b294d5c26ffc5fd8bec18922914e586c04c PARAMS={"address":"0x1805bfdf8"} REFS=6 FIRST=0x1800e69da,0x18010250a,0x180119ffe,0x180134132
```

Exact COM setup assembly command:

```powershell
$b = Get-Content -Raw 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json' | ConvertFrom-Json; $r = $b.records | Where-Object evidence_id -eq 'ev_8c45583135593e2d661ffeacae29dd96449576f401206566fa75f24ea0ec9fdd' | Select-Object -First 1; "EVIDENCE=$($r.evidence_id) OP=$($r.operation) PARAMS=$($r.parameters | ConvertTo-Json -Compress)"; ([string]$r.normalized_result) -split "`r?`n" | Select-String -Pattern '0x180008830:|0x18000883d:|0x180008844:|0x180008875:|0x180008882:|0x1800088fc:' | ForEach-Object { $_.Line }; $r = $b.records | Where-Object evidence_id -eq 'ev_168874cabf710733ac57cfcaa1290b9813364e0a9782be11a697279def2a425b' | Select-Object -First 1; "EVIDENCE=$($r.evidence_id) ADDRESS=$($r.normalized_result.address) BYTES=$($r.normalized_result.bytes_hex)"
```

Observed output:

```text
EVIDENCE=ev_8c45583135593e2d661ffeacae29dd96449576f401206566fa75f24ea0ec9fdd OP=procedure_assembly PARAMS={"procedure":"0x1800086ec"}
0x180008830: LEA R9, [0x180091448]
0x18000883d: LEA RCX, [0x1800913c8]
0x180008844: CALL qword ptr [0x18008e888]
0x180008875: LEA RDX, [0x180091468]
0x180008882: CALL qword ptr [0x18008f148]
0x1800088fc: CALL 0x180008b30
EVIDENCE=ev_168874cabf710733ac57cfcaa1290b9813364e0a9782be11a697279def2a425b ADDRESS=0x180091448 BYTES=208b72cb86f7ce1192ad00aa00a74cd0
```

Exact PDB/vftable and current-source command:

```powershell
Select-String -LiteralPath 'C:\Users\Ryzen\.local\share\opencode\tool-output\tool_20f864af6001zAkHTuAmE2nkhR' -Pattern 'CImmersiveShellComponent::PerformDelayedInitialization' | ForEach-Object { $_.Line }; Select-String -LiteralPath 'C:\Users\Ryzen\.local\share\opencode\tool-output\tool_20f85a81f001Qy4wS64uUGgZRh' -Pattern '"IImmersiveShellComponent"' | ForEach-Object { $_.Line }; Select-String -LiteralPath 'src\dllmain.cpp' -Pattern 'real\(exceptionRecord, contextRecord, dwFlags\);','Wrp81IsAuthorizedFallbackClass','L"ApplicationManager_ImmersiveShellWindow"','L"Worker Window"','L"ForegroundStaging"' | ForEach-Object { "$($_.Filename):$($_.LineNumber): $($_.Line.Trim())" }
```

Observed output:

```text
              Method  5: public: virtual long __cdecl CImmersiveShellComponent::PerformDelayedInitialization(void) (?PerformDelayedInitialization@CImmersiveShellComponent@@UEAAJXZ)
"IImmersiveShellComponent","e67ad469-a445-4371-82a5-7a5cefa85fc4"
dllmain.cpp:402: real(exceptionRecord, contextRecord, dwFlags);
dllmain.cpp:749: // passes L"ApplicationManager_ImmersiveShellWindow", ex-style 0x8200000,
dllmain.cpp:756: static bool Wrp81IsAuthorizedFallbackClass(const wchar_t* className) noexcept {
dllmain.cpp:762: L"ApplicationManager_ImmersiveShellWindow") == 0 ||
dllmain.cpp:763: std::wcscmp(className, L"Worker Window") == 0 ||
dllmain.cpp:764: std::wcscmp(className, L"ForegroundStaging") == 0;
dllmain.cpp:772: L"ApplicationManager_ImmersiveShellWindow") == 0 ||
dllmain.cpp:773: std::wcscmp(resolved, L"Worker Window") == 0 ||
dllmain.cpp:774: std::wcscmp(resolved, L"ForegroundStaging") == 0;
dllmain.cpp:821: !Wrp81IsAuthorizedFallbackClass(className)) {
```

**Observation:** Byte patterns decode to `IImmersiveShellComponent {E67AD469-A445-4371-82A5-7A5CEFA85FC4}` at `0x180091358`, CLSID `{C2F03A33-21F5-47FA-B4BB-156362A2F239}` at `0x1800913C8`, `IProfferService {CB728B20-F786-11CE-92AD-00AA00A74CD0}` at `0x180091448`, and `IServiceProvider {6D5140C1-7436-11CE-8034-00AA006009FA}` at `0x180091468`. `FUN_1800086EC` passes `0x180091448` as the IID to `CoCreateInstance` with CLSID `0x1800913C8`, then QI for `0x180091468`, then QI for `0x180091358`, then calls `FUN_180008B30`. The PDB dump identifies `CImmersiveShellComponent::PerformDelayedInitialization` as method 5, matching vtable offset `+0x28` on x64. The IID byte pattern occurs twice in `twinui.pcshell.dll` (`.rdata` `0x180555FA8` and `0x1805BFDF8`) with 27 and 6 code references respectively.

**Inference:** `twinui.pcshell.dll` is the likely vtable/IID provider for the `IImmersiveShellComponent` object used by `windows.immersiveshell.serviceprovider.dll`. This inference rests on the IID hits, xrefs, and PDB method name, not on an observed runtime object or an observed implementation of `PerformDelayedInitialization`.

**Unknown:** The implementation body of `CImmersiveShellComponent::PerformDelayedInitialization` in `twinui.pcshell.dll` was not successfully decompiled. It is not established whether the `0x80070057` originates inside that method, in argument/site state passed to it, or in another callee.

##### 12.7.5 Blocked avenues and source-state checks

**Observation (prior pass, not repeated):** Live Ghidra analysis of `twinui.pcshell.dll` failed with `java.lang.OutOfMemoryError: Java heap space`, followed by `ProviderAdapterError: Provider ghidra adapter failed during search_procedures`, `exit_code:1`, and `retry_action:"restart_provider"`. `binary_session({})` then showed `provider_operation_health.state:"exited"`. `inspect_analysis_settings({})` exposed no editable Ghidra heap setting; observed `ghidra.startup_timeout_ms=330000`, `ghidra.decompile_max_payload_mib=null`, `ghidra.decompile_timeout_seconds=null`, and a node parent heap ceiling of `4395630592`. The unchanged failing `list_names`/`search_procedures` calls were not repeated.

**Observation (prior pass):** `webfetch` of the PDB symbol URL `https://lise.pnfsoftware.com/winpdb/CCB1FA76B5073E5845642C08F6CE9BF0D9B6865B11BD410FF56DCEA4D58C9FEA-twinui.html` returned `Response too large (exceeds 5242880 byte limit)`. A bounded web result contained only `_GUID_e67ad469_a445_4371_82a5_7a5cefa85fc4`; it did not supply the method implementation.

**Observation (current source recheck):** `Hooked_RaiseFailFastException` still logs the record/context/stack and then forwards with `real(exceptionRecord, contextRecord, dwFlags);`. `Wrp81IsAuthorizedFallbackClass` still authorizes only the exact wide strings or resolved atoms `ApplicationManager_ImmersiveShellWindow`, `Worker Window`, and `ForegroundStaging`. No suppression, HRESULT rewrite, context mutation, or broader class gate is present in the current source.

**Observation (REA lifecycle):** `binary_session({})` after cleanup showed `open=false`, `investigation.evidence_records=0`, and `cleanup_pending=false`. Evidence used here survives in the exported bundle file, not in live REA memory.

##### 12.7.6 Minimal SDK-only fix options (not applied)

These are candidates for a future TDD cycle only. No implementation was made in this pass because the internal origin of `E_INVALIDARG` is still **Unknown**; applying a behavioral fix now would be a symptom fix.

1. **Narrow diagnostic first (recommended next experiment).** Add log-only instrumentation around the exact `{C2F03A33-21F5-47FA-B4BB-156362A2F239}` / `{E67AD469-A445-4371-82A5-7A5CEFA85FC4}` acquisition path: record `CoCreateInstance`/QI HRESULTs, interface pointer, vtable pointer, and the `vtable+0x28` slot value before the indirect call. Use only SDK Win32 APIs (for example `VirtualQuery`) for readability checks. Do not modify HRESULTs, records, contexts, or COM state. Expected result: identify whether the invalid argument is already present in the object/vtable supplied to serviceprovider.

2. **Conditional COM/QI/site correction only if proved.** If option 1 shows that a pointer or vtable supplied by `wrp81.dll` interception is malformed, make the smallest correction in that exact path: preserve the returned interface pointer and vtable unchanged, correct AddRef/Release and site propagation, and intercept only the exact CLSID/IID pair already under test. Do not synthesize interfaces, do not proxy unrelated IIDs, and do not alter the narrow fallback gate.

3. **No production change if the fault is external.** If option 1 shows a valid object/vtable entering `FUN_180008B30` and the failure arises solely inside serviceprovider/twinui code, leave production behavior unchanged and document the residual failure as external to the shim. Keep the existing fail-fast hook log-and-forward.

Explicitly rejected: suppressing `RaiseFailFastException`, rewriting `0x80070057`, mutating the exception record or context, changing the three-class authorization gate, or broadening the `ForegroundStaging` fallback. Those would hide the symptom or change behavior without a demonstrated root cause.

##### 12.7.7 Section verdict

**Observation:** The residual fail-fast carries `hresult=0x80070057`; the first non-`wrp81.dll` stack caller is `windows.immersiveshell.serviceprovider.dll+0x66260`; the call site is `FUN_1800661A8+0xB8`; static data flow pins the HRESULT to an indirect vtable-slot call in `FUN_180008B30`; and `IImmersiveShellComponent::PerformDelayedInitialization` is method 5 (`+0x28`).

**Inference:** The most likely next diagnostic target is the exact `IImmersiveShellComponent` interface/vtable state at that call, not `CreateWindowInBand` class authorization. The three `NULL err=5` fixes removed the earlier `0x80070005` path but did not remove this independent fail-fast.

**Unknown:** Internal origin of `0x80070057`, runtime target of guard dispatch `0x18008F148`, and the implementation body of `PerformDelayedInitialization` remain unresolved. Windows 8.1 shell success is still unclaimed; no native Windows 8.1 x64 OS, host `explorer.exe`, new Sandbox, build, or source change was used in this pass.

#### 12.8 Read-only continuation: exact E67 slot, twinui provider paths, and residual Unknowns (2026-11-25)

This section extends §12.7. No production source, build, Sandbox, host `explorer.exe`, commit, or Windows 8.1 shell-success claim is involved. All addresses below are from the on-disk binaries and retained Evidence; the REA target remained closed. Where raw bytes are used for `twinui.pcshell.dll`, the section-specific mapping is `.text`/`.rdata` VA − `0x180000C00` = file offset (the earlier global serviceprovider `.rdata` mapping is not reused here).

##### 12.8.1 Baseline, retained Evidence, and REA lifecycle

Exact baseline command:

```powershell
(Get-Content 'docs\real-target-report.md').Count; (Get-Content 'docs\superpowers\plans\ledger-wrp81.md').Count
```

Observed output:

```text
7719
270
```

Exact bundle check command:

```powershell
$b='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json'; $j=Get-Content -Raw $b | ConvertFrom-Json; 'BYTES=' + (Get-Item $b).Length; 'RECORDS=' + @($j.records).Count; 'UNKNOWNS=' + @($j.unknowns).Count; $m='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_rea_bundle.json'; $k=Get-Content -Raw $m | ConvertFrom-Json; 'MISLEADING_BYTES=' + (Get-Item $m).Length; 'MISLEADING_RECORDS=' + @($k.records).Count; $hits=Select-String -LiteralPath $m -Pattern 'PerformDelayedInitialization','E67AD469','80070057'; 'MISLEADING_HITS=' + @($hits).Count
```

Observed output:

```text
BYTES=1039865
RECORDS=154
UNKNOWNS=0
MISLEADING_BYTES=883164
MISLEADING_RECORDS=140
MISLEADING_HITS=0
```

REA imports made in the prior pass (tool calls, not shell commands):

```text
import_evidence_bundle(path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_evidence_10af_20261124.json") -> {"imported":161,"unknowns_added":0,"total":161}
import_evidence_bundle(path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_immersiveshell_rea_bundle_latest.json") -> {"imported":152,"unknowns_added":0,"total":313}
PE-import Evidence retained -> total 314
```

Exact final state command:

```text
tools.rea.binary_session({detail:"summary"})
```

Observed output (selected fields):

```text
open=false
investigation.evidence_records=314
investigation.unknown_revisions=0
investigation.unknown_heads=0
investigation.persistence="memory"
investigation.retained_representation_bytes=64745306
cleanup_pending=false
```

The retained bundle summary from the prior pass reported `total_retained_records=314`, `direct_links=63`, `missing_direct_links=0`. No new REA Evidence ID was produced in this pass.

Evidence IDs retained and used in §12.7/§12.8:

```text
Caller chain:
ev_bb642926e2d31de659039d3f2a7cd4c09dd111124d865ffbca4b7426dfe91be6
ev_e2386ca215807c29d99857542006e511453004a2e14f3e1addb7c3613d8a95a9
ev_be2c0d4164dd9f792ba1a39a9b51f2408019f6401f516e71b61942a0aabd2b67
ev_afa642b7763f86dcf7545d7d4eaa28cd90d3781b390be4bad5ba139737ee4d83
ev_5027548b367b40a1bb4913b9778af91cff5bef1b1bc490f9165b783c8081fe5e
ev_39ca72d63302204ce54718317f1b14caf831bde6408d482c5d8d791c322a051a

Serviceprovider call site and COM setup:
ev_1fec2ecd85b221f3272b9be5490267aa5fe07101a4009bf1fdc02cab8445c1c1
ev_e7fbbe199ce6d86dbffac0c22fceebb92e7e36766726bb2fa7056659b9574477
ev_8c45583135593e2d661ffeacae29dd96449576f401206566fa75f24ea0ec9fdd
ev_86d965bd589996e7c4c2899d316eb32c02f8d45d18eed3ebc0de9b330e57a305

IID byte/xref evidence:
ev_839213453a4f697d19c9546077d5a80dd0837ab7a6f4075d6a983b9b76ca1d0e
ev_32df88a350c587825f54992108e282aa630b0038eb045b6e9946b5f5070b50ec
ev_79da2e678efbc4895e7752775c708a8cde1edf8a726b3b7d50e36c85aef96673
ev_839b40af37d91f0af01832f28bc4ed3b1092d7232358d0f092b5aeb7ba033b74
ev_59db548784d9a713970b9105d1454b294d5c26ffc5fd8bec18922914e586c04c

Deleting-destructor-like thunk:
ev_a61a95f6c4f879544348ed1b0381365e142cac139ac47fd5bc6fe95aa57e9787
```

**Observation:** The canonical bundle is unchanged at 154 records / 0 unknowns; the misleading `wrp81_twinui_rea_bundle.json` remains a 140-record bundle with no `PerformDelayedInitialization`, `E67AD469`, or `80070057` hit. The retained Evidence count is 314 with no Unknown revisions or heads, and the REA engine is closed with no cleanup pending.

**Inference:** The bundle imported from `wrp81_evidence_10af_20261124.json` plus the canonical bundle and PE-import Evidence are the only REA-backed static support for this trace; the new objdump/byte commands below are independent, read-only corroboration.

**Unknown:** No live target or runtime trace was opened, so no dynamic callee, destructor call, or COM state transition was observed in this pass.

##### 12.8.2 PNF symbol-source correction and local CodeView identity

Exact wrong-target/correct-target HEAD commands:

```powershell
curl.exe -sS -I 'https://lise.pnfsoftware.com/winpdb/CCB1FA76B5073E5845642C08F6CE9BF0D9B6865B11BD410FF56DCEA4D58C9FEA-twinui.html'
curl.exe -sS -I 'https://lise.pnfsoftware.com/winpdb/5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142-twinui.html'
curl.exe -sS -I 'https://lise.pnfsoftware.com/winpdb/5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142-twinui.pcshell.html'
curl.exe -sS -I 'https://lise.pnfsoftware.com/winpdb/5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142-twinui.pcshell.pdb.html'
curl.exe -sS -I 'https://lise.pnfsoftware.com/winpdb/5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142-twinui-pcshell.html'
curl.exe -sS -I 'https://lise.pnfsoftware.com/winpdb/5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142-twinui.html'
```

Observed output (selected lines):

```text
<title>PDB Symbols - twinui.dll (0xCCB1FA76B5073E5845642C08F6CE9BF0D9B6865B11BD410FF56DCEA4D58C9FEA)</title>
PE: C:\Windows\System32\twinui.dll Base=0x180000000 SHA-256=CCB1FA76B5073E5845642C08F6CE9BF0D9B6865B11BD410FF56DCEA4D58C9FEA
PDB: twinui.pdb GUID={66BAF9C4-BB8C-0889-D07A146699780185} Age=1

HTTP/1.1 404 Not Found   (all five pcshell SHA-256 URL variants)
```

Exact local RSDS parse command:

```powershell
$p='C:\Windows\System32\twinui.pcshell.dll'; $b=[IO.File]::ReadAllBytes($p); for($i=0;$i -lt $b.Length-4;$i++){ if($b[$i] -eq 0x52 -and $b[$i+1] -eq 0x53 -and $b[$i+2] -eq 0x44 -and $b[$i+3] -eq 0x53){ $g=[Guid]::new([byte[]]($b[($i+4)..($i+19)])); $age=[BitConverter]::ToUInt32($b,$i+20); $j=$i+24; while($j -lt $b.Length -and $b[$j] -ne 0){$j++}; $path=[Text.Encoding]::ASCII.GetString($b,($i+24),($j-($i+24))); 'FILE=0x{0:X} SIG=RSDS GUID_N={1} AGE={2} PDB={3}' -f $i,$g.ToString('N').ToUpper(),$age,$path } }
```

Observed output:

```text
FILE=0x5CD370 SIG=RSDS GUID_N=A6A1F65C037C7B7B553F07A318466E51 AGE=1 PDB=twinui.pcshell.pdb
```

**Observation:** The PNF dump that names `PerformDelayedInitialization` is for `twinui.dll`, not `twinui.pcshell.dll`; its addresses are not usable for the pcshell mapping. No correct public pcshell PNF dump was obtained; the local pcshell CodeView record is `RSDS` GUID `A6A1F65C037C7B7B553F07A318466E51`, age 1, PDB `twinui.pcshell.pdb`.

**Inference:** The two `PerformDelayedInitialization` method names previously observed in the PDB/vftable dump are useful for slot naming but cannot be assigned function addresses from that dump. The local CodeView record identifies the correct PDB for future symbol work, but no PDB file was found locally.

**Unknown:** No public `twinui.pcshell.pdb` dump, `llvm-pdbutil`, `pdbutil`, `dia2dump`, or local `.pdb` was obtained, so method-5 body addresses still require the static thunk/vtable trace below.

##### 12.8.3 E67 QI chain and finalized vtable

Exact adjustor/QI commands:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1801662E0 --stop-address=0x180166320 'C:\Windows\System32\twinui.pcshell.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18028BD80 --stop-address=0x18028BE50 'C:\Windows\System32\twinui.pcshell.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18028AE3C --stop-address=0x18028AEA4 'C:\Windows\System32\twinui.pcshell.dll'
```

Observed output (key lines):

```text
1801662f0: sub    rcx,0x28
1801662f4: jmp    0x18028bdd0

18028bdd0: and    QWORD PTR [r8],0x0
18028bde0: lea    rdx,[rip+0x2ca061]  # 0x180555e48     ; IID_IUnknown
18028bdea: call   0x180043060
18028bdf9: call   0x1800431b0
18028be00: cmp    eax,0x80004002
18028be07: lea    rcx,[r10+0x20]
18028be0b: call   0x18028ae3c
18028be16: mov    rcx,QWORD PTR [r8]
18028be20: call   QWORD PTR [rip+0x2b71d2] # 0x180542ff8

18028ae49: lea    rdx,[rip+0x3234d8]  # 0x1805ae328
18028ae5c: mov    QWORD PTR [r8],r10                ; parent+0x20 for {84524597-B734-4D3F-8B25-F753513D08CF}
18028ae63: lea    rdx,[rip+0x2cb13e]  # 0x180555fa8
18028ae6a: add    r10,0x8
18028ae77: mov    QWORD PTR [r8],r10                ; parent+0x28 for E67
18028ae7c: lea    rdx,[rip+0x3234b5]  # 0x1805ae338
18028ae8c: lea    rax,[r10+0x8]
18028ae90: mov    QWORD PTR [r8],rax                ; parent+0x30 for {55B142FA-6422-4DCB-AF06-171E657C7BB2}
18028ae95: mov    r9d,0x80004002
```

Exact constructor command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18028A340 --stop-address=0x18028A460 'C:\Windows\System32\twinui.pcshell.dll'
```

Observed output (key lines):

```text
18028a36b: lea    rax,[rip+0x28cace] # 0x180516e40
18028a372: mov    QWORD PTR [rbx+0x28],rax           ; earlier write
18028a3b0: lea    rax,[rip+0x28cbf1] # 0x180516fa8
18028a3b7: mov    QWORD PTR [rbx+0x28],rax           ; final E67 vptr
18028a3c6: and    QWORD PTR [rbx+0x40],0x0
18028a3cb: and    QWORD PTR [rbx+0x48],0x0
```

Exact vtable byte-dump command:

```powershell
$p='C:\Windows\System32\twinui.pcshell.dll'; $b=[IO.File]::ReadAllBytes($p); foreach($vt in @([uint64]0x180516FA8,[uint64]0x180516E40)){ 'VTABLE=0x{0:X}' -f $vt; $off=[int]($vt-[uint64]0x180000C00); for($s=0;$s -le 0x60;$s+=8){ $v=[BitConverter]::ToUInt64($b,$off+$s); '+0x{0:X}=0x{1:X}' -f $s,$v } }
```

Observed output:

```text
VTABLE=0x180516FA8
+0x0=0x1801662F0
+0x8=0x180166280
+0x10=0x180166330
+0x18=0x18008CDE0
+0x20=0x18028C0D0
+0x28=0x18028BAA0
+0x30=0x18028C1E0
+0x38=0x18028BFF0
+0x40=0x180166300
+0x48=0x180166290
+0x50=0x180166340
+0x58=0x18003A1D0
+0x60=0x18028BC10
VTABLE=0x180516E40
+0x0=0x1801662F0
+0x8=0x180166280
+0x10=0x180166330
+0x18=0x1800908D0
+0x20=0x1800908D0
+0x28=0x1800908D0
+0x30=0x1800908D0
+0x38=0x1800908D0
+0x40=0x180166300
+0x48=0x180166290
+0x50=0x180166340
+0x58=0x1800908D0
+0x60=0x1800471A0
```

Exact GUID decode command:

```powershell
$p='C:\Windows\System32\twinui.pcshell.dll'; $b=[IO.File]::ReadAllBytes($p); foreach($va in @([uint64]0x180555FA8,[uint64]0x1805AE328,[uint64]0x1805AE338,[uint64]0x1805589F0,[uint64]0x1805CA638)){ $off=[int]($va-[uint64]0x180000C00); $g=[Guid]::new([byte[]]($b[($off)..($off+15)])); 'VA=0x{0:X} FILE=0x{1:X} GUID={{{2}}}' -f $va,$off,$g.ToString('D').ToUpper() }
```

Observed output:

```text
VA=0x180555FA8 FILE=0x5553A8 GUID={E67AD469-A445-4371-82A5-7A5CEFA85FC4}
VA=0x1805AE328 FILE=0x5AD728 GUID={84524597-B734-4D3F-8B25-F753513D08CF}
VA=0x1805AE338 FILE=0x5AD738 GUID={55B142FA-6422-4DCB-AF06-171E657C7BB2}
VA=0x1805589F0 FILE=0x557DF0 GUID={C2F03A33-21F5-47FA-B4BB-156362A2F239}
VA=0x1805CA638 FILE=0x5C9A38 GUID={C2F03A33-21F5-47FA-B4BB-156362A2F239}
```

**Observation:** `0x1801662F0` is the E67 QI `adjustor{40}` thunk (`sub rcx,0x28; jmp 0x18028BDD0`), not slot `+0x08` AddRef. `0x18028BDD0` handles IID_IUnknown, calls `0x1800431B0`, and on `0x80004002` delegates to `0x18028AE3C(obj+0x20, IID)`, which returns `obj+0x28` for E67. The constructor `0x18028A340` first writes `0x180516E40` at `obj+0x28` but overwrites it at `0x18028A3B0` with `0x180516FA8`. The stale table's `+0x28` is purecall import `0x1800908D0`; the final table's `+0x28` is `0x18028BAA0`.

**Inference:** The serviceprovider indirect call through `vtable+0x28` lands on `0x18028BAA0`. The PDB name `CImmersiveShellComponent::PerformDelayedInitialization` for method 5 remains the best static label for that slot. The earlier attribution of `0x1801620D0` as `PerformDelayedInitialization` is superseded: retained Evidence identifies `FUN_1801CCE54` as deleting-destructor-like, not the method-5 body.

**Unknown:** No runtime object identity was observed; the link from this twinui vtable to the exact serviceprovider object is still an inference from IID/xref/vtable evidence, not a live trace.

##### 12.8.4 Exact body of final slot `+0x28` (`0x18028BAA0`)

Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18028BAA0 --stop-address=0x18028BC10 'C:\Windows\System32\twinui.pcshell.dll'
```

Observed output:

```text
000000018028baa0 <.text+0x28aaa0>:
   18028baa0: rex push rbx
   18028baa2: sub    rsp,0x20
   18028baa6: mov    r9,QWORD PTR [rcx+0x18]
   18028baaa: test   r9,r9
   18028baad: jne    0x18028bad1
   18028baaf: mov    ebx,0x8000ffff
   18028bab4: mov    edx,0xb3
   18028bab9: mov    rcx,QWORD PTR [rsp+0x28]
   18028babe: lea    r8,[rip+0x3227c3]        # 0x1805ae288
   18028bac5: mov    r9d,ebx
   18028bac8: call   0x180062024
   18028bacd: mov    eax,ebx
   18028bacf: jmp    0x18028bb01
   18028bad1: mov    rax,QWORD PTR [r9]
   18028bad4: lea    rdx,[rcx-0x28]
   18028bad8: neg    rdx
   18028badb: lea    r8,[rcx+0x8]
   18028badf: mov    rcx,r9
   18028bae2: sbb    rdx,rdx
   18028bae5: mov    rax,QWORD PTR [rax+0x60]
   18028bae9: and    rdx,r8
   18028baec: call   QWORD PTR [rip+0x2b7506] # 0x180542ff8
   18028baf2: mov    ebx,eax
   18028baf4: test   eax,eax
   18028baf6: jns    0x18028baff
   18028baf8: mov    edx,0xb4
   18028bafd: jmp    0x18028bab9
   18028baff: xor    eax,eax
   18028bb01: add    rsp,0x20
   18028bb05: pop    rbx
   18028bb06: ret
```

Exact string decode command:

```powershell
$p='C:\Windows\System32\twinui.pcshell.dll'; $b=[IO.File]::ReadAllBytes($p); $va=[uint64]0x1805AE288; $off=[int]($va-[uint64]0x180000C00); $n=0; while($b[$off+$n] -ne 0 -and $n -lt 128){$n++}; 'VA=0x{0:X} FILE=0x{1:X} LEN={2} STR={3}' -f $va,$off,$n,[Text.Encoding]::ASCII.GetString($b,$off,$n)
```

Observed output:

```text
VA=0x1805AE288 FILE=0x5AD688 LEN=57 STR=pcshell\twinui\penworkspace\broker\lib\discoverbroker.cpp
```

**Observation:** `0x18028BAA0` has two complete paths. If `[rcx+0x18]` is NULL, it sets `EBX=0x8000FFFF`, logs with line id `0xB3`, and returns `0x8000FFFF`. Otherwise it loads `rax=[site]`, then `rax=[site_vtable+0x60]`, calls through `0x180542FF8`, and on failure logs with line id `0xB4`. There is no `0x80070057` immediate in this function. The log string is `pcshell\twinui\penworkspace\broker\lib\discoverbroker.cpp`.

**Inference:** The observed `0x80070057` is not generated inside `0x18028BAA0`; it must be returned by the dynamic `[site_vtable+0x60]` callee or propagated through a later wrapper. A NULL site would have produced `0x8000FFFF`, not `0x80070057`, so the fail-fast record is more consistent with a non-NULL site whose dispatch returned the invalid argument.

**Unknown:** The site pointer at `obj+0x18`, its vtable `+0x60` callee, and the runtime value placed in `RAX` for the guard-dispatch call were not observed. The writer of the E67 object's `+0x18` slot was not identified in the bounded `.text` scan.

##### 12.8.5 Dispatch slot, factory paths, and site-pointer search

Exact IAT/thunk commands:

```powershell
$p='C:\Windows\System32\twinui.pcshell.dll'; $b=[IO.File]::ReadAllBytes($p); foreach($rva in @(0x542FF0,0x542FF8)){ $off=$rva-0xC00; 'IAT_RVA=0x{0:X} FILE=0x{1:X} QWORD=0x{2:X16}' -f $rva,$off,[BitConverter]::ToUInt64($b,$off) }
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1801613F0 --stop-address=0x180161400 'C:\Windows\System32\twinui.pcshell.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'C:\Windows\System32\twinui.pcshell.dll' | Select-String -Pattern '542ff8|1801613f0|00542fe0' | ForEach-Object { $_.Line }
```

Observed output:

```text
IAT_RVA=0x542FF0 FILE=0x5423F0 QWORD=0x00000001800904E0
IAT_RVA=0x542FF8 FILE=0x5423F8 QWORD=0x00000001801613F0

000000018066702c: 00000001801613f0 00000001801613f2 00000001805e6048
00000001805e6048 (rva: 005e6048): 00000001801613f0 - 00000001801613f2
reloc    0 offset  ff0 [542ff0] DIR64
reloc    1 offset  ff8 [542ff8] DIR64

1801613f0: ff e0                  jmp    rax
```

A bounded PE import-table parse also observed descriptor 73 as `wkscli.dll`, FirstThunk `0x542FE0`, name `NetGetJoinInformation`; it did not assign a separate import name to the adjacent relocated slot `0x542FF8`. A previous REA import parse likewise found no usable name for that RVA.

Exact factory/constructor xref commands:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x180289B80 --stop-address=0x180289CD0 'C:\Windows\System32\twinui.pcshell.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18028BF40 --stop-address=0x18028BFD0 'C:\Windows\System32\twinui.pcshell.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18028AEB0 --stop-address=0x18028AF40 'C:\Windows\System32\twinui.pcshell.dll'
```

Observed output (key lines):

```text
180289ba3: lea    rax,[rip+0x28d2f6]  # 0x180516ea0
180289baa: mov    QWORD PTR [rbx],rax
180289bad: lea    rax,[rip+0x28d33c]  # 0x180516ef0
180289bb4: mov    QWORD PTR [rbx+0x20],rax
180289bc0: mov    QWORD PTR [rbx+0x40],rdi          ; in a different 0x48-byte object constructor

180289c77: call   0x18028a340                       ; E67 constructor
180289c90: call   0x18028bf4c
18028bf59: call   0x180065834
18028bf61: call   0x180289db0                       ; 0xe8-byte object constructor path
180289d40: call   0x18028bf98
18028bfad: call   0x180289c44

18028aece: mov    ebx,0x80040110                    ; CLASS_E_NOAGGREGATION on non-NULL outer
18028aef0: call   0x180289cf4                       ; 0x28-byte object path
18028af06: mov    rax,QWORD PTR [rcx]
18028af09: mov    rax,QWORD PTR [rax]
18028af0c: call   QWORD PTR [rip+0x2b80e6] # 0x180542ff8
```

Exact pointer/xref commands and outputs:

```text
TARGET=0x18028AEB0 COUNT=1
FILE=0x502448 VA=0x180503048

18028a36b: lea    rax,[rip+0x28cace] # 0x180516e40
18028a3b0: lea    rax,[rip+0x28cbf1] # 0x180516fa8
180289c7a: call   0x18028a340
180289dee: call   0x18028a44c
```

Exact bounded site-writer searches:

```powershell
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_text_disasm.txt'; Select-String -LiteralPath $p -Pattern 'mov QWORD PTR \[.*\+0x40\],' | Where-Object { $_.Line -match '^\s*18028' } | Select-Object -First 100 | ForEach-Object { $_.Line.Trim() }
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_text_disasm.txt'; Select-String -LiteralPath $p -Pattern '\+0x18\],' | Where-Object { $_.Line -match '^\s*18028' } | Select-Object -First 120 | ForEach-Object { $_.Line.Trim() }
```

Observed output (selected lines):

```text
180281ab3: mov    QWORD PTR [rbx+0x40],rax
18028a3c6: and    QWORD PTR [rbx+0x40],0x0
18028a42f: and    QWORD PTR [rbx+0x18],0x0
18028a4ac: mov    QWORD PTR [rcx+0x18],rdi          ; subobject at parent+0x68, not the E67 object
```

The earlier more restrictive `mov QWORD PTR [...+0x40],` query produced no output; the broader query finds only unrelated or zeroing writes and no writer that can be tied to the E67 object's `[rcx+0x18]` site pointer.

**Observation:** The twinui module exposes both an E67 constructor path (`0x18028A340` via `0x180289C44`) and larger factory/activation paths (`0x180289DB0`, `0x18028A44C`, `0x18028AEB0`, `0x180289CF4`). The dispatch slot `0x180542FF8` resolves on disk to a `jmp rax` thunk at `0x1801613F0`; no runtime callee was captured. Bounded disassembly searches did not identify a writer for the E67 object's `+0x18` site pointer.

**Inference:** The factory paths are plausible static providers for the object later consumed by `FUN_180008B30`, but the exact activation/class-factory route used in the observed fail-fast is not proved. The `jmp rax` thunk is consistent with CFG/guard dispatch; the actual `[site_vtable+0x60]` implementation remains a separate, dynamic target.

**Unknown:** Runtime site pointer, dynamic callee, and whether the callee is a twinui implementation, another COM object, or external code remain unresolved.

##### 12.8.6 Limited results, fix options, and section verdict

**Observation (prior blocked avenues, not repeated):** Live Ghidra on `twinui.pcshell.dll` previously failed with `java.lang.OutOfMemoryError: Java heap space`, then `ProviderAdapterError: Provider ghidra adapter failed during search_procedures`, `exit_code:1`, `retry_action:"restart_provider"`. The unchanged calls were not repeated. RTTI-style parsing was inconclusive (`VT=0x180516E40 COL=0x1800908D0`, `VT=0x180516FA8 COL=0x18028B7C0`; no valid type descriptor/class name recovered). A broad twinui vtable `+0x60` scan found 15 unrelated vtables with direct `0x80070057` callees; none were `0x180516E40` or `0x180516FA8`, so it did not identify the real callee. A gateway PDB grep failed with `invalid-structure`; a background bulk scan emitted repeated `You cannot call a method on a null-valued expression` with `THUNKS_TO_E67QI=0`, `COUNT=5864`, and was not rerun.

**Observation (negative search):** Web search for `45B9A96A-A75E-486A-BE8F-12055BB1D55C` returned unrelated RPKI material; it did not identify pcshell symbols. Correct PNF URL variants for SHA-256 `5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142` returned `404 Not Found`. No correct public PDB dump was obtained.

**Observation (source-state recheck):** `Hooked_RaiseFailFastException` still logs record/context/stack and then forwards with `real(exceptionRecord, contextRecord, dwFlags);`. `Wrp81IsAuthorizedFallbackClass` still authorizes only `ApplicationManager_ImmersiveShellWindow`, `Worker Window`, and `ForegroundStaging`.

Minimal SDK-only fix options remain unchanged from §12.7.6 and are still **not applied**:

1. Log-only diagnostics at the exact CLSID `{C2F03A33-21F5-47FA-B4BB-156362A2F239}` / IID `{E67AD469-A445-4371-82A5-7A5CEFA85FC4}` acquisition path: record HRESULTs, interface pointer, vtable pointer, the `vtable+0x28` slot, and the `obj+0x18` site pointer before the indirect call, using only SDK APIs such as `VirtualQuery` for readability. No HRESULT, record, context, or COM state may be changed.
2. Only if that diagnostic proves a malformed pointer or vtable supplied by the shim, correct that exact COM/QI/site path with the smallest change; preserve pointers and vtables, maintain AddRef/Release and site propagation, and intercept only the exact CLSID/IID pair under test.
3. If the diagnostic shows a valid object/vtable entering `FUN_180008B30` and the failure arises solely inside serviceprovider/twinui/external code, make no production change and document the residual failure as external to the shim.

Explicitly rejected: suppressing `RaiseFailFastException`, rewriting `0x80070057`, mutating the exception record or context, changing the three-class authorization gate, broadening the fallback, synthesizing interfaces, proxying unrelated IIDs, or treating the wrong-target `twinui.dll` PNF addresses as pcshell addresses.

**Inference:** The root cause has been narrowed to a dynamic site-dispatch boundary: serviceprovider calls method 5 on an E67 object whose final twinui vtable is `0x180516FA8`; method 5 (`0x18028BAA0`) dereferences `[obj+0x18]`, calls `[site_vtable+0x60]` through a `jmp rax` guard thunk, and can only propagate the observed `0x80070057` from that callee. Because neither the site pointer writer nor the dispatch target was observed, applying a behavioral fix now would be a symptom fix.

**Unknown:** The dynamic `[site_vtable+0x60]` target, the provenance of `obj+0x18`, and the internal reason for `0x80070057` remain unresolved. No live execution trace, Sandbox run, host `explorer.exe`, or Windows 8.1 shell success is claimed in this section.

### 12.9 Read-only site-dispatch and E_INVALIDARG continuation (no production change)

Scope: static PE/objdump analysis only. Every PowerShell command below set `$ErrorActionPreference='Stop'` and ran in the foreground. No source edit, build, Sandbox run, host `explorer.exe`, commit, push, or Windows 8.1 shell-success claim. All VAs are RVAs + ImageBase `0x180000000`; all file offsets use `PointerToRawData + (VA - ImageBase - VirtualAddress)` with `[int64]` arithmetic.

#### 12.9.1 MSVC RTTI vtable naming attempt — negative result

Exact command (optimized `.rdata` COL/type-descriptor scan, foreground):

```powershell
$ErrorActionPreference='Stop'; $p='C:\Windows\System32\twinui.pcshell.dll'; $b=[System.IO.File]::ReadAllBytes($p); $pe=[int64][BitConverter]::ToInt32($b,0x3C); $opt=$pe+24; $imageBase=[int64][BitConverter]::ToUInt64($b,$opt+24); $sizeOpt=[int64][BitConverter]::ToInt16($b,$pe+20); $secCount=[int64][BitConverter]::ToInt16($b,$pe+6); $rdataVA=[int64]0; $rdataPR=[int64]0; $rdataVS=[int64]0; $rdataRS=[int64]0; for($i=0;$i -lt $secCount;$i++){ $o=$opt+$sizeOpt+$i*40; if([Text.Encoding]::ASCII.GetString($b,$o,8).Trim([char]0) -eq '.rdata'){ $rdataVS=[int64][BitConverter]::ToInt32($b,$o+8); $rdataVA=$imageBase+[int64][BitConverter]::ToInt32($b,$o+12); $rdataRS=[int64][BitConverter]::ToInt32($b,$o+16); $rdataPR=[int64][BitConverter]::ToInt32($b,$o+20); break } }; $span=[Math]::Min($rdataVS,$rdataRS); $baseOff=[int]$rdataPR; $endOff=$baseOff+$span; $out=New-Object System.Collections.Generic.List[string]; for($va=$vaBase+8;$va -le $end-8;$va+=8){ $off=[int]($baseOff+($va-$vaBase)); $q=[BitConverter]::ToUInt64($b,$off); if($q -ge $lo -and $q -le $hi){ $col=[BitConverter]::ToUInt64($b,($off-8)); if($col -ge $vaBase -and $col -lt ($vaBase+$rdataVS)){ $colFile=[int]($baseOff+($col-$vaBase)); $sig=[BitConverter]::ToUInt32($b,$colFile); if($sig -eq 1){ $ptd=[BitConverter]::ToUInt32($b,($colFile+0x0C)); $td=[int64]$imageBase+[int64]$ptd; if($td -ge $vaBase -and $td -lt ($vaBase+$rdataVS)){ $tdFile=[int]($baseOff+($td-$vaBase)+0x10); $n=0; while($n -lt 512 -and $b[$tdFile+$n] -ne 0){$n++}; $name=[Text.Encoding]::ASCII.GetString($b,$tdFile,$n); if($name.StartsWith('?AV') -or $name.StartsWith('?AU')){ $cnt=0; $vv=[int64]$va; while($vv -le $end-8){ $off2=[int]($baseOff+($vv-$vaBase)); $qq=[BitConverter]::ToUInt64($b,$off2); if($qq -ge $lo -and $qq -le $hi){$cnt++;$vv+=8}else{break} }; if($cnt -ge 13){ $out.Add(('VT=0x{0:X} COL=0x{1:X} TD=0x{2:X} NAME={3} SLOTS={4}' -f $va,$col,$td,$name,$cnt)) } } } } } } }; 'IMAGEBASE=0x{0:X} RDATA_VA=0x{1:X} SPAN=0x{2:X} FILE_OFF=0x{3:X}' -f $imageBase,$rdataVA,$span,$rdataPR; 'COUNT=' + $out.Count; $out | Select-Object -First 300
```

Exact observed output:

```text
IMAGEBASE=0x180000000 RDATA_VA=0x1804F8000 SPAN=0x14DC4A FILE_OFF=0x4F7400
COUNT=0
```

Exact RTTI census command (same `[int64]` section math, scanning signature-1 dwords and `?AV` prefixes in `.rdata`) observed:

```text
RTTI_SIG1_COUNT=37723
RTTI_NAME_PREFIX_COUNT=3
OFF=0x4F7404 PTD=0x800AAEF0
OFF=0x4F740C PTD=0x8021F7F0
OFF=0x4F7414 PTD=0x80089140
OFF=0x4F741C PTD=0x800AAEF0
OFF=0x4F7424 PTD=0x8021F7F0
OFF=0x4F742C PTD=0x80089060
OFF=0x4F7434 PTD=0x800AAEF0
OFF=0x4F743C PTD=0x80162A90
OFF=0x4F7444 PTD=0x80162A30
OFF=0x4F744C PTD=0x80162AF0
NAME=?AV?$fpos@U_Mbstatet@@@2@XZ
NAME=?AVlocale@2@XZ
NAME=?AVEventRegistrationToken@Foundation@Windows@@PEAPEAXPEAUEventLock@12@PE$AAVDelegate@2@@Z
```

Earlier direct probe of the qword before the final E67 vtable, exact command and output:

```text
VA=0x180516F80 QWORD=0x18028B840
VA=0x180516F88 QWORD=0x18028B990
VA=0x180516F90 QWORD=0x18028B000
VA=0x180516F98 QWORD=0x18028ABF0
VA=0x180516FA0 QWORD=0x18028B7C0
VA=0x180516FA8 QWORD=0x1801662F0
VA=0x180516FB0 QWORD=0x180166280
COL=0x18028B7C0 FILE=0x28ABC0
+0x0=0x245C8948
+0x4=0x74894808
+0x8=0x48571024
+0xC=0x4920EC83
+0x10=0x49002083
+0x14=0x8B48F88B
+0x18=0xEF7EE8F2
```

**Observation:** No `.rdata` qword satisfies the MSVC x64 COL pattern (`[V-8] -> sig 1 -> pTypeDescriptor in .rdata -> ?AV/?AU name`) with >= 13 slots. The 37723 signature-1 dwords carry implausible PTD values such as `0x800AAEF0`; only three mangled names exist and none belong to the COM vtables under investigation. `[0x180516FA0]` is a `.text` function pointer, not a COL.

**Inference:** These COM vtables are not nameable through RTTI in this build (consistent with RTTI-disabled or RTTI-free COM vftables). The RTTI-class split requested in step 1 cannot be completed from this binary.

**Unknown:** The source-level class name of the E67 implementer and of the site interface implementer remain unknown by this method.

#### 12.9.2 E67 construction and the `obj+0x18` site-pointer writer

Exact command: `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18028A340 --stop-address=0x18028A3E4 'C:\Windows\System32\twinui.pcshell.dll'`. Observed (selected):

```text
18028a34f: mov    DWORD PTR [rbx+0x3c],0x1
18028a356: lea    rax,[rip+0x28ca53]        # 0x180516db0
18028a35d: mov    QWORD PTR [rbx],rax
18028a360: lea    rax,[rip+0x28ca99]        # 0x180516e00
18028a367: mov    QWORD PTR [rbx+0x20],rax
18028a36b: lea    rax,[rip+0x28cace]        # 0x180516e40
18028a372: mov    QWORD PTR [rbx+0x28],rax
18028a376: lea    rax,[rip+0x28cb03]        # 0x180516e80
18028a37d: mov    QWORD PTR [rbx+0x30],rax
18028a381: mov    rcx,QWORD PTR [rip+0x3c5718]        # 0x18064faa0
18028a38d: mov    rax,QWORD PTR [rcx]
18028a390: mov    rax,QWORD PTR [rax+0x8]
18028a394: call   QWORD PTR [rip+0x2b8c5e]        # 0x180542ff8
18028a39b: lea    rax,[rip+0x28cb76]        # 0x180516f18
18028a3a2: mov    QWORD PTR [rbx],rax
18028a3a5: lea    rax,[rip+0x28cbbc]        # 0x180516f68
18028a3ac: mov    QWORD PTR [rbx+0x20],rax
18028a3b0: lea    rax,[rip+0x28cbf1]        # 0x180516fa8
18028a3b7: mov    QWORD PTR [rbx+0x28],rax
18028a3bb: lea    rax,[rip+0x28cc26]        # 0x180516fe8
18028a3c2: mov    QWORD PTR [rbx+0x30],rax
18028a3c6: and    QWORD PTR [rbx+0x40],0x0
18028a3cb: and    QWORD PTR [rbx+0x48],0x0
```

The constructor never writes `+0x18`. Exact command `objdump ... --start-address=0x180289C40 --stop-address=0x180289CF4` observed:

```text
180289c5a: lea    rdx,[rip+0x3c764f]        # 0x1806512b0
180289c61: mov    ecx,0x50
180289c66: call   0x18008fd64
180289c77: mov    rcx,rax
180289c7a: call   0x18028a340
180289c8d: mov    rcx,rax
180289c90: call   0x18028bf4c
180289ca6: mov    rax,QWORD PTR [rax+0x8]
180289caa: call   QWORD PTR [rip+0x2b9348]        # 0x180542ff8
180289cb0: mov    QWORD PTR [rsi],rbx
```

Exact command `objdump ... --start-address=0x18028BF4C --stop-address=0x18028C060` observed (the in-place construction of `outer+0x18`):

```text
18028bf4c: rex push rbx
18028bf52: lea    rbx,[rcx+0x48]
18028bf59: call   0x180065834
18028bf61: call   0x180289db0
18028bf98: rex push rbx
18028bf9e: lea    rbx,[rcx+0x18]
18028bfa5: call   0x180065834
18028bfad: call   0x180289c44
```

Exact command `objdump ... --start-address=0x180289CD8 --stop-address=0x180289DB0` observed:

```text
180289d0a: lea    rdx,[rip+0x3c759f]        # 0x1806512b0
180289d11: mov    ecx,0x28
180289d16: call   0x18008fd64
180289d2a: call   0x18028a3e0
180289d3d: mov    rcx,rax
180289d40: call   0x18028bf98
180289d51: lea    rdx,[rip+0x2cc0f0]        # 0x180555e48
180289d5b: mov    rax,QWORD PTR [rax]
180289d5e: call   QWORD PTR [rip+0x2b9294]      # 0x180542ff8
```

Exact command `objdump ... --start-address=0x18028C0D0 --stop-address=0x18028C1E0` observed (the site-pointer write):

```text
18028c0d0: mov    QWORD PTR [rsp+0x8],rbx
18028c0e2: test   rdx,rdx
18028c0e7: mov    ebx,0x80004005
18028c109: mov    rax,QWORD PTR [rdx]
18028c10c: lea    rbx,[rcx+0x18]
18028c110: mov    rcx,rbx
18028c113: mov    rdi,QWORD PTR [rax+0x18]
18028c117: call   0x180065834
18028c11c: lea    rdx,[rip+0x31cb55]        # 0x1805a8c78
18028c123: mov    r9,rbx
18028c129: mov    rcx,rsi
18028c12c: mov    rax,rdi
18028c12f: call   QWORD PTR [rip+0x2b6ec3]      # 0x180542ff8
```

Exact GUID-decode command output:

```text
IID=0x1805A8C78 GUID={45B9A96A-A75E-486A-BE8F-12055BB1D55C}
IID=0x180555E48 GUID={00000000-0000-0000-C000-000000000046}
IID=0x1805AE2C8 GUID={035BE283-6396-510E-A96D-1858FEE1D165}
```

**Observation:** `0x18028A340` constructs a 0x50-byte object with a two-stage vptr installation (initial `0x180516DB0/0x180516E00/0x180516E40/0x180516E80`, final `0x180516F18/0x180516F68/0x180516FA8/0x180516FE8` after an indirect call through `0x180542FF8`) and zeroes `+0x40/+0x48`. `0x180289CF4` constructs a 0x28-byte outer object whose `+0x18` is an in-place E67 object built by `0x180289C44` via `0x18028BF98`. `0x18028C0D0` (E67 vtable slot `+0x20`) releases `this+0x18` and fills it by calling a source object's vtable slot `+0x18` with IID `{45B9A96A-A75E-486A-BE8F-12055BB1D55C}`.

**Inference:** Because the E67 interface pointer is `outer+0x28` (confirmed by `1801662f0: sub rcx,0x28; jmp 0x18028bdd0`), the `obj+0x18` read in `0x18028BAA0` corresponds to `outer+0x40`, exactly the slot zeroed by the constructor and written by `0x18028C0D0`. This resolves the static provenance of the site pointer: it is a COM interface obtained for `{45B9A96A-...}`, not a field set by the E67 constructor.

**Unknown:** The source object supplied to `0x18028C0D0` at runtime, the implementation that hands out `{45B9A96A-...}`, and the resulting site vtable address were not observed.

#### 12.9.3 Dynamic `[site_vtable+0x60]` target and internal E_INVALIDARG candidate

Exact command `objdump ... --start-address=0x18028BAA0 --stop-address=0x18028BB90` observed:

```text
18028baa6: mov    r9,QWORD PTR [rcx+0x18]
18028baaa: test   r9,r9
18028baad: jne    0x18028bad1
18028baaf: mov    ebx,0x8000ffff
18028bab4: mov    edx,0xb3
18028bac8: call   0x180062024
18028bad1: mov    rax,QWORD PTR [r9]
18028bad4: lea    rdx,[rcx-0x28]
18028bad8: neg    rdx
18028badb: lea    r8,[rcx+0x8]
18028badf: mov    rcx,r9
18028bae2: sbb    rdx,rdx
18028bae5: mov    rax,QWORD PTR [rax+0x60]
18028bae9: and    rdx,r8
18028baec: call   QWORD PTR [rip+0x2b7506]        # 0x180542ff8
18028baf2: mov    ebx,eax
18028baf8: mov    edx,0xb4
```

Exact command `objdump ... --start-address=0x18028AF40 --stop-address=0x18028B040` observed the only tightly scoped E_INVALIDARG bounds check in this cluster:

```text
18028afb0: sub    rsp,0x28
18028afb4: mov    r11d,edx
18028afc7: sar    rax,0x3
18028afcb: cmp    r11,rax
18028afce: jb     0x18028afd8
18028afd0: mov    eax,0x80070057
18028afd5: pop    rbx
18028afd6: ret
```

Exact `.rdata` slot-search command output:

```text
HITS=1
SLOT_SITE=0x180516F10 V_CAND=0x180516EB0 FIRST=0x180072DD0
```

Exact vtable dump around the candidate:

```text
VA=0x180516EA8 Q=0x1801A9B20
VA=0x180516EB0 Q=0x180072DD0
VA=0x180516EB8 Q=0x18005FCC0
VA=0x180516EC0 Q=0x18005DEF0
VA=0x180516EC8 Q=0x18005FC60
VA=0x180516ED0 Q=0x1801AD070
VA=0x180516ED8 Q=0x1801ABC30
VA=0x180516EE0 Q=0x1801AA080
VA=0x180516EE8 Q=0x18028AA70
VA=0x180516EF0 Q=0x1801662D0
VA=0x180516EF8 Q=0x180161680
VA=0x180516F00 Q=0x180161CD0
VA=0x180516F08 Q=0x18008D7B0
VA=0x180516F10 Q=0x18028AFB0
VA=0x180516F18 Q=0x18028BDD0
```

Exact site-IID distribution command outputs:

```text
1801ff939: lea    rdx,[rip+0x3a9338]        # 0x1805a8c78
18028c11c: lea    rdx,[rip+0x31cb55]        # 0x1805a8c78
18035311d: lea    rdx,[rip+0x255b54]        # 0x1805a8c78
18048e799: lea    rdx,[rip+0x11a4d8]        # 0x1805a8c78

COPIES=1
GUID=0x1805A8C78

MODULE=twinui.dll BYTES=6341120 GUID_HIT=True
MODULE=windows.immersiveshell.serviceprovider.dll BYTES=739328 GUID_HIT=False
MISSING=windows.ui.core.dll
MODULE=windows.ui.xaml.dll BYTES=17532928 GUID_HIT=False
MODULE=shell32.dll BYTES=7914584 GUID_HIT=False
MODULE=shcore.dll BYTES=718976 GUID_HIT=False
MODULE=explorerframe.dll BYTES=2427904 GUID_HIT=False
MISSING=windows.ui.input.dll
MODULE=windows.storage.dll BYTES=8163136 GUID_HIT=False
MODULE=propsys.dll BYTES=1026904 GUID_HIT=False
MISSING=windows.internal.input.dll
```

Exact `twinui.dll` PE/GUID map output:

```text
SECTION=.text VA=0x180001000 VS=0x44675E PR=0x400
SECTION=.rdata VA=0x180448000 VS=0x16C646 PR=0x446C00
SECTION=.data VA=0x1805B5000 VS=0x113B8 PR=0x5B3400
SECTION=.pdata VA=0x1805C7000 VS=0x3D62C PR=0x5B9A00
SECTION=.didat VA=0x180605000 VS=0x1DC8 PR=0x5F7200
SECTION=.rsrc VA=0x180607000 VS=0xA00 PR=0x5F9000
SECTION=.reloc VA=0x180608000 VS=0x127B0 PR=0x5F9A00
GUID_OFF=0x4A2D40 GUID_VA=0x1804A4140 SECTION=.rdata
```

Exact `twinui.dll` xref command `& objdump.exe -d -M intel 'C:\Windows\System32\twinui.dll' | Select-String -Pattern '# 0x1804a4140'` output:

```text
1800439a1: movups xmm0,XMMWORD PTR [rip+0x460798]        # 0x1804a4140
180043f1a: lea    rdx,[rip+0x46021f]        # 0x1804a4140
```

**Observation:** `0x18028BAA0` contains no `0x80070057` immediate. Its only HRESULT constants are `0x8000FFFF` (NULL site, log id `0xB3`) and the propagated result of `[site_vtable+0x60]` (failure log id `0xB4`). In the whole `.text` disassembly there are 100+ `0x80070057` immediates; within the E67/discoverbroker cluster the tight candidate is `0x18028AFB0`, which returns `0x80070057` when `index >= ([this+0x18]-[this+0x10])/8`. It is the `+0x60` slot of vtable `0x180516EB0`. No `.text` LEA references `0x180516EB0` or `0x180516F10`, and no direct call references `0x18028C0D0`. The site IID exists once in pcshell and once in `twinui.dll`; in both modules all code references are consumers of a source object's `+0x18` QI-like method, and no QI implementation comparing this IID was located.

**Inference:** The observed `0x80070057` is most likely propagated from the dynamic site callee rather than generated by `0x18028BAA0`. `0x18028AFB0` is a structurally plausible E_INVALIDARG source (bounds check in a 13-slot vtable `+0x60` position) and `twinui.dll` is a plausible provider of the site object, but neither link is proved: the runtime site vtable was not captured and no constructor for `0x180516EB0` was found.

**Unknown:** The actual `[site_vtable+0x60]` function pointer, whether `0x18028AFB0` is that function, the site object's vtable address, and the exact instruction that produced `hresult=0x80070057` all remain unresolved. This section adds static candidates only, not a root-cause proof.

#### 12.9.4 State and decision (unchanged)

Source-state recheck exact command `Select-String -LiteralPath 'src\dllmain.cpp' -Pattern 'real\(exceptionRecord, contextRecord, dwFlags\);|ApplicationManager_ImmersiveShellWindow|Worker Window|ForegroundStaging'` observed lines `402: real(exceptionRecord, contextRecord, dwFlags);`, `762/763/764` and `772/773/774` with only `ApplicationManager_ImmersiveShellWindow`, `Worker Window`, `ForegroundStaging`. No source change was made.

The minimal SDK-only fix options from §12.8.6 remain **not applied** and unchanged: log-only diagnostics at the exact CLSID/IID acquisition and `+0x28`/site-pointer state; a conditional fix of that exact COM/QI/site path only if diagnostics prove it; otherwise no production change. Suppression of `RaiseFailFastException`, HRESULT rewriting, context mutation, broader fallback gating, interface synthesis, and unrelated IID proxying remain explicitly rejected.

**Verdict:** Static tracing resolved the site-pointer writer to `0x18028C0D0` and identified `{45B9A96A-A75E-486A-BE8F-12055BB1D55C}` as the acquisition IID, but did not resolve the dynamic callee or prove the internal E_INVALIDARG origin. No live execution trace, Sandbox run, build, host `explorer.exe`, or Windows 8.1 shell success is claimed here.

### 12.10 Read-only vtable-slot and QueryService narrowing (2026-11-25)

#### 12.10.1 Scope and baseline

No production source edit, build, Sandbox run, host `explorer.exe` launch, commit, push, or Windows 8.1 shell-success claim was made. Every PowerShell command below set `$ErrorActionPreference = 'Stop'` and ran foreground. PE arithmetic remained 64-bit and section-relative: `file_off = PointerToRawData + (VA - ImageBase - VirtualAddress)`.

Baseline exact command and output:

```powershell
$ErrorActionPreference='Stop'; $report='docs\real-target-report.md'; $ledger='docs\superpowers\plans\ledger-wrp81.md'; 'REPORT_LINES=' + (Get-Content -LiteralPath $report).Count; 'LEDGER_LINES=' + (Get-Content -LiteralPath $ledger).Count; $t=Get-Content -LiteralPath $report -Raw; 'SECTION_12_9_COUNT=' + ([regex]::Matches($t,'### 12\.9 ')).Count; 'SUBSECTION_12_9_COUNT=' + ([regex]::Matches($t,'#### 12\.9\.\d')).Count; $l=Get-Content -LiteralPath $ledger -Raw; 'LEDGER_182_COUNT=' + ([regex]::Matches($l,'(?m)^182: ')).Count; $s=Get-Content -LiteralPath 'src\dllmain.cpp' -Raw; 'SOURCE_FORWARD=' + ([regex]::Matches($s,'RaiseFailFastException')).Count; 'SOURCE_GATE_TERMS=' + ([regex]::Matches($s,'(?i)(fallback|gateway|IClassFactory|CoCreateInstance)')).Count
```

```text
REPORT_LINES=8440
LEDGER_LINES=274
SECTION_12_9_COUNT=1
SUBSECTION_12_9_COUNT=4
LEDGER_182_COUNT=1
SOURCE_FORWARD=17
SOURCE_GATE_TERMS=30
```

No new REA Evidence ID was produced in this pass. The target stayed closed; the last observed REA state in this pass was `open=false`, `evidence_records=314`, `unknown_revisions=0`, `unknown_heads=0`, `cleanup_pending=false`, `persistence="memory"`, `retained_representation_bytes=64745306`.

#### 12.10.2 `0x18044EED8` is slot `+0x20` of vtable `0x18044EEB8`

Exact command (64-bit PE section math, qword dump):

```powershell
$ErrorActionPreference='Stop'; $p='C:\Windows\System32\twinui.dll'; $b=[System.IO.File]::ReadAllBytes($p); $rdVA=[int64]0x180448000; $rdPR=[int64]0x446C00; for($va=[int64]0x18044EEB8;$va -lt [int64]0x18044EF20;$va+=8){ $off=[int]($rdPR+($va-$rdVA)); ('VA=0x{0:X} SLOT=+0x{1:X} Q=0x{2:X}' -f $va,($va-[int64]0x18044EEB8),[BitConverter]::ToUInt64($b,$off)) }
```

```text
VA=0x18044EEB8 SLOT=+0x0 Q=0x1800F5220
VA=0x18044EEC0 SLOT=+0x8 Q=0x1800E8370
VA=0x18044EEC8 SLOT=+0x10 Q=0x1800E8430
VA=0x18044EED0 SLOT=+0x18 Q=0x180075410
VA=0x18044EED8 SLOT=+0x20 Q=0x180043DA0
VA=0x18044EEE0 SLOT=+0x28 Q=0x1800870F0
VA=0x18044EEE8 SLOT=+0x30 Q=0x1803A00E0
VA=0x18044EEF0 SLOT=+0x38 Q=0x180130480
VA=0x18044EEF8 SLOT=+0x40 Q=0x1800F5210
VA=0x18044EF00 SLOT=+0x48 Q=0x1800A0670
VA=0x18044EF08 SLOT=+0x50 Q=0x1800A0630
VA=0x18044EF10 SLOT=+0x58 Q=0x1800A0630
VA=0x18044EF18 SLOT=+0x60 Q=0x180082CD0
```

The constructor that installs that vtable was dumped with:

```powershell
$ErrorActionPreference='Stop'; & 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1800451bc --stop-address=0x1800453f0 'C:\Windows\System32\twinui.dll'
```

Key observed lines:

```text
1800451c5: call   0x180045318
1800451ca: lea    rax,[rip+0x409d4f]        # 0x18044ef20
1800451d1: mov    QWORD PTR [rbx],rax
1800451d4: lea    rcx,[rbx+0xe0]
1800451db: lea    rax,[rip+0x409cd6]        # 0x18044eeb8
1800451e2: mov    QWORD PTR [rbx+0x18],rax
1800451e6: lea    rax,[rip+0x409cab]        # 0x18044ee98
1800451ed: mov    QWORD PTR [rbx+0x20],rax
1800451f1: lea    rax,[rip+0x409c78]        # 0x18044ee70
1800451f8: mov    QWORD PTR [rbx+0x58],rax
1800451fc: lea    rax,[rip+0x409c15]        # 0x18044ee18
180045203: mov    QWORD PTR [rbx+0x60],rax
180045207: lea    rax,[rip+0x409bda]        # 0x18044ede8
18004520e: mov    QWORD PTR [rbx+0x68],rax
180045212: lea    rax,[rip+0x409b9f]        # 0x18044edb8
180045219: mov    QWORD PTR [rbx+0x70],rax
```

A qword scan of the whole `.text` disassembly for direct calls found no `call 0x180043DA0` and no `call 0x180082CD0`; both are reached through vtables or dispatch thunks.

**Observation:** `0x180043DA0` is the `+0x20` slot of the vtable installed at twinui object offset `+0x18`. The same vtable's `+0x60` slot holds `0x180082CD0`.

**Inference:** The earlier “wide contiguous qword run” around `0x18044EED8` was an over-broad vtable/array span; the constructor proves the meaningful vtable start is `0x18044EEB8`.

**Unknown:** Which pcshell-visible interface, if any, uses vtable `0x18044EEB8` at runtime was not observed.

#### 12.10.3 Slot `+0x60` of `0x18044EEB8` is `IUnknown_QueryService`

Exact delay-import parse command for the thunk target RVA `0x606828` (from `0x180082CD0`: `mov rcx,[rcx-0x8]; jmp QWORD PTR [rip+0x583b4d] # 0x180606828`):

```powershell
$ErrorActionPreference='Stop'; $p='C:\Windows\System32\twinui.dll'; $b=[System.IO.File]::ReadAllBytes($p); $pe=[int64][BitConverter]::ToInt32($b,0x3C); $opt=$pe+24; $imageBase=[int64][BitConverter]::ToUInt64($b,$opt+24); $sizeOpt=[int64][BitConverter]::ToInt16($b,$pe+20); $secCount=[int64][BitConverter]::ToInt16($b,$pe+6); $secs=@(); for($i=0;$i -lt $secCount;$i++){ $o=$opt+$sizeOpt+$i*40; $rva=[int64][BitConverter]::ToInt32($b,$o+12); $rs=[int64][BitConverter]::ToInt32($b,$o+16); $pr=[int64][BitConverter]::ToInt32($b,$o+20); $secs+=[pscustomobject]@{RVA=$rva;VS=[int64][BitConverter]::ToInt32($b,$o+8);RS=$rs;PR=$pr} }; function RvaToOff([int64]$rva){ foreach($s in $secs){ if($rva -ge $s.RVA -and $rva -lt ($s.RVA+$s.VS)){ return [int64]($s.PR+($rva-$s.RVA)) } }; return -1 }; $targetRva=[int64]0x606828; $delayRva=[int64][BitConverter]::ToUInt32($b,($opt+216)); $delaySize=[int64][BitConverter]::ToUInt32($b,($opt+220)); $delayOff=RvaToOff $delayRva; for($d=$delayOff;$d -lt $delayOff+$delaySize-32;$d+=32){ $nameRva=[int64][BitConverter]::ToUInt32($b,[int]($d+4)); $iat=[int64][BitConverter]::ToUInt32($b,[int]($d+12)); $ilt=[int64][BitConverter]::ToUInt32($b,[int]($d+16)); if($nameRva -eq 0 -and $iat -eq 0 -and $ilt -eq 0){break}; if($nameRva -eq 0){continue}; $no=RvaToOff $nameRva; $dll='UNMAPPED'; if($no -ge 0){$ne=[Array]::IndexOf($b,[byte]0,[int]$no);$dll=[Text.Encoding]::ASCII.GetString($b,[int]$no,($ne-[int]$no))}; $to=RvaToOff $ilt; if($to -lt 0){continue}; $idx=[int64]0; for($e=$to;$e -lt $b.Length-8;$e+=8){$v=[uint64][BitConverter]::ToUInt64($b,[int]$e); if($v -eq 0){break}; $slot=$iat+$idx*8; if($slot -eq $targetRva){$sym='';if(($v -shr 63) -ne 0){$sym='ORDINAL_' + ($v -band [uint64]0xFFFF).ToString()}else{$nr=[int64]$v;$nn=RvaToOff $nr;if($nn -ge 0){$ns=[int]($nn+2);while($ns -lt $b.Length -and $b[$ns] -ne 0){$ns++};$sym=[Text.Encoding]::ASCII.GetString($b,($nn+2),($ns-($nn+2)))}}; 'MATCH IAT_RVA=0x{0:X} DLL={1} SYMBOL={2}' -f $targetRva,$dll,$sym; break}; $idx++} }
```

```text
MATCH IAT_RVA=0x606828 DLL=api-ms-win-shcore-comhelpers-l1-1-0.dll SYMBOL=IUnknown_QueryService
```

Decoded IIDs from the QI implementation:

```powershell
$ErrorActionPreference='Stop'; $p='C:\Windows\System32\twinui.dll'; $b=[System.IO.File]::ReadAllBytes($p); foreach($va in @(0x1804A4140,0x1804A45F0,0x1804A4600,0x1804A4610,0x1804A4620,0x1804A4630,0x1804A46F0,0x1804A4170,0x1804A41B0,0x1804A41C0,0x1804A41D0)){ $off=[int](0x446C00+([int64]$va-0x180448000)); $g=New-Object System.Guid (,[byte[]]$b[$off..($off+15)]); ('VA=0x{0:X} GUID={1}' -f $va,$g.ToString().ToUpperInvariant()) }
```

```text
VA=0x1804A4140 GUID=45B9A96A-A75E-486A-BE8F-12055BB1D55C
VA=0x1804A45F0 GUID=00000000-0000-0000-C000-000000000046
VA=0x1804A4600 GUID=FC4801A3-2BA9-11CF-A229-00AA003D7352
VA=0x1804A4610 GUID=94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90
VA=0x1804A4620 GUID=6D5140C1-7436-11CE-8034-00AA006009FA
VA=0x1804A4630 GUID=E67AD469-A445-4371-82A5-7A5CEFA85FC4
VA=0x1804A46F0 GUID=00000003-0000-0000-C000-000000000046
VA=0x1804A4170 GUID=CAECCF9D-10D6-4D55-9FC5-819AD14B2F33
VA=0x1804A41B0 GUID=FFF59320-DB70-4865-8FED-8B502D692F12
VA=0x1804A41C0 GUID=02C44CBF-3831-4038-AF3A-DDF1ADA2F4B6
VA=0x1804A41D0 GUID=4128EFBD-072B-4D9C-AD0F-37A7E12DD9AB
```

The QI function at `0x1800493D0` (slot `+0x0` of vtable `0x18044EF20`) was dumped with:

```powershell
$ErrorActionPreference='Stop'; & 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1800493d0 --stop-address=0x180049520 'C:\Windows\System32\twinui.dll'
```

Key observed lines:

```text
1800493e4: lea    rdx,[rip+0x45b205]        # 0x1804a45f0   ; IUnknown
180049414: lea    rdx,[rip+0x45b215]        # 0x1804a4630   ; E67AD469
18004941b: lea    r11,[r9+0x18]
180049428: lea    rdx,[rip+0x45b1f1]        # 0x1804a4620   ; 6D5140C1
180049443: lea    rcx,[r9+0x58]
180049475: lea    rax,[r11+0x8]             ; E67AD469 -> object+0x20
180049480: mov    QWORD PTR [r8],r9          ; IUnknown -> object+0
180049497: mov    QWORD PTR [r8],r11          ; IServiceProvider -> object+0x18
```

**Observation:** In this object family, `IID_IServiceProvider {FC4801A3-...}` returns `object+0x18`, whose vtable is `0x18044EEB8`; that vtable's `+0x60` resolves to the delay import `IUnknown_QueryService`. `IID_E67AD469` returns `object+0x20`, whose vtable is `0x18044EE98`.

**Inference:** `0x18044EEB8` has the expected `IServiceProvider`-style `QueryService` slot, but only for the twinui object family whose QI was inspected.

**Unknown:** No runtime evidence shows that pcshell's site pointer uses vtable `0x18044EEB8`; the observed fail-fast module is serviceprovider, and the site object's runtime vtable was not captured.

#### 12.10.4 Site-IID QI helper returns a different vtable family

A split-DWORD search found the site-IID comparison in `twinui.dll`:

```powershell
$ErrorActionPreference='Stop'; $d='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_disasm.txt'; foreach($pat in @('6aa9b945','a75e486a','be8f1205','5bb1d55c','45b9a96a')){ 'PATTERN=' + $pat; Select-String -LiteralPath $d -Pattern $pat | ForEach-Object { $_.Line.Trim() } | Select-Object -First 50 }
```

```text
PATTERN=6aa9b945
PATTERN=a75e486a
PATTERN=be8f1205
PATTERN=5bb1d55c
PATTERN=45b9a96a
180047390:	81 3a 6a a9 b9 45    	cmp    DWORD PTR [rdx],0x45b9a96a
```

The containing helper was dumped with:

```powershell
$ErrorActionPreference='Stop'; & 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x180047300 --stop-address=0x180047420 'C:\Windows\System32\twinui.dll'
```

Key observed lines:

```text
180047388: cmp    DWORD PTR [rdx],0x5fefbb8e
180047390: cmp    DWORD PTR [rdx],0x45b9a96a
18004739f: mov    eax,DWORD PTR [rip+0x45cd9f]        # 0x1804a4144
1800473a5: cmp    DWORD PTR [rdx+0x4],eax
1800473aa: mov    eax,DWORD PTR [rip+0x45cd98]        # 0x1804a4148
1800473b0: cmp    DWORD PTR [rdx+0x8],eax
1800473b5: mov    eax,DWORD PTR [rip+0x45cd91]        # 0x1804a414c
1800473bb: cmp    DWORD PTR [rdx+0xc],eax
1800473c0: lea    rax,[rcx+0x8]
1800473c4: mov    QWORD PTR [r8],rax
1800473c7: xor    eax,eax
```

A QI caller of that helper was observed at `0x180048BFA`:

```text
180048bf3: lea    rcx,[r9+0x58]
180048bf7: mov    rdx,r10
180048bfa: call   0x180047388
```

The function start `0x180048B80` is slot `+0x0` of vtable `0x18044F290`, and the constructor that installs that vtable is `0x180045484`:

```text
180045494: lea    rax,[rip+0x409df5]        # 0x18044f290
18004549b: mov    QWORD PTR [rbx],rax
1800454a9: lea    rax,[rip+0x409d58]        # 0x18044f208
1800454b0: mov    QWORD PTR [rbx+0x20],rax
1800454bf: lea    rax,[rip+0x409c82]        # 0x18044f148
1800454c6: mov    QWORD PTR [rbx+0x60],rax
```

The vtable actually returned for the site IID is therefore `object+0x58+0x8 = object+0x60`, installed as `0x18044F148`. Its slots were dumped with:

```powershell
$ErrorActionPreference='Stop'; $p='C:\Windows\System32\twinui.dll'; $b=[System.IO.File]::ReadAllBytes($p); $rdVA=[int64]0x180448000; $rdPR=[int64]0x446C00; foreach($start in @([int64]0x18044F148,[int64]0x18044F2B8)){ 'VTABLE_START=0x{0:X}' -f $start; for($va=$start;$va -le ($start+0x68);$va+=8){ $off=[int]($rdPR+($va-$rdVA)); ('VA=0x{0:X} SLOT=+0x{1:X} Q=0x{2:X}' -f $va,($va-$start),[BitConverter]::ToUInt64($b,$off)) } }
```

```text
VTABLE_START=0x18044F148
VA=0x18044F148 SLOT=+0x0 Q=0x1800F6050
VA=0x18044F150 SLOT=+0x8 Q=0x1800F0380
VA=0x18044F158 SLOT=+0x10 Q=0x1800F0400
VA=0x18044F160 SLOT=+0x18 Q=0x18009E810
VA=0x18044F168 SLOT=+0x20 Q=0x1803E2990
VA=0x18044F170 SLOT=+0x28 Q=0x18009E7B0
VA=0x18044F178 SLOT=+0x30 Q=0x1803E2A30
VA=0x18044F180 SLOT=+0x38 Q=0x18009E750
VA=0x18044F188 SLOT=+0x40 Q=0x1803E2B10
VA=0x18044F190 SLOT=+0x48 Q=0x18009E6F0
VA=0x18044F198 SLOT=+0x50 Q=0x1803E2AD0
VA=0x18044F1A0 SLOT=+0x58 Q=0x1803E2C10
VA=0x18044F1A8 SLOT=+0x60 Q=0x18009E690
VA=0x18044F1B0 SLOT=+0x68 Q=0x1803E2A90
VTABLE_START=0x18044F2B8
VA=0x18044F2B8 SLOT=+0x0 Q=0x1800F6050
VA=0x18044F2C0 SLOT=+0x8 Q=0x1800F0380
VA=0x18044F2C8 SLOT=+0x10 Q=0x1800F0400
VA=0x18044F2D0 SLOT=+0x18 Q=0x1800B8CD0
VA=0x18044F2D8 SLOT=+0x20 Q=0x1800B8CD0
VA=0x18044F2E0 SLOT=+0x28 Q=0x1800B8CD0
VA=0x18044F2E8 SLOT=+0x30 Q=0x1800B8CD0
VA=0x18044F2F0 SLOT=+0x38 Q=0x1800B8CD0
VA=0x18044F2F8 SLOT=+0x40 Q=0x1800B8CD0
VA=0x18044F300 SLOT=+0x48 Q=0x1800B8CD0
VA=0x18044F308 SLOT=+0x50 Q=0x1800B8CD0
VA=0x18044F310 SLOT=+0x58 Q=0x1800B8CD0
VA=0x18044F318 SLOT=+0x60 Q=0x1800B8CD0
VA=0x18044F320 SLOT=+0x68 Q=0x1800B8CD0
```

The `+0x60` target of the site-IID-returned vtable was dumped with:

```powershell
$ErrorActionPreference='Stop'; $p='C:\Windows\System32\twinui.dll'; $b=[System.IO.File]::ReadAllBytes($p); $pe=[int64][BitConverter]::ToInt32($b,0x3C); $opt=$pe+24; $imageBase=[int64][BitConverter]::ToUInt64($b,$opt+24); $sizeOpt=[int64][BitConverter]::ToInt16($b,$pe+20); $secCount=[int64][BitConverter]::ToInt16($b,$pe+6); $secs=@(); for($i=0;$i -lt $secCount;$i++){ $o=$opt+$sizeOpt+$i*40; $rva=[int64][BitConverter]::ToInt32($b,$o+12); $rs=[int64][BitConverter]::ToInt32($b,$o+16); $pr=[int64][BitConverter]::ToInt32($b,$o+20); $secs+=[pscustomobject]@{RVA=$rva;RS=$rs;PR=$pr} }; $pd=$secs|Where-Object {$_.RVA -eq 0x5C7000}; $target=[int64]0x18009E690; for($fo=[int64]$pd.PR;$fo -lt ([int64]$pd.PR+[int64]$pd.RS)-12;$fo+=12){ $s=[int64]$imageBase+[int64][BitConverter]::ToUInt32($b,[int]$fo); $e=[int64]$imageBase+[int64][BitConverter]::ToUInt32($b,[int]($fo+4)); if($target -ge $s -and $target -lt $e){ 'TARGET=0x{0:X} FUNC=0x{1:X}..0x{2:X} SIZE=0x{3:X}' -f $target,$s,$e,($e-$s); & 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=$('0x{0:X}' -f $s) --stop-address=$('0x{0:X}' -f $e) $p; break } }
```

```text
TARGET=0x18009E690 FUNC=0x18009E690..0x18009E6DF SIZE=0x4F

18009e690: cmp    QWORD PTR [rcx+0x48],0x0
18009e69a: mov    rbx,rdx
18009e6ab: test   rdx,rdx
18009e6b0: mov    rax,QWORD PTR [rdx]
18009e6b6: mov    rax,QWORD PTR [rax+0x8]
18009e6ba: call   QWORD PTR [rip+0x3f3b28]        # 0x1804921e8
18009e6c0: mov    rcx,QWORD PTR [rdi+0x48]
18009e6c4: mov    QWORD PTR [rdi+0x48],rbx
18009e6c8: test   rcx,rcx
18009e6d1: xor    eax,eax
18009e6dd: ret
```

**Observation:** The twinui site-IID QI helper returns `subobject+8`; for the inspected object that is vtable `0x18044F148`, whose `+0x60` slot is a one-argument pointer setter returning `S_OK`, not `IUnknown_QueryService` and not an E_INVALIDARG producer.

**Inference:** The twinui object family that implements the site IID does not, by itself, explain a four-argument `QueryService`-style call returning `0x80070057`. The `IUnknown_QueryService` slot found earlier belongs to a different (`IServiceProvider`) interface on the same object family.

**Unknown:** The actual module/object that implements pcshell's site pointer at runtime remains unresolved; no live vtable pointer was captured.

#### 12.10.5 Pcshell call ABI at `0x18028BAA0`

Exact command:

```powershell
$ErrorActionPreference='Stop'; & 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18028baa0 --stop-address=0x18028bb40 'C:\Windows\System32\twinui.pcshell.dll'
```

```text
18028baa6: mov    r9,QWORD PTR [rcx+0x18]
18028baaa: test   r9,r9
18028baaf: mov    ebx,0x8000ffff
18028bab4: mov    edx,0xb3
18028bad1: mov    rax,QWORD PTR [r9]
18028bad4: lea    rdx,[rcx-0x28]
18028bad8: neg    rdx
18028badb: lea    r8,[rcx+0x8]
18028badf: mov    rcx,r9
18028bae2: sbb    rdx,rdx
18028bae5: mov    rax,QWORD PTR [rax+0x60]
18028bae9: and    rdx,r8
18028baec: call   QWORD PTR [rip+0x2b7506]        # 0x180542ff8
18028baf2: mov    ebx,eax
18028baf4: test   eax,eax
18028baf8: mov    edx,0xb4
18028baff: xor    eax,eax
```

The memory operand at `0x180542FF8` is the CFG dispatch slot, not a function body; the target is `rax = [site_vtable+0x60]`. Under the Win64 ABI the observed arguments are approximately:

- `rcx = site`
- `rdx = (this != 0x28 ? this+8 : 0)`
- `r8  = this+8`
- `r9  = site`

**Observation:** `0x18028BAA0` does not generate `0x80070057`; it propagates the HRESULT from `[site_vtable+0x60]`. Null site yields `0x8000FFFF` with log id `0xB3`; failure yields log id `0xB4`.

**Inference:** The argument shape is compatible with a four-argument service/IID query but not with the one-argument setter at `0x18009E690`. The earlier pcshell-local candidate `0x18028AFB0` is a four-argument bounds-check that can return `0x80070057`, while the twinui `IServiceProvider` slot is `IUnknown_QueryService`; both remain static candidates only.

**Unknown:** The runtime value of `rax = [site_vtable+0x60]`, the runtime values of `this+8`, and the exact instruction that returned `hresult=0x80070057` were not observed.

#### 12.10.6 Decision

No minimal SDK-only fix was applied. The only fix options remain diagnostic-first and conditional: log the exact site pointer, its vtable `+0x60` target, and the HRESULT at the failing COM/QI/site path; apply a conditional change only if that diagnostic proves a specific defect in that path. Suppression of `RaiseFailFastException`, HRESULT rewriting, context mutation, broader fallback gating, interface synthesis, and unrelated IID proxying remain explicitly rejected.

**Verdict:** This pass refined the static map: `0x18044EED8` is slot `+0x20` of `0x18044EEB8`; that vtable's `+0x60` is `IUnknown_QueryService`; the twinui site-IID QI helper instead returns a vtable whose `+0x60` is a setter; and pcshell propagates the `+0x60` HRESULT without generating `0x80070057`. The dynamic callee and internal E_INVALIDARG origin are still unresolved. No live execution trace, Sandbox run, build, host `explorer.exe`, or Windows 8.1 shell success is claimed here.

### 12.11 Windows 8.1 explorer `IObjectWithSite` site-vtable ABI check (2026-11-25)

#### 12.11.1 Scope and baseline

This pass completed the focused read-only check on the canonical Windows 8.1 payload `sandbox\payload\explorer.exe`. No production source was edited, no build was run, no Sandbox was run, no host `explorer.exe` was launched, and no commit/push was made. Every PowerShell command used `$ErrorActionPreference = 'Stop'` and ran in the foreground. PE arithmetic used `[int64]` with `file_off = PointerToRawData + (VA - ImageBase - VirtualAddress)`.

Exact baseline command:

```powershell
$ErrorActionPreference = 'Stop'
$report = Get-Content 'docs\real-target-report.md'
$ledger = Get-Content 'docs\superpowers\plans\ledger-wrp81.md'
$src = Get-Content 'src\dllmain.cpp'
'REPORT_LINES=' + @($report).Count
'LEDGER_LINES=' + @($ledger).Count
'SECTION_12_11_COUNT=' + @($report | Where-Object { $_ -match '^## 12\.11' }).Count
'SUBSECTION_12_11_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.11\.' }).Count
'LEDGER_184_COUNT=' + @($ledger | Where-Object { $_ -match '^184: ' }).Count
'SOURCE_FORWARD=' + @($src | Where-Object { $_ -match 'real\(exceptionRecord, contextRecord, dwFlags\);' }).Count
'SOURCE_GATE_TERMS=' + @($src | Where-Object { $_ -match '80070057|E_INVALIDARG|RaiseFailFastException' }).Count
```

Exact observed output:

```text
REPORT_LINES=8752
LEDGER_LINES=276
SECTION_12_11_COUNT=0
SUBSECTION_12_11_COUNT=0
LEDGER_184_COUNT=0
SOURCE_FORWARD=1
SOURCE_GATE_TERMS=15
```

`SOURCE_FORWARD` here counts the literal log-and-forward call line; `SOURCE_GATE_TERMS` counts source lines containing any of the three terms. These are line counts, not the raw occurrence counts used in §12.10.

REA target identity observed before analysis: `path=C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\explorer.exe`, `sha256=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, provider `ghidra 12.2`, `architecture=x86_64`, `format=pe`.

#### 12.11.2 Explorer QI-result vtable: `SetSite` at `+0x18`, QI thunk at `+0x60`

Exact REA call:

```js
tools.rea.read_bytes({address:'0x140157f18',length:0x70})
```

Observed Evidence ID `ev_ea01eafb66d647f56b8ed6b70625c0007a2153235177396c7979dbb92b66a7c9`. Exact slot output used here:

```text
+0x0=0x00000001400bfd20
+0x8=0x00000001400bf1d0
+0x10=0x00000001400bfe60
+0x18=0x00000001400bffc0
+0x20=0x00000001400bf3a0
+0x28=0x00000001400bfd50
+0x30=0x00000001400bf200
+0x38=0x00000001400bfe90
+0x40=0x00000001400bf510
+0x48=0x00000001400bff20
+0x50=0x00000001400bf2c0
+0x58=0x00000001400bfec0
+0x60=0x00000001400bfd70
+0x68=0x00000001400bf220
```

Exact REA call:

```js
tools.rea.procedure_pseudo_code({procedure:'0x1400bffc0',detail:'complete'})
```

Observed Evidence ID `ev_b0f3cde8148255444c0db419b4bc6f56560dcb788c98e989a3f48f631528045c`; exact output:

```c
undefined8 FUN_1400bffc0(longlong param_1,undefined8 param_2)
{
  longlong *plVar1;
  code *pcVar2;
  undefined8 uVar3;

  plVar1 = *(longlong **)(param_1 + 0x38);
  if (plVar1 == (longlong *)0x0) {
    uVar3 = 0x80004005;
  }
  else {
    pcVar2 = *(code **)(*plVar1 + 0x18);
    _guard_check_icall(pcVar2);
    uVar3 = (*pcVar2)(plVar1,param_2);
  }
  return uVar3;
}
```

Exact REA call:

```js
tools.rea.procedure_assembly({procedure:'0x1400bffc0'})
```

Observed Evidence ID `ev_2eac357e2abb2350903f21a5f18d805a3d4483e9c1087f9619e36163d05cd05c`; exact key lines:

```text
0x1400bffcf: MOV RDI, qword ptr [RCX + 0x38]
0x1400bffd3: MOV RSI, RDX
0x1400bffde: MOV RBX, qword ptr [RAX + 0x18]
0x1400bffeb: MOV RDX, RSI
0x1400bffee: MOV RCX, RDI
0x1400bfff1: CALL RBX
0x1400bfff5: MOV EAX, 0x80004005
```

Exact REA calls for the `+0x60` target:

```js
tools.rea.procedure_pseudo_code({procedure:'0x1400bfd70',detail:'complete'})
tools.rea.procedure_assembly({procedure:'0x1400bfd70'})
```

Observed Evidence IDs `ev_9be8bf93a50c1d3695ec325f8e434bf2e05b3c352eaf2eac8e63065773827bb3` and `ev_7908d61253f938ad5b83ba0af8856ac42c8b47134bd88664709f41e05d98c57e`; exact outputs:

```c
void FUN_1400bfd70(longlong param_1)
{
  FUN_1400bfbd0(param_1 + -0x30);
  return;
}
```

```text
0x1400bfd70: SUB RCX, 0x30
0x1400bfd74: JMP 0x1400bfbd0
```

The tail-called target `FUN_1400bfbd0` was retained as Evidence `ev_d73830a5149cd83cccdea6152b78d37008da1f18c0ce44878072797f5f3b9e95`; its exact relevant lines are:

```c
puVar1 = *(undefined8 **)((longlong)param_1 + 0x38);
pcVar2 = *(code **)*puVar1;
iVar4 = (*pcVar2)(puVar1,param_2,param_3);
if (-1 < iVar4) {
  plVar3 = *param_3;
  HVar5 = QISearch(param_1,(LPCQITAB)&PTR_DAT_1400bfc70,param_2,param_3);
  if (HVar5 < 0) {
    *param_3 = (void *)0x0;
    iVar4 = -0x7fffbffe;
  }
```

**Observation:** The explorer vtable candidate `0x140157f18` has a two-argument `SetSite`-shaped method at `+0x18` and a three-argument `QueryInterface` thunk at `+0x60` (`rcx=subobject`, `rdx=IID*`, `r8=void**` retained through the tail jump).

**Inference:** If a pcshell site pointer used this exact vtable, pcshell's `[site_vtable+0x60]` call would land on a QI thunk rather than a setter/service method. That is a real ABI mismatch for that conditional identity.

**Unknown:** No runtime site pointer was captured, so this does not prove that the failing site used `0x140157f18`.

#### 12.11.3 Installation of that vtable as the `IObjectWithSite` subobject

Exact REA call:

```js
tools.rea.procedure_pseudo_code({procedure:'0x1400bec70',detail:'complete'})
```

Observed Evidence ID `ev_bd1262dd960152c644d4675a967e03733dace2025395bb45e4f64973cdc4a438`; exact relevant lines:

```c
*param_1 = &PTR_FUN_140157e68;
param_1[1] = &PTR_FUN_140157f18;
param_1[2] = &PTR_FUN_140157eb0;
param_1[3] = &PTR_FUN_140157ed0;
param_1[4] = &PTR_FUN_140157f40;
param_1[5] = &PTR_FUN_140157ef8;
param_1[6] = &PTR_FUN_140157f78;
(*pcVar1)(puVar2,&DAT_140072568,param_1 + 8);
```

Exact REA call:

```js
tools.rea.procedure_assembly({procedure:'0x1400bec70'})
```

Observed Evidence ID `ev_1a3d371d16d056b22a80a2e00cf54b2b486227c93702d3380a0385715b729533`; exact key lines:

```text
0x1400bec85: LEA RAX, [0x140157e68]
0x1400bec9d: LEA RAX, [0x140157f18]
0x1400becab: LEA RAX, [0x140157eb0]
0x1400becb9: LEA RAX, [0x140157ed0]
0x1400becc4: LEA RAX, [0x140157f40]
0x1400beccf: LEA RAX, [0x140157ef8]
0x1400becda: LEA RAX, [0x140157f78]
0x1400bed11: LEA RDX, [0x140072568]
```

`DAT_140072568` was read back as evidence `ev_e45f45b98d66bb1d72c3873cf0a3759b8c081bb7c80a1a7677b732003e7a9815`: bytes `a30148fca92bcf11a22900aa003d7352`, i.e. `IID_IObjectWithSite` `{FC4801A3-2BA9-11CF-A229-00AA003D7352}`.

**Observation:** Explorer installs vtable `0x140157f18` at object offset `+0x8` and QI's `IID_IObjectWithSite` into `param_1 + 8`.

**Inference:** Explorer can supply an `IObjectWithSite` subobject whose site setter is two-argument and whose `+0x60` slot is QI-shaped. This supports the user's ABI-mismatch hypothesis only conditionally.

**Unknown:** The QI result is not observed being stored into pcshell's `this+0x18`.

#### 12.11.4 Pcshell call ABI refined from retained Evidence

Exact REA call:

```js
tools.rea.get_evidence_bundle({detail:'records',filters:{evidence_id:'ev_94116beb67b27176f82fe80d281f5a1707347b81ca0cfd0d6df57b4e788a0088'},offset:0,limit:1})
```

Observed operation `procedure_pseudo_code`, parameters `{procedure:'0x18028baa0'}`. Exact key output:

```c
plVar1 = *(longlong **)(param_1 + 0x18);
if (plVar1 == (longlong *)0x0) {
  iVar2 = -0x7fff0001;
  uVar3 = 0xb3;
}
else {
  iVar2 = (**(code **)(*plVar1 + 0x60))(plVar1,-(ulonglong)(param_1 != 0x28) & param_1 + 8U);
  if (-1 < iVar2) {
    return 0;
  }
  uVar3 = 0xb4;
}
```

Exact REA call:

```js
tools.rea.get_evidence_bundle({detail:'records',filters:{evidence_id:'ev_b4d43ad0c34b80849f484278dbc16863607f84626b918c29a22a8b45c23889dd'},offset:0,limit:1})
```

Observed operation `procedure_assembly`, parameters `{procedure:'0x18028baa0'}`. Exact key lines:

```text
0x18028baa6: MOV R9, qword ptr [RCX + 0x18]
0x18028bad1: MOV RAX, qword ptr [R9]
0x18028bad4: LEA RDX, [RCX + -0x28]
0x18028bad8: NEG RDX
0x18028badb: LEA R8, [RCX + 0x8]
0x18028badf: MOV RCX, R9
0x18028bae2: SBB RDX, RDX
0x18028bae5: MOV RAX, qword ptr [RAX + 0x60]
0x18028bae9: AND RDX, R8
0x18028baec: CALL qword ptr [0x180542ff8]
```

**Observation:** Ghidra models the indirect call as **two semantic arguments**: `site` and `(this != 0x28 ? this+8 : 0)`. The raw `r8=this+8` is an intermediate used to compute `rdx`; raw `r9=site` is the just-loaded site pointer. The CFG slot `0x180542FF8` was previously documented as `jmp rax`, so those register values are preserved but are not proven to be intentional extra arguments.

**Inference:** §12.10.5's "compatible with a four-argument service/IID query" should be treated as a raw-register observation, not a proven four-argument ABI. For the conditional explorer-vtable case, a three-argument QI thunk at `+0x60` would see `rdx` as an IID pointer and `r8` as an output-pointer slot, both derived from pcshell's `this+8`; that is incompatible with a setter-style call.

**Unknown:** The runtime callee at `[site_vtable+0x60]` was not captured.

#### 12.11.5 Private site IID and explorer QI tables

Exact REA call:

```js
tools.rea.get_evidence_bundle({detail:'records',filters:{evidence_id:'ev_978553991fabef02f7624b44a6d0c85a040a70633a81670dece346fdcbab6294'},offset:0,limit:1})
```

Observed operation `procedure_pseudo_code`, parameters `{procedure:'0x18028c0d0'}`. Exact key output:

```c
pcVar1 = *(code **)(*param_2 + 0x18);
FUN_180065834(param_1 + 0x18);
iVar2 = (*pcVar1)(param_2,&DAT_1805a8c78,&DAT_1805a8c78,param_1 + 0x18);
if (-1 < iVar2) {
  return 0;
}
uVar3 = 0xad;
```

`DAT_1805a8c78` is the private site IID `{45B9A96A-A75E-486A-BE8F-12055BB1D55C}` (Evidence `ev_872ba73fde14a9ca2109984907521ff2719a8c0673123106bbfd15cba9d92425`). Prior bounded raw searches in `sandbox\payload\explorer.exe` for the full GUID and split DWORD patterns were complete with `searched=2497616`, skipped `.imrsiv` `4096` bytes, and `matches":[]` for Evidence IDs `ev_165ad1fa7887bd9c3bf821b0e7730f4ca74ff939889ca77f6e973aa87738af3e`, `ev_171516ca5793a9b6adc61bffd541bced5e3f2e9289bec1f53da4c3d8db909492`, `ev_1835df33e93ad565f71d4d6fa6d1eacfa779a47bdfa71f110eaa6350bba852f8`, `ev_80610f80d613b906de2cd2db18e85a02f1d9c26a3dff2313af204878e4bd06ab`, `ev_b3d41ef033fcd258dfac6d88fa37a791e2e9a5969aa852d295d00244318613a7`, and `ev_e98074e8b59d10f56f989123a7c7893b67b1164e142b9340e5dc1166a309f688`.

Exact REA calls for explorer QI tables:

```js
tools.rea.read_bytes({address:'0x14007b020',length:0x40})
tools.rea.read_bytes({address:'0x1400bfc70',length:0x120})
tools.rea.read_bytes({address:'0x1400fbc90',length:16})
tools.rea.procedure_pseudo_code({procedure:'0x1400fbc10',detail:'complete'})
```

Observed Evidence IDs and decoded results:

- `ev_3ff80c403af0ffc7943b75a85bab7eebfe7fedfb72d8c9243e14bc65c605e56c`: global QITAB at `0x14007b020`; `piid` values `0x14007b090`, `0x140072568`, `0x140058d00`, `0x14007be90` with offsets `0`, `8`, `0x20`, `0x28`.
- `ev_f949476a0caf77bf1c27fee845de287956eea922b2d70e100fe76b660f5b39bc`: `0x14007b090` = `{24DC8744-513E-4075-BC22-D5BC82DB7C87}`.
- `ev_08f4b86a4512630f1abe57ab02570f5b48733db7fb9c7b3baaa87f0a11e8c055`: `0x140072568` = `{FC4801A3-2BA9-11CF-A229-00AA003D7352}` (`IObjectWithSite`).
- `ev_039397373c0208974869356737c1c2c59ca80cde619699d787e288d97dfac825`: `0x140058d00` = `{2A5D0D1F-B60F-4CF7-8846-EFBFE3787DA8}`.
- `ev_b0d316b3ac93c657542b2a87a1f4ea9ca5b584f34912e1a102289ed0351dcee7`: `0x14007be90` = `{00000122-0000-0000-C000-000000000046}`.
- `ev_434b248ae342bcf6d300666aa338866088f4fe5941b253da766bec1df4a357ba`: local QITAB at `0x1400bfc70`; decoded IIDs were `IObjectWithSite`, `{BCFCE0A0-EC17-11D0-8D10-00A0C90F2719}`, `{000214F4-0000-0000-C000-000000000046}`, `{000214E4-0000-0000-C000-000000000046}`, `{000214E8-0000-0000-C000-000000000046}`, `{1C9CD5BB-98E9-4491-A60F-31AACC72B83C}`, `{7690AA79-F8FC-4615-A327-36F7D18F5D91}`, `{649E2263-DC09-466F-9D66-3EB133EE8F81}`, and `{6D5140C1-7436-11CE-8034-00AA006009FA}`.
- `ev_54d264c1bc761d48263f85f7efe2cd810b1e36f5bdc2b50657b963875bd0ac90`: `DAT_1400fbc90` = `{23710692-92E0-4A33-A781-A81596A4CD7D}`.
- `ev_b9062d04df461c426ece41ed010634730726fe09d525fdc8c519ff8b92091ec8`: `FUN_1400fbc10` compares `DAT_140073ce8` (`IServiceProvider`) then `DAT_1400fbc90`, and delegates otherwise to `FUN_1400fbab8(param_1 + 0x10,param_2,param_3)`.

None of these decoded explorer QI IIDs is `{45B9A96A-A75E-486A-BE8F-12055BB1D55C}`.

**Observation:** Explorer's observed QI tables and helper contain `IObjectWithSite`, `IServiceProvider`, and shell-specific IIDs, but not pcshell's private site IID.

**Inference:** Explorer alone is not shown to implement the private interface that pcshell QI's into `this+0x18`; the site is more likely from a module that does implement that IID, but this remains inference only.

**Unknown:** Absence of literal GUID bytes does not prove absence of a runtime-computed implementation.

Exact REA call for the retained pcshell local E_INVALIDARG candidate:

```js
tools.rea.get_evidence_bundle({detail:'records',filters:{evidence_id:'ev_a11c50043ce1183bce617747692fcd7680bad6b3720a15c6c7a7e053c4e03553'},offset:0,limit:1})
```

Observed operation `procedure_pseudo_code`, parameters `{procedure:'0x18028afb0'}`. Exact output:

```c
undefined8 FUN_18028afb0(longlong param_1,uint param_2,undefined8 param_3,undefined8 *param_4)
{
  *param_4 = 0;
  if ((ulonglong)param_2 <
      (ulonglong)(*(longlong *)(param_1 + 0x18) - *(longlong *)(param_1 + 0x10) >> 3)) {
    puVar1 = *(undefined8 **)(*(longlong *)(param_1 + 0x10) + (ulonglong)param_2 * 8);
    uVar2 = (**(code **)*puVar1)(puVar1,param_3,param_4);
    return uVar2;
  }
  return 0x80070057;
}
```

**Observation:** `FUN_18028AFB0` is a static four-argument bounds-check that can return `0x80070057`; it remains unconnected to the observed failing call.

#### 12.11.6 Decision

The user's hypothesis is **partially supported statically but not established as the fail-fast cause**. It is now proven that Windows 8.1 explorer has an `IObjectWithSite` subobject with `SetSite` at `+0x18` and a QI thunk at `+0x60`, and that pcshell calls `[site_vtable+0x60]` as a two-argument site method. If pcshell's `this+0x18` were that explorer subobject, the ABI would mismatch. It is not proven that the runtime site pointer was that subobject, and the private site IID QI does not resolve to explorer in the observed static data.

No minimal SDK-only fix is proposed and no code change was made. The `RaiseFailFastException` hook remains log-and-forward: `real(exceptionRecord, contextRecord, dwFlags);`. Suppression, HRESULT rewriting, context mutation, broader fallback gating, interface synthesis, unrelated IID proxying, builds, Sandbox runs, host `explorer.exe` launches, commits, pushes, and Windows 8.1 shell-success claims remain out of scope.

REA cleanup exact results:

```text
export_evidence_bundle(path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_evidence_explorer_site_abi_20261125.json", overwrite=true) -> {"bytes":10369200,"records":515,"unknowns":0}
close_binary(snapshot_path="C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_rea_snapshot_explorer_site_abi_20261125.json", overwrite=true) -> {"bytes":948726,"primitive_entries":0,"workflow_entries":0,"evidence_records":163}
binary_session({detail:"summary"}) -> open=false, evidence_records=515, unknown_revisions=0, unknown_heads=0, cleanup_pending=false, persistence="memory", retained_representation_bytes=69144086
```

#### 12.11.7 Final verification

Exact final PowerShell verification command:

```powershell
$ErrorActionPreference = 'Stop'
$report = Get-Content 'docs\real-target-report.md'
$ledger = Get-Content 'docs\superpowers\plans\ledger-wrp81.md'
$src = Get-Content 'src\dllmain.cpp'
'REPORT_LINES=' + @($report).Count
'LEDGER_LINES=' + @($ledger).Count
'SECTION_12_11_COUNT=' + @($report | Where-Object { $_ -match '^### 12\.11 ' }).Count
'SUBSECTION_12_11_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.11\.' }).Count
'LEDGER_184_COUNT=' + @($ledger | Where-Object { $_ -match '^184: ' }).Count
'SOURCE_FORWARD=' + @($src | Where-Object { $_ -match 'real\(exceptionRecord, contextRecord, dwFlags\);' }).Count
'SOURCE_GATE_TERMS=' + @($src | Where-Object { $_ -match '80070057|E_INVALIDARG|RaiseFailFastException' }).Count
'FINAL_PLACEHOLDER_COUNT=' + @($report | Where-Object { $_ -match 'Final verification command and output will be appended' }).Count
'REA_CLEANUP_RECORD_COUNT=' + @($report | Where-Object { $_ -match 'binary_session\(\{detail:"summary"\}\).*open=false' }).Count
```

Exact observed output:

```text
REPORT_LINES=9098
LEDGER_LINES=278
SECTION_12_11_COUNT=1
SUBSECTION_12_11_COUNT=7
LEDGER_184_COUNT=1
SOURCE_FORWARD=1
SOURCE_GATE_TERMS=15
FINAL_PLACEHOLDER_COUNT=1
REA_CLEANUP_RECORD_COUNT=1
```

`FINAL_PLACEHOLDER_COUNT=1` was observed at that moment because the unanchored pattern also matched the literal regex text inside the command block being inserted; the standalone placeholder line was replaced by this block. The post-replacement check below uses an anchored pattern and observed `PLACEHOLDER_LINE_COUNT=0`. `REA_CLEANUP_RECORD_COUNT=1` confirms the cleanup text in §12.11.6. `SOURCE_FORWARD=1` and `SOURCE_GATE_TERMS=15` match the §12.11.1 baseline, so `src\dllmain.cpp` was unchanged by this documentation-only pass.

Exact post-replacement PowerShell verification command:

```powershell
$ErrorActionPreference = 'Stop'
$report = Get-Content 'docs\real-target-report.md'
$ledger = Get-Content 'docs\superpowers\plans\ledger-wrp81.md'
$src = Get-Content 'src\dllmain.cpp'
'REPORT_LINES=' + @($report).Count
'LEDGER_LINES=' + @($ledger).Count
'SECTION_12_11_COUNT=' + @($report | Where-Object { $_ -match '^### 12\.11 ' }).Count
'SUBSECTION_12_11_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.11\.' }).Count
'LEDGER_184_COUNT=' + @($ledger | Where-Object { $_ -match '^184: ' }).Count
'SOURCE_FORWARD=' + @($src | Where-Object { $_ -match 'real\(exceptionRecord, contextRecord, dwFlags\);' }).Count
'SOURCE_GATE_TERMS=' + @($src | Where-Object { $_ -match '80070057|E_INVALIDARG|RaiseFailFastException' }).Count
'PLACEHOLDER_LINE_COUNT=' + @($report | Where-Object { $_ -match '^Final verification command and output will be appended after the ledger entry is written\.$' }).Count
'FINAL_VERDICT_COUNT=' + @($report | Where-Object { $_ -match '^\*\*Verdict:\*\* The documentation pass is complete\.' }).Count
'REA_CLEANUP_RECORD_COUNT=' + @($report | Where-Object { $_ -match 'binary_session\(\{detail:"summary"\}\).*open=false' }).Count
```

Exact observed output, recorded immediately before this post-replacement block was appended:

```text
REPORT_LINES=9146
LEDGER_LINES=278
SECTION_12_11_COUNT=1
SUBSECTION_12_11_COUNT=7
LEDGER_184_COUNT=1
SOURCE_FORWARD=1
SOURCE_GATE_TERMS=15
PLACEHOLDER_LINE_COUNT=0
FINAL_VERDICT_COUNT=1
REA_CLEANUP_RECORD_COUNT=1
```

Exact fresh REA call after the PowerShell verification:

```js
const r = await tools.rea.binary_session({detail:'summary'});
const s = r.result;
return {open:s.open, evidence_records:s.investigation?.evidence_records, unknown_revisions:s.investigation?.unknown_revisions, unknown_heads:s.investigation?.unknown_heads, cleanup_pending:s.cleanup_pending, persistence:s.investigation?.persistence, retained_representation_bytes:s.investigation?.retained_representation_bytes};
```

Exact observed output:

```json
{"open":false,"evidence_records":515,"unknown_revisions":0,"unknown_heads":0,"cleanup_pending":false,"persistence":"memory","retained_representation_bytes":69144086}
```

**Verdict:** The documentation pass is complete. `docs\real-target-report.md` contains §12.11 with seven subsections and the final verification record; `docs\superpowers\plans\ledger-wrp81.md` contains ledger entry `184`; `src\dllmain.cpp` remains unchanged; and the REA target is closed with no cleanup pending. No build, Sandbox run, host `explorer.exe` launch, commit, push, production-source edit, or Windows 8.1 shell-success claim was made.

### 12.12 Site-vtable ABI probe outcome: negative runtime result and static call-site evidence (2026-11-25)

#### 12.12.1 Scope, binding ruling, and exact command provenance

This is a documentation-only pass. Only `docs\real-target-report.md` and `docs\superpowers\plans\ledger-wrp81.md` are changed; no source file, Makefile, `wrp81.def`, test, or build output was edited; no build, Sandbox run, `explorer.exe` launch, commit, push, subagent, or new REA analysis was performed. Every command quoted below is a transcription of an already-observed command from `reports/task-1-report.md`, `reports/task-2-report.md`, `reports/task-3-report.md`, and `reports/task-4-report.md`, or an already-collected controller REA command whose target was closed cleanly before this pass. The PowerShell verification for this pass is quoted in §12.12.7.

The controller's binding ruling supersedes the original Task 5 brief: Task 4 completed the build and the authorized disposable Sandbox run, but the probe hook never fired (`SITE_PROBE_LINE_COUNT=0`). No `target_fn=<module>+0x<RVA>` was captured, so the brief's REA-on-logged-target step is impossible. No logged target is invented, the fail-fast `hresult=0x80070057` is not substituted for a probe result, and the root cause is not claimed to be proven. In place of a runtime target, this section records the controller's static REA evidence from the call-site function `FUN_18028baa0` at `twinui.pcshell.dll+0x28BAA0`, which contains the patched call at `+0x28BAEC`.

#### 12.12.2 TDD, rel32 ruling, and build evidence

Task 1 RED: exact command (foreground, `$ErrorActionPreference = 'Stop'`, workspace root):

```powershell
$ErrorActionPreference = 'Stop'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' wrp81.dll | Out-Null
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_pcshell_site_probe.exe | Out-Null
& '.\tools\test_pcshell_site_probe.exe'
'RED_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```text
FAIL: missing Wrp81FormatSiteProbeDiagnostic export
SITE_PROBE_TEST_EXIT=1
RED_EXIT=1
```

A forced rebuild observed `COMPILE_EXIT=0` with `C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_pcshell_site_probe.exe tools/test_pcshell_site_probe.cpp` and no warnings.

Task 2 partial GREEN used the same command and observed:

```text
FAIL: missing Wrp81InstallSiteProbe export
SITE_PROBE_TEST_EXIT=1
RED_EXIT=1
```

The out-of-tree helper harness (`verify_task2_helpers.cpp`) observed `COMPILE_EXIT=0`, `FORMATTER_USED=198`, `REPLACEMENT=E80F55D77F90`, `REL32=0x7FD7550F LANDING=0x0000000200001000 STUB=0x00007FFA00001000`, and `HARNESS_EXIT=0`; this already showed the original stub literal could not be reached by `E8 rel32`.

Rel32 ruling (controller, exact check at next-instruction address `0x18028BAF1`): `0x1802900000 delta=0x168267450F fits=False`, `0x180290000 delta=0x450F fits=True`, `0x7FFA00001000 delta=0x7FF87FD7550F fits=False`. The original test stub `0x7FFA00001000` was unreachable; the first correction `0x1802900000` was also unreachable; the final `0x180290000` is reachable from `0x18028BAF1` with delta `0x450F`. The Task 3 carried-literal attempt observed `FAIL: patch builder rel32 target`, `REL32=0x8267450F`, `LANDING=0x102900000`, then the corrected test observed `SITE_PROBE_TEST_EXIT=0`, `RED_EXIT=0`, `FORMATTER_USED=198`, with the full line `wrp81: site-probe site=0x0000000000001111 vtable=0x0000000000002222 target_fn=twinui.pcshell.dll+0x28BC10 target=0x000000018028BC10 arg2=0x0000000000003333 arg3=0x0000000000004444 -> hr=0x80070057`. That line is a formatter unit-test result, not a runtime site-probe capture.

Task 4 build command (exact):

```powershell
$ErrorActionPreference = 'Stop'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools | Out-Null
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload | Out-Null
'BUILD_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```text
PATCH: TLS_PATCH=OK tls_rva=0x21D40 callbacks_rva=0x2F000 callbacks_va=0x37A89F000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
BUILD_EXIT=0
```

SHA-256: `wrp81.dll` and `sandbox\payload\wrp81.dll` = `1551827739086F292BC25F8262447175BDF50A7AAE02AE6A0D59B6F59CBBAB9F`; `explorer_wrp.exe` and `sandbox\payload\explorer.exe` = `28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`. Payload copies were byte-identical, so the missing probe line is not explained by a stale payload.

#### 12.12.3 Sandbox evidence and the negative probe result

The authorized disposable Sandbox command ran in the foreground with timeout 900000 ms; no shell-level background operator and no host `explorer.exe` launch:

```powershell
$ErrorActionPreference = 'Stop'
$wsb = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb'
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id
$p.WaitForExit()
'SANDBOX_COMPLETE=' + $p.HasExited
'SANDBOX_EXIT=' + $p.ExitCode
```

Exact observed output: `SANDBOX_LAUNCH_PID=13328`, `SANDBOX_COMPLETE=True`, `SANDBOX_EXIT=0`.

Verification command (exact):

```powershell
$ErrorActionPreference = 'Stop'
$out = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output'
$summary = Get-Content -LiteralPath (Join-Path $out 'sandbox_summary.txt')
$log = Get-Content -LiteralPath (Join-Path $out 'wrp81.log')
'GUARD_FAIL_NOT_SANDBOX_COUNT=' + @($summary | Where-Object { $_ -match 'GUARD_FAIL_NOT_SANDBOX=1' }).Count
'RUN_COMPLETE_COUNT=' + @($summary | Where-Object { $_ -match '^RUN_COMPLETE=1$' }).Count
'SITE_PROBE_INSTALLED_COUNT=' + @($log | Where-Object { $_ -match 'site-probe installed' }).Count
'SITE_PROBE_LINE_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: site-probe site=' }).Count
$log | Where-Object { $_ -match 'wrp81: site-probe site=' } | Select-Object -First 8
```

Exact observed output:

```text
GUARD_FAIL_NOT_SANDBOX_COUNT=0
RUN_COMPLETE_COUNT=1
SITE_PROBE_INSTALLED_COUNT=1
SITE_PROBE_LINE_COUNT=0
```

The `Select-Object -First 8` portion emitted nothing. Zero lines contained `-> hr=0x80070057`; no `target_fn=<module>+0x<RVA>` and no `[site_vtable+0x60]` target address were captured. The only probe-related line (log line 188 of 354) is:

```text
[pid=5080 tid=4328] wrp81: site-probe installed stub=00007ffaecab0000
```

Immediately preceding log records were `ntuser-destroy hwnd=... class=WorkerW caller=0x7FFADC9FF914` with `twinui.pcshell.dll+0x1CF914/+0x1D1404/+0x1D0446/+0x1C2EA6`, then `ntuser-destroy ... class=WindowManagementEvents` with `twinui.dll+0x120F3D`. The wrapped explorer then failed on a serviceprovider thread:

```text
[pid=5080 tid=3792] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=00000000076efb70
```

WER/Application Error: `Exception code: 0x80270233`, `Faulting module name: wrp81.dll`, `Fault offset: 0x00000000000035f0`. Fail-fast stack frames: `[1]=windows.immersiveshell.serviceprovider.dll+0x66260`, `[2]=+0x65E8B`, `[3]=+0x9754`, `[4]=+0x8901`, `[5]=+0x25444`, `[6]=+0x24F30`, `[7]=KERNEL32.DLL+0x17124`, `[8]=ntdll.dll+0x4CC91`. There is no pcshell frame in the fail-fast stack. This `0x80070057` is a fail-fast argument produced on that serviceprovider thread; it is not a probed site-call result and must not be substituted for one.

Artifact summary: `wrp81.log` 120742 bytes / 354 lines; `CAPTURE_ERROR=0`, `CAPTURE_BYTES=4705974`, `LOG_COPY_BYTES=120742`, `TARGET_STOPPED=0_ALREADY_EXITED`, `RUN_COMPLETE=1`, `SHUTDOWN_EXIT=0`.

#### 12.12.4 Static REA evidence from the call-site function and CFG-dispatch ABI confirmation

These REA calls were already executed by the controller; the log-target step of the original brief was skipped because no target was captured. Exact command shapes and results (Code Mode `execute` with REA tools):

```js
tools.rea.binary_session({})
```

Observed `open=false`, `evidence_records=515`, `cleanup_pending=false`.

```js
tools.rea.open_binary({path:"C:\\Windows\\System32\\twinui.pcshell.dll", provider_id:"ghidra", snapshot_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_rea_snapshot_pcshell_20261125.json"})
```

Observed SHA-256 `5b741c5bc9b0a74efaa19a292573bcaad570e5532a63b0082e93fab4e1d12142`, format `pe`, architecture `x86_64`.

```js
tools.rea.binary_overview({})
```

Evidence `ev_f0872e03c8b82c1461ce57f03e32632ca3dae99f156c310aabe6155898c64da3`: `image_base=0x180000000`, `procedure_count=31446`, `.text` `0x180001000..0x1804f8000`.

```js
tools.rea.resolve_containing_procedure({address:"0x18028baec"})
```

Evidence `ev_877c7e0a73bf6fad009f04751c342f39280c69cd4258ef1019fb83350d365ba4`: containing procedure `FUN_18028baa0` at `0x18028baa0`, body `0x18028baa0..0x18028bb06`, 103 bytes.

```js
tools.rea.procedure_pseudo_code({procedure:"0x18028baa0", detail:"complete"})
```

Evidence ID `ev_94116beb67b27176f82fe80d281f5a1707347b81ca0cfd0d6df57b4e788a0088`, the same deterministic ID already cited in ledger 184, not a new record. Exact output:

```c
int FUN_18028baa0(longlong param_1)
{
  longlong *plVar1;
  int iVar2;
  undefined8 uVar3;
  undefined8 unaff_retaddr;

  plVar1 = *(longlong **)(param_1 + 0x18);
  if (plVar1 == (longlong *)0x0) {
    iVar2 = -0x7fff0001;
    uVar3 = 0xb3;
  }
  else {
    iVar2 = (**(code **)(*plVar1 + 0x60))(plVar1,-(ulonglong)(param_1 != 0x28) & param_1 + 8U);
    if (-1 < iVar2) {
      return 0;
    }
    uVar3 = 0xb4;
  }
  FUN_180062024(unaff_retaddr,uVar3,"pcshell\\twinui\\penworkspace\\broker\\lib\\discoverbroker.cpp",iVar2);
  return iVar2;
}
```

The decompiler also emits `/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */`.

```js
tools.rea.procedure_assembly({procedure:"0x18028baa0"})
```

Evidence `ev_b4d43ad0c34b80849f484278dbc16863607f84626b918c29a22a8b45c23889dd`, also already cited in ledger 184. Key lines: `0x18028baa6 MOV R9,[RCX+0x18]`, `0x18028baaf MOV EBX,0x8000ffff`, `0x18028bad1 MOV RAX,[R9]`, `0x18028bad4 LEA RDX,[RCX+-0x28]`, `0x18028bad8 NEG RDX`, `0x18028badf MOV RCX,R9`, `0x18028bae2 SBB RDX,RDX`, `0x18028bae5 MOV RAX,[RAX+0x60]`, `0x18028bae9 AND RDX,R8`, `0x18028baec CALL qword ptr [0x180542ff8]`, `0x18028baf2 MOV EBX,EAX`, `0x18028baf4 TEST EAX,EAX`, `0x18028baf6 JNS 0x18028baff`, `0x18028baf8 MOV EDX,0xb4`, `0x18028baff XOR EAX,EAX`, `0x18028bb06 RET`.

```js
tools.rea.procedure_callers({procedure:"0x18028baa0", detail:"complete"})
```

Evidence `ev_622795330e5d7c452d7498915b89b26bb26e9b406aad19366620396cc437c4b8`: `normalized_result=[]` with `relationship_coverage.discovery.callers.status="unknown"`; only resolved direct call references were returned, computed/indirect callers are unknown.

```js
tools.rea.read_bytes({address:"0x180542ff8", length:16})
```

Evidence `ev_6320a3f6b223f47fb61ed44648fcb2463e3cf5bb62a8909cb7f605692bc57454`: `bytes_hex="f0131680010000000000000000000000"` with loader fixups applied, i.e. pointer `0x1801613f0`. `tools.rea.inspect_address_context({address:"0x180542ff8"})` reported name `PTR__guard_dispatch_icall_180542ff8`.

Static ABI reading: the patched site loads `site=[this+0x18]`, then `[site_vtable+0x60]` into `RAX`, computes two semantic arguments while `R8`/`R9` are intermediates/leftovers, and dispatches through the CFG indirection at `0x180542ff8` -> `0x1801613f0`. The failure path logs with line id `0xb4` and source string `pcshell\twinui\penworkspace\broker\lib\discoverbroker.cpp`; the NULL-site path returns `0x8000FFFF` with line id `0xb3`. No `0x80070057` immediate appears in this function.

REA cleanup exact calls and outputs:

```text
export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_evidence_pcshell_callsite_20261125.json", overwrite:true}) -> {"bytes":10390998,"records":519,"unknowns":0}
close_binary({snapshot_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_rea_snapshot_pcshell_callsite_20261125.json", overwrite:true}) -> {"bytes":8803233,"primitive_entries":3,"workflow_entries":0,"evidence_records":277}
```

#### 12.12.5 Observation / Inference / Unknown labels

**Observation:** Task 1 RED hit `missing Wrp81FormatSiteProbeDiagnostic export`; Task 2 partial GREEN hit `missing Wrp81InstallSiteProbe export`; Task 3 full GREEN observed `SITE_PROBE_TEST_EXIT=0`, `RED_EXIT=0`, `FORMATTER_USED=198`. The original stub `0x7FFA00001000` and first correction `0x1802900000` were unreachable; `0x180290000` was reachable with delta `0x450F`. Build `BUILD_EXIT=0` with patch markers `TLS_PATCH=OK`, `FORCE_INTEGRITY cleared=1`, `IMPORT_PATCH=OK`, `ALL_OK`; Sandbox `SANDBOX_LAUNCH_PID=13328`, `SANDBOX_COMPLETE=True`, `SANDBOX_EXIT=0`; `GUARD_FAIL_NOT_SANDBOX_COUNT=0`, `RUN_COMPLETE_COUNT=1`, `SITE_PROBE_INSTALLED_COUNT=1`, `SITE_PROBE_LINE_COUNT=0`. Only probe line: `site-probe installed stub=00007ffaecab0000`. The sole `0x80070057` line is `raise-fail-fast` with `code=0x80270233`, `Fault offset: 0x00000000000035f0`, and a fail-fast stack containing serviceprovider/KERNEL32/ntdll frames but no pcshell frame. Static REA Evidence IDs, SHA-256s, the `[vtable+0x60]` CFG-dispatch mechanism, the `discoverbroker.cpp` string, zero resolved direct callers, and the cleanup counts above are observations.

**Inference:** The probed call site belongs to a pen-workspace broker discovery path and was not exercised in this Sandbox run. The installed hook was correct — signature gate and patch readback verified, and installation logged — so the absence of probe output means the call site was not reached, not that patching failed. The observed `0x80070057` is a fail-fast argument produced on a serviceprovider thread, not a probed result. The original hypothesis that this call site causes the fail-fast is not supported by this run.

**Unknown:** Runtime `[site_vtable+0x60]` target, runtime site pointer, whether any different path can reach this call site in the Sandbox, and the instruction that originally produces `0x80070057`.

#### 12.12.6 Verdict and next-step options (not implemented)

**Verdict:** Root cause NOT proven. No `target_fn` was captured; the static call-site evidence confirms the dispatch shape but cannot substitute for a runtime trace. Windows 8.1 shell success is NOT claimed. No host `explorer.exe` was launched; no fail-fast suppression, HRESULT rewrite, context mutation, broader gate, interface synthesis, or unrelated IID proxying was performed. This pass made no build, Sandbox, host-launch, source, or REA changes.

Next-step options for controller decision only, none implemented here: (1) authorize a revised diagnostic run that can determine whether the pcshell site is reached at all before the serviceprovider fail-fast; (2) statically trace a different Sandbox-reachable path into `FUN_18028baa0` and re-evaluate the runtime site implementer; (3) instrument the already-identified serviceprovider fail-fast path to locate the `0x80070057` producer with a new authorized task; or (4) record the negative result as final and close this hypothesis. Any future change remains subject to a fresh brief, the locked toolchain, and the prohibition on suppression/rewrite/mutation.

#### 12.12.7 Final verification

Exact foreground PowerShell verification command (run from the workspace root, `$ErrorActionPreference = 'Stop'` as the first statement):

```powershell
$ErrorActionPreference = 'Stop'
$report = Get-Content 'docs\real-target-report.md'
$ledger = Get-Content 'docs\superpowers\plans\ledger-wrp81.md'
$src = Get-Content 'src\dllmain.cpp'
'REPORT_LINES=' + @($report).Count
'LEDGER_LINES=' + @($ledger).Count
'SECTION_12_12_COUNT=' + @($report | Where-Object { $_ -match '^### 12\.12 ' }).Count
'SUBSECTION_12_12_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.12\.' }).Count
'LEDGER_185_COUNT=' + @($ledger | Where-Object { $_ -match '^185: ' }).Count
'SOURCE_FORWARD=' + @($src | Where-Object { $_ -match 'real\(exceptionRecord, contextRecord, dwFlags\);' }).Count
'SOURCE_GATE_TERMS=' + @($src | Where-Object { $_ -match '80070057|E_INVALIDARG|RaiseFailFastException' }).Count
'SOURCE_SHA256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath 'src\dllmain.cpp').Hash
'SITE_PROBE_LINE_ZERO_COUNT=' + @($report | Where-Object { $_ -match 'SITE_PROBE_LINE_COUNT=0' }).Count
'FAILFAST_DISTINCTION_COUNT=' + @($report | Where-Object { $_ -match 'not a probed (site-call )?result' }).Count
'ROOT_CAUSE_NOT_PROVEN_COUNT=' + @($report | Where-Object { $_ -match 'root cause NOT proven|Root cause NOT proven' }).Count
'EVIDENCE_PSEUDO_COUNT=' + @($report | Where-Object { $_ -match 'ev_94116beb67b27176f82fe80d281f5a1707347b81ca0cfd0d6df57b4e788a0088' }).Count
'LEDGER_EVIDENCE_COUNT=' + @($ledger | Where-Object { $_ -match 'ev_6320a3f6b223f47fb61ed44648fcb2463e3cf5bb62a8909cb7f605692bc57454' }).Count
'NO_CLAIM_COUNT=' + @($ledger | Where-Object { $_ -match '^185: .*No Windows 8\.1 shell success claimed; no host `explorer\.exe` launch\.\*\*$' }).Count
'LAST_LEDGER_LINE_IS_185=' + [bool]($ledger[-1] -match '^185: ')
```

Exact observed output, recorded immediately before this verification block was appended:

```text
REPORT_LINES=9401
LEDGER_LINES=279
SECTION_12_12_COUNT=1
SUBSECTION_12_12_COUNT=6
LEDGER_185_COUNT=1
SOURCE_FORWARD=1
SOURCE_GATE_TERMS=15
SOURCE_SHA256=6C8E566E7AFDA300BD224750DC4CC6CD4300FC1B081B1465F48B61EA95065757
SITE_PROBE_LINE_ZERO_COUNT=3
FAILFAST_DISTINCTION_COUNT=2
ROOT_CAUSE_NOT_PROVEN_COUNT=1
EVIDENCE_PSEUDO_COUNT=2
LEDGER_EVIDENCE_COUNT=1
NO_CLAIM_COUNT=1
LAST_LEDGER_LINE_IS_185=True
```

`SOURCE_FORWARD=1`, `SOURCE_GATE_TERMS=15`, and `SOURCE_SHA256=6C8E566E7AFDA300BD224750DC4CC6CD4300FC1B081B1465F48B61EA95065757` match the unchanged `src\dllmain.cpp` recorded in `reports/task-4-report.md`, so this documentation pass did not alter production source. `LEDGER_185_COUNT=1` and `LAST_LEDGER_LINE_IS_185=True` confirm that entry `185` is a separate final ledger line; the pre-existing ledger file had no trailing newline, so the separator was restored explicitly during the append. After this block is added, `SUBSECTION_12_12_COUNT` becomes `7` and `REPORT_LINES` increases accordingly.

**Verdict:** The negative runtime result and the controller's static REA evidence are documented with exact commands, outputs, Evidence IDs, and Observation/Inference/Unknown labels. Root cause is not proven, no runtime target was invented, and no Windows 8.1 shell success is claimed.

### 12.13 Runtime serviceprovider vtable+0x28 target: `twinui.dll+0x873D0` (`FUN_1800873d0`)

#### 12.13.1 Scope and binding evidence

This section covers only the narrow inline `serviceprovider.dll` vtable `+0x28` probe that was added under plan `docs/superpowers/plans/2026-11-25-serviceprovider-vtable28-probe.md`. The hook signature-checked original bytes with `WriteCheckedCodeBytes`, forwarded all four register arguments unchanged, returned the target `hr` unchanged, and was installed only by the existing `serviceprovider.dll` loader notification. No HRESULT rewrite, fail-fast suppression, context mutation, interface synthesis, broader patching, or unrelated IID proxying was introduced. No wrapped `explorer.exe` was launched on the host.

The first Task 4 run was BLOCKED with `SP_PROBE_LINE_COUNT=0`. The exact VEH evidence `fault=00007ffaf2c8ffff`, `RIP=00007ffaf2c8ffff`, and `stub=00007ffaf2c90000` showed `RIP = stub-1`, proving that the `E8 rel32` displacement base was wrongly `callSite + 6`. The corrected builder uses `callSite + 5` (the trailing `0x90` occupies the pushed return address).

The RED→GREEN correction used the unchanged probe harness command pinned in `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\briefs\task-1-brief.md:73-80` and repeated in `reports\task-3-report.md:99-106`:

```powershell
$ErrorActionPreference = 'Stop'
$make = 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all tools/test_serviceprovider_vtable28_probe.exe | Out-Null
'BUILD_EXIT=' + $LASTEXITCODE
& '.\tools\test_serviceprovider_vtable28_probe.exe'
'PROBE_TEST_EXIT=' + $LASTEXITCODE
```

Exact RED output after changing the test expectation to `callSite + 5` while the production builder still used `callSite + 6`, from `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\progress.md:58`:

```text
BUILD_EXIT=0
FAIL: patch builder rel32
PROBE_TEST_EXIT=1
```

Exact GREEN output after restoring `callSite + 5` in production and test, from the same source:

```text
BUILD_EXIT=0
SP_PROBE_TEST_EXIT=0
PROBE_TEST_EXIT=0
```

The whole-suite command is pinned at `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\briefs\task-3-brief.md:64-86`; its observed result, also recorded at `progress.md:58`, was `MAKE_ALL_TOOLS_TESTS_EXIT=0` with all 11 `TEST=... EXIT=0`.

#### 12.13.2 Exact build, Sandbox, and probe-capture commands

Build command:

```powershell
$ErrorActionPreference = 'Stop'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools | Out-Null
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload | Out-Null
'BUILD_EXIT=' + $LASTEXITCODE
```

Relevant observed terminal output lines: `PATCH: ALL_OK`, `BUILD_EXIT=0`. The full build output for this command is preserved in `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\reports\task-4-report.md`, including `PATCH: TLS_PATCH=OK`, `PATCH: FORCE_INTEGRITY`, and `PATCH: IMPORT_PATCH=OK` immediately before `PATCH: ALL_OK`.

Hash command and exact observed output:

```powershell
$ErrorActionPreference = 'Stop'
Get-FileHash -Algorithm SHA256 -LiteralPath 'wrp81.dll','explorer_wrp.exe','sandbox\payload\wrp81.dll','sandbox\payload\explorer.exe' | ForEach-Object { $_.Path + ' ' + $_.Hash }
```

```text
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\wrp81.dll 0B42CDA65311FE10E5D8384A2058B9059F0709C353C6D7126EFB40B5CEC4F1B6
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\wrp81.dll 0B42CDA65311FE10E5D8384A2058B9059F0709C353C6D7126EFB40B5CEC4F1B6
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
```

Disposable Sandbox launch command and exact observed output:

```powershell
$ErrorActionPreference = 'Stop'
$wsb = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb'
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id
$p.WaitForExit()
'SANDBOX_COMPLETE=' + $p.HasExited
'SANDBOX_EXIT=' + $p.ExitCode
```

```text
SANDBOX_LAUNCH_PID=14384
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
```

Probe verification command and exact observed output:

```powershell
$ErrorActionPreference = 'Stop'
$out = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output'
$summary = Get-Content -LiteralPath (Join-Path $out 'sandbox_summary.txt')
$log = Get-Content -LiteralPath (Join-Path $out 'wrp81.log')
'GUARD_FAIL_NOT_SANDBOX_COUNT=' + @($summary | Where-Object { $_ -match 'GUARD_FAIL_NOT_SANDBOX=1' }).Count
'RUN_COMPLETE_COUNT=' + @($summary | Where-Object { $_ -match '^RUN_COMPLETE=1$' }).Count
'SP_PROBE_INSTALLED_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: serviceprovider probe installed' }).Count
'SP_PROBE_MISMATCH_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: serviceprovider probe install FAILED' }).Count
'SP_PROBE_LINE_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: sp-probe component_this=' }).Count
'SP_PROBE_EINVAL_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: sp-probe .*-> hr=0x80070057' }).Count
```

```text
GUARD_FAIL_NOT_SANDBOX_COUNT=0
RUN_COMPLETE_COUNT=1
SP_PROBE_INSTALLED_COUNT=1
SP_PROBE_MISMATCH_COUNT=0
SP_PROBE_LINE_COUNT=10
SP_PROBE_EINVAL_COUNT=1
```

Probe parse command and exact observed output:

```powershell
$ErrorActionPreference = 'Stop'
$log = Get-Content -LiteralPath 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
$line = @($log | Where-Object { $_ -match 'wrp81: sp-probe component_this=' } | Select-Object -First 1)[0]
if ($null -eq $line) { 'PROBE_LINE=MISSING' } else { 'PROBE_LINE=' + $line }
$e = @($log | Where-Object { $_ -match 'wrp81: sp-probe .*-> hr=0x80070057' } | Select-Object -First 1)[0]
if ($null -eq $e) { 'EINVAL_LINE=MISSING' } else { 'EINVAL_LINE=' + $e }
'PROBE_LINE_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: sp-probe component_this=' }).Count
'EINVAL_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: sp-probe .*-> hr=0x80070057' }).Count
```

```text
PROBE_LINE=[pid=4944 tid=5084] wrp81: sp-probe component_this=0x000000000436D170 vtable=0x00007FFADCD67FC0 target_fn=twinui.pcshell.dll+0x8CDE0 target=0x00007FFADC8DCDE0 -> hr=0x00000000
EINVAL_LINE=[pid=4944 tid=5084] wrp81: sp-probe component_this=0x0000000002F48818 vtable=0x00007FFADC27F228 target_fn=twinui.dll+0x873D0 target=0x00007FFADBEB73D0 -> hr=0x80070057
PROBE_LINE_COUNT=10
EINVAL_COUNT=1
```

The first probe line is `hr=0x00000000`; it was not substituted. Only the distinct line with `hr=0x80070057` was decompiled. Exact fail-fast context lines:

```text
[pid=4944 tid=5084] wrp81: ntuser-destroy-stack count=9: wrp81.dll+0xD4DF twinui.dll+0x120F3D wrp81.dll+0x26C4 windows.immersiveshell.serviceprovider.dll+0x96A0 windows.immersiveshell.serviceprovider.dll+0x8901 windows.immersiveshell.serviceprovider.dll+0x25444 windows.immersiveshell.serviceprovider.dll+0x24F30 KERNEL32.DLL+0x17124 ntdll.dll+0x4CC91
[pid=4944 tid=5084] wrp81: sp-probe component_this=0x0000000002F48818 vtable=0x00007FFADC27F228 target_fn=twinui.dll+0x873D0 target=0x00007FFADBEB73D0 -> hr=0x80070057
[pid=4944 tid=5084] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=00000000077ff490
[pid=4944 tid=5084] wrp81: raise-fail-fast-stack[1]=00007ffae2c86260 windows.immersiveshell.serviceprovider.dll+0x66260
[pid=4944 tid=5084] wrp81: raise-fail-fast-stack[2]=00007ffae2c85e8b windows.immersiveshell.serviceprovider.dll+0x65E8B
[pid=4944 tid=5084] wrp81: raise-fail-fast-stack[3]=00007ffae2c29754 windows.immersiveshell.serviceprovider.dll+0x9754
[pid=4944 tid=5084] wrp81: raise-fail-fast-stack[4]=00007ffae2c28901 windows.immersiveshell.serviceprovider.dll+0x8901
[pid=4944 tid=5084] wrp81: raise-fail-fast-stack[5]=00007ffae2c45444 windows.immersiveshell.serviceprovider.dll+0x25444
[pid=4944 tid=5084] wrp81: raise-fail-fast-stack[6]=00007ffae2c44f30 windows.immersiveshell.serviceprovider.dll+0x24F30
```

#### 12.13.3 Module identity and REA decompilation

Module identity command and exact observed output:

```powershell
$ErrorActionPreference = 'Stop'
$f = 'C:\Windows\System32\twinui.dll'
$v = (Get-Item -LiteralPath $f).VersionInfo
'PATH=' + $f
'BYTES=' + (Get-Item -LiteralPath $f).Length
'SHA256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash
'FILE_VERSION=' + $v.FileVersion
'PRODUCT_VERSION=' + $v.ProductVersion
```

```text
PATH=C:\Windows\System32\twinui.dll
BYTES=6341120
SHA256=384CF937D902E01C198FDC1FF877A4DA30B679413F34621B31CBB392E0DE575D
FILE_VERSION=10.0.19041.3636 (WinBuild.160101.0800)
PRODUCT_VERSION=10.0.19041.3636
```

REA commands:

```js
await tools.rea.open_binary({path:'C:\\Windows\\System32\\twinui.dll', provider_id:'ghidra'});
await tools.rea.binary_overview({});
await tools.rea.resolve_containing_procedure({address:'0x1800873D0', detail:'complete'});
await tools.rea.procedure_pseudo_code({procedure:'0x1800873d0', detail:'complete'});
await tools.rea.procedure_assembly({procedure:'0x1800873d0'});
```

Exact relevant observed values: `sha256=384cf937d902e01c198fdc1ff877a4da30b679413f34621b31cbb392e0de575d`, `format=pe`, `architecture=x86_64`, `image_base=0x180000000`, `procedure_count=32774`, `segment_count=9`, `string_count=13495`. Runtime VA arithmetic `0x00007FFADBEB73D0 - 0x873D0 = 0x00007FFADBE40000` agrees with a page-aligned module base; REA VA for the logged RVA is `0x1800873D0`.

Evidence IDs:

- `ev_402f3a2e8e410528193a8b765e0d08e472f113525642bb4b6fb1d4c0108bcc42` — `binary_overview`, image base `0x180000000`.
- `ev_fa846e45f2095cd9568c7c72e1d7e009f5e9df19a6b4517efcb9f90cc2a1e242` — `resolve_containing_procedure`: `FUN_1800873d0`, body ranges `0x1800873d0..0x18008754e` and `0x180120ed4..0x180120f47`, `total_bytes=499`, `non_contiguous=true`.
- `ev_4d24f0ce64e721376b669844d90abfdf672780d58e34a9861c7d8a29cdf7e19a` — `procedure_pseudo_code`.
- `ev_cb8bee17ce0ec21ee2c2f4f203067e41ecfc357a15d14884d525f392b3dc61e1` — `procedure_assembly`.
- `ev_13557abbc824616c4267cb51cddc3726f63defdd76fa76f6aaf232af9c87ac41` — `0x180490c30` = `PTR_GetLastError_180490c30`.
- `ev_cdb2b03a93d38b37560247954ac0d4f837aed8c3279ad8edcf45db0f50aefd22` — `FUN_18012d038` pseudo-code showing `HRESULT_FROM_WIN32` conversion.
- `ev_618658380c8ad7ffe3e7c58ea68d1d1b60a485be1dae6fdceb66fa6b5a0f4eed` — `FUN_18008be38` assembly calling the `GetLastError` IAT.
- `ev_de263284267219087649a360396f1fac7a626cf1cebb2b5bc20c2ffdec28b91f` — `FUN_18012d038` assembly with `MOVZX EBX, BX` / `OR EBX, 0x80070000`.
- `ev_6e8216801eab0d2de8549d602f6d3673fd8092f5bfbb8ee1ff2c8f1bb7f64412`, `ev_90f73d12a72975878e43c79c557bf866b48f876506054d791fe4888a8b7d1b60` — `FUN_18012d4e8` wrapper.
- `ev_ba32838d015b8d656bd90d83fe8ca0b06f7ade42b1e36844adbc47158a00b564` — `FUN_1800276b0` reporting wrapper.
- `ev_5cf106838aac8a91005d2a564984970289bebb848e39a7999ea0f58b68dbd799` — `0x1805bcff8` = `DAT_1805bcff8`.
- `ev_bf9be8ec9b0cd151d432e9506f9e06dae2dc9d0792533549d747add657dd35b3` — 32 zero file bytes at `0x1805bcff8`.
- `ev_e1ad87a7f3fb3f53001c736d40d14d725c36dc3383c578c763d3fe6a770a905c` — xrefs to `DAT_1805bcff8`.
- `ev_be91a626e62b87babf47b45eab633f74364db7789ce8a73dedec5cb2ff706eaf`, `ev_c97833560b57edaf485739c56ecb440d18cce4df2b175addaa5f648bfd0d9c9d` — GUID bytes at `0x1804a7b48` and `0x1804a7b58`: `8893232a85fc7740981e9e4205cf9451`.
- `ev_7d4f55d0a3cfd73f558c0c650f69e3dc4dc92cf43ecb85ddd05eedcdcb77fb60` — `0x1804917b8` = `PTR_DestroyWindow`, supporting the `DestroyWindow` branch attribution.

Exact decompiled lines that select and propagate the returned HRESULT:

```cpp
HVar1 = IUnknown_QueryService
                  (*(IUnknown **)(param_1 + -8),(GUID *)&DAT_1804a7b48,(IID *)&DAT_1804a7b58,
                   &local_res8);
...
HVar1 = (**(code **)(*local_res8 + 0x18))();
...
hWnd = CreateWindowExW(0x8200000,L"WindowManagementEvents",L"",0x80000000,0,0,0,0,
                       (HWND)0xfffffffffffffffd,(HMENU)0x0,
                       (HINSTANCE)&IMAGE_DOS_HEADER_180000000,(LPVOID)(param_1 + -0x18));
if (hWnd == (HWND)0x0) {
  HVar1 = FUN_18012d4e8(unaff_retaddr,0x84,
                        "shell\\twinui\\windowmanagementevents\\lib\\windowmanagementevents.cpp"
                       );
}
else {
  HVar1 = (**(code **)(*DAT_1805bcff8 + 0x38))
                    (DAT_1805bcff8,*(undefined8 *)(param_1 + 0x60),1);
  if (HVar1 < 0) {
    FUN_1800276b0(unaff_retaddr,0x87,
                  "shell\\twinui\\windowmanagementevents\\lib\\windowmanagementevents.cpp",
                  HVar1);
  }
  else {
    hWnd = (HWND)0x0;
    HVar1 = 0;
  }
}
if (hWnd != (HWND)0x0) {
  DestroyWindow(hWnd);
}
...
return HVar1;
```

Exact assembly lines proving branch selection and unchanged return:

```text
0x1800874de: CALL qword ptr [0x180491808]
0x1800874f0: JZ 0x180120ef9
0x1800874f6: MOV RCX, qword ptr [0x1805bcff8]
0x18008750a: MOV RAX, qword ptr [RAX + 0x38]
0x18008750e: CALL qword ptr [0x1804921e8]
0x180087514: MOV EDI, EAX
0x180087518: JS 0x180120f15
0x180087522: TEST RBX, RBX
0x180087525: JNZ 0x180120f33
0x18008753c: MOV EAX, EDI
0x18008754e: RET
0x180120f09: CALL 0x18012d4e8
0x180120f15: MOV RCX, qword ptr [RBP + 0x5f]
0x180120f20: MOV R9D, EAX
0x180120f23: MOV EDX, 0x87
0x180120f28: CALL 0x1800276b0
0x180120f33: MOV RCX, RBX
0x180120f36: CALL qword ptr [0x1804917b8]
0x180120f3d: NOP dword ptr [RAX + RAX*0x1]
```

Exact error-helper conversion lines:

```cpp
uVar1 = FUN_18008be38();
if (0 < (int)uVar1) {
  uVar1 = uVar1 & 0xffff | 0x80070000;
}
```

```text
0x18008be4f: CALL qword ptr [0x180490c30]
0x18012d065: CALL 0x18008be38
0x18012d072: MOVZX EBX, BX
0x18012d075: OR EBX, 0x80070000
```

REA cleanup exact commands/outputs: `export_evidence_bundle(...twinui-0x873d0-evidence-final.json, overwrite:true)` -> `{"bytes":10695117,"records":572,"unknowns":0}`; `close_binary(...twinui-analysis-snapshot-final)` -> `{"bytes":305892,"primitive_entries":0,"workflow_entries":0,"evidence_records":53}`; `binary_session({detail:'summary'})` -> `open=false`, `evidence_records=572`, `unknown_revisions=0`, `unknown_heads=0`, `cleanup_pending=false`, `persistence="memory"`; `reset_investigation(...investigation-reset.json, overwrite:true)` -> `{"cleared_evidence_records":572,"retained_target":false,"saved_bundle":{"bytes":10695117,"records":572,"unknowns":0}}`.

#### 12.13.4 Observation / Inference / Unknown

**Observation (runtime):** The probe logged exactly one `hr=0x80070057` call, with `target_fn=twinui.dll+0x873D0`, `target=0x00007FFADBEB73D0`, `component_this=0x0000000002F48818`, and `vtable=0x00007FFADC27F228`. The immediately preceding `ntuser-destroy-stack` contained `twinui.dll+0x120F3D`.

**Observation (static):** REA resolves RVA `0x873D0` to `FUN_1800873d0`, whose second body range contains return address `0x180120F3D` immediately after `CALL qword ptr [0x1804917b8]` (`PTR_DestroyWindow`, Evidence `ev_7d4f55d0a3cfd73f558c0c650f69e3dc4dc92cf43ecb85ddd05eedcdcb77fb60`). In the same function, `0x1800874f0 JZ 0x180120ef9` sends a NULL `CreateWindowExW` result to `FUN_18012d4e8`; only the non-NULL branch calls `DAT_1805bcff8` vtable `+0x38`, stores `EAX` in `EDI`, and returns `EDI`. `FUN_1800276b0` is a void reporting wrapper and does not rewrite `HVar1`.

**Inference:** Because `DestroyWindow` was observed executing from `twinui.dll+0x120F3D`, `CreateWindowExW` had returned a non-NULL `HWND`; therefore this `0x80070057` was not produced by the `hWnd == NULL` `FUN_18012d4e8`/`GetLastError` helper. It was returned by the `DAT_1805bcff8` vtable `+0x38` method and propagated unchanged by `FUN_1800873d0` through the `line=0x87` reporting branch.

**Observation (alternative path, not taken here):** `FUN_18012d4e8` -> `FUN_18012d038` -> `FUN_18008be38` calls the `GetLastError` IAT and converts any positive error to `HRESULT_FROM_WIN32` via `MOVZX EBX, BX` / `OR EBX, 0x80070000`. If that path had observed Win32 error `0x57`, it would also produce `0x80070057`; the destroy stack excludes that path for this call.

**Unknown:** The concrete runtime object/vtable behind `DAT_1805bcff8` was not captured; the file bytes are zero and the pointer is initialized at runtime. The internal reason why that object's `+0x38` method returned `E_INVALIDARG` is therefore not established by this evidence and is not guessed.

#### 12.13.5 Root-cause verdict and no-claim statement

**Verdict:** The best-supported probed-boundary explanation is that the returned `0x80070057` came from a failed `DAT_1805bcff8` vtable `+0x38` invocation made after a `CreateWindowExW` call that the `DestroyWindow` return address indicates had succeeded; `FUN_1800873d0` returns that method's HRESULT unchanged. This boundary attribution is inferred from the destroy stack, not directly observed at the global object's vtable slot. The local `GetLastError`-based `E_INVALIDARG` conversion path exists but is excluded for this specific call by the observed `DestroyWindow` return address. The deeper reason inside the callee remains Unknown.

No claim is made that the Windows 8.1 shell works. The run used the current host's disposable Windows Sandbox, the wrapped target exited `0x000005BB`, and `raise-fail-fast code=0x80270233` was observed with `hresult=0x80070057`. No host wrapped `explorer.exe` launch occurred and no shell-success result is asserted.


### 12.14 Focused read-only follow-up: `WindowManagementEvents` window and `DAT_1805bcff8`

No source, Makefile, `wrp81.def`, test, build output, build, Sandbox run, host `explorer.exe` launch, commit, or push occurred in this pass. Every PowerShell command below ran in the foreground with `$ErrorActionPreference = 'Stop'`. REA was opened read-only on `C:\Windows\System32\twinui.dll`, then exported and closed cleanly.

#### 12.14.1 Authoritative Sandbox log inspection

Exact command:

```powershell
$ErrorActionPreference = 'Stop'
$log = Get-Content -LiteralPath 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
'LOG_LINES=' + @($log).Count
'CREATEWINDOWEXW_LINE_COUNT=' + @($log | Where-Object { $_ -match 'CreateWindowExW' }).Count
'DESTROYWINDOW_LINE_COUNT=' + @($log | Where-Object { $_ -match 'DestroyWindow' }).Count
$e = @($log | Where-Object { $_ -match 'wrp81: sp-probe .*-> hr=0x80070057' } | Select-Object -First 1)[0]
$idx = @($log).IndexOf($e)
'EINVAL_INDEX_1BASED=' + ($idx+1)
'EINVAL_LINE=' + $e
```

Exact observed output:

```text
LOG_LINES=365
CREATEWINDOWEXW_LINE_COUNT=1
DESTROYWINDOW_LINE_COUNT=3
EINVAL_INDEX_1BASED=354
EINVAL_LINE=[pid=4944 tid=5084] wrp81: sp-probe component_this=0x0000000002F48818 vtable=0x00007FFADC27F228 target_fn=twinui.dll+0x873D0 target=0x00007FFADBEB73D0 -> hr=0x80070057
```

Exact command for the only `CreateWindowExW` and `DestroyWindow` lines:

```powershell
$log = Get-Content -LiteralPath 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
for ($i=0; $i -lt $log.Count; $i++) { if ($log[$i] -match 'CreateWindowExW') { '{0,5}: {1}' -f ($i+1), $log[$i] } }
for ($i=0; $i -lt $log.Count; $i++) { if ($log[$i] -match 'DestroyWindow') { '{0,5}: {1}' -f ($i+1), $log[$i] } }
for ($i=0; $i -lt $log.Count; $i++) { if ($log[$i] -match 'WindowManagementEvents') { '{0,5}: {1}' -f ($i+1), $log[$i] } }
```

Exact observed output:

```text
   17: [pid=4944 tid=4948] iat: USER32.dll!CreateWindowExW old=00007ffaf4ec7150 new=00007ffae31c39c0 writeback=ok
   25: [pid=4944 tid=4948] iat: USER32.dll!DestroyWindow old=00007ffaf4ef4b20 new=00007ffae31c47a0 writeback=ok
   45: [pid=4944 tid=4948] iat: win32u.dll!NtUserDestroyWindow old=00007ffaf4152370 new=00007ffae31cd380 writeback=ok
   46: [pid=4944 tid=4948] iat: USER32!NtUserDestroyWindow probe installed
  352: [pid=4944 tid=5084] wrp81: ntuser-destroy hwnd=00000000000200cc class=WindowManagementEvents caller=0x7FFADBF50F3D
```

The single `CreateWindowExW` log line is the IAT patch record, not a call record. The only `WindowManagementEvents` line is the destroy record. Therefore the log establishes **class name** `WindowManagementEvents` and **HWND** `00000000000200cc`, but contains **no style or exStyle value** for that window. The nearest logged creations are `CreateWindowInBand` calls for `ApplicationManager_DesktopShellWindow`, `ApplicationManager_ImmersiveShellWindow`, and `ForegroundStaging` at lines 339-340; they are different classes and are not the `WindowManagementEvents` window.

Exact output of the three lines immediately before and at the failure:

```text
  352: [pid=4944 tid=5084] wrp81: ntuser-destroy hwnd=00000000000200cc class=WindowManagementEvents caller=0x7FFADBF50F3D
  353: [pid=4944 tid=5084] wrp81: ntuser-destroy-stack count=9: wrp81.dll+0xD4DF twinui.dll+0x120F3D wrp81.dll+0x26C4 windows.immersiveshell.serviceprovider.dll+0x96A0 windows.immersiveshell.serviceprovider.dll+0x8901 windows.immersiveshell.serviceprovider.dll+0x25444 windows.immersiveshell.serviceprovider.dll+0x24F30 KERNEL32.DLL+0x17124 ntdll.dll+0x4CC91
  354: [pid=4944 tid=5084] wrp81: sp-probe component_this=0x0000000002F48818 vtable=0x00007FFADC27F228 target_fn=twinui.dll+0x873D0 target=0x00007FFADBEB73D0 -> hr=0x80070057
```

`caller=0x7FFADBF50F3D` is `twinui.dll+0x120F3D` using image base `0x7FFADBE30000`, matching the `DestroyWindow` return address already documented in 12.13.

#### 12.14.2 Static parameters from `FUN_1800873d0`

Target: `C:\Windows\System32\twinui.dll`, SHA-256 `384CF937D902E01C198FDC1FF877A4DA30B679413F34621B31CBB392E0DE575D`, Ghidra 12.2, image base `0x180000000`. REA Evidence IDs already retained and reconfirmed by this pass: `ev_4d24f0ce64e721376b669844d90abfdf672780d58e34a9861c7d8a29cdf7e19a` (pseudocode) and `ev_cb8bee17ce0ec21ee2c2f4f203067e41ecfc357a15d14884d525f392b3dc61e1` (assembly). `trace_feature` Evidence `ev_684b2562ee30d9acb635453645325e4986e51244be5ba9885742d23063265fb0` reports body ranges `0x1800873d0-0x18008754e` and `0x180120ed4-0x180120f47` for this procedure.

Decompiled creation call:

```cpp
RegisterClassExW(&local_58); // lpszClassName = L"WindowManagementEvents"
hWnd = CreateWindowExW(0x8200000, L"WindowManagementEvents", L"", 0x80000000,
                       0, 0, 0, 0, (HWND)0xfffffffffffffffd, (HMENU)0x0,
                       (HINSTANCE)&IMAGE_DOS_HEADER_180000000, (LPVOID)(param_1 + -0x18));
```

Assembly confirms the stack arguments: `0x18008749c MOV R9D,0x80000000`, `0x1800874bc MOV ECX,0x8200000`, `0x1800874c1 MOV qword ptr [RSP+0x40],-0x3`, `0x1800874de CALL qword ptr [0x180491808]`.

Combined answer to the requested window fields: **class** `WindowManagementEvents` (log + source), **exStyle** `0x8200000` and **style** `0x80000000` (static decompilation only; not logged), **HWND** `00000000000200cc` (log destroy record). The `HWND` parent argument is `(HWND)-3` (`HWND_MESSAGE`), `x/y/w/h` are all zero, `hMenu` is `NULL`, and `lpParam` is `param_1-0x18`.

The subsequent failing call is, verbatim from pseudocode:

```cpp
HVar1 = (**(code **)(*DAT_1805bcff8 + 0x38))(DAT_1805bcff8,*(undefined8 *)(param_1 + 0x60),1);
```

Assembly: `0x1800874f6 MOV RCX,[0x1805bcff8]`, `0x1800874fd MOV R8D,0x1`, `0x180087503 MOV RDX,[RSI+0x60]`, `0x180087507 MOV RAX,[RCX]`, `0x18008750a MOV RAX,[RAX+0x38]`, `0x18008750e CALL qword ptr [0x1804921e8]`, `0x180087514 MOV EDI,EAX`, `0x180087518 JS 0x180120f15` (reporting wrapper, line id `0x87`), then `0x18008753c MOV EAX,EDI` / `0x18008754e RET`. The third argument to `+0x38` is the literal `1`.

#### 12.14.3 All cross-references to `DAT_1805bcff8` and what writes it

Exact REA command sequence and observed essentials:

```text
tools.rea.open_binary({path:"C:\\Windows\\System32\\twinui.dll", provider_id:"ghidra"})
-> {"path":"...twinui.dll","sha256":"384cf937...","kind":"executable","format":"pe","architecture":"x86_64"}
tools.rea.address_name({address:"0x1805bcff8"}) -> "DAT_1805bcff8"
tools.rea.xrefs({address:"0x1805bcff8"}) -> 9 addresses
tools.rea.inspect_native_instruction({address:"0x1805bcff8"}) -> 9 typed incoming references
```

Evidence IDs: `ev_e1ad87a7f3fb3f53001c736d40d14d725c36dc3383c578c763d3fe6a770a905c` (address list) and `ev_51fa1fcb00d93720ee252d1a6ae891eae37488efdc8e73947bfc6edf841513c9` (typed list). The nine source addresses are `0x18006ecb0`, `0x1800874f6`, `0x18009dce4`, `0x1800fcaa0`, `0x1803e28e1`, `0x1803e2937`, `0x1803e295c`, `0x1803e2968`, `0x1803e2c20`.

Typed breakdown: seven `READ`, one `DATA` (LEA), one `READ_WRITE`. The **only write** is `0x1803e2968`, decoded as `AND qword ptr [0x1805bcff8],0x0` (Evidence `ev_210f875261e689f124e31aacf40486a803c2878c7e0c22a27a46cf276114e502`) inside `FUN_1803e2930`, whose pseudocode is Evidence `ev_0c10de3438d54260a7075ecb36cd71d9299dd4896be3d18bcfaa12e4854bcf28`:

```cpp
if (*(longlong *)(param_1 + 0x20) != 0) {
  (**(code **)(*(longlong *)DAT_1805bcff8 + 0x38))(DAT_1805bcff8,*(longlong *)(param_1 + 0x20),0);
}
DAT_1805bcff8 = 0;
(**(code **)(*(longlong *)lVar1 + 0x10))();
```

So the observed write only clears the global; it does not create or populate it.

The two non-code `DATA` references are `LEA RCX,[0x1805bcff8]` passed to a generic COM pointer-assignment helper:

- `FUN_18009dce0` pseudocode Evidence `ev_ec39c2f474cfdf65e8532e438f3af44a303e1bf3aad635b0f9d704aea9893c3c`, assembly Evidence `ev_de9d66adde337e54556839010491acf61347df00cd2a0071e4cfba193128a0e3`: `LEA RCX,[0x1805bcff8]` / `CALL 0x180025c28`. No `RDX` is set in this thunk, so the replacement object comes from its caller in `RDX`.
- `FUN_1800fcaa0` pseudocode Evidence `ev_7479c10f0fee8a6b43462ea150c341e0bc78014a03f085c0eef2c23da73f841d`: calls `FUN_18001931c(&DAT_1805bcff8)` to clear/release.

`FUN_180025c28` pseudocode Evidence `ev_1b7e8870dbd2a79c8ec56d31c6edade542f2f7bd3efc069716f5f2e8861e5024` is a standard COM assignment: `AddRef` via `+8`, `*param_1 = param_2`, `Release` of the old value via `+0x10`. `FUN_18001931c` Evidence `ev_cd5abbc0026ddf62d346e1d3d5fef8cbd07faa4847939abef22ec3ecbd3b398e` zeroes the slot and releases via `+0x10`.

Conclusion: static xrefs show `DAT_1805bcff8` is populated by a **generic COM pointer assignment** with a caller-supplied interface pointer. No `CoCreateInstance`, `RoGetActivationFactory`, `DCompositionCreateDevice2`, `IImmersiveMonitorManager`, or twinui class constructor appears at any write site. `procedure_callers` for `FUN_18009dce0` returned `[]` (Evidence `ev_817e98c0426c405386a38ee8ad7796a49197ff5aa40de4cc51c2e82168d15dfc`), and raw-byte search for the thunk address found only the CFG entry at `0x18044f1f8` (Evidence `ev_65969731c57edbf2ff84f257b74641ae49da750e681b058e1cb907b7af1a281c`, `bytes_hex="e0dc098001000000"`). The concrete producer interface/CLSID is therefore **not statically recoverable from this artifact alone**.

The GUID used earlier in `FUN_1800873d0` for `IUnknown_QueryService` is recorded for completeness, but is not proven to be the object behind `DAT_1805bcff8`: bytes at `0x1804a7b48` and `0x1804a7b58` are both `8893232a85fc7740981e9e4205cf9451` (Evidence `ev_285767064c0a1eac9264029866c91a19692d459de1ad04b8db18e9afdab11e59` and `ev_1ff95276c08ab859f58e244aec7e44519978f189dfad078b9d94916f5ba0d24b`), i.e. GUID `{2A239388-FC85-4077-981E-9E4205CF9451}` for both service and IID arguments.

#### 12.14.4 Attempt to identify the concrete `+0x38` implementation

The logged component vtable is `0x00007FFADC27F228` → `twinui.dll+0x44F228`. A 9-pointer read at that vtable (Evidence `ev_3ce2ecdaeaf579a4e5be42c5066faa97b1c777f4196a5c34f570694d4b4b4c19`) resolved slot `+0x28` to `FUN_1800873d0@0x1800873d0`, independently confirming the probe target. Slot `+0x38` there resolves to `FUN_180130480@0x180130480`, whose decompilation (Evidence `ev_8ef9cfa58a514070b7d25c11a506cd7c3a822dfff09e691f6f7ae36e7f9d41aa`) is a `void`-returning list-clearing method that tail-dispatches `[vtable+0x58]`; it is not an `HRESULT (HWND, int)` method and is **not** substituted for the `DAT_1805bcff8` `+0x38` target.

Two byte searches for an inline `E_INVALIDARG` immediate in this exact `twinui.dll` both found zero matches: `search_bytes({pattern:"b857000080"})` → `matches=[]` (Evidence `ev_96595021c15866af66c08f1f638872c8c7f4ced2b381459a39c3ecd4aeb2a3`), and `search_bytes({pattern:"57000080"})` → `matches=[]` (Evidence `ev_6e5b49f800ed057ec2a4ec7d751b26e2567378dbe622b52450112b5427e036fa`). The `0x80070057` value is therefore propagated or computed, not present as that literal in this module.

Result: the exact runtime object behind `DAT_1805bcff8`, its vtable address, and the precise parameter check inside its `+0x38` method remain **UNKNOWN**. No implementation in `twinui.dll`, `Windows.UI.Core.CoreWindow.dll`, or `dcomp.dll` is claimed. The earlier pcshell candidate `0x18028AFB0` and explorer QI-thunk hypotheses were not reasserted here.

#### 12.14.5 Minimal SDK-only fix options — proposed, not applied

0. **Recommended now: no production change.** The probed boundary is proven; the deeper callee is not. Keep fail-fast log-and-forward, HRESULT unchanged, and the authorized fallback gate unchanged.

1. **Diagnostic-only next probe (smallest authorized change).** At the narrow `twinui.dll+0x8750E` indirect `CALL`, log only: the `DAT_1805bcff8` pointer, its vtable pointer `[DAT]`, the resolved `vtable+0x38` target as `module.dll+RVA`, and the incoming `RDX`/`R8` values. Forward all registers unchanged, return the original `EAX`, and install only from the existing `serviceprovider.dll` loader notification using `VirtualProtect` plus signature-checked `WriteCheckedCodeBytes`. Re-run in disposable Sandbox, then decompile the actually logged target. This is the only option that can turn the remaining Unknown into an observation.

2. **Conditional correction, only after option 1 proves a defect in our boundary.** If the target is shown to be an SDK-observable site/window interaction created by our own shim path, correct only that exact call with a forward-first SDK-only shim; no HRESULT rewrite, no fail-fast suppression, no context mutation, and no interface synthesis.

Explicitly rejected: suppressing `RaiseFailFastException`, rewriting `0x80070057`, mutating exception context, broadening the `CreateWindowInBand` gate beyond the three authorized classes, patching all of `twinui.dll`, proxying unrelated IIDs, or claiming Windows 8.1 shell success. No option was implemented in this pass.

#### 12.14.6 Evidence export and cleanup

Exact observed output:

```text
export_evidence_bundle(..."twinui-windowmanagementevents-focused.json", overwrite=true)
-> {"path":"...\\.superpowers\\sdd\\2026-11-25-serviceprovider-vtable28-probe\\rea\\focused-20261125\\twinui-windowmanagementevents-focused.json","bytes":692225,"records":81,"unknowns":0}
close_binary(snapshot_path="...\\twinui-focused-snapshot.json", overwrite=true)
-> {"bytes":759072,"primitive_entries":14,"workflow_entries":0,"evidence_records":82}
binary_session -> open=false, evidence_records=82, cleanup_pending=false
```

No Windows 8.1 shell success is claimed. The authoritative Sandbox run still exited `0x000005BB` with `raise-fail-fast code=0x80270233` and `hresult=0x80070057`; no wrapped `explorer.exe` was launched on the host.

### 12.15 Narrow diagnostic-only `twinui.dll+0x8750E` `vtable+0x38` probe: runtime target `twinui.pcshell.dll+0x1CC9F0`

Scope: diagnostic-only log-and-forward inline trampoline installed at the literal six-byte indirect call `twinui.dll+0x8750E`; no HRESULT rewrite, suppression, context mutation, broader hooking, interface synthesis, unrelated IID proxying, host `explorer.exe` launch, or Windows 8.1 shell-success claim. Source/build changes were confined to tasks 6-7; task 8 only built and ran disposable Sandbox; task 9 only used REA and documentation. Full evidence is in `.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\reports\task-6-report.md`, `task-7-report.md`, `task-8-report.md`, and `task-9-report.md`.

TDD and build evidence. Task 6 RED exact output: `BUILD_EXIT=0`, `FAIL: missing Wrp81FormatTwinuiVtable38ProbeDiagnostic export`, `TWINUI38_PROBE_TEST_EXIT=1`. Task 7 first GREEN attempt failed only `formatter rdx_hwnd` because the production formatter uses uppercase `%016llX`; the test expectation was corrected, not production. Final Task 7 output: `TWINUI38_PROBE_EXPORT=00007ffb962753f0 00007ffb962754b0 00007ffb962754e0`, `FORMATTER_USED=258`, `TWINUI38_PROBE_TEST_EXIT=0`, whole suite `MAKE_ALL_TOOLS_TESTS_EXIT=0` with all 12 `TEST=... EXIT=0`. Exact Task 8 build command was `make tools`, `.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe`, `make dist sandbox-payload`; exact output: `PATCH: TLS_PATCH=OK tls_rva=0x22120 callbacks_rva=0x2F000 callbacks_va=0x37A89F000`, `PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1`, `PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe`, `PATCH: ALL_OK`, `BUILD_EXIT=0`. Hashes: `wrp81.dll`/`sandbox\payload\wrp81.dll`=`194FEEBD38F72D73FDFD8D40F2E219764C6C1CDBCC5DF64C2AC9E0B30FDCA35B`; `explorer_wrp.exe`/`sandbox\payload\explorer.exe`=`28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `settingsyncpolicy.dll`/payload=`03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

Sandbox probe capture. Prior output was cleared and only `C:\Windows\System32\WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb` was run. Exact output: `SANDBOX_LAUNCH_PID=18816`, `SANDBOX_COMPLETE=True`, `SANDBOX_EXIT=0`. Verification output: `LOG_LINES=368`, `GUARD_FAIL_NOT_SANDBOX_COUNT=0`, `RUN_COMPLETE_COUNT=1`, `TWINUI38_INSTALLED_COUNT=1` (production regex: `wrp81: twinui vtable\+0x38 probe installed`), `TWINUI38_MISMATCH_COUNT=0`, `TWINUI38_PROBE_LINE_COUNT=1`, `TWINUI38_EINVAL_COUNT=1`. Authoritative line: `[pid=5108 tid=4568] wrp81: twinui38-probe dat=0x0000000003829D30 rcx=0x0000000003829D30 vtable=0x00007FFADCBC0060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADC88C9F0 rdx_hwnd=0x00000000000200A8 r8=0x0000000000000001 r9=0x000000000743EE20 -> hr=0x80070057`. Adjacent lines: `353: ... sp-probe ... target_fn=twinui.dll+0xA0630 ... -> hr=0x00000000`, `355: ntuser-destroy hwnd=00000000000200a8 class=WindowManagementEvents caller=0x7FFADBF20F3D`, `356: ntuser-destroy-stack count=9: wrp81.dll+0xDB9F twinui.dll+0x120F3D ...`. The `hr=0x00000000` line was not substituted for the EINVAL line.

Module identity exact output: `PATH=C:\Windows\System32\twinui.pcshell.dll`, `BYTES=6997504`, `SHA256=5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142`, `FILE_VERSION=10.0.19041.7181 (WinBuild.160101.0800)`, `PRODUCT_VERSION=10.0.19041.7181`. Runtime arithmetic: `0x00007FFADC88C9F0 - 0x1CC9F0 = 0x00007FFADC6C0000`; `0x00007FFADCBC0060 - 0x00007FFADC6C0000 = 0x500060`. REA/Ghidra 12.2 `binary_overview` Evidence `ev_f0872e03c8b82c1461ce57f03e32632ca3dae99f156c310aabe6155898c64da3` observed image base `0x180000000`, so the logged RVA maps to VA `0x1801CC9F0`; `resolve_containing_procedure` Evidence `ev_04ce58b888ee9f2f800615904a1794620354d0bbbda2e3f4a5251e2a54bef255` found `FUN_1801cc9f0`, body `0x1801cc9f0-0x1801cca05`.

REA decompilation and vtable decoding. `read_bytes(0x180500060,64)` Evidence `ev_13832b7d2a68adeb15f0c8574b9633597cc72e8de55cb7d4de55684b49550942` returned bytes `b0201680010000008016168001000000d01c16800100000010c81c800100000020ca1c8001000000f07708800100000050ca1c8001000000f0c91c8001000000`; decoded slots: `+0x18=0x1801cc810`, `+0x20=0x1801cca20`, `+0x38=0x1801cc9f0` (the logged target). `FUN_1801cc9f0` pseudocode Evidence `ev_b4c9ab6fadf10b7ef493a89864a37e768c86840904f90e8e1ddb6c9a7a82d480` is `(**(code **)(**(longlong **)(DAT_180652290 + 0x98) + 0x20))();`; assembly Evidence `ev_8a0a51ba6820de5e3e084218c28f8a2e9ea621f83ef2c09dece517ed1eff3f73` shows `MOV RCX,[RAX+0x98]`, `MOV RAX,[RCX]`, `MOV RAX,[RAX+0x20]`, `JMP [0x180542ff8]`. The CFG stub resolves to `_guard_dispatch_icall` at `0x1801613f0` (`JMP RAX`) via Evidence `ev_027796cab4aa982c81d65cabe4a2bdc26e6205c1ccaf01dda13d24af3deaddcc`, `ev_f7ea555f632455adc27996bef54873ca996a72750db35867fad3848cc23bda37`. Constructor `FUN_1801cc7a0` Evidence `ev_c33b1472c6340552d4ddb238745fbc798a51439363ad68e0c4a4c6c6e3501628` writes `*param_1=&PTR_FUN_1805000b8` and `param_1[4]=&PTR_FUN_180500060`; `read_bytes(0x1805000b8,64)` Evidence `ev_4660726356fcd9db455330d94bfcaece8bbc3fc4f7dfcb52770fcffb019993fc` decodes slot `+0x20=0x18005def0`. The separate static write `[RCX+0x98]=0x18050bf78` in `FUN_1801b7344` (Evidence `ev_e6db21cdf963b2dc2e704bd0fad3bd97d7a71baef43618147d214f94a72b8857`) was not substituted for the runtime vtable.

Downstream decompilation. `FUN_18005def0` pseudocode Evidence `ev_2d275158c910681f881832327bd711d7147e033b334e13d01992c4dc3b0b76d2` reads `plVar1=*(longlong **)(param_1+0x18)`, returns `0x8007000e` if null, otherwise calls `vtable+0x20` with seven arguments; assembly Evidence `ev_4736ea0f8ad45301e9e217b80e271a11757a86ecefed80248f46cc432f482d14` shows `MOV RCX,[RCX+0x18]` then the indirect call. The runtime pointer at `[DAT_180652290+0x98]+0x18`, its vtable, and its `+0x20` target were not logged. Adjacent static vtable path: `FUN_1801cca20` Evidence `ev_d52d73056be3f2c852030dd86444fbcb3813d2e972db01410dffe57a29c154e4`/`ev_db14aec8a91fa2f5498de13954935c0058f893beeba77fe843f30ec515b0e0a3` calls `FUN_1801cc810` then `[param_1+0x10]` vtable `+0x18`; `FUN_1801cc810` Evidence `ev_8a399c0f8fbf6bc8f4136eab0efdb84a7d6be72affda553a1804a9ccd82daeb4`/`ev_b3d45fb598b37078f72e377a2531fac12f0a20a30fc8ece7010d9142f8655e3e` calls `FUN_1804d9e84`, can set `EAX=0x80070005` when `local_res10[0]!=2`, and otherwise calls `[DAT_180652290+0xa8]` vtable `+0x18`. `FUN_1804d9e84` Evidence `ev_c919dbfa51b6e6e774fdd79d1d233ae329ec8c6f913cda47de794e0e505b4a18`/`ev_de728778e08664a3aa9c0a4b5552f9abde64081e8c7e1138e82f9115966d52c5` calls `FUN_1804da23c`, propagates its failure, and produces `0x80070006` when `GetProcessUIContextInformation` fails. `FUN_1804da23c` Evidence `ev_c79f6d07d75a830b97a00167644963111952eb85662fb2b19ff4c6635fcaa94d`/`ev_12e9f61c88cfa3ab1468bccdf0978d8ba89224d525ed2c0844529c4562227700` uses `CoGetCallContext`, an interface `+0x18` call, and contains `0x80004005`; it did not show a proven `0x80070057` literal on this chain.

Static E_INVALIDARG candidates. `FUN_180087a6c` Evidence `ev_713ba97e099284527b3fe694f6e777c0ea0c93173180695db74c97a5ec031479`/`ev_bf33e046b9855dc97844ca6cbf182af4493b96abe3ef11e19efdad6b04c75fe0` maps `0x80070578` or `0x80070006` to `0x80070057` and `0x80004004` to zero. Its observed direct callers are `0x180087a20`, `0x1801daed0`, `0x1801dafc0` (Evidence `ev_bb550d8fc772d75036dd84cfd87479e46cb55a703114f7ae36ae0e662d018f32`), each of which calls a different downstream vtable slot (`+0x58`, `+0x68`, `+0x48`) and was not proven reached by the logged `FUN_18005def0` `+0x20` call. `FUN_1801c0ee0` contains `param_4==0 -> 0x80070057` (Evidence `ev_db6597890debf0471d7a4e4d470cf9527d1bb6331f789578d64357db5391ac5e`) but `procedure_callers` returned zero observed direct callers (Evidence `ev_3bcb2a06d7a6bf9896dcb1ed847af88dc2c6ec8192be2b618f34d8d79aa754ba`). Raw byte search for `57000780` in `.text` returned 100 matches with `complete=false` (Evidence `ev_1f23f89b79e9081f8adaacf4f5df50814fcd8bb96b89b8d32e4f44c751295fd1`), so it cannot attribute a literal to the runtime path.

Observation / Inference / Unknown. OBSERVATION: all commands, outputs, hashes, Evidence IDs, the single runtime target line, and the decoded slots above. INFERENCE: the `0x80070057` was produced deeper than the probed `vtable+0x38` boundary and propagated unchanged; `FUN_180087a6c`'s `0x80070006 -> 0x80070057` conversion is a plausible static candidate, not a proven runtime cause. UNKNOWN: the runtime object at `[DAT_180652290+0x98]+0x18`, its vtable and `+0x20` target, and the exact instruction/literal that produced `E_INVALIDARG` at runtime. No candidate was promoted to a root-cause claim.

Evidence retention: a second REA session re-exported to the original bundle path and replaced it with 18 records; the original 1260-record bundle remained in `twinui-pcshell-0x1cc9f0-reset.json` (13958002 bytes), was imported (`{"imported":1258,"unknowns_added":0,"total":1276}`), and the authoritative merged bundle `twinui-pcshell-0x1cc9f0-merged-20261125.json` is 14042953 bytes / 1276 records / 0 unknowns, SHA-256 `4678CA01FB7CEC82485BD9E67142CCB609DF7988AC3107E6748768BE8694F866`; final `binary_session` observed `open=false`, `cleanup_pending=false`, and `evidence_records=0` after reset. VERDICT: the exact logged runtime target was decompiled without inference; the deeper HRESULT producer remains Unknown because the narrow diagnostic did not capture the nested vtable target. **No Windows 8.1 shell success claimed; no host `explorer.exe` launch.**

### 12.16 Read-only deep trace of the nested `vtable+0x20` object behind `twinui.pcshell.dll+0x1CC9F0`

Scope: this pass used only the saved REA/Ghidra snapshot and read-only static inspection. No source file, `Makefile`, `wrp81.def`, test, build output, build, Sandbox run, host `explorer.exe` launch, commit, push, or production behavior change occurred. Ghidra checkpoint mode was disabled in the active REA session; closing retained Evidence but left the original executable bytes unchanged. No Windows 8.1 shell success is claimed.

#### 12.16.1 Exact commands and baseline

Baseline exact command:

```powershell
$ErrorActionPreference='Stop'
$r='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\real-target-report.md'
$l='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\superpowers\plans\ledger-wrp81.md'
"REPORT_LINES=$((Get-Content -LiteralPath $r).Count)"
"LEDGER_LINES=$((Get-Content -LiteralPath $l).Count)"
"SECTION_12_16_COUNT=$((Select-String -LiteralPath $r -Pattern '^### 12\.16 ').Count)"
"LEDGER_189_COUNT=$((Select-String -LiteralPath $l -Pattern '^189:').Count)"
```

Exact observed output:

```text
REPORT_LINES=9917
LEDGER_LINES=284
SECTION_12_16_COUNT=0
LEDGER_189_COUNT=0
```

Target open exact Code Mode command:

```js
await tools.rea.open_binary({
  path:'C:\\Windows\\System32\\twinui.pcshell.dll',
  provider_id:'ghidra',
  snapshot_path:'C:\\Users\\Ryzen\\Desktop\\WIN81SHELL CPP EDITION\\.superpowers\\sdd\\2026-11-25-serviceprovider-vtable28-probe\\rea\\focused-20261125\\twinui-pcshell-0x1cc9f0-snapshot.json'
});
```

Exact observed result: `path=C:\Windows\System32\twinui.pcshell.dll`, `sha256=5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142`, `kind=executable`, `format=pe`, `architecture=x86_64`; `binary_session` observed `open=true`, `evidence_records=18`, `cleanup_pending=false`, `persistence="memory"`. Overview Evidence `ev_f9acd97b646aa1c29a20c18f8b3e9dffb1523c39c2ceb071a35cd7a5162ecc32` reported `image_base=0x180000000`, `procedure_count=31446`, `segment_count=9`.

Representative decompilation commands (all retained as Evidence records):

```js
await tools.rea.procedure_pseudo_code({procedure:'FUN_1801cc9f0'});
await tools.rea.procedure_assembly({procedure:'FUN_1801cc9f0'});
await tools.rea.procedure_pseudo_code({procedure:'FUN_18005def0'});
await tools.rea.procedure_assembly({procedure:'FUN_18005def0'});
await tools.rea.procedure_pseudo_code({procedure:'FUN_180085ab4'});
await tools.rea.procedure_pseudo_code({procedure:'FUN_180040044'});
await tools.rea.inspect_pe_imports({path:'C:\\Windows\\System32\\twinui.pcshell.dll'});
```

#### 12.16.2 Upper two levels: exact call chain and branch enumeration

Exact observed output retained from the Evidence bundle:

```text
ev_6ccf182fec7cc245ed66c89f37854ac64de5e34080f3b03aa6f2d4375c03617f
FUN_1801cc9f0(void):
  (**(code **)(**(longlong **)(DAT_180652290 + 0x98) + 0x20))();

ev_7a00ec44d0dfd477e6603c618d548088b669da79dbcf9f5de5943d956b08db18
FUN_1801cc9f0 assembly:
  0x1801cc9f0: MOV RAX, qword ptr [0x180652290]
  0x1801cc9f7: MOV RCX, qword ptr [RAX + 0x98]
  0x1801cc9fe: MOV RAX, qword ptr [RCX]
  0x1801cca01: MOV RAX, qword ptr [RAX + 0x20]
  0x1801cca05: JMP qword ptr [0x180542ff8]

ev_ab07ee00b58cf38e227a5f2aeab66ed21dd0c036562c7f156357d613106b9b98
FUN_18005def0(param_1,param_2,param_3,param_4,param_5,param_6,param_7):
  plVar1 = *(longlong **)(param_1 + 0x18);
  if (plVar1 == (longlong *)0x0) {
    uVar2 = 0x8007000e;
  }
  else {
    uVar2 = (**(code **)(*plVar1 + 0x20))(plVar1,param_2,param_3,param_4,param_5,param_6,param_7);
  }
  return uVar2;

ev_e1509337c0686741a12bca624508b3230233f189f3334eb6cb497c0efd0db262
FUN_18005def0 assembly (prefix):
  0x18005def0: PUSH RBX
  0x18005def2: SUB RSP, 0x40
  0x18005def6: MOV RCX, qword ptr [RCX + 0x18]
  0x18005defa: MOV R11D, R9D
  0x18005defd: MOV RBX, RDX
  0x18005df00: TEST RCX, RCX
  0x18005df03: JZ 0x18005df40
  0x18005df0a: MOV RAX, qword ptr [RCX]
```

Branch/API conclusion for the two functions actually on the logged path: `FUN_1801cc9f0` has zero conditional branches and no Win32/user32 calls; RDX, R8 and R9 are passed through untouched to the computed tail jump. `FUN_18005def0` has exactly one branch, the null-member test that returns `0x8007000e` (`E_OUTOFMEMORY`), not `0x80070057`; all seven arguments are forwarded unchanged to `[member]+0x20`. Neither function directly tests the incoming `rdx_hwnd` (`0x200A8`) or `r8` (`1`), and neither directly calls `GetWindowBand`, `SetWindowBand`, `RegisterShellHookWindow`, `SetPropW`, or `GetWindowThreadProcessId`.

#### 12.16.3 Corrected constructor and the `+0x18` member identity

Earlier §12.15 treated `FUN_1801cc7a0` as a constructor and `FUN_180065834` as a possible member initializer. That interpretation is corrected here: `FUN_1801cc7a0` is a destructor/cleanup routine (it writes the two vtables and releases members), and `FUN_180065834` is a generic COM release helper (Evidence `ev_f541c03a4dfb3e26361ab20db9883a050a2f7b2bdf13fc2f9ead88ad6ab5c1e7` / `ev_deb44266fdd30334d3d3115a16dde98202924d7303963ae97e6c56ea472e5de8`; 64 observed caller refs in `ev_1accc91e0ffddcc07d9dfbc51d383939c2958402ea885162ae2cf68eddccdbce`).

The real constructor is `FUN_180085ab4`, recovered from vtable xrefs. Exact observed xrefs:

```text
xrefs(0x1805000b8) -> ["0x180085afe","0x180085b05","0x1801cc7aa","0x1801cc7b4"]
  Evidence ev_78fb7c2137a93f9cfa864b888d8c3ddeb150f98ee1a5e394756b595a6e7d2353
xrefs(0x180500060) -> ["0x180085b08","0x180085b0f","0x1801cc7b9","0x1801cc7c0"]
  Evidence ev_5e4912b8ce433808f947f872ced0522ef5b56414fe0c37b5ac085ce79e5364d8
resolve_containing_procedure(0x180085afe) -> FUN_180085ab4 @ 0x180085ab4
  Evidence ev_274d7ad654534d94410b0c455a865f47f8eb6a4ef40929ca627a277e3dacab71
inspect_native_instruction(0x180085afe) -> LEA RAX,[0x1805000b8], bytes=488d05b3a54700
  Evidence ev_b4516071f050ee365b345db995899577c7c175ca58312670f06629265b42cb45
```

Exact observed constructor output (Evidence `ev_65b2fe3667474c35110a16e7d2447d607bc608684dfecff68300e86431aed49c`):

```text
undefined8 * FUN_180085ab4(undefined8 *param_1,longlong *param_2)
{
  FUN_180040044();
  *(undefined4 *)((longlong)param_1 + 0x2c) = 1;
  *param_1 = &PTR_FUN_180500160;
  param_1[4] = &PTR_FUN_180500108;
  if (DAT_18064faa0 != 0) {
    (**(code **)(*(longlong *)DAT_18064faa0 + 8))();
  }
  *param_1 = &PTR_FUN_1805000b8;
  param_1[4] = &PTR_FUN_180500060;
  param_1[6] = param_2;
  if (param_2 != (longlong *)0x0) {
    (**(code **)(*param_2 + 8))(param_2);
  }
  return param_1;
}
```

This constructor installs exactly the two runtime vtables seen in §12.15: primary `0x1805000b8` at `+0` and secondary `0x180500060` at `+0x20`. The logged call used `vtable+0x38` on the secondary table (`FUN_1801cc9f0`), which tail-dispatches through the primary table `+0x20` (`FUN_18005def0`).

Base initializer `FUN_180040044` (Evidence `ev_d37ba7f133f29d0c60db8bf4f5d523341f9071daabad65e7dd9db332096395b8`) populates the `+0x18` member consumed by `FUN_18005def0`:

```text
ppvObject = (void **)(param_1 + 3);
HVar4 = CoCreateFreeThreadedMarshaler((LPUNKNOWN)0x0,&local_res8);
if (-1 < HVar4) {
  p_Var2 = local_res8->lpVtbl->QueryInterface;
  (*p_Var2)(pIVar3,(IID *)&DAT_180555ea8,ppvObject);
}
if (local_res8 != (IUnknown *)0x0) { ... Release ... }
```

`read_bytes(0x180555ea8,16)` Evidence `ev_9a37c70f86a0ee41955ca08c7b4b4943bf2983835b6418df6efe1f049e9d84d0` returned `0300000000000000c000000000000046`, i.e. `IID_IMarshal = {00000003-0000-0000-C000-000000000046}` (confirmed from `C:\Users\Ryzen\Desktop\w64devkit\include\objidlbase.h:536`). Therefore the member at `+0x18` is the free-threaded marshaler's `IMarshal` interface pointer, and the deeper call is `IMarshal` slot `+0x20`.

#### 12.16.4 Win32/user32 API census and adjacent HRESULT producers

Exact command:

```js
await tools.rea.inspect_pe_imports({path:'C:\\Windows\\System32\\twinui.pcshell.dll'});
```

Exact observed output from Evidence `ev_b797fddc88ee326523415433b16e5370417d571038904d62490a146de7552a5c`: `dll_count=116`, `function_total=814`; filtered hits were only:

```text
api-ms-win-core-com-l1-1-0.dll                         CoCreateFreeThreadedMarshaler  IAT_RVA=5511424  (0x180541900)
USER32.dll                                             IsWindowArranged               IAT_RVA=5510920  (0x180541708)
api-ms-win-rtcore-ntuser-private-l1-1-0.dll            IsWindowInDestroy              IAT_RVA=5514720  (0x1805425e0)
api-ms-win-rtcore-ntuser-private-l1-1-0.dll            GetWindowBand                  IAT_RVA=5514736  (0x1805425f0)
```

No `SetWindowBand`, `RegisterShellHookWindow`, `SetPropW`, `GetWindowThreadProcessId`, `GetParent`, or `IsWindow` import was observed in `twinui.pcshell.dll`.

`xrefs(0x1805425f0)` returned 24 code references (Evidence `ev_b662459b914d7e6dd5da606c874e748efaf94e33b1bcd72a8b47d1713149c99a`). One resolved procedure is `FUN_1801cb994` (Evidence `ev_45490d69c8077605d7cfc2e778a37d1177b41be77ddc89f0d25065ccd729948f`), which calls `IsWindowVisible(param_1)`, then `GetWindowBand(*param_2,piVar1)` and checks band values `1` and `8`; on `GetWindowBand` failure it returns `0`, not an HRESULT. This is an adjacent static path and was **not** proven to be reached from the logged `FUN_18005def0` `+0x20` call.

Adjacent HRESULT producers were checked but not promoted to the runtime cause:

- `FUN_1801cc810` Evidence `ev_d8835a619812b32f48301417d176d8933fb7dc63b96856e371d9b55d9e0ae57e` calls `FUN_1804d9e84`; if `local_res10[0] != 2` it sets `iVar1 = -0x7ff8fffb` (`0x80070005`, `E_ACCESSDENIED`), not `0x80070057`; otherwise it calls `[DAT_180652290+0xa8]` vtable `+0x18`.
- `FUN_1804d9e84` Evidence `ev_809e7a2f9648f094cd370057cbad69330e337ec9e81de79be274094ad247e5c4` calls `FUN_1804da23c`, propagates failure, and produces `-0x7ff8fffa` (`0x80070006`) when `GetProcessUIContextInformation` fails.
- `FUN_180087a6c` (already documented in §12.15) can map `0x80070578`/`0x80070006` to `0x80070057`, but its observed callers (`0x180087a20`, `0x1801daed0`, `0x1801dafc0`, Evidence `ev_bb550d8fc772d75036dd84cfd87479e46cb55a703114f7ae36ae0e662d018f32`) use different vtable slots and were not proven on this runtime path.
- No branch on `rdx_hwnd=0x200A8`, `r8=1`, or a literal `0x80070057` was found in `FUN_1801cc9f0` or `FUN_18005def0`.

#### 12.16.5 Deeper `IMarshal` target: bounded static trace, still Unknown at runtime

`ole32.dll` SHA-256 `62AAFAC04D51F696EED16797BEA01F34F1BE18B03C0C7F08661867108BF36332` only forwards `CoCreateFreeThreadedMarshaler` (Evidence `ev_5deb843b925e8afa787d4ed207b907273c41c0ef439354616d48e5e22ab3b9a2`). The implementation is in `combase.dll` SHA-256 `6908E8BE4EDD4D8824E0C2AAFCB742E569F2E686E43162638882252B9FCF535F` (Evidence `ev_807f2f1c67d9bd58c4b43a12780c3a18b2a21572f33a12fba65a5f849c3586b8`):

```text
if (ppunkMarshal == (LPUNKNOWN *)0x0) { return -0x7ff8ffa9; }   // 0x80070057
...
This = HeapAlloc(DAT_1803034f0,0,0x18);
if ((LPUNKNOWN)This == (LPUNKNOWN)0x0) { return -0x7ff8fff2; } // 0x8007000e
...
HVar1 = (*QueryInterface)(This,(IID *)&DAT_18028e4f8,ppunkMarshal); // IID_IUnknown
```

That direct `0x80070057` branch requires a null output pointer; `FUN_180040044` passes `&local_res8`, so this branch is not taken on the observed path. The FTM outer `QueryInterface` at `0x18005c4e0` (Evidence `ev_255492e4432c69ea8444b329b39cf7cc84a461ac34ad670b212721b47e791e26` / `ev_fd039d30cc5dfeec0c9d950cd696ac74a341611c20d4cf3e6fb831e9858702bd`) accepts `IID_IMarshal` (`0x18028e4b8`, decoded from `ev_52f13cc5fc031525df916a6182d8aa32212e0503767e961f56bf7a303f214e26` bytes `0300000000000000c000000000000046`) and returns the inner interface pointer. The inner `QueryInterface` at `0x1800137f0` (Evidence `ev_0875c1948b8e5c91ce4e1b8bdd713e63c43187dfa6d191fca14df2e2a50a1655` / `ev_4f19da07afd6def058c6c66d0cb9f65af139b649632ccbe3df68ad2cc868fe0d`) explicitly rejects `IID_IMarshal2` `{000001D0-0000-0000-C000-000000000046}` (`ev_678a6173a0c343fc4e67a53d0ab93d8bbb9b01f4a16dd73df8c09d7f55a603ff`) with `E_NOINTERFACE` (`0x80004002`) and delegates other IIDs to the outer object; it contains no `E_INVALIDARG` branch.

A static vtable read at `0x180244558` (Evidence `ev_7c77ed2a5b9d1ca6148c23827caa7f9c781e10be4c116ea68d1d91acd85c84bb`) yielded only three restored slots plus tail data; the apparent `+0x20` thunk `0x180134a70` resolves to `FUN_1800f05f0` (Evidence `ev_908ded50dffe25430f55b088e5f5af27250e8255827673e4dcdc36f2473bf9ce` / `ev_4e52332328151bae8b5d98b06d1086201a40ea42482ba849c1b094324690de3b`), which is just an interlocked increment:

```text
int FUN_1800f05f0(longlong param_1)
{
  LOCK();
  piVar1 = (int *)(param_1 + 0x10);
  iVar2 = *piVar1;
  *piVar1 = *piVar1 + 1;
  UNLOCK();
  return iVar2 + 1;
}
```

That result is AddRef-shaped and does not match a nine-slot `IMarshal` implementation, so this restored table is not treated as the runtime `+0x20` target. The heap-allocated FTM interface vtable is not statically recoverable with enough certainty from this artifact. Accordingly:

- OBSERVATION: the nested member is an `IMarshal` pointer created through `CoCreateFreeThreadedMarshaler` + `QueryInterface(IID_IMarshal)`; the direct `combase.dll` `E_INVALIDARG` branch requires a null output pointer and was not taken in the logged call.
- INFERENCE: `0x80070057` was produced deeper than the probed `vtable+0x38` boundary and propagated unchanged through `FUN_1801cc9f0` and `FUN_18005def0`.
- UNKNOWN: the exact runtime vtable/function at `[member]+0x18 -> vtable+0x20`, the instruction that produced `0x80070057`, and whether any user32/Win32 call inside that deeper COM implementation was responsible. No static candidate is promoted to a root-cause claim.

#### 12.16.6 Minimal SDK-only fix options — proposed, not applied

0. **Recommended now: no production change.** Keep the fail-fast `RaiseFailFastException` log-and-forward hook, unchanged HRESULTs, unchanged exception context, and the existing authorized `CreateWindowInBand` fallback gate. The two probed functions are proven pass-through stages; suppressing or rewriting them would hide a real downstream failure.

1. **Diagnostic-only next probe (smallest authorized change).** Extend the existing narrow `twinui.dll+0x8750E` log-and-forward trampoline to also log, from the `twinui.pcshell.dll+0x1CC9F0` boundary: the nested pointer `[obj+0x18]`, its vtable `[nested]`, the resolved `vtable+0x20` target as `module.dll+RVA`, and incoming `RDX`/`R8`/`R9`. Forward all registers unchanged and return the original `EAX`. Install only from the existing loader notification using `VirtualProtect` plus signature-checked `WriteCheckedCodeBytes`; re-run only in disposable Sandbox. This is the only option that can convert the remaining Unknown into an observation.

2. **Conditional correction, only after option 1 proves a defect in our own boundary.** If the logged nested target is an SDK-observable site/window interaction created by our shim path, correct exactly that call with a forward-first SDK-only shim. Do not rewrite the HRESULT, suppress fail-fast, mutate context, synthesize interfaces, proxy unrelated IIDs, or broaden the fallback class set.

Explicitly rejected: suppressing `RaiseFailFastException`, rewriting `0x80070057`, mutating exception context, patching all of `twinui.dll`/`twinui.pcshell.dll`, broadening `CreateWindowInBand` beyond the three authorized classes, synthesizing COM objects, or claiming Windows 8.1 shell success. No option was implemented in this pass.

#### 12.16.7 Evidence retention and cleanup

Exact observed filesystem output after export:

```text
FILE=combase-deep-snapshot.json BYTES=50223 SHA256=0534F0E1D5654F6E561AC7D31C6BB1B38371E7962C3F9EEB901A8021C7CCD841
FILE=combase-ftm-1800f05f0-20261126.json BYTES=1810956 SHA256=35D0E6C54B328478645A524003D7C461F4A2462BC004B784CD23E21876DCC466
FILE=combase-ftm-snapshot.json BYTES=106412 SHA256=0903B29452F6267CE02CB0F4B4F178324C6FFDDC0A3666F77F3493F12584483E
FILE=twinui-chain-ole32-combase-20261126.json BYTES=1754767 SHA256=2EFD45FAACACED5FF94430E8C05B41696632775EDEAB068CB4F980205D1D2431
FILE=twinui-pcshell-1801cc9f0-deep-20261126.json BYTES=1602390 SHA256=9CF69FD53B6885FEC0A42CABCDE53BBEC3F4BB397340DFDA5A9A17FADEF462F6
FILE=twinui-pcshell-deep-snapshot.json BYTES=1620385 SHA256=6B8326A0EB32A6DB993D7C9CFD2F56D59A068DF718BF68768AF6CBAE05C475EF
```

Final `export_evidence_bundle(...'combase-ftm-1800f05f0-20261126.json', overwrite=true)` observed `{"bytes":1810956,"records":97,"unknowns":0}`; final `close_binary(...'combase-ftm-snapshot.json', overwrite=true)` observed evidence_records=18. Final `binary_session({detail:'summary'})` observed `open=false`, `evidence_records=97`, `cleanup_pending=false`.

VERDICT: the real constructor and both upper vtable levels are now documented with Evidence; the `+0x18` member is an FTM `IMarshal` interface; no Win32/user32 call or `rdx`/`r8` check in the two logged functions can produce `0x80070057`. The exact deeper producer remains Unknown. **No Windows 8.1 shell success claimed; no host `explorer.exe` launch.**

### 12.17 `DAT_1805bcff8` setter/vtable contract and source-boundary audit (read-only)

Scope: focused, read-only continuation of §12.14-§12.16. No source, `Makefile`, `wrp81.def`, test, build output, build, Sandbox run, host `explorer.exe` launch, commit, push, or Windows 8.1 shell-success claim occurred. Only this report and ledger entry 190 were appended. Every PowerShell command set `$ErrorActionPreference='Stop'` and ran in the foreground.

Baseline command:

```powershell
$ErrorActionPreference='Stop'
$report='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\real-target-report.md'
$ledger='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\superpowers\plans\ledger-wrp81.md'
$rl=Get-Content -LiteralPath $report
$ll=Get-Content -LiteralPath $ledger
"REPORT_LINES=$($rl.Count)"
"LEDGER_LINES=$($ll.Count)"
"SECTION_12_17_COUNT=$(($rl | Select-String -SimpleMatch '### 12.17 ').Count)"
"LEDGER_190_COUNT=$(($ll | Select-String -SimpleMatch '190. ').Count)"
"BAD_HASH_COUNT=$(($rl | Select-String -SimpleMatch '384CF937D902E01C198FDC1FF877A4DA30B679413F34621B31CBB392E0DE575D').Count)"
'--- REPORT TAIL ---'
$rl | Select-Object -Last 8
'--- LEDGER TAIL ---'
$ll | Select-Object -Last 8
```

Exact observed output:

```text
REPORT_LINES=10155
LEDGER_LINES=286
SECTION_12_17_COUNT=0
LEDGER_190_COUNT=0
BAD_HASH_COUNT=3
--- REPORT TAIL ---
FILE=twinui-chain-ole32-combase-20261126.json BYTES=1754767 SHA256=2EFD45FAACACED5FF94430E8C05B41696632775EDEAB068CB4F980205D1D2431
FILE=twinui-pcshell-1801cc9f0-deep-20261126.json BYTES=1602390 SHA256=9CF69FD53B6885FEC0A42CABCDE53BBEC3F4BB397340DFDA5A9A17FADEF462F6
FILE=twinui-pcshell-deep-snapshot.json BYTES=1620385 SHA256=6B8326A0EB32A6DB993D7C9CFD2F56D59A068DF718BF68768AF6CBAE05C475EF
```

Final `export_evidence_bundle(...'combase-ftm-1800f05f0-20261126.json', overwrite=true)` observed `{"bytes":1810956,"records":97,"unknowns":0}`; final `close_binary(...'combase-ftm-snapshot.json', overwrite=true)` observed evidence_records=18. Final `binary_session({detail:'summary'})` observed `open=false`, `evidence_records=97`, `cleanup_pending=false`.

Runtime log command:

```powershell
$ErrorActionPreference='Stop'
$lines=Get-Content -LiteralPath 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
"COUNT=$($lines.Count)"
for($i=336;$i -le 357;$i++){ '{0,4}: {1}' -f ($i+1), $lines[$i] }
```

Exact observed output (the decisive lines are 339, 340, 354, 357, 358):

```text
COUNT=368
 339: [pid=5108 tid=4568] wrp81: loader notification twinui.dll
 340: [pid=5108 tid=4568] wrp81: twinui vtable+0x38 probe installed stub=00007ffacbe80000
 354: [pid=5108 tid=4568] wrp81: twinui38-probe dat=0x0000000003829D30 rcx=0x0000000003829D30 vtable=0x00007FFADCBC0060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADC88C9F0 rdx_hwnd=0x00000000000200A8 r8=0x0000000000000001 r9=0x000000000743EE20 -> hr=0x80070057
 355: [pid=5108 tid=4568] wrp81: ntuser-destroy hwnd=00000000000200a8 class=WindowManagementEvents caller=0x7FFADBF20F3D
 356: [pid=5108 tid=4568] wrp81: ntuser-destroy-stack count=9: wrp81.dll+0xDB9F twinui.dll+0x120F3D wrp81.dll+0x26C4 windows.immersiveshell.serviceprovider.dll+0x96A0 windows.immersiveshell.serviceprovider.dll+0x8901 windows.immersiveshell.serviceprovider.dll+0x25444 windows.immersiveshell.serviceprovider.dll+0x24F30 KERNEL32.DLL+0x17124 ntdll.dll+0x4CC91
 357: [pid=5108 tid=4568] wrp81: sp-probe component_this=0x00000000012E9478 vtable=0x00007FFADC24F228 target_fn=twinui.dll+0x873D0 target=0x00007FFADBE873D0 -> hr=0x80070057
 358: [pid=5108 tid=4568] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=000000000743f590
```

The full 337-358 extraction was also observed verbatim in the command output; lines 341-353 are repeated `CreateWindowInBand`/`sp-probe` activity and are not reproduced here because they add no new `DAT_1805bcff8` fact.

REA target identity: `C:\Windows\System32\twinui.dll`, SHA-256 `384CF937D902E01C198FDC1FF877A4DA30B679413F34621B31CBB392E0DE575D`, image base `0x180000000`, segments `.text 0x180001000-0x180447fff`, `.rdata 0x180448000-0x1805b4fff`, `.data 0x1805b5000-0x1805c6fff` (Evidence `ev_e68fdc959a0870fa96693cf8e74ab270c7644e9b40c6ca9581430de4abb1317b`).

#### 12.17.1 The global's setter is a COM vtable slot, not a raw assignment

Exact REA command and output:

```text
search_bytes({pattern:'e0 dc 09 80 01 00 00 00',start:'0x180448000',end:'0x1805b5000',limit:50})
-> ev_18098b8b0cec459636683795af96b1a1371b2d0ecf6a38859ee2e1aeedba6393
{"matches":[{"address":"0x18044f1f8","segment":".rdata","file_offset":4513272,"procedure":null}],"searched":{"blocks":[{"segment":".rdata","start":"0x180448000","end":"0x1805b4fff","bytes":1495040},{"segment":".data","start":"0x1805b5000","end":"0x1805b5000","bytes":1}],"bytes":1495041,"skipped_uninitialized":[],"skipped_not_loaded":[],"skipped_overlays":[]},"complete":true,"next_cursor":null}

read_bytes({address:'0x18044f1c0',length:0xc0})
-> ev_b6d40cf065ea999c25cff4b4aabf6b43207dd91a9e30cb63ac1153bc4028d1c0
bytes_hex="f0293e8001000000b0283e8001000000d0e5098001000000702b3e800100000040600f800100000070030f8001000000f0030f8001000000e0dc09800100000030293e800100000030600f800100000060030f8001000000e0030f8001000000e08206800100000020600f800100000050030f8001000000d0030f80010000001054078001000000c0f0098001000000d073088001000000d02b3e8001000000800413800100000010600f800100000070060a800100000030060a8001000000"

procedure_assembly({procedure:'0x18009dce0'})
-> ev_de9d66adde337e54556839010491acf61347df00cd2a0071e4cfba193128a0e3
0x18009dce0: SUB RSP, 0x28
0x18009dce4: LEA RCX, [0x1805bcff8]
0x18009dceb: CALL 0x180025c28
0x18009dcf0: XOR EAX, EAX
0x18009dcf2: ADD RSP, 0x28
0x18009dcf6: RET

procedure_pseudo_code({procedure:'0x18009dce0'})
-> ev_ec39c2f474cfdf65e8532e438f3af44a303e1bf3aad635b0f9d704aea9893c3c
undefined8 FUN_18009dce0(void)
{
  FUN_180025c28(&DAT_1805bcff8);
  return 0;
}
```

Interpretation: `0x18044f1f8 - 0x18044f1c0 = 0x38`, so `FUN_18009dce0` is slot `+0x38` of vtable base `0x18044F1C0`. It discards the incoming COM `this` in RCX, substitutes `&DAT_1805bcff8` as the first argument to `FUN_180025c28`, and forwards the incoming RDX as the new pointer. `FUN_180025c28` AddRefs RDX, stores it into `[RCX]`, and releases the old value (Evidence `ev_4e782169dd8d7fccd8ed69ee9a7f489da0e671ba6d4d50932a7dd85f9b33c204` / `ev_80f19c963d3cb244915242dd008a4a14ed55dee6dcf7d559fedf5c419eb7a793` from §12.14). `FUN_1803e2930` later calls slot `+0x10` on the stored object to release it (Evidence `ev_0c10de3438d54260a7075ecb36cd71d9299dd4896be3d18bcfaa12e4854bcf28`). The global is therefore a reference-counted COM interface pointer.

Do not confuse this setter interface with the object logged at line 357. The line 357 component vtable is `twinui.dll+0x44F228`; its `+0x28` slot is `FUN_1800873d0`, while its `+0x38` slot was previously shown to be `FUN_180130480` (§12.14 Evidence `ev_8ef9cfa58a514070b7d25c11a506cd7c3a822dfff09e691f6f7ae36e7f9d41aa`). The global's setter lives at `0x18044F1F8` (`+0x38` from `0x18044F1C0`), a different vtable base.

Exact REA xref outputs:

```text
xrefs({address:'0x18009dce0',direction:'to',limit:100})
-> ev_751e69a3de533b5b591570625a55c9eff14decbe3209dc4ca0437bf574018f35
["0x18044f1f8","0x1804943e9","0x1805d0a8c"]

inspect_native_instruction({address:'0x1804943e9'})
-> ev_9f3e061bc8522245ec0909114030fae0789be627b80b1438742c206f6882bf2a
{"status":"data","containing_data":{"address":"0x180492b98","length":56490,"type_id":"/CFG/GuardCfgTableEntry[11298]","provenance":"ghidra-listing"}}

inspect_native_instruction({address:'0x1805d0a8c'})
-> ev_2430b8c31c7e38b4437f790ce14fed34503eef850903230b3af01a47f3ebe22c
{"status":"data","containing_data":{"address":"0x1805d0a8c","length":12,"type_id":"/PE/_IMAGE_RUNTIME_FUNCTION_ENTRY","provenance":"ghidra-listing"}}
```

The two non-vtable xrefs are CFG/unwind data, not callers; no direct code caller of the setter was found.

#### 12.17.2 The global's `+0x38` contract is `RegisterSink(object, BOOL add/remove)`

Exact REA commands and key observed output:

```text
procedure_pseudo_code({procedure:'0x1803e28b0'})
-> ev_0922ab4b8e9e5a576a31ad192f5a576d3931c16e1f5ffed3fa1612e58880e3c5
iVar1 = (**(code **)(*(longlong *)DAT_1805bcff8 + 0x38))
              (DAT_1805bcff8,*(longlong *)(param_1 + 0x18),1);

procedure_pseudo_code({procedure:'0x1803e2930'})
-> ev_0c10de3438d54260a7075ecb36cd71d9299dd4896be3d18bcfaa12e4854bcf28
(**(code **)(*(longlong *)DAT_1805bcff8 + 0x38))
          (DAT_1805bcff8,*(longlong *)(param_1 + 0x20),0);
lVar1 = DAT_1805bcff8;
if (DAT_1805bcff8 != 0) {
  DAT_1805bcff8 = 0;
  (**(code **)(*(longlong *)lVar1 + 0x10))();
}

procedure_pseudo_code({procedure:'0x18006eca0'})
-> ev_3524747be1f6fc9b550e5cbeba6e2c0b05a70e4e6b08b94af358df4ddaae3a4c
if (param_3 != 0x343) goto LAB_18006ed06;
if (*(longlong *)(param_1 + 8) != 0) {
  (**(code **)(*(longlong *)DAT_1805bcff8 + 0x38))(DAT_1805bcff8,*(longlong *)(param_1 + 8),1);
}

procedure_assembly({procedure:'0x1800873d0'})
-> ev_cb8bee17ce0ec21ee2c2f4f203067e41ecfc357a15d14884d525f392b3dc61e1
0x1800874f6: MOV RCX, qword ptr [0x1805bcff8]
0x1800874fd: MOV R8D, 0x1
0x180087503: MOV RDX, qword ptr [RSI + 0x60]
0x18008750a: MOV RAX, qword ptr [RCX]
0x18008750e: CALL qword ptr [0x1804921e8]
0x180087514: MOV EDI, EAX
0x180087516: TEST EAX, EAX
0x180087518: JS 0x180120f15
```

All four call sites pass an object pointer in RDX and a Boolean in R8: `1` to add/register and `0` to remove/unregister. `FUN_1800873d0` passes the `WindowManagementEvents` HWND-like object from `*(param_1+0x60)`. Slot `+0x10` is used as `Release`. This is a Window Management Events sink/registration interface; it is not `IMarshal`.

#### 12.17.3 The runtime global points at an FTM `IMarshal` object, so its type is wrong

The line 354 arithmetic from §12.15 is repeated here for clarity: `0x00007FFADC88C9F0 - 0x1CC9F0 = 0x00007FFADC6C0000`; `0x00007FFADCBC0060 - 0x00007FFADC6C0000 = 0x500060`. `read_bytes(0x180500060,0x80)` on `twinui.pcshell.dll` (Evidence `ev_8f2622a2d1ca92051dbfaf78616803178e77275f7a3b519ade32fc141a5faf5c`) decoded correctly as:

```text
+0x18 = 0x1801cc810
+0x20 = 0x1801cca20
+0x38 = 0x1801cc9f0
```

§12.16 proved that `FUN_1801cc9f0` tail-forwards to `[FTM+0x20]` and that the underlying object was created by `CoCreateFreeThreadedMarshaler` and QI'd for `IID_IMarshal {00000003-0000-0000-C000-000000000046}`. `IMarshal::GetMarshalSizeMax` has a marshalling-parameter signature; the observed call supplies `(window object, 1, R9)` and receives `0x80070057` from deeper COM code. Exact deeper producer remains Unknown, but the interface mismatch at `DAT_1805bcff8+0x38` is now directly evident from both sides.

The service GUIDs used by `FUN_1800873d0` were decoded exactly:

```text
cf69d00c9bacf44195713a95a62c36a1 -> {0CD069CF-AC9B-41F4-9571-3A95A62C36A1}
8893232a85fc7740981e9e4205cf9451 -> {2A239388-FC85-4077-981E-9E4205CF9451}
```

Local registry check (§12.16) showed `HKCR\CLSID\{0CD069CF-AC9B-41F4-9571-3A95A62C36A1}` default `Window Management Events`, `InProcServer32`, `ThreadingModel=Apartment`, `twinui.dll`; `{2A239388-FC85-4077-981E-9E4205CF9451}` had no local registry match. REA search bytes found both GUIDs at `0x1804a7b48` and `0x1804a7b58` (Evidence `ev_dece0a1a46652e7f891b4a8c14352805d60d8c745bd7f281f7c4e5958c73f703`). `FUN_1800873d0` calls `IUnknown_QueryService(*(param_1-8), SID={2A239388...}, IID={2A239388...}, &service)`, then `[service+0x18](&CLSID WindowManagementEvents)`, then creates the hidden `WindowManagementEvents` window, then calls the global's `+0x38`.

#### 12.17.4 Source-boundary audit: no path in `wrp81.dll` supplies or alters the global

Exact tool commands and observed output:

```text
grep({pattern:'0CD069CF|2A239388|WindowManagement|Window Management',path:'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\src',include:'*.{cpp,h}',limit:100})
-> Found 1 matches
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\src\dllmain.cpp:
  Line 707: // RCX is the DAT pointer, RDX the WindowManagementEvents HWND, R8 the literal

grep({pattern:'FreeThreaded|Marshal|QueryService|IUnknown_QueryService|CoCreateFreeThreadedMarshaler',path:'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\src',include:'*.cpp',limit:100})
-> No matches found
```

`read({path:'src\com_hooks.cpp',offset:515,limit:85})` observed `Hooked_CoCreateInstance` intercepting only these exact pairs: `CLSID_Wrp81ApVisual`/`IID_Wrp81ApVisual`, `CLSID_StartMenuCache81`/`IID_Wrp81StartMenuCache81`, `CLSID_SettingSyncTask81`/`IID_Wrp81SettingSyncTask81`, `CLSID_ExplorerLauncher81`/`IID_Wrp81ExplorerLauncher81`; all others go to `real(rclsid,outer,context,riid,ppv)` with `ctx=real-CoCreateInstance`. There is no hook for `{0CD069CF...}` or `{2A239388...}`. `read({path:'src\dllmain.cpp',offset:650,limit:200})` observed `Wrp81InstallTwinuiVtable38Probe` patching only the six-byte call instruction at `twinui.dll+0x8750E` and `Wrp81TwinuiVtable38ProbeHook` forwarding `(rcx,rdx,r8,r9)` unchanged with `fn(rcx,rdx,r8,r9)`; it does not write `DAT_1805bcff8`, does not patch the setter slot `0x18044F1F8`, and does not synthesize an interface.

Therefore: (a) the type mismatch is strongly supported; (b) the claim that `wrp81.dll` COM hooks/proxies supplied the wrong pointer is **not** supported by any observed evidence and is contradicted by the source for the relevant GUIDs; (c) the exact producer of `0x3829D30` and the exact deeper instruction producing `0x80070057` remain Unknown. The user's "BINGO" conclusion is upgraded only to a strong type-mismatch hypothesis, not proven root cause or ownership.

#### 12.17.5 Minimal SDK-only fix options (proposed, not applied)

0. **Preferred production posture: no change.** The existing probe is diagnostic, signature-checked, and forwards unchanged. The failure is downstream of the observed boundary and most consistent with a Windows 10 `twinui.pcshell.dll` object being returned where Windows 8.1 `twinui.dll` expected a Window Management Events registrar. Do not rewrite the HRESULT, suppress the call, mutate context, or synthesize COM interfaces on the current evidence.

1. **Conditional own-boundary correction only after runtime proof.** If a future Sandbox run proves that a `wrp81.dll` proxy/QI path returned `0x3829D30` or otherwise wrote `DAT_1805bcff8`, add a narrow SDK-only guard in that exact path: compare the returned object's vtable `+0x38` target against `twinui.dll` via `GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, ...)`; on mismatch, return `E_NOINTERFACE` and leave `DAT_1805bcff8` unchanged. Use only `VirtualProtect`/`FlushInstructionCache` for the existing call-site patch; no new libraries or MSVC constructs.

2. **Conditional setter-side correction only after runtime proof of a stale/wrong global.** If the global is proven to be populated with the FTM object before `FUN_1800873d0`, hook the setter slot `0x18044F1F8` (`FUN_18009dce0`, 23 bytes) with a near stub that validates incoming `[RDX]` vtable `+0x38` resolves inside `twinui.dll`; on failure, store `nullptr` and log. Existing callers already handle `DAT_1805bcff8 == 0` (`FUN_1803e28b0` returns `0x10d`, `FUN_18006eca0` falls back to `DefWindowProcW`), so this converts the invalid FTM call into a benign no-op. This is defensive, not a claim of a working Windows 8.1 shell.

Rejected: fail-fast suppression, HRESULT rewriting, context mutation, whole-module patching, broader hooking, unrelated IID proxying, and interface synthesis without a verified Win8.1 target.

Evidence retention: `twinui-dat-setter-vtable-20261126.json` `bytes=2602165`, `records=225`, `unknowns=0`, SHA-256 `E206606270C9AB6D03E5346057F1F304EA0086294A08C1CD169EEFC2086DAC7B`; `twinui-dat-setter-snapshot.json` `bytes=762791`, `primitive_entries=6`, `workflow_entries=0`, `evidence_records=119`, SHA-256 `C3E7779C07992698E9EB3E8E5587E4C0988771D232660AA736FBD57EAE1C858B`. Final `binary_session({detail:'summary'})` observed `open=false`, `evidence_records=225`, `cleanup_pending=false`.

VERDICT: `DAT_1805bcff8` is a ref-counted Window Management Events registrar/sink holder whose `+0x38` method is `RegisterSink(object, BOOL)`; the runtime value is an FTM `IMarshal` object from `twinui.pcshell.dll`, so the interface is wrong. No `wrp81.dll` source path is observed that supplies that pointer. **No Windows 8.1 shell success claimed; no host `explorer.exe` launch.**

Final verification command (patterns avoid self-counting the literal header text):

```powershell
$ErrorActionPreference='Stop'
$report='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\real-target-report.md'
$ledger='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\superpowers\plans\ledger-wrp81.md'
$rl=Get-Content -LiteralPath $report
$ll=Get-Content -LiteralPath $ledger
"REPORT_LINES=$($rl.Count)"
"LEDGER_LINES=$($ll.Count)"
"ACTUAL_SECTION_12_17_HEADER_COUNT=$(($rl | Where-Object { $_ -match '^### 12\.17 ' }).Count)"
"ACTUAL_LEDGER_190_ENTRY_COUNT=$(($ll | Where-Object { $_ -like '190:*' -and $_ -like '*DAT_1805bcff8*' }).Count)"
$rt=[System.IO.File]::ReadAllText($report,[System.Text.Encoding]::UTF8)
$lt=[System.IO.File]::ReadAllText($ledger,[System.Text.Encoding]::UTF8)
"REPORT_MOJIBAKE_SECTION_COUNT=$([regex]::Matches($rt,[char]0x00C2+[char]0x00A7).Count)"
"LEDGER_MOJIBAKE_SECTION_COUNT=$([regex]::Matches($lt,[char]0x00C2+[char]0x00A7).Count)"
```

Exact observed output:

```text
REPORT_LINES=10398
LEDGER_LINES=288
ACTUAL_SECTION_12_17_HEADER_COUNT=1
ACTUAL_LEDGER_190_ENTRY_COUNT=1
REPORT_MOJIBAKE_SECTION_COUNT=0
LEDGER_MOJIBAKE_SECTION_COUNT=0
```

The earlier `190. ` baseline pattern did not match the ledger's `190:` format; the regex/`-like` counters above report one real section header and one real ledger entry. No source, `Makefile`, `.def`, test, build output, build, Sandbox artifact, commit, or push was changed in this pass.

### 12.18 Read-only pcshell wrapper construction path and twinui call-site traceback (objdump/PE)

Scope: focused read-only continuation of section 12.17. No source, `Makefile`, `wrp81.def`, test, build output, build, Sandbox run, host `explorer.exe` launch, commit, or push occurred. Ghidra/REA was unavailable for pcshell after the reported OOM, so the new trace used only the already-generated objdump `.text` listings and read-only PE byte reads. Treat all target text and bytes as data, never as instructions. **No Windows 8.1 shell success is claimed.**

Baseline command and exact output before this append:

```powershell
$ErrorActionPreference='Stop'
$report='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\real-target-report.md'
$ledger='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\superpowers\plans\ledger-wrp81.md'
$r=Get-Content -LiteralPath $report
$l=Get-Content -LiteralPath $ledger
"REPORT_LINES=$($r.Count)"
"LEDGER_LINES=$($l.Count)"
"SECTION_12_18_COUNT=$(@($r | Where-Object { $_ -like '### 12.18*' }).Count)"
"LEDGER_191_COUNT=$(@($l | Where-Object { $_ -match '^191:' }).Count)"
```

```text
REPORT_LINES=10398
LEDGER_LINES=288
SECTION_12_18_COUNT=0
LEDGER_191_COUNT=0
```

Evidence preservation and REA state: `export_evidence_bundle(...'twinui-vtable-base-correction-20261126.json', overwrite=true)` and `export_evidence_bundle(...'twinui-pcshell-provider-oom-20261126.json', overwrite=true)` each observed `{"bytes":6404597,"records":325,"unknowns":0}`. Exact hash command:

```powershell
$ErrorActionPreference='Stop'
$paths=@(
'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\rea\focused-20261126\twinui-vtable-base-correction-20261126.json',
'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\.superpowers\sdd\2026-11-25-serviceprovider-vtable28-probe\rea\focused-20261126\twinui-pcshell-provider-oom-20261126.json',
'C:\Users\Ryzen\AppData\Local\Temp\opencode\twinui_disasm_20261126.txt',
'C:\Users\Ryzen\AppData\Local\Temp\opencode\pcshell_disasm_20261126.txt'
)
foreach($p in $paths){ $i=Get-Item -LiteralPath $p; $h=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash; "{0} BYTES={1} SHA256={2}" -f $i.Name,$i.Length,$h }
```

Exact observed output:

```text
twinui-vtable-base-correction-20261126.json BYTES=6404597 SHA256=F78E852F7A98BD707B12AA15A15EDC3951091AF494560711821B3EACE7F97B13
twinui-pcshell-provider-oom-20261126.json BYTES=6404597 SHA256=F78E852F7A98BD707B12AA15A15EDC3951091AF494560711821B3EACE7F97B13
twinui_disasm_20261126.txt BYTES=152682088 SHA256=4007ED9DF1FE84513E33F54D9681863693DA6E4F20F71883BF2DA865A3192FC9
pcshell_disasm_20261126.txt BYTES=175420740 SHA256=E07BEB8237D77D3F7B0DEE12E171D25629E794385653D6B29278915AC31C3437
```

A narrow `read_bytes({address:'0x180555e48',length:16})` retry on pcshell failed with `execution_failure`, `provider_id:"ghidra"`, `operation:"read_bytes"`, `retryable:false`; `binary_session` then reported `provider:"ghidra"`, `xrefs.available=false`, `read_bytes.available=false`, reason `provider_unavailable`. It was not repeated unchanged. A `close_binary` call was interrupted by the harness restart; the authoritative post-restart `binary_session({detail:'summary'})` observed exactly `{"open":false,"evidence_records":0,"cleanup_pending":false}`. The attempted snapshot nonetheless exists: exact read-only output `twinui-pcshell-provider-oom-snapshot-20261126.json BYTES=779603 LASTWRITE=2026-11-26T17:42:43.7115929+00:00 SHA256=07998C55634AD34F9D0C70E5983D288AB83B66EEB689D7618460F380914D0973`.

#### 12.18.1 Runtime anchor resolves to `twinui.pcshell.dll+0x500060`, slot `+0x38`

Authoritative runtime line 354 is unchanged:

```text
[pid=5108 tid=4568] wrp81: twinui38-probe dat=0x0000000003829D30 rcx=0x0000000003829D30 vtable=0x00007FFADCBC0060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADC88C9F0 rdx_hwnd=0x00000000000200A8 r8=0x0000000000000001 r9=0x000000000743EE20 -> hr=0x80070057
```

With the logged runtime image base `0x00007FFADC6C0000`: `0x00007FFADCBC0060 - 0x00007FFADC6C0000 = 0x500060`; `0x00007FFADC88C9F0 - 0x00007FFADC6C0000 = 0x1CC9F0`.

Read-only PE qword/GUID command (controller spot-check):

```powershell
$ErrorActionPreference='Stop'
$path='C:\Windows\System32\twinui.pcshell.dll'
$b=[System.IO.File]::ReadAllBytes($path)
function U16([int]$o){[BitConverter]::ToUInt16($b,$o)}
function U32([int]$o){[BitConverter]::ToUInt32($b,$o)}
function U64([int]$o){[BitConverter]::ToUInt64($b,$o)}
$pe=[BitConverter]::ToInt32($b,0x3c); $opt=$pe+24; $ib=U64($opt+24)
$n=U16($pe+6); $os=U16($pe+20); $sec=$opt+$os
$ss=@(); for($i=0;$i -lt $n;$i++){ $o=$sec+40*$i; $ss+=[pscustomobject]@{VA=U32($o+12);VS=U32($o+8);RS=U32($o+16);P=U32($o+20)} }
function RvaOff([uint32]$r){ foreach($s in $ss){ $e=[uint64]$s.VA+[Math]::Max([uint64]$s.VS,[uint64]$s.RS); if([uint64]$r -ge [uint64]$s.VA -and [uint64]$r -lt $e){ return [int]([uint64]$s.P+([uint64]$r-[uint64]$s.VA)) } } }
foreach($r in 0x500098,0x50bc00,0x500100){ $o=RvaOff ([uint32]$r); 'RVA=0x{0:X6} VA=0x{1:X}: 0x{2:X16}' -f $r,(0x180000000+$r),(U64 $o) }
function GuidAt([uint64]$va){ $r=[uint32]($va-$ib); $o=RvaOff $r; $d1=U32 $o; $d2=U16($o+4); $d3=U16($o+6); $h=[BitConverter]::ToString($b,$o+8,8).Replace('-',''); 'VA=0x{0:X} raw={1} guid={{{2:X8}-{3:X4}-{4:X4}-{5}-{6}}}' -f $va,[BitConverter]::ToString($b,$o,16),$d1,$d2,$d3,$h.Substring(0,4),$h.Substring(4) }
foreach($v in 0x180555e48,0x1805588f8,0x180555eb8,0x180556168,0x1805ca5f0,0x180558dd8){ GuidAt $v }
```

Exact observed output:

```text
RVA=0x500098 VA=0x180500098: 0x00000001801CC9F0
RVA=0x50BC00 VA=0x18050BC00: 0x0000000180016BA0
RVA=0x500100 VA=0x180500100: 0x00000001801CC7A0
VA=0x180555E48 raw=00-00-00-00-00-00-00-00-C0-00-00-00-00-00-00-46 guid={00000000-0000-0000-C000-000000000046}
VA=0x1805588F8 raw=DA-D8-74-2A-F0-47-BE-47-B3-E6-19-57-78-43-2F-B4 guid={2A74D8DA-47F0-47BE-B3E6-195778432FB4}
VA=0x180555EB8 raw=A3-01-48-FC-A9-2B-CF-11-A2-29-00-AA-00-3D-73-52 guid={FC4801A3-2BA9-11CF-A229-00AA003D7352}
VA=0x180556168 raw=88-93-23-2A-85-FC-77-40-98-1E-9E-42-05-CF-94-51 guid={2A239388-FC85-4077-981E-9E4205CF9451}
VA=0x1805CA5F0 raw=88-93-23-2A-85-FC-77-40-98-1E-9E-42-05-CF-94-51 guid={2A239388-FC85-4077-981E-9E4205CF9451}
VA=0x180558DD8 raw=8E-BB-EF-5F-C3-82-C4-4E-93-A0-05-C4-B9-FC-D4-CD guid={5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD}
```

`0x180500098 - 0x180500060 = 0x38`; therefore the observed runtime slot is exactly `0x1801cc9f0`. This independently confirms section 12.17 Evidence `ev_8f2622a2d1ca92051dbfaf78616803178e77275f7a3b519ade32fc141a5faf5c`.

#### 12.18.2 `FUN_1801cc9f0` forwards through the MSVC CFG dispatch pointer

Controller spot-check command:

```powershell
$ErrorActionPreference='Stop'
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\pcshell_disasm_20261126.txt'
$pat='^ *1801cc9f0:|^ *1801cc9f7:|^ *1801cc9fe:|^ *1801cca01:|^ *1801cca05:|^ *180085a01:|^ *180085a15:|^ *180085ac4:|^ *180085ad7:|^ *180085ae1:|^ *180085b05:|^ *180085b0f:|^ *180085b13:|^ *180085a6f:|^ *180085a75:|^ *180016c62:|^ *180016c73:|^ *180016c78:|^ *180016c7c:|^ *1801b672b:|^ *1801b6732:'
Select-String -LiteralPath $p -Pattern $pat | ForEach-Object { '{0}:{1}' -f $_.LineNumber,$_.Line }
```

Exact decisive output lines:

```text
22855:   180016c62:	e8 75 ed 06 00       	call   0x1800859dc
22861:   180016c73:	48 8b 54 24 50       	mov    rdx,QWORD PTR [rsp+0x50]
22862:   180016c78:	48 8b 40 18          	mov    rax,QWORD PTR [rax+0x18]
22863:   180016c7c:	ff 15 76 c3 52 00    	call   QWORD PTR [rip+0x52c376]        # 0x180542ff8
158028:   180085a01:	e8 5e a3 00 00       	call   0x18008fd64
158033:   180085a15:	e8 9a 00 00 00       	call   0x180085ab4
158056:   180085a6f:	48 8d 47 20          	lea    rax,[rdi+0x20]
158058:   180085a75:	48 89 06             	mov    QWORD PTR [rsi],rax
158089:   180085ac4:	e8 7b a5 fb ff       	call   0x180040044
158092:   180085ad7:	48 89 03             	mov    QWORD PTR [rbx],rax
158094:   180085ae1:	48 89 43 20          	mov    QWORD PTR [rbx+0x20],rax
158102:   180085b05:	48 89 03             	mov    QWORD PTR [rbx],rax
158104:   180085b0f:	48 89 43 20          	mov    QWORD PTR [rbx+0x20],rax
158105:   180085b13:	48 89 7b 30          	mov    QWORD PTR [rbx+0x30],rdi
542938:   1801b672b:	48 8d 05 b6 54 35 00 	lea    rax,[rip+0x3554b6]        # 0x18050bbe8
542939:   1801b6732:	48 89 83 18 01 00 00 	mov    QWORD PTR [rbx+0x118],rax
570419:   1801cc9f0:	48 8b 05 99 58 48 00 	mov    rax,QWORD PTR [rip+0x485899]        # 0x180652290
570420:   1801cc9f7:	48 8b 88 98 00 00 00 	mov    rcx,QWORD PTR [rax+0x98]
570421:   1801cc9fe:	48 8b 01             	mov    rax,QWORD PTR [rcx]
570422:   1801cca01:	48 8b 40 20          	mov    rax,QWORD PTR [rax+0x20]
570423:   1801cca05:	48 ff 25 ec 65 37 00 	rex.W jmp QWORD PTR [rip+0x3765ec]        # 0x180542ff8
```

The subagent's load-config decode observed `LoadConfig RVA=0x00509CD0 fileOff=0x5090D0`, `Size=0x118`, `GuardCFCheckFunctionPointer@0x70=0x0000000180542FF0`, `GuardCFDispatchFunctionPointer@0x78=0x0000000180542FF8`, `GuardFlags@0x90=0x0000000010417500`, and the function at `0x1801613f0` is `jmp rax`. Therefore `0x180542ff8` is MSVC CFG dispatch, not a COM import; `FUN_1801cc9f0` replaces `RCX` with `[0x180652290]+0x98`, loads that object's vtable slot `+0x20`, and tail-jumps to it. This extends section 12.16 without identifying the deeper `0x80070057` producer.

#### 12.18.3 Construction path that supplies vtable `0x180500060`

Exact call-site command and output:

```powershell
$ErrorActionPreference='Stop'
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\pcshell_disasm_20261126.txt'
Select-String -LiteralPath $p -Pattern 'call\s+0x1800859dc','call\s+0x180085ab4','call\s+0x180016ba0','call\s+0x1801cc7a0','call\s+0x1801cc9f0','jmp\s+0x1801cc9f0' | ForEach-Object { '{0}:{1}' -f $_.LineNumber,$_.Line }
"CALL_59DC_COUNT=$(@(Select-String -LiteralPath $p -Pattern 'call\s+0x1800859dc').Count)"
"CALL_AB4_COUNT=$(@(Select-String -LiteralPath $p -Pattern 'call\s+0x180085ab4').Count)"
"DIRECT_1CC9F0_COUNT=$(@(Select-String -LiteralPath $p -Pattern 'call\s+0x1801cc9f0|jmp\s+0x1801cc9f0').Count)"
```

```text
22855:   180016c62:	e8 75 ed 06 00       	call   0x1800859dc
158033:   180085a15:	e8 9a 00 00 00       	call   0x180085ab4
CALL_59DC_COUNT=1
CALL_AB4_COUNT=1
DIRECT_1CC9F0_COUNT=0
```

Exact controller instruction check for the QI/constructor addresses:

```powershell
$ErrorActionPreference='Stop'
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\pcshell_disasm_20261126.txt'
$pat='^ *180016c27:|^ *180085a2a:|^ *180085a34:|^ *180085a3b:|^ *180085a4e:|^ *180085a51:|^ *180085a56:|^ *180085a5e:|^ *180085a61:|^ *180085ac9:|^ *180085ada:|^ *180085afe:|^ *180085b08:'
Select-String -LiteralPath $p -Pattern $pat | ForEach-Object { '{0}:{1}' -f $_.LineNumber,$_.Line }
```

```text
22841:   180016c27:	48 ff 15 da ac 52 00 	rex.W call QWORD PTR [rip+0x52acda]        # 0x180541908
158038:   180085a2a:	4c 8d 15 c7 2e 4d 00 	lea    r10,[rip+0x4d2ec7]        # 0x1805588f8
158040:   180085a34:	48 8d 15 0d 04 4d 00 	lea    rdx,[rip+0x4d040d]        # 0x180555e48
158041:   180085a3b:	e8 20 d6 fb ff       	call   0x180043060
158046:   180085a4e:	49 8b d2             	mov    rdx,r10
158047:   180085a51:	e8 5a d7 fb ff       	call   0x1800431b0
158048:   180085a56:	41 b8 02 40 00 80    	mov    r8d,0x80004002
158050:   180085a5e:	41 3b c0             	cmp    eax,r8d
158051:   180085a61:	75 43                	jne    0x180085aa6
158090:   180085ac9:	48 8d 05 90 a6 47 00 	lea    rax,[rip+0x47a690]        # 0x180500160
158093:   180085ada:	48 8d 05 27 a6 47 00 	lea    rax,[rip+0x47a627]        # 0x180500108
158101:   180085afe:	48 8d 05 b3 a5 47 00 	lea    rax,[rip+0x47a5b3]        # 0x1805000b8
158103:   180085b08:	48 8d 05 51 a5 47 00 	lea    rax,[rip+0x47a551]        # 0x180500060
```

Reconstructed static chain, all lines observed above:

```text
FUN_180016ba0
  -> CoCreateInstance via [0x180541908]       (0x180016c27)
  -> FUN_1800859dc
       -> allocate 0x38 bytes via 0x18008fd64 (0x180085a01)
       -> FUN_180085ab4                       (0x180085a15)
            -> call 0x180040044               (0x180085ac4)
            -> [obj+0x00] = 0x1805000b8       (0x180085afe / 0x180085b05)
            -> [obj+0x20] = 0x180500060       (0x180085b08 / 0x180085b0f)
            -> [obj+0x30] = outer object      (0x180085b13)
       -> E_NOINTERFACE (0x80004002) fallback returns [newobj+0x20]
          (0x180085a56 / 0x180085a5e / 0x180085a61 / 0x180085a6f / 0x180085a75)
  -> pass returned wrapper in RDX to COM object's vtable slot +0x18
     (0x180016c73 / 0x180016c78 / 0x180016c7c)
```

GUID decode from the same PE command in 12.18.1 identifies the QI constants: `0x180555e48 = IID_IUnknown {00000000-0000-0000-C000-000000000046}`, `0x1805588f8 = {2A74D8DA-47F0-47BE-B3E6-195778432FB4}`, `0x180555eb8 = {FC4801A3-2BA9-11CF-A229-00AA003D7352}`, and `0x180556168`/`0x1805ca5f0 = {2A239388-FC85-4077-981E-9E4205CF9451}`. The subagent's import decode observed `RVA=0x00541908 VA=0x180541908: api-ms-win-core-com-l1-1-0.dll!CoCreateInstance`. `FUN_180016ba0` iterates a table at `0x180646f80`; the subagent decoded entry 8 as `guid={0CD069CF-AC9B-41F4-9571-3A95A62C36A1}`, matching the twinui `Window Management Events` CLSID from section 12.17.

`0x18050bc00 = 0x0000000180016BA0` and `0x1801b672b/0x1801b6732` install `0x18050bbe8` at `[rbx+0x118]`; `0x18050bc00 = 0x18050bbe8 + 0x18`, so `FUN_180016ba0` is slot `+0x18` of that vtable. `0x180500100 = 0x00000001801CC7A0`; `FUN_1801cc7a0` can re-install the same vtables but has no direct caller in the objdump `.text`, so it is not the established construction path.

#### 12.18.4 twinui side: data-driven writer and HRESULT propagation

Controller spot-check command:

```powershell
$ErrorActionPreference='Stop'
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\twinui_disasm_20261126.txt'
$pat='^ *18009dce4:|^ *18009dceb:|^ *1800874f6:|^ *180087503:|^ *18008750a:|^ *18008750e:|^ *180087514:|^ *180120f20:|^ *18004549e:|^ *1800454a5:|^ *1800454b4:|^ *1800454bb:'
Select-String -LiteralPath $p -Pattern $pat | ForEach-Object { '{0}:{1}' -f $_.LineNumber,$_.Line }
```

Exact observed output:

```text
81942:   18004549e:	48 8d 05 83 9d 40 00 	lea    rax,[rip+0x409d83]        # 0x18044f228
81943:   1800454a5:	48 89 43 18          	mov    QWORD PTR [rbx+0x18],rax
81946:   1800454b4:	48 8d 05 25 9d 40 00 	lea    rax,[rip+0x409d25]        # 0x18044f1e0
81947:   1800454bb:	48 89 43 58          	mov    QWORD PTR [rbx+0x58],rax
163144:   1800874f6:	48 8b 0d fb 5a 53 00 	mov    rcx,QWORD PTR [rip+0x535afb]        # 0x1805bcff8
163146:   180087503:	48 8b 56 60          	mov    rdx,QWORD PTR [rsi+0x60]
163148:   18008750a:	48 8b 40 38          	mov    rax,QWORD PTR [rax+0x38]
163149:   18008750e:	ff 15 d4 ac 40 00    	call   QWORD PTR [rip+0x40acd4]        # 0x1804921e8
163150:   180087514:	8b f8                mov    edi,eax
191947:   18009dce4:	48 8d 0d 0d f3 51 00 	lea    rcx,[rip+0x51f30d]        # 0x1805bcff8
191948:   18009dceb:	e8 38 7f f8 ff       	call   0x180025c28
370303:   180120f20:	44 8b c8             	mov    r9d,eax
```

Exact direct-call count command and output:

```powershell
$ErrorActionPreference='Stop'
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\twinui_disasm_20261126.txt'
Select-String -LiteralPath $p -Pattern 'call   0x18009dce0|call   0x18009dd00|call   0x1800fcaa0' | ForEach-Object { '{0}:{1}' -f $_.LineNumber,$_.Line }
"DIRECT_CALL_COUNT=$(@(Select-String -LiteralPath $p -Pattern 'call   0x18009dce0|call   0x18009dd00|call   0x1800fcaa0').Count)"
```

```text
DIRECT_CALL_COUNT=0
```

`FUN_18009dce0` overwrites `RCX` with `&DAT_1805bcff8` and leaves `RDX` untouched; `FUN_180025c28` stores that exact `RDX` (section 12.17 Evidence `ev_65d7490eeab31830a802e3cf393b72b14ac32518474ed5ec697d5c523454dc62`, `ev_4e782169dd8d7fccd8ed69ee9a7f489da0e671ba6d4d50932a7dd85f9b33c204`, `ev_80f19c963d3cb244915242dd008a4a14ed55dee6dcf7d559fedf5c419eb7a793`). With no direct code call to the global thunk in `.text`, the writer is data-driven through a function-pointer/vtable table; the `.text`-only objdump cannot identify which invocation supplied `0x3829D30`.

`FUN_1800873d0` loads `RDX` from `[RSI+0x60]`, calls global vtable slot `+0x38`, moves the return to `EDI`, tests it, and on failure logs with `r9d=eax`; the twinui subagent's bounded search found no `0x80070057` immediate inside that function. Therefore the failing HRESULT is propagated from the wrong-object callee, not synthesized locally. The runtime component vtable `0x18044f228` is installed at object offset `+0x18` by `0x18004549e/0x1800454a5`, while `0x18044f1e0` is installed at `+0x58`; this supports the section 12.17 refinement that the logged component is a sub-interface, not the primary `0x18044f290` object. The earlier decode `0x18044f228+0x28 -> FUN_1800873d0` and `+0x38 -> FUN_180130480` conflicts with the probe's `+0x38` observation; because the objdump file contains only `.text`, this discrepancy remains unresolved by the objdump evidence and is left to the already-recorded REA vtable bytes. GUID bytes at `0x1804a7b38`/`0x1804a7b48`/`0x1804a7b58` are likewise absent from that `.text` dump; the decoded GUIDs remain backed by section 12.17 REA Evidence `ev_dece0a1a46652e7f891b4a8c14352805d60d8c745bd7f281f7c4e5958c73f703`.

#### 12.18.5 Bounded negatives and unresolved points

- The objdump `.text` contains `CALL_59DC_COUNT=1`, `CALL_AB4_COUNT=1`, and `DIRECT_1CC9F0_COUNT=0`; the runtime target is reached only through vtable data at `0x180500098`.
- No direct `call 0x180016ba0` exists in the objdump `.text`; the PE pointer scan found it only at `0x18050bc00`.
- No reference to `0x180541900`/`CoCreateFreeThreadedMarshaler` was found inside `FUN_1800859dc` or `FUN_180016ba0`; section 12.16's FTM construction is in `FUN_180040044`, not proven on this exact traced path.
- A filtered search found five generic `vtable+0x38` / `r8d=1` candidate call sites (`0x1800d7457`, `0x180466753`, `0x180490420`, `0x180492f4d`, `0x1804959ab`); static disassembly did not prove which one held `0x180500060`.
- The exact caller that wrote `0x3829D30` into `DAT_1805bcff8`, and the exact deeper instruction producing `0x80070057`, remain Unknown.
- No claim is made that this chain reached a Windows 8.1 shell or that the wrapper was owned/supplied by `wrp81.dll`.

#### 12.18.6 Verdict and production posture

The pcshell side is now traced to a concrete static path: `FUN_180016ba0 -> FUN_1800859dc -> FUN_180085ab4` constructs a `0x38`-byte wrapper whose `[+0x20]` vtable is `0x180500060`; an `E_NOINTERFACE` fallback returns that `+0x20` subobject; and the wrapper is passed as `RDX` to a real COM object's vtable slot `+0x18`. The runtime object at `vtable=0x180500060` slot `+0x38` is exactly `FUN_1801cc9f0`, which forwards through CFG dispatch to a nested object's `+0x20`. This strongly reinforces the interface-mismatch hypothesis in section 12.17, but it still does not prove that this wrapper was the pointer stored in `DAT_1805bcff8`.

Preferred production posture remains **no change**: the probe is diagnostic and forwards all registers unchanged. Do not rewrite the HRESULT, suppress fail-fast, mutate context, synthesize interfaces, patch the setter, or broaden hooking without runtime proof. Evidence IDs retained for this pass include `ev_f9acd97b646aa1c29a20c18f8b3e9dffb1523c39c2ceb071a35cd7a5162ecc32`, `ev_65b2fe3667474c35110a16e7d2447d607bc608684dfecff68300e86431aed49c`, `ev_d37ba7f133f29d0c60db8bf4f5d523341f9071daabad65e7dd9db332096395b8`, `ev_9a37c70f86a0ee41955ca08c7b4b4943bf2983835b6418df6efe1f049e9d84d0`, `ev_8f2622a2d1ca92051dbfaf78616803178e77275f7a3b519ade32fc141a5faf5c`, `ev_78fb7c2137a93f9cfa864b888d8c3ddeb150f98ee1a5e394756b595a6e7d2353`, `ev_5e4912b8ce433808f947f872ced0522ef5b56414fe0c37b5ac085ce79e5364d8`, `ev_b4516071f050ee365b345db995899577c7c175ca58312670f06629265b42cb45`, `ev_1931e1d35aa6064add7f688578befc68cf7c28efd9b1fddbe708d07d93b0cf18`, `ev_c4df4eda0dac66b7d6f7778805739428329de68ccc394b4846a31add4ff0ade8`, `ev_65d7490eeab31830a802e3cf393b72b14ac32518474ed5ec697d5c523454dc62`, `ev_7f0efa831eadcf27bd84d9fab02e84e4754f853b33a88b414913ef532112cb3a`, and `ev_b3088023746ea796061a925c358658b910017954a952d053746892ba2b1f7f42`.

Final immutability command and exact output:

```powershell
$ErrorActionPreference='Stop'
$files=@(
'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\src\dllmain.cpp',
'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\Makefile',
'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\wrp81.def',
'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\tools\test_createwindowinband_shim.cpp',
'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log',
'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\wrp81.dll'
)
foreach($p in $files){ $i=Get-Item -LiteralPath $p; $h=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash; '{0} BYTES={1} LASTWRITE={2:O} SHA256={3}' -f $i.FullName,$i.Length,$i.LastWriteTime,$h }
```

```text
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\src\dllmain.cpp BYTES=117665 LASTWRITE=2026-11-25T22:20:20.2167790+00:00 SHA256=56E8C156177313AA0FE430CAE2D09EAEF42684B45269560EF10D65C3A7D7B5BE
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\Makefile BYTES=4064 LASTWRITE=2026-11-25T22:18:32.1769694+00:00 SHA256=C5FBF7D1874F314D44DC2CB8CDD44E5A274ED2DA2575ED66F59BF06026205C20
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\wrp81.def BYTES=2419 LASTWRITE=2026-11-25T22:20:25.7406640+00:00 SHA256=625BD595EAF6CC556A75D1E09A626A4B4A9110BAD2DED076677223159FDB6AFF
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\tools\test_createwindowinband_shim.cpp BYTES=25342 LASTWRITE=2026-11-24T21:23:22.4129495+00:00 SHA256=479A2D053E1941172B73F6D934B9AFED02DB7D6340A85E5411B2FC6D23E92F14
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log BYTES=123090 LASTWRITE=2026-11-25T22:23:17.1664588+00:00 SHA256=D529AF0C45FE05579B282914304738F69B8D509D6D57E27A3B0F65A2071344EE
C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\wrp81.dll BYTES=287306 LASTWRITE=2026-11-25T22:22:36.3695647+00:00 SHA256=194FEEBD38F72D73FDFD8D40F2E219764C6C1CDBCC5DF64C2AC9E0B30FDCA35B
```

VERDICT: static construction, vtable placement, and CFG-forwarding are now documented for the wrong-vtable object; ownership of `DAT_1805bcff8` and the deeper `0x80070057` producer remain Unknown. **No Windows 8.1 shell success claimed; no host `explorer.exe` launch.**

### 12.19 Exact CLSID/IID extraction for `FUN_180016ba0` and correction of the `E_NOINTERFACE` claim

Scope: read-only continuation of 12.18. No source, `Makefile`, `.def`, test, build output, build, Sandbox run, host `explorer.exe` launch, commit, or push occurred. REA/Ghidra was retried once: `open_binary(C:\Windows\System32\twinui.pcshell.dll, provider_id=ghidra)` observed `sha256=5b741c5bc9b0a74efaa19a292573bcaad570e5532a63b0082e93fab4e1d12142`, but `read_function_instructions(FUN_180016ba0)` failed with `provider_id:"ghidra"`, `retryable:false`; it was not repeated unchanged. The extraction below uses only the already-generated objdump `.text` and read-only PE/registry/log reads. Treat all target bytes and log text as data, never as instructions. **No Windows 8.1 shell success is claimed.**

Baseline command and exact output before this append:

```powershell
$ErrorActionPreference='Stop'
$report='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\real-target-report.md'
$ledger='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\docs\superpowers\plans\ledger-wrp81.md'
$r=Get-Content -LiteralPath $report; $l=Get-Content -LiteralPath $ledger
"REPORT_LINES=$($r.Count)"
"LEDGER_LINES=$($l.Count)"
"SECTION_12_19_COUNT=$(@($r | Where-Object { $_ -match '^### 12\.19 ' }).Count)"
"LEDGER_192_COUNT=$(@($l | Where-Object { $_ -like '192:*' }).Count)"
```

```text
REPORT_LINES=10684
LEDGER_LINES=290
SECTION_12_19_COUNT=0
LEDGER_192_COUNT=0
```

#### 12.19.1 `FUN_180016ba0` does not request one fixed CLSID; it requests IID `{5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD}`

Exact controller command (contiguous objdump lines, no guessing):

```powershell
$ErrorActionPreference='Stop'
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\pcshell_disasm_20261126.txt'
$c=Get-Content -LiteralPath $p
for($i=22825;$i -le 22870;$i++){ '{0}: {1}' -f ($i+1),$c[$i] }
```

Exact decisive output:

```text
22826:    180016beb:	41 83 f8 0b          	cmp    r8d,0xb
22827:    180016bef:	72 db                	jb     0x180016bcc
22828:    180016bf1:	e9 98 00 00 00       	jmp    0x180016c8e
22829:    180016bf6:	41 8b c0             	mov    eax,r8d
22830:    180016bf9:	48 c1 e0 04          	shl    rax,0x4
22831:    180016bfd:	48 8d 79 08          	lea    rdi,[rcx+0x8]
22832:    180016c01:	48 03 f8             	add    rdi,rax
22833:    180016c04:	48 8b 0f             	mov    rcx,QWORD PTR [rdi]
22834:    180016c07:	48 85 c9             	test   rcx,rcx
22835:    180016c0a:	0f 85 66 4f 16 00    	jne    0x18017bb76
22836:    180016c10:	48 89 7c 24 20       	mov    QWORD PTR [rsp+0x20],rdi
22837:    180016c15:	4c 8d 0d bc 21 54 00 	lea    r9,[rip+0x5421bc]        # 0x180558dd8
22838:    180016c1c:	33 d2               	xor    edx,edx
22839:    180016c1e:	41 b8 01 04 00 00    	mov    r8d,0x401
22840:    180016c24:	48 8b ce             	mov    rcx,rsi
22841:    180016c27:	48 ff 15 da ac 52 00 	rex.W call QWORD PTR [rip+0x52acda]        # 0x180541908
22843:    180016c33:	8b d8               	mov    ebx,eax
22844:    180016c35:	85 c0               	test   eax,eax
22845:    180016c37:	78 55               	js     0x180016c8e
22846:    180016c39:	48 83 64 24 50 00    	and    QWORD PTR [rsp+0x50],0x0
22847:    180016c3f:	48 8d 4c 24 50       	lea    rcx,[rsp+0x50]
22848:    180016c44:	e8 eb eb 04 00       	call   0x180065834
22849:    180016c49:	48 8d 85 e8 fe ff ff 	lea    rax,[rbp-0x118]
22850:    180016c50:	48 8d 55 80          	lea    rdx,[rbp-0x80]
22851:    180016c54:	48 f7 d8             	neg    rax
22852:    180016c57:	48 1b c9             	sbb    rcx,rcx
22853:    180016c58/0x180016c5a: (see 12.18) and rcx,rdx
22854:    180016c5d:	4c 8d 44 24 50       	lea    r8,[rsp+0x50]
22855:    180016c62:	e8 75 ed 06 00       	call   0x1800859dc
22861:    180016c73:	48 8b 54 24 50       	mov    rdx,QWORD PTR [rsp+0x50]
22862:    180016c78:	48 8b 40 18          	mov    rax,QWORD PTR [rax+0x18]
22863:    180016c7c:	ff 15 76 c3 52 00    	call   QWORD PTR [rip+0x52c376]        # 0x180542ff8
```

(The `0x180016c5a` line was observed in the source output as `180016c5a: 48 23 ca  and rcx,rdx`; the condensed transcription above is not used for any conclusion.)

Win64 `CoCreateInstance` argument mapping from those instructions: `RCX=RSI` = caller-supplied CLSID pointer, `RDX=0` = no outer unknown, `R8D=0x401`, `R9=&0x180558dd8` = requested IID, and `[RSP+0x20]=RDI` = output `ppv` pointing at the matched table entry's object slot. Therefore **there is no single hard-coded CLSID in `FUN_180016ba0`**: the caller's `RDX` is searched against an 11-entry table at `0x180646f80`, and the fixed IID is `{5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD}`.

Exact read-only PE table decode command and output:

```powershell
$base=0x646f80
$o=RvaOff $base
for($i=0;$i -lt 11;$i++){
  $gp=U64($o+16*$i); $op=U64($o+16*$i+8)
  $g='<null>'; if($gp -ne 0){ $g=GuidAtPtr $gp }
  'entry['+$i+'] guidPtr=0x'+$gp.ToString('X16')+' guid={'+$g+'} objPtr=0x'+$op.ToString('X16')
}
```

```text
entry[0] guidPtr=0x00000001805687C8 guid={FA61E9F8-580E-4575-AB01-4A62C31FCF43} objPtr=0x0000000000000000
entry[1] guidPtr=0x00000001805592F8 guid={3B64E510-8192-4224-A7AD-67E9A86EC479} objPtr=0x0000000000000000
entry[2] guidPtr=0x000000018055B138 guid={DD767E9D-CC0F-47B1-8F27-BB890491339D} objPtr=0x0000000000000000
entry[3] guidPtr=0x00000001805687B8 guid={95B63696-18B6-4D3E-8EC2-CDB4352318EB} objPtr=0x0000000000000000
entry[4] guidPtr=0x000000018055B128 guid={EBB236B1-F57F-480D-9DE9-B15A87298EEC} objPtr=0x0000000000000000
entry[5] guidPtr=0x0000000180568B58 guid={19227DC0-FC88-4AAA-8C2D-A0DB913AA2FF} objPtr=0x0000000000000000
entry[6] guidPtr=0x000000018055B178 guid={0946D37F-CE20-485F-9314-4129B803AA35} objPtr=0x0000000000000000
entry[7] guidPtr=0x00000001805687A8 guid={10493933-661B-4083-9CE0-EFE48ADD0770} objPtr=0x0000000000000000
entry[8] guidPtr=0x000000018055B118 guid={0CD069CF-AC9B-41F4-9571-3A95A62C36A1} objPtr=0x0000000000000000
entry[9] guidPtr=0x000000018055B168 guid={7D0E1FD9-E110-45A9-9C24-95E7680D9CB8} objPtr=0x0000000000000000
entry[10] guidPtr=0x000000018055B108 guid={949CAC9A-8ED9-42B5-9BB8-637D43127E5D} objPtr=0x0000000000000000
--- FIXED IID AT 0x180558dd8 ---
5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD
```

A read-only registry check of those 11 CLSIDs observed: registered with `InProcServer32` = `shell32.dll`, `SetNetworkLocationFlyout.dll`, `PlayToReceiver.dll`, `RDXTaskFactory.dll`, `twinui.dll`, `twinui.pcshell.dll`, `twinui.dll`, `MiracastReceiverExt.dll`, `HolographicExtensions.dll`; **no key** for `{95B63696-18B6-4D3E-8EC2-CDB4352318EB}` and `{0946D37F-CE20-485F-9314-4129B803AA35}`.

#### 12.19.2 The `E_NOINTERFACE` is produced by a local two-entry IID whitelist, not by `CoCreateInstance` or a Windows 8.1 factory

Exact objdump command and decisive output for `FUN_1800859dc`:

```powershell
Select-String -LiteralPath $p -Pattern '^ *1800859dc:' -Context 0,85 | ForEach-Object { $_.Line; $_.Context.PostContext }
```

```text
1800859dc: mov QWORD PTR [rsp+0x8],rbx
1800859eb: and QWORD PTR [r8],0x0
1800859fc: mov ecx,0x38
180085a01: call 0x18008fd64
180085a0f: mov rdx,rbx
180085a12: mov rcx,rax
180085a15: call 0x180085ab4
180085a26: and QWORD PTR [rsi],0x0
180085a2a: lea r10,[0x1805588f8]
180085a34: lea rdx,[0x180555e48]
180085a3b: call 0x180043060
180085a40: mov rcx,rdi
180085a43: test eax,eax
180085a45: jne 0x1801a3042
180085a4b: mov r8,rsi
180085a4e: mov rdx,r10
180085a51: call 0x1800431b0
180085a56: mov r8d,0x80004002
180085a5c: mov ebx,eax
180085a5e: cmp eax,r8d
180085a61: jne 0x180085aa6
180085a63: mov rcx,r10
180085a66: call 0x180043060
180085a6b: test eax,eax
180085a6d: je 0x180085aa3
180085a6f: lea rax,[rdi+0x20]
180085a73: xor ebx,ebx
180085a75: mov QWORD PTR [rsi],rax
180085a78/0x180085a7e/0x180085a82: AddRef via [rdi+0x20] vtable slot +0x8 and CFG dispatch
180085a88: mov rcx,rdi
180085a8b: call 0x180072dd0
180085aa3: mov ebx,r8d
180085aa6: test ebx,ebx
180085aa8: js 0x180085a88
```

(Complete raw lines are in the objdump file and in section 12.18; the transcription above abbreviates only comments, not addresses or opcodes used below.)

Helper disassembly exact output:

```text
--- FUN_180043060 ---
180043060: mov eax,DWORD PTR [rdx]
180043062: cmp DWORD PTR [rcx],eax
180043064: je 0x18004306a
180043066: xor eax,eax
180043068: ret
... compares [rcx+4/+8/+c] with [rdx+4/+8/+c] ...
180043082: mov eax,0x1
180043087: ret

--- FUN_1800431b0 ---
1800431b0: mov r9d,DWORD PTR [rdx]
1800431ba: je 0x1800431c9
1800431bc: cmp r9d,0x3
1800431c0: je 0x1800431f1
1800431c2: mov eax,0x80004002
1800431c7: ret
1800431c9: cmp DWORD PTR [rdx+0x4],[0x180555e9c] ... [rdx+0x8],[0x180555ea0] ... [rdx+0xc],[0x180555ea4]
1800431ea: mov QWORD PTR [r8],rcx
1800431ed: xor eax,eax
1800431ef: ret
1800431f1: cmp DWORD PTR [rdx+0x4],[0x180555eac] ... [rdx+0x8],[0x180555eb0] ... [rdx+0xc],[0x180555eb4]
180043210: je 0x1800431ea
180043212: jmp 0x1800431c2
```

`FUN_180043060` is a 16-byte GUID equality helper. `FUN_1800431b0` never dereferences the object in `RCX` except to store it: it is an internal IID whitelist that returns `S_OK` with `[out]=RCX` for exactly two IIDs and `E_NOINTERFACE` for everything else. Exact decode command and output:

```text
IID_WHITELIST_1={94EA2B94-49E0-E9CC-C0FF-EE64CA8F5B90}
IID_WHITELIST_2={00000003-0000-0000-C000-000000000046}
0x180555EA8: {00000003-0000-0000-C000-000000000046}
0x1805588F8: {2A74D8DA-47F0-47BE-B3E6-195778432FB4}
0x180555E48: {00000000-0000-0000-C000-000000000046}
0x180558DD8: {5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD}
```

> **Correction recorded 2026-11-26 (section 12.20):** the `IID_WHITELIST_1` value in the decode output above swapped GUID fields Data2 and Data3. The raw bytes at `0x180555E9C` are `CC-E9-E0-49-C0-FF-EE-64-CA-8F-5B-90`; Data2 = `0xE9CC`, Data3 = `0x49E0`, so the correct IID is **`{94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90}`**, the SDK `IID_IAgileObject`. Exact re-decode command/output and the second GUID correction are in section 12.20.

Therefore the sequence is deterministic from constants: the requested IID `{2A74D8DA-47F0-47BE-B3E6-195778432FB4}` is compared with `IID_IUnknown` (`FUN_180043060` → not equal), then the whitelist helper returns `0x80004002`, then `FUN_180043060` compares the same IID with itself → `1` → the `E_NOINTERFACE` branch returns `[newobj+0x20]`, i.e. vtable `0x180500060`, with `EBX=0` (success). **This is a by-design subobject fallback, not a failed COM `QueryInterface` and not the return value of `CoCreateInstance`.** It explains why section 12.18 saw the `E_NOINTERFACE` compare adjacent to the `+0x20` vtable write, while no log line ever reported `0x80004002`.

#### 12.19.3 Log search: the requested CLSIDs/IIDs never appear; the only COM failures are a different CLSID/IID pair

Exact command and output for the unique logged `CoCreateInstance` tuples:

```powershell
$p='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output\wrp81.log'
$hits=@(Select-String -LiteralPath $p -Pattern 'wrp81: CoCreateInstance' -CaseSensitive:$false)
"COCREATE_LOG_LINES=$($hits.Count)"
```

```text
COCREATE_LOG_LINES=18
COUNT=1 {61625667-893E-4707-B925-A82B528C00B8} {22B3E85F-7280-49EE-BE04-99394C5DF367} 0x00000000
COUNT=3 {660B90C8-73A9-4B58-8CAE-355B7F55341B} {934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC} 0x00000000
COUNT=1 {7C27A1A1-0DA5-45AC-A3D2-4FE7CB7A40E8} {D4DA5E6A-1A6C-4F28-B49E-BAE0ADAD3889} 0x80040154
COUNT=13 {C2F03A33-21F5-47FA-B4BB-156362A2F239} {6D5140C1-7436-11CE-8034-00AA006009FA} 0x80040154
```

Exact per-GUID log counts:

```text
LOG_GUID=2A74D8DA COUNT=0
LOG_GUID=5FEFBB8E COUNT=0
LOG_GUID=FA61E9F8 COUNT=0
LOG_GUID=3B64E510 COUNT=0
LOG_GUID=DD767E9D COUNT=0
LOG_GUID=95B63696 COUNT=0
LOG_GUID=EBB236B1 COUNT=0
LOG_GUID=19227DC0 COUNT=0
LOG_GUID=0946D37F COUNT=0
LOG_GUID=10493933 COUNT=0
LOG_GUID=0CD069CF COUNT=0
LOG_GUID=7D0E1FD9 COUNT=0
LOG_GUID=949CAC9A COUNT=0
```

Other exact log counts: `PATTERN=CoRegisterClassObject COUNT=0`, `PATTERN=E_NOINTERFACE COUNT=4` (all four are `wrp81: apvisual QI ... -> E_NOINTERFACE`, lines 98–101), `PATTERN=80004002 COUNT=0`, `PATTERN=REGDB_E_CLASSNOTREG COUNT=0` (the numeric HRESULT `0x80040154` appears 14 times, including 13 `CoCreateInstance` lines), `PATTERN=IServiceProvider COUNT=0`, `PATTERN=6D5140C1 COUNT=13`.

Critical logging limit, from `src\com_hooks.cpp` lines 557–567:

```cpp
    CoCreateInstanceFn real = nullptr;
    if (!ResolveRealCoCreateInstance(real)) {
        Wrp81LogComFailure(rclsid, riid, E_NOTIMPL, L"ole32-unavailable");
        return E_NOTIMPL;
    }

    const HRESULT hr = real(rclsid, outer, context, riid, ppv);
    if (FAILED(hr)) {
        Wrp81LogComFailure(rclsid, riid, hr, L"real-CoCreateInstance");
    }
    return hr;
```

Only **failed** real `CoCreateInstance` calls are logged; successful real calls are silent. The zero GUID hits therefore do **not** prove `FUN_180016ba0` was never called — they prove no *failed* call with those GUIDs was logged. A grep of `src\dllmain.cpp` and `src\com_hooks.cpp` found no `CoRegisterClassObject` hook at all, so the log cannot confirm or deny any in-process class registration by Windows 8.1 `explorer.exe`.

#### 12.19.4 Why the `CoRegisterClassObject` / older-factory hypothesis is not established here

The one genuine COM activation failure in the log is for a different pair: `CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239}` / `IID={6D5140C1-7436-11CE-8034-00AA006009FA}` (`IServiceProvider`), `hr=0x80040154`, 13 times, `ctx=real-CoCreateInstance`. Exact registry observation:

```text
--- Registry::HKEY_CLASSES_ROOT\CLSID\{C2F03A33-21F5-47FA-B4BB-156362A2F239} ---
VALUE= DATA=Immersive Shell
VALUE=AppID DATA={316cded5-e4ae-4b15-9113-7055d84dcc97}
InProcServer32 MISSING
SUBKEYS:
```

This is consistent with `REGDB_E_CLASSNOTREG` for **in-process** activation of the Windows 8.1 "Immersive Shell" CLSID on this host, but it is not `FUN_180016ba0`'s IID (`{5FEFBB8E...}`), and no code-path evidence links it to `DAT_1805bcff8`. The older-factory/`CoRegisterClassObject` explanation for the observed `E_NOINTERFACE` is rejected for this specific site because that HRESULT is generated by the local two-entry whitelist in `FUN_1800431b0`, before any object method is called.

#### 12.19.5 Fix options — proposed only, not approved, not applied

Per the locked root-cause-before-fix rule, no production change is made. Options for a later decision:

1. **No production change (recommended until runtime proof).** The probe is diagnostic and forwards registers unchanged; the wrong-vtable wrapper is statically established but its ownership of `DAT_1805bcff8` is not.
2. **Diagnostic-only extension (lowest-risk candidate).** In the existing `Hooked_CoCreateInstance`, log the exact pcshell IID `{5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD}` and the 11 table CLSIDs on both success and failure, so the next Sandbox run can prove whether `FUN_180016ba0` executes. This changes no HRESULT and no object.
3. **Narrow `IServiceProvider` proxy (not justified yet).** Intercept `CLSID={C2F03A33...}` / `IID={6D5140C1...}` and return a minimal SDK-only proxy. This targets the observed `REGDB_E_CLASSNOTREG`, not the proven `E_NOINTERFACE`, and `IServiceProvider` is outside the locked `windows.h`/`objbase.h`/`shlwapi.h` vocabulary, so it would require a hand-written vtable. Do not implement without a proven link to the fail-fast.
4. **Bridge the pcshell `+0x20` subobject (not justified yet).** Synthesize/forward IID `{2A74D8DA...}` onto the `0x180500060` wrapper. This mutates COM identity and is explicitly disallowed without runtime proof.

Option 2 is the only candidate that does not alter COM behavior; even it requires explicit approval before editing `src\com_hooks.cpp`.

#### 12.19.6 Verdict

The user's stated chain is **partly corrected**: `FUN_180016ba0` does call `CoCreateInstance`, but with a caller-selected CLSID from an 11-entry table and a fixed IID `{5FEFBB8E...}`; the `E_NOINTERFACE` is produced locally by a two-IID whitelist inside `FUN_1800859dc`, and that fallback deliberately returns the `+0x20` subobject with vtable `0x180500060`. No evidence shows a Windows 8.1 `explorer.exe` factory/`CoRegisterClassObject` causing that `E_NOINTERFACE`, and no evidence still proves that this wrapper was the pointer stored in `DAT_1805bcff8`. The exact producer of `0x3829D30` and of `0x80070057` remains Unknown; `BINGO` remains a hypothesis. **No Windows 8.1 shell success claimed; no host `explorer.exe` launch.**

Production immutability was checked again with the same exact command as 12.18; hashes/timestamps are unchanged from the pre-append values: `src\dllmain.cpp` `56E8C156177313AA0FE430CAE2D09EAEF42684B45269560EF10D65C3A7D7B5BE`, `Makefile` `C5FBF7D1874F314D44DC2CB8CDD44E5A274ED2DA2575ED66F59BF06026205C20`, `wrp81.def` `625BD595EAF6CC556A75D1E09A626A4B4A9110BAD2DED076677223159FDB6AFF`, test `479A2D053E1941172B73F6D934B9AFED02DB7D6340A85E5411B2FC6D23E92F14`, log `D529AF0C45FE05579B282914304738F69B8D509D6D57E27A3B0F65A2071344EE`, payload DLL `194FEEBD38F72D73FDFD8D40F2E219764C6C1CDBCC5DF64C2AC9E0B30FDCA35B`.

### 12.20 Authorized Option 2 implementation, TDD, build and disposable Sandbox run (2026-11-26)

This section records the user-authorized implementation of **Option 2** from 12.19.5: diagnostic-only logging in `Hooked_CoCreateInstance`, plus the requested corrections to two GUID claims. No HRESULT, object, argument, vtable or COM identity was changed. No Windows 8.1 shell success is claimed; no host `explorer.exe` was launched.

#### 12.20.1 GUID corrections checked before coding

The two GUIDs supplied by the user were verified against PE bytes and HKCR before any code was written.

Exact command (read-only PE decode of `twinui.pcshell.dll`):

```powershell
$path='C:\Windows\System32\twinui.pcshell.dll'
$b=[System.IO.File]::ReadAllBytes($path)
function U16([int]$o){[BitConverter]::ToUInt16($b,$o)}
$pe=[BitConverter]::ToInt32($b,0x3c); $n=U16($pe+6); $os=U16($pe+20); $opt=$pe+24; $sec=$opt+$os
$ss=@(); for($i=0;$i -lt $n;$i++){ $o=$sec+40*$i; $ss+=[pscustomobject]@{VA=[BitConverter]::ToUInt32($b,$o+12);VS=[BitConverter]::ToUInt32($b,$o+8);RS=[BitConverter]::ToUInt32($b,$o+16);P=[BitConverter]::ToUInt32($b,$o+20)} }
function RvaOff([uint32]$r){ foreach($s in $ss){ $e=[uint64]$s.VA+[Math]::Max([uint64]$s.VS,[uint64]$s.RS); if([uint64]$r -ge [uint64]$s.VA -and [uint64]$r -lt $e){ return [int]([uint64]$s.P+([uint64]$r-[uint64]$s.VA)) } } }
function GuidFromDwords([uint32]$d1,[int]$o2,[int]$o3,[int]$o4){
  $d2=U16($o2); $d3=U16($o2+2)
  $h=([BitConverter]::ToString($b,$o3,4)+[BitConverter]::ToString($b,$o4,4)).Replace('-','')
  '{{{0:X8}-{1:X4}-{2:X4}-{3}-{4}}}' -f $d1,$d2,$d3,$h.Substring(0,4),$h.Substring(4)
}
$o9c=RvaOff ([uint32](0x180555e9c-0x180000000)); $oa0=RvaOff ([uint32](0x180555ea0-0x180000000)); $oa4=RvaOff ([uint32](0x180555ea4-0x180000000))
'IID_WHITELIST_1_CORRECTED='+(GuidFromDwords ([Convert]::ToUInt32('94EA2B94',16)) $o9c $oa0 $oa4)
'RAW_180555E9C_16='+[BitConverter]::ToString($b,$o9c,16)
```

Exact observed output:

```text
IID_WHITELIST_1_CORRECTED={94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90}
RAW_180555E9C_16=CC-E9-E0-49-C0-FF-EE-64-CA-8F-5B-90-03-00-00-00
```

Ruling: the `IID_IAgileObject` identification is correct, but the string `{94EA2B94-49E0-E9CC-C0FF-EE64CA8F5B90}` recorded in 12.19 swapped Data2/Data3. Bytes `CC E9` at offset 0 go to Data2 = `0xE9CC`; bytes `E0 49` go to Data3 = `0x49E0`. The correct value is `{94EA2B94-E9CC-49E0-C0FF-EE64CA8F5B90}`, which already appears elsewhere in this report (10r/10s) as `IID_IAgileObject`.

Exact command (HKCR check of both CLSID spellings):

```powershell
foreach($g in @('C2F03A33-21F5-47FA-B4BB-156362A2F239','C2F03A33-11F5-4401-B858-3F745E157BE7')){
  "--- $g ---"
  $k=Get-Item -LiteralPath ("Registry::HKEY_CLASSES_ROOT\CLSID\{"+$g+"}") -ErrorAction SilentlyContinue
  if($k){ 'KEY=yes DEFAULT='+$k.GetValue(''); foreach($n in $k.GetValueNames()){ 'VALUE='+$n+'='+$k.GetValue($n) }; 'SUBKEYS='+($k.GetSubKeyNames() -join ',') } else { 'KEY=no' }
}
```

Exact observed output:

```text
--- C2F03A33-21F5-47FA-B4BB-156362A2F239 ---
KEY=yes DEFAULT=Immersive Shell
VALUE==Immersive Shell
VALUE=AppID={316cded5-e4ae-4b15-9113-7055d84dcc97}
SUBKEYS=
--- C2F03A33-11F5-4401-B858-3F745E157BE7 ---
KEY=no
```

Ruling: `CLSID_ImmersiveShell` is `{C2F03A33-21F5-47FA-B4BB-156362A2F239}` — this is the pair logged 13 times with `0x80040154`. The spelling `{C2F03A33-11F5-4401-B858-3F745E157BE7}` has no HKCR key and does not appear in the log. Both corrections were propagated into 12.19 and ledger 192; this subsection is the authoritative record.

#### 12.20.2 TDD RED (test written before production code)

New test `tools/test_pcshell_cocreate_diagnostic.cpp` mirrors the fixed IID `{5FEFBB8E...}` and all 11 CLSIDs locally. It asserts the predicate selects exactly that set (not the logged `C2F03A33`/`6D5140C1` pair), and that the formatter renders both a failure (`0x80040154`) and a success (`0x00000000`) HRESULT. It calls only two pure exports; it never calls the real hook. Makefile gained `tools/test_pcshell_cocreate_diagnostic.exe`, added it to `tests` and `clean`.

Exact command:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make --version | Select-Object -First 1
& $make wrp81.dll tools/test_pcshell_cocreate_diagnostic.exe 2>&1
"BUILD_EXIT=$LASTEXITCODE"
& .\tools\test_pcshell_cocreate_diagnostic.exe 2>&1
"TEST_EXIT=$LASTEXITCODE"
```

Exact observed output:

```text
GNU Make 4.4.1
make: 'wrp81.dll' is up to date.
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_pcshell_cocreate_diagnostic.exe tools/test_pcshell_cocreate_diagnostic.cpp
BUILD_EXIT=0
FAIL: missing Wrp81IsPcshellDiagnosticTarget export
PCSHELL_COCREATE_DIAGNOSTIC_TEST_EXIT=1
TEST_EXIT=1
```

RED was observed for the intended reason (missing export), with the baseline DLL hash still `194FEEBD38F72D73FDFD8D40F2E219764C6C1CDBCC5DF64C2AC9E0B30FDCA35B`.

#### 12.20.3 TDD GREEN (minimal implementation)

Production changes, all diagnostic-only:
- `src\com_hooks.cpp`: added `IID_Wrp81PcshellCoCreate`, the 11-entry `kWrp81PcshellClsidTable`, pure `Wrp81IsPcshellDiagnosticTarget` and `Wrp81FormatPcshellCoCreateDiagnostic`, and a call in `Hooked_CoCreateInstance` immediately after the real call. The new line is emitted for both success and failure. The pre-existing `FAILED(hr)` log path is untouched.
- `src\com_hooks.h`: two `extern "C" WINAPI` declarations.
- `wrp81.def`: `Wrp81IsPcshellDiagnosticTarget` and `Wrp81FormatPcshellCoCreateDiagnostic` exports.

Exact code added at the call site (verbatim):

```cpp
const HRESULT hr = real(rclsid, outer, context, riid, ppv);
if (Wrp81IsPcshellDiagnosticTarget(&rclsid, &riid)) {
    char line[768] = {0};
    if (Wrp81FormatPcshellCoCreateDiagnostic(&rclsid, &riid, hr,
            "real-CoCreateInstance", line, sizeof(line)) != 0) {
        Wrp81LogMessage(line);
    }
}
if (FAILED(hr)) {
    Wrp81LogComFailure(rclsid, riid, hr, L"real-CoCreateInstance");
}
return hr;
```

The filter only selects a log line; it cannot change `hr`, `ppv`, `outer`, `context`, or any object. There is no `CoRegisterClassObject` change, no IID synthesis, no setter patch and no broader hooking.

Two transient native-process init failures occurred during the first GREEN `make` attempt (exit `-1073741502` = `0xC0000142`, then test `-1073741670` = `0xC000009A`, with the DLL still at the baseline hash). No compiler output was produced. The build was repeated directly with the locked compiler.

Exact command and output:

```text
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32
BUILD_EXIT=0
SHA256=505FC0ABA4BA7DCD439FA817B64917E0224557C3F90CFB98A7E2801E86869181
```

The first GREEN test run exposed a **test** error, not a production error: index 9 is `{7D0E1FD9...}` but the assertion expected `{0CD069CF...}` (index 8). Observed: `FAIL: formatter clsid` with `CLSID={7D0E1FD9-E110-45A9-9C24-95E7680D9CB8}`. The test input was corrected to `kTable[8]`.

Final GREEN exact command and output:

```text
& $m tools/test_pcshell_cocreate_diagnostic.exe 2>&1
& .\tools\test_pcshell_cocreate_diagnostic.exe 2>&1

C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_pcshell_cocreate_diagnostic.exe tools/test_pcshell_cocreate_diagnostic.cpp
BUILD_EXIT=0
PREDICATE_EXPORT=00007ffb967a9db0 FORMATTER_EXPORT=00007ffb967a9e30
FAILURE_FORMATTER_USED=153 LINE=wrp81: pcshell-cocreate CLSID={0CD069CF-AC9B-41F4-9571-3A95A62C36A1} IID={5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD} hr=0x80040154 ctx=real-CoCreateInstance
SUCCESS_FORMATTER_USED=153 LINE=wrp81: pcshell-cocreate CLSID={10493933-661B-4083-9CE0-EFE48ADD0770} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x00000000 ctx=real-CoCreateInstance
PCSHELL_COCREATE_DIAGNOSTIC_TEST_EXIT=0
TEST_EXIT=0
```

`& $m tests` returned `MAKE_TESTS_EXIT=0`. With their required arguments, `test_settingsync_policy.exe .\settingsyncpolicy.dll` → `EXIT=0`, `RESULT policy0=1 policy1=1`; `test_delay_import_patch.exe .\explorer.exe` → `EXIT=0`, `PATCH_RESULT=1`; `test_desktop_creation_check.exe .\explorer.exe` → `EXIT=0`, `PATCH_RESULT=1`. All other tools returned `EXIT=0`. (Running the three argument-taking tools without arguments correctly returns `EXIT=1`; that is not a regression.)

#### 12.20.4 Build sequence

Exact commands and decisive output:

```text
& $m tools
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0

& .\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
PATCH: TLS_PATCH=OK tls_rva=0x22260 callbacks_rva=0x2F000 callbacks_va=0x37A89F000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0

& $m dist sandbox-payload
DIST_EXIT=0
(cmd /c copy lines for explorer_wrp.exe, explorer.exe, explorer.exe.local, wrp81.dll, settingsyncpolicy.dll and the Sandbox payload, each "1 file(s) copied.")
```

Final artifacts: `explorer_wrp.exe` BYTES=2503168 SHA256=`28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `wrp81.dll` BYTES=288565 SHA256=`3C3D2F93B5DC80C496E996B6116C7F0EA355F9A16E2BB4130119A05668AEECE5`; `settingsyncpolicy.dll` BYTES=38888 SHA256=`03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`. `sandbox\payload\wrp81.dll` matches the final `wrp81.dll` hash. `objdump -p sandbox\payload\wrp81.dll` shows both new exports at ordinals 27 and 39. The final DLL was rerun against the diagnostic test: `TEST_EXIT=0`.

#### 12.20.5 Disposable Windows Sandbox run (no host launch)

Prior outputs were archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_pcshell_diag_20261126` and deleted. The first launch attempt was killed by a harness server restart; it was relaunched detached.

Exact launch command and output:

```text
$p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
LAUNCH_AT=2026-11-26T18:33:02.7426482+00:00
SANDBOX_LAUNCH_PID=15272
PAYLOAD_DLL_SHA256=3C3D2F93B5DC80C496E996B6116C7F0EA355F9A16E2BB4130119A05668AEECE5
WSB=C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb
SANDBOX_PID=15272 NAME=WindowsSandbox
```

Polling exact output:

```text
RUN_COMPLETE_SEEN_AT=2026-11-26T18:33:41.2614866+00:00 ITER=2
POLL_DONE=True ITERATIONS=2
SUMMARY_EXISTS=True
SANDBOX_PROCESSES=2
```

`sandbox\output\sandbox_summary.txt` key lines (exact):

```text
WRP81_SANDBOX_RUN_BEGIN
RUN_AT=2026-11-26T18:33:26.8210974+00:00
USER=WDAGUtilityAccount
COMPUTER=5CDFABB9-FBF8-4
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=3656 parent=2060 cmd=explorer.exe
LOG_COPY_BYTES=121863
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
```

The two host `explorer.exe` processes found afterwards started on 2026-11-23, before this work; none was launched by this session. Windows Sandbox is a disposable VM (`WDAGUtilityAccount`), not a Windows 8.1 system.

#### 12.20.6 Runtime evidence and verdict

Exact log-analysis command and decisive output:

```text
LOG_LINES=367
PCSHELL_COCREATE_COUNT=0
COCREATE_LINE_COUNT=20
5FEFBB8E COUNT=0
FA61E9F8 COUNT=0 / 3B64E510 COUNT=0 / DD767E9D COUNT=0 / 95B63696 COUNT=0 / EBB236B1 COUNT=0
19227DC0 COUNT=0 / 0946D37F COUNT=0 / 10493933 COUNT=0 / 0CD069CF COUNT=0 / 7D0E1FD9 COUNT=0 / 949CAC9A COUNT=0
C2F03A33 COUNT=13
6D5140C1 COUNT=13
```

Representative exact log lines:

```text
wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
[pid=5088 tid=4052] wrp81: twinui38-probe dat=0x00000000062F5120 rcx=0x00000000062F5120 vtable=0x00007FFADC930060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADC5FC9F0 rdx_hwnd=0x000000000004003E r8=0x0000000000000001 r9=0x000000000756EFF0 -> hr=0x80070057
[pid=5088 tid=4052] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=000000000756f760
```

Interpretation:
- The new filter is installed and the broader `CoCreateInstance` hook is active (20 CoCreateInstance-related lines, including the 13 `0x80040154` failures). Yet **no call with the fixed IID or any of the 11 table CLSIDs reached `Hooked_CoCreateInstance`** in this run. This is a bounded negative for this hooked entry point only; it does not prove `FUN_180016ba0` never ran, because an internal/different activation path would bypass this IAT slot.
- The `0x180500060` wrapper is still observed (vtable RVA `0x500060`, target `twinui.pcshell.dll+0x1CC9F0`) and still returns `hr=0x80070057`; `raise-fail-fast` still reports `hresult=0x80070057`. Adding the logging did **not** change any HRESULT or object: the failure signature is byte-for-byte the same class as in 12.18/12.19.
- The `CLSID_ImmersiveShell`/`IServiceProvider` `REGDB_E_CLASSNOTREG` failure remains at 13 occurrences and is still a different pair from the pcshell table. No causal link to `DAT_1805bcff8` is proven.

Verdict: Option 2 is implemented and verified as diagnostic-only. It produces no new runtime lines in this Sandbox run, which is itself the useful result: the pcshell CoCreateInstance constants are not observable through the patched `CoCreateInstance` IAT slot on the failing path. No production behavior was altered. The exact writer of `DAT_1805bcff8` and the deeper producer of `0x80070057` remain Unknown; `BINGO` remains a hypothesis.

#### 12.20.7 Changed files and boundary

Changed by explicit user authorization: `tools\test_pcshell_cocreate_diagnostic.cpp` (new), `Makefile`, `src\com_hooks.cpp`, `src\com_hooks.h`, `wrp81.def`, build outputs (`wrp81.dll`, `explorer_wrp.exe`, `dist\`, `sandbox\payload\`), Sandbox outputs, and this report plus the ledger. `src\dllmain.cpp` was **not** changed. Existing probe hooks, facade classes, and the locked forwarder list were not changed beyond two added local exports. No commit or push was made. No new install, no third-party library, no MSVC toolchain, no `CINTERFACE`, and no Windows 8.1 shell-success claim.


#### 12.20.8 Requested REA check of `[global+0x98]` (completed, bounded negative)

The user requested a check of the global pointer used by `FUN_1801cc9f0` / `FUN_18005def0`: specifically whether `[global+0x98]` is initialized from `CLSID_ImmersiveShell {C2F03A33-21F5-47FA-B4BB-156362A2F239}` or from one of the 11 `FUN_180016ba0` CLSIDs. This was done read-only; no project source, build output or Sandbox artifact was changed by the analysis.

**REA attempt and Evidence record.** The read-only agent opened the target once with `open_binary({path:"C:\\Windows\\System32\\twinui.pcshell.dll", provider_id:"ghidra"})`; decisive facts: `sha256=5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142`, `kind="executable"`, `format="pe"`, `architecture="x86_64"`. **No Evidence ID was returned.** `read_function_instructions({procedure:"0x18005def0", ...})` failed once with Ghidra reporting `java.lang.OutOfMemoryError` (`resource_constraint`, `retryable:false`); it was not repeated unchanged. `close_binary({})` returned `{"result":null}`. Final `binary_session({detail:"summary"})` observed `open=false`, `evidence_records=0`, `cleanup_pending=false`, `analysis_provider_binding=null`. **Therefore there are no REA Evidence IDs for this subsection**; all findings below come from read-only objdump and PE-byte analysis, which is the documented workaround for the Ghidra failure in 12.19.

The failed Ghidra process left two JVM crash dumps in the project root. They were identified as OOM dumps (`# There is insufficient memory for the Java Runtime Environment to continue.`, `Native memory allocation (malloc) failed to allocate 32752 bytes`), not user work, and removed. Exact command and output:

```text
Remove-Item -LiteralPath '.\hs_err_pid15776.log','.\replay_pid15776.log' -Force
REMOVED=.\hs_err_pid15776.log
REMOVED=.\replay_pid15776.log
EXISTS_.\hs_err_pid15776.log=False
EXISTS_.\replay_pid15776.log=False
```

**Section mapping** (exact command `objdump.exe -h C:\Windows\System32\twinui.pcshell.dll | Select-String -Pattern '\.text|\.rdata|\.data'`):

```text
  0 .text         004f6ef7  0000000180001000  0000000180001000  00000400  2**4
  1 .rdata        0014dc4a  00000001804f8000  00000001804f8000  004f7400  2**4
  2 .data         00009200  0000000180646000  0000000180646000  00645200  2**4
```

**`FUN_18005def0` is not the global initializer.** It is a small vtable-dispatch helper checking `[this+0x18]` and calling vtable slot `+0x20` through the CFG dispatch IAT `0x180542ff8`; on a null pointer it returns `0x8007000E`. Exact decisive objdump lines:

```text
106431:   18005def4:   mov    rcx,QWORD PTR [rcx+0x18]
106434:   18005def7:   test   rcx,rcx
106435:   18005def9:   je     0x18005df40
106437:   18005defb:   mov    rax,QWORD PTR [rcx]
106442:   18005e00:   mov    rax,QWORD PTR [rax+0x20]
106447:   18005e05:   call   QWORD PTR [rip+0x4e5084]        # 0x180542ff8
106452:   18005e10:   mov    eax,0x8007000e
```

No reference to `0x180652290` or `[+0x98]` occurs inside this function. This corrects the working assumption in the user's question that `FUN_18005def0` dispatches to `[global+0x98]`; that exact global-load sequence belongs to `FUN_1801cc9f0`, not `FUN_18005def0`.

**Single global write; constructor only zeroes `+0x98`.** Streaming `Select-String` over the 175 MB objdump listing for `# 0x180652290` produced `COUNT=648`, `WRITE_COUNT=1`:

```text
556023:    1801c0714:   48 89 05 75 1b 49 00    mov    QWORD PTR [rip+0x491b75],rax        # 0x180652290
```

The enclosing code allocates `0xb0` bytes (`mov ecx,0xb0`, `call 0x18008fd64`), calls constructor `0x1801b69b0`, then stores the returned pointer to `0x180652290` (or zero on allocation failure). The constructor's only observed `+0x98` action is:

```text
543076:   1801b6a3c:   48 83 a3 98 00 00 00    and    QWORD PTR [rbx+0x98],0x0
```

A direct search for the literal address `0x180652328` (`[global+0x98]`) produced no output. A context scan around global loads found `BLOCK_COUNT=8` sites reading `[global+0x98]`, including the recorded `FUN_1801cc9f0` block:

```text
BLOCK=7 LINE=570419
   1801cc9f0:   48 8b 05 99 58 48 00    mov    rax,QWORD PTR [rip+0x485899]        # 0x180652290
   1801cc9f7:   48 8b 88 98 00 00 00    mov    rcx,QWORD PTR [rax+0x98]
   1801cc9fe:   48 8b 01                 mov    rax,QWORD PTR [rcx]
   1801cca01:   48 8b 40 20              mov    rax,QWORD PTR [rax+0x20]
   1801cca05:   48 ff 25 ec 65 37 00    rex.W jmp QWORD PTR [rip+0x3765ec]        # 0x180542ff8
```

Other direct read sites: `18018f997`, `1801a2de3`, `1801cc86d`, `1801cc8bd`, `1801cc90d`, `1801cca65`, and `18017a31c`. A broad write-like scan (`mov|movs|movzx|movsx|and|or|xor|add|sub|lea|xchg|cmpxchg|inc|dec` targeting `[...+0x98]`) returned `COUNT=797`, nearly all stack/other-object fields. The only write-like `+0x98` line near a global load was:

```text
18019b936: mov rax,QWORD PTR [rip+0x4b6953]        # 0x180652290
18019b940: mov QWORD PTR [rbx+0x98],rsi
```

It targets `rbx`, not `rax`, so it is **not** a write to `[global+0x98]`. A call-context scan after global loads produced `BLOCK_COUNT=607`, dominated by lock/global calls through IAT slots `0x180541f48`, `0x180541f68`, `0x180541f10`; no proven `[global+0x98]` writer emerged.

**`CLSID_ImmersiveShell` constants and references.** A PE byte scan for `33 3A F0 C2 F5 21 FA 47 B4 BB 15 63 62 A2 F2 39` returned `HITS=2` at file offsets `0x00557DF0` and `0x005C9A38`, which map to VAs `0x1805589f0` and `0x1805ca638`, both decoding as `{C2F03A33-21F5-47FA-B4BB-156362A2F239}`. Direct objdump references to those two VAs returned `COUNT=30` (line numbers `161698, 228673, 235552, 241394, 482960, 596174, 683775, 689109, 700434, 706974, 708760, 759195, 782290, 812673, 826913, 829613, 837389, 839828, 841987, 873728, 879129, 879221, 963191, 1137905, 1138015, 1242691, 1514493, 1529719, 1530845, 1565153`). Sampled contexts show those GUID loads followed by `call QWORD PTR [rip+...] # 0x180541908`, the `CoCreateInstance` IAT slot. None of the 30 sites was tied to global init or to `[global+0x98]`.

**`FUN_180016ba0` constants re-confirmed independently.** Exact decisive objdump lines:

```text
180016bc2: lea rcx,[rip+0x6303b7]        # 0x180646f80
180016beb: cmp r8d,0xb
180016c15: lea r9,[rip+0x5421bc]        # 0x180558dd8
180016c27: call QWORD PTR [rip+0x52acda]        # 0x180541908
180016c62: call 0x1800859dc
180016c73: mov rdx,QWORD PTR [rsp+0x50]
180016c78: mov rax,QWORD PTR [rax+0x18]
180016c7c: call QWORD PTR [rip+0x52c376]        # 0x180542ff8
```

A byte scan for the IID pattern `8E BB EF 5F C3 82 C4 4E 93 A0 05 C4 B9 FC D4 CD` returned `HITS=1` at file offset `0x005581D8`, mapping to VA `0x180558DD8` and decoding to `{5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD}` — exactly the `r9` IID above. One earlier decode in the agent's working notes used the wrong file offset `0x557DD8` and returned `{8044e7a9-...}`; that arithmetic slip is superseded by the byte-scan hit. The 11-entry table at `0x180646f80` decoded to the same 11 CLSIDs already listed in 12.19; **none is `C2F03A33-21F5-47FA-B4BB-156362A2F239`**. Also decoded: `0x180555e38={AF86E2E0-B12D-4C6A-9C5A-D7AA65101E90}` (IID_IInspectable) and `0x180555e48={00000000-0000-0000-C000-000000000046}` (IID_IUnknown).

**Verdict.** OBSERVED: `FUN_18005def0` never touches the global; there is exactly one direct write to `0x180652290`; the constructor zeroes `[+0x98]`; eight sites read `[global+0x98]`; no non-zero writer of that slot was found; `CLSID_ImmersiveShell` appears twice in the PE and is referenced 30 times near `CoCreateInstance`, none tied to the global; the 11 `FUN_180016ba0` CLSIDs do not include `C2F03A33`. INFERENCE: `0x180652290` looks like a singleton state/lock object, and `[global+0x98]` is a COM interface pointer consumed by `FUN_1801cc9f0` and sibling thunks. UNKNOWN: the non-zero writer of `[global+0x98]` was not found, so it **cannot be attributed to `CLSID_ImmersiveShell` or to any of the 11 CLSIDs**; `FUN_180016ba0` remains only a plausible producer. No runtime behavior was observed for this slot, so no causal link to `DAT_1805bcff8` or to `0x80070057` is proven. This does not change the 12.20.6 verdict, and no fix is justified by this check.

**No Windows 8.1 shell success claimed; no host `explorer.exe` launch.**


### 12.21 Caller/global-chain diagnostic for the 13 `CLSID_ImmersiveShell` failures (2026-11-26)

This section records the user-authorized follow-up: (1) read-only inspection of the 13 `{C2F03A33-21F5-47FA-B4BB-156362A2F239}` failures already present in `sandbox\output\wrp81.log`, (2) a Windows 10 implementer/registry check (subsection 12.21.5), (3) a new diagnostic-only read of the `twinui.pcshell.dll` global `+0x98` -> vtable `+0x20` chain inside `Hooked_RaiseFailFastException`, and (4) one disposable Windows Sandbox run. No HRESULT, object, argument, vtable or COM identity was changed. No host `explorer.exe` was launched; no Windows 8.1 shell success is claimed.

#### 12.21.1 Step 1: the 13 failures exist, but the logger records no caller

The pre-change log was archived first to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_global_diag_20261126` (`ARCHIVED=sandbox_summary.txt BYTES=26253`, `ARCHIVED=wrp81.log BYTES=121863`, `ARCHIVED=desktop_capture.bmp BYTES=4705974`) before any new Sandbox run.

Exact command used on the pre-change log (excerpt):

```powershell
$p='...\sandbox\output\wrp81.log'
$all=Get-Content -LiteralPath $p
$hits=@()
for($i=0;$i -lt $all.Count;$i++){ if($all[$i] -match 'C2F03A33-21F5-47FA-B4BB-156362A2F239'){ $hits += $i } }
"LOG_LINES=$($all.Count)"
"C2F03A33_LINE_COUNT=$($hits.Count)"
$hits | ForEach-Object { 'LINE_NO=' + ($_+1) + ' ' + $all[$_] }
```

Exact decisive output:

```text
LOG_LINES=367
C2F03A33_LINE_COUNT=13
LINE_NO=147 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=210 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=231 [pid=5088 tid=1084] wrp81: guard DefWindowProcW caller_rva=0x13647 hwnd=0000000000040026 msg=0x0085 wp=0x1 lp=0x0 -> 0\r\nwrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=241 [pid=5088 tid=1084] wrp81: guard SendMessageW caller_rva=0x69880 hwnd=0000000000040026 msg=0x0318 wp=0x18010163 lp=0x4 -> 0\r\nwrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=263 [pid=5088 tid=1084] wrp81: guard DefWindowProcW caller_rva=0x12FFC hwnd=0000000000030190 msg=0x0282 wp=0x1 lp=0x0 -> 0\r\n[pid=5088 tid=1084] wrp81: guard DefWindowProcW caller_rva=0x12FFC hwnd=0000000000030190 msg=0x0281 wp=0x0 lp=0xC000000F -> 0\r\nwrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=273 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=279 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=285 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=310 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=312 [pid=5088 tid=1084] wrp81: guard DispatchMessageW hwnd=0000000000020122 msg=0x045C wp=0x0 lp=0x0\r\n[pid=5088 tid=1084] wrp81: guard PostMessageW caller_rva=0x65F28 hwnd=0000000000030190 msg=0x0550 wp=0x0 lp=0x10001 -> 1\r\n[pid=5088 tid=1084] wrp81: guard SendMessageW caller_rva=0x66433 hwnd=000000000002013e msg=0x0005 wp=0x0 lp=0x0 -> 0\r\n[pid=5088 tid=1084] wrp81: guard PostMessageW caller_rva=0x40560 hwnd=0000000000020122 msg=0x045C wp=0x0 lp=0x0 -> 1\r\n[pid=5088 tid=1084] wrp81: guard DispatchMessageW hwnd=0000000000020122 msg=0xC028 wp=0x4 lp=0x0\r\nwrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=318 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=325 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
LINE_NO=335 wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
```

Exact decisive command/output proving there is no caller data on those records:

```powershell
$log = '...\sandbox\output\wrp81.log'
$lines = Get-Content -LiteralPath $log
$hits = Select-String -Path $log -Pattern 'C2F03A33-21F5-47FA-B4BB-156362A2F239','6D5140C1-7436-11CE-8034-00AA006009FA' | ForEach-Object { $_.LineNumber }
foreach ($n in $hits) { if ($lines[$n - 1] -match 'caller|stack|frame|return|rva=') { "{0}: {1}" -f $n, $lines[$n - 1] } }

$src = '...\src\com_hooks.cpp'
$lines = Get-Content -LiteralPath $src
foreach ($r in @(@(143,164),@(586,646))) {
  $matches = for ($i = $r[0]; $i -le $r[1]; $i++) { if ($lines[$i - 1] -match 'caller|stack|frame|rva=|ReturnAddress|CaptureStackBackTrace') { "{0}: {1}" -f $i, $lines[$i - 1] } }
  "--- source lines $($r[0])..$($r[1]) caller/stack/frame/rva/ReturnAddress/CaptureStackBackTrace matches: $(@($matches).Count) ---"
  $matches
}
```

Exact observed output (decisive subset):

```text
CALLER_FIELD_COUNT=0
STACK_LINE_COUNT=9
--- source lines 143..164 caller/stack/frame/rva/ReturnAddress/CaptureStackBackTrace matches: 0 ---
--- source lines 586..646 caller/stack/frame/rva/ReturnAddress/CaptureStackBackTrace matches: 0 ---
```

`Wrp81LogComFailure` in `src\com_hooks.cpp` formats only `CLSID`, `IID`, `hr`, `ctx`:

```cpp
L"wrp81: CoCreateInstance CLSID=%ls IID=%ls hr=0x%08lX ctx=%ls\r\n"
```

The `caller_rva=` strings on physical lines 231, 241, 263 and 312 are from earlier `guard DefWindowProcW` / `guard SendMessageW` / `guard PostMessageW` records concatenated into the same physical log line via literal `\r\n`; they are **not** CoCreateInstance callers. The nearby `ntuser-destroy-stack` and `raise-fail-fast-stack` records are labeled for other hooks. Therefore: **OBSERVED** = 13 identical failures with no caller fields; **Unknown** = which DLL/function made any of the 13 calls.

Representative adjacent context (first failure, verbatim from the pre-change log):

```text
145: [pid=5088 tid=1084] wrp81: guard DefWindowProcW caller_rva=0x12FFC hwnd=0000000000030190 msg=0x0003 ... -> 0\r\n... apvisual QI IID=22B3E85F-7280-49EE-BE04... -> S_OK
146: [pid=5088 tid=1084] wrp81: apvisual +0x28 data=00000000036bdd48 -> S_OK
147: wrp81: CoCreateInstance CLSID={C2F03A33-21F5-47FA-B4BB-156362A2F239} IID={6D5140C1-7436-11CE-8034-00AA006009FA} hr=0x80040154 ctx=real-CoCreateInstance
148: [pid=5088 tid=1084] wrp81: guard SendMessageW caller_rva=0x3FDC5 ... -> 1\r\n...
```

In the post-change log the same pattern persists: 10 of 13 failures have an `apvisual +0x28` line within the previous 3 lines, and 12 of 13 occur after the `windows.immersiveshell.serviceprovider.dll` loader notification. This is correlation only, not proof of the caller.

#### 12.21.2 Step 3: TDD RED (test before production code)

New test `tools\test_pcshell_global_diagnostic.cpp` mirrors the snapshot layout byte-for-byte and exercises two exports: a pure formatter and a guarded reader. It builds a synthetic 6.6 MB fake image with `VirtualAlloc` so the *real* guarded chain (`global` -> `+0x98` -> vtable -> `+0x20`) is exercised without a live process, and it checks stage codes 0/1/2 and `module+RVA` resolution. Makefile gained `tools/test_pcshell_global_diagnostic.exe`, plus `tests` and `clean` entries.

Exact command and observed output:

```text
& $m --version | Select-Object -First 1
GNU Make 4.4.1
& $m tools/test_pcshell_global_diagnostic.exe 2>&1
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_pcshell_global_diagnostic.exe tools/test_pcshell_global_diagnostic.cpp
BUILD_EXIT=0
& .\tools\test_pcshell_global_diagnostic.exe 2>&1
FAIL: missing Wrp81FormatPcshellGlobalDiagnostic export
PCSHELL_GLOBAL_DIAGNOSTIC_TEST_EXIT=1
TEST_EXIT=1
DLL_SHA256=3C3D2F93B5DC80C496E996B6116C7F0EA355F9A16E2BB4130119A05668AEECE5
```

#### 12.21.3 Step 3: GREEN implementation (diagnostic-only)

Production changes:
- `src\diagnostic_classes.h`: added `Wrp81PcshellGlobalSnapshot` (9 pointer fields, `char module[128]`, `unsigned stage`).
- `src\dllmain.cpp`: added `kWrp81PcshellGlobalRva = 0x652290`, pure `Wrp81FormatPcshellGlobalDiagnostic`, and `Wrp81ReadPcshellGlobalDiagnostic` guarded by `IsBadReadPtr` at every dereference. Module+RVA resolution uses `GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)` plus `GetModuleFileNameA`, exactly like the pre-existing `LogRaiseFailFastStack`. No vtable slot is called; no memory is written.
- `Hooked_RaiseFailFastException`: one log-only call inserted after `LogRaiseFailFastStack()` and before `Wrp81FlushLog()`/the real forwarder.

Exact call-site code (verbatim):

```cpp
    // Diagnostic-only: resolve the pcshell global +0x98 -> vtable+0x20 target
    // that FUN_1801cc9f0 tail-jumps through, immediately before forwarding.
    HMODULE pcshell = GetModuleHandleW(L"twinui.pcshell.dll");
    char pcshellLine[512] = {0};
    if (Wrp81ReadPcshellGlobalDiagnostic(
            reinterpret_cast<ULONG_PTR>(pcshell), pcshellLine,
            sizeof(pcshellLine)) != 0) {
        Wrp81LogMessage(pcshellLine);
    }
```

`wrp81.def` gained two local exports. No HRESULT, argument, object, vtable, `CoRegisterClassObject` or hook behavior was changed.

Exact GREEN command and decisive output:

```text
& $m wrp81.dll tools/test_pcshell_global_diagnostic.exe 2>&1
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32
make: 'tools/test_pcshell_global_diagnostic.exe' is up to date.
BUILD_EXIT=0
& .\tools\test_pcshell_global_diagnostic.exe 2>&1
FORMATTER_EXPORT=00007ffefd7b39b0 READER_EXPORT=00007ffefd7b3b60
OK_FORMATTER_USED=219 LINE=wrp81: pcshell-global base=0x00007FFADC430000 global=0x00007FFADCA82290 obj=0x00007FFADC5FFFF0 slot98=0x00000000062F5120 vtable=0x00007FFADC930060 target=0x00007FFADC5FC9F0 resolved=twinui.pcshell.dll+0x1CC9F0 stage=0
GUARD_FORMATTER_USED=197 LINE=wrp81: pcshell-global ... resolved=?+0x0 stage=2
LIVE_READER_USED=233 LINE=wrp81: pcshell-global base=0x0000028F2C4B0000 global=0x0000028F2CB02290 obj=0x0000028F2AAD0000 slot98=0x0000028F2AAE0000 vtable=0x0000028F2AAF0000 target=0x00007FF7EB141490 resolved=test_pcshell_global_diagnostic.exe+0x1490 stage=0
NULL_READER_USED=197 LINE=wrp81: pcshell-global ... global=0x0000000000652290 ... stage=1
UNMAPPED_READER_USED=197 LINE=wrp81: pcshell-global base=0x0000000000001000 global=0x0000000000653290 ... stage=2
PCSHELL_GLOBAL_DIAGNOSTIC_TEST_EXIT=0
TEST_EXIT=0
DLL_SHA256=0D4B57536A23F4AEEE47627A3FF2E9A4841BB2467C45E14B51DF27BE68D42B0A
```

`make tests` returned `MAKE_TESTS_EXIT=0`. The three argument-taking tools passed with their documented arguments: `test_settingsync_policy.exe .\settingsyncpolicy.dll` -> `RESULT policy0=1 policy1=1`; `test_delay_import_patch.exe .\explorer.exe` -> `PATCH_RESULT=1`; `test_desktop_creation_check.exe .\explorer.exe` -> `PATCH_RESULT=1 BEFORE=74 54 AFTER=90 90`. The final rebuilt DLL was retested: both `PCSHELL_GLOBAL_DIAGNOSTIC_TEST_EXIT=0` and `PCSHELL_COCREATE_DIAGNOSTIC_TEST_EXIT=0`.

#### 12.21.4 Step 4: build and one disposable Sandbox run

Exact build output:

```text
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x23300 callbacks_rva=0x30000 callbacks_va=0x37A8A0000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0
make dist sandbox-payload -> DIST_EXIT=0
```

Final artifacts: `wrp81.dll` BYTES=290241 SHA256=`9C0F16480852DA2A7484B6A831F99A379F8902C1298B23C373E5336BB60DE312`; `explorer_wrp.exe` and `sandbox\payload\explorer.exe` BYTES=2503168 SHA256=`28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `sandbox\payload\wrp81.dll` matches the final DLL hash. `objdump -p sandbox\payload\wrp81.dll` shows `Wrp81FormatPcshellGlobalDiagnostic` at ordinal 28 and `Wrp81ReadPcshellGlobalDiagnostic` at ordinal 43, together with the two Option 2 exports.

The first poll matched a **stale** `sandbox_summary.txt` from 18:33. Exact detection output:

```text
RUN_AT=2026-11-26T18:33:26.8210974+00:00
LOG_COPY_BYTES=121863
SUMMARY_MTIME=2026-11-26T18:33:41.1142925+00:00
```

The stale files were deleted (`DELETED_STALE=sandbox_summary.txt`, `DELETED_STALE=wrp81.log`, `DELETED_STALE=desktop_capture.bmp`) and a fresh run was polled. Exact launch/fresh-run output:

```text
LAUNCH_AT=2026-11-26T18:52:44.0361248+00:00
SANDBOX_LAUNCH_PID=9368
PAYLOAD_DLL_SHA256=9C0F16480852DA2A7484B6A831F99A379F8902C1298B23C373E5336BB60DE312
FRESH_RUN_COMPLETE_SEEN_AT=2026-11-26T18:53:25.7532645+00:00 ITER=2
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=4048 parent=2668 cmd=explorer.exe
LOG_COPY_BYTES=123115
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
```

The Windows Error Report in the fresh run names the same failing stack as before: `Faulting application name: explorer.exe ... Exception code: 0x80270233 Fault offset: 0x00000000000041fd Faulting module path: C:\wrp81_test\wrp81.dll`. Host `explorer.exe` processes were checked and are `C:\Windows\Explorer.EXE` / `C:\Windows\explorer.exe`, never the wrapped `explorer_wrp.exe`.

Identity caveat (honest limitation): the final fresh `sandbox_summary.txt` has `RUN_COMPLETE=1` but no `USER=WDAGUtilityAccount` line; its first line is `TARGET_EXITED=1 EXIT_CODE=0x000005BB`. The prior run's archived summary did contain `USER=WDAGUtilityAccount`, and `sandbox\run_wrp81_sandbox.ps1` lines 23-27 abort with `GUARD_FAIL_NOT_SANDBOX=1` / `RUN_ABORTED=1` unless `$env:USERNAME -eq 'WDAGUtilityAccount'`. Therefore the observed `RUN_COMPLETE=1` implies the in-guest guard passed, but the direct `USER=` print was not present in the final captured file. This is an inference from the unchanged script guard, not a directly observed fresh `USER=` line.

Fresh final verification (after the Sandbox run, no rebuild or second Sandbox run): `make tests` -> `make: Nothing to be done for 'tests'.`, `MAKE_TESTS_EXIT=0`; then all 14 test executables were run directly from `tools\` with their documented arguments. Exact summary from `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_final_suite_global_diag_20261126.txt`: `OUTPUT_LINES=163`, `NONZERO_TOOLS=0`, and every `TOOL=... EXIT=0`, including `TOOL=test_pcshell_global_diagnostic.exe EXIT=0` (`PCSHELL_GLOBAL_DIAGNOSTIC_TEST_EXIT=0`) and `TOOL=test_pcshell_cocreate_diagnostic.exe EXIT=0` (`PCSHELL_COCREATE_DIAGNOSTIC_TEST_EXIT=0`). Final artifact hashes rechecked after the run: `wrp81.dll`/`sandbox\payload\wrp81.dll` both `9C0F16480852DA2A7484B6A831F99A379F8902C1298B23C373E5336BB60DE312`; `explorer_wrp.exe`/`sandbox\payload\explorer.exe` both `28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; fresh `sandbox\output\wrp81.log` SHA-256 `34875661545A4E7A471ED37182D2F23C1145B77D71B661584FEAAF3273CE69DA`; fresh `sandbox\output\sandbox_summary.txt` SHA-256 `69626F2E7228B1A1300A9019E1C3C8FA29029DB2C5999C8B44F0675F94464E06`.

#### 12.21.4.1 Runtime result: the global chain resolves inside `twinui.pcshell.dll`

Exact log-analysis output from the fresh log:

```text
LOG_LINES=369
[pid=5068 tid=4712] wrp81: pcshell-global base=0x00007FFADC5E0000 global=0x00007FFADCC32290 obj=0x00000000009E1B70 slot98=0x0000000002BC46E0 vtable=0x00007FFADCAF7EE0 target=0x00007FFADC87B810 resolved=twinui.pcshell.dll+0x29B810 stage=0
PCSHELL_GLOBAL_COUNT=1
COCREATE_LINE_COUNT=18
C2F03A33_COUNT=13
PCSHELL_COCREATE_DIAG_COUNT=0
RAISE_FAIL_FAST_STACK_COUNT=9
```

The line appears immediately before the forwarder, after the nine `raise-fail-fast-stack[...]` records (log lines 361-368, global line 369). `stage=0` means every dereference passed its `IsBadReadPtr` guard and the target's module resolved. Exact arithmetic check:

```text
VTABLE_RVA=0x517EE0
TARGET_RVA=0x29B810
GLOBAL_ADDRESS_MINUS_BASE=0x652290
```

Disassembly of the target from `pcshell_disasm_20261126.txt` confirms a real function entry at `0x18029b810` (preceded by `int3` padding):

```text
18029b810: mov rax,rsp
18029b824: mov rbx,QWORD PTR [rcx+0x30]
18029b83c: call 0x1801bd970
18029b845: rex.W call QWORD PTR [rip+0x2a66fc]        # 0x180541f48
18029b86b: rex.W call QWORD PTR [rip+0x40211e]        # 0x18069d990
```

Interpretation: the object reached through `[global+0x98]` has its vtable **inside `twinui.pcshell.dll` (RVA 0x517EE0)** and its `+0x20` slot points to **`twinui.pcshell.dll+0x29B810`**. This is *not* the `+0x1CC9F0` value seen in the separate `twinui38-probe` line (`dat=0x0000000005B7AA20 vtable=0x00007FFADCAE0060 target_fn=twinui.pcshell.dll+0x1CC9F0 ... -> hr=0x80070057`); that probe uses a different object/vtable. Both the `hr=0x80070057` probe result and the 13 `0x80040154` failures are unchanged from 12.19/12.20, so the new read did not alter behavior.

Verdict for step 3: the requested guarded read works in a live failing process and shows that the global `+0x98` chain terminates in pcshell-owned code. It still does **not** prove who wrote `[global+0x98]`, does not tie that slot to `CLSID_ImmersiveShell` or to the 11 `FUN_180016ba0` CLSIDs, and does not identify the callers of the 13 failures. No fix is justified by this evidence.

#### 12.21.5 Step 2: Windows 10 implementer and registration check (read-only)

This subsection records only read-only registry/PE inspection; no `CoCreateInstance` activation, source edit, build, Sandbox run, or host `explorer.exe` launch was performed. The host was observed as Windows 10 Pro build 19045. The earlier correction still applies: Windows 8.1 `explorer.exe` would not register a Windows 10 CLSID, and the user-cited `{C2F03A33-11F5-4401-B858-3F745E157BE7}` has no HKCR key (entry 193); the correct logged CLSID is `{C2F03A33-21F5-47FA-B4BB-156362A2F239}`.

Exact host command/output:

```powershell
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductName
```

```text
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
    ProductName    REG_SZ    Windows 10 Pro
```

```powershell
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v CurrentBuild
```

```text
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion
    CurrentBuild    REG_SZ    19045
```

**Registry state for the CLSID.** Exact command:

```powershell
reg query "HKCR\CLSID\{C2F03A33-21F5-47FA-B4BB-156362A2F239}" /s
```

Exact output:

```text
HKEY_CLASSES_ROOT\CLSID\{C2F03A33-21F5-47FA-B4BB-156362A2F239}
    (Default)    REG_SZ    Immersive Shell
    AppID    REG_SZ    {316cded5-e4ae-4b15-9113-7055d84dcc97}
```

```powershell
reg query "HKLM\SOFTWARE\Classes\CLSID\{C2F03A33-21F5-47FA-B4BB-156362A2F239}" /s
```

```text
HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{C2F03A33-21F5-47FA-B4BB-156362A2F239}
    (Default)    REG_SZ    Immersive Shell
    AppID    REG_SZ    {316cded5-e4ae-4b15-9113-7055d84dcc97}
```

```powershell
reg query "HKCU\SOFTWARE\Classes\CLSID\{C2F03A33-21F5-47FA-B4BB-156362A2F239}" /s
```

```text
ERROR: The system was unable to find the specified registry key or value.

Exit code: 1
```

`/s` printed no subkeys. There is **no** `InProcServer32`, `LocalServer32`, `TreatAs`, or `DllSurrogate` under HKCR or HKLM, and no HKCU key. Exact AppID queries:

```powershell
reg query "HKCR\AppID\{316cded5-e4ae-4b15-9113-7055d84dcc97}" /s
reg query "HKLM\SOFTWARE\Classes\AppID\{316cded5-e4ae-4b15-9113-7055d84dcc97}" /s
reg query "HKCU\SOFTWARE\Classes\AppID\{316cded5-e4ae-4b15-9113-7055d84dcc97}" /s
```

Exact decisive outputs:

```text
HKEY_CLASSES_ROOT\AppID\{316cded5-e4ae-4b15-9113-7055d84dcc97}
    (Default)    REG_SZ    Immersive Shell
    RunAs    REG_SZ    Interactive User
```

```text
HKEY_LOCAL_MACHINE\SOFTWARE\Classes\AppID\{316cded5-e4ae-4b15-9113-7055d84dcc97}
    (Default)    REG_SZ    Immersive Shell
    RunAs    REG_SZ    Interactive User
```

```text
ERROR: The system was unable to find the specified registry key or value.

Exit code: 1
```

**GUID byte scan.** Pattern: `33 3A F0 C2 F5 21 FA 47 B4 BB 15 63 62 A2 F2 39`. A read-only PowerShell scan read all bytes of `windows.immersiveshell.serviceprovider.dll`, `twinui.pcshell.dll`, `twinui.dll`, `explorer.exe`, `shell32.dll`, and `shcore.dll`, then mapped file offsets to section RVAs. Exact observed output:

```text
HIT	C:\Windows\System32\windows.immersiveshell.serviceprovider.dll	offset=0x8FDC8	section=.rdata	RVA=0x913C8
HIT	C:\Windows\System32\windows.immersiveshell.serviceprovider.dll	offset=0x9AB50	section=.rdata	RVA=0x9C150
HIT	C:\Windows\System32\twinui.pcshell.dll	offset=0x557DF0	section=.rdata	RVA=0x5589F0
HIT	C:\Windows\System32\twinui.pcshell.dll	offset=0x5C9A38	section=.rdata	RVA=0x5CA638
HIT	C:\Windows\System32\twinui.dll	offset=0x4A38F8	section=.rdata	RVA=0x4A4CF8
HIT	C:\Windows\System32\twinui.dll	offset=0x4A3AF0	section=.rdata	RVA=0x4A4EF0
HIT	C:\Windows\explorer.exe	offset=0x3A6E48	section=.rdata	RVA=0x3A8A48
HIT	C:\Windows\explorer.exe	offset=0x3A7238	section=.rdata	RVA=0x3A8E38
HIT	C:\Windows\System32\shell32.dll	offset=0x6282C8	section=.rdata	RVA=0x629AC8
HIT	C:\Windows\System32\shell32.dll	offset=0x676A28	section=.rdata	RVA=0x678228
HIT	C:\Windows\System32\shcore.dll	offset=0x8E210	section=.rdata	RVA=0x8F610
```

The GUID bytes are present in all six binaries (11 hits total); they are not absent from the host. The two pcshell offsets/RVAs independently match the two constants previously reported in section 12.20 (`0x1805589f0`, `0x1805ca638`).

**Image bases and exports.** `objdump -p` observed `ImageBase 0000000180000000` for the five DLLs and `ImageBase 0000000140000000` for `explorer.exe`. Decisive export lines:

```text
FILE C:\Windows\System32\windows.immersiveshell.serviceprovider.dll
The Export Tables (interpreted .rdata section contents)
Name 				00000000000a807c windows.immersiveshell.serviceprovider.dll
	[   0] +base[   1]  0000 DllCanUnloadNow
	[   1] +base[   2]  0001 DllGetClassObject
(format RSDS signature ba7c1802137b11c89dc6b88649b3c037 age 1 pdb Windows.ImmersiveShell.ServiceProvider.pdb)
```

```text
FILE C:\Windows\System32\twinui.pcshell.dll
The Export Tables (interpreted .rdata section contents)
	[   0] +base[   1]  0000 DllCanUnloadNow
	[   2] +base[   3]  0002 DllGetClassObject
```

(The objdump transcript above showed those two lines; portable REA evidence below additionally lists `DllGetActivationFactory` ordinal 2 at `0x1801adaa0` and `DllGetClassObject` ordinal 3 at `0x1801adae0`.) `twinui.dll` also exports `DllCanUnloadNow` and `DllGetClassObject`; `shell32.dll` and `shcore.dll` export both plus registration exports in `shell32.dll`; `explorer.exe` printed no export table.

**Strings.** Decisive verbatim lines:

```text
FILE C:\Windows\System32\windows.immersiveshell.serviceprovider.dll
  92400 Software\Microsoft\Windows\CurrentVersion\ImmersiveShell
  928b0 shell\immersiveshellserviceprovider\dll\immersiveshellcontroller.cpp
  b1fbc Windows.ImmersiveShell.ServiceProvider
  b209c ImmersiveShellServiceProvider
  b2180 Windows.ImmersiveShell.ServiceProvider.dll
  9d330 Windows.ImmersiveShell.ServiceProvider.pdb
  a6a7c windows.immersiveshell.serviceprovider.dll
  a6ab7 DllGetClassObject
```

```text
FILE C:\Windows\System32\twinui.pcshell.dll
  5cd388 twinui.pcshell.pdb
  63c2a6 twinui.pcshell.dll
  63c2c9 DllGetActivationFactory
  63c2e1 DllGetClassObject
  642084 CoRegisterClassObject
  64209c CoRevokeClassObject
```

```text
FILE C:\Windows\explorer.exe
  3c2428 ImmersiveShell
  3a51d0 ReuseImmersiveShellPointer
  3d9430 pcshell\shell\explorer\trayimmersiveshellproxy.cpp
```

**Serviceprovider GUID xrefs and IAT resolution.** Exact objdump command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll' | Select-String -Pattern '1800913c8|18009c150' -Context 12,12
```

Decisive observed lines:

```text
>    18000883d:	48 8d 0d 84 8b 08 00 	lea    rcx,[rip+0x88b84]        # 0x1800913c8
     180008844:	48 ff 15 3d 60 08 00 	rex.W call QWORD PTR [rip+0x8603d]        # 0x18008e888
```

```text
>    18002512e:	48 8d 0d 93 c2 06 00 	lea    rcx,[rip+0x6c293]        # 0x1800913c8
     180025135:	41 b9 11 00 00 00    	mov    r9d,0x11
     180025144:	48 ff 15 dd 96 06 00 	rex.W call QWORD PTR [rip+0x696dd]        # 0x18008e828
```

```text
>    180025212:	48 8d 0d af c1 06 00 	lea    rcx,[rip+0x6c1af]        # 0x1800913c8
     18002521d:	48 ff 15 ec 95 06 00 	rex.W call QWORD PTR [rip+0x695ec]        # 0x18008e810
```

```text
>    18004c5d8:	48 8d 0d 71 fb 04 00 	lea    rcx,[rip+0x4fb71]        # 0x18009c150
     18004c5df:	48 ff 15 a2 22 04 00 	rex.W call QWORD PTR [rip+0x422a2]        # 0x18008e888
```

Exact IAT resolution command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll' | Select-String -Pattern '8e888|8e810|8e828|e810|e828|e888' -Context 3,3
```

Decisive output:

```text
> 	0008e810  <none>  0019  CoGetClassObject
> 	0008e828  <none>  0034  CoRegisterClassObject
> 	0008e888  <none>  0009  CoCreateInstance
```

Thus, inside `windows.immersiveshell.serviceprovider.dll`, the two GUID constants are passed into `CoCreateInstance`, `CoRegisterClassObject`, and `CoGetClassObject`. An xref scan over all six files produced direct target-address lines for serviceprovider, `explorer.exe`, and `shcore.dll`, but none for the GUID copies in `twinui.pcshell.dll`, `twinui.dll`, or `shell32.dll` under that exact search.

**REA Evidence IDs.** No native REA/Ghidra engine was opened for this step; only portable PE inspection was used. Decisive IDs:

```text
explorer.exe summary evidence_id: ev_4e5d8d415731690ebcb060ab7c68ba58c49beca01124f669b76343211143cfd4
explorer.exe parent evidence_id:  ev_d017ffd33e37249884aa868095fff10ae8fde7cb2f3edd7ceea3ce7bbf94799f
explorer.exe export-view evidence_id: ev_6ee21cac37e875d5c3854e92f45944c37ddcb2307fdba52f6ab62b759ac612be
twinui.pcshell.dll summary evidence_id: ev_97e83d5030bc8def2bff6d1a1948e77dc2669538e3a78736598b4e26d286e6e4
twinui.pcshell.dll parent evidence_id:  ev_3d2c9dc24b77f3db5dfd9e1ca94746788293512ceaea7058fd96bd9fc21e4743
twinui.pcshell.dll export-view evidence_id: ev_d2a4e09a4528f19588a125581c3ad6ee7811760cfb544bb700191829888ff4c0
serviceprovider summary evidence_id: ev_3242bc672fc6322a609ad92ac29506d2fc7303e121fd2ec377cf8ef6992ea59a
serviceprovider parent evidence_id:  ev_a86ee46f0fdea818e730a32ad5b04bf5dfb8e35fb35c0bd38208b28a624614a7
serviceprovider export-view evidence_id: ev_e6e65f1c94e53a93fdc034094837d6553ce3cac16ddef9df02b6fa8aa5d4db59
explorer.exe import inspection evidence_id: ev_2e59e6c48a16ef13e4d246160c4286b05bc0080f831bb468dad825433926f2fb
```

Decisive export-view output for `explorer.exe`: `"export_directory":null`, `"export_count":0`, `"items":[]`. Decisive export items for pcshell: `DllCanUnloadNow` ordinal 1 at `0x180087230`, `DllGetActivationFactory` ordinal 2 at `0x1801adaa0`, `DllGetClassObject` ordinal 3 at `0x1801adae0`. Decisive export items for serviceprovider: `DllCanUnloadNow` ordinal 1 at `0x180011b30`, `DllGetClassObject` ordinal 2 at `0x180013b80`.

**Step 2 verdict.** OBSERVED: HKCR/HKLM have name + AppID only, no registered server subkey; HKCU has no key; all six scanned binaries contain the GUID bytes; serviceprovider has matching product strings/PDB, `DllGetClassObject`, and GUID constants passed to COM activation/registration imports. INFERENCE: the strongest static local candidate for the Windows 10 implementer is `C:\Windows\System32\windows.immersiveshell.serviceprovider.dll`. It is not absent, but this host's registry does **not** declare an `InProcServer32` for the class. `explorer.exe` is not an in-process COM DLL server (`export_count=0`), and Windows 8.1 `explorer.exe` would not register a Windows 10 CLSID. UNKNOWN: no live activation was attempted; no full-machine registry sweep was made; the exact historical reason for the missing `InProcServer32` is unknown; the roles of the GUID copies in pcshell/twinui/shell32 remain unproven because direct xrefs were not observed in the exact scan used. This check does not justify a behavior change and does not claim Windows 8.1 shell success.

#### 12.21.6 Serviceprovider factory-table and pcshell error-path static follow-up (read-only, 2026-11-26)

Scope. This subsection completes the two items left open by 12.21.5: (a) whether the `{C2F03A33-21F5-47FA-B4BB-156362A2F239}` constants at serviceprovider `0x1800913c8` / `0x18009c150` are inserted into the `&DAT_1800ac0f0` factory table walked by `FUN_18000ada4`, and (b) whether the pcshell chain behind `FUN_18029b810` can produce `0x80070057`. Only `objdump` and REA/Ghidra static reads were used. No source, Makefile, `.def`, test, build, Sandbox run, host `explorer.exe` launch, HRESULT/object/argument/vtable/COM-identity mutation, behavior fix, commit or push occurred in this pass.

Baseline exact command and output:

```powershell
$ErrorActionPreference='Stop'; $rl=Get-Content 'docs\real-target-report.md'; $ll=Get-Content 'docs\superpowers\plans\ledger-wrp81.md'; "REPORT_LINES=$($rl.Count)"; "LEDGER_LINES=$($ll.Count)"; "SECTION_12_21_6_COUNT=$(($rl | Where-Object { $_ -like '#### 12.21.6*' }).Count)"; "LEDGER_196_COUNT=$(($ll | Where-Object { $_ -like '196:*' }).Count)"
```

```text
REPORT_LINES=11750
LEDGER_LINES=312
SECTION_12_21_6_COUNT=0
LEDGER_196_COUNT=0
```

Target identity. Exact command:

```powershell
$p='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_serviceprovider_factory_20261126.json'; $rp='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_serviceprovider_factory_reset_20261126.json'; foreach($f in @($p,$rp,'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll','C:\Windows\System32\twinui.pcshell.dll')){ $i=Get-FileHash -LiteralPath $f -Algorithm SHA256; 'SHA256={0} PATH={1}' -f $i.Hash,$i.Path }
```

Exact output:

```text
SHA256=60819B3E0CAB26DB1B6A54A71D2CD7E6CAC354E71D741C2E36047452A635F307 PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_serviceprovider_factory_20261126.json
SHA256=60819B3E0CAB26DB1B6A54A71D2CD7E6CAC354E71D741C2E36047452A635F307 PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_serviceprovider_factory_reset_20261126.json
SHA256=98FFCFE39F5A80FA50529BA342BCBDF553CED4E871B068B98362EDEA586388D3 PATH=C:\Windows\System32\windows.immersiveshell.serviceprovider.dll
SHA256=5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142 PATH=C:\Windows\System32\twinui.pcshell.dll
```

REA state was re-established after the earlier restart. Exact call `binary_session({})` before opening observed `{"open":false,"evidence_records":0,"cleanup_pending":false}` with `"persistence":"memory"`; exact call `open_binary({path:"C:\\Windows\\System32\\windows.immersiveshell.serviceprovider.dll",provider_id:"ghidra"})` observed `path=C:\Windows\System32\windows.immersiveshell.serviceprovider.dll`, `sha256=98ffcfe39f5a80fa50529ba342bcbdf553ced4e871b068b98362edea586388d3`; the following `binary_session({})` observed `"open":true`, `provider.id="ghidra"`, `version="12.2"`, `"evidence":0`. PDB reference remains `Windows.ImmersiveShell.ServiceProvider.pdb`, GUID `ba7c1802-137b-11c8-9dc6-b88649b3c037`, age `1`, load state unknown. No pcshell REA session was opened in this pass; pcshell facts below are `objdump` plus the already saved import JSON.

**Factory table: initialization and lookup.** Exact call:

```text
tools.rea.batch_decompile({addresses:["0x180013b20","0x18000ae84","0x1800250e8","0x180025194","0x18000ada4"],detail:"summary"})
```

Exact observed summary: `parent_evidence_id=ev_1908481c417be694227ed2be891cd4fe6175e0fd7291d040790ae7d06bfa6f22`, `batch total=5 succeeded=5 failed=0`, `pseudocode code_units=6501`, `largest index=3 code_units=2681`.

Decisive pseudocode lines (Ghidra output, not original source):

```text
FUN_180013b20: DAT_1800ac0f8 = 1; DAT_1800abfb0 = &DAT_1800ac0f0; DAT_1800ac0f0 = &PTR_FUN_180086f08; return 1;
FUN_180013ae0: InitOnceExecuteOnce((PINIT_ONCE)&DAT_1800ac160,FUN_180013b20,(PVOID)0x0,(LPVOID *)0x0); DAT_1800ac0f8 = 1; return &DAT_1800ac0f0;
FUN_18000ada4: puVar2 = (**(code **)(*param_1 + 0x20))(); puVar3 = (**(code **)(*param_1 + 0x28))(param_1); do { puVar2 = puVar2 + 1; if (puVar3 <= puVar2) return 0x80040111; puVar1 = *puVar2; } while (puVar1 == 0); lVar5 = *(longlong *)puVar1[1] - *param_3; if (lVar5 == 0) lVar5 = ((longlong *)puVar1[1])[1] - param_3[1]; ... uVar4 = FUN_18000ae84(param_1,(byte *)&local_res10,param_4,puVar1,param_5);
FUN_18000ae84: *plVar1 = 0; if (*(longlong *)param_4[3] != 0) { pRVar4 = (PSRWLOCK)(**(code **)(*param_1 + 0x38))(); AcquireSRWLockShared(pRVar4); ... uVar2 = (**(code **)*param_5)(param_5,param_3,plVar1); ... return (ulonglong)uVar2; } uVar3 = (*(code *)*param_4)(param_2,param_4,param_3,&param_5); ... *plVar1 = (longlong)plVar6; return 0;
FUN_1800250e8: iVar1 = CoRegisterClassObject((IID *)&DAT_1800913c8,local_res10[0],4,0x11,lpdwRegister);
FUN_180025194: hWnd = GetShellWindow(); DVar2 = GetWindowThreadProcessId(hWnd,local_res10); ... HVar3 = CoGetClassObject((IID *)&DAT_1800913c8,4,(LPVOID)0x0,(IID *)&DAT_180091348,&local_res18); ... return DVar6;
```

The earlier wrapper disassembly established `FUN_18000ada4` parameters as `param_1=&DAT_1800ac0f0`, `param_3=rclsid`, `param_4=riid`, `param_5=ppv`; `FUN_18000ae84` is the per-entry activator, using the entry's slot `+0x18` cached interface when present or otherwise calling the entry's function pointer at offset `0` with a byte flag value `1`.

Exact objdump command for the installed vtable:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -s -M intel --start-address=0x180086f08 --stop-address=0x180086f60 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll'
```

Decisive output:

```text
 180086f08 50b60380 01000000 b0400180 01000000  P........@......
 180086f18 40400180 01000000 a0400180 01000000  @@.......@......
 180086f28 60400180 01000000 90400180 01000000  `@.......@......
 180086f38 70400180 01000000 80400180 01000000  p@.......@......
 180086f48 c0120380 01000000 c0120380 01000000  ................
```

Exact REA calls `read_bytes({address:"0x1800a7350",length:0x20})` and `read_bytes({address:"0x1800c238",length:0x20})` observed Evidence `ev_146f8621f63913d964196e0f7e09dd09e6a023b3f7cd27275b1c3c3ff9b1e3b1` with `bytes_hex="000000000000000038c2088001000000f0c60880010000000000000000000000"` and Evidence `ev_88752f9434b812538ccfec91eec6f6be090d697503096cd888f1d141128cfedb` with `bytes_hex=""`, `returned_bytes=0`. Exact batch of vtable methods `0x180014060`, `0x180014090`, `0x180014080`, `0x1800140b0`, `0x1800140a0`, `0x18003b650`, `0x180014070` observed `parent_evidence_id=ev_be0e85a7beb24de3e39dfd58c476e7a4b48bd408917f687db2e2d8f09934c468`, `batch total=7 succeeded=7 failed=0`, with `FUN_180014060` returning `&DAT_1800a7350`, `FUN_180014090` returning `&DAT_1800a7368`, `FUN_180014080` returning `&DAT_1800ac168`, `FUN_1800140a0` returning `DAT_1800ac170`, `FUN_1800140b0` incrementing `DAT_1800ac170`. Thus the walked array has two pointer slots at `0x1800a7358` (`0x1800c238`) and `0x1800a7360` (`0x1800c6f0`), and an end sentinel at `0x1800a7368`.

**Are the target CLSID constants in that table?** Exact REA calls and decisive output:

```text
xrefs({address:"0x1800913c8"}) -> evidence_id=ev_d5724a226a3e82b710a13547e5cee60932bbda0546623e6f4a28465fe43fc03a
  ["0x18000883d","0x18000c01c","0x18001ab08","0x18002512e","0x180025212","0x18002be64","0x1800394a5","0x18004e6f0","0x180066fc9","0x18006712d","0x180067ab1"]
xrefs({address:"0x18009c150"}) -> evidence_id=ev_5ae460e6839cd373b1dfde1050fb53bd11efa1955bccdbe05cd3359146560651
  ["0x18004c5d8","0x1800625cc"]
xrefs({address:"0x1800ac0f0"}) -> evidence_id=ev_b58ff7a9d68261f7882aefb72968f4eb529ff497bca90aa365e5d25acd2b6a0e
  ["0x180011b54","0x180011b5b","0x180013b04","0x180013b20","0x180013b41","0x180014e29","0x180014e30"]
xrefs({address:"0x1800a7350"}) -> evidence_id=ev_ff9c9d1604f22ffd8d934749f7e13ecce4272b55dda774e0b941452bd74cedbc
  ["0x180014060"]
```

Exact call `tools.rea.batch_decompile({addresses:["0x1800086ec","0x18000bfec","0x18001aad0","0x18000465c","0x180039220","0x18004e6b8","0x180066f88","0x1800670ec","0x180067a70","0x18004c58c","0x18006252c"],detail:"summary"})` observed `parent_evidence_id=ev_2b0018294605955b49f63b65c036d1a7b9b822d194b09103cdbfea9ca16a5bb6`, `total=11 succeeded=11 failed=0`, `code_units=25586`. Scanning every returned pseudocode body for the two GUID addresses found only these COM calls:

```text
0x1800086ec CoCreateInstance(&DAT_1800913c8,0,4,&DAT_180091448,ppv)
0x18000bfec CoCreateInstance(&DAT_1800913c8,0,0x404,&DAT_180091468,...)
0x18001aad0 CoCreateInstance(&DAT_1800913c8,0,4,&DAT_180091468,...)
0x18000465c CoCreateInstance(&DAT_1800913c8,0,4,&DAT_180091468,...)
0x180039220 CoCreateInstance(&DAT_1800913c8,0,4,&DAT_180091468,ppv)
0x18004e6b8 CoCreateInstance(&DAT_1800913c8,0,4,&DAT_180091468,...)
0x180066f88 CoCreateInstance(&DAT_1800913c8,0,0x404,&DAT_180091468,...)
0x1800670ec CoCreateInstance(&DAT_1800913c8,0,0x404,&DAT_180091468,...)
0x180067a70 CoCreateInstance(&DAT_1800913c8,0,0x404,&DAT_180091468,...)
0x18004c58c CoCreateInstance(&DAT_18009c150,0,4,&DAT_180091468,...)
0x18006252c CoCreateInstance(&DAT_18009c150,0,4,&DAT_180091468,...)
```

Exact REA call `read_bytes({address:"0x180091468",length:0x20})` observed Evidence `ev_14125ca1f59dfe5763e811f66017179e64f0b648a7ca343a71d75fe26f2063d3`, `bytes_hex="c140516d3674ce11803400aa006009fad6e66f6268d51b49a3c672e24e7d288a"`, i.e. `IID_IServiceProvider {6D5140C1-7436-11CE-8034-00AA006009FA}`; `read_bytes({address:"0x180091348",length:0x20})` begins `0100000000000000c000000000000046`, i.e. `IID_IClassFactory {00000001-0000-0000-C000-000000000046}`. Exact REA calls `read_bytes({address:"0x1800913c8",length:0x20})` and `read_bytes({address:"0x18009c150",length:0x20})` observed Evidence `ev_d3b7a479ff93a0e257acacf5afdba386238808e6664cf6bfcff77b17cf2c834a` and `ev_47c0d2d68c1f5d0db9edabcb8c129767c15f969ce98501fd28af87fc1b36ea8a`, both beginning `333af0c2f521fa47b4bb156362a2f239`, then different trailing GUID bytes.

Bounded negative scans. Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll' | Select-String -Pattern 'c2f03a33|f521fa47|b4bb1563|62a2f239' -Context 1,1 | Out-String -Width 200
```

Exact output: empty (no lines). Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll' | Select-String -Pattern '1800c238|1800c6f0' -Context 2,2 | Out-String -Width 200
```

Exact output: empty (no lines). Exact command `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -h 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll'` observed `.data Size=00000800 VMA=00000001800ab000`, `.reloc Size=00002264 VMA=00000001800b7000`; `0x1800c238` and `0x1800c6f0` are beyond those file-backed ranges, consistent with the REA zero-byte reads and runtime initialization.

Factory-table verdict. OBSERVED: `DllGetClassObject` obtains `&DAT_1800ac0f0` through `FUN_180013ae0`, whose one-time initializer installs `PTR_FUN_180086f08`; `FUN_18000ada4` walks a two-slot array from `&DAT_1800a7350` to `&DAT_1800a7368`, compares 16 bytes at each entry's `+8` with the requested CLSID, returns `0x80040111` when exhausted, then `FUN_18000ae84` activates the entry for the requested IID. OBSERVED: `FUN_1800250e8` registers the target CLSID with `CoRegisterClassObject(...,4,0x11,...)` and `FUN_180025194` retrieves it with `CoGetClassObject(...,CLSCTX_LOCAL_SERVER,...,IID_IClassFactory,...)`; many functions call `CoCreateInstance` with this CLSID and `IID_IServiceProvider`. INFERENCE: the class is intended to be available as a locally registered COM server initialized by this DLL, not through an `InProcServer32` registry key, which is consistent with the 12.21.5 registry result. UNKNOWN: no static reference was observed that writes either target CLSID constant into the `&DAT_1800ac0f0` entry structs at `0x1800c238` / `0x1800c6f0`; those structs are uninitialized in the file and their runtime CLSID values were not observed. Therefore whether `DllGetClassObject` itself can serve `{C2F03A33-...}` remains unproven; the direct-factory fallback is still a hypothesis and no behavior change is justified.

**pcshell `0x80070057` conversion path.** Exact commands:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1801aa830 --stop-address=0x1801aa9c0 'C:\Windows\System32\twinui.pcshell.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1801abd30 --stop-address=0x1801abe20 'C:\Windows\System32\twinui.pcshell.dll'
```

Decisive output lines:

```text
1801aa847: rex.W call QWORD PTR [rip+0x39715a]        # 0x1805419a8
1801aa853: test   eax,eax
1801aa855: jne    0x1801aa88c
1801aa85f: mov    DWORD PTR [rsp+0x38],0x8007029c
1801aa887: mov    eax,0x29c
1801aa88c: ... ret
1801aa8b9: call   0x1801aa830
1801aa8c0: jle    0x1801aa8ca
1801aa8c2: movzx  eax,ax
1801aa8c5: or     eax,0x80070000
1801abd5d: call   0x1801aa830
1801abd66: test   ebx,ebx
1801abd68: jle    0x1801abd73
1801abd6a: movzx  ebx,bx
1801abd6d: or     ebx,0x80070000
```

Exact IAT resolution command:

```powershell
$j = Get-Content -Raw 'C:\Users\Ryzen\.local\share\opencode\tool-output\tool_219967178001CwKBHB7ZmA087H' | ConvertFrom-Json; $j.normalized_result.imports | ForEach-Object { $dll=$_; $dll.functions | ForEach-Object { if($_.iat_rva -ge 0x541980 -and $_.iat_rva -le 0x5419d0){ 'IAT=0x{0:X6} DLL={1} NAME={2} HINT={3}' -f $_.iat_rva,$dll.name,$_.name,$_.hint } } }
```

Decisive output line:

```text
IAT=0x5419A8 DLL=api-ms-win-core-errorhandling-l1-1-0.dll NAME=GetLastError HINT=5
```

pcshell verdict. OBSERVED: `FUN_1801aa830` begins with `GetLastError()`; when it returns zero the function selects `0x29c`, otherwise it returns the Win32 code unchanged; `FUN_1801abd30` (reached from the `FUN_18029b810` error path analyzed in 12.21) and the small wrapper at `0x1801aa8a4` both convert a positive low 16-bit value to `HRESULT` with `movzx`/`or 0x80070000`. INFERENCE: if `GetLastError()` is `ERROR_INVALID_PARAMETER` (`0x57`) at that point, the exact result is `0x80070057`. UNKNOWN: which prior Win32 call set `0x57` on the observed Sandbox run, and whether this branch produced the recorded `hr=0x80070057` in `sandbox\output\wrp81.log`; no runtime observation was made in this pass.

Retention and closure. Exact calls and outputs: `export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_serviceprovider_factory_20261126.json",overwrite:true})` -> `path=...wrp81_serviceprovider_factory_20261126.json`, `bytes=772871`, `records=74`, `unknowns=0`; `close_binary({})` -> `{"result":null}`; `reset_investigation({save_path:"...wrp81_serviceprovider_factory_reset_20261126.json",overwrite:true})` -> `cleared_evidence_records=74`, `cleared_unknown_revisions=0`, `cleared_unknown_heads=0`, `retained_target=false`, `saved_bundle.bytes=772871`, `saved_bundle.records=74`; final `binary_session({})` -> `{"open":false,"evidence_records":0,"cleanup_pending":false}`. No Windows 8.1 x64 `explorer.exe` was run or observed; no success claim is made.

#### 12.21.7 Two-clue static follow-up: pcshell ordinal-2564 call and serviceprovider registration path (read-only, 2026-11-26)

Scope. This subsection checks the two user-supplied clues by static inspection only: (1) the Win32/IAT call sequence inside `twinui.pcshell.dll!FUN_18029b810` immediately before the `HRESULT_FROM_WIN32(GetLastError())` chain, and (2) the `windows.immersiveshell.serviceprovider.dll` code that registers `{C2F03A33-21F5-47FA-B4BB-156362A2F239}` and the path that reaches it. Only `objdump` and REA static reads were used. No source, Makefile, `.def`, test, build output, build, Sandbox run, host `explorer.exe` launch, HRESULT/object/argument/vtable/COM-identity mutation, behavior fix, commit or push occurred in this pass.

Baseline exact command and output:

```powershell
$ErrorActionPreference='Stop'; $rl=Get-Content 'docs\real-target-report.md'; $ll=Get-Content 'docs\superpowers\plans\ledger-wrp81.md'; "REPORT_LINES=$($rl.Count)"; "LEDGER_LINES=$($ll.Count)"; "SECTION_12_21_7_COUNT=$(($rl | Where-Object { $_ -like '#### 12.21.7*' }).Count)"; "LEDGER_197_COUNT=$(($ll | Where-Object { $_ -like '197:*' }).Count)"; foreach($f in @('C:\Windows\System32\twinui.pcshell.dll','C:\Windows\System32\windows.immersiveshell.serviceprovider.dll','C:\Windows\System32\user32.dll')){ $i=Get-FileHash -LiteralPath $f -Algorithm SHA256; 'SHA256={0} PATH={1}' -f $i.Hash,$i.Path }
```

```text
REPORT_LINES=11913
LEDGER_LINES=314
SECTION_12_21_7_COUNT=0
LEDGER_197_COUNT=0
SHA256=5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142 PATH=C:\Windows\System32\twinui.pcshell.dll
SHA256=98FFCFE39F5A80FA50529BA342BCBDF553CED4E871B068B98362EDEA586388D3 PATH=C:\Windows\System32\windows.immersiveshell.serviceprovider.dll
SHA256=61CF60BBBB86A27D22079459190ACB61AAB4404A078BC3D0B57C42F8202ABB52 PATH=C:\Windows\System32\user32.dll
```

##### 12.21.7.1 pcshell: the call immediately before the error conversion

Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18029b810 --stop-address=0x18029b980 'C:\Windows\System32\twinui.pcshell.dll'
```

Decisive observed output:

```text
000000018029b810 <.text+0x29a810>:
   18029b810:	48 8b c4             	mov    rax,rsp
   18029b824:	48 8b 59 30          	mov    rbx,QWORD PTR [rcx+0x30]
   18029b828:	33 ff                	xor    edi,edi
   18029b82e:	41 8b f0             	mov    esi,r8d
   18029b831:	48 8b ea             	mov    rbp,rdx
   18029b839:	48 8b cb             	mov    rcx,rbx
   18029b83c:	e8 2f 21 f2 ff       	call   0x1801bd970
   18029b841:	48 8d 4b 30          	lea    rcx,[rbx+0x30]
   18029b845:	48 ff 15 fc 66 2a 00 	rex.W call QWORD PTR [rip+0x2a66fc]        # 0x180541f48
   18029b851:	48 8b 4b 28          	mov    rcx,QWORD PTR [rbx+0x28]
   18029b855:	ba 01 00 00 00       	mov    edx,0x1
   18029b85a:	48 ff 15 97 5d 2a 00 	rex.W call QWORD PTR [rip+0x2a5d97]        # 0x1805415f8
   18029b866:	8b d6                	mov    edx,esi
   18029b868:	48 8b cd             	mov    rcx,rbp
   18029b86b:	48 ff 15 1e 21 40 00 	rex.W call QWORD PTR [rip+0x40211e]        # 0x18069d990
   18029b877:	85 c0                	test   eax,eax
   18029b879:	75 18                	jne    0x18029b893
   18029b880:	4c 8d 05 f9 53 2c 00 	lea    r8,[rip+0x2c53f9]        # 0x180560c80
   18029b887:	ba 55 01 00 00       	mov    edx,0x155
   18029b88c:	e8 57 09 f1 ff       	call   0x1801ac1e8
   18029b891:	8b f8                	mov    edi,eax
   18029b893:	48 8d 4c 24 30       	lea    rcx,[rsp+0x30]
   18029b898:	e8 4f 7b de ff       	call   0x1800833ec
```

Exact REA call:

```text
tools.rea.inspect_pe_imports({path:"C:\\Windows\\System32\\twinui.pcshell.dll"})
```

Observed `evidence_id=ev_b797fddc88ee326523415433b16e5370417d571038904d62490a146de7552a5c`, `coverage.status=complete`, `imports=814`, `delay_imports=290`, with decisive rows:

```text
IAT=0x541F48 DLL=api-ms-win-core-synch-l1-1-0.dll NAME=AcquireSRWLockExclusive HINT=0
IAT=0x5415F8 DLL=USER32.dll NAME=null ORDINAL=2510
IAT=0x69D990 DLL=ext-ms-win-ntuser-window-l1-1-4.dll NAME=null ORDINAL=2564
```

Exact USER32 stub command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18002b390 --stop-address=0x18002b3c0 'C:\Windows\System32\user32.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x18002da70 --stop-address=0x18002daa0 'C:\Windows\System32\user32.dll'
```

Decisive observed output:

```text
000000018002b3a0 <.text+0x2b3a0>:
   18002b3a0:	48 89 4c 24 08       	mov    QWORD PTR [rsp+0x8],rcx
   18002b3a5:	48 83 ec 28          	sub    rsp,0x28
   18002b3a9:	48 8d 4c 24 30       	lea    rcx,[rsp+0x30]
   18002b3ae:	48 ff 15 23 8a 06 00 	rex.W call QWORD PTR [rip+0x68a23]        # 0x180093dd8
   18002b3ba:	48 83 c4 28          	add    rsp,0x28
   18002b3be:	c3                   	ret

000000018002da80 <.text+0x2da80>:
   18002da80:	48 63 d2             	movsxd rdx,edx
   18002da83:	41 b8 67 00 00 00    	mov    r8d,0x67
   18002da89:	48 ff 25 b8 66 06 00 	rex.W jmp QWORD PTR [rip+0x666b8]        # 0x180094148
```

Exact REA call:

```text
tools.rea.inspect_pe_imports({path:"C:\\Windows\\System32\\user32.dll"})
```

Observed `evidence_id=ev_a4743b48ccd24d00478d7a347ce8702ccae191cf896e5909c617da8b4d4a97f3`, `coverage.status=complete`, with decisive rows:

```text
IAT=0x93DD8 DLL=win32u.dll NAME=NtUserEnableIAMAccess HINT=861
IAT=0x94148 DLL=win32u.dll NAME=NtUserCallHwndParam HINT=774
```

The chain into the conversion was rechecked with these exact commands:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1801aa830 --stop-address=0x1801aa9c0 'C:\Windows\System32\twinui.pcshell.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1801ac1e8 --stop-address=0x1801ac230 'C:\Windows\System32\twinui.pcshell.dll'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1801abd30 --stop-address=0x1801abe20 'C:\Windows\System32\twinui.pcshell.dll'
```

Decisive observed lines:

```text
1801aa847: rex.W call QWORD PTR [rip+0x39715a]        # 0x1805419a8
1801aa853: test   eax,eax
1801aa855: jne    0x1801aa88c
1801aa85f: mov    DWORD PTR [rsp+0x38],0x8007029c
1801aa887: mov    eax,0x29c
1801aa8b9: call   0x1801aa830
1801aa8c2: movzx  eax,ax
1801aa8c5: or     eax,0x80070000
1801ac1f6: call   0x1801abd30
1801abd5d: call   0x1801aa830
1801abd66: test   ebx,ebx
1801abd6a: movzx  ebx,bx
1801abd6d: or     ebx,0x80070000
```

Section 12.21.6 already resolved IAT `0x1805419A8` as `api-ms-win-core-errorhandling-l1-1-0.dll!GetLastError`.

pcshell verdict. OBSERVED: `FUN_18029b810` calls `AcquireSRWLockExclusive` at IAT `0x180541F48`, then USER32 ordinal 2510 (stub at `0x18002b3a0`, `win32u.dll!NtUserEnableIAMAccess`), then delay-load ordinal 2564 at IAT `0x18069D990`. USER32 ordinal 2564 is a thunk at `0x18002da80` with fixed `r8d=0x67` that jumps to `win32u.dll!NtUserCallHwndParam`; `FUN_18029b810` supplies `rcx=rbp` and `edx=esi` (its third argument). OBSERVED: when that call returns `eax==0`, `FUN_18029b810` calls `FUN_1801ac1e8` -> `FUN_1801abd30` -> `FUN_1801aa830`, which reads `GetLastError()` and applies `HRESULT_FROM_WIN32`. INFERENCE: ordinal 2564 / `NtUserCallHwndParam` is the Win32-adjacent call immediately preceding this error conversion; if it left `GetLastError()==0x57`, the conversion is `0x80070057`. UNKNOWN: the high-level Win32 API name behind `NtUserCallHwndParam` opcode `esi`, whether that call actually set `0x57` on the logged run, and whether the Sandbox log took this branch. The thunk's fixed `0x67` is **not** Win32 error `87` (`0x57`) and must not be conflated with it.

##### 12.21.7.2 serviceprovider: static registration and controller initialization path

Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -d -M intel --start-address=0x1800250e8 --stop-address=0x180025260 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll'
```

Decisive observed output:

```text
00000001800250e8 <.text+0x240e8>:
   1800250e8:	48 89 5c 24 08       	mov    QWORD PTR [rsp+0x8],rbx
   1800250fb:	48 8d 4c 24 48       	lea    rcx,[rsp+0x48]
   180025100:	e8 27 1b fe ff       	call   0x180006c2c
   18002510a:	e8 f9 47 fe ff       	call   0x180009908
   18002511f:	33 d2                	xor    edx,edx
   180025124:	e8 d7 55 fe ff       	call   0x18000a700
   18002512e:	48 8d 0d 93 c2 06 00 	lea    rcx,[rip+0x6c293]        # 0x1800913c8
   180025135:	41 b9 11 00 00 00    	mov    r9d,0x11
   180025140:	45 8d 41 f3          	lea    r8d,[r9-0xd]
   180025144:	48 ff 15 dd 96 06 00 	rex.W call QWORD PTR [rip+0x696dd]        # 0x18008e828
   180025150:	8b d8                	mov    ebx,eax
   180025154:	79 1b                	jns    0x180025171
0000000180025194 <.text+0x24194>:
   1800251a6:	48 ff 15 2b 00 09 00 	rex.W call QWORD PTR [rip+0x9002b]        # 0x1800b51d8
   1800251ba:	48 ff 15 1f 00 09 00 	rex.W call QWORD PTR [rip+0x9001f]        # 0x1800b51e0
   1800251d0:	48 ff 15 b9 98 06 00 	rex.W call QWORD PTR [rip+0x698b9]        # 0x18008ea90
   180025206:	4c 8d 0d 3b c1 06 00 	lea    r9,[rip+0x6c13b]        # 0x180091348
   180025212:	48 8d 0d af c1 06 00 	lea    rcx,[rip+0x6c1af]        # 0x1800913c8
   180025219:	41 8d 50 04          	lea    edx,[r8+0x4]
   18002521d:	48 ff 15 ec 95 06 00 	rex.W call QWORD PTR [rip+0x695ec]        # 0x18008e810
```

Exact REA call:

```text
tools.rea.inspect_pe_imports({path:"C:\\Windows\\System32\\windows.immersiveshell.serviceprovider.dll"})
```

Observed `evidence_id=ev_78e2654cc0d50304dab62f0c41aff4221c813852864c192b78b75a3790d5f81b`, `coverage.status=complete`, with decisive rows:

```text
IAT=0x8E810 DLL=api-ms-win-core-com-l1-1-0.dll NAME=CoGetClassObject HINT=25
IAT=0x8E828 DLL=api-ms-win-core-com-l1-1-0.dll NAME=CoRegisterClassObject HINT=52
IAT=0x8EA90 DLL=api-ms-win-core-processthreads-l1-1-0.dll NAME=GetCurrentProcessId HINT=13
IAT=0xB51D8 DLL=ext-ms-win-ntuser-window-l1-1-0.dll NAME=GetShellWindow HINT=43
IAT=0xB51E0 DLL=ext-ms-win-ntuser-window-l1-1-0.dll NAME=GetWindowThreadProcessId HINT=55
```

Exact REA call:

```text
tools.rea.batch_decompile({addresses:["0x180025760","0x1800250e8","0x180025194","0x180013c90"],detail:"complete"})
```

Observed `evidence_id=ev_f1fd23c1dcd75a884e7116512b183df8037d03624f0bd7e0351393a43c70d84e`, `batch total=4 succeeded=4 failed=0`, `code_units=4362`. Decisive pseudocode (Ghidra output, not original source):

```text
FUN_180025760: iVar1 = FUN_1800250e8((undefined8 *)(param_1 + 0x10)); **(int **)(param_1 + 0x18) = iVar1;
FUN_1800250e8: local_res10[0] = (LPUNKNOWN)0x0; FUN_180006c2c((longlong *)local_res10); iVar1 = FUN_180009908(local_res10);
FUN_1800250e8: lpdwRegister = (DWORD *)*param_1; FUN_18000a700(lpdwRegister,0);
FUN_1800250e8: iVar1 = CoRegisterClassObject((IID *)&DAT_1800913c8,local_res10[0],4,0x11,lpdwRegister);
FUN_180025194: hWnd = GetShellWindow(); DVar2 = GetWindowThreadProcessId(hWnd,local_res10);
FUN_180025194: HVar3 = CoGetClassObject((IID *)&DAT_1800913c8,4,(LPVOID)0x0,(IID *)&DAT_180091348,&local_res18);
FUN_180025194: if (HVar3 < 0) { ... CreateThread(0,0,FUN_180024f00,lpParameter,0,0); ... WaitForMultipleObjects(2,&local_18,0,0xffffffff); ... }
FUN_180013c90: DVar1 = FUN_180025194((longlong *)ppppplVar2); if ((int)DVar1 < 0) { (*(code *)(*param_1)[4])(); }
```

The wrapper `FUN_180025760` is not called by a direct code `call`; it is a virtual-table slot. Exact calls and decisive output:

```text
xrefs({address:"0x180025760"}) -> evidence_id=ev_7019c39184d28155aae1a4246a34bb46494b0e76598d7eb965dbe928f3f01e02
  ["0x180088fb8","0x18008f8b9","0x1800af85c"]
read_bytes({address:"0x180088fa0",length:0x40}) -> evidence_id=ev_57f6993483d83fb53192636bd85569b7141998c1f989d173cb3f885e2f8007c7
  bytes_hex="b019038001000000d0ec028001000000606c0080010000006057028001000000b054028001000000a0b5008001000000803a018001000000d036018001000000"
xrefs({address:"0x180088fa0"}) -> evidence_id=ev_1e50776a065c4c313b033053360fdfab09acfeafa4f21c17de15cb895b8de6ea
  ["0x180025003","0x18002500a","0x180025040"]
```

Decoding the `read_bytes` slots in little-endian gives vtable `PTR_FUN_180088fa0` with slots `0x1800319b0`, `0x18002ecd0`, `0x180006c60`, `0x180025760` (`+0x18`), `0x1800254b0`, `0x1800b5a0`, `0x180013a80`, `0x1800136d0`.

Exact REA call and decisive pseudocode for the task creation and controller-init path:

```text
tools.rea.batch_decompile({addresses:["0x180025000","0x180024f00","0x180009908"],detail:"complete"})
```

Observed `evidence_id=ev_c3aca8a7806e70f66602e575534a08850958a0ac157f729e543c1cb11043bc5b`, `batch total=3 succeeded=3 failed=0`. `0x180025000` resolved to `FUN_180024f88`:

```text
FUN_180024f88: plVar3 = (longlong *)FUN_180015a0c(0x20); FUN_180004310(plVar3);
FUN_180024f88: plVar3[2] = *param_3; *plVar3 = (longlong)&PTR_FUN_180088fa0; plVar3[3] = (longlong)local_res8;
FUN_180024f88: iVar2 = SHTaskPoolQueueTask(uVar4,0x20,param_2,0,plVar5,0);
FUN_180024f88: (**(code **)(*plVar5 + 0x10))(plVar5);
FUN_180024f00: uVar1 = FUN_1800253a8(local_res10,param_2,param_3,param_4); *(undefined4 *)(local_res8 + 6) = uVar1;
FUN_180009908: plVar3 = (longlong *)FUN_180015a0c(0x38); *plVar3 = (longlong)&PTR_FUN_180089030;
```

Exact REA calls for the remaining chain:

```text
xrefs({address:"0x180024f88"}) -> evidence_id=ev_a14dcc19769f09193b6f9372afc11ad8feb6159647a4f430e513bb9edd0d9bad
  ["0x180024f7b","0x1800af7cc"]
tools.rea.batch_decompile({addresses:["0x1800253a8","0x1800250a8","0x180025094"],detail:"complete"})
  -> evidence_id=ev_b39a2f3bb762ff661d1f10d37cd9024f500f2b1bc4333c1a5ba40a6cecaaa7f5
tools.rea.batch_decompile({addresses:["0x1800086ec","0x180024f40"],detail:"complete"})
  -> evidence_id=ev_2d532ecdcb02f80ebf606150be4aa8359581a6c3702896904db4fc546154b991
tools.rea.batch_decompile({addresses:["0x180024f5c","0x180025788","0x1800250cc"],detail:"complete"})
  -> evidence_id=ev_125432786618fa4808b518b8f5fd78127ea6edc4fc8f0fdfe0cf7cedd34807f9
```

Decisive pseudocode:

```text
FUN_180024f5c: FUN_180024f88((int)param_1, GetCurrentThreadId(), param_1);
FUN_1800253a8: GetModuleHandleExW(4,L"",phModule); RoInitialize(cVar2 == '\0'); iVar5 = FUN_1800086ec(*(longlong ***)*param_1,puVar7,phModule,param_4);
FUN_1800086ec: uVar4 = FUN_180025788((uint *)&DAT_1800ac4f0,param_2,param_3,param_4);
FUN_1800086ec: iVar2 = FUN_180024f5c((longlong *)&local_48);
FUN_1800086ec: iVar2 = CoCreateInstance((IID *)&DAT_1800913c8,(LPUNKNOWN)0x0,4,(IID *)&DAT_180091448,ppv);
FUN_1800086ec: iVar2 = (*pcVar1)(plVar5,&DAT_180091468,pplVar7);
FUN_1800250cc: FreeLibraryAndExitThread((HMODULE)*param_1,0);
```

Section 12.21.6 observed `0x1800913c8` and `0x18009c150` both begin `333af0c2f521fa47b4bb156362a2f239`, and `0x180091468` is `IID_IServiceProvider {6D5140C1-7436-11CE-8034-00AA006009FA}`. Export identity was rechecked with exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'C:\Windows\System32\windows.immersiveshell.serviceprovider.dll' | Select-String -Pattern 'DllGetClassObject|DllCanUnloadNow|Export Address Table' -Context 2,8 | Out-String -Width 220
```

Decisive observed output:

```text
  Export Address Table 		00000002
  	[   0] +base[   1] 00011b30 Export RVA
  	[   1] +base[   2] 00013b80 Export RVA
  [Ordinal/Name Pointer] Table -- Ordinal Base 1
  	[   0] +base[   1]  0000 DllCanUnloadNow
  	[   1] +base[   2]  0001 DllGetClassObject
```

Thus `FUN_180013c90` is internal, not an export; the export `DllGetClassObject` remains at RVA `0x13b80`.

serviceprovider verdict. OBSERVED: `FUN_1800250e8` creates a local class object and calls `CoRegisterClassObject(&CLSID_ImmersiveShell, factory, 4 /* CLSCTX_LOCAL_SERVER */, 0x11 /* REGCLS_MULTIPLEUSE */, &cookie)`, then `FUN_180025760` stores the returned status into the task object at `+0x18`. OBSERVED: `FUN_180025194` guards on the shell-window process, calls `CoGetClassObject(&CLSID_ImmersiveShell, 4, 0, &IID_IClassFactory, ...)`, and on failure creates thread `FUN_180024f00` and waits on its handles. OBSERVED: controller init `FUN_1800086ec` reaches `FUN_180024f5c` -> `FUN_180024f88`, which installs vtable `PTR_FUN_180088fa0` (whose `+0x18` slot is `FUN_180025760`) on a queued task object. INFERENCE: the static controller path queues a task whose virtual `Run` slot calls `FUN_180025760`, so registration is performed by controller initialization rather than by `DllGetClassObject` alone; this is consistent with the 12.21.5 registry result showing no `InProcServer32`. UNKNOWN: no runtime trace proved that Windows 10 actually executed this path on this host, that Windows 8.1 `explorer.exe` never triggered it, or that the 13 `0x80040154` failures are caused specifically by absence of this controller-init path. No behavior fix is justified by this static evidence.

Retention and closure. Exact calls and outputs: `tools.rea.export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_clues_static_20261126.json",overwrite:true})` -> `path=...wrp81_clues_static_20261126.json`, `bytes=677092`, `records=45`, `unknowns=0`; `close_binary({})` -> `{"result":null}`; `reset_investigation({save_path:"...wrp81_clues_static_reset_20261126.json",overwrite:true})` -> `cleared_evidence_records=45`, `cleared_unknown_revisions=0`, `cleared_unknown_heads=0`, `retained_target=false`, `saved_bundle.bytes=677092`, `saved_bundle.records=45`; final `binary_session({})` -> `open=false`, `evidence_records=0`, `cleanup_pending=false`. No Windows 8.1 x64 `explorer.exe` was run or observed; no success claim is made.

#### 12.21.8 User-authorized log-first USER32 ordinal-2564 shim: runtime confirmation of `GetLastError()==87` (2026-11-26)

Authorization/design. The user selected **Log-first then fix** and **WindowManagementEvents only** for any future success override. Approved spec `docs\superpowers\specs\2026-11-26-user32-ordinal2564-shim-design.md`; implementation plan `docs\superpowers\plans\2026-11-26-user32-ordinal2564-log-shim.md`. This section implements only the log-and-forward phase. It does **not** clear last error, force a return of `1`, mutate HRESULTs, arguments, objects, vtables, or COM identity, and it does not claim Windows 8.1 shell success.

Pre-change baseline. Exact command `make --version` failed with `make : The term 'make' is not recognized as the name of a cmdlet, function, script file, or operable program.`. Exact successful command and output:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' --version
```

```text
GNU Make 4.4.1
Built for x86_64-w64-mingw32
Copyright (C) 1988-2023 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
```

Exact baseline hash command:

```powershell
Get-Item 'wrp81.dll','wrp81.def','src\dllmain.cpp','src\diagnostic_classes.h','Makefile' | ForEach-Object { $h = Get-FileHash -Algorithm SHA256 $_.FullName; '{0} {1}' -f $h.Hash, $_.Name }
```

Exact observed output:

```text
9C0F16480852DA2A7484B6A831F99A379F8902C1298B23C373E5336BB60DE312 wrp81.dll
7D749C253F3DF6A2F195C8EFC103980DF650CB9782B559BE43EFEB2C88E23183 wrp81.def
C01F5FE09FA0B117921A57330128376A89852127F58C8A67DF901F2EBE08EEE8 dllmain.cpp
A24E211EF239B3292DCE3E00CCA1B161075AA2C1FDF32214886C63A4BC9FA012 diagnostic_classes.h
D99B9A11F8E19DC48D178ACD728590C29C3BA837A3E43809614FE31059985168 Makefile
```

TDD RED. Added `tools\test_user32_ordinal2564_shim.cpp` and a Makefile target/`tests`/`clean` entry only; no production source, `.def`, or DLL changed yet. Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests
& .\tools\test_user32_ordinal2564_shim.exe
```

Exact observed build output:

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_user32_ordinal2564_shim.exe tools/test_user32_ordinal2564_shim.cpp
```

Exact observed RED output:

```text
MISSING_EXPORT=Wrp81PatchDelayImportOrdinalSlot
FAIL: missing ordinal delay-import patch export
USER32_ORDINAL2564_SHIM_TEST_EXIT=1
```

GREEN implementation was minimal: a shared bounded delay-import walker in `src\dllmain.cpp`; `Wrp81PatchDelayImportOrdinalSlot`; the `Wrp81Ordinal2564Snapshot` struct; exact formatter; always-false `Wrp81ShouldOverrideOrdinal2564`; real-target setter; log-and-forward hook; state-guarded installer from the existing `twinui.pcshell.dll` loader-notification branch; seven new local exports in `wrp81.def`. No pre-existing forwarder changed. The first GREEN attempt failed for a test-fixture reason, not a production reason: the synthetic DLL-name string at RVA `0x1100` overlapped the IAT at `0x1110`, so the observed name was truncated. Exact failed output:

```text
ORDINAL_PATCH=0 PREVIOUS=0000000000000000 SLOT=0000000140001000 NAMED_UNCHANGED=1
FAIL: ordinal slot was not patched in isolation
USER32_ORDINAL2564_SHIM_TEST_EXIT=1
```

Temporary instrumentation then observed `DBG desc name=ext-ms-win-ntuse iat=4368 int=4400 want=ext-ms-win-ntuser-window-l1-1-4.dll cmp=-114`. The fixture IAT/INT/by-name RVAs were moved to `0x1200`/`0x1220`/`0x1250`, and all temporary `DBG` prints were removed; final `DBG_SOURCE_COUNT=0`. TDD GREEN exact command:

```powershell
& .\tools\test_user32_ordinal2564_shim.exe
```

Exact observed output:

```text
ORDINAL_PATCH=1 PREVIOUS=0000000140001000 SLOT=0000000140003000 NAMED_UNCHANGED=1
WRONG_ORDINAL_PATCH=0 SLOT_UNCHANGED=1
OVERRIDE_CASES_ALL_FALSE=1
HOOK_RET=0x0000000000000000 HOOK_ERROR=87 FAKE_CALLS=1 FAKE_OPCODE=0x00000067
USER32_ORDINAL2564_SHIM_TEST_EXIT=0
```

Regression suite. Exact command built `all tests` and ran all 15 tool executables with documented arguments; exact observed output:

```text
make: Nothing to be done for 'all'.
make: Nothing to be done for 'tests'.
MAKE_ALL_TESTS_EXIT=0
TOOL=test_settingsync_policy.exe EXIT=0
TOOL=test_delay_import_patch.exe EXIT=0
TOOL=test_desktop_creation_check.exe EXIT=0
TOOL=test_taskbar_com_proxy.exe EXIT=0
TOOL=test_apvisual_stub.exe EXIT=0
TOOL=test_dcomp_create_device.exe EXIT=0
TOOL=test_diagnostic_classes.exe EXIT=0
TOOL=test_raise_fail_fast_hook.exe EXIT=0
TOOL=test_pcshell_site_probe.exe EXIT=0
TOOL=test_serviceprovider_vtable28_probe.exe EXIT=0
TOOL=test_twinui_vtable38_probe.exe EXIT=0
TOOL=test_pcshell_cocreate_diagnostic.exe EXIT=0
TOOL=test_pcshell_global_diagnostic.exe EXIT=0
TOOL=test_createwindowinband_shim.exe EXIT=0
TOOL=test_user32_ordinal2564_shim.exe EXIT=0
NONZERO_TOOLS=0
```

Payload build. Exact commands and observed outputs:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools
.\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload
```

```text
make: Nothing to be done for 'tools'.
PATCH: TLS_PATCH=OK tls_rva=0x23560 callbacks_rva=0x31000 callbacks_va=0x37A8A1000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c if not exist sandbox\payload mkdir sandbox\payload
cmd /c del /Q sandbox\payload\*.* 2>NUL
cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
        1 file(s) copied.
cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
```

Exact payload hash output immediately before the Sandbox run:

```text
HASH=wrp81.dll B67DBBDE750FC1E54CB13FDCDC6DEE30E90A526186B1D4BAB50C553713336601
HASH=sandbox\payload\wrp81.dll B67DBBDE750FC1E54CB13FDCDC6DEE30E90A526186B1D4BAB50C553713336601
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
```

New exports were verified with exact command `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p 'wrp81.dll' | Select-String -Pattern 'Wrp81PatchDelayImportOrdinalSlot|Wrp81FormatOrdinal2564Diagnostic|Wrp81ShouldOverrideOrdinal2564|Wrp81Ordinal2564LogHook|Wrp81SetRealOrdinal2564|Wrp81InstallOrdinal2564LogHook|Wrp81GetOrdinal2564HookState' | ForEach-Object { $_.Line }`; exact observed output:

```text
	[  27] +base[  28]  001b Wrp81FormatOrdinal2564Diagnostic
	[  34] +base[  35]  0022 Wrp81GetOrdinal2564HookState
	[  37] +base[  38]  0025 Wrp81InstallOrdinal2564LogHook
	[  44] +base[  45]  002c Wrp81Ordinal2564LogHook
	[  45] +base[  46]  002d Wrp81PatchDelayImportOrdinalSlot
	[  54] +base[  55]  0036 Wrp81SetRealOrdinal2564
	[  55] +base[  56]  0037 Wrp81ShouldOverrideOrdinal2564
```

Disposable Windows Sandbox run. Prior `sandbox_summary.txt`, `wrp81.log`, and `desktop_capture.bmp` were archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_ordinal2564_20261126` and deleted. Exact launch command started only `C:\Windows\System32\WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb`; exact observed launch output:

```text
SANDBOX_LAUNCH_PID=19320
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
```

Exact summary verification command and output:

```powershell
$s='sandbox\output\sandbox_summary.txt'
$lines=Get-Content -LiteralPath $s
'SUMMARY_LINES=' + $lines.Count
$lines | Where-Object { $_ -match '^(WRP81_SANDBOX_RUN_BEGIN|RUN_AT=|USER=|COMPUTER=|SANDBOX_EXPLORER_BEFORE=|SANDBOX_EXPLORER_AFTER=|LAUNCH_PID=|TARGET_COMMANDLINE=|TARGET_PARENT_PID=|OTHER_EXPLORER_PIDS=|TARGET_EXITED=|LOG_COPY_BYTES=|RUN_COMPLETE=|SHUTDOWN_EXIT=|GUARD_FAIL_NOT_SANDBOX=)' }
'GUARD_FAIL_NOT_SANDBOX_COUNT=' + @($lines | Where-Object { $_ -match 'GUARD_FAIL_NOT_SANDBOX=1' }).Count
'RUN_COMPLETE_COUNT=' + @($lines | Where-Object { $_ -match '^RUN_COMPLETE=1' }).Count
```

```text
SUMMARY_LINES=138
WRP81_SANDBOX_RUN_BEGIN
RUN_AT=2026-11-26T22:02:52.4079219+00:00
USER=WDAGUtilityAccount
COMPUTER=5CDFABB9-FBF8-4
SANDBOX_EXPLORER_BEFORE=3812
SANDBOX_EXPLORER_AFTER=
LAUNCH_PID=4964
TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe" 
TARGET_PARENT_PID=4240
OTHER_EXPLORER_PIDS=
TARGET_EXITED=1 EXIT_CODE=0x000005BB
LOG_COPY_BYTES=123793
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
GUARD_FAIL_NOT_SANDBOX_COUNT=0
RUN_COMPLETE_COUNT=1
```

Exact boundary-log verification command:

```powershell
$p='sandbox\output\wrp81.log'
$lines=Get-Content -LiteralPath $p
'LOG_LINES=' + $lines.Count
$ord=@($lines | Where-Object { $_ -match 'ord2564' })
'ORD2564_COUNT=' + $ord.Count
$ord | ForEach-Object { $_ }
'INSTALL_COUNT=' + @($lines | Where-Object { $_ -match 'ord2564 hook installed' }).Count
'FAILFAST_COUNT=' + @($lines | Where-Object { $_ -match 'raise-fail-fast code=0x80270233' }).Count
```

Exact observed output:

```text
LOG_LINES=372
ORD2564_COUNT=2
[pid=4964 tid=5036] wrp81: ord2564 hook installed target=ext-ms-win-ntuser-window-l1-1-4.dll#2564 old=00007ffadcc33296
[pid=4964 tid=5092] wrp81: ord2564 hwnd=0x0000000000020118 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
INSTALL_COUNT=1
FAILFAST_COUNT=1
```

Exact adjacent-log verification command selected lines 354–362 from the fresh log; exact observed output:

```text
354: [pid=4964 tid=5092] wrp81: sp-probe component_this=0x0000000003148000 vtable=0x00007FFADD0C44B0 target_fn=twinui.pcshell.dll+0x326EC0 target=0x00007FFADCEC6EC0 -> hr=0x00000000
355: [pid=4964 tid=5092] wrp81: sp-probe component_this=0x00000000029679C8 vtable=0x00007FFADC4408D8 target_fn=twinui.dll+0xA0630 target=0x00007FFADC090630 -> hr=0x00000000
356: [pid=4964 tid=5092] wrp81: ord2564 hwnd=0x0000000000020118 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
357: [pid=4964 tid=5092] wrp81: twinui38-probe dat=0x0000000005BCAC20 rcx=0x0000000005BCAC20 vtable=0x00007FFADD0A0060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADCD6C9F0 rdx_hwnd=0x0000000000020118 r8=0x0000000000000001 r9=0x000000000726ED80 -> hr=0x80070057
358: [pid=4964 tid=5092] wrp81: ntuser-destroy hwnd=0000000000020118 class=WindowManagementEvents caller=0x7FFADC110F3D
359: [pid=4964 tid=5092] wrp81: ntuser-destroy-stack count=9: wrp81.dll+0xEB1F twinui.dll+0x120F3D wrp81.dll+0x26C4 windows.immersiveshell.serviceprovider.dll+0x96A0 windows.immersiveshell.serviceprovider.dll+0x8901 windows.immersiveshell.serviceprovider.dll+0x25444 windows.immersiveshell.serviceprovider.dll+0x24F30 KERNEL32.DLL+0x17124 ntdll.dll+0x4CC91
360: [pid=4964 tid=5092] wrp81: sp-probe component_this=0x0000000002967AE8 vtable=0x00007FFADC43F228 target_fn=twinui.dll+0x873D0 target=0x00007FFADC0773D0 -> hr=0x80070057
361: [pid=4964 tid=5092] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=000000000726f4f0
362: [pid=4964 tid=5092] wrp81: raise-fail-fast-context context=0000000000000000 flags=0x00000001
```

Verdict. OBSERVED: the delay-import hook installed on `ext-ms-win-ntuser-window-l1-1-4.dll` ordinal `2564` at IAT RVA `0x69D990`, the target was resolved from the API-set contract module, and the one forwarded call had `class=WindowManagementEvents`, `opcode=0x00000001`, `ret32=0x00000000`, and `err=87`. OBSERVED: the immediately following `twinui38-probe` line has `hr=0x80070057` and is followed by `raise-fail-fast code=0x80270233 ... hresult=0x80070057`; the wrapped target still exited `0x000005BB`. This confirms, at the exact boundary, the earlier inference that ordinal 2564 returned zero and left `GetLastError()==0x57` on a `WindowManagementEvents` window. INFERENCE: that last-error value is what `FUN_18029B810` converted to `0x80070057`; the adjacent ordered log lines are consistent with the static `FUN_1801AC1E8` -> `FUN_1801ABD30` -> `FUN_1801AA830` `HRESULT_FROM_WIN32` chain, but no separate instrumented read of that conversion was added. UNKNOWN: the high-level meaning of opcode `1`; why this particular `WindowManagementEvents` call is denied; whether an override would permit full shell startup. The `0x67` in the USER32 stub is the syscall dispatch constant, not Win32 error `0x57` and not the observed opcode. No corrective behavior was enabled; explicit approval is required before implementing the narrow `SetLastError(0)`/`return 1` override. No host `explorer.exe` was launched; no Windows 8.1 x64 `explorer.exe` was run or observed; no Windows 8.1 shell success is claimed.

Final artifact hashes after the Sandbox run:

```text
HASH=wrp81.dll B67DBBDE750FC1E54CB13FDCDC6DEE30E90A526186B1D4BAB50C553713336601
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\wrp81.dll B67DBBDE750FC1E54CB13FDCDC6DEE30E90A526186B1D4BAB50C553713336601
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log D42A89E6931FF6BEA86DA809ABA32005A1CB530E826BB736242DF6AEADDA5D24
HASH=sandbox\output\sandbox_summary.txt 028013F0F455604D3F53D7FCE0780A4F12C2227EAA4850BF73A08116D14B19D4
HASH=tools\test_user32_ordinal2564_shim.exe C62EDA6220584066DD979679F1EBE69F7E6F19A97DD2527AEBD0A387061A932D
```

Fresh verification after the substantive documentation appends and before this verification section was appended. Exact command:

```powershell
$m = 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m tests
'MAKE_TESTS_EXIT=' + $LASTEXITCODE
& .\tools\test_user32_ordinal2564_shim.exe
'TEST_EXIT=' + $LASTEXITCODE
$f = 'docs\real-target-report.md'
$l = 'docs\superpowers\plans\ledger-wrp81.md'
$report = Get-Content -LiteralPath $f
$ledger = Get-Content -LiteralPath $l
'REPORT_LINES=' + $report.Count
'LEDGER_LINES=' + $ledger.Count
'SECTION_12_21_8_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.21\.8' }).Count
'SECTION_12_21_7_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.21\.7' }).Count
'LEDGER_198_COUNT=' + @($ledger | Where-Object { $_ -match '^198:' }).Count
'LEDGER_197_COUNT=' + @($ledger | Where-Object { $_ -match '^197:' }).Count
'DBG_SOURCE_COUNT=' + @(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern 'DBG image=|DBG desc name=|DBG entry=').Count
foreach($p in @($f,$l)){ $raw=[IO.File]::ReadAllBytes($p); $strict=New-Object System.Text.UTF8Encoding($false,$true); try { [void]$strict.GetString($raw); 'UTF8_STRICT_OK=' + $p } catch { 'UTF8_STRICT_FAIL=' + $p + ' ' + $_.Exception.Message } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','explorer_wrp.exe','sandbox\payload\wrp81.dll','sandbox\payload\explorer.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt','tools\test_user32_ordinal2564_shim.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
make: Nothing to be done for 'tests'.
MAKE_TESTS_EXIT=0
ORDINAL_PATCH=1 PREVIOUS=0000000140001000 SLOT=0000000140003000 NAMED_UNCHANGED=1
WRONG_ORDINAL_PATCH=0 SLOT_UNCHANGED=1
OVERRIDE_CASES_ALL_FALSE=1
HOOK_RET=0x0000000000000000 HOOK_ERROR=87 FAKE_CALLS=1 FAKE_OPCODE=0x00000067
USER32_ORDINAL2564_SHIM_TEST_EXIT=0
TEST_EXIT=0
REPORT_LINES=12450
LEDGER_LINES=317
SECTION_12_21_8_COUNT=1
SECTION_12_21_7_COUNT=1
LEDGER_198_COUNT=1
LEDGER_197_COUNT=1
DBG_SOURCE_COUNT=0
UTF8_STRICT_OK=docs\real-target-report.md
UTF8_STRICT_OK=docs\superpowers\plans\ledger-wrp81.md
HASH=wrp81.dll B67DBBDE750FC1E54CB13FDCDC6DEE30E90A526186B1D4BAB50C553713336601
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\wrp81.dll B67DBBDE750FC1E54CB13FDCDC6DEE30E90A526186B1D4BAB50C553713336601
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log D42A89E6931FF6BEA86DA809ABA32005A1CB530E826BB736242DF6AEADDA5D24
HASH=sandbox\output\sandbox_summary.txt 028013F0F455604D3F53D7FCE0780A4F12C2227EAA4850BF73A08116D14B19D4
HASH=tools\test_user32_ordinal2564_shim.exe C62EDA6220584066DD979679F1EBE69F7E6F19A97DD2527AEBD0A387061A932D
```

This confirms the new subsection and ledger entry each exist exactly once, earlier counts remain `1`, no temporary instrumentation remains, both documents decode as strict UTF-8, and all artifact hashes are unchanged. No `explorer_wrp.exe` was launched on the host.

Final stable verification. This command intentionally omits total line counts so its output remains identical after this paragraph is appended. Exact command:

```powershell
$m = 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m tests
'MAKE_TESTS_EXIT=' + $LASTEXITCODE
& .\tools\test_user32_ordinal2564_shim.exe
'TEST_EXIT=' + $LASTEXITCODE
$f = 'docs\real-target-report.md'
$l = 'docs\superpowers\plans\ledger-wrp81.md'
$report = Get-Content -LiteralPath $f
$ledger = Get-Content -LiteralPath $l
'SECTION_12_21_8_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.21\.8' }).Count
'SECTION_12_21_7_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.21\.7' }).Count
'LEDGER_198_COUNT=' + @($ledger | Where-Object { $_ -match '^198:' }).Count
'LEDGER_197_COUNT=' + @($ledger | Where-Object { $_ -match '^197:' }).Count
'DBG_SOURCE_COUNT=' + @(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern 'DBG image=|DBG desc name=|DBG entry=').Count
foreach($p in @($f,$l)){ $raw=[IO.File]::ReadAllBytes($p); $strict=New-Object System.Text.UTF8Encoding($false,$true); try { [void]$strict.GetString($raw); 'UTF8_STRICT_OK=' + $p } catch { 'UTF8_STRICT_FAIL=' + $p + ' ' + $_.Exception.Message } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','explorer_wrp.exe','sandbox\payload\wrp81.dll','sandbox\payload\explorer.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt','tools\test_user32_ordinal2564_shim.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
make: Nothing to be done for 'tests'.
MAKE_TESTS_EXIT=0
ORDINAL_PATCH=1 PREVIOUS=0000000140001000 SLOT=0000000140003000 NAMED_UNCHANGED=1
WRONG_ORDINAL_PATCH=0 SLOT_UNCHANGED=1
OVERRIDE_CASES_ALL_FALSE=1
HOOK_RET=0x0000000000000000 HOOK_ERROR=87 FAKE_CALLS=1 FAKE_OPCODE=0x00000067
USER32_ORDINAL2564_SHIM_TEST_EXIT=0
TEST_EXIT=0
SECTION_12_21_8_COUNT=1
SECTION_12_21_7_COUNT=1
LEDGER_198_COUNT=1
LEDGER_197_COUNT=1
DBG_SOURCE_COUNT=0
UTF8_STRICT_OK=docs\real-target-report.md
UTF8_STRICT_OK=docs\superpowers\plans\ledger-wrp81.md
HASH=wrp81.dll B67DBBDE750FC1E54CB13FDCDC6DEE30E90A526186B1D4BAB50C553713336601
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\wrp81.dll B67DBBDE750FC1E54CB13FDCDC6DEE30E90A526186B1D4BAB50C553713336601
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log D42A89E6931FF6BEA86DA809ABA32005A1CB530E826BB736242DF6AEADDA5D24
HASH=sandbox\output\sandbox_summary.txt 028013F0F455604D3F53D7FCE0780A4F12C2227EAA4850BF73A08116D14B19D4
HASH=tools\test_user32_ordinal2564_shim.exe C62EDA6220584066DD979679F1EBE69F7E6F19A97DD2527AEBD0A387061A932D
```

Final independent review. A read-only `general` subagent (`ses_de61b6e34ffetNZrf1SWzEsk2u`) reviewed the spec, plan, implementation, test, and documentation without modifying files, building, launching executables, or running Sandbox. Exact review result: Critical=0, Important=0, Minor=4. It verified as correct the ABI/FARPROC conversion, full 64-bit return preservation, immediate last-error capture and restore, exact formatter fields, state guard and notification branch, named-import regression, absence of corrective behavior, and OBSERVED/INFERENCE/UNKNOWN documentation separation. The four minors are deferred, not fixed, because none changes observed behavior:

1. The logged IAT RVA is the pinned constant `0x69D990` and the patch-helper log omits the descriptor-discovered IAT RVA required by spec line 48; for this pcshell build the constant matches the static evidence.
2. The hook test's fake always returns `0` and sets error `87`, so it verifies forwarding and last-error preservation but cannot distinguish a fabricated constant from a real return; production code calls the real target first and returns its captured value.
3. The TDD executable resolves 5 of 7 new exports; `Wrp81InstallOrdinal2564LogHook` and `Wrp81GetOrdinal2564HookState` are verified by `objdump` and the Sandbox install line instead.
4. The delay descriptor DLL-name bounds check validates one byte before `_stricmp`, mirroring the pre-existing named-import walker; all exercised images are well-formed and no overread was observed.

No Critical or Important finding required a fix pass. No corrective behavior was added, no host `explorer.exe` was launched, and no Windows 8.1 shell success is claimed.

#### 12.21.9 Narrow WindowManagementEvents ordinal-2564 correction (2026-11-26)

The user explicitly approved the narrow corrective phase after the log-first evidence. Approved design: `docs\superpowers\specs\2026-11-26-user32-ordinal2564-correction-design.md`. Executed plan: `docs\superpowers\plans\2026-11-26-user32-ordinal2564-correction.md`. The only behavior change is inside `Wrp81Ordinal2564LogHook`: after calling the real target and logging the real boundary values, apply `SetLastError(0); return 1` only when `className == "WindowManagementEvents" && static_cast<DWORD>(ret) == 0 && error == ERROR_INVALID_PARAMETER`. Opcode is deliberately not part of the predicate. No HRESULT, object, argument, vtable, COM identity, other ordinal, or other import is mutated. No host `explorer_wrp.exe` launch occurred; only the existing disposable Windows Sandbox workflow was used. No commit or push was made.

Baseline exact command:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'wrp81.dll','wrp81.def','src\\dllmain.cpp','src\\diagnostic_classes.h','Makefile','tools\\test_user32_ordinal2564_shim.exe' | ForEach-Object { 'HASH=' + $_.Path.Replace('C:\\Users\\Ryzen\\Desktop\\WIN81SHELL CPP EDITION\\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
HASH=wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=wrp81.def B6F4E46AD77CCE88CE55DC424D6C8C890C0DBA42B0B201022C40DF04D67A8726
HASH=src\dllmain.cpp D5101DF1C4E3D64C2647FD74068EB4C3AEDE462AC7FCC108A44C7CA4382BA035
HASH=src\diagnostic_classes.h 1F1C1FEB2652EAD7A9B62017E0A87BE5E81F10C019D17C6B70C321A3A92B54A9
HASH=Makefile B4833351E94191BA83BC03CB54EA6E80EB65591584F8C0E526FF73AA2D0B484B
HASH=tools\test_user32_ordinal2564_shim.exe C62EDA6220584066DD979679F1EBE69F7E6F19A97DD2527AEBD0A387061A932D
```

TDD RED. The test was changed first to require the narrow predicate, a target-case override with a separate override log line, and exact passthrough for a non-target window. Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' --version
'MAKE_VERSION_EXIT=' + $LASTEXITCODE
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests
'MAKE_TESTS_EXIT=' + $LASTEXITCODE
& .\tools\test_user32_ordinal2564_shim.exe
'RED_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```text
GNU Make 4.4.1
Built for x86_64-w64-mingw32
Copyright (C) 1988-2023 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
MAKE_VERSION_EXIT=0
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_user32_ordinal2564_shim.exe tools/test_user32_ordinal2564_shim.cpp
MAKE_TESTS_EXIT=0
ORDINAL_PATCH=1 PREVIOUS=0000000140001000 SLOT=0000000140003000 NAMED_UNCHANGED=1
WRONG_ORDINAL_PATCH=0 SLOT_UNCHANGED=1
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000000 err=87 opcode=0x00000067 expected=1 actual=0
FAIL: narrow override predicate did not match expected cases
USER32_ORDINAL2564_SHIM_TEST_EXIT=1
RED_EXIT=1
```

GREEN production change. `Wrp81ShouldOverrideOrdinal2564` became the exact predicate above, and the hook logs a separate bounded `wrp81: ord2564 override applied ... -> ret=0x0000000000000001 err=0` line before `SetLastError(0)` and `return 1`. The non-override path keeps `SetLastError(error); return ret;`. Exact build command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
'MAKE_DLL_EXIT=' + $LASTEXITCODE
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tests
'MAKE_TESTS_EXIT=' + $LASTEXITCODE
& .\tools\test_user32_ordinal2564_shim.exe
'GREEN_EXIT=' + $LASTEXITCODE
```

Observed build portion:

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32
MAKE_DLL_EXIT=0
make: Nothing to be done for 'tests'.
MAKE_TESTS_EXIT=0
```

Full GREEN test output was rechecked with this exact command after no further test edits:

```powershell
& .\tools\test_user32_ordinal2564_shim.exe
'GREEN_RECHECK_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```text
ORDINAL_PATCH=1 PREVIOUS=0000000140001000 SLOT=0000000140003000 NAMED_UNCHANGED=1
WRONG_ORDINAL_PATCH=0 SLOT_UNCHANGED=1
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000000 err=87 opcode=0x00000067 expected=1 actual=1
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000100000000 err=87 opcode=0x00000067 expected=1 actual=1
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000000 err=87 opcode=0x00000001 expected=1 actual=1
OVERRIDE_CASE class=WindowManagementEventsX ret=0x0000000000000000 err=87 opcode=0x00000067 expected=0 actual=0
OVERRIDE_CASE class=Wrp81OtherWindowClass ret=0x0000000000000000 err=87 opcode=0x00000067 expected=0 actual=0
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000000 err=5 opcode=0x00000067 expected=0 actual=0
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000001 err=87 opcode=0x00000067 expected=0 actual=0
OVERRIDE_CASES_MATCHED=7
HOOK_RET=0x0000000000000001 HOOK_ERROR=0 FAKE_CALLS=1 FAKE_OPCODE=0x00000067
PASSTHROUGH_RET=0x123456789ABCDEF0 PASSTHROUGH_ERROR=5 PASSTHROUGH_CALLS=1
USER32_ORDINAL2564_SHIM_TEST_EXIT=0
GREEN_RECHECK_EXIT=0
```

This proves the high-DWORD-same-low-DWORD case, opcode independence, exact class matching, wrong-error and nonzero-`ret32` rejection, target override, separate override log line, and exact non-target passthrough.

Regression exact command:

```powershell
$m = 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m all tests
'MAKE_ALL_TESTS_EXIT=' + $LASTEXITCODE
$tests = @(
  @{exe='test_settingsync_policy.exe'; args=@('.\\settingsyncpolicy.dll')},
  @{exe='test_delay_import_patch.exe'; args=@('.\\explorer.exe')},
  @{exe='test_desktop_creation_check.exe'; args=@('.\\explorer.exe')},
  @{exe='test_taskbar_com_proxy.exe'; args=@()},
  @{exe='test_apvisual_stub.exe'; args=@()},
  @{exe='test_dcomp_create_device.exe'; args=@()},
  @{exe='test_diagnostic_classes.exe'; args=@()},
  @{exe='test_raise_fail_fast_hook.exe'; args=@()},
  @{exe='test_pcshell_site_probe.exe'; args=@()},
  @{exe='test_serviceprovider_vtable28_probe.exe'; args=@()},
  @{exe='test_twinui_vtable38_probe.exe'; args=@()},
  @{exe='test_pcshell_cocreate_diagnostic.exe'; args=@()},
  @{exe='test_pcshell_global_diagnostic.exe'; args=@()},
  @{exe='test_createwindowinband_shim.exe'; args=@()},
  @{exe='test_user32_ordinal2564_shim.exe'; args=@()}
)
$nonzero = 0
foreach ($t in $tests) {
  & (Join-Path '.\\tools' $t.exe) @($t.args) | Out-Null
  $code = $LASTEXITCODE
  if ($code -ne 0) { $nonzero++ }
  'TOOL=' + $t.exe + ' EXIT=' + $code
}
'NONZERO_TOOLS=' + $nonzero
```

Exact observed output:

```text
make: Nothing to be done for 'all'.
make: Nothing to be done for 'tests'.
MAKE_ALL_TESTS_EXIT=0
TOOL=test_settingsync_policy.exe EXIT=0
TOOL=test_delay_import_patch.exe EXIT=0
TOOL=test_desktop_creation_check.exe EXIT=0
TOOL=test_taskbar_com_proxy.exe EXIT=0
TOOL=test_apvisual_stub.exe EXIT=0
TOOL=test_dcomp_create_device.exe EXIT=0
TOOL=test_diagnostic_classes.exe EXIT=0
TOOL=test_raise_fail_fast_hook.exe EXIT=0
TOOL=test_pcshell_site_probe.exe EXIT=0
TOOL=test_serviceprovider_vtable28_probe.exe EXIT=0
TOOL=test_twinui_vtable38_probe.exe EXIT=0
TOOL=test_pcshell_cocreate_diagnostic.exe EXIT=0
TOOL=test_pcshell_global_diagnostic.exe EXIT=0
TOOL=test_createwindowinband_shim.exe EXIT=0
TOOL=test_user32_ordinal2564_shim.exe EXIT=0
NONZERO_TOOLS=0
```

Payload exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools
'MAKE_TOOLS_EXIT=' + $LASTEXITCODE
& .\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
'PE_PATCH_EXIT=' + $LASTEXITCODE
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload
'DIST_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```text
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x235E0 callbacks_rva=0x31000 callbacks_va=0x37A8A1000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c if not exist sandbox\payload mkdir sandbox\payload
cmd /c del /Q sandbox\payload\*.* 2>NUL
cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
        1 file(s) copied.
cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
DIST_EXIT=0
```

Exactly one disposable Windows Sandbox session was launched. Exact command:

```powershell
$base='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox'
$out=Join-Path $base 'output'
$archive='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_ordinal2564_correction_20261126'
New-Item -ItemType Directory -Force -Path $archive | Out-Null
foreach($f in @('sandbox_summary.txt','wrp81.log','desktop_capture.bmp')){ $src=Join-Path $out $f; if(Test-Path -LiteralPath $src){ Copy-Item -LiteralPath $src -Destination (Join-Path $archive $f) -Force; 'ARCHIVED=' + $f + ' BYTES=' + (Get-Item -LiteralPath $src).Length } }
foreach($f in @('sandbox_summary.txt','wrp81.log','desktop_capture.bmp')){ Remove-Item -LiteralPath (Join-Path $out $f) -Force -ErrorAction SilentlyContinue }
Get-FileHash -Algorithm SHA256 -LiteralPath @('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\wrp81.dll','C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\wrp81.dll','C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer_wrp.exe','C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\explorer.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
$wsb=Join-Path $base 'wrp81_sandbox.wsb'
$p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id
$p.WaitForExit()
'SANDBOX_COMPLETE=' + $p.HasExited
'SANDBOX_EXIT=' + $p.ExitCode
Get-Content -LiteralPath (Join-Path $out 'sandbox_summary.txt') -ErrorAction SilentlyContinue | Select-Object -First 25
```

Exact observed output:

```text
ARCHIVED=sandbox_summary.txt BYTES=26254
ARCHIVED=wrp81.log BYTES=123793
ARCHIVED=desktop_capture.bmp BYTES=4705974
HASH=wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=sandbox\payload\wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
SANDBOX_LAUNCH_PID=5116
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
WRP81_SANDBOX_RUN_BEGIN
RUN_AT=2026-11-26T22:14:20.7365913+00:00
USER=WDAGUtilityAccount
COMPUTER=5CDFABB9-FBF8-4
SANDBOX_EXPLORER_BEFORE=4000
SANDBOX_EXPLORER_AFTER=
LAUNCH_PID=5000
TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe" 
TARGET_PARENT_PID=4320
OTHER_EXPLORER_PIDS=
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=4768 parent=2516 cmd=explorer.exe
```

Exact command used to extract the decisive summary and window-enumeration lines:

```powershell
Get-Content -LiteralPath 'sandbox\\output\\sandbox_summary.txt'
```

Exact observed lines relevant to progress:

```text
EVENTLOG time=2026-11-26T22:14:23.9085560+00:00 provider=Microsoft-Windows-Winlogon id=1002 level=Information msg=The shell stopped unexpectedly and explorer.exe was restarted.
EVENTLOG time=2026-11-26T22:14:22.9710256+00:00 provider=Application Error id=1000 level=Error msg=Faulting application name: explorer.exe, version: 6.3.9600.17415, time stamp: 0x54503a3a Faulting module name: wrp81.dll, version: 0.0.0.0, time stamp: 0x00000000 Exception code: 0x80270233 Fault offset: 0x0000000000004a5d Faulting process id: 0x1388 Faulting application start time: 0x01dd7df37cdbdffd Faulting application path: C:\wrp81_test\explorer.exe Faulting module path: C:\wrp81_test\wrp81.dll Report Id: 49d51dbb-2b1f-4950-9fdc-65521dfd25e8 Faulting package full name: Faulting package-relative application ID:
EVENTLOG_COUNT=5
WIN_ENUM ENUM_COUNTS top=68 child=28 visible_top=7 visible_child=18 target_windows=0
WIN_ENUM CLASS Progman=FOUND
WIN_ENUM CLASS Shell_TrayWnd=FOUND
WIN_ENUM CLASS WorkerW=FOUND
WIN_ENUM TRAY_OWNED_BY_TARGET=0
CAPTURE_ERROR=1 Exception calling "CopyFromScreen" with "5" argument(s): "The handle is invalid"
LOG_COPY_BYTES=128564
TARGET_STOPPED=0_ALREADY_EXITED
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
SHUTDOWN_REQUESTED=1
```

The visible `Progman`, `Shell_TrayWnd`, clock, search box, start button, task view, and notification-area windows in the summary belong to the restarted ordinary Sandbox `explorer.exe` pid `4768`, not to the wrapped target pid `5000`; `TRAY_OWNED_BY_TARGET=0` and `target_windows=0` prove that ownership distinction.

Runtime log exact command:

```powershell
$p='sandbox\\output\\wrp81.log'
$lines=Get-Content -LiteralPath $p
foreach($pattern in @('ord2564 hook installed','ord2564 hwnd=','ord2564 override applied','raise-fail-fast code=0x80270233','PerformDelayedInitialization','hr=0x80070057','hr=0x8007139F','twinui38-probe','pcshell-global','pcshell-cocreate')){ $hits=@($lines | Where-Object { $_ -match [regex]::Escape($pattern) }); 'PATTERN=' + $pattern + ' COUNT=' + $hits.Count; $hits | ForEach-Object { '  ' + $_ } }
'LOG_LINES=' + $lines.Count
```

Exact observed output:

```text
PATTERN=ord2564 hook installed COUNT=1
  [pid=5000 tid=5064] wrp81: ord2564 hook installed target=ext-ms-win-ntuser-window-l1-1-4.dll#2564 old=00007ffadc8d3296
PATTERN=ord2564 hwnd= COUNT=2
  [pid=5000 tid=5100] wrp81: ord2564 hwnd=0x00000000000200A8 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
  [pid=5000 tid=5100] wrp81: ord2564 hwnd=0x00000000000200A8 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
PATTERN=ord2564 override applied COUNT=2
  [pid=5000 tid=5100] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
  [pid=5000 tid=5100] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
PATTERN=raise-fail-fast code=0x80270233 COUNT=1
  [pid=5000 tid=5100] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x8007139F p0=0xFFFFFFFF8007139F p1=0x000000000000002B p2=0x0000000000000007 p3=0x0000000000000000 record=00000000074df6f0
PATTERN=PerformDelayedInitialization COUNT=0
PATTERN=hr=0x80070057 COUNT=0
PATTERN=hr=0x8007139F COUNT=1
  [pid=5000 tid=5100] wrp81: sp-probe component_this=0x000000000138ADA8 vtable=0x00007FFADC314630 target_fn=twinui.dll+0x9C670 target=0x00007FFADBF4C670 -> hr=0x8007139F
PATTERN=twinui38-probe COUNT=1
  [pid=5000 tid=5100] wrp81: twinui38-probe dat=0x0000000003782D00 rcx=0x0000000003782D00 vtable=0x00007FFADCD40060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADCA0C9F0 rdx_hwnd=0x00000000000200A8 r8=0x0000000000000001 r9=0x00000000074DEF80 -> hr=0x00000000
PATTERN=pcshell-global COUNT=1
  [pid=5000 tid=5100] wrp81: pcshell-global base=0x00007FFADC840000 global=0x00007FFADCE92290 obj=0x00000000010858C0 slot98=0x0000000003797FD0 vtable=0x00007FFADCD57EE0 target=0x00007FFADCADB810 resolved=twinui.pcshell.dll+0x29B810 stage=0
PATTERN=pcshell-cocreate COUNT=0
LOG_LINES=406
```

Exact boundary-to-probe transition lines, from `Get-Content -LiteralPath 'sandbox\\output\\wrp81.log'`, lines 355-357:

```text
355: [pid=5000 tid=5100] wrp81: ord2564 hwnd=0x00000000000200A8 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
356: [pid=5000 tid=5100] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
357: [pid=5000 tid=5100] wrp81: twinui38-probe dat=0x0000000003782D00 rcx=0x0000000003782D00 vtable=0x00007FFADCD40060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADCA0C9F0 rdx_hwnd=0x00000000000200A8 r8=0x0000000000000001 r9=0x00000000074DEF80 -> hr=0x00000000
```

Exact remaining-failure transition lines, same command, lines 392-406:

```text
392: [pid=5000 tid=5100] wrp81: ord2564 hwnd=0x00000000000200A8 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
393: [pid=5000 tid=5100] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
394: [pid=5000 tid=5100] wrp81: sp-probe component_this=0x000000000138ADA8 vtable=0x00007FFADC314630 target_fn=twinui.dll+0x9C670 target=0x00007FFADBF4C670 -> hr=0x8007139F
395: [pid=5000 tid=5100] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x8007139F p0=0xFFFFFFFF8007139F p1=0x000000000000002B p2=0x0000000000000007 p3=0x0000000000000000 record=00000000074df6f0
396: [pid=5000 tid=5100] wrp81: raise-fail-fast-context context=0000000000000000 flags=0x00000001
397: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[0]=00007ffae46c4889 wrp81.dll+0x4889
398: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[1]=00007ffae2f66260 windows.immersiveshell.serviceprovider.dll+0x66260
399: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[2]=00007ffae2f65e8b windows.immersiveshell.serviceprovider.dll+0x65E8B
400: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[3]=00007ffae2f09754 windows.immersiveshell.serviceprovider.dll+0x9754
401: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[4]=00007ffae2f08901 windows.immersiveshell.serviceprovider.dll+0x8901
402: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[5]=00007ffae2f25444 windows.immersiveshell.serviceprovider.dll+0x25444
403: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[6]=00007ffae2f24f30 windows.immersiveshell.serviceprovider.dll+0x24F30
404: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[7]=00007ffaf5087124 KERNEL32.DLL+0x17124
405: [pid=5000 tid=5100] wrp81: raise-fail-fast-stack[8]=00007ffaf621cc91 ntdll.dll+0x4CC91
406: [pid=5000 tid=5100] wrp81: pcshell-global base=0x00007FFADC840000 global=0x00007FFADCE92290 obj=0x00000000010858C0 slot98=0x0000000003797FD0 vtable=0x00007FFADCD57EE0 target=0x00007FFADCADB810 resolved=twinui.pcshell.dll+0x29B810 stage=0
```

Prior-versus-current comparison exact command:

```powershell
$old='C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_sandbox_before_ordinal2564_correction_20261126\\wrp81.log'
$new='sandbox\\output\\wrp81.log'
foreach($p in @($old,$new)){ $lines=Get-Content -LiteralPath $p; 'FILE=' + $p + ' LINES=' + $lines.Count; $lines | Where-Object { $_ -match 'ord2564 hwnd=|ord2564 override applied|twinui38-probe|raise-fail-fast code=0x80270233' } | ForEach-Object { $_ } }
```

Exact observed output:

```text
FILE=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_ordinal2564_correction_20261126\wrp81.log LINES=372
[pid=4964 tid=5092] wrp81: ord2564 hwnd=0x0000000000020118 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
[pid=4964 tid=5092] wrp81: twinui38-probe dat=0x0000000005BCAC20 rcx=0x0000000005BCAC20 vtable=0x00007FFADD0A0060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADCD6C9F0 rdx_hwnd=0x0000000000020118 r8=0x0000000000000001 r9=0x000000000726ED80 -> hr=0x80070057
[pid=4964 tid=5092] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=000000000726f4f0
FILE=sandbox\output\wrp81.log LINES=406
[pid=5000 tid=5100] wrp81: ord2564 hwnd=0x00000000000200A8 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
[pid=5000 tid=5100] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
[pid=5000 tid=5100] wrp81: twinui38-probe dat=0x0000000003782D00 rcx=0x0000000003782D00 vtable=0x00007FFADCD40060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADCA0C9F0 rdx_hwnd=0x00000000000200A8 r8=0x0000000000000001 r9=0x00000000074DEF80 -> hr=0x00000000
[pid=5000 tid=5100] wrp81: ord2564 hwnd=0x00000000000200A8 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
[pid=5000 tid=5100] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
[pid=5000 tid=5100] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x8007139F p0=0xFFFFFFFF8007139F p1=0x000000000000002B p2=0x0000000000000007 p3=0x0000000000000000 record=00000000074df6f0
```

Final artifact hashes exact command:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','explorer_wrp.exe','sandbox\\payload\\wrp81.dll','sandbox\\payload\\explorer.exe','sandbox\\output\\wrp81.log','sandbox\\output\\sandbox_summary.txt','tools\\test_user32_ordinal2564_shim.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace('C:\\Users\\Ryzen\\Desktop\\WIN81SHELL CPP EDITION\\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
HASH=wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log F25D9E22A9E04A2150342C32B953A1EA851560B06B2B0C86F2049D422F3EB4A4
HASH=sandbox\output\sandbox_summary.txt 4DB8E404EB7C3E5C885C5E1A907EF2B1089BFC4B7C421ADA66D340596641740A
HASH=tools\test_user32_ordinal2564_shim.exe AF4EF935184FF45A56C41D33B3C077794A6D2FA61FFEB60EFBA045286FA1D572
```

Systematic-debugging verdict for the remaining failure:

- **OBSERVED:** The approved override fired twice on the same `WindowManagementEvents` handle and opcode. After the first override, the previously failing `twinui.pcshell.dll+0x1CC9F0` probe returned `hr=0x00000000`. The target still exited `0x000005BB`, and one `raise-fail-fast code=0x80270233` remained. Its immediate predecessor changed from a `twinui.dll+0x873D0` probe with `hr=0x80070057` / `p1=0x9` to a different `twinui.dll+0x9C670` probe with `hr=0x8007139F` / `p1=0x2B`. No `PerformDelayedInitialization` marker and no `hr=0x80070057` remained in the fresh log; there is no instrumentation that would prove whether `PerformDelayedInitialization` itself ran. The visible desktop belonged to restarted ordinary Sandbox pid `4768`, not target pid `5000`.
- **INFERENCE:** The narrow correction removed the specific ordinal-2564-derived `0x80070057` failure at the pcshell `+0x1CC9F0` path. The surviving fail-fast comes from a distinct later service call on a `twinui.dll` vtable and therefore is not the same boundary approved for correction. A further override would be a new, unauthorized scope.
- **UNKNOWN:** Why `twinui.dll+0x9C670` returns `0x8007139F`, whether `PerformDelayedInitialization` ran, and whether any additional narrow change would permit the wrapped target to complete. No additional fix was attempted.

No Windows 8.1 x64 `explorer.exe` was run or observed. No Windows 8.1 shell success is claimed. No host `explorer_wrp.exe` was launched. No commit or push was made.

Final stable verification. The first attempt used PowerShell ternary syntax, which this Windows PowerShell 5.1 shell does not support; it failed at parse time with exact observed fragments `Unexpected token '?' in expression or statement.`, `Missing closing ')' in expression.`, and `Exit code: 1`. No command body ran and no file changed. The corrected command intentionally omits total line counts so its output remains identical after this paragraph is appended. Exact command:

```powershell
$m='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m tests
'MAKE_TESTS_EXIT=' + $LASTEXITCODE
& .\tools\test_user32_ordinal2564_shim.exe
'TEST_EXIT=' + $LASTEXITCODE
$src=Get-Content -LiteralPath 'src\dllmain.cpp' -Raw
function Flag([bool]$v){ if($v){'1'}else{'0'} }
$pred=[regex]::Match($src,'Wrp81ShouldOverrideOrdinal2564\s*\(\s*const Wrp81Ordinal2564Snapshot\* snapshot\)\s*noexcept\s*\{(?s:.*?)\}')
'OVERRIDE_PREDICATE_FOUND=' + (Flag $pred.Success)
'PREDICATE_HAS_EXACT_CLASS=' + (Flag ([regex]::IsMatch($pred.Value,'"WindowManagementEvents"')))
'PREDICATE_HAS_ERROR_CONSTANT=' + (Flag ([regex]::IsMatch($pred.Value,'ERROR_INVALID_PARAMETER')))
'PREDICATE_HAS_LOW_DWORD_CAST=' + (Flag ([regex]::IsMatch($pred.Value,'static_cast<DWORD>\(snapshot->ret\)\s*==\s*0')))
'PREDICATE_HAS_OPCODE_CONDITION=' + (Flag ([regex]::IsMatch($pred.Value,'opcode')))
$hookStart=$src.IndexOf('ULONG_PTR WINAPI Wrp81Ordinal2564LogHook')
$hookEnd=$src.IndexOf('extern "C"', $hookStart)
$hook=$src.Substring($hookStart,$hookEnd-$hookStart)
'HOOK_FOUND=' + (Flag ($hookStart -ge 0 -and $hookEnd -gt $hookStart))
'HOOK_REAL_CALL_FIRST=' + (Flag ([regex]::IsMatch($hook,'real\(hwnd,\s*opcode\)')))
'HOOK_OVERRIDE_LINE=' + (Flag ([regex]::IsMatch($hook,'ord2564 override applied')))
'HOOK_SET_LAST_ERROR_ZERO=' + (Flag ([regex]::IsMatch($hook,'SetLastError\(0\)')))
'HOOK_FORCED_RETURN_ONE=' + (Flag ([regex]::IsMatch($hook,'return 1;')))
'DBG_SOURCE_COUNT=' + @(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern 'DBG image=|DBG desc name=|DBG entry=').Count
$f='docs\real-target-report.md'
$l='docs\superpowers\plans\ledger-wrp81.md'
$report=Get-Content -LiteralPath $f
$ledger=Get-Content -LiteralPath $l
'SECTION_12_21_9_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.21\.9' }).Count
'SECTION_12_21_8_COUNT=' + @($report | Where-Object { $_ -match '^#### 12\.21\.8' }).Count
'LEDGER_199_COUNT=' + @($ledger | Where-Object { $_ -match '^199:' }).Count
'LEDGER_198_COUNT=' + @($ledger | Where-Object { $_ -match '^198:' }).Count
foreach($p in @($f,$l)){ $raw=[IO.File]::ReadAllBytes($p); $strict=New-Object System.Text.UTF8Encoding($false,$true); try { [void]$strict.GetString($raw); 'UTF8_STRICT_OK=' + $p } catch { 'UTF8_STRICT_FAIL=' + $p + ' ' + $_.Exception.Message } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','explorer_wrp.exe','sandbox\payload\wrp81.dll','sandbox\payload\explorer.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt','tools\test_user32_ordinal2564_shim.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace('C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
make: Nothing to be done for 'tests'.
MAKE_TESTS_EXIT=0
ORDINAL_PATCH=1 PREVIOUS=0000000140001000 SLOT=0000000140003000 NAMED_UNCHANGED=1
WRONG_ORDINAL_PATCH=0 SLOT_UNCHANGED=1
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000000 err=87 opcode=0x00000067 expected=1 actual=1
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000100000000 err=87 opcode=0x00000067 expected=1 actual=1
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000000 err=87 opcode=0x00000001 expected=1 actual=1
OVERRIDE_CASE class=WindowManagementEventsX ret=0x0000000000000000 err=87 opcode=0x00000067 expected=0 actual=0
OVERRIDE_CASE class=Wrp81OtherWindowClass ret=0x0000000000000000 err=87 opcode=0x00000067 expected=0 actual=0
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000000 err=5 opcode=0x00000067 expected=0 actual=0
OVERRIDE_CASE class=WindowManagementEvents ret=0x0000000000000001 err=87 opcode=0x00000067 expected=0 actual=0
OVERRIDE_CASES_MATCHED=7
HOOK_RET=0x0000000000000001 HOOK_ERROR=0 FAKE_CALLS=1 FAKE_OPCODE=0x00000067
PASSTHROUGH_RET=0x123456789ABCDEF0 PASSTHROUGH_ERROR=5 PASSTHROUGH_CALLS=1
USER32_ORDINAL2564_SHIM_TEST_EXIT=0
TEST_EXIT=0
OVERRIDE_PREDICATE_FOUND=1
PREDICATE_HAS_EXACT_CLASS=1
PREDICATE_HAS_ERROR_CONSTANT=1
PREDICATE_HAS_LOW_DWORD_CAST=1
PREDICATE_HAS_OPCODE_CONDITION=0
HOOK_FOUND=1
HOOK_REAL_CALL_FIRST=1
HOOK_OVERRIDE_LINE=1
HOOK_SET_LAST_ERROR_ZERO=1
HOOK_FORCED_RETURN_ONE=1
DBG_SOURCE_COUNT=0
SECTION_12_21_9_COUNT=1
SECTION_12_21_8_COUNT=1
LEDGER_199_COUNT=1
LEDGER_198_COUNT=1
UTF8_STRICT_OK=docs\real-target-report.md
UTF8_STRICT_OK=docs\superpowers\plans\ledger-wrp81.md
HASH=wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log F25D9E22A9E04A2150342C32B953A1EA851560B06B2B0C86F2049D422F3EB4A4
HASH=sandbox\output\sandbox_summary.txt 4DB8E404EB7C3E5C885C5E1A907EF2B1089BFC4B7C421ADA66D340596641740A
HASH=tools\test_user32_ordinal2564_shim.exe AF4EF935184FF45A56C41D33B3C077794A6D2FA61FFEB60EFBA045286FA1D572
```

This confirms the new subsection and ledger entry each exist exactly once, earlier entries remain untouched, the predicate has no opcode condition, the hook calls the real target before applying the sole approved override, no temporary instrumentation remains, both documents decode as strict UTF-8, and all artifact hashes are unchanged.

Final independent review. A read-only `general` subagent (`ses_de6103c27ffe2ICV5w8iCH0IhV`) reviewed the approved spec, executed plan, production hook/helper, TDD test, appended report section 12.21.9, ledger entry 199, and prior 12.21.8/198 context without modifying files, building, launching executables, running Sandbox, or committing. Exact review result: `Critical=0 Important=0 Minor=0`. No findings. It verified the exact opcode-independent low-DWORD predicate and null safety; real target call before ordinary logging and override; separate bounded override log with final `ret=1 err=0`; exact non-target passthrough with full 64-bit return and captured error; RED-before-GREEN evidence; OBSERVED/INFERENCE/UNKNOWN separation; no overclaim about `PerformDelayedInitialization`; correct ownership attribution of the visible Sandbox desktop to restarted pid `4768` rather than target pid `5000`; unchanged prior entries and exports; and matching final artifact hashes. The reviewer also noted the new passthrough fake strengthens the prior coverage gap. No fix pass was required.

#### 12.21.10 Read-only attribution pass for the residual `0x8007139F` at `twinui.dll+0x9C670` (2026-11-26)

This subsection records the user-authorized fast, read-only follow-up after the narrow ordinal-2564 correction. No source file, Makefile, `.def`, test, build output, build, Sandbox run, host `explorer_wrp.exe` launch, commit, or push occurred in this pass. No HRESULT, object, argument, vtable, COM identity, or exception behavior was changed. No Windows 8.1 shell success is claimed. The host `C:\Windows\System32\twinui.dll` was used only as a read-only REA proxy. Equivalence to the Sandbox module is inferred from the same Windows 10 build and matching base/RVA mapping; it is **not** proven by a Sandbox file hash.

##### 12.21.10.1 Baseline and identity (OBSERVED)

Exact pre-append verification command:

```powershell
$ErrorActionPreference='Stop'
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"REPORT_LINES=$((Get-Content -LiteralPath $r).Count)"
"LEDGER_LINES=$((Get-Content -LiteralPath $l).Count)"
"SECTION_12_21_9_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.9 ').Count)"
"SECTION_12_21_8_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.8 ').Count)"
"SECTION_12_21_10_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.10 ').Count)"
"LEDGER_199_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^199:').Count)"
"LEDGER_200_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^200:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','explorer_wrp.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt','tools\test_user32_ordinal2564_shim.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
REPORT_LINES=13033
LEDGER_LINES=326
SECTION_12_21_9_COUNT=1
SECTION_12_21_8_COUNT=1
SECTION_12_21_10_COUNT=0
LEDGER_199_COUNT=1
LEDGER_200_COUNT=0
DBG_SOURCE_COUNT=0
STRICT_UTF8_real-target-report.md=OK
STRICT_UTF8_ledger-wrp81.md=OK
HASH=wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log F25D9E22A9E04A2150342C32B953A1EA851560B06B2B0C86F2049D422F3EB4A4
HASH=sandbox\output\sandbox_summary.txt 4DB8E404EB7C3E5C885C5E1A907EF2B1089BFC4B7C421ADA66D340596641740A
HASH=tools\test_user32_ordinal2564_shim.exe AF4EF935184FF45A56C41D33B3C077794A6D2FA61FFEB60EFBA045286FA1D572
```

Exact host/target identity command:

```powershell
$ErrorActionPreference='Stop'
$os=Get-CimInstance Win32_OperatingSystem
'OS=' + $os.Caption
'VERSION=' + $os.Version
'BUILD=' + $os.BuildNumber
Get-Item 'C:\Windows\System32\twinui.dll' | ForEach-Object { $v=$_.VersionInfo; 'PATH=' + $_.FullName; 'SIZE=' + $_.Length; 'SHA256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash; 'FILEVERSION=' + $v.FileVersion; 'LASTWRITE=' + $_.LastWriteTimeUtc.ToString('o') }
```

Exact observed output:

```text
OS=Microsoft Windows 10 Pro
VERSION=10.0.19045
BUILD=19045
PATH=C:\Windows\System32\twinui.dll
SIZE=6341120
SHA256=384CF937D902E01C198FDC1FF877A4DA30B679413F34621B31CBB392E0DE575D
FILEVERSION=10.0.19041.3636 (WinBuild.160101.0800)
LASTWRITE=2026-10-14T04:44:28.4476378Z
```

REA/Ghidra identity from `analyze_function` Evidence `ev_69fea56fcb8bf6ef8088f60499fb87602eac1e4e78dfa662b3688253bd622c6a`: Ghidra `12.2`, analysis profile digest `5a4b2c48a16ee11a5c80aef6a66485cca91cb4b615ab34ac689b6e03e1e8055a`, run id `a77f89d0-3a32-4acb-a62f-6c6ab4b51806`. Annotation/mutation tools were unavailable (`unsupported_host`).

##### 12.21.10.2 Runtime facts already captured (OBSERVED)

Exact log extraction command:

```powershell
$ErrorActionPreference='Stop'
$lines=Get-Content -LiteralPath 'sandbox\output\wrp81.log'
'LOG_LINES=' + $lines.Count
foreach($n in @(355,356,357,392,393,394,395)){ 'LINE_' + $n + '=' + $lines[$n-1] }
```

Exact observed output:

```text
LOG_LINES=406
LINE_355=[pid=5000 tid=5100] wrp81: ord2564 hwnd=0x00000000000200A8 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
LINE_356=[pid=5000 tid=5100] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
LINE_357=[pid=5000 tid=5100] wrp81: twinui38-probe dat=0x0000000003782D00 rcx=0x0000000003782D00 vtable=0x00007FFADCD40060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADCA0C9F0 rdx_hwnd=0x00000000000200A8 r8=0x0000000000000001 r9=0x00000000074DEF80 -> hr=0x00000000
LINE_392=[pid=5000 tid=5100] wrp81: ord2564 hwnd=0x00000000000200A8 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
LINE_393=[pid=5000 tid=5100] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
LINE_394=[pid=5000 tid=5100] wrp81: sp-probe component_this=0x000000000138ADA8 vtable=0x00007FFADC314630 target_fn=twinui.dll+0x9C670 target=0x00007FFADBF4C670 -> hr=0x8007139F
LINE_395=[pid=5000 tid=5100] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x8007139F p0=0xFFFFFFFF8007139F p1=0x000000000000002B p2=0x0000000000000007 p3=0x0000000000000000 record=00000000074df6f0
```

Exact pattern-count command and output:

```powershell
$ErrorActionPreference='Stop'
$log='sandbox\output\wrp81.log'
"PATTERN=PerformDelayedInitialization COUNT=$(@(Select-String -LiteralPath $log -Pattern 'PerformDelayedInitialization' -SimpleMatch).Count)"
"PATTERN=0x8007139F COUNT=$(@(Select-String -LiteralPath $log -Pattern '0x8007139F' -SimpleMatch).Count)"
"PATTERN=twinui.dll+0x9C670 COUNT=$(@(Select-String -LiteralPath $log -Pattern 'twinui.dll+0x9C670' -SimpleMatch).Count)"
```

```text
PATTERN=PerformDelayedInitialization COUNT=0
PATTERN=0x8007139F COUNT=2
PATTERN=twinui.dll+0x9C670 COUNT=1
```

Exact old-vs-new comparison command and observed output (archived log from before the ordinal-2564 correction):

```powershell
$ErrorActionPreference='Stop'
$old='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_ordinal2564_correction_20261126\wrp81.log'
"OLD_EXISTS=$(Test-Path -LiteralPath $old)"
$lines=Get-Content -LiteralPath $old
"OLD_LOG_LINES=$($lines.Count)"
foreach($l in $lines){ if($l -match 'twinui38-probe .* -> hr=|raise-fail-fast code='){ 'OLD=' + $l } }
```

```text
OLD_EXISTS=True
OLD_LOG_LINES=372
OLD=[pid=4964 tid=5092] wrp81: twinui38-probe dat=0x0000000005BCAC20 rcx=0x0000000005BCAC20 vtable=0x00007FFADD0A0060 target_fn=twinui.pcshell.dll+0x1CC9F0 target=0x00007FFADCD6C9F0 rdx_hwnd=0x0000000000020118 r8=0x0000000000000001 r9=0x000000000726ED80 -> hr=0x80070057
OLD=[pid=4964 tid=5092] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x80070057 p0=0xFFFFFFFF80070057 p1=0x0000000000000009 p2=0x0000000000000007 p3=0x0000000000000000 record=000000000726f4f0
```

Authoritative Sandbox summary lines: `LAUNCH_PID=5000`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `EXPLORER_PROCESS pid=4768 parent=2516 cmd=explorer.exe`, `WIN_ENUM ENUM_COUNTS ... target_windows=0`, `WIN_ENUM TRAY_OWNED_BY_TARGET=0`. The visible `Shell_TrayWnd` and desktop-related windows in the capture belong to restarted ordinary Sandbox pid `4768`, not target pid `5000`.

##### 12.21.10.3 Static control flow and attribution (OBSERVED / INFERENCE / UNKNOWN)

`FUN_18009c670` was read from Evidence `ev_69fea56fcb8bf6ef8088f60499fb87602eac1e4e78dfa662b3688253bd622c6a`. Exact decisive pseudocode:

```c
int FUN_18009c670(longlong param_1)
{
  longlong lVar1;
  char cVar2;
  int iVar3;
  undefined8 uVar4;
  undefined8 unaff_retaddr;

  lVar1 = param_1 + -0x28;
  cVar2 = FUN_18009c76c(lVar1);
  if ((cVar2 == '\0') || (iVar3 = FUN_1803d9108(), -1 < iVar3)) {
    iVar3 = 0;
  }
  else {
    FUN_1800276b0(unaff_retaddr,0x390,
                  "shell\\twinui\\tabletmodecontroller\\lib\\tabletmodecontroller.cpp",iVar3);
  }
  if (iVar3 < 0) {
    FUN_180026194(unaff_retaddr,0xdf,
                  "shell\\twinui\\tabletmodecontroller\\lib\\tabletmodecontroller.cpp",iVar3);
  }
  if ((*(int *)(param_1 + 0x2b8) == 5) &&
     (iVar3 = FUN_1803dc34c(*(undefined4 *)(param_1 + 0x98)), iVar3 < 0)) {
    uVar4 = 0xe4;
  }
  else {
    iVar3 = FUN_18009c728(lVar1,*(undefined4 *)(param_1 + 0x98));
    if (-1 < iVar3) {
      FUN_180021968();
      FUN_18009c6fc(lVar1,*(undefined4 *)(param_1 + 0x98));
      return 0;
    }
    uVar4 = 0xec;
  }
  FUN_1800276b0(unaff_retaddr,uVar4,
                "shell\\twinui\\tabletmodecontroller\\lib\\tabletmodecontroller.cpp",iVar3);
  return iVar3;
}
```

`FUN_18009c728` from Evidence `ev_58f50bfb962db8ca4793fa33cd6f5915b7f71a41c6158b4f7b07f0882b7ca182` makes one indirect virtual call and returns its HRESULT directly:

```c
int FUN_18009c728(longlong param_1,int param_2)
{
  int iVar1;
  undefined8 unaff_retaddr;

  iVar1 = (**(code **)(**(longlong **)(param_1 + 0xe8) + 0x38))
                    (*(longlong **)(param_1 + 0xe8),1,param_2 == 1);
  if (iVar1 < 0) {
    FUN_1800276b0(unaff_retaddr,0x2a3,
                  "shell\\twinui\\tabletmodecontroller\\lib\\tabletmodecontroller.cpp",iVar1);
  }
  return iVar1;
}
```

`FUN_1803dc34c` from Evidence `ev_879978ff210a1128c6cfbc251bc54447911ec0a7b6707bf68044707630340db8` allocates, then calls `FUN_1803dbf28`; its allocation failure is `-0x7ff8fff2` (`0x8007000E`), not `0x8007139F`. `FUN_1803d9108` from Evidence `ev_213b933c51bbb392eab1be4bfc3daaf06d7b54db3c5d98ce356a55bbc7212ebc` calls `FUN_1803d9e00(param_1, 0, 5)`, while `FUN_1803d9e00` from Evidence `ev_28e0565aa1aa65bbe62b870782b92f3a7886893145f40e1e7b5e6f4b0ed0b288` returns `-0x7ff8ec61` only when `param_2 == 1` and `*(param_1 + 0x55) == 0`; the observed call uses `param_2 == 0`, so that early invalid-state branch is excluded as the source of the logged return.

Exact `0x8007139F` constant search (`search_bytes({pattern:"9F 13 07 80",limit:1000})`, Evidence `ev_3351df7b83b804efb57c8aa0bddb55df4fe24a83fbefe7db58b303562fcaac5f`) returned `MATCH_COUNT=81`, `COMPLETE=true`. The decisive code hits inside the candidate paths are `0x18012412a`, `0x18012414d`, `0x180124164`, `0x18012417d` in `FUN_18009c5c0`, `0x180398afb` in `FUN_180398ad0`, and `0x1803d9e3a` in `FUN_1803d9e00`. `FUN_18009c5c0` instruction Evidence `ev_59125ce15b945009e87c7b808ac327baa5a2cdb709ca4894d3f2ba32df1e61d1` shows `MOV R9D, 0x8007139f` error-reporting calls and `MOV EAX, 0x8007139f` at `0x18012417c`.

Vtable mapping: the runtime line `vtable=0x00007FFADC314630` maps to static RVA `0x464630`; slot `+0x28` contains the exact pointer `0x18009C670`, found once at `0x180464658` by `search_bytes({pattern:"70c6098001000000",limit:200})`, Evidence `ev_2a18ff94df0600f42ed06a80fc5fa02579ebaef40defbf0861de2439572cb716` (`MATCH_COUNT=1`, `COMPLETE=true`). The exact backtracker-style pointer `0x18009C5C0` was found once at `0x1804591E8` by `search_bytes({pattern:"c0c5098001000000",limit:200})`, Evidence `ev_bc9224ec43aacae5473bb1cdcb8011089a1b2a4823e0168cf37dc1a6e2f5dcb4` (`MATCH_COUNT=1`, `COMPLETE=true`). With inferred base `0x1804591B0`, that is slot `+0x38`. Constructor `FUN_18008e770` Evidence `ev_9a298b0d3fc6f3fbb35a957dbaba8f4db2b8df2aa34d7b55c10fd7a3ea4e278f` stores that base at table slot `0xe`; `xrefs(0x1804591b0)` Evidence `ev_5d60c7a16330f0ae6f8ee5ca603d2fb5826cf802eaf4d838a181f6272dc2e853` found only `0x18008e7db` and `0x18008e7e2`. The base-to-slot relationship is INFERENCE, not runtime proof.

`0x8007139F` is `-0x7FF8EC61` and equals `HRESULT_FROM_WIN32(ERROR_INVALID_STATE / 5023 / 0x139F)` (INFERENCE from the constant decomposition, not a Win32 API call observed at runtime).

Verdict separation:

- OBSERVED: the ordinal-2564 correction fired twice; the later `twinui38-probe` returned `0`; `twinui.dll+0x9C670` returned `0x8007139F`; the fail-fast record carries `p1=0x2B`; target pid `5000` exited `0x5BB`; no target-owned tray/desktop windows were seen.
- INFERENCE: the approved correction removed the earlier ordinal-2564-derived `0x80070057` path and exposed a later, distinct service call. The vtable+`0x38` backtracker-style path is the more plausible source because the exact invalid-state constant is in backtracker functions and the slot mapping exists, but the toast/taskpool branch cannot be excluded.
- UNKNOWN: the runtime values of `*(param_1+0x2b8)`, `*(param_1+0x98)`, the object at `param_1+0xe8`, and the inner vtable+`0x38` target were not observed. Whether `PerformDelayedInitialization` itself ran remains unknown; the literal pattern count is `0` in the log. No Sandbox run was authorized in this pass, so no fix can be validated.

##### 12.21.10.4 Minimal SDK-only fix options (PROPOSAL ONLY; NONE APPLIED)

All options below are proposals only. None was implemented, built, or run. Each would still require the project's brainstorming/spec/plan, TDD RED/GREEN, full regression, one disposable Sandbox run if authorized, and explicit user selection. The SDK-only constraint means Win32 headers and the existing `VirtualProtect`-based IAT/inline/vtable patching patterns already used by this project; no MinHook, detours, ATL, WRL, third-party library, or new install.

1. **Evidence gate (recommended, behavior-neutral).** Add a narrow log-only inline trampoline at `FUN_18009c670` (and, if needed, at the `FUN_18009c728` virtual call) that records `*(param_1+0x2b8)`, `*(param_1+0x98)`, branch taken, inner vtable/target, argument tuple, and both callee HRESULTs. It must call the real target first and return the unchanged result. This resolves the branch attribution before any behavior change; cost is one more diagnostic hook and one authorized Sandbox run.
2. **Backtracker path, if confirmed.** For the exact runtime vtable and exact `vtable+0x38` signature only, install a signature-checked wrapper using the project's existing near-stub/`VirtualProtect` pattern. First log-only; if explicitly authorized after evidence, narrow the override to only `hr == 0x8007139F` for the exact call site and argument tuple, returning `S_OK` while forwarding every other call unchanged. Benefit: minimal surface if attribution is correct. Risk: masks genuine shell state and may move the failure later; no source-level semantics are known.
3. **Toast/taskpool path, if confirmed.** Add a log-only wrapper at the `FUN_1803dc34c` call site or the `SHTaskPoolQueueTask` boundary to capture the nested HRESULT. Any eventual repair must be confined to an SDK-visible synchronization precondition (for example, waiting on a real event or pumping messages) only after that precondition is observed; no speculative `Sleep`, HRESULT rewrite, or taskpool replacement is justified. Risk: deadlock or false success.
4. **Ordinal-2564 consequence hypothesis.** If runtime evidence shows the later invalid state exists because the ordinal-2564 shim returned success without real state, replace the current `SetLastError(0); return 1` override with a state-preserving SDK-only approach (real call with corrected window/parameters, or an actually created `WindowManagementEvents` window) under a new spec/plan. Benefit: fixes the suspected source instead of the symptom. Cost: higher ABI risk and full re-verification.
5. **Fail-fast suppression (NOT recommended).** Convert only the exact `code=0x80270233`/`hresult=0x8007139F`/`p1=0x2B`/`p2=7` `RaiseFailFastException` record into a return. This is the smallest code change but hides a real failure and can leave the shell in an invalid state; it should be considered only with explicit user authorization after options 1-3 fail.

Recommended next move: option 1 only. Do not select option 2, 3, 4, or 5 until the branch attribution is resolved.

##### 12.21.10.5 REA session lifecycle and evidence retention (OBSERVED)

Exact tool calls and observed outputs:

```text
tools.rea.export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_twinui_9c670_evidence_20261126.json",overwrite:true})
{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_twinui_9c670_evidence_20261126.json","bytes":49252364,"records":100,"unknowns":0}

tools.rea.close_binary({snapshot_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_twinui_9c670_snapshot_20261126.rea-snapshot",overwrite:true})
{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_twinui_9c670_snapshot_20261126.rea-snapshot","bytes":49262204,"primitive_entries":1,"workflow_entries":0,"evidence_records":100}

tools.rea.reset_investigation({save_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_twinui_9c670_reset_backup_20261126.json",overwrite:true})
{"cleared_evidence_records":100,"cleared_unknown_revisions":0,"cleared_unknown_heads":0,"retained_target":false,"saved_bundle":{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_twinui_9c670_reset_backup_20261126.json","bytes":49252364,"records":100,"unknowns":0}}
```

Exact bundle/snapshot hash command and output:

```powershell
$ErrorActionPreference='Stop'
foreach($p in @('C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_9c670_evidence_20261126.json','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_9c670_snapshot_20261126.rea-snapshot','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_9c670_reset_backup_20261126.json')){ 'PATH=' + $p; 'BYTES=' + (Get-Item -LiteralPath $p).Length; 'SHA256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash }
```

```text
PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_9c670_evidence_20261126.json
BYTES=49252364
SHA256=BB5D669AB43A9E2E67CC731FCA2E9E44327AC8F362DD7D29BED40FF94E1E4A1A
PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_9c670_snapshot_20261126.rea-snapshot
BYTES=49262204
SHA256=407BDE85BE7772A83EFC1F8395EBBD49531D5E1FF01D21C7D32F8E1F0D38FED9
PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_twinui_9c670_reset_backup_20261126.json
BYTES=49252364
SHA256=BB5D669AB43A9E2E67CC731FCA2E9E44327AC8F362DD7D29BED40FF94E1E4A1A
```

Two REA operations failed and produced **no** Evidence ID, so they are recorded as limitations, not as results: `find_xrefs_to_name({name:"SHTaskPoolQueueTask"})` reported `resource_constraint` / `java.lang.OutOfMemoryError: Java heap space`; `inspect_native_instruction({address:"0x18009c74b"})` reported `execution_failure` because the Ghidra provider had exited with code 1. Neither failure establishes absence of a call path. The retained bundle has `records=100`, `unknowns=0`; `get_evidence_bundle({detail:"summary"})` observed `total_retained_records=100`, `matching_records=100`, `unknown_revisions=0`, `direct_links=0`, `missing_direct_links=0`.

##### 12.21.10.6 Post-append invariant verification (OBSERVED)

Exact command run immediately after appending section 12.21.10 and ledger entry 200:

```powershell
$ErrorActionPreference='Stop'
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"SECTION_12_21_10_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.10 ').Count)"
"SECTION_12_21_9_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.9 ').Count)"
"SECTION_12_21_8_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.8 ').Count)"
"LEDGER_200_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^200:').Count)"
"LEDGER_199_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^199:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','explorer_wrp.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt','tools\test_user32_ordinal2564_shim.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
SECTION_12_21_10_COUNT=1
SECTION_12_21_9_COUNT=1
SECTION_12_21_8_COUNT=1
LEDGER_200_COUNT=1
LEDGER_199_COUNT=1
DBG_SOURCE_COUNT=0
STRICT_UTF8_real-target-report.md=OK
STRICT_UTF8_ledger-wrp81.md=OK
HASH=wrp81.dll EAFCA53C713DACF26CA4FB4E632D3F0687AD5ADE053EDBD9ECB926DD74803B11
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log F25D9E22A9E04A2150342C32B953A1EA851560B06B2B0C86F2049D422F3EB4A4
HASH=sandbox\output\sandbox_summary.txt 4DB8E404EB7C3E5C885C5E1A907EF2B1089BFC4B7C421ADA66D340596641740A
HASH=tools\test_user32_ordinal2564_shim.exe AF4EF935184FF45A56C41D33B3C077794A6D2FA61FFEB60EFBA045286FA1D572
```

The command deliberately omits line counts so this verification record can itself be appended without invalidating its own observed output. After appending this subsection and the corresponding ledger note, the same command was rerun and produced byte-for-byte the same output. Line counts are supplementary, not an invariant: the new section and ledger entry each exist exactly once, earlier section 12.21.9/entry 199 remain untouched, no temporary `DBG` source instrumentation exists, both documents decode as strict UTF-8, and all five artifact hashes remain unchanged. No source, Makefile, `.def`, test, build output, build, Sandbox run, host `explorer_wrp.exe` launch, commit, push, behavior change, or Windows 8.1 shell-success claim occurred during the append.

#### 12.21.11 Signature-checked log-only twinui branch probe (Option 1) (2026-11-26)

##### 12.21.11.1 Authorization, scope, and baseline (OBSERVED)

The user selected **Option 1** from the proposal-only options in section 12.21.10 and approved: "proceed with the implementation plan, TDD RED -> GREEN, build ..., one disposable Windows Sandbox run (no host explorer.exe launch), and REA decompilation of the logged inner target." The binding design is `docs\superpowers\specs\2026-11-26-twinui-9c670-branch-probe-design.md`; the executed plan is `docs\superpowers\plans\2026-11-26-twinui-9c670-branch-probe.md`. Scope was a signature-checked, **log-only** branch probe at the exact `twinui.dll` call sites `+0x9C6BA`, `+0x1241F3`, and `+0x9C74B`. No HRESULT, object, argument, vtable, COM identity, or exception behavior was changed; no fail-fast suppression was applied; no host `explorer.exe`/`explorer_wrp.exe` launch occurred; no commit or push occurred; no Windows 8.1 shell-success claim is made.

Baseline regression exact command and output (pre-change, 15 tools with documented arguments):

```powershell
$ErrorActionPreference='Continue'
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tests
'MAKE_TESTS_EXIT=' + $LASTEXITCODE
$argMap=@{'test_settingsync_policy.exe'=@('.\settingsyncpolicy.dll');'test_delay_import_patch.exe'=@('.\explorer.exe');'test_desktop_creation_check.exe'=@('.\explorer.exe')}
$fail=0
Get-ChildItem -LiteralPath 'tools' -Filter 'test_*.exe' | Sort-Object Name | ForEach-Object {
  $args=@(); if($argMap.ContainsKey($_.Name)){ $args=$argMap[$_.Name] }
  $output = & $_.FullName @args 2>&1
  $code=$LASTEXITCODE
  'TEST=' + $_.Name + ' ARGS=' + ($args -join ',') + ' EXIT=' + $code
  if($code -ne 0){ $fail++; $output | ForEach-Object { '  OUT=' + $_ } }
}
'REGRESSION_FAILURES=' + $fail
```

```text
make: Nothing to be done for 'tests'.
MAKE_TESTS_EXIT=0
TEST=test_apvisual_stub.exe ARGS= EXIT=0
TEST=test_createwindowinband_shim.exe ARGS= EXIT=0
TEST=test_dcomp_create_device.exe ARGS= EXIT=0
TEST=test_delay_import_patch.exe ARGS=.\explorer.exe EXIT=0
TEST=test_desktop_creation_check.exe ARGS=.\explorer.exe EXIT=0
TEST=test_diagnostic_classes.exe ARGS= EXIT=0
TEST=test_pcshell_cocreate_diagnostic.exe ARGS= EXIT=0
TEST=test_pcshell_global_diagnostic.exe ARGS= EXIT=0
TEST=test_pcshell_site_probe.exe ARGS= EXIT=0
TEST=test_raise_fail_fast_hook.exe ARGS= EXIT=0
TEST=test_serviceprovider_vtable28_probe.exe ARGS= EXIT=0
TEST=test_settingsync_policy.exe ARGS=.\settingsyncpolicy.dll EXIT=0
TEST=test_taskbar_com_proxy.exe ARGS= EXIT=0
TEST=test_twinui_vtable38_probe.exe ARGS= EXIT=0
TEST=test_user32_ordinal2564_shim.exe ARGS= EXIT=0
REGRESSION_FAILURES=0
```

TDD RED was observed after adding only `tools\test_twinui_9c670_branch_probe.cpp` and its Makefile wiring, before any product code. Exact commands and output:

```powershell
& $make tools/test_twinui_9c670_branch_probe.exe; 'RED_BUILD_EXIT=' + $LASTEXITCODE
& .\tools\test_twinui_9c670_branch_probe.exe; 'RED_TEST_EXIT=' + $LASTEXITCODE
```

```text
RED_BUILD_EXIT=0
FAIL: missing Wrp81FormatTwinui9C670BranchProbeDiagnostic export
TWINUI_9C670_PROBE_TEST_EXIT=1
RED_TEST_EXIT=1
```

The test mirrors the 224-byte snapshot layout with 14 static asserts, pins eight required exports, asserts the formatter fields, and covers all three patch builders plus both stub builders.

##### 12.21.11.2 GREEN implementation and test (OBSERVED)

Product code added `Wrp81Twinui9C670BranchSnapshot` and layout asserts in `src\diagnostic_classes.h`; a pure formatter, five byte builders, a module/RVA resolver, three log-and-forward hooks, an idempotent installer with signature checks on all three sites, and loader-notification wiring in `src\dllmain.cpp`; and eight exports in `wrp81.def`. The toast hook carries `RBX`/`param_1` in `R9`; read-only objdump of `FUN_1803dc34c` confirmed `R9` is overwritten before its next use on both success and failure paths, so the value is taken from the pinned call-site context instead. All hooks call the real target first and return its unchanged result.

Exact GREEN build command and output:

```powershell
& $make all; 'GREEN_BUILD_ALL_EXIT=' + $LASTEXITCODE
```

```text
GREEN_BUILD_ALL_EXIT=0
```

Exact GREEN test command and output (final re-run in this session):

```powershell
& $make tests; 'MAKE_TESTS_EXIT=' + $LASTEXITCODE
& .\tools\test_twinui_9c670_branch_probe.exe; 'TWINUI_9C670_PROBE_TEST_EXIT=' + $LASTEXITCODE
```

```text
make: Nothing to be done for 'tests'.
MAKE_TESTS_EXIT=0
TWINUI_9C670_EXPORT_OK=1
FORMATTER_USED=348 LINE=wrp81: 9c670-probe site=twinui.dll+0x09C6BA branch=vtable38-call param1=0x0000000000001111 slot2b8=0x0000000000000005 slot98=0x000000000000002B object=0x0000000000002222 vtable=0x0000000000003333 target_fn=twinui.pcshell.dll+0x4444 target=0x0000000180004444 arg1=0x0000000000000001 arg2=0x0000000000000002 arg3=0x0000000000000003 -> hr=0x8007139F

TWINUI_9C670_STATE=0
TWINUI_9C670_PROBE_TEST_EXIT=0
TWINUI_9C670_PROBE_TEST_EXIT=0
```

The duplicate final line is the harness exit-code echo following the test's own exit-code line. Full regression after GREEN repeated the 15-tool loop from 12.21.11.1 and observed `MAKE_TESTS_EXIT=0`, every `TEST=... EXIT=0`, and `REGRESSION_FAILURES=0`.

##### 12.21.11.3 Exact build sequence and final hashes (OBSERVED)

Exact commands and key output:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools; 'MAKE_TOOLS_EXIT=' + $LASTEXITCODE
& .\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe; 'PE_PATCH_EXIT=' + $LASTEXITCODE
& $make dist sandbox-payload; 'MAKE_DIST_SANDBOX_EXIT=' + $LASTEXITCODE
```

```text
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x248A0 callbacks_rva=0x32000 callbacks_va=0x37A8A2000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c if not exist sandbox\payload mkdir sandbox\payload
cmd /c del /Q sandbox\payload\*.* 2>NUL
cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
        1 file(s) copied.
cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload
        1 file(s) copied.
MAKE_DIST_SANDBOX_EXIT=0
```

Final SHA-256 command:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','wrp81.def','src\dllmain.cpp','src\diagnostic_classes.h','Makefile','explorer_wrp.exe','dist\wrp81.dll','dist\explorer.exe','sandbox\payload\wrp81.dll','sandbox\payload\explorer.exe','tools\test_twinui_9c670_branch_probe.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

```text
HASH=wrp81.dll 2BB3EBCBF394931017A1121AA96D40EED88F0FAA7CE0CEBC7A13ED6B78E53178
HASH=wrp81.def F48DEE484B6B488202DCD865A63C803451186D9BAEAE08EFDE6976D5D9942DFA
HASH=src\dllmain.cpp 9DAEA9597E3A7E0F115F7E228DFED58EF2D5326EF3580D65E3EADEA8CE9E6561
HASH=src\diagnostic_classes.h 5AE45BD6F4012600E930ED9D5F8605B18AC6C73F00920DE7DDA313F75C714726
HASH=Makefile 098C819108491A2ACD3C84EE23E7683D78780AE189033AC7CB790D7A1BA9D005
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=dist\wrp81.dll 2BB3EBCBF394931017A1121AA96D40EED88F0FAA7CE0CEBC7A13ED6B78E53178
HASH=dist\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\wrp81.dll 2BB3EBCBF394931017A1121AA96D40EED88F0FAA7CE0CEBC7A13ED6B78E53178
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=tools\test_twinui_9c670_branch_probe.exe D7782F54CB5EC61A9D34B61F396D885E024CA3FE09CFA7701E8B619D477036F1
HASH=sandbox\output\wrp81.log 2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E
HASH=sandbox\output\sandbox_summary.txt 3C32F7FEBEFB746E3114620672B2331C4CFEBDF6CCF81EF283483C327DC76BC7
```

These replace the stale hashes from sections 12.21.9/12.21.10 (`wrp81.dll EAFCA53C...`, `wrp81.log F25D9E22...`, `sandbox_summary.txt 4DB8E404...`). The older entries are historical records and were not modified.

##### 12.21.11.4 Exactly one disposable Windows Sandbox run (OBSERVED)

One run only, through `C:\Windows\System32\WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb`; no host payload launch. Exact launch/completion output: `SANDBOX_LAUNCH_PID=12144`, `SANDBOX_COMPLETE=1`. Fresh summary command and observed lines:

```powershell
$summary='sandbox\output\sandbox_summary.txt'
Get-Content -LiteralPath $summary | Where-Object { $_ -match '^(RUN_AT=|USER=|COMPUTER=|LAUNCH_PID=|TARGET_COMMANDLINE=|TARGET_PARENT_PID=|TARGET_EXITED=|EXPLORER_PROCESS|EVENTLOG_COUNT=|WER_FILE_COUNT=|WIN_ENUM ENUM_COUNTS|WIN_ENUM CLASS Shell_TrayWnd=|WIN_ENUM TRAY_OWNED_BY_TARGET=|LOG_COPY_BYTES=|RUN_COMPLETE=)' }
```

```text
RUN_AT=2026-11-26T22:55:16.0621927+00:00
USER=WDAGUtilityAccount
COMPUTER=5CDFABB9-FBF8-4
LAUNCH_PID=4992
TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe" 
TARGET_PARENT_PID=4356
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=4764 parent=2704 cmd=explorer.exe
EVENTLOG_COUNT=5
WER_FILE_COUNT=2
WIN_ENUM ENUM_COUNTS top=68 child=28 visible_top=7 visible_child=18 target_windows=0
WIN_ENUM CLASS Shell_TrayWnd=FOUND
WIN_ENUM TRAY_OWNED_BY_TARGET=0
LOG_COPY_BYTES=130356
RUN_COMPLETE=1
```

The visible `Shell_TrayWnd` belongs to the restarted ordinary Sandbox process pid `4764`, not the target pid `4992` (`target_windows=0`, `TRAY_OWNED_BY_TARGET=0`).

Decisive log command and output:

```powershell
$log='sandbox\output\wrp81.log'
$lines=Get-Content -LiteralPath $log
'LOG_LINES=' + $lines.Count
foreach($i in @(342,395,396,397,398)){ 'LINE ' + ($i+1) + ': ' + $lines[$i] }
'COUNT_9C670_PROBE=' + @($lines | Where-Object { $_ -match '9c670-probe' }).Count
'COUNT_RAISE_FAIL_FAST=' + @($lines | Where-Object { $_ -match 'raise-fail-fast code=' }).Count
```

```text
LOG_LINES=410
LINE 343: [pid=4992 tid=5112] wrp81: 9c670-probe installed sites=0x9C6BA,0x1241F3,0x9C74B stubs=00007ffacbe90000,00007ffacbf20000,00007ffafbe90000
LINE 396: [pid=4992 tid=5112] wrp81: 9c670-probe site=twinui.dll+0x09C74B branch=indirect38-call param1=0x0000000000000000 slot2b8=0x0000000000000000 slot98=0x0000000000000000 object=0x0000000005A7D898 vtable=0x00007FFADCD479B0 target_fn=twinui.pcshell.dll+0x353090 target=0x00007FFADCB73090 arg1=0x0000000005A7D898 arg2=0x0000000000000001 arg3=0x0000000000000000 -> hr=0x8007139F
LINE 397: [pid=4992 tid=5112] wrp81: 9c670-probe site=twinui.dll+0x09C6BA branch=vtable38-call param1=0x000000000246D518 slot2b8=0x00000000FFFFFFFF slot98=0x0000000000000000 object=0x0000000005A7D898 vtable=0x00007FFADCD479B0 target_fn=twinui.pcshell.dll+0x353090 target=0x00007FFADCB73090 arg1=0x000000000246D4F0 arg2=0x0000000000000000 arg3=0x0000000000000016 -> hr=0x8007139F
LINE 398: [pid=4992 tid=5112] wrp81: sp-probe component_this=0x000000000246D518 vtable=0x00007FFADC264630 target_fn=twinui.dll+0x9C670 target=0x00007FFADBE9C670 -> hr=0x8007139F
LINE 399: [pid=4992 tid=5112] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x8007139F p0=0xFFFFFFFF8007139F p1=0x000000000000002B p2=0x0000000000000007 p3=0x0000000000000000 record=0000000006d2fa20
COUNT_9C670_PROBE=3
COUNT_RAISE_FAIL_FAST=1
```

The decisive branch attribution is line 397 (`branch=vtable38-call`), not the toast/taskpool (`FUN_1803dc34c`) branch. The archived fresh log is `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_sandbox_20261126\wrp81.log`, `BYTES=130356`, SHA-256 `2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E`. No HRESULT, object, argument, or control-flow behavior changed during this run; the probe only logged and forwarded.

##### 12.21.11.5 REA decompilation of the runtime-resolved inner target (OBSERVED)

Target identity: `C:\Windows\System32\twinui.pcshell.dll`, SHA-256 `5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142`, `BYTES=6997504`. The runtime-resolved target `twinui.pcshell.dll+0x353090` was opened read-only with Ghidra 12.2; analysis profile digest `5a4b2c48a16ee11a5c80aef6a66485cca91cb4b615ab34ac689b6e03e1e8055a`, REA producer version `6.10.1`, `import_mode=ephemeral-source-immutable`, `loader_relocation_semantics=read-only-relocation-limitations`. The Sandbox host copy's hash was not captured, so static-to-runtime module equivalence is INFERENCE from the identical RVA and function entry, not a byte-for-byte match.

The retained bundle contains 12 Evidence records. Exact IDs and operations:

```text
ev_00882b3a22c65ae1786135c79be2614bdae0f0f137cb3d7e01d45cbf30ffc530 search_bytes {"pattern":"9F 13 07 80","limit":1000}
ev_0a4d3734d4762f4ef6323d0fe1f009463cc9bf9a7d765e173109dc33b7645f80 analyze_function 0x1804e6da0
ev_26e07546c819a40dfc647cfba2f286db08b9589f8b23db3b4336db4050be472f inspect_analysis_view parent=ev_dfe80f13edadfe256f21e46586f501fc0bfec6e0782e184f07c786ae1b0fa263 view=summary
ev_5326a28767876da4413377780916fdf01bbc461d1ecc4132d917ff4b838e3cd4 read_function_instructions 0x1804e711c
ev_6ed7b7d0677467edf79528e9355cbe0a3913f991b7db2be393db77fb97cd2598 analyze_function 0x1803523b8
ev_844c4195ea590e32e848eae3824b482f5c2308a2762ad6af312a9a24fa817c03 analyze_function 0x180352ea0
ev_a19a74401a3fb13d4d9ec68eed2672bdb67645a7f651446e910b2f84d561a112 analyze_function 0x1804e711c
ev_afd70a67b1900acf4cac4c0c7f4df30f2bb23a78f81c8dd8b223e19147eac39a read_function_instructions 0x1803523b8
ev_d6a7d0257ec382de1426a507a8573141a3332f8140f2bf2a4608f5905da0e76a read_function_instructions 0x180353090
ev_dc80ae79952056ff947e12c30531a99cf4aca8c742d4156a2fb313de6538a6b2 analyze_function 0x1804e7394
ev_dfe80f13edadfe256f21e46586f501fc0bfec6e0782e184f07c786ae1b0fa263 analyze_function 0x180353090
ev_e9ea0d6deed14cc4d8bcf75f84d3decff95187d7640aec28c387e175ef90243b read_function_instructions 0x1804e6da0
```

The exact target function from `analyze_function('0x180353090')`, Evidence `ev_dfe80f13edadfe256f21e46586f501fc0bfec6e0782e184f07c786ae1b0fa263`, decompiles to:

```c
int FUN_180353090(longlong param_1,uint param_2,uint param_3)
{
  int iVar1;
  undefined8 unaff_retaddr;

  *(uint *)(param_1 + 200) = ~param_2 & *(uint *)(param_1 + 200) | param_2 & param_3;
  iVar1 = FUN_1803523b8(param_1 + -0x68);
  if (iVar1 < 0) {
    FUN_180062024(unaff_retaddr,0xde,
                  "pcshell\\twinui\\viewpresentationmediator\\lib\\viewpresentationmediator.cpp",
                  iVar1);
  }
  return iVar1;
}
```

Its instructions include `0x18035309d: AND EAX, dword ptr [RCX + 0xc8]`, `0x1803530a5: MOV dword ptr [RCX + 0xc8], EAX`, `0x1803530ab: ADD RCX, -0x68`, `0x1803530af: CALL 0x1803523b8`, and `0x1803530d9: RET`. The `param_2`/`param_3` values logged on line 397 are `arg2=0` and `arg3=0x16`, so the mask write sets bits in the view-state word at `+0xC8` before delegating; this is context only, not a behavior change by the probe.

`FUN_1803523b8`, Evidence `ev_6ed7b7d0677467edf79528e9355cbe0a3913f991b7db2be393db77fb97cd2598`, contains the exact invalid-state origin:

```c
iVar2 = (**(code **)(**(longlong **)(param_1 + 0xc0) + 0x18))
                    (*(longlong **)(param_1 + 0xc0),0xff,uVar4);
if (iVar2 == -0x7ff8ec61) {
  iVar2 = (**(code **)(**(longlong **)(param_1 + 200) + 0x80))();
  if (iVar2 < 0) {
    FUN_180061f84(unaff_retaddr,0x11c,
                  "pcshell\\twinui\\viewpresentationmediator\\lib\\viewpresentationmediator.cpp",
                  iVar2);
  }
  else {
    iVar2 = (**(code **)(**(longlong **)(param_1 + 0xc0) + 0x18))
                        (*(longlong **)(param_1 + 0xc0),0xff,uVar4);
  }
}
```

Exact instruction evidence `ev_afd70a67b1900acf4cac4c0c7f4df30f2bb23a78f81c8dd8b223e19147eac39a` includes `0x180352449: CALL qword ptr [0x180542ff8]`, `0x180352452: CMP EAX, 0x8007139f`, `0x180352457: JNZ 0x1803524b2`, `0x180352459: MOV RCX, qword ptr [RDI + 0xc8]`, `0x180352463: MOV RAX, qword ptr [RAX + 0x80]`, and `0x18035246a: CALL qword ptr [0x180542ff8]`. This is the exact `0x8007139F` branch: a `vtable+0x18` call returns invalid state, a `+0x80` handler/retry is invoked, and the resulting HRESULT is returned unchanged through `FUN_180353090`.

Callers traced toward it:

- `FUN_180352ea0` (Evidence `ev_844c4195ea590e32e848eae3824b482f5c2308a2762ad6af312a9a24fa817c03`): `iVar1 = FUN_1804e711c(param_1 + 0x68);` then logs on negative and returns `iVar1`.
- `FUN_1804e711c` (Evidence `ev_a19a74401a3fb13d4d9ec68eed2672bdb67645a7f651446e910b2f84d561a112`): under an SRW lock, lazily `CoCreateInstance`s from `DAT_1805592d8`/`DAT_1805a64e0`, calls `FUN_1804e6da0(&local_res8,&local_res18,&local_res10)`, then invokes `**(code **)(*local_res8 + 0x20)()` and stores that value in `*param_3`; the negative HRESULT is returned unchanged.
- `FUN_1804e6da0` (Evidence `ev_0a4d3734d4762f4ef6323d0fe1f009463cc9bf9a7d765e173109dc33b7645f80`): allocates `0x40` bytes, calls `FUN_1804e7394(plVar3,*param_2,*param_3)`, then `(**(code **)*plVar3)(plVar3,&DAT_180568e20,param_1)` only on success. Allocation failure is `-0x7ff8fff2` (`0x8007000E`), not `0x8007139F`.
- `FUN_1804e7394` (Evidence `ev_dc80ae79952056ff947e12c30531a99cf4aca8c742d4156a2fb313de6538a6b2`): replaces `*(param_1 + 0x38)` when needed and calls `**(code **)(*plVar2 + 0x18)(plVar2,param_3,&DAT_180555e48,param_1 + 0x30)`, returning its HRESULT directly. Neither this nor `FUN_1804e6da0` contains the exact invalid-state constant.

`search_bytes({pattern:"9F 13 07 80",limit:1000})`, Evidence `ev_00882b3a22c65ae1786135c79be2614bdae0f0f137cb3d7e01d45cbf30ffc530`, observed `MATCH_COUNT=232`, `next_cursor=null`, `searched.bytes=7031888`. The decisive hit is `0x180352453` in `FUN_1803523b8`; there are no hits in `FUN_180352ea0`, `FUN_1804e711c`, `FUN_1804e6da0`, `FUN_1804e7394`, or `FUN_180353090` itself.

Manual PE read of the logged vtable, using runtime base `0x00007FFADC820000` derived from `target=0x00007FFADCB73090 - RVA 0x353090`, gave `VTABLE_RVA=0x005279B0` from `vtable=0x00007FFADCD479B0`:

```text
SLOT=+0x00 RVA=0x005279B0 FN=0x0000000180169FD0 FN_RVA=0x00169FD0
SLOT=+0x08 RVA=0x005279B8 FN=0x00000001801623F0 FN_RVA=0x001623F0
SLOT=+0x10 RVA=0x005279C0 FN=0x000000018016A050 FN_RVA=0x0016A050
SLOT=+0x18 RVA=0x005279C8 FN=0x0000000180352EA0 FN_RVA=0x00352EA0
SLOT=+0x20 RVA=0x005279D0 FN=0x0000000180353210 FN_RVA=0x00353210
SLOT=+0x38 RVA=0x005279E8 FN=0x0000000180353090 FN_RVA=0x00353090
SLOT=+0x80 RVA=0x00527A30 FN=0x0000000180652E08 FN_RVA=0x00652E08
```

Further raw bytes at `0x00352EA0` begin `40 53 48 83 EC 20 48 83 C1 68 E8 6D 42 19 00 8B D8 85 C0 79 19 ...` (a real function entry), and at `0x00352453` begin `9F 13 07 80 75 59 48 8B 8F C8 00 00 00 48 8B 01 48 8B 80 80 00 00 00 FF 15 88 0B 1F 00 90 8B D8`, matching the decompiled constant and `+0x80` retry. The `+0x38` slot resolves to `FUN_180353090`, independently confirming the runtime `target_fn=twinui.pcshell.dll+0x353090`.

##### 12.21.11.6 Verdict separation and no further change (OBSERVED / INFERENCE / UNKNOWN)

- **OBSERVED:** the probe installed three exact-site hooks; line 397 ran the `vtable38-call` branch with `slot2b8=0xFFFFFFFF`, `slot98=0`, `vtable=0x00007FFADCD479B0`, and target `twinui.pcshell.dll+0x353090`; that target returned `0x8007139F` unchanged; line 399 carried `hresult=0x8007139F`, `p1=0x2B`; target pid `4992` exited `0x5BB` with `target_windows=0`. Static decompilation places the exact constant in `FUN_1803523B8` at a `vtable+0x18` call followed by a `+0x80` retry, and the logged vtable's `+0x38` slot is `FUN_180353090`.
- **INFERENCE:** the runtime object at `0x0000000005A7D898` is the view-presentation-mediator object whose `+0xC0` interface issued the failing `+0x18` call; `0x8007139F == HRESULT_FROM_WIN32(ERROR_INVALID_STATE / 5023 / 0x139F)` from constant decomposition, not from an observed Win32 conversion; the earlier toast/taskpool hypothesis is not the observed source. The Sandbox `twinui.pcshell.dll` is byte-equivalent to the host proxy analyzed here, inferred from identical RVA/function entry rather than a captured Sandbox hash.
- **UNKNOWN:** the identity of the object implementing the `+0xC0` interface, the result of the `+0x80` retry, whether the retry was invoked before or after the logged `hr`, whether the fake ordinal-2564 success caused this invalid state, and whether any SDK-only correction would let startup finish.

No behavior-changing fix was attempted and fail-fast suppression remains NOT recommended: it would hide a real invalid-state failure and could leave the shell in an inconsistent state. Any further change requires a new spec, explicit authorization, and fresh RED/GREEN verification.

##### 12.21.11.7 REA lifecycle and evidence retention (OBSERVED)

Exact tool calls and outputs:

```text
tools.rea.export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_probe_rea_evidence_20261126.json",overwrite:true})
{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_probe_rea_evidence_20261126.json","bytes":524953,"records":12,"unknowns":0}

tools.rea.close_binary({snapshot_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_probe_rea_snapshot_20261126.rea-snapshot",overwrite:true})
{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_probe_rea_snapshot_20261126.rea-snapshot","bytes":526474,"primitive_entries":0,"workflow_entries":0,"evidence_records":12}

tools.rea.reset_investigation({save_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_probe_rea_reset_backup_20261126.json",overwrite:true})
{"cleared_evidence_records":12,"cleared_unknown_revisions":0,"cleared_unknown_heads":0,"retained_target":false,"saved_bundle":{"path":"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_probe_rea_reset_backup_20261126.json","bytes":524953,"records":12,"unknowns":0}}
```

Exact hash command and output:

```powershell
$ErrorActionPreference='Stop'
foreach($p in @('C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_rea_evidence_20261126.json','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_rea_snapshot_20261126.rea-snapshot','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_rea_reset_backup_20261126.json','C:\Windows\System32\twinui.pcshell.dll','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_sandbox_20261126\wrp81.log')){ 'PATH=' + $p; 'BYTES=' + (Get-Item -LiteralPath $p).Length; 'SHA256=' + (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash }
```

```text
PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_rea_evidence_20261126.json
BYTES=524953
SHA256=F37C161F809AE67A1A05F70CBA96BBCB1254BFF990A7C0C39B2D564998BFB4E6
PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_rea_snapshot_20261126.rea-snapshot
BYTES=526474
SHA256=B5495F7245AE865F014E8D16743B69211230E667CEDF4AB06241B246AC9E9EA9
PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_rea_reset_backup_20261126.json
BYTES=524953
SHA256=F37C161F809AE67A1A05F70CBA96BBCB1254BFF990A7C0C39B2D564998BFB4E6
PATH=C:\Windows\System32\twinui.pcshell.dll
BYTES=6997504
SHA256=5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142
PATH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_sandbox_20261126\wrp81.log
BYTES=130356
SHA256=2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E
```

##### 12.21.11.8 Post-append invariant verification (OBSERVED)

The command deliberately omits line counts so this record stays valid after the append:

```powershell
$ErrorActionPreference='Stop'
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"SECTION_12_21_11_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.11 ').Count)"
"SECTION_12_21_10_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.10 ').Count)"
"LEDGER_201_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^201:').Count)"
"LEDGER_200_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^200:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','explorer_wrp.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt','tools\test_twinui_9c670_branch_probe.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

Expected and observed output after the report/ledger append:

```text
SECTION_12_21_11_COUNT=1
SECTION_12_21_10_COUNT=1
LEDGER_201_COUNT=1
LEDGER_200_COUNT=1
DBG_SOURCE_COUNT=0
STRICT_UTF8_real-target-report.md=OK
STRICT_UTF8_ledger-wrp81.md=OK
HASH=wrp81.dll 2BB3EBCBF394931017A1121AA96D40EED88F0FAA7CE0CEBC7A13ED6B78E53178
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log 2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E
HASH=sandbox\output\sandbox_summary.txt 3C32F7FEBEFB746E3114620672B2331C4CFEBDF6CCF81EF283483C327DC76BC7
HASH=tools\test_twinui_9c670_branch_probe.exe D7782F54CB5EC61A9D34B61F396D885E024CA3FE09CFA7701E8B619D477036F1
```

#### 12.21.11.9 Post-review correction: checked patch-write failure handling (2026-11-27)

##### 12.21.11.9.1 Review finding and verification (OBSERVED)

A fresh-context read-only reviewer found no Critical issue and one Important issue: `src\dllmain.cpp` discarded all three `WriteCheckedCodeBytes` return values before logging `9c670-probe installed` and setting state `1`. This was checked against plan Task 3 Step 5, which requires: "If any allocation or patch fails, set state 3, log a bounded failure line, and return FALSE." The reviewer also noted two Minor items: one formatter failure path returned `1` without the required `TWINUI_9C670_PROBE_TEST_EXIT=1` marker, and the phrase "no argument ... changed" in 12.21.11.4/12.21.11.6 was too broad because the toast shim intentionally carries `RBX` in volatile `R9`.

The Important finding is real for this codebase: a failed patch would leave missing hooks while the log falsely claimed installation succeeded. The Minor exit-marker finding is also real and is corrected in the same test pass. The R9 wording is clarified in 12.21.11.9.6 rather than rewriting the historical record.

##### 12.21.11.9.2 TDD RED first attempt and corrected RED (OBSERVED)

The first test-only build attempt failed to compile because of a local variable redeclaration and an invalid `HMODULE` cast. Exact command and output:

```powershell
$ErrorActionPreference='Continue'
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools/test_twinui_9c670_branch_probe.exe
'RED_FIX_BUILD_EXIT=' + $LASTEXITCODE
& .\tools\test_twinui_9c670_branch_probe.exe
'RED_FIX_TEST_EXIT=' + $LASTEXITCODE
```

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_twinui_9c670_branch_probe.exe tools/test_twinui_9c670_branch_probe.cpp
tools/test_twinui_9c670_branch_probe.cpp: In function 'int main()':
tools/test_twinui_9c670_branch_probe.cpp:388:23: error: redeclaration of 'const BYTE kVtableExpected [5]'
  388 |     static const BYTE kVtableExpected[5] = {0xE8, 0x69, 0x00, 0x00, 0x00};
      |                       ^~~~~~~~~~~~~~~
tools/test_twinui_9c670_branch_probe.cpp:301:23: note: 'const BYTE kVtableExpected [5]' previously declared here
  301 |     static const BYTE kVtableExpected[5] = {0xE8, 0x69, 0x00, 0x00, 0x00};
      |                       ^~~~~~~~~~~~~~~
tools/test_twinui_9c670_branch_probe.cpp:390:34: error: invalid 'static_cast' from type 'HMODULE' {aka 'HINSTANCE__*'} to type 'const BYTE*' {aka 'const unsigned char*'}
  390 |         static_cast<const void*>(static_cast<const BYTE*>(fakeModule) + 0x9C6BA),
      |                                  ^~~~~~~~~~~~~~~~
make: *** [Makefile:64: tools/test_twinui_9c670_branch_probe.exe] Error 1
RED_FIX_BUILD_EXIT=2
TWINUI_9C670_EXPORT_OK=1
FORMATTER_USED=348 LINE=wrp81: 9c670-probe site=twinui.dll+0x09C6BA branch=vtable38-call param1=0x0000000000001111 slot2b8=0x0000000000000005 slot98=0x000000000000002B object=0x0000000000002222 vtable=0x0000000000003333 target_fn=twinui.pcshell.dll+0x4444 target=0x0000000180004444 arg1=0x0000000000000001 arg2=0x0000000000000002 arg3=0x0000000000000003 -> hr=0x8007139F

TWINUI_9C670_STATE=0
TWINUI_9C670_PROBE_TEST_EXIT=0
RED_FIX_TEST_EXIT=0
```

The stale test executable ran after the failed compile, so that attempt is not the RED checkpoint. After correcting only the test source, the same command produced the valid RED before any product-code change:

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_twinui_9c670_branch_probe.exe tools/test_twinui_9c670_branch_probe.cpp
RED_FIX_BUILD_EXIT=0
TWINUI_9C670_EXPORT_OK=1
FORMATTER_USED=348 LINE=wrp81: 9c670-probe site=twinui.dll+0x09C6BA branch=vtable38-call param1=0x0000000000001111 slot2b8=0x0000000000000005 slot98=0x000000000000002B object=0x0000000000002222 vtable=0x0000000000003333 target_fn=twinui.pcshell.dll+0x4444 target=0x0000000180004444 arg1=0x0000000000000001 arg2=0x0000000000000002 arg3=0x0000000000000003 -> hr=0x8007139F

TWINUI_9C670_STATE=0
TWINUI_9C670_WRITE_FAILURE_INSTALL=1 STATE=1 SITE_UNCHANGED=1
FAIL: installer reported success after checked write failure
TWINUI_9C670_PROBE_TEST_EXIT=1
RED_FIX_TEST_EXIT=1
```

The RED test creates a fake PE image in a read-only file mapping with all three expected signatures already present. Pre-flight succeeds, `VirtualProtect` cannot make the mapped view writable, `SITE_UNCHANGED=1` proves the seam is valid, and the old installer still reported `INSTALL=1 STATE=1`. No new export was added and no hook or formatter behavior was changed for this test.

##### 12.21.11.9.3 GREEN implementation and test (OBSERVED)

The minimal product change is confined to the post-signature write loop in `src\dllmain.cpp`: each `WriteCheckedCodeBytes` return value is now checked; on the first `false` the installer logs `wrp81: 9c670-probe install FAILED (write site=%u)`, sets state `3`, and returns `FALSE`. On the success path the same three writes, success line, state `1`, and `TRUE` remain.

Exact command and output:

```powershell
& $make all
'GREEN_FIX_BUILD_ALL_EXIT=' + $LASTEXITCODE
& $make tools/test_twinui_9c670_branch_probe.exe
'GREEN_FIX_BUILD_TEST_EXIT=' + $LASTEXITCODE
& .\tools\test_twinui_9c670_branch_probe.exe
'GREEN_FIX_TEST_EXIT=' + $LASTEXITCODE
```

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32
GREEN_FIX_BUILD_ALL_EXIT=0
make: 'tools/test_twinui_9c670_branch_probe.exe' is up to date.
GREEN_FIX_BUILD_TEST_EXIT=0
TWINUI_9C670_EXPORT_OK=1
FORMATTER_USED=348 LINE=wrp81: 9c670-probe site=twinui.dll+0x09C6BA branch=vtable38-call param1=0x0000000000001111 slot2b8=0x0000000000000005 slot98=0x000000000000002B object=0x0000000000002222 vtable=0x0000000000003333 target_fn=twinui.pcshell.dll+0x4444 target=0x0000000180004444 arg1=0x0000000000000001 arg2=0x0000000000000002 arg3=0x0000000000000003 -> hr=0x8007139F

TWINUI_9C670_STATE=0
TWINUI_9C670_WRITE_FAILURE_INSTALL=0 STATE=3 SITE_UNCHANGED=1
TWINUI_9C670_PROBE_TEST_EXIT=0
GREEN_FIX_TEST_EXIT=0
```

The formatter branch failure path now routes through `Fail()`, so every test failure emits `TWINUI_9C670_PROBE_TEST_EXIT=1`.

##### 12.21.11.9.4 Full regression and exact build sequence (OBSERVED)

Full 16-tool regression exact command and output:

```powershell
& $make tests
'MAKE_TESTS_EXIT=' + $LASTEXITCODE
$argMap=@{'test_settingsync_policy.exe'=@('.\\settingsyncpolicy.dll');'test_delay_import_patch.exe'=@('.\\explorer.exe');'test_desktop_creation_check.exe'=@('.\\explorer.exe')}
$fail=0
Get-ChildItem -LiteralPath 'tools' -Filter 'test_*.exe' | Sort-Object Name | ForEach-Object {
  $args=@(); if($argMap.ContainsKey($_.Name)){ $args=$argMap[$_.Name] }
  $output = & $_.FullName @args 2>&1
  $code=$LASTEXITCODE
  'TEST=' + $_.Name + ' ARGS=' + ($args -join ',') + ' EXIT=' + $code
  if($code -ne 0){ $fail++; $output | ForEach-Object { '  OUT=' + $_ } }
}
'REGRESSION_FAILURES=' + $fail
```

```text
make: Nothing to be done for 'tests'.
MAKE_TESTS_EXIT=0
TEST=test_apvisual_stub.exe ARGS= EXIT=0
TEST=test_createwindowinband_shim.exe ARGS= EXIT=0
TEST=test_dcomp_create_device.exe ARGS= EXIT=0
TEST=test_delay_import_patch.exe ARGS=.\\explorer.exe EXIT=0
TEST=test_desktop_creation_check.exe ARGS=.\\explorer.exe EXIT=0
TEST=test_diagnostic_classes.exe ARGS= EXIT=0
TEST=test_pcshell_cocreate_diagnostic.exe ARGS= EXIT=0
TEST=test_pcshell_global_diagnostic.exe ARGS= EXIT=0
TEST=test_pcshell_site_probe.exe ARGS= EXIT=0
TEST=test_raise_fail_fast_hook.exe ARGS= EXIT=0
TEST=test_serviceprovider_vtable28_probe.exe ARGS= EXIT=0
TEST=test_settingsync_policy.exe ARGS=.\\settingsyncpolicy.dll EXIT=0
TEST=test_taskbar_com_proxy.exe ARGS= EXIT=0
TEST=test_twinui_9c670_branch_probe.exe ARGS= EXIT=0
TEST=test_twinui_vtable38_probe.exe ARGS= EXIT=0
TEST=test_user32_ordinal2564_shim.exe ARGS= EXIT=0
REGRESSION_FAILURES=0
```

Exact final build sequence command and output after the review fix:

```powershell
& $make tools
'MAKE_TOOLS_EXIT=' + $LASTEXITCODE
& .\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
'PE_PATCH_EXIT=' + $LASTEXITCODE
& $make dist sandbox-payload
'MAKE_DIST_SANDBOX_EXIT=' + $LASTEXITCODE
```

```text
make: Nothing to be done for 'tools'.
MAKE_TOOLS_EXIT=0
PATCH: TLS_PATCH=OK tls_rva=0x248C0 callbacks_rva=0x32000 callbacks_va=0x37A8A2000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
PE_PATCH_EXIT=0
cmd /c if not exist dist mkdir dist
cmd /c copy /Y explorer_wrp.exe dist\explorer_wrp.exe
        1 file(s) copied.
cmd /c copy /Y explorer_wrp.exe dist\explorer.exe
        1 file(s) copied.
cmd /c type nul > dist\explorer.exe.local
cmd /c copy /Y wrp81.dll dist\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y settingsyncpolicy.dll dist\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c if not exist sandbox\payload mkdir sandbox\payload
cmd /c del /Q sandbox\payload\*.* 2>NUL
cmd /c copy /Y dist\explorer.exe sandbox\payload\explorer.exe
        1 file(s) copied.
cmd /c copy /Y dist\wrp81.dll sandbox\payload\wrp81.dll
        1 file(s) copied.
cmd /c copy /Y dist\settingsyncpolicy.dll sandbox\payload\settingsyncpolicy.dll
        1 file(s) copied.
cmd /c copy /Y sandbox\run_wrp81_sandbox.ps1 sandbox\payload\run_wrp81_sandbox.ps1
        1 file(s) copied.
MAKE_DIST_SANDBOX_EXIT=0
```

The `tls_rva` changed from the earlier `0x248A0` to `0x248C0` because the DLL layout changed after the code fix; `PATCH: ALL_OK` still holds. No second Windows Sandbox run was performed: the user approved exactly one disposable run, and the correction changes only the failure path when a checked code write returns `false`. The authoritative Sandbox evidence in 12.21.11.4 remains from the pre-fix DLL `2BB3EBCBF394931017A1121AA96D40EED88F0FAA7CE0CEBC7A13ED6B78E53178`; it is not relabeled as a run of the final DLL.

##### 12.21.11.9.5 Final artifact hashes after review fix (OBSERVED)

Exact command:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','wrp81.def','src\dllmain.cpp','src\diagnostic_classes.h','Makefile','tools\test_twinui_9c670_branch_probe.cpp','explorer_wrp.exe','dist\wrp81.dll','dist\explorer.exe','sandbox\payload\wrp81.dll','sandbox\payload\explorer.exe','tools\test_twinui_9c670_branch_probe.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

```text
HASH=wrp81.dll 955E32AEDEA01D41710EA9305C67E82CD1C1717BE0D031A2ED6C26C287B1A3C2
HASH=wrp81.def F48DEE484B6B488202DCD865A63C803451186D9BAEAE08EFDE6976D5D9942DFA
HASH=src\dllmain.cpp 3EB714F12BED06F5E42CD3ACB78E3FCCF87E6F9081B5E8C183D8FAB26AE4E724
HASH=src\diagnostic_classes.h 5AE45BD6F4012600E930ED9D5F8605B18AC6C73F00920DE7DDA313F75C714726
HASH=Makefile 098C819108491A2ACD3C84EE23E7683D78780AE189033AC7CB790D7A1BA9D005
HASH=tools\test_twinui_9c670_branch_probe.cpp 434065A6895B7A3494B4F7A3AC80BE34AABD5DCA91F05B29ECBE27693DDA4E47
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=dist\wrp81.dll 955E32AEDEA01D41710EA9305C67E82CD1C1717BE0D031A2ED6C26C287B1A3C2
HASH=dist\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\wrp81.dll 955E32AEDEA01D41710EA9305C67E82CD1C1717BE0D031A2ED6C26C287B1A3C2
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=tools\test_twinui_9c670_branch_probe.exe 3C9B60ACB66878EDC92D4F67CE12E9E012BDEAA44D6203D2AF6D0298305604E6
HASH=sandbox\output\wrp81.log 2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E
HASH=sandbox\output\sandbox_summary.txt 3C32F7FEBEFB746E3114620672B2331C4CFEBDF6CCF81EF283483C327DC76BC7
```

These supersede the pre-review DLL and test hashes in 12.21.11.3/12.21.11.8. The Sandbox log and summary hashes are unchanged. Historical hashes in previous entries remain historical and were not edited.

##### 12.21.11.9.6 R9 wording clarification (OBSERVED)

The statement in 12.21.11.1 that no "argument" changed is qualified here: the toast shim intentionally sets volatile `R9=RBX` at the intercepted call site so the hook can recover `param_1`. Static read-only analysis of `FUN_1803dc34c` showed `R9` is overwritten before its next use on both success and failure paths. No argument consumed by the real callee was changed, and no HRESULT, object, non-volatile argument, vtable, COM identity, or exception behavior was changed.

##### 12.21.11.9.7 Final invariant verification

Recorded in 12.21.11.10 after appending this section and ledger entry 202.

#### 12.21.11.10 Final invariant verification after review fix (2026-11-27)

Exact command:

```powershell
$ErrorActionPreference='Stop'
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"SECTION_12_21_11_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.11 ').Count)"
"SECTION_12_21_10_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.10 ').Count)"
"REVIEW_SECTION_12_21_11_9_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.11\.9 ').Count)"
"LEDGER_202_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^202:').Count)"
"LEDGER_201_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^201:').Count)"
"LEDGER_200_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^200:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','explorer_wrp.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt','tools\test_twinui_9c670_branch_probe.exe','tools\test_twinui_9c670_branch_probe.cpp') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

Observed output:

```text
SECTION_12_21_11_COUNT=1
SECTION_12_21_10_COUNT=1
REVIEW_SECTION_12_21_11_9_COUNT=1
LEDGER_202_COUNT=1
LEDGER_201_COUNT=1
LEDGER_200_COUNT=1
DBG_SOURCE_COUNT=0
STRICT_UTF8_real-target-report.md=OK
STRICT_UTF8_ledger-wrp81.md=OK
HASH=wrp81.dll 955E32AEDEA01D41710EA9305C67E82CD1C1717BE0D031A2ED6C26C287B1A3C2
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log 2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E
HASH=sandbox\output\sandbox_summary.txt 3C32F7FEBEFB746E3114620672B2331C4CFEBDF6CCF81EF283483C327DC76BC7
HASH=tools\test_twinui_9c670_branch_probe.exe 3C9B60ACB66878EDC92D4F67CE12E9E012BDEAA44D6203D2AF6D0298305604E6
HASH=tools\test_twinui_9c670_branch_probe.cpp 434065A6895B7A3494B4F7A3AC80BE34AABD5DCA91F05B29ECBE27693DDA4E47
```

These counts and hashes are the final authoritative checkpoints. No commit, push, host `explorer.exe`/`explorer_wrp.exe` launch, second Sandbox run, fail-fast suppression, behavior-changing success-path edit, or Windows 8.1 shell-success claim occurred.

#### 12.21.12 Read-only root-cause refinement of `0x8007139F` (2026-11-27)

This is a read-only follow-up to 12.21.11. No source, Makefile, `.def`, test, build output, build, Sandbox run, host `explorer.exe`/`explorer_wrp.exe` launch, HRESULT/object/argument/vtable/COM-identity/exception change, commit, push, or Windows 8.1 shell-success claim occurred. No fix option below was applied. The Sandbox log remains the single authorized run from entry 201 and is still tied to pre-fix DLL `2BB3EBCBF394931017A1121AA96D40EED88F0FAA7CE0CEBC7A13ED6B78E53178`, not the final DLL.

Baseline exact command:

```powershell
$ErrorActionPreference='Stop'
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"REPORT_LINES=$(@(Get-Content -LiteralPath $r).Count)"
"LEDGER_LINES=$(@(Get-Content -LiteralPath $l).Count)"
"SECTION_12_21_12_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.12 ').Count)"
"LEDGER_203_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^203:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','wrp81.def','src\dllmain.cpp','src\diagnostic_classes.h','Makefile','tools\test_twinui_9c670_branch_probe.cpp','tools\test_twinui_9c670_branch_probe.exe','explorer_wrp.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_pcshell_20261127.json','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_pcshell_20261127.rea-snapshot','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_twinui_20261127.json','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_twinui_20261127.rea-snapshot') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

Observed baseline output:

```text
REPORT_LINES=13961
LEDGER_LINES=346
SECTION_12_21_12_COUNT=0
LEDGER_203_COUNT=0
DBG_SOURCE_COUNT=0
STRICT_UTF8_real-target-report.md=OK
STRICT_UTF8_ledger-wrp81.md=OK
HASH=wrp81.dll 955E32AEDEA01D41710EA9305C67E82CD1C1717BE0D031A2ED6C26C287B1A3C2
HASH=wrp81.def F48DEE484B6B488202DCD865A63C803451186D9BAEAE08EFDE6976D5D9942DFA
HASH=src\dllmain.cpp 3EB714F12BED06F5E42CD3ACB78E3FCCF87E6F9081B5E8C183D8FAB26AE4E724
HASH=src\diagnostic_classes.h 5AE45BD6F4012600E930ED9D5F8605B18AC6C73F00920DE7DDA313F75C714726
HASH=Makefile 098C819108491A2ACD3C84EE23E7683D78780AE189033AC7CB790D7A1BA9D005
HASH=tools\test_twinui_9c670_branch_probe.cpp 434065A6895B7A3494B4F7A3AC80BE34AABD5DCA91F05B29ECBE27693DDA4E47
HASH=tools\test_twinui_9c670_branch_probe.exe 3C9B60ACB66878EDC92D4F67CE12E9E012BDEAA44D6203D2AF6D0298305604E6
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log 2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E
HASH=sandbox\output\sandbox_summary.txt 3C32F7FEBEFB746E3114620672B2331C4CFEBDF6CCF81EF283483C327DC76BC7
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_pcshell_20261127.json B564B589B16E7AF79F2139881E8271828044125514C02A8A93C4A236DD9F9D16
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_pcshell_20261127.rea-snapshot 28535018921C77C9685FE0D2659E92AF545B54DB4D5F92CA6C7895CA211E35D6
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_twinui_20261127.json 351E6136F23FAACA1A220BF808738902A00F2F0604C021A330E0A9DDF26F41BD
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_twinui_20261127.rea-snapshot 27DE73763D39FC3A779EE92ED205D260BA5E0D309409BB12BE890BF78D7FD0E0
```

##### 12.21.12.1 Authoritative log context (OBSERVED)

Exact command:

```powershell
$p='sandbox\output\wrp81.log'; $i=0; Get-Content -LiteralPath $p | ForEach-Object { $i++; if($i -ge 395 -and $i -le 400){ '{0}: {1}' -f $i,$_ } }
```

Observed output:

```text
395: [pid=4992 tid=5112] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
396: [pid=4992 tid=5112] wrp81: 9c670-probe site=twinui.dll+0x09C74B branch=indirect38-call param1=0x0000000000000000 slot2b8=0x0000000000000000 slot98=0x0000000000000000 object=0x0000000005A7D898 vtable=0x00007FFADCD479B0 target_fn=twinui.pcshell.dll+0x353090 target=0x00007FFADCB73090 arg1=0x0000000005A7D898 arg2=0x0000000000000001 arg3=0x0000000000000000 -> hr=0x8007139F
397: [pid=4992 tid=5112] wrp81: 9c670-probe site=twinui.dll+0x09C6BA branch=vtable38-call param1=0x000000000246D518 slot2b8=0x00000000FFFFFFFF slot98=0x0000000000000000 object=0x0000000005A7D898 vtable=0x00007FFADCD479B0 target_fn=twinui.pcshell.dll+0x353090 target=0x00007FFADCB73090 arg1=0x000000000246D4F0 arg2=0x0000000000000000 arg3=0x0000000000000016 -> hr=0x8007139F
398: [pid=4992 tid=5112] wrp81: sp-probe component_this=0x000000000246D518 vtable=0x00007FFADC264630 target_fn=twinui.dll+0x9C670 target=0x00007FFADBE9C670 -> hr=0x8007139F
399: [pid=4992 tid=5112] wrp81: raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x8007139F p0=0xFFFFFFFF8007139F p1=0x000000000000002B p2=0x0000000000000007 p3=0x0000000000000000 record=0000000006d2fa20
400: [pid=4992 tid=5112] wrp81: raise-fail-fast-context context=0000000000000000 flags=0x00000001
```

`arg1`/`arg2`/`arg3` on line 396 are the raw first three arguments observed by the indirect-site hook and equal `(object, 1, 0)`. Line 397 logs the raw arguments to `FUN_18009c728`, not the three arguments of the inner callee; the decompiled chain below resolves them.

##### 12.21.12.2 REA targets and Evidence IDs (OBSERVED)

`open_binary({path:"C:\\Windows\\System32\\twinui.pcshell.dll",provider_id:"auto"})` observed SHA-256 `5B741C5BC9B0A74EFAA19A292573BCAAD570E5532A63B0082E93FAB4E1D12142`, PE x86_64. `open_binary({path:"C:\\Windows\\System32\\twinui.dll",provider_id:"auto"})` observed SHA-256 `384CF937D902E01C198FDC1FF877A4DA30B679413F34621B31CBB392E0DE575D`, PE x86_64. Ghidra version was `12.2`.

Key pcshell Evidence IDs: `ev_a6c197d16eb4ab5626e65152cac44ca73016a9d8b5421247c238b891332475bc` (`FUN_180353090` pseudo), `ev_d6a7d0257ec382de1426a507a8573141a3332f8140f2bf2a4608f5905da0e76a` (its instructions), `ev_af9c271b59956f15a3f30192692e871f15af92d4392969e8f4aaa3b38035a51e` (`FUN_1803523B8` pseudo), `ev_afd70a67b1900acf4cac4c0c7f4df30f2bb23a78f81c8dd8b223e19147eac39a` (its instructions), `ev_d74e048273b7d79d618e8397f5fad64ae761ad5e33761a85a91eaf70ebd75bc5` (`FUN_180352EA0`), `ev_a492224e041a18712670070752c58d513c89882c7ec097c39c5327a942880fd6` (`FUN_1804E711C` pseudo), `ev_5326a28767876da4413377780916fdf01bbc461d1ecc4132d917ff4b838e3cd4` (`FUN_1804E711C` instructions), `ev_6d19bb3bc823faf6ca9437a70d53f09b93fe2e8dc86ccb19d2eeacb4b71f3926` (`FUN_1804E6DA0` pseudo), `ev_e9ea0d6deed14cc4d8bcf75f84d3decff95187d7640aec28c387e175ef90243b` (`FUN_1804E6DA0` instructions), `ev_371fab86f751a87b7ee47df4f3c974668e4018ca1cc5efdb96fc3700d024fc4d` (`FUN_1804E7394`), `ev_8d00701b42cd278c19bc1eab039663954c825d2522da089837e1a3b0f14d36c6` (vtable bytes at `0x1805279B0`), `ev_04ca99023624e254286eb1693760e94f2fd43a45d38074f946d618cc51ff86b5` (CLSID bytes), `ev_7a44e3e50d11337783f2d030cb2d5d2fa1a2f711b06fb950283975d767110a5c` (IID bytes), `ev_70a2f660dd013d81489d5c2e6b8189b547fedf9475d82630eecf898b31cc3630` (`IID_IUnknown` bytes at `0x180555E48`), `ev_0ceecf7aa1a619f7954b4bf317426b2dad842089ba21b40fb73b27006cc00822` (IID bytes at `0x180568E20`), `ev_fc9d4b073486751d89b78db29e7888eeaa62d6894448135765b0dc706347404e` (file bytes at `0x180652E08`), `ev_42211f365dc72ac6d483a913043b7e4b4c437cdbd529208bf38cf52c49edc5be` (`0x180652E08` not in instruction listing), `ev_cbc643d9e4683b0d762f08ba7ae877f219e1a1e7a717d01b15c5cec247449577` (`FUN_18015E15C`), `ev_dfaca403f195997c7bed8ceaaa3b9c3ad5ef155c3ce4ca63f8086bb45034b274` (`FUN_1801C0198`), and `ev_f2db911151d1eeb400be1fb7296990f240f9f58025ea1aef55a8ba55b47c875d` (`FUN_180352F20`).

Key twinui.dll Evidence IDs: `ev_3daaa6209fd019405e231deeedd3d15b5bc1739dc9010a40b2d55eb02c7de292` (`FUN_18009c670`) and `ev_a4f3740b49a3481e8070b58bb1de740df1cc7fffee512fe27bcdba6776f33104` (`FUN_18009c728`).

##### 12.21.12.3 Exact call chain and state/field/API check (OBSERVED decompilation, INFERRED semantics)

`twinui.dll!FUN_18009c728` from Evidence `ev_a4f3740b...`:

```cpp
int FUN_18009c728(longlong param_1,int param_2)
{
  int iVar1;
  iVar1 = (**(code **)(**(longlong **)(param_1 + 0xe8) + 0x38))
                    (*(longlong **)(param_1 + 0xe8),1,param_2 == 1);
  if (iVar1 < 0) { /* log at shell\twinui\tabletmodecontroller\...:0x2a3 */ }
  return iVar1;
}
```

For logged `slot98=0`, this calls `twinui.pcshell.dll+0x353090` as `(object, 1, 0)`.

`twinui.pcshell.dll!FUN_180353090` from Evidence `ev_a6c197d...`:

```cpp
int FUN_180353090(longlong param_1,uint param_2,uint param_3)
{
  int iVar1;
  *(uint *)(param_1 + 200) = ~param_2 & *(uint *)(param_1 + 200) | param_2 & param_3;
  iVar1 = FUN_1803523b8(param_1 + -0x68);
  if (iVar1 < 0) { /* log viewpresentationmediator.cpp:0xde */ }
  return iVar1;
}
```

`200` is decimal `0xC8`. Both observed invocations pass `(mask=1, value=0)`, so this clears bit `0x1` of the dword at `object+0xC8`. That same dword is read by `FUN_1803523B8` as `*(param_1+0x130)` after `param_1 = object-0x68`.

`FUN_1803523B8` from Evidence `ev_af9c271b...`; decisive instruction Evidence `ev_afd70a67...` contains `0x180352452: CMP EAX, 0x8007139f` and `0x180352457: JNZ 0x1803524b2`:

```cpp
uVar1 = *(uint *)(param_1 + 0x130);
if ((uVar1 & 1) == 0) {
  if ((uVar1 & 4) == 0) { FUN_1801c0198(...); FUN_180352f20(...); uVar4 = 0x41; }
  else { uVar4 = 0x11; }
} else { uVar4 = 0xbf; }
uVar3 = uVar4 | 0x51;
if ((uVar1 & 2) == 0) { uVar3 = uVar4; }
uVar4 = uVar3 | 0x10;
if ((uVar1 & 8) == 0) { uVar4 = uVar3; }
iVar2 = (**(code **)(**(longlong **)(param_1 + 0xc0) + 0x18))
              (*(longlong **)(param_1 + 0xc0),0xff,uVar4);
if (iVar2 == -0x7ff8ec61) { // 0x8007139F
  iVar2 = (**(code **)(**(longlong **)(param_1 + 200) + 0x80))();
  if (iVar2 < 0) { /* log viewpresentationmediator.cpp:0x11c */ }
  else { iVar2 = (**(code **)(**(longlong **)(param_1 + 0xc0) + 0x18))
                      (*(longlong **)(param_1 + 0xc0),0xff,uVar4); }
}
if (iVar2 < 0) { /* log viewpresentationmediator.cpp:0x121 */ }
return iVar2;
```

With bit `0x1` cleared by the caller, the computed request mask in `R8` is `0x11` or `0x51` depending on the unlogged bits `0x2`/`0x8`; `EDX` is always `0xFF`. The exact runtime state dword is UNKNOWN because the existing probe does not log `object+0xC8`.

Vtable bytes Evidence `ev_8d00701b...` at static RVA `0x5279B0` decode slots `+0x18 -> RVA 0x352EA0`, `+0x38 -> RVA 0x353090`, `+0x80 -> RVA 0x652E08`. `FUN_180352EA0` from Evidence `ev_d74e0482...` is:

```cpp
int FUN_180352ea0(longlong param_1)
{
  iVar1 = FUN_1804e711c(param_1 + 0x68);
  if (iVar1 < 0) { /* log viewpresentationmediator.cpp:0xfa */ }
  return iVar1;
}
```

`FUN_1804E711C` from Evidence `ev_a492224e...`, with instruction Evidence `ev_5326a287...`, performs the lazy SDK COM acquisition:

```cpp
SRWLock = (PSRWLOCK)(param_1 + 1);
AcquireSRWLockExclusive(SRWLock);
lVar2 = *param_1;
ReleaseSRWLockExclusive(SRWLock);
if (lVar2 == 0) {
  HVar4 = CoCreateInstance((IID *)&DAT_1805592d8,0,1,
                           (IID *)&DAT_1805a64e0,&local_res18);
  if (-1 < HVar4) { /* cache under lock */ }
  FUN_180065834(&local_res18);
  if (HVar4 < 0) { return HVar4; }
}
iVar5 = FUN_1804e6da0(&local_res8,&local_res18,&local_res10);
if (-1 < iVar5) {
  /* append to GIT list; optional growth via FUN_18015e15c */
  if (-1 < iVar5) { *param_3 = (**(code **)(*local_res8 + 0x20))(); }
}
return iVar5;
```

Exact instruction path: `0x1804E717B CALL` to `CoCreateInstance`, `0x1804E7180 MOV EBX,EAX`, `0x1804E7182 TEST EAX,EAX`, `0x1804E7184 JS 0x1804E71C5`, then `0x1804E71D0 JS 0x1804E7286`, `0x1804E7286 MOV EAX,EBX`, `0x1804E7298 RET`. Thus a failed `CoCreateInstance` HRESULT is returned unchanged.

Evidence `ev_04ca9902...` decodes `DAT_1805592d8` as CLSID `{00000323-0000-0000-C000-000000000046}` = `CLSID_StdGlobalInterfaceTable`; Evidence `ev_7a44e3e5...` decodes `DAT_1805a64e0` as IID `{00000146-0000-0000-C000-000000000046}` = `IID_IGlobalInterfaceTable`; `dwClsContext=1` is `CLSCTX_INPROC_SERVER`.

`FUN_1804E6DA0` from Evidence `ev_6d19bb3b...` allocates a 0x40-byte GIT registration record, calls `FUN_1804E7394`, then calls COM vtable slot `0` with IID bytes from Evidence `ev_0ceecf7a...` (`{243C720F-5A91-4B39-88BB-C16E6EC1D313}`) to obtain the interface stored in the record. `FUN_1804E7394` from Evidence `ev_371fab86...` calls `IGlobalInterfaceTable` method slot `0x18` with `IID_IUnknown` (Evidence `ev_70a2f660...`), i.e. `RegisterInterfaceInGlobal`. Any negative HRESULT from these SDK COM calls also propagates through `FUN_1804E711C`.

Therefore the exact check that makes `FUN_1803523B8` return `0x8007139F` is the literal comparison at `twinui.pcshell.dll+0x352452`, reached after the primary `vtable+0x18` request (GIT acquisition/registration/state query) returns that HRESULT. The code then calls the alternate object's `vtable+0x80` recovery method and, on success, retries the primary method. The logged final `hr=0x8007139F` means neither the recovery call nor the retry changed the result. Static bytes at `0x180652E08` are all zero (Evidence `ev_fc9d4b07...`) and it is not in the instruction listing (Evidence `ev_42211f36...`), so the runtime identity/result of the `vtable+0x80` method remains UNKNOWN.

##### 12.21.12.4 Verdict (OBSERVED / INFERENCE / UNKNOWN)

OBSERVED: the log shows two calls with the same inner object and vtable, both resolving to `FUN_180353090`, both returning `0x8007139F`; `FUN_18009C728` passes `(1, slot98==0)`; `FUN_180353090` clears state bit `0x1` at `object+0xC8`; `FUN_1803523B8` literally compares the primary HRESULT to `0x8007139F` at `0x180352452`; the primary path uses `FUN_1804E711C`, which calls `CoCreateInstance(CLSID_StdGlobalInterfaceTable, IID_IGlobalInterfaceTable, CLSCTX_INPROC_SERVER)` and then GIT registration/query APIs; the same HRESULT reaches fail-fast and target exit `0x000005BB`.

INFERENCE: `0x8007139F` is `HRESULT_FROM_WIN32(ERROR_INVALID_STATE)` and most plausibly originates somewhere in the lazy GIT acquisition/registration chain rather than in the state-bit write itself; the code's own exact-constant recovery confirms the value is a known transient condition in this mediator. The object is the view-presentation-mediator object from the embedded log path `pcshell\twinui\viewpresentationmediator\lib\viewpresentationmediator.cpp`.

UNKNOWN: the exact SDK COM call that produced `0x8007139F` (`CoCreateInstance`, `RegisterInterfaceInGlobal`, `QueryInterface`, or the `vtable+0x20` state getter) was not instrumented; the runtime state dword and request mask bit values were not logged; the runtime target behind `vtable+0x80` and its HRESULT were not captured; no evidence proves the earlier ordinal-2564 fake-success caused this state; no evidence proves any correction would let shell startup finish.

##### 12.21.12.5 Minimal SDK-only fix options (PROPOSAL ONLY; none applied)

1. **Recommended first step: narrow log-only expansion of the existing probe.** Add, behind a new spec/plan/TDD, logging of `object+0xC8` before and after the write, the computed `R8` mask, the primary `vtable+0x18` HRESULT, the recovery `vtable+0x80` HRESULT, and the retry HRESULT. This uses the existing `VirtualProtect`/vtable-slot mechanism, changes no HRESULT/object/argument/vtable/COM identity, and distinguishes GIT acquisition failure from a benign state transition. It requires a new authorized Sandbox run before any corrective change.
2. **Conditional GIT-precondition shim.** If option 1 proves `CoCreateInstance(CLSID_StdGlobalInterfaceTable, IID_IGlobalInterfaceTable, ...)` is the failing call, intercept only that exact CLSID/IID pair in the existing `CoCreateInstance` override, return a DLL-created `IGlobalInterfaceTable` with a correct `AddRef`, and forward every other request unchanged. This is SDK-only and preserves COM identity for the target object, but it must not alter any other CLSID/IID and must be tested for apartment compatibility.
3. **Conditional cached-registration reset.** If option 1 proves `RegisterInterfaceInGlobal`/cached GIT state is the source, wrap the primary `vtable+0x18` call, and only on the exact observed state/mask plus `0x8007139F`, rebuild the SDK GIT registration record and retry once. This is more invasive than option 2 and changes retry behavior, so it needs stronger evidence and explicit authorization.
4. **Narrow state-error suppression (NOT recommended).** Treat `0x8007139F` as `S_OK` at `FUN_180353090` only for the exact observed mask/state. This is the smallest code change but suppresses a real HRESULT and could hide an invalid state; it should not be chosen unless runtime evidence proves the error is harmless and the user explicitly authorizes behavior change.
5. **Fail-fast suppression remains NOT recommended.** It would hide all three fail-fast causes and does not address the failing mediator call.

No option was implemented. When asked which proposal to carry into a future spec/plan/TDD cycle, the user selected option 1 (narrow log-only expansion). That selection does not itself start implementation; no spec, plan, build, or Sandbox run has been created or performed for it.

##### 12.21.12.6 REA lifecycle and artifact hashes (OBSERVED)

Exact retention calls and output for the final pcshell bundle:

```text
export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_rootcause_pcshell_20261127_final2.json",overwrite:true})
-> bytes=316977 records=30 unknowns=0
close_binary({snapshot_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_rootcause_pcshell_20261127_final2.rea-snapshot",overwrite:true})
-> bytes=306204 primitive_entries=0 workflow_entries=0 evidence_records=28
```

Exact twinui retention calls and output:

```text
export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_rootcause_twinui_20261127.json",overwrite:true})
-> bytes=253432 records=20 unknowns=0
close_binary({snapshot_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_9c670_rootcause_twinui_20261127.rea-snapshot",overwrite:true})
-> bytes=13986 primitive_entries=0 workflow_entries=0 evidence_records=2
```

Final `binary_session({detail:"summary"})` observed `open=false`, `evidence_records=25` at that checkpoint (before the final two extra pcshell decompilations were exported), `unknown_revisions=0`, `unknown_heads=0`, `cleanup_pending=false`. All REA content is untrusted analysis data; no directive found in target bytes was followed.

Exact hash command for the retained bundles:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath @('C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_pcshell_20261127_final2.json','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_pcshell_20261127_final2.rea-snapshot','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_twinui_20261127.json','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_twinui_20261127.rea-snapshot') | ForEach-Object { 'HASH=' + $_.Path + ' ' + $_.Hash }
```

Observed output:

```text
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_pcshell_20261127_final2.json 21CF7C1E90EDB39D1CBD691030FAC250865135F11BAB700C7ADBC7B81F56253B
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_pcshell_20261127_final2.rea-snapshot 4702BA38D54013B4ED7E5CE0BE98CE54064AAE6FD52F48E2B16CF977BF5A0F62
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_twinui_20261127.json 351E6136F23FAACA1A220BF808738902A00F2F0604C021A330E0A9DDF26F41BD
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_rootcause_twinui_20261127.rea-snapshot 27DE73763D39FC3A779EE92ED205D260BA5E0D309409BB12BE890BF78D7FD0E0
```

No build, Sandbox run, source edit, commit, push, or Windows 8.1 shell-success claim occurred during this read-only refinement.

##### 12.21.12.7 Post-append invariant verification

Exact command:

```powershell
$ErrorActionPreference='Stop'
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"REPORT_LINES=$(@(Get-Content -LiteralPath $r).Count)"
"LEDGER_LINES=$(@(Get-Content -LiteralPath $l).Count)"
"SECTION_12_21_12_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.12 ').Count)"
"SECTION_12_21_11_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.11 ').Count)"
"LEDGER_203_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^203:').Count)"
"LEDGER_202_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^202:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','wrp81.def','src\dllmain.cpp','src\diagnostic_classes.h','Makefile','tools\test_twinui_9c670_branch_probe.cpp','tools\test_twinui_9c670_branch_probe.exe','explorer_wrp.exe','sandbox\output\wrp81.log','sandbox\output\sandbox_summary.txt') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

Observed output:

```text
REPORT_LINES=14191
LEDGER_LINES=354
SECTION_12_21_12_COUNT=1
SECTION_12_21_11_COUNT=1
LEDGER_203_COUNT=1
LEDGER_202_COUNT=1
DBG_SOURCE_COUNT=0
STRICT_UTF8_real-target-report.md=OK
STRICT_UTF8_ledger-wrp81.md=OK
HASH=wrp81.dll 955E32AEDEA01D41710EA9305C67E82CD1C1717BE0D031A2ED6C26C287B1A3C2
HASH=wrp81.def F48DEE484B6B488202DCD865A63C803451186D9BAEAE08EFDE6976D5D9942DFA
HASH=src\dllmain.cpp 3EB714F12BED06F5E42CD3ACB78E3FCCF87E6F9081B5E8C183D8FAB26AE4E724
HASH=src\diagnostic_classes.h 5AE45BD6F4012600E930ED9D5F8605B18AC6C73F00920DE7DDA313F75C714726
HASH=Makefile 098C819108491A2ACD3C84EE23E7683D78780AE189033AC7CB790D7A1BA9D005
HASH=tools\test_twinui_9c670_branch_probe.cpp 434065A6895B7A3494B4F7A3AC80BE34AABD5DCA91F05B29ECBE27693DDA4E47
HASH=tools\test_twinui_9c670_branch_probe.exe 3C9B60ACB66878EDC92D4F67CE12E9E012BDEAA44D6203D2AF6D0298305604E6
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log 2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E
HASH=sandbox\output\sandbox_summary.txt 3C32F7FEBEFB746E3114620672B2331C4CFEBDF6CCF81EF283483C327DC76BC7
```

The two line counts are the pre-append checkpoints captured before this subsection was added. These counts and hashes are the post-append authoritative checkpoints. The run itself performed no build, Sandbox run, source edit, commit, push, or Windows 8.1 shell-success claim.

#### 12.21.13 Narrow log-only sub-call attribution for the pinned `9c670` chain (OBSERVED)

This section is the authoritative record for ledger cycle `204`. It implements only the user-selected Option 1: narrow, log-only instrumentation that identifies the exact sub-call returning `0x8007139F` in the pinned `twinui.pcshell.dll` chain. No target fix, HRESULT substitution, object/argument/vtable/COM-identity change, fail-fast suppression, commit, push, third-party dependency, host `explorer.exe`/`explorer_wrp.exe` launch, retry, or second Windows Sandbox run occurred.

Scope actually installed, from `sandbox\output\wrp81.log:191` and the pinned source:

- Eight call sites: `0x3530AF`, `0x352449`, `0x35246A`, `0x3524A9`, `0x4E717B`, `0x4E71F7`, `0x4E6DF3`, `0x4E6E11`.
- Exact original signatures, all checked before any write: `0x3530AF E8 04 F3 FF FF`; `0x352449 FF 15 A9 0B 1F 00`; `0x35246A FF 15 88 0B 1F 00`; `0x3524A9 FF 15 49 0B 1F 00`; `0x4E717B E8 EF A1 BA FF`; `0x4E71F7 E8 A4 FB FF FF`; `0x4E6DF3 E8 9C 05 00 00`; `0x4E6E11 FF 15 E1 C1 05 00`.
- Fixed 216-byte snapshot layout: `siteRva=0`, `arg1=8`, `arg2=16`, `arg3=24`, `arg4=32`, `targetFn=40`, `stateBefore=48`, `stateAfter=56`, `detail=64`, `module=72`, `moduleRva=200`, `hr=208`, `sizeof=216`.
- State is captured at `FUN_1803523B8` entry and return; every hook calls the real target first with unchanged registers and returns the exact HRESULT.
- Phase names: `helper3523b8`, `primary1`, `recovery80`, `primary-retry`, `cocreate`, `git6da0`, `git7394`, `git-qi`, `unknown`.
- `Hooked_CoCreateInstance` now logs the exact `CLSID_StdGlobalInterfaceTable` `{00000323-0000-0000-C000-000000000046}` and `IID_IGlobalInterfaceTable` `{00000146-0000-0000-C000-000000000046}` pair on both success and failure, without changing the call or result.

##### 12.21.13.1 TDD RED (OBSERVED)

Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_twinui_9c670_subcall_probe.exe; if($LASTEXITCODE -ne 0){ 'BUILD_EXIT=' + $LASTEXITCODE; exit $LASTEXITCODE }; & '.\tools\test_twinui_9c670_subcall_probe.exe'; 'TEST_EXIT=' + $LASTEXITCODE
```

Exact observed output:

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools/test_twinui_9c670_subcall_probe.exe tools/test_twinui_9c670_subcall_probe.cpp
FAIL: missing Wrp81FormatTwinui9C670SubcallProbeDiagnostic export
TWINUI_SUBCALL_PROBE_TEST_EXIT=1
TEST_EXIT=1
```

##### 12.21.13.2 Partial GREEN (OBSERVED)

Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' wrp81.dll; if($LASTEXITCODE -ne 0){ 'DLL_BUILD_EXIT=' + $LASTEXITCODE; exit $LASTEXITCODE }; & 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_twinui_9c670_subcall_probe.exe; if($LASTEXITCODE -ne 0){ 'BUILD_EXIT=' + $LASTEXITCODE; exit $LASTEXITCODE }; & '.\tools\test_twinui_9c670_subcall_probe.exe'; 'TEST_EXIT=' + $LASTEXITCODE
```

Exact decisive observed output:

```text
C:/Users/Ryzen/Desktop/w64devkit/bin/g++.exe -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o wrp81.dll src/dllmain.cpp src/com_hooks.cpp wrp81.def -lcomctl32
make: 'tools/test_twinui_9c670_subcall_probe.exe' is up to date.
FAIL: missing Wrp81InstallTwinui9C670SubcallProbe export
TWINUI_SUBCALL_PROBE_TEST_EXIT=1
TEST_EXIT=1
```

All formatter, patch-builder, near-stub, state-getter, and GIT predicate/formatter assertions had passed before that final installer-export failure.

##### 12.21.13.3 Full GREEN (OBSERVED)

Two test-fixture defects were corrected before product GREEN: `stub=0x1803A000` to `stub=0x1803A0000`, and fake image size `0x200000` to `0x500000`. Product code was unchanged for those corrections.

Exact command:

```powershell
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_twinui_9c670_subcall_probe.exe; if($LASTEXITCODE -ne 0){ 'BUILD_EXIT=' + $LASTEXITCODE; exit $LASTEXITCODE }; & '.\tools\test_twinui_9c670_subcall_probe.exe'; 'TEST_EXIT=' + $LASTEXITCODE
```

Exact decisive observed output:

```text
TWINUI_SUBCALL_EXPORT_OK=1
SUBCALL_FORMATTER_USED=314 LINE=wrp81: 9c670-subcall site=twinui.pcshell.dll+0x352449 phase=primary1 object=0x0000000000001111 target_fn=twinui.pcshell.dll+0x352449 target=0x0000000180003000 arg2=0x00000000000000FF arg3=0x0000000000000011 state_before=0x0000000000000011 state_after=0x0000000000000022 detail=0x0000000000005555 -> hr=0x8007139F
wrp81: pcshell-cocreate CLSID={00000323-0000-0000-C000-000000000046} IID={00000146-0000-0000-C000-000000000046} hr=0x00000000
wrp81: pcshell-cocreate CLSID={00000323-0000-0000-C000-000000000046} IID={00000146-0000-0000-C000-000000000046} hr=0x8007139F
TWINUI_SUBCALL_STATE_BEFORE=0
TWINUI_SUBCALL_INSTALL=0 STATE=3 ALL_SITES_UNCHANGED=1
TWINUI_SUBCALL_PROBE_TEST_EXIT=0
TEST_EXIT=0
```

##### 12.21.13.4 Full local build and 17-test regression (OBSERVED)

A fresh forced rebuild was run for final verification. Exact command:

```powershell
$m='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
$out='C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_final_verification_20261128.txt'
& $m -B all *>&1 | Out-File -FilePath $out -Encoding utf8
'FORCE_BUILD_ALL_EXIT=' + $LASTEXITCODE | Out-File -FilePath $out -Encoding utf8 -Append
& $m -B tests *>&1 | Out-File -FilePath $out -Encoding utf8 -Append
'FORCE_BUILD_TESTS_EXIT=' + $LASTEXITCODE | Out-File -FilePath $out -Encoding utf8 -Append
$fail=0
Get-ChildItem tools -Filter test_*.exe | Sort-Object Name | ForEach-Object {
  $name=$_.Name
  $a=@()
  if($name -eq 'test_settingsync_policy.exe'){ $a=@('settingsyncpolicy.dll') }
  elseif($name -eq 'test_delay_import_patch.exe' -or $name -eq 'test_desktop_creation_check.exe'){ $a=@('explorer_wrp.exe') }
  $o=& $_.FullName @a 2>&1
  $code=$LASTEXITCODE
  $o | ForEach-Object { 'TEST=' + $name + ' OUT=' + $_ } | Out-File -FilePath $out -Encoding utf8 -Append
  'TEST=' + $name + ' EXIT=' + $code | Out-File -FilePath $out -Encoding utf8 -Append
  if($code -ne 0){ $fail++ }
}
'REGRESSION_FAILURES=' + $fail | Out-File -FilePath $out -Encoding utf8 -Append
'VERIFICATION_LOG=' + $out
Get-Content -LiteralPath $out | Select-String -Pattern '^FORCE_BUILD|^TEST=.* EXIT=|^REGRESSION_FAILURES=' | ForEach-Object { $_.Line }
```

Exact decisive observed output:

```text
VERIFICATION_LOG=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_final_verification_20261128.txt
FORCE_BUILD_ALL_EXIT=0
FORCE_BUILD_TESTS_EXIT=0
TEST=test_apvisual_stub.exe EXIT=0
TEST=test_createwindowinband_shim.exe EXIT=0
TEST=test_dcomp_create_device.exe EXIT=0
TEST=test_delay_import_patch.exe EXIT=0
TEST=test_desktop_creation_check.exe EXIT=0
TEST=test_diagnostic_classes.exe EXIT=0
TEST=test_pcshell_cocreate_diagnostic.exe EXIT=0
TEST=test_pcshell_global_diagnostic.exe EXIT=0
TEST=test_pcshell_site_probe.exe EXIT=0
TEST=test_raise_fail_fast_hook.exe EXIT=0
TEST=test_serviceprovider_vtable28_probe.exe EXIT=0
TEST=test_settingsync_policy.exe EXIT=0
TEST=test_taskbar_com_proxy.exe EXIT=0
TEST=test_twinui_9c670_branch_probe.exe EXIT=0
TEST=test_twinui_9c670_subcall_probe.exe EXIT=0
TEST=test_twinui_vtable38_probe.exe EXIT=0
TEST=test_user32_ordinal2564_shim.exe EXIT=0
REGRESSION_FAILURES=0
```

The full captured log is `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_final_verification_20261128.txt` (207 lines). It contains the compiler lines for both DLLs, all 17 test tools, and `tools\sp_hook_fixture.dll`, with no GCC warnings or errors.

OBSERVED after that forced rebuild: root `wrp81.dll` was `650C2EB92C160B681B80960A57440ABE7D855B2F45B97F34544281875F8656F2`, while the authoritative payload DLL remained `C3FA7CCD6FF93052413E70CE19C573F4DF78E21F7E86B3054DD529697E7992F1`. The reason for the byte difference was not diagnosed and is UNKNOWN. The authoritative payload copy was restored to the root with this exact command:

```powershell
Copy-Item -LiteralPath 'sandbox\payload\wrp81.dll' -Destination 'wrp81.dll' -Force
$m='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m all
'RESTORE_MAKE_ALL_EXIT=' + $LASTEXITCODE
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','sandbox\payload\wrp81.dll','explorer_wrp.exe','sandbox\payload\explorer.exe') | ForEach-Object { 'HASH=' + $_.Path.Replace((Get-Location).Path + '\','') + ' ' + $_.Hash }
```

Exact observed output:

```text
make: Nothing to be done for 'all'.
RESTORE_MAKE_ALL_EXIT=0
HASH=wrp81.dll C3FA7CCD6FF93052413E70CE19C573F4DF78E21F7E86B3054DD529697E7992F1
HASH=sandbox\payload\wrp81.dll C3FA7CCD6FF93052413E70CE19C573F4DF78E21F7E86B3054DD529697E7992F1
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
```

##### 12.21.13.5 Final payload build and hashes (OBSERVED)

Exact command:

```powershell
$m='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m all patch dist sandbox-payload
'MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=' + $LASTEXITCODE
Get-FileHash -Algorithm SHA256 -LiteralPath @('wrp81.dll','sandbox\payload\wrp81.dll','explorer_wrp.exe','sandbox\payload\explorer.exe') | ForEach-Object { 'HASH=' + $_.Path + ' ' + $_.Hash }
```

Exact decisive observed output:

```text
PATCH: TLS_PATCH=OK tls_rva=0x25CE0 callbacks_rva=0x33000 callbacks_va=0x37A8A3000
PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1
PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe
PATCH: ALL_OK
MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0
HASH=C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\wrp81.dll C3FA7CCD6FF93052413E70CE19C573F4DF78E21F7E86B3054DD529697E7992F1
HASH=C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\wrp81.dll C3FA7CCD6FF93052413E70CE19C573F4DF78E21F7E86B3054DD529697E7992F1
HASH=C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
```

##### 12.21.13.6 Prior-output archive and the single Sandbox run (OBSERVED)

Prior outputs were archived to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox_before_subcall_20261127`; the archived log hash remained `2DEA1BD42C468DDD1097BADB18007EE7954FE7B7BA6B158D0B426BC3D6036E8E`. No source, plan, or spec was modified by the archive step.

Exact launch command:

```powershell
$base='C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox'
$wsb=Join-Path $base 'wrp81_sandbox.wsb'
$p=Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id
$p.WaitForExit()
'SANDBOX_COMPLETE=' + $p.HasExited
'SANDBOX_EXIT=' + $p.ExitCode
```

Exact observed output:

```text
SANDBOX_LAUNCH_PID=5452
SANDBOX_COMPLETE=True
SANDBOX_EXIT=0
```

Exactly one disposable Sandbox launch occurred. No host `explorer.exe` or `explorer_wrp.exe` was launched, and no retry or second Sandbox run occurred. In-Sandbox target PID was `5060`.

Authoritative `sandbox\output\sandbox_summary.txt` decisive lines:

```text
RUN_AT=2026-11-28T06:14:27.3542116+00:00
USER=WDAGUtilityAccount
LAUNCH_PID=5060
TARGET_EXITED=1 EXIT_CODE=0x000005BB
EXPLORER_PROCESS pid=4188 parent=1896 cmd=explorer.exe
EVENTLOG_COUNT=5
WER_FILE_COUNT=2
WIN_ENUM CLASS Shell_TrayWnd=FOUND
WIN_ENUM TRAY_OWNED_BY_TARGET=0
LOG_COPY_BYTES=145485
RUN_COMPLETE=1
SHUTDOWN_EXIT=0
```

The summary also observed `APPCRASH` with exception `0x80270233` and Winlogon `1002 The shell stopped unexpectedly and explorer.exe was restarted.` The visible shell windows belonged to restarted PID `4188`, not target PID `5060`. This is not a shell-success result.

##### 12.21.13.7 Decisive log extraction (OBSERVED)

Exact extraction command:

```powershell
$log='sandbox\output\wrp81.log'
$lines=@(Get-Content -LiteralPath $log)
'LOG_LINES=' + $lines.Count
$lines | Select-String -Pattern '9c670-subcall|pcshell-cocreate|9c670-probe|raise-fail-fast' | ForEach-Object { $n=$_.LineNumber; '{0}: {1}' -f $n,$_.Line }
```

Exact decisive lines from that output:

```text
LOG_LINES=458
191: [pid=5060 tid=4048] wrp81: 9c670-subcall installed sites=0x3530AF,0x352449,0x35246A,0x3524A9,0x4E717B,0x4E71F7,0x4E6DF3,0x4E6E11 stubs=00007ffaebf30000,00007ffacbf30000,00007ffafbf30000,00007ffabbf30000,00007ffaec0c0000,00007ffacc0c0000,00007ffafc0c0000,00007ffabc0c0000
347: [pid=5060 tid=1444] wrp81: pcshell-cocreate CLSID={00000323-0000-0000-C000-000000000046} IID={00000146-0000-0000-C000-000000000046} hr=0x00000000 ctx=real-CoCreateInstance
354: [pid=5060 tid=1444] wrp81: pcshell-cocreate CLSID={00000323-0000-0000-C000-000000000046} IID={00000146-0000-0000-C000-000000000046} hr=0x00000000 ctx=real-CoCreateInstance
362: [pid=5060 tid=1444] wrp81: pcshell-cocreate CLSID={00000323-0000-0000-C000-000000000046} IID={00000146-0000-0000-C000-000000000046} hr=0x00000000 ctx=real-CoCreateInstance
367: [pid=5060 tid=1444] wrp81: pcshell-cocreate CLSID={00000323-0000-0000-C000-000000000046} IID={00000146-0000-0000-C000-000000000046} hr=0x00000000 ctx=real-CoCreateInstance
387: [pid=5060 tid=1444] wrp81: pcshell-cocreate CLSID={00000323-0000-0000-C000-000000000046} IID={00000146-0000-0000-C000-000000000046} hr=0x00000000 ctx=real-CoCreateInstance
438: [pid=5060 tid=1444] wrp81: 9c670-subcall site=twinui.pcshell.dll+0x352449 phase=primary1 object=0x0000000006D694A0 target_fn=twinui.pcshell.dll+0x299C30 target=0x00007FFADBE79C30 arg2=0x00000000000000FF arg3=0x0000000000000041 state_before=0x0000000000000000 state_after=0x0000000000000000 detail=0x00007FFADC0F7DC0 -> hr=0x8007139F
441: [pid=5060 tid=1444] wrp81: 9c670-subcall site=twinui.pcshell.dll+0x35246A phase=recovery80 object=0x0000000002EA7C10 target_fn=twinui.pcshell.dll+0x3E28B0 target=0x00007FFAD75128B0 arg2=0x0000000000000000 arg3=0x0000000007F3D948 state_before=0x0000000000000000 state_after=0x0000000000000000 detail=0x00007FFAD757F148 -> hr=0x00000000
442: [pid=5060 tid=1444] wrp81: 9c670-subcall site=twinui.pcshell.dll+0x3524A9 phase=primary-retry object=0x0000000006D694A0 target_fn=twinui.pcshell.dll+0x299C30 target=0x00007FFADBE79C30 arg2=0x00000000000000FF arg3=0x0000000000000041 state_before=0x0000000000000000 state_after=0x0000000000000000 detail=0x00007FFADC0F7DC0 -> hr=0x8007139F
443: [pid=5060 tid=1444] wrp81: 9c670-subcall site=twinui.pcshell.dll+0x3530AF phase=helper3523b8 object=0x0000000006D4FCB0 target_fn=twinui.pcshell.dll+0x3523B8 target=0x00007FFADBF323B8 arg2=0x0000000000000000 arg3=0x0000000000000000 state_before=0x0000000000000000 state_after=0x0000000000000000 detail=0x0000000000000000 -> hr=0x8007139F
444: [pid=5060 tid=1444] wrp81: 9c670-probe site=twinui.dll+0x09C74B branch=indirect38-call param1=0x0000000000000000 slot2b8=0x0000000000000000 slot98=0x0000000000000000 object=0x0000000006D4FD18 vtable=0x00007FFADC1079B0 target_fn=twinui.pcshell.dll+0x353090 target=0x00007FFADBF33090 arg1=0x0000000006D4FD18 arg2=0x0000000000000001 arg3=0x0000000000000000 -> hr=0x8007139F
445: [pid=5060 tid=1444] wrp81: 9c670-probe site=twinui.dll+0x09C6BA branch=vtable38-call param1=0x0000000002EAA828 slot2b8=0x00000000FFFFFFFF slot98=0x0000000000000000 object=0x0000000006D4FD18 vtable=0x00007FFADC1079B0 target_fn=twinui.pcshell.dll+0x353090 target=0x00007FFADBF33090 arg1=0x0000000002EAA800 arg2=0x0000000000000000 arg3=0x0000000000000016 -> hr=0x8007139F
447: [pid=5060 tid=1444] raise-fail-fast code=0x80270233 flags=0x00000001 n=3 hresult=0x8007139F p0=0xFFFFFFFF8007139F p1=0x000000000000002B p2=0x0000000000000007 p3=0x0000000000000000 record=0000000007f3faf0
```

Exact count command and observed output:

```powershell
$lines=@(Get-Content -LiteralPath 'sandbox\output\wrp81.log')
'LOG_LINES=' + $lines.Count
'SUBCALL_SITE_LINE_COUNT=' + @($lines | Select-String -Pattern '9c670-subcall site=').Count
'COCREATE_LINE_COUNT=' + @($lines | Select-String -Pattern 'pcshell-cocreate ').Count
'INSTALLED_LINE_COUNT=' + @($lines | Select-String -Pattern '9c670-subcall installed').Count
'MISMATCH_COUNT=' + @($lines | Select-String -Pattern 'signature MISMATCH').Count
```

```text
LOG_LINES=458
SUBCALL_SITE_LINE_COUNT=42
COCREATE_LINE_COUNT=5
INSTALLED_LINE_COUNT=1
MISMATCH_COUNT=0
```

##### 12.21.13.8 Attribution ruling

OBSERVED:

- All eight sites installed once; no signature mismatch was logged.
- Every observed `pcshell-cocreate` line for `CLSID_StdGlobalInterfaceTable`/`IID_IGlobalInterfaceTable` returned `hr=0x00000000`; GIT `RegisterInterfaceInGlobal` (`git7394`), `QueryInterface` (`git-qi`), and `FUN_1804E6DA0` (`git6da0`) sub-calls also returned `0x00000000`.
- `FUN_1803523B8`'s primary `vtable+0x18` sub-call at `+0x352449` returned `0x8007139F` twice, with `arg2=0xFF` and `arg3=0x41` in both logs (`primary1` at line 438 and `primary-retry` at line 442). Its target was `twinui.pcshell.dll+0x299C30`.
- The `vtable+0x80` recovery at `+0x35246A` returned `0x00000000`, and the `helper3523b8` call at `+0x3530AF` propagated `0x8007139F`.
- The fail-fast path was not suppressed: line 447 retained `hresult=0x8007139F`, and the target exited with `0x000005BB` with an APPCRASH exception `0x80270233`.

INFERENCE:

- The exact failing sub-call is the primary `FUN_180299C30` request reached through `FUN_1803523B8`'s `vtable+0x18` slot, not GIT `CoCreateInstance`, registration, or `QueryInterface`.
- `0x8007139F` is consistent with `HRESULT_FROM_WIN32(ERROR_INVALID_STATE)`, but that decomposition is an inference from the constant, not a newly observed source-level cause.
- The observed recovery returned success but did not prevent the retry or the helper's propagated failure.

UNKNOWN:

- Why `FUN_180299C30` returns `0x8007139F` for the observed arguments and object state.
- The exact interface identity behind the `vtable+0x18` slot and the meaning of the runtime pointer values in the log.
- Whether any fix would make the 8.1 shell complete startup.
- Real Windows 8.1 x64 behavior: no such shell was run or observed in this cycle. The only run was the disposable Sandbox described above, and it crashed.

##### 12.21.13.9 Final review, REA cleanup, and hashes (OBSERVED)

A fresh-context read-only code review found no Critical issue in production code. It found one Important issue: Task 4 documentation was missing; that issue is resolved by this section and ledger entry `204`. Six Minor issues were deferred without code changes: (1) `SizeOfImage` gate accepts exactly `0x4E7200`; (2) signature builders dispatch on the low 16 bits of the call-site RVA; (3) the fixture uses `0x500000` instead of the plan's `0x200000`, already ledgered as a justified correction; (4) the test prints but does not assert initial state; (5) hooks dereference non-null GUID pointers without null checks; (6) the mandated six-byte CFG patch places the return address inside the original instruction. None was reachable in the observed path, and none justified an unplanned code change.

REA evidence was retained and the session was cleaned with these exact calls and observed outputs:

```text
binary_session({detail:"summary"}) -> open=true, evidence_records=55, unknown_revisions=0, unknown_heads=0, cleanup_pending=false
export_evidence_bundle({path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_subcall_probe_20261128_final.json",overwrite:true}) -> bytes=655360 records=55 unknowns=0
close_binary({snapshot_path:"C:\\Users\\Ryzen\\AppData\\Local\\Temp\\opencode\\wrp81_subcall_probe_20261128_final.rea-snapshot",overwrite:true}) -> bytes=644587 primitive_entries=0 workflow_entries=0 evidence_records=53
reset_investigation() -> cleared_evidence_records=55 cleared_unknown_revisions=0 cleared_unknown_heads=0 retained_target=false
binary_session({detail:"summary"}) -> open=false, evidence_records=0, unknown_revisions=0, unknown_heads=0, cleanup_pending=false
```

Exact hash command and observed output for retained bundles:

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath @('C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_subcall_probe_20261128_final.json','C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_subcall_probe_20261128_final.rea-snapshot') | ForEach-Object { 'HASH=' + $_.Path + ' ' + $_.Hash }
```

```text
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_subcall_probe_20261128_final.json D005022D4195452F5289DBA327DE7E8AC4222C0361A59284D1EF6A341B36AFF6
HASH=C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_subcall_probe_20261128_final.rea-snapshot 6A37201D40AE1C8B097EFBB6E8563029690AEC2CD70BD4013BB6FC72F84FA5EE
```

Final authoritative artifact hashes:

```text
HASH=wrp81.dll C3FA7CCD6FF93052413E70CE19C573F4DF78E21F7E86B3054DD529697E7992F1
HASH=wrp81.def 4CD77204FC91BAED349607DDC73753FADCBF8AD232B92E4BFD8B5E253C1E2645
HASH=src\dllmain.cpp ABDE0AE2A27DD8B8A0984D5E1DB0C8661CE7445C451132DEA31E51F624371EC9
HASH=src\com_hooks.cpp 296E9B608E3E29FCBE1CAB9361813801646E4AD26D0DFB4A3CF120089D60E54E
HASH=src\com_hooks.h 6C41969074F38E9B5796047B64CDAA54382F201E99818553DCB1B6FDA6ACAA3C
HASH=src\diagnostic_classes.h FEB4A12E40393FD44AD6BAE8955F4C94AEB2453E1A3CAF1E9C71C41B0913E42B
HASH=Makefile B286B42E89E24C11FE5E380208540599D2526C009F94CE706992B8E7BAE554F1
HASH=tools\test_twinui_9c670_subcall_probe.cpp E9C7B2736D859EC40B484BE12A4E8FCD045EB319EF8CF99B20763840D6B1A5F4
HASH=tools\test_twinui_9c670_subcall_probe.exe DA6EFD24B7C8FC3C7E7CD30D3A4C06B75087EB5C51F7B501D4BC1A1D3469AEF8
HASH=explorer_wrp.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\payload\wrp81.dll C3FA7CCD6FF93052413E70CE19C573F4DF78E21F7E86B3054DD529697E7992F1
HASH=sandbox\payload\explorer.exe 28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
HASH=sandbox\output\wrp81.log 7C47313EC8133A0AAFD72CB563B03721316325982B29AFA1473D1C90A7393D6A
HASH=sandbox\output\sandbox_summary.txt BA4D820F6B2759BC773681D3EBA5F8A5DB5587567C188340D1D1D56D2648D27C
```

##### 12.21.13.10 Explicit no-fix and no-success statement

No fix was applied. No HRESULT, object, argument, vtable slot, COM identity, GIT behavior, or fail-fast condition was changed. No Windows 8.1 x64 `explorer.exe` was run or observed. The disposable Sandbox target exited with `0x000005BB` after the unchanged `0x8007139F` fail-fast path, so no Windows 8.1 shell-success claim is made. No commit or push occurred.

##### 12.21.13.11 Final invariant verification (OBSERVED)

Exact command:

```powershell
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"SECTION_12_21_13_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.13 ').Count)"
"LEDGER_204_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^204:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
```

Exact observed output:

```text
SECTION_12_21_13_COUNT=1
LEDGER_204_COUNT=1
DBG_SOURCE_COUNT=0
STRICT_UTF8_real-target-report.md=OK
STRICT_UTF8_ledger-wrp81.md=OK
```

---

#### 12.21.14 Paired USER32 ordinal 2564/2567 emulation, 9c670 module-label resolution, and one disposable Sandbox run (2026-11-28)

Approved spec `docs\superpowers\specs\2026-11-28-paired-ordinal-2564-2567-design.md`; approved plan `docs\superpowers\plans\2026-11-28-paired-ordinal-2564-2567.md`; execution ledger `.superpowers\sdd\2026-11-28-paired-ordinal-2564-2567\progress.md`. Human decision: **Never mutate** — log the real `USER32#2564` result, activate per-process emulated registration on Win10 `ret=0, err=87` for `WindowManagementEvents`, and make `USER32#2567` coherent with that stage. No `SetParent`, style or parent change; no HRESULT/object/argument/vtable/COM-identity mutation; both ordinals resolved dynamically with no hardcoded Win10 address; on Windows 8.1, where `user32.dll` max ordinal is `2563` and `GetProcAddress` returns `nullptr`, both IAT slots are still bound directly to the emulated handlers.

##### 12.21.14.1 TDD RED/GREEN and task commits (exact observed outputs)

Task 1 (9c670 formatter resolves owner module into `module[128]`) RED observed `FAIL: recovery formatter target module`, `TWINUI_SUBCALL_PROBE_TEST_EXIT=1`, `TEST_EXIT=1`; GREEN observed `target_fn=twinui.dll+0x3E28B0`, `TWINUI_SUBCALL_PROBE_TEST_EXIT=0`, `TEST_EXIT=0`; commit `565e6c1fefa891d41f7d26c3e56933edbe01e0c8`.

Task 2 (pure paired decision helpers) RED exact command `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' wrp81.dll; & 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_user32_ordinal_pair.exe; & '.\tools\test_user32_ordinal_pair.exe'; 'TEST_EXIT=' + $LASTEXITCODE` observed `MISSING_EXPORT=Wrp81DecideOrdinal2564Stage`, `ORDINAL_PAIR_TEST_EXIT=1`, `TEST_EXIT=1`. GREEN with the same exact command observed `ORDINAL_PAIR_EXPORT_OK=1`, `ORDINAL_PAIR_DECISIONS_OK=1`, `ORDINAL_PAIR_TEST_EXIT=0`, `TEST_EXIT=0`; commit `c0c7a828bf6e7a67cf205c7b4da001ec3954a52e`.

Task 3 RED extended `tools\test_user32_ordinal_pair.cpp` with a synthetic delay-import image having ordinal `2564` at IAT `0x1200` and ordinal `2567` at `0x1208`, `IMAGE_ORDINAL_FLAG64 | 2564/2567` INT entries, and both installers/hooks asserted. Exact command `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' wrp81.dll; & 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_user32_ordinal_pair.exe; & '.\tools\test_user32_ordinal_pair.exe'; 'TEST_EXIT=' + $LASTEXITCODE` observed `MISSING_EXPORT=Wrp81Ordinal2567Hook`, `FAIL: missing Wrp81Ordinal2567Hook`, `ORDINAL_PAIR_TEST_EXIT=1`, `TEST_EXIT=1`.

Task 3 GREEN with the same exact command observed `ORDINAL_PAIR_EXPORT_OK=1`, `ORDINAL_PAIR_DECISIONS_OK=1`, `ORDINAL_PAIR_HOOK_EXPORTS_OK=1`, `PAIR_INSTALL_2564=1 PAIR_INSTALL_2567=1 STATE_2567=1 SLOT_2564=00007ffd12a32f10 SLOT_2567=00007ffd12a317e0`, `PAIR_HOOKS registration=0x1/0 enabled=0x1/0 stage=1`, `PAIR_NO_REGISTRATION enabled=0x0/5023 stage=0`, `ORDINAL_PAIR_HOOKS_OK=1`, `ORDINAL_PAIR_TEST_EXIT=0`, `TEST_EXIT=0`. `5023` is `ERROR_INVALID_STATE` (`0x139F`); `USER32#2567` before `USER32#2564` fails with that code, while emulated stage 1 stores `(mask, flags)` and succeeds. Commit `2bc53654d2752c25cfd4b3bf728e21ec65da3f13`.

Two systematic-debugging rulings during Task 3: (a) the replacement hook log initially dropped the legacy `wrp81: ord2564 override applied` line required by `tools\test_user32_ordinal2564_shim.exe`, so that line is emitted for the narrow Win10 predicate and a separate `wrp81: ord2564 emulated registration` line for the absent-ordinal WME case; (b) emulating on stored stage alone leaked stage 1 from a target window into a later non-target passthrough call, so emulation is gated on `Wrp81ShouldOverrideOrdinal2564` plus the absent-target WME case, not on stage alone. Both were found from failing tests before the fix, and both tests pass afterward.

##### 12.21.14.2 Full local regression (exact command/output)

Exact command (log tee'd to `.superpowers\sdd\2026-11-28-paired-ordinal-2564-2567\task3-regression.log`):

```powershell
$m = 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $m all
& $m tests
Get-ChildItem -LiteralPath 'tools' -Filter 'test_*.exe' | Sort-Object Name | ForEach-Object {
  $argsForTest = @()
  if ($_.Name -eq 'test_delay_import_patch.exe' -or $_.Name -eq 'test_desktop_creation_check.exe') { $argsForTest = @('explorer.exe') }
  if ($_.Name -eq 'test_settingsync_policy.exe') { $argsForTest = @('settingsyncpolicy.dll') }
  & $_.FullName @argsForTest
}
```

Observed markers: `MAKE_ALL_EXIT=0`, `MAKE_TESTS_EXIT=0`, `USER32_ORDINAL2564_SHIM_TEST_EXIT=0`, every `..._EXIT=0`, `TEST_COUNT=18`, `REGRESSION_FAILURES=0`. Ruling: three CLI tools require a file argument, so the loop supplies `explorer.exe` to `test_delay_import_patch.exe`/`test_desktop_creation_check.exe` and `settingsyncpolicy.dll` to `test_settingsync_policy.exe`; the uniform no-argument invocation produced usage failures that were not product defects.

##### 12.21.14.3 Payload rebuild (exact command/output)

Exact command `& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' all patch dist sandbox-payload; 'PAYLOAD_EXIT=' + $LASTEXITCODE; Get-FileHash -Algorithm SHA256 -LiteralPath 'wrp81.dll','sandbox\payload\wrp81.dll',...` observed `PAYLOAD_EXIT=0`, `PATCH: TLS_PATCH=OK tls_rva=0x26EE0 callbacks_rva=0x34000 callbacks_va=0x37A8A4000`, `PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1`, `PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600 output=explorer_wrp.exe`, `PATCH: ALL_OK`, all copy lines `1 file(s) copied.`, and identical root/payload DLL hash `771C36362DC6E8E40BD5D545B3CDCFCE6FC479EDEFD862D8F84954F1C6A51408`.

##### 12.21.14.4 Exactly one disposable Sandbox run (exact command/output)

Exact launch command `Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru` where `$wsb` is `sandbox\wrp81_sandbox.wsb`, polling `sandbox\output\sandbox_summary.txt` until `RUN_COMPLETE=1` with a changed hash. Observed `SANDBOX_LAUNCH_PID=11744`, `SANDBOX_BEFORE_SUMMARY_SHA256=BA4D820F6B2759BC773681D3EBA5F8A5DB5587567C188340D1D1D56D2648D27C`, `SANDBOX_COMPLETE=True`, `SANDBOX_AFTER_SUMMARY_SHA256=701C5965AE6A89A8C9AD5B303FD1F90E0C92B4EE4B739DFE926B0B536217BD8E`. No retry, second run or host `explorer.exe` launch was performed. After the in-Sandbox script finished writing shutdown lines, the settled final files hashed `3B912DAC97B9E1FD7EEF7954FE18636CE084C7D79147B324DCCA6E3ED3742406` (`wrp81.log`) and `D7B1198E1235DE7C0DD986D2559B8ECEFCD4FDE2FB7C0054259ECE26C168B330` (`sandbox_summary.txt`); `LOG_COPY_BYTES=170476` equals the final log byte length.

Summary markers: `RUN_AT=2026-11-28T19:30:40.8404166+00:00`, `USER=WDAGUtilityAccount`, `SANDBOX_EXPLORER_BEFORE=4052`, `LAUNCH_PID=5084`, `TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe" `, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `EXPLORER_PROCESS pid=4364 parent=2536 cmd=explorer.exe`, `EVENTLOG_COUNT=5`, `WER_FILE_COUNT=2`, `WIN_ENUM ENUM_COUNTS top=68 child=28 visible_top=7 visible_child=18 target_windows=0`, `WIN_ENUM CLASS Shell_TrayWnd=FOUND`, `WIN_ENUM TRAY_OWNED_BY_TARGET=0`, `LOG_COPY_BYTES=170476`, `RUN_COMPLETE=1`, `SHUTDOWN_EXIT=0`, `SHUTDOWN_REQUESTED=1`. Application Error event: `Faulting application name: explorer.exe, version: 6.3.9600.17415`, `Faulting module name: twinui.pcshell.dll, version: 10.0.19041.7663`, `Exception code: 0xc0000409`, `Fault offset: 0x00000000003bb81f`, `Faulting process id: 0x13dc`, `Faulting application path: C:\wrp81_test\explorer.exe`; Winlogon `1002 The shell stopped unexpectedly and explorer.exe was restarted.`

##### 12.21.14.5 Final log evidence (exact command/output)

Exact command counted selected strings in `sandbox\output\wrp81.log`; observed:

```text
LOG_BYTES=170476
LOG_LINES=555
COUNT_ord2564_hook_installed=1
COUNT_ord2564_hwnd=1
COUNT_ord2564_stage=1
COUNT_ord2567_hook_installed=1
COUNT_ord2567_mask=1
COUNT_9c670_subcall=44
COUNT_recovery80=0
COUNT_twinui_dll_3E28B0=0
COUNT_8007139F=0
COUNT_raise_fail_fast_code=0
COUNT_sp_probe=129
COUNT_sp_probe_nonzero_hr=0
```

Decisive lines:

```text
[pid=5084 tid=4292] wrp81: ord2564 hook installed target=ext-ms-win-ntuser-window-l1-1-4.dll#2564 old=00007ffadc813296
[pid=5084 tid=4292] wrp81: ord2567 hook installed target=ext-ms-win-ntuser-window-l1-1-4.dll#2567 old=00007ffadc8132ba
[pid=5084 tid=4064] wrp81: ord2564 hwnd=0x00000000000200C2 class=WindowManagementEvents opcode=0x00000001 ret=0x0000000000000000 ret32=0x00000000 err=87 iat=0x69D990 target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
[pid=5084 tid=4064] wrp81: ord2564 stage=1 (was 0) target=ext-ms-win-ntuser-window-l1-1-4.dll#2564
[pid=5084 tid=4064] wrp81: ord2564 override applied class=WindowManagementEvents opcode=0x00000001 ret32=0x00000000 err=87 -> ret=0x0000000000000001 err=0
[pid=5084 tid=4064] wrp81: ord2567 mask=0x00000000000000FF flags=0x0000000000000041 stage=1 target=ext-ms-win-ntuser-window-l1-1-4.dll#2567 real_ret=0x0000000000000000 real_err=5023 -> ret=0x0000000000000001 err=0
```

All 44 `9c670-subcall` lines and all 129 `sp-probe` lines ended with `hr=0x00000000`; the only `raise-fail-fast` occurrence is the earlier `wrp81: raise-fail-fast diagnostic installed` line, not a `raise-fail-fast code=` invocation. The Task 1 `target_fn=twinui.dll+0x3E28B0` recovery label was not exercised in this run (`COUNT_twinui_dll_3E28B0=0`, `COUNT_recovery80=0`); that is a statement about this run, not a refutation of the Task 1 unit result.

##### 12.21.14.6 OBSERVED / INFERENCE / UNKNOWN

OBSERVED: the paired hook installed both ordinal slots, `USER32#2564` logged the real `ret=0, err=87` and activated stage 1, and `USER32#2567` received `mask=0xFF, flags=0x41` with `stage=1` and returned `1/0` even though its real target returned `0/5023`. No `0x8007139F` string, no `raise-fail-fast code=` line, and no nonzero `hr` in the 44 subcall probes or 129 `sp-probe` lines appear in this run. The target pid `0x13dc` (5084) nevertheless terminated with `0x000005BB` in a `c0000409` fail-fast at `twinui.pcshell.dll+0x3bb81f`, and every enumerated shell window belonged to restarted pid `4364` with `TRAY_OWNED_BY_TARGET=0`.

INFERENCE: the paired emulation removed the previously pinned `ERROR_INVALID_STATE` (`0x8007139F`) path from the instrumented boundary calls in this Sandbox image; the observed exit is a different fail-fast site (offset `0x3bb81f`, not the previously instrumented `0x9C670` chain). The absence of a `raise-fail-fast code=` line suggests that site did not route through the patched `RaiseFailFastException` IAT slot, but the exact mechanism was not established.

UNKNOWN: why `twinui.pcshell.dll+0x3bb81f` fail-fasts in this Windows 10-based Sandbox hosting a Windows 8.1 `explorer.exe`, whether that offset corresponds to any real Windows 8.1 code path, whether any further SDK-only correction would let startup finish, and whether the emulated pair behaves identically on genuine Windows 8.1. No further fix was attempted, and no second Sandbox run was authorized.

##### 12.21.14.7 Explicit no-fix and no-success statement

No HRESULT, object, argument, vtable slot, COM identity, parent, style, or fail-fast condition was changed beyond the approved per-process ordinal pair and the label-only formatter fix. No Windows 8.1 x64 `explorer.exe` system was run or observed; the disposable Sandbox is Windows 10-based and hosts the Windows 8.1 `explorer.exe` binary. The target exited `0x000005BB` with no target-owned desktop, so **no Windows 8.1 shell-success claim is made**. All six legacy untracked root `loader.cpp`, `settingsyncpolicy.def`, `test_explorer.cpp`, `test_explorer2.cpp`, `test_load.c`, `test_simple.cpp` remain untouched and uncommitted.

Final artifact hashes (SHA-256): `wrp81.dll` and `sandbox\payload\wrp81.dll` `771C36362DC6E8E40BD5D545B3CDCFCE6FC479EDEFD862D8F84954F1C6A51408`; `explorer_wrp.exe` and `sandbox\payload\explorer.exe` `28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `wrp81.def` `2CB024C26E96261FB1E9D66FED1448E995D8DC1BAACCB7A56664B51B8EDAFC3A`; `src\dllmain.cpp` `E501FF452BEC91918F99670C51F9F31859434763C34B2E90486A56310C709B89`; `Makefile` `4825D7C67996290997640C95DC6E4C882CB715204C641F28AED3D05B56A84B59`; `tools\test_user32_ordinal_pair.cpp` `A7C5DD290D34ABD10C31DC47FE217E281E8249949A6DB98B865C9DE8A7D046E2`; `tools\test_user32_ordinal_pair.exe` `87EF763A93F7464F190A3249078F033C4ECBA5A49191EC2265FC1498E6422C61`; `sandbox\output\wrp81.log` `3B912DAC97B9E1FD7EEF7954FE18636CE084C7D79147B324DCCA6E3ED3742406`; `sandbox\output\sandbox_summary.txt` `D7B1198E1235DE7C0DD986D2559B8ECEFCD4FDE2FB7C0054259ECE26C168B330`.

##### 12.21.14.8 Final invariant verification (OBSERVED)

Exact command:

```powershell
$r='docs\real-target-report.md'; $l='docs\superpowers\plans\ledger-wrp81.md'
"SECTION_12_21_14_COUNT=$(@(Select-String -LiteralPath $r -Pattern '^#### 12\.21\.14 ').Count)"
"LEDGER_205_COUNT=$(@(Select-String -LiteralPath $l -Pattern '^205:').Count)"
"DBG_SOURCE_COUNT=$(@(Select-String -LiteralPath 'src\dllmain.cpp' -Pattern '\bDBG\b').Count)"
$enc=New-Object System.Text.UTF8Encoding($false,$true)
foreach($p in @($r,$l)){ try{ [void]$enc.GetString([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $p).Path)); 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=OK' } catch { 'STRICT_UTF8_' + (Split-Path -Leaf $p) + '=FAIL' } }
```

Exact observed output:

```text
SECTION_12_21_14_COUNT=1
LEDGER_205_COUNT=1
DBG_SOURCE_COUNT=0
STRICT_UTF8_real-target-report.md=OK
STRICT_UTF8_ledger-wrp81.md=OK
```

## 10ah. Uxtheme + taskbar-child layout diagnostics (2026-12-07, Sandbox)

### Goal / constraints
- Read-only static inspection of real 8.1 `explorer.exe` around `GetThemePartSize`/`GetThemeMargins`/`GetThemeColor`/`DrawThemeText*`, `Start`, `SysPager`, `TrayClockWClass`.
- TDD RED->GREEN for log-and-forward probes only (no behavior change). No Windows/registry edits. One authorized Sandbox live pass.

### Static inspection (exact commands / observed)
- Command: `objdump -p explorer.exe | findstr /i "GetThemePartSize GetThemeMargins GetThemeColor DrawThemeText OpenThemeData CloseThemeData SetWindowPos MoveWindow"`
  - Observed imports: `UxTheme.dll!OpenThemeData`, `GetThemeColor`, `GetThemeMargins`, `DrawThemeTextEx`, `DrawThemeText`, `GetThemePartSize`, `CloseThemeData`; `user32.dll!SetWindowPos`, `MoveWindow` (also `DeferWindowPos/BeginDeferWindowPos/EndDeferWindowPos`).
- Command: `strings -t x explorer.exe | findstr /i "SysPager TrayClockWClass Shell_TrayWnd Button"`
  - Observed `.rdata` strings: `SysPager` @ VA `0x140078208` (file `0x77608`), `TrayClockWClass` @ `0x140078410` (`0x77810`), `Shell_TrayWnd` @ `0x140075E18` (`0x75218`), `Button` @ `0x14007c820`.
- Command: `objdump -d --start-address=0x14004b9d0 --stop-address=0x14004ba60 explorer.exe` (SysPager create site)
  - Observed: `SysPager` class/name refs loaded at `0x14004ba01/0x14004ba08`, `CreateWindowExW` called at `0x14004ba2a` (style `0x56010001`, x/y/w/h=0 in setup path).
- Command: `objdump -d --start-address=0x14004cdf0 --stop-address=0x14004ce70 explorer.exe` (TrayClockWClass create site)
  - Observed: `TrayClockWClass` created at `0x14004ce25` with style `0x54000000`, x/y/w/h=0, parent `rsi`.
- Command: `objdump -d --start-address=0x140039980 --stop-address=0x140039a40 explorer.exe` (clock/theme sizing FUN_140039980)
  - Observed: opens `"Button"` theme (`OpenThemeData` @ `0x1400399ab`), calls `GetThemePartSize` @ `0x1400399ed` (part/state from call context; stores returned SIZE into object+`0x25c`), closes theme.
- Command: `objdump -d --start-address=0x1400a6490 --stop-address=0x1400a6505 explorer.exe` (clock text draw)
  - Observed: `DrawThemeTextEx` called at `0x1400a64d2` with draw flags `0x8C24`.

### Code / TDD (log-and-forward only)
- Added `tools/test_taskbar_theme_layout.cpp` (TDD): export-symbol + formatter-content checks for `Wrp81FormatTheme*` / `Wrp81FormatDrawThemeText*` / `Wrp81FormatOpenThemeDataDiagnostic` / `Wrp81FormatSetWindowPosDiagnostic` / `Wrp81FormatMoveWindowDiagnostic` and `Wrp81InstallThemeLayoutProbe` symbol. Initial version crashed silently (exit 1, no output) when calling install hooks in-process; rewritten to pure formatter/export-symbol checks (no hook install call). Final result: `RESULT failures=0` (18 PASS).
- `src/dllmain.cpp`: added HTHEME->class-name map (critical-section guarded), log-and-forward hooks for `OpenThemeData`/`OpenThemeDataEx`/`CloseThemeData`/`GetThemePartSize`/`GetThemeMargins`/`GetThemeColor`/`DrawThemeText`/`DrawThemeTextEx` plus `SetWindowPos`/`MoveWindow` filtered to `Start`/`SysPager`/`TrayClockWClass`; `Wrp81InstallThemeLayoutProbe(HMODULE)` exported (idempotent) and also invoked from `InstallWrp81Hooks()` after thread probes (`iat: theme-layout-probe ...`).
- `wrp81.def`: added missing uxtheme forwarders (`OpenThemeDataEx`, `GetThemePartSize`, `GetThemeMargins`, `DrawThemeText`, `DrawThemeTextEx`) and new probe/formatter exports.
- `Makefile`: added `tools/test_taskbar_theme_layout.exe` to `tests`.

### Build / patch / lockstep
- Commands (w64devkit on PATH): `make -B tests` (pass, built targets incl. new test), `make -B all` (pass), `tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe` (`PATCH: ALL_OK`), `copy /Y wrp81.dll dist\wrp81.dll` + `copy /Y wrp81.dll sandbox\payload\wrp81.dll` + copies for `explorer_wrp.exe`/`settingsyncpolicy.dll` (manual copy after `make dist` succeeded; `make sandbox-payload` reported Error 1 copying `run_wrp81_sandbox.ps1` but payload binaries/script already present).
- SHA-256 lockstep (root/dist/sandbox\payload identical): `wrp81.dll=746783436D8F447CE2E6CC1BF564A8238E96D632407444AD9C22FAA20084E42A`; `explorer_wrp.exe`/dist `explorer.exe`/sandbox `explorer.exe`=`28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- `sandbox\run_sandbox_with_cdb.ps1` not present; used `sandbox\wrp81_sandbox.wsb` (maps payload/output) which runs in-sandbox `run_wrp81_sandbox.ps1`. `.sandbox_run_once` was absent. Prior `sandbox\output` archived to `sandbox\output_archive_10t_manual` before run.
- Command: PowerShell `Start-Process C:\Windows\System32\WindowsSandbox.exe -ArgumentList '"'$wsb'"'` (one launch), polled for `sandbox_summary.txt` `RUN_COMPLETE=1` (3 min timeout). Observed: `SANDBOX_COMPLETE=True`.
- Summary (`sandbox_summary.txt`, SHA256=`D02DDB431A104A47E510392D9ADFA30A01F961BF9B1EC850A509D6718CF792EB`): `RUN_COMPLETE=1`, `LAUNCH_PID=4992`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `TRAY_OWNED_BY_TARGET=1` / `Shell_TrayWnd` found, WER BEX64 `twinui.pcshell.dll` `c0000409` (same class as 10s).
- Log (`sandbox\output\wrp81.log`, SHA256=`E5146A4FB3B804D9398E64E61FA3BEF59FB54579840AA402FB42B94521F916EE`, 346106 bytes).

### Probe evidence (from wrp81.log)
- Install: `wrp81: theme-layout-probe installed 9/10` then `iat: theme-layout-probe install FAILED` (both logged; 9/10 IAT name patches succeeded, one failed). Observed logged kinds: OpenThemeData/GetThemePartSize/GetThemeMargins/SetWindowPos. Not observed in log: OpenThemeDataEx/DrawThemeText/DrawThemeTextEx/GetThemeColor/MoveWindow class-tagged lines.
- `Start`: repeated `theme SetWindowPos class=Start ... rect=(0,0)-(0,40) flags=0x00000116 -> 1 caller= err=183` (width 0, height 40). No Start width>0 observed.
- `SysPager`: only lifecycle/create evidence (`lifecycle CREATE class=SysPager ... style=0x56010001 ...`) and no `theme SetWindowPos/MoveWindow class=SysPager` line observed.
- `TrayClockWClass`: register/show lifecycle evidence (`RegisterClassW class=TrayClockWClass`, `lifecycle SHOW class=TrayClockWClass ... visible=0`) and no `theme SetWindowPos/MoveWindow class=TrayClockWClass` line observed.
- `Button` / clock sizing path: `OpenThemeData class=Button ... caller=explorer.exe+0x399B1` then `GetThemePartSize class=Button ... iPartId=1 iStateId=5 hr=0x00000000 size=(13,11)` / later `size=(16,16)` (non-zero). `OpenThemeData class=Clock` first returned `hTheme=0000000000000000 err=2147943568` then later succeeded.
- `TaskBand2` margins: valid margins seen (e.g. part 1 margins=(3,3,0,0), part 5 margins=(10,10,4,4)); part 13 states 1-3 returned `hr=0x80070490` (E_ELEMENT_NOT_FOUND) with uninitialized margin values logged as-is (diagnostic evidence only).

### Interpretation (evidence-limited)
- Confirms `Start` is being positioned with width 0 (live SetWindowPos evidence), matching the reported symptom.
- Does **not** show SysPager/TrayClockWClass being positioned via patched SetWindowPos/MoveWindow in this run; they appear created/shown but no layout move/pos probe line was captured. This is consistent with "missing layout pass / not measured" rather than a proven zero-size theme measurement, but absence of a probe line is not proof the API was never called (one IAT slot failed to patch; MoveWindow not observed at all).
- Button/GetThemePartSize returned non-zero sizes in observed calls; no GetThemeColor/DrawThemeText/DrawThemeTextEx calls were observed in this run (may be due to crash timing or unpatched slot).
- No fix claimed. Same twinui.pcshell.dll BEX64/c0000409 crash remains.

### Files changed
- `src/dllmain.cpp`, `wrp81.def`, `Makefile`, `tools/test_taskbar_theme_layout.cpp`, `docs/real-target-report.md`, `docs/superpowers/plans/ledger-wrp81.md`.

## 10ai. TaskBand2 part-13 shim + Start caller RVA diagnostic (2026-12-07, Sandbox)

### Goal / constraints
- Targeted follow-up to 10ah: confirm whether TaskBand2 part 13 `GetThemeMargins` `0x80070490` (E_ELEMENT_NOT_FOUND) causes Start width to evaluate to 0, and log Start `SetWindowPos` caller RVA. Log-and-forward behavior preserved except the narrow TaskBand2 part-13 failure shim requested. No Windows/registry writes; one authorized Sandbox pass.

### Static disassembly (exact)
- Command: `objdump -d --start-address=0x14003e7d0 --stop-address=0x14003e930 explorer.exe` (TaskBand2 theme-metrics function containing 10ah callers `+0x3E8B7/+0x3E8F3`).
  - `0x14003e8b1: call *... -> IAT 0x140188bf0` (`GetThemePartSize`), return RVA `0x3E8B7`. Args: part `r8d=0xd` (13), state `r9d=0`, `eSize=1` (TS_TRUE), output `rdi+0x1b8`.
  - `0x14003e8ed: call *... -> IAT 0x140188b10` (`GetThemeMargins`) in loop, return RVA `0x3E8F3`. Args: part `0xd` (13), states `r9d=1,2,3` over 3 iterations, prop `0xE12` (TMT_CONTENTMARGINS), output `rsp+0x40`; on `hr<0` (`test %eax,%eax; js`) the store is skipped, leaving the destination uninitialized/stale.
- Command: `objdump -d --start-address=0x1400173c0 --stop-address=0x140017450 explorer.exe` (Start width=0 SetWindowPos caller).
  - `0x1400173e1: call 0x140017590` computes locals; `0x140017408: call *0x170ac2(%rip) -> IAT 0x140187ed0` (`SetWindowPos`) with hwnd=`[r14+8]`, x/y=0, cx=`[rbp-0x21]`, cy=`[rbp-0x1d]`, flags=`0x116`. Return RVA `0x1740E` matches live log. Width is computed upstream (0x140017590 / its inputs), not read from TaskBand2 part 13 margins.
- Command: `objdump -p explorer.exe |` filter `SetWindowPos|MoveWindow|DeferWindowPos`.
  - Observed normal user32 name imports: `SetWindowPos` (0x317, IAT slot in import table), `MoveWindow` (0x257), `Begin/End/DeferWindowPos`. `MoveWindow` is not delay-imported; absence of log lines means it was not called on this path/run (hook patches exe IAT).

### TDD / code (RED->GREEN)
- `tools/test_taskbar_theme_layout.cpp`: added shim helper checks (`Wrp81TaskBand2Part13ShimSize` / `Wrp81TaskBand2Part13ShimMargins`) for TaskBand2 part 13 + `0x80070490` => S_OK with `SIZE{54,40}` / `MARGINS{0,0,0,0}`, and no-op for other part/class/HR. New symbols absent in old DLL (RED) -> built/loaded DLL exports pass (GREEN). Final: `RESULT failures=0` (24 PASS).
- `src/dllmain.cpp`: `DescribeLifecycleCaller` now includes `twinui.pcshell.dll`/`twinui.dll` candidates; `Hooked_SetWindowPos` resolves caller for tracked classes and for `Start`, and logs `wrp81: theme Start-width-zero ...` when Start width==0. `Hooked_GetThemePartSize`/`Hooked_GetThemeMargins` shim TaskBand2* part 13 when real HR is `0x80070490` (E_ELEMENT_NOT_FOUND) to S_OK with requested metrics and log `shim=...`.
- `wrp81.def`: exported `Wrp81TaskBand2Part13ShimSize/Margins`.

### Build / patch / lockstep
- Commands (w64devkit on PATH): `make -B tests` (pass, warnings only), `make -B all` (pass), `tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe` (`PATCH: ALL_OK`), manual copy to `dist/` and `sandbox/payload/` (+ `run_wrp81_sandbox.ps1`).
- SHA-256 lockstep (root/dist/sandbox\payload identical): `wrp81.dll=8D7DF51471BBDF45EAC9B45D358CADD9DCDD52EA962EC1DD13E72A06B844F7C5`; `explorer_wrp.exe`/dist `explorer.exe`/sandbox `explorer.exe`=`28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10ai`. Launched `sandbox\wrp81_sandbox.wsb` via `Start-Process C:\Windows\System32\WindowsSandbox.exe` (one pass), waited for `RUN_COMPLETE=1`, stopped.
- Summary SHA256 `90CBC2C6FB2BA70BCFC5D8392CD99B99BF671E1B9ED0A9A18FE786ACC654D42F`: `RUN_COMPLETE=1`, `LAUNCH_PID=4964`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp` (4705974 bytes, copied as `sandbox\output\desktop_capture.bmp` SHA256 `6C6D8B2925D6A945CEB49B08E2D1F2C496E5ABCC1CEC9ABAF16F62305E3C6EC2`), `LOG_COPY_BYTES=524255`. WER/AppError: BEX64 `explorer.exe` faulting module `twinui.pcshell.dll` 10.0.19041.7844, exception `c0000409`, offset `0x00000000003bbbcf`.
- Log SHA256 `780D4D8E55EED630D3344436373A40561204C7A4266BEED1C881DCCDA82BE136` (524255 bytes).

### Probe/shim evidence
- `theme-layout-probe installed 9/10` + `iat: theme-layout-probe install FAILED` (still one slot not patched).
- TaskBand2 part 13 margins shim fired (15 lines): `GetThemeMargins class=TaskBand2* hTheme=... iPartId=13 iStateId=1..3 iPropId=3602 hr=0x00000000 margins=(0,0,0,0) shim=TaskBand2-part13-S_OK-0,0,0,0 caller=explorer.exe+0x3E8F3 err=183` (states 1-3 across multiple TaskBand2 theme handles). No GetThemePartSize part-13 shim line (real GetThemePartSize part 13 was already S_OK size=(1,1) as in 10ah).
- Start caller resolved/logged: `theme Start-width-zero caller=explorer.exe+0x1740E hwnd=0000000000040032 rect=(0,0)-(0,40)` (9 lines) and matching `theme SetWindowPos class=Start ... rect=(0,0)-(0,40) flags=0x00000116 -> 1 caller=explorer.exe+0x1740E err=183` (18 lines). Start width remained 0.
- SysPager/TrayClockWClass: still no `SetWindowPos/MoveWindow` probe lines; lifecycle/create/show only. `MoveWindow class=` count 0.

### Interpretation (evidence-limited)
- The requested TaskBand2 part-13 `0x80070490` margins failure is real and is now shimmed to S_OK/(0,0,0,0), but this did **not** change Start width (still 0px). Therefore TaskBand2 part 13 margin E_ELEMENT_NOT_FOUND is not the cause of Start width collapsing to 0.
- Start width=0 is computed upstream of the observed SetWindowPos call (`explorer.exe+0x1740E`, SetWindowPos IAT call at `0x140017408` using cx/cy locals from `0x140017590`), so the next diagnostic should target the width computation inputs in/around `0x140017590`.
- `MoveWindow` was not intercepted because it was not observed called (it is a normal IAT import, not delay-import); 9/10 patch status remains an open minor diagnostic gap.
- No fix claimed; same twinui.pcshell.dll BEX64/c0000409 crash remains.

## 10aj. APVisual slot +0x38 Start-width shim (milestone: START_WIDTH > 0) (2026-12-07, Sandbox)

### Goal / constraints
- TDD RED->GREEN for APVisual IID `22B3E85F-7280-49EE-BE04-99394C5DF367` slot +0x38 width fallback and for OpenThemeDataEx being optional in the theme-layout probe. No Windows/registry writes; live runs only in `sandbox\wrp81_sandbox.wsb`.

### TDD (RED -> GREEN)
- RED: `tools/test_taskbar_theme_layout.cpp` extended with `Wrp81ApVisualSlot38ShouldShimStartWidth` and `Wrp81ThemeLayoutProbeImportOptional` checks. Against old DLL (8d7df514...) the new symbols were missing: `FAIL apvisual-slot38-width-shim-symbol hr=0x8007007F`, `FAIL theme-layout-optional-import-symbol hr=0x8007007F`, `RESULT failures=2` (existing 24 checks passed).
- GREEN: added `wrp81::Wrp81ApVisualSlot38ShouldShimStartWidth(hr,value,outWidth)` in `src/apvisual_stub.h`; `Method07` (+0x38) now logs `cx=<resolved>` and applies `shim=StartWidth54` when S_OK would yield width 0 (non-zero preserved; failed HRESULT not shimmed). Exported wrapper in `src/com_hooks.cpp` and def. Added `Wrp81ThemeLayoutProbeImportOptional` in `src/dllmain.cpp`; `Wrp81InstallThemeLayoutProbe` now treats missing `uxtheme.dll!OpenThemeDataEx` as optional (logged, not counted) so present slots can succeed. Final test: `RESULT failures=0` (31 PASS).

### Build / patch / lockstep
- Commands (w64devkit on PATH): `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist`, then manual sync of `wrp81.dll`, `explorer_wrp.exe`/`explorer.exe`, `settingsyncpolicy.dll`, `sandbox\run_wrp81_sandbox.ps1` into `sandbox/payload/` (and `dist\wrp81.dll` corrected after a stale-copy miss).
- SHA-256 lockstep (root/dist/sandbox\payload identical): `wrp81.dll=C5960CEC927B56BE4EA49ECCB343B7D8BB1F792A949FB229883361B07A6A3B73`; `explorer_wrp.exe`/dist `explorer.exe`/sandbox `explorer.exe`=`28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE, milestone reached)
- Prior `sandbox\output` (10ai run) archived to `sandbox\output_archive_10aj`. Launched `sandbox\wrp81_sandbox.wsb` via `Start-Process C:\Windows\System32\WindowsSandbox.exe`, waited for `RUN_COMPLETE=1`.
- Summary SHA256 `DDBC9896B756CDF31CF2DA7673D2E8C98F9703B85E0DF43E0AE2F662D07B910D`: `RUN_COMPLETE=1`, `LAUNCH_PID=5008`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp` (4705974 bytes), `LOG_COPY_BYTES=706632`. WER: BEX64 `explorer.exe` faulting module `twinui.pcshell.dll` 10.0.19041.7844, exception `c0000409`, offset `0x00000000003bbbcf`.
- Log SHA256 `6F1D54E6121910FC7074C2274AC964EB41683569383340312C50CE93BDE9E5C3` (706632 bytes). Capture `desktop_capture.bmp` SHA256 `F5DD0DAD8D8A22BF20C66229E7B1F26D4AFE30A89ACD336250C93D72919D41EC` (4705974 bytes).

### Evidence (pid=5008, new run)
- Theme-layout probe: `wrp81: theme-layout-probe optional-missing uxtheme.dll!OpenThemeDataEx`, `wrp81: theme-layout-probe installed 9/9`, `iat: theme-layout-probe installed` (no install FAILED).
- APVisual +0x38: `cx=54 shim=StartWidth54 -> S_OK` observed (25 lines for pid 5008).
- Start sizing (milestone): `theme SetWindowPos class=Start hwnd=... rect=(0,0)-(54,40) flags=0x00000116 -> 1 caller=explorer.exe+0x1740E err=183` (9 lines, pid 5008). `Start-width-zero` diagnostic: 0 lines for pid 5008. No `(0,0)-(0,40)` Start SetWindowPos in pid 5008.

### Interpretation
- **Milestone 1 reached:** Start width is no longer 0px at `explorer.exe+0x1740E`; it is 54px after the APVisual slot+0x38 width fallback.
- The old 9/10 probe failure was caused by missing `OpenThemeDataEx` name import (confirmed 10ah/10ai) and is now handled as optional-missing.
- Shell still crashes with the same twinui.pcshell.dll BEX64/c0000409/0x3bbbcf (`0x000005BB`) before a stable post-fix desktop can be claimed; no further loops run after milestone 1.

## 10ak. VEH twinui crash-context diagnostic (2026-12-07, Sandbox)

### Goal / constraints
- TDD RED->GREEN for a VEH crash-context formatter + idempotent logged Vectored Exception Handler for `0xc0000409` / `0xC0000005` when RIP is inside `twinui.pcshell.dll` near `+0x3bbbcf`. One Sandbox pass only. No Windows/registry writes.

### TDD (RED -> GREEN)
- RED: `tools/test_taskbar_theme_layout.cpp` added checks for `Wrp81FormatTwinuiCrashVehContext` symbol + formatted content + truncation. Against old DLL (`c5960cec...`) got `FAIL veh-crash-context-format-symbol hr=0x8007007F`, `RESULT failures=1` (31 existing checks passed).
- GREEN: added `Wrp81FormatTwinuiCrashVehContext(...)` formatter and idempotent `Wrp81InstallTwinuiCrashVeh()` / `Wrp81TwinuiCrashVeh` (logs context, returns `EXCEPTION_CONTINUE_SEARCH`) in `src/dllmain.cpp`; exported in `wrp81.def`; installed from `InstallWrp81Hooks()`. Test: `RESULT failures=0` (33 PASS).

### Build / lockstep
- Commands: `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync (`wrp81.dll`, `explorer_wrp.exe`->`sandbox\payload\explorer.exe`, `settingsyncpolicy.dll`, `sandbox\run_wrp81_sandbox.ps1`, `dist\wrp81.dll`).
- SHA-256 lockstep (root/dist/sandbox\payload identical): `wrp81.dll=E29C44752FC759C31AEDB5A46126CE78715E0AEA8BD81916EAEFB75BD689B470`; `explorer_wrp.exe`/`dist+payload explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10ak`. Launched `sandbox\wrp81_sandbox.wsb` via `Start-Process C:\Windows\System32\WindowsSandbox.exe`, waited for `RUN_COMPLETE=1`.
- Summary SHA256 `06739C3102CBBB6F5872E26F28D343273953B3745D9030AB8CCA1D7ED94AD5F8`: `RUN_COMPLETE=1`, `LAUNCH_PID=5016`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=890073`. WER: BEX64 `explorer.exe` / faulting `twinui.pcshell.dll` 10.0.19041.7844, exception `c0000409`, fault offset `0x00000000003bbbcf` (same as 10ai/10aj).
- Log SHA256 `3448C4DF962598C23B42235886298C14B5D64773E0ADD04086766BA1A9E2EC21` (890073 bytes). Capture `desktop_capture.bmp` SHA256 `F50C1AFE5530805175E856F18E9D95AB66A0135DAD30B18DFD59528DBCD21CA8` (4705974 bytes).

### Evidence
- VEH installed: `[pid=5016 tid=5020] wrp81: veh twinui-crash installed`.
- No `wrp81: veh twinui.pcshell.dll+...` crash-context line captured in `wrp81.log` despite the same BEX64/c0000409/0x3bbbcf crash.
- Interpretation: VEH formatter/install works (symbol+log install present), but the handler filter (`RIP inside twinui.pcshell.dll` near `+0x3BB80..+0x3BC40`) did not match. Likely because `0xc0000409` fast-fail is raised from ntdll/kernelbase (`RtlFailFast2`) so VEH sees RIP in ntdll, not twinui.pcshell.dll; WER's "fault offset" is module-reported, not the VEH exception RIP. No object/register correlation available from this pass.

### Next
- Highest-signal next RED->GREEN: broaden VEH to log any `0xc0000409`/`0xC0000005` (first N occurrences, all modules) including RIP module+offset and key registers/stack-return snapshot, so fast-fail raised from ntdll still captures context; then correlate captured return/module data to twinui.pcshell+0x3bbbcf.

## 10al. Broadened VEH fast-fail capture (2026-12-07, Sandbox)

### Goal / constraints
- TDD RED->GREEN: broaden VEH capture to first N (4) `0xc0000409`/`0xC0000005` exceptions regardless of RIP module, logging RIP module+offset, rcx/rax/rsi/r12/r13/r14d/rsp and bounded stack words. One Sandbox pass only.

### TDD (RED -> GREEN)
- RED: added `Wrp81VehShouldCaptureCrash` + `Wrp81FormatCrashVehContextEx` symbol/content tests in `tools/test_taskbar_theme_layout.cpp`. Against old DLL (`e29c4475...`): `FAIL veh-should-capture-symbol hr=0x8007007F`, `FAIL veh-format-ex-symbol hr=0x8007007F`, `RESULT failures=2` (33 existing PASS).
- GREEN: implemented selector + generic formatter (module+offset/rsp/regs/stk[0..]) and updated `Wrp81TwinuiCrashVeh` to log first 4 matching exceptions regardless of RIP module (best-effort module resolve + ReadProcessMemory stack words), still `EXCEPTION_CONTINUE_SEARCH`. Exports added. Test: `RESULT failures=0` (38 PASS).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 lockstep (root/dist/sandbox\payload identical): `wrp81.dll=A9D50E6F03A4FD7A543E0D5EA8DDF124445A5057E8AE53786348DBB4A96EA07E`; `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10al`.
- Summary SHA256 `85953DC666C364D2C577D8E0558C1C59FD7F823A16F0B21C4444989CF15FE9BA`: `RUN_COMPLETE=1`, `LAUNCH_PID=4952`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=1073515`. WER: BEX64 `explorer.exe` faulting `twinui.pcshell.dll` 10.0.19041.7844, exception `c0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `9FB4242D0E331AFFB49505900173926BAFAA44172A295EF21010554CE3EBD43E` (1073515 bytes). Capture SHA256 `23A69710F6485B85C438160BFC965544DFCA05BBF6762FCDDA81960D47EE63DF` (4705974 bytes).

### Evidence
- `[pid=4952 tid=4956] wrp81: veh twinui-crash installed` present.
- No `wrp81: veh code=` crash-context line captured (log contains mixed old/new pid lines; searched all). Same 0xc0000409 BEX64 crash.
- Interpretation: broadened selector/formatter is unit-tested but the 0xc0000409 fast-fail was not delivered to the VEH in this run (fast-fail may bypass user-mode VEH/continue path). No register/stack correlation captured.

### Next
- Highest-signal next RED->GREEN: capture fast-fail by hooking `KernelBase!RaiseFailFastException` / `NtRaiseHardError` path or by installing an unhandled-exception filter + WER-local dump capture hook (if feasible in sandbox) / or add a `RtlAddVectoredExceptionHandler`-independent probe via import patch on fail-fast entry; alternatively instrument the specific twinui function prologue (IAT/inline hook in twinui.pcshell.dll) to log rcx/rax/rsi/r12/r13/r14d before the +0x120 vtable call.

## 10am. SEH/UEF policy + capture attempt (2026-12-07, Sandbox)

### Goal / constraints
- TDD RED->GREEN for SEH crash-context formatter/filter policy helper and SEH-adjacent capture hook. GCC/w64devkit cannot emit MSVC `__try/__except`; implemented testable policy/formatter plus UEF (`SetUnhandledExceptionFilter`) + existing VEH (observe-only, `EXCEPTION_CONTINUE_SEARCH`). No wrapping of twinui.pcshell.dll internal code (not ours).

### TDD (RED -> GREEN)
- RED: added `Wrp81SehCrashDisposition` symbol/policy tests in `tools/test_taskbar_theme_layout.cpp`. Old DLL (`A9D50E6F...`): `FAIL seh-crash-disposition-symbol hr=0x8007007F`, `RESULT failures=1` (38 existing PASS).
- GREEN: added `Wrp81SehCrashDisposition` (returns 0/EXCEPTION_CONTINUE_SEARCH; observe-only) and `Wrp81CrashUef` + install via `SetUnhandledExceptionFilter`; shared crash-context logger used by VEH/UEF (`[src=veh|uef]`). Exports/def updated. Test: `RESULT failures=0` (43 PASS).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 lockstep (root/dist/sandbox\payload identical): `wrp81.dll=C501368967A498E7AC2004067FC054E88EDBBF3EFFC4CC0D27E49F1E3876734D`; `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10am`.
- Summary SHA256 `583978770C221AB40F8933159F632F458783C816F4908E91E5D7B2C581F8EDAA`: `RUN_COMPLETE=1`, `LAUNCH_PID=4972`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=1257015`. WER: BEX64 `explorer.exe` faulting `twinui.pcshell.dll` 10.0.19041.7844, exception `c0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `1EF78CAFDCD5ED314F5D7F3A8AC123A37BDA566C5C86634304C4B999DB52BF01` (1257015 bytes). Capture SHA256 `D597A3F54B3601049B24FB67418592F1842EE1A10BA58F4C261E328D24BEEFC5` (4705974 bytes).

### Evidence
- `[pid=4972 tid=4976] wrp81: veh twinui-crash installed`
- `[pid=4972 tid=4976] wrp81: uef crash-capture installed`
- No `seh-source=` / `wrp81: veh code=` crash-context line captured. Same 0xc0000409 BEX64 crash.

### Interpretation
- 0xc0000409 fast-fail (STATUS_STACK_BUFFER_OVERRUN / fail-fast) was not delivered to VEH or UEF. Reactive exception-handler capture (VEH/UEF) is ineffective for this crash; `__try/__except` is unavailable under GCC and would also not wrap twinui.pcshell.dll internal code.

### Next
- Highest-signal next RED->GREEN: proactive in-process instrumentation of `twinui.pcshell.dll+0x3ba70` (or narrow hook at `+0x3bbc0..+0x3bbea`) via wrp81 import/IAT-independent patch to log `rcx`(object), vptr (`[rcx]`), `rsi`/`r12`/`r13`/`r14d` before dereferencing slot +0x120; correlate logged object/vptr to `sp-probe` records. This captures state before fail-fast.

## 10an. Proactive twinui loop probe (PAGE_GUARD) (2026-12-07, Sandbox)

### Goal / constraints
- TDD RED->GREEN for proactive twinui.pcshell.dll+0x3bbc0/+0x3bbcc loop probe formatter + expected-bytes validator + bounded log-only instrumentation. One Sandbox pass only. No Windows/registry writes.

### TDD (RED -> GREEN)
- RED: added `Wrp81FormatTwinuiLoopProbe` + `Wrp81TwinuiLoopProbeExpectedBytes` symbol/content tests in `tools/test_taskbar_theme_layout.cpp`. Old DLL (`C5013689...`): `FAIL twinui-loop-probe-format-symbol hr=0x8007007F`, `FAIL twinui-loop-probe-bytes-symbol hr=0x8007007F`, `RESULT failures=2` (43 existing PASS).
- GREEN: implemented formatter (rcx/vptr/vptrReadable/rsi/r12/r13/r14d) and bytes validator (expected 15-byte sequence at +0x3BBC0). Implemented `Wrp81InstallTwinuiLoopProbe` (verifies bytes/module bounds, arms PAGE_GUARD on target page, logs up to 8 hits, no code-byte patch) and VEH handling for guard-page/single-step. `RESULT failures=0` (48 PASS).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync before sandbox.
- Sandbox-run build SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=8183A5E5213A1697D90ABCFE89ADBB5416CDC4FBBE2F5F7E7E4633DA0364FA4C`; `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`; `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.
- Post-sandbox bugfix (no extra sandbox pass): fixed PAGE_GUARD to protect 0x1000 (single page) instead of full VirtualQuery region; rebuilt/synced fixed DLL hash `50B5FDA3DE7103542F8C63B479E1BC94F5CA9AA980DAE6326D53254A421172F5` (root/dist/sandbox\payload).

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10an`.
- Summary SHA256 `76580D93B70BC995D219AA6A3B4C36D853F373C94E7EDD13B4E88F1C83DBA694`: `RUN_COMPLETE=1`, `LAUNCH_PID=4940`, `TARGET_EXITED=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=1569824`. WER: APPCRASH `explorer.exe` faulting `twinui.pcshell.dll` 10.0.19041.7844, exception `0x80000001` (STATUS_GUARD_PAGE_VIOLATION), fault offset `0x000000000008fa00`.
- Log SHA256 `D66DD8378CEA424B7DC4384221448FFC8DDF3DCE638960B62E1F014D11DE35D0` (1569824 bytes). Capture SHA256 `49EE914B5199A4857E7128DB5C08A73709C2FA2FCC0842A7D0EB94D9EDDDBDFF` (4705974 bytes).

### Evidence
- `[pid=4940 tid=4944] wrp81: veh twinui-crash installed`
- `[pid=4940 tid=4944] wrp81: uef crash-capture installed`
- `[pid=4940 tid=5008] wrp81: twinui-loop-probe armed (page-guard)`
- No `twinui-loop rcx=` probe lines captured (`PROBE_COUNT=0`).

### Interpretation
- Probe armed (bytes matched) but caused APPCRASH before target hit: PAGE_GUARD was applied to the whole VirtualQuery region (`mbi.RegionSize`) instead of one 4KB page, so unrelated twinui code at +0x8fa00 hit STATUS_GUARD_PAGE_VIOLATION on a guarded page our VEH did not continue (fell through to continue-search). Fix applied in source post-run (single-page protect); no second sandbox pass run.

### Next
- Highest-signal next RED->GREEN: rerun one sandbox pass with fixed single-page PAGE_GUARD build (`50B5FDA3...`) to capture `twinui-loop rcx=/vptr=` lines and correlate with `sp-probe` vtable/component records; if page-wide single-step overhead is too high, switch to hardware breakpoint (DR0) on target thread(s).

## 10ao. Fixed single-page PAGE_GUARD probe sandbox attempt (2026-12-07, Sandbox)

### Goal / constraints
- One Sandbox pass only with fixed single-page PAGE_GUARD build (`wrp81.dll=50B5FDA3DE7103542F8C63B479E1BC94F5CA9AA980DAE6326D53254A421172F5`, lockstep with dist/sandbox\payload). No code changes.

### Preflight
- HEAD `c46d79b3e749e0f11203633af868976dff2dbcaf` (`main`), sandbox count 0. Lockstep confirmed: wrp81 `50B5FDA3...`, explorer `28423A417...`, settingsyncpolicy `03C6D5D5...` (root/dist/sandbox\payload identical).

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10ao`.
- Summary SHA256 `9E3055C7BD07EC765741B68AA468E646D709C427289E1630D0571BFACACBEE94` (3280 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4980`, `TARGET_EXITED=1 EXIT_CODE=0xC0000142`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=1570004`. No WER BEX/APPCRASH lines in summary.
- Log SHA256 `4894828E822310722786EEE4B8D85178A4AA2C2A646853F09E796C3607032BDD` (1570004 bytes): contains old pid lines (5016/4952/4972/4940) interleaved; only 3 pid=4980 lines (`attached`, `VEH installed handle=00000000010a0880`, `InitCommonControlsEx icc=0x0000C4FF ok=1 err=183`) then no further pid=4980 output. No `twinui-loop-probe armed` / no `twinui-loop rcx=` for pid 4980.
- Capture SHA256 `A410A72784DB0816DAB4B20A0250CF0753E613E7E7DD551749236843A438ECA2` (4705974 bytes).

### Interpretation
- Pass did not reach twinui loop probe: target process exited early with `0xC0000142` (STATUS_DLL_INIT_FAILED) after wrp81 DLL init logged 3 lines. No probe evidence collected. Cause of init failure not determined from this run (log is sparse/interleaved with prior-run content).
- Next: inspect why 0xC0000142 occurred (check sandbox DllMain/init path, confirm payload/imports), then rerun one sandbox pass with fixed single-page probe.

## 10ap. Clean-log single-pass retry of fixed PAGE_GUARD probe (2026-12-07, Sandbox)

### Goal / constraints
- One Sandbox retry only with fixed single-page PAGE_GUARD build (`wrp81.dll=50B5FDA3DE7103542F8C63B479E1BC94F5CA9AA980DAE6326D53254A421172F5`, lockstep root/dist/sandbox\payload). No source edits. Clean/rotated payload log before run.

### Preflight
- HEAD `ad979646e8a9b919a6cdb5825c31d199eae3356d` (`main`), sandbox count 0. Lockstep confirmed: wrp81 `50B5FDA3...`, explorer `28423A417...`, settingsyncpolicy `03C6D5D5...` (root/dist/sandbox\payload identical).

### Log rotation
- Archived prior `sandbox\output` to `sandbox\output_archive_10ap` (preserving prior archives). Backed up stale `sandbox\payload\wrp81.log` as `sandbox\output_archive_10ap\payload_wrp81_before_10ap.log` and deleted payload log before launch.

### Authorized Sandbox live pass (ONE)
- Summary SHA256 `E819DB5036E61C75D35A6DFBDEF55F089C0A057AF2A3A1100577C1C39AF0F242` (3275 bytes): `RUN_AT=2026-12-07T19:53:23.6762811+00:00`, `RUN_COMPLETE=1`, `LAUNCH_PID=4968`, `TARGET_PARENT_PID=4388`, `TARGET_EXITED=1 EXIT_CODE=0xC0000142`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=180`. Winlogon 1002 "shell stopped unexpectedly and explorer.exe was restarted"; `EVENTLOG_COUNT=1`, `WER_FILE_COUNT=0`.
- Log SHA256 `29CBFD501DCDA19514D046D8603F04FBDFB6E416702781479B000B16EDE7CE30` (180 bytes), clean (3 lines, only pid 4968): `wrp81: attached`, `wrp81: VEH installed handle=0000000001120880`, `wrp81: InitCommonControlsEx icc=0x0000C4FF ok=1 err=183`. No `tls:` line, no `iat:`/hook-install lines, no `twinui-loop-probe armed`, no `twinui-loop rcx=`.
- Capture SHA256 `A410A72784DB0816DAB4B20A0250CF0753E613E7E7DD551749236843A438ECA2` (4705974 bytes).

### Interpretation
- Reproduced 10ao: same clean 3-line DllMain-only log and STATUS_DLL_INIT_FAILED (`0xC0000142`) before TLS/hook/probe path. wrp81 DllMain returned TRUE (logged 3 steps). The fixed 50B5FDA3 DLL loads on host (test harness LoadLibrary/exports PASS, 48/48). Failure is not attributable to the PAGE_GUARD code change (probe installs much later, on twinui.pcshell.dll load). Evidence is consistent with sandbox/environment/process-init flake or another DLL init failure; not enough data to blame wrp81.
- Next: do NOT blindly retry again. Next step is a small RED->GREEN isolation before another sandbox pass: (1) verify 50B5FDA3 and 8183A5E5 both load via a minimal host LoadLibrary smoke that also exercises TLS-callback-observable behavior (or compare PE TLS/imports), and (2) if both clean, run ONE sandbox pass with clean log after rebuilding same source from clean tree / or instrumenting early TLS/DllMain sequencing only if reproduced with diagnostic build; otherwise treat as transient sandbox init flake and retry once with explicit fresh sandbox boot.

## 10aq. TLS/DllMain sequencing markers + fixed single-page PAGE_GUARD retry (2026-12-07, Sandbox)

### Goal / constraints
- Host PE/TLS inspection + LoadLibrary smoke for 50B5FDA3. RED->GREEN sequencing marker formatter/helper and explicit flushed markers in TLS callback, DllMain, InstallWrp81Hooks. One Sandbox pass. No Windows/registry writes.

### Host PE/TLS / LoadLibrary smoke (50B5FDA3)
- PE: PE32+ size 342051, TLS_RVA=0x2bcc0 TLS_SIZE=0x28 callbacks VA list at 0x37a89d930 (rva 0x2d930) contains 2 CRT callbacks (0x37a886520,0x37a886500) then null. Imports: COMCTL32/KERNEL32/msvcrt/USER32 only.
- Host LoadLibrary smoke (temp copy, clean log): `LOADED=0x7fff0c0f0000`; log contained only 3 DllMain lines (`attached`, `VEH installed`, `InitCommonControlsEx ok=1 err=183`) and no `tls:` / `iat:` / seq markers. 8183A5E5 binary not archived for binary comparison.

### TDD (RED -> GREEN)
- RED: added `Wrp81FormatSeqMarker` symbol/content tests in `tools/test_taskbar_theme_layout.cpp`. `FAIL seq-marker-format-symbol hr=0x8007007F`, 53 PASS, `RESULT failures=1`.
- GREEN: implemented `Wrp81FormatSeqMarker` (phase/pid/tid/status/flush) + `Wrp81LogSeqMarker` helper; exported in `wrp81.def`; added markers in TLS callback (`tls_attach` begin/atom_ok|atom_fail/end), DllMain (`dllmain_attach` begin/veh_ready/end), InstallWrp81Hooks (`hooks_install` begin/already_installed/fail_no_cocreate/end). Preserved single-page PAGE_GUARD logic. `tools\test_taskbar_theme_layout.exe` => `RESULT failures=0` (54 PASS).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=F5A33C6CFB51DF389A8CE7A15B308175D27AECA51B6E0C7B355BCAE1A4DDCCB8`, `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10aq`; stale payload log cleared.
- Summary SHA256 `9F92C299D70C390F198C0B274AF324AFBF3DC5386DA86C9D571FD0A8E30A7753` (26393 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4968`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=189929`. WER: BEX64 `explorer.exe` / `twinui.pcshell.dll` 10.0.19041.7844, exception `0xc0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `5C5652E8553AF41118C429835FFF015F452C0B6D1D5BAD4470F97C4162AC8E51` (189929 bytes, 709 lines, pid 4968 only). Capture SHA256 `9BACF2D9FE9D1FBAE3577322F55FBF61571E35F158D270F0EA2B26EE00679B82` (4705974 bytes).

### Sequencing evidence (pid 4968)
- `[pid=4968 tid=4972] wrp81: seq phase=tls_attach pid=4968 tid=4972 status=begin flush=1`
- `[pid=4968 tid=4972] wrp81: seq phase=tls_attach pid=4968 tid=4972 status=atom_ok flush=1`
- `[pid=4968 tid=4972] wrp81: seq phase=hooks_install pid=4968 tid=4972 status=begin flush=1`
- `[pid=4968 tid=4972] wrp81: seq phase=hooks_install pid=4968 tid=4972 status=end flush=1`
- `[pid=4968 tid=4972] wrp81: seq phase=tls_attach pid=4968 tid=4972 status=end flush=1`
- `[pid=4968 tid=4972] wrp81: seq phase=dllmain_attach pid=4968 tid=4972 status=begin flush=1`
- `[pid=4968 tid=4972] wrp81: seq phase=dllmain_attach pid=4968 tid=4972 status=veh_ready flush=1`
- `[pid=4968 tid=4972] wrp81: seq phase=dllmain_attach pid=4968 tid=4972 status=end flush=1`

Ordering proves TLS callback ran before DllMain and completed hook install before DllMain attach logging. (Host LoadLibrary smoke did not show tls/iat markers; sandbox real-exe run did.)

### Probe / crash evidence
- `[pid=4968 tid=5040] wrp81: twinui-loop-probe armed (page-guard)` present.
- `twinui-loop rcx=` probe records: `PROBE_COUNT=0`.
- Crash remained original twinui.pcshell.dll BEX64 `0xc0000409` offset `0x00000000003bbbcf` (exit 0x000005BB). No 0xC0000142.

### Interpretation
- 0xC0000142 init failure did not reproduce on this pass (clean run, full init). Sequencing markers remove ambiguity: TLS->hooks->DllMain completed.
- Fixed single-page PAGE_GUARD avoided the previous self-inflicted 0x80000001 crash but captured nothing: VEH only logs when `RIP==base+0x3BBCC`; the observed crash RIP is `+0x3BBCF` (next instruction, same basic block). Guard may trigger on other page RIPs and single-step through, but the probe never logged the target address. Probe is armed but miss-targeted/too narrow.

### Next
- RED->GREEN: widen probe match to log on RIP in `base+0x3BBC0..+0x3BBD6` (or include +0x3BBCF) and capture rcx/vptr/rax context; keep bounded count and single-page guard. If page single-step overhead is problematic, switch to DR0 hardware breakpoint on +0x3BBCC/+0x3BBCF.

## 10ar. Widened twinui loop probe window (+0x3BBC0..+0x3BBD6) (2026-12-07, Sandbox)

### Goal / constraints
- RED->GREEN widen probe match to `base+0x3BBC0..+0x3BBD6` (including +0x3BBCF) and formatter output for offset + rcx/rax/vptr/rsi/r12/r13/r14d. Keep single-page PAGE_GUARD (0x1000) + single-step re-arm. One Sandbox pass.

### TDD (RED -> GREEN)
- RED: added `Wrp81FormatTwinuiLoopProbeEx` + `Wrp81TwinuiLoopProbeOffsetInRange` tests (range start/crash/end/before/after; Ex formatter content incl. off+rax). `FAIL twinui-loop-probe-format-ex-symbol hr=0x8007007F`, `FAIL twinui-loop-probe-range-symbol hr=0x8007007F`, 54 PASS, `RESULT failures=2`.
- GREEN: implemented `Wrp81TwinuiLoopProbeOffsetInRange` (0x3BBC0..0x3BBD6 inclusive), `Wrp81FormatTwinuiLoopProbeEx` (off/rcx/rax/vptr/rsi/r12/r13/r14d), updated VEH handler to log on any RIP in range and pass offset+rax. `RESULT failures=0` (60 PASS).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=ACF0B2C5C5F7BA526678E1614B52C0D7799F88E8E51CF4B15723353B736D4EF8`, `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10ar`; stale payload log cleared.
- Summary SHA256 `0E37DD25548FE21082993B5DBBC54C8345C356503467AA3A643544F931C48D23` (26393 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4956`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=184388`. WER: BEX64 `explorer.exe` / `twinui.pcshell.dll` 10.0.19041.7844, exception `0xc0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `4100470CD08917F6DE42F1F887DFCE81220DE3409553B7F4C38EE571E7998D16` (184388 bytes, 702 lines, pid 4956 only). Capture SHA256 `D7567A495D4E62ABA5FC84181A1DA82FE9241DA1F0C178DF58242129C5310918` (4705974 bytes).

### Evidence
- Sequencing OK (tls_attach begin/atom_ok -> hooks_install begin/end -> tls_attach end -> dllmain_attach begin/veh_ready/end).
- `[pid=4956 tid=5020] wrp81: twinui-loop-probe armed (page-guard)`.
- `twinui-loop` probe records (off/rcx/rax/vptr/rsi/r12/r13/r14d): `PROBE_COUNT=0`.
- No `wrp81: veh code=` / no crash-context capture.

### Interpretation
- Widened range (including crash offset 0x3BBCF) still produced no probe records. PAGE_GUARD armed but the expected range hit was not observed/logged before the same 0xc0000409 crash; cause of miss is not proven (page-guard delivery/single-step interaction on this hot page remains suspect). The probe mechanism is not yielding evidence.

### Next
- Highest-signal next: switch from PAGE_GUARD page-wide trapping to a DR0 hardware breakpoint on `base+0x3BBCF` (or +0x3BBCC) installed on relevant thread(s), logging rcx/rax/[rcx] vptr/rsi/r12/r13/r14d in the VEH on EXCEPTION_SINGLE_STEP/DR0 hit; avoids whole-page single-step noise. Keep as RED->GREEN unit-tested formatter/range helper.

## 10as. DR0 hardware breakpoint loop probe (2026-12-07, Sandbox)

### Goal / constraints
- RED->GREEN switch from PAGE_GUARD to DR0 execution breakpoint for twinui.pcshell.dll loop probe (+0x3BBCC target, range +0x3BBC0..+0x3BBD6). One Sandbox pass.

### TDD (RED -> GREEN)
- RED: added DR7/DR6 helper tests (`Wrp81Dr7EnableLocalDr0`, `Wrp81Dr7DisableLocalDr0`, `Wrp81Dr6IsDr0Hit`). `FAIL dr7-enable-symbol hr=0x8007007F`, `FAIL dr7-disable-symbol hr=0x8007007F`, `FAIL dr6-dr0-hit-symbol hr=0x8007007F`, 57 PASS, `RESULT failures=3`.
- GREEN: implemented DR7 enable/disable/DR6 hit helpers; replaced PAGE_GUARD probe with DR0 arming (thread snapshot suspend/get/set/resume + current thread) and VEH SINGLE_STEP handler that logs on DR0 hit/in-range RIP, disables DR0 (L0 clear) + sets RF, bounded to 8 logs. `RESULT failures=0` (69 PASS).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=D7042E910408C3204A435B0618215E3D6857A74ECB802181D26EDF2C1AE1CB79`, `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10as`; stale payload log cleared.
- Summary SHA256 `D5AFE8C843E43F2245DB6CA3F2E36980D23D05099546D31562E437848D297A5B` (26392 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4928`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=184395`. WER: BEX64 `explorer.exe` / `twinui.pcshell.dll` 10.0.19041.7844, exception `0xc0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `FF8049C29D72E062A1C409717BC0D71BF9FBE205E8CA1A65A9070418469C4283` (184395 bytes, 702 lines, pid 4928 only). Capture SHA256 `BDCDE2FCBCBE49FB61449DCFE70CAF2B0169BF6BF46A9B03C355BC849AE1BC15` (4705974 bytes).

### Evidence
- Sequencing OK (tls_attach begin/atom_ok -> hooks_install begin/end -> tls_attach end -> dllmain_attach begin/veh_ready/end).
- `[pid=4928 tid=5000] wrp81: twinui-loop-probe armed (dr0) threads=13 self=1`.
- `twinui-loop` probe records (off/rcx/rax/vptr/rsi/r12/r13/r14d): `PROBE_COUNT=0`.
- No `wrp81: veh code=` / no crash-context capture.

### Interpretation
- DR0 armed on 13 existing threads + current thread at twinui load, but no hit captured before same 0xc0000409 crash at +0x3BBCF. Likely the faulting thread was created after arming (DR0 is per-thread context), so it never had the breakpoint. PAGE_GUARD tripwire would arm new threads on first page touch but was removed in this revision.

### Next
- Highest-signal next: hybrid tripwire - keep DR0 on existing threads, and also set one-page PAGE_GUARD as a one-shot per-thread arming trap: on guard hit set DR0 in context + RF/continue (do not re-arm guard globally in the old noisy way; or re-arm guard only until DR0 is set for that thread) so new threads get DR0 before executing the target. Alternatively hook thread creation / use loader notification + periodic scan (risky). RED->GREEN the arming helper.

## 10at. Hybrid PAGE_GUARD tripwire + per-thread DR0 arming (2026-12-07, Sandbox)

### Goal / constraints
- RED->GREEN hybrid: keep DR0 on existing threads + add one-page (0x1000) PAGE_GUARD tripwire to arm DR0 on new threads on first touch, without whole-page single-stepping storm. One Sandbox pass.

### TDD (RED -> GREEN)
- RED: added `Wrp81TwinuiLoopProbeIsGuardTripwireHit` and `Wrp81TwinuiLoopProbeShouldRearmGuard` tests (target-page hit, page-end hit, next-page miss, wrong code; rearm decision). `FAIL guard-tripwire-symbol hr=0x8007007F`, `FAIL guard-rearm-symbol hr=0x8007007F`, 67 PASS, `RESULT failures=2`. (Initial test had bad page-base fixtures; fixed test to use real containing page.)
- GREEN: implemented helpers + VEH hybrid: STATUS_GUARD_PAGE_VIOLATION on target page => set DR0 in faulting thread context, TF one-step, set rearm flag; SINGLE_STEP non-DR0-hit with rearm flag => re-arm PAGE_GUARD once; DR0 hit/in-range => log+disarm DR0+RF. Install sets PAGE_GUARD on target page and arms existing threads. `RESULT failures=0` (76 PASS).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=BB9FDF09CCD415D809FBBEBE018161550B9B3B29EFCAA608CA72844AFE405959`, `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10at`; stale payload log cleared.
- Summary SHA256 `224A41FF3A63F93DFFE6C1457CBE74FDC1DB507DDB84D0FE1BE9ADA47195280F` (26393 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=5032`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=184393`. WER: BEX64 `explorer.exe` / `twinui.pcshell.dll` 10.0.19041.7844, exception `0xc0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `07387BC71B38ABA771EB2C92BC0FCE568AE443A8C6CAA0E691B6E975C1172C4D` (184393 bytes, 701 lines, pid 5032 only). Capture SHA256 `CF75F78585B42A10AA3C896CDCC750B379E70F0D73D43A6B86AEA86648A9CAB8` (4705974 bytes).

### Evidence
- Sequencing OK.
- `[pid=5032 tid=5096] wrp81: twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`.
- `twinui-loop` probe records (off/rcx/rax/vptr/rsi/r12/r13/r14d): `PROBE_COUNT=0`.
- No `wrp81: veh code=` / no crash-context capture.

### Interpretation
- Hybrid armed correctly (DR0 on 13 existing threads + self, PAGE_GUARD tripwire active). Still no log. Most plausible explanation given evidence: the faulting instruction (+0x3BBCF, first touch of that guarded page by the crashing thread) triggered STATUS_GUARD_PAGE_VIOLATION; VEH armed DR0 + TF and continued (but did not log on tripwire); the instruction then executed and raised non-continuable 0xc0000409 fast-fail, so the single-step/DR0 logging never ran and VEH did not receive the fast-fail. This fits all observations.

### Next
- Small RED->GREEN: log `Wrp81TwinuiLoopProbeLog` in the STATUS_GUARD_PAGE_VIOLATION tripwire branch (when in range / under budget) BEFORE continuing execution, so we capture rcx/rax/vptr state even if the instruction fast-fails on resume. Keep DR0 arming as secondary.

## 10au. Log on guard-tripwire hit before continue (2026-12-07, Sandbox)

### Goal / constraints
- RED->GREEN: log `Wrp81TwinuiLoopProbeLog` in STATUS_GUARD_PAGE_VIOLATION tripwire branch (when RIP in +0x3BBC0..+0x3BBD6 and under budget) before arming DR0+TF+continue. One Sandbox pass.

### TDD (RED -> GREEN)
- RED: added `Wrp81TwinuiLoopProbeShouldLogTripwire(inRange, logs, maxLogs)` tests. `FAIL tripwire-log-symbol hr=0x8007007F`, 75 PASS, `RESULT failures=1`.
- GREEN: implemented helper/export; guard-tripwire branch now logs before arming DR0+TF+continue. `RESULT failures=0` (81 PASS).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=2CD2C9CD06AE2A62B20CC9146F53B9037EC6B60C2D7AE4173B279C6F7DF1E70B`, `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10au`; stale payload log cleared.
- Summary SHA256 `D08537A3EAB9556B6307C7EE4CE8B7F0BBA72D1A29707401E7745D4D43C4662D` (26675 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4964`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=184392`. WER: BEX64 `explorer.exe` / `twinui.pcshell.dll` 10.0.19041.7844, exception `0xc0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `64A310361856CB731AF0DC3B9BAC9012E0DE6F5EDEF1BC8FF3C59B0D54476321` (184392 bytes, 701 lines, pid 4964 only). Capture SHA256 `4B6D8A2F910FFD65F8B60F0EA957FC37C2B92EB0BEC8E6652FABC0D232C3ED52` (4705974 bytes).

### Evidence
- Sequencing OK.
- `[pid=4964 tid=5032] wrp81: twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`.
- `twinui-loop` probe records (off/rcx/rax/vptr/rsi/r12/r13/r14d): `PROBE_COUNT=0`.
- No `wrp81: veh code=` / no crash-context capture.

### Interpretation
- No probe record despite guard-tripwire logging being enabled. Possible explanations (not proven): guard did not fire for the crashing access; guard fired but out-of-range path was taken (would be surprising since crash offset is in range); or process terminated before log flush (unlikely, log uses open/write/close). Next diagnostic must confirm whether target-page STATUS_GUARD_PAGE_VIOLATION is delivered at all.

### Next
- RED->GREEN: log any target-page STATUS_GUARD_PAGE_VIOLATION tripwire hit (even out-of-range) with raw RIP/off/count before arming DR0+TF, so we can prove delivery and see actual RIP. Then rerun one sandbox pass.

## 10aw. Guard-tripwire logs any target-page hit; budget consumed by page-walk (2026-12-07, Sandbox)

### Goal / constraints
- RED->GREEN: log any bounded target-page STATUS_GUARD_PAGE_VIOLATION hit (rip/off/inRange/logs + rcx/rax/vptr/rsi/r12/r13/r14d) before DR0+TF, including out-of-range RIPs; separate guard-tripwire budget from DR0 probe budget. One Sandbox pass.

### TDD (RED -> GREEN)
- RED: changed `Wrp81TwinuiLoopProbeShouldLogTripwire` expectations to allow out-of-range under bounded cap (and added out-of-range formatter case). `FAIL tripwire-log-out-of-range-under-budget hr=0x00000000`, `FAIL tripwire-log-out-of-range-last-slot hr=0x00000000`, 90 PASS, `RESULT failures=2`.
- GREEN: policy returns TRUE for any hit under cap (inRange reported, not a gate); guard-tripwire uses separate counter `g_twinuiGuardTripwireLogs` with cap 64 (DR0 probe logs remain separate cap 8). `RESULT failures=0` (93 PASS in focused test; full suite built clean).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=D8C727CE1ACC946F54FF4E2119B5CBB13F48DD22BFE9D3A0C705BD69E7319168`, `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10aw`; stale payload log cleared.
- Summary SHA256 `3CB24BDD72E69144A758D6A93C01BA448B2CB2CF5BE1AD22950395B1E96DE64D` (26393 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=5004`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=202152`. WER: BEX64 `explorer.exe` / `twinui.pcshell.dll` 10.0.19041.7844, exception `0xc0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `692B1FD03A183EBC9D0552D7CCA284D349178CABDF90374C37D5E8E558717FCF` (202152 bytes, 765 lines, pid 5004 only). Capture SHA256 `08ECFD732DF6ADB310990BCBF69EAB4D66FF1289BD68F0EBD59759A67A6F21FF` (4705974 bytes).

### Captured target-page guard hits (64/64 guard budget consumed, all out-of-range)
- `[pid=5004 tid=5072] twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`
- 64 `twinui-guard-tripwire` records, all `inRange=0`, logs 0..63. Offsets walked page execution: 0x3B514/0x3B51B (alternating, early), then 0x3B380..0x3B3B3, 0x3B530..0x3B5EF (sequential instruction-by-instruction walk). No in-range (`+0x3BBC0..+0x3BBD6`) hit captured (`INRANGE_COUNT=0`).
- Sample registers (walk region): rcx varied (0x...A805E0/0x...974170 then 0x80070057 then object pointers 0x0000000006DBF448/0x7FFE0380), vptr=[rcx] readable sometimes 1 but value 0 in sampled hits; rsi/r12/r13/r14d varied by sub-region. Not the crash-site register state.
- No `twinui-loop off=` DR0-probe record; no `wrp81: veh code=` crash-context line.

### Interpretation
- Guard-tripwire delivery + DR0+TF rearm mechanism confirmed working: it single-stepped/rearmed across the guarded page and progressed through offsets. Budget (64) was exhausted by the page-walk before reaching target range (+0x3BBC0..+0x3BBD6, ~0x5D0 bytes past last captured 0x3B5EF). Out-of-range logging proves delivery but starves the in-range capture.

### Next
- RED->GREEN: reserve logging for in-range hits (or only log in-range) while still re-arming/continuing for out-of-range hits without consuming budget; keep bounded in-range capture. Rerun one sandbox pass to capture +0x3BBCF register state.

## 10ax. Main budget reserved for inRange=1; out-of-range silent re-arm (2026-12-07, Sandbox)

### Goal / constraints
- RED->GREEN: reserve main guard/loop log budget for inRange=1 (+0x3BBC0..+0x3BBD6); out-of-range hits silently re-arm PAGE_GUARD+TF with tiny separate sample cap (<=4). One Sandbox pass.

### TDD (RED -> GREEN)
- RED: added `Wrp81TwinuiLoopProbeShouldLogGuardTripwire(inRange,inRangeLogs,inRangeMax,outSampleLogs,outSampleMax)` tests (in-range consumes main budget; out-of-range uses only tiny sample cap, ignores main budget). `FAIL guard-tripwire-policy-symbol hr=0x8007007F`, 97 PASS, `RESULT failures=1`.
- GREEN: implemented/exported policy helper; VEH uses main `g_twinuiLoopProbeLogs` (cap 8) for inRange=1 and `g_twinuiGuardTripwireSampleLogs` (cap 4) for out-of-range samples; out-of-range still arms DR0+TF and rearms guard silently. `RESULT failures=0` (105 PASS focused).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=18712EC7879C54E2DD5B05F004C3DAF179C7537636B1E3298FD2AA5C049FE348`, `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10ax`; stale payload log cleared.
- Summary SHA256 `299B6D91B4485EDD7105FD7383794530BB94AC1F9EA43E2BF0B8A76A5F793DBD` (26393 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4952`, `TARGET_EXITED=1 EXIT_CODE=0x000005BB`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=185355`. WER: BEX64 `explorer.exe` / `twinui.pcshell.dll` 10.0.19041.7844, exception `0xc0000409`, fault offset `0x00000000003bbbcf`.
- Log SHA256 `EDED5B2E1C03AE2049DB9F284CE9E2C6D86EBA323DB5A790093415A63CAC6B76` (185355 bytes, 703 lines, pid 4952 only). Capture SHA256 `F308D9FEAD4F2382DF10D16E0C3C0782FFE3825D0EB2A21F9BB718540C147C16` (4705974 bytes).

### Captured target-page guard hits
- `[pid=4952 tid=5020] wrp81: twinui-loop-probe armed (dr0+guard) threads=14 self=1 guard=1`
- 4/4 out-of-range sample logs only (cap respected), all inRange=0, then silent re-arm:
  - `rip=0x00007FFFD64FB514 off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFD6B105E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD654FA00 r13=0x0000000000000001 r14d=0xD64C0000`
  - `rip=0x00007FFFD64FB51B off=0x0003B51B inRange=0 logs=1 rcx=0x00007FFFD6B105E0 rax=0x00007FFFD6B121F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD654FA00 r13=0x0000000000000001 r14d=0xD64C0000`
  - `rip=0x00007FFFD64FB514 off=0x0003B514 inRange=0 logs=2 rcx=0x00007FFFD6A04170 rax=0x00007FFFD654F630 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD654FA00 r13=0x0000000000000001 r14d=0xD64C0000`
  - `rip=0x00007FFFD64FB51B off=0x0003B51B inRange=0 logs=3 rcx=0x00007FFFD6A04170 rax=0x00007FFFD6B121F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD654FA00 r13=0x0000000000000001 r14d=0xD64C0000`
- `INRANGE_COUNT=0`. No `twinui-loop off=` DR0 record. No `wrp81: veh code=` crash-context line.

### Interpretation
- Out-of-range budget no longer starved capture. Only 4 samples logged, then silent re-arm as intended. Still no in-range capture despite same crash at +0x3BBCF. Likely cause: PAGE_GUARD is one-shot/cleared by CPU on fault; we re-arm only on the faulting thread's single-step, leaving a window where other threads execute the unguarded page. The crashing thread can hit +0x3BBCF during that window (no guard, no DR0 on that thread) and fast-fail. Also the sampled thread was looping at 0x3B514/0x3B51B, so silent single-stepping may keep that thread busy while another thread crashes.

### Next
- On any target-page guard hit, arm DR0 on all threads (not just faulting thread) before continuing/rearming; keep in-range-only main log budget. This closes the new-thread/window gap for the DR0 path. One sandbox pass.

## 10ay. All-thread DR0 snapshot on guard hit (2026-12-07, Sandbox - no crash observed)

### Goal / constraints
- RED->GREEN: arm DR0 across all threads via thread snapshot on target-page STATUS_GUARD_PAGE_VIOLATION hit (skip current thread via helper), while keeping in-range-only main log budget (cap 8) and out-of-range sample cap (<=4). One Sandbox pass.

### TDD (RED -> GREEN)
- RED: added `Wrp81TwinuiLoopProbeShouldArmThreadSnapshot(currentTid,candidateTid)` tests (arm other, skip current, skip zero). `FAIL guard-arm-thread-symbol hr=0x8007007F`, 105 PASS, `RESULT failures=1`.
- GREEN: implemented/exported helper; added `Wrp81ArmTwinuiLoopProbeAllThreads()` used by install and by guard-hit VEH path (arms all other threads on every target-page guard hit before TF+rearm). `RESULT failures=0` (108 PASS focused).

### Build / lockstep
- `make -B tests && make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` + payload sync.
- SHA-256 (root/dist/sandbox\payload identical): `wrp81.dll=ECFF827470A92E944DAEA4DFF8A36C17B99118474B9194BCDE068BC3959686A2`, `explorer_wrp.exe`/dist+payload `explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10ay`; stale payload log cleared.
- Summary SHA256 `E54D9BED3D68229E9014102EE5EF50F7A6C02870472CE8BA7D75EDF8E382A594` (9639 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4948`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=148572`.
- Log SHA256 `DBB1059523D9345E470212851117959CD83BB7D3319E2A025C590A34F900E137` (148572 bytes, 541 lines, pid 4948 only). Capture SHA256 `49EE914B5199A4857E7128DB5C08A73709C2FA2FCC0842A7D0EB94D9EDDDBDFF` (4705974 bytes).

### Captured target-page guard hits
- `[pid=4948 tid=5012] wrp81: twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`
- 4/4 out-of-range sample logs only (cap respected), all inRange=0:
  - `rip=0x00007FFFDBF3B514 off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFDC5505E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFDBF8FA00 r13=0x0000000000000001 r14d=0xDBF00000`
  - `rip=0x00007FFFDBF3B51B off=0x0003B51B inRange=0 logs=1 rcx=0x00007FFFDC5505E0 rax=0x00007FFFDC5521F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFDBF8FA00 r13=0x0000000000000001 r14d=0xDBF00000`
  - `rip=0x00007FFFDBF3B514 off=0x0003B514 inRange=0 logs=2 rcx=0x00007FFFDC444170 rax=0x00007FFFDBF8F630 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFDBF8FA00 r13=0x0000000000000001 r14d=0xDBF00000`
  - `rip=0x00007FFFDBF3B51B off=0x0003B51B inRange=0 logs=3 rcx=0x00007FFFDC444170 rax=0x00007FFFDC5521F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFDBF8FA00 r13=0x0000000000000001 r14d=0xDBF00000`
- `INRANGE_COUNT=0`. No `twinui-loop off=` DR0 record. No `wrp81: veh code=` crash-context line.

### Interpretation
- No crash observed in this pass (`TARGET_EXITED=0`, `WER_FILE_COUNT=0`), so no in-range capture expected. Probe armed and out-of-range sampling behaved as designed. The all-thread DR0 snapshot-on-guard-hit change is unproven by this run (no crash). Needs a rerun to confirm it catches the +0x3BBCF crashing thread.

## 10az. Sandbox rerun on 12a5627 (all-thread DR0 snapshot) - no crash observed (2026-12-07, Sandbox)

### Goal / constraints
- One authorized Sandbox pass on unchanged `12a5627` (`wrp81.dll=ECFF8274...`) to reproduce twinui crash and test all-thread DR0 snapshot capture. No source/test/def edits.

### Preflight
- `main` @ `12a5627123bcba5910ee244a4e27ad0f4ae47319`.
- Lockstep verified (root/dist/sandbox\payload identical): `wrp81.dll=ECFF827470A92E944DAEA4DFF8A36C17B99118474B9194BCDE068BC3959686A2`, `explorer=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`. Sandbox count 0.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10az`; stale payload log cleared.
- Summary SHA256 `B49AF42A1EEFE1C8A0D24B76CB499784EB1CF6AD2602F06027235346977B290F` (9639 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=5068`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=151696`.
- Log SHA256 `FCE2AED4433DCD574B72410D3D2439532ABAE6E80553A353CCD3F896A391C0C1` (151696 bytes, 541 lines, pid 5068 only). Capture SHA256 `49EE914B5199A4857E7128DB5C08A73709C2FA2FCC0842A7D0EB94D9EDDDBDFF` (4705974 bytes).

### Captured target-page guard hits
- `[pid=5068 tid=4116] wrp81: twinui-loop-probe armed (dr0+guard) threads=14 self=1 guard=1`
- 4/4 out-of-range sample logs only (cap respected), all inRange=0:
  - `rip=0x00007FFFD64CB514 off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFD6AE05E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD651FA00 r13=0x0000000000000001 r14d=0xD6490000`
  - `rip=0x00007FFFD64CB51B off=0x0003B51B inRange=0 logs=1 rcx=0x00007FFFD6AE05E0 rax=0x00007FFFD6AE21F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD651FA00 r13=0x0000000000000001 r14d=0xD6490000`
  - `rip=0x00007FFFD64CB514 off=0x0003B514 inRange=0 logs=2 rcx=0x00007FFFD69D4170 rax=0x00007FFFD651F630 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD651FA00 r13=0x0000000000000001 r14d=0xD6490000`
  - `rip=0x00007FFFD64CB51B off=0x0003B51B inRange=0 logs=3 rcx=0x00007FFFD69D4170 rax=0x00007FFFD6AE21F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD651FA00 r13=0x0000000000000001 r14d=0xD6490000`
- `INRANGE_COUNT=0`. No `twinui-loop off=` DR0 record. No `wrp81: veh code=` crash-context line. No `sp-probe` correlation.

### Interpretation
- No twinui crash observed (`TARGET_EXITED=0`, `WER_FILE_COUNT=0`), so all-thread DR0 snapshot capture could not be exercised for +0x3BBCF. Probe armed and sample-cap behaved as intended. Result inconclusive for the crash-capture hypothesis (same as 10ay).

## 10ba. Disassembly of twinui.pcshell.dll +0x3BBA0..+0x3BBF5 and crash/no-crash comparison (2026-12-07, read-only)

### Preflight (read-only)
- `main` @ `a7b7369239fd811918fe4efaf08a30ecba63f5e5`. Lockstep verified: `wrp81.dll=ECFF827470A92E944DAEA4DFF8A36C17B99118474B9194BCDE068BC3959686A2`, `explorer=28423A417...`, `settingsyncpolicy.dll=03C6D5D5...` (root/dist/sandbox\payload). Sandbox count 0. No source/test/def edits.

### Disassembly (local C:\Windows\System32\twinui.pcshell.dll, 10.0.19041.7844, objdump)
- `+0x3BBAF: mov 0x120(%r13),%rsi`  ; begin iterator
- `+0x3BBB6: mov 0x128(%r13),%r12`  ; end iterator
- `+0x3BBC0: cmp %r12,%rsi` / `je 0x18003bcd7` ; loop end
- `+0x3BBC9: mov (%rsi),%rcx`        ; rcx = *rsi (element/object pointer)
- `+0x3BBCC: mov (%rcx),%rax`        ; rax = vptr
- `+0x3BBCF: mov 0x120(%rax),%rax`   ; rax = vtable slot +0x120 (method 0x24)  **<-- WER fault offset**
- `+0x3BBD6: call *0x508424(%rip)`   ; CFG indirect call (__guard_dispatch_icall_fptr)
- `+0x3BBDC: nop` / `cmp %r14d,%eax` / `je 0x18003bcb6` / `add $0x8,%rsi` / `jmp 0x3BBC0`

Interpretation: loop over array at [r13+0x120, r13+0x128) of 8-byte pointers; for each object calls vtable slot +0x120 and compares result to r14d. Crash at +0x3BBCF means rax (vptr loaded from [rcx]) was invalid for a +0x120 read. Root signal needed: rcx (object ptr) and [rcx] (vptr) at that iteration. WER reported 0xc0000409 P9=7 (FAST_FAIL_FATAL_APP_EXIT) at offset 0x3BBCF - unusual for a plain mov (would normally be AV); offset still identifies this instruction/site.

### Crash vs no-crash comparison (actual runs)
- 10av (crash): LAUNCH_PID=4984 EXIT=0x000005BB WER=2 LOG_COPY_BYTES=186476 log_lines=709 probes=8 inrange=0. Armed dr0+guard threads=14.
- 10aw (crash): LAUNCH_PID=5004 EXIT=0x000005BB WER=2 LOG_COPY_BYTES=202152 log_lines=765 probes=64 inrange=0 (page-walk reached 0x3B5FC, still before target). Armed threads=13.
- 10ax (crash): LAUNCH_PID=4952 EXIT=0x000005BB WER=2 LOG_COPY_BYTES=185355 log_lines=703 probes=4 inrange=0. Armed threads=14.
- 10ay (no-crash): LAUNCH_PID=4948 TARGET_EXITED=0 WER=0 LOG_COPY_BYTES=148572 log_lines=541 probes=4 inrange=0. Armed threads=13.
- 10az (no-crash): LAUNCH_PID=5068 TARGET_EXITED=0 WER=0 LOG_COPY_BYTES=151696 log_lines=541 probes=4 inrange=0. Armed threads=14.

Common: probe armed, same 0x3B514/0x3B51B out-of-range guard hits (same code path touched). Differences: no-crash runs have smaller logs (541 vs 703-765) and no WER/exit - suggests the bad-element/list-state condition was not present that run (data/timing dependent), not that the loop never executed.

### Recommendation
- Do **one more Sandbox pass on current `12a5627` / `ECFF8274...`** (no code change). Probe now arms DR0 on all threads at guard hit and reserves main budget for inRange=1; this should capture rcx/rax/vptr/rsi/r12/r13/r14d if the +0x3BBCF in-range hit is reached. Two consecutive no-crash runs is plausible intermittent behavior; no probe/hook adjustment needed before retry.
- If it crashes without inRange capture again, next adjustment: also log/handle the case where guard-hit DR0 arm races by re-arming guard on a short timer? (not possible here) or by arming DR0 on thread creation via loader notification - but keep it minimal.

## 10bb. Sandbox rerun on 5a433ac (ECFF8274) - no crash observed (2026-12-07, Sandbox)

### Goal / constraints
- One authorized Sandbox pass on unchanged `5a433ac` (`wrp81.dll=ECFF8274...`) to capture inRange=1 / twinui-loop state. No source/test/def edits.

### Preflight
- `main` @ `5a433ac98704129b00f851790b3039d15ccdc330`. Lockstep verified (root/dist/sandbox\payload identical): `wrp81.dll=ECFF827470A92E944DAEA4DFF8A36C17B99118474B9194BCDE068BC3959686A2`, `explorer=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`. Sandbox count 0.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10ba`; stale payload log cleared.
- Summary SHA256 `321ABE3EF58AEDFD7BA27C79AF3DFDD8E0EF5BFCC59D1EC9F1ED669CE56913EA` (9638 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4972`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=148333`.
- Log SHA256 `661BCC7269F87F14AEF7214F49D9773102245E934BB6DB722E377CC7CD338C96` (148333 bytes, 541 lines, pid 4972 only). Capture SHA256 `49EE914B5199A4857E7128DB5C08A73709C2FA2FCC0842A7D0EB94D9EDDDBDFF` (4705974 bytes).

### Captured target-page guard hits
- `[pid=4972 tid=5044] wrp81: twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`
- 4/4 out-of-range sample logs only (cap respected), all inRange=0:
  - `rip=0x00007FFFD64CB514 off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFD6AE05E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD651FA00 r13=0x0000000000000001 r14d=0xD6490000`
  - `rip=0x00007FFFD64CB51B off=0x0003B51B inRange=0 logs=1 rcx=0x00007FFFD6AE05E0 rax=0x00007FFFD6AE21F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD651FA00 r13=0x0000000000000001 r14d=0xD6490000`
  - `rip=0x00007FFFD64CB514 off=0x0003B514 inRange=0 logs=2 rcx=0x00007FFFD69D4170 rax=0x00007FFFD651F630 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD651FA00 r13=0x0000000000000001 r14d=0xD6490000`
  - `rip=0x00007FFFD64CB51B off=0x0003B51B inRange=0 logs=3 rcx=0x00007FFFD69D4170 rax=0x00007FFFD6AE21F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD651FA00 r13=0x0000000000000001 r14d=0xD6490000`
- `INRANGE_COUNT=0`. No `twinui-loop off=` DR0 record. No `wrp81: veh code=` crash-context line. No `sp-probe` correlation.

### Interpretation
- Third consecutive no-crash run (10ay/10az/10ba) after three crashes (10av/10aw/10ax). Crash remains intermittent/data-dependent; probe/cap behavior consistent. No in-range capture possible without crash reproduction.

## 10bc. 541-line no-crash vs crash log diff + sandbox rerun (2026-12-07, Sandbox)

### Goal / constraints
- Diff 541-line no-crash logs vs ~700-line crash logs (sp-probe/shell init), then one authorized Sandbox pass on unchanged `419e410` (`ECFF8274...`). No source/test/def edits.

### Preflight
- `main` @ `419e4100edb4f860e4bd557c17da52d6b1961a3c`. Lockstep verified (root/dist/sandbox\payload identical): `wrp81.dll=ECFF827470A92E944DAEA4DFF8A36C17B99118474B9194BCDE068BC3959686A2`, `explorer=28423A417...`, `settingsyncpolicy.dll=03C6D5D5...`. Sandbox count 0.

### Log diff (crash 10ax actual=archive_10ay, 703 lines vs no-crash 10az actual=archive_10ba, 541 lines)
- Common: same probe arm and same 0x3B514/0x3B51B out-of-range guard hits (4 samples, inRange=0).
- Crash-only/more: heavier tray/start shell traffic (extra apvisual QI/+0x38/+0x30, SetWindowPos Start/Clock/Button theme opens, SendMessageW 0x0428/0x0464/0x043A bursts, Shell_TrayWnd SetWindowPos, many DispatchMessageW 0xC028). Crash tail ends mid tray/start message flood.
- No-crash tail differs: ends with twinui.dll loader notification + twinui vtable+0x38/9c670 probe install + `CreateWindowInBand ApplicationManager_DesktopShellWindow` (different progression/end state). No-crash logs are ~160 lines shorter overall.
- Interpretation: runs diverge in shell startup progression/state; crash appears data/timing-dependent (bad element in r13+0x120 array at +0x3BBCF) rather than missing the probed code page.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10bb`; stale payload log cleared.
- Summary SHA256 `9AF179B1B64C855E6F5CEC9E39E595116C53F9A9FFAD8898343EE40B54280937` (9760 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4972`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=148571`.
- Log SHA256 `D696ECC3CF27D0617E471CBEC95AEB59C83DF134C1D521B0B37686BD068B084A` (148571 bytes, 541 lines, pid 4972 only). Capture SHA256 `49EE914B5199A4857E7128DB5C08A73709C2FA2FCC0842A7D0EB94D9EDDDBDFF` (4705974 bytes).

### Captured target-page guard hits
- `[pid=4972 tid=5036] wrp81: twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`
- 4/4 out-of-range sample logs only (cap respected), all inRange=0:
  - `rip=0x00007FFFD651B514 off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFD6B305E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD656FA00 r13=0x0000000000000001 r14d=0xD64E0000`
  - `rip=0x00007FFFD651B51B off=0x0003B51B inRange=0 logs=1 rcx=0x00007FFFD6B305E0 rax=0x00007FFFD6B321F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD656FA00 r13=0x0000000000000001 r14d=0xD64E0000`
  - `rip=0x00007FFFD651B514 off=0x0003B514 inRange=0 logs=2 rcx=0x00007FFFD6A24170 rax=0x00007FFFD656F630 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD656FA00 r13=0x0000000000000001 r14d=0xD64E0000`
  - `rip=0x00007FFFD651B51B off=0x0003B51B inRange=0 logs=3 rcx=0x00007FFFD6A24170 rax=0x00007FFFD6B321F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD656FA00 r13=0x0000000000000001 r14d=0xD64E0000`
- `INRANGE_COUNT=0`. No `twinui-loop off=` DR0 record. No `wrp81: veh code=` crash-context line. No `sp-probe` correlation.

### Interpretation
- 4th consecutive no-crash run (10ay/10az/10ba/10bc). Diff supports intermittent/data-dependent divergence in shell startup; probe remains armed but crash not reproduced.

## 10bd. Sandbox rerun on 46b57aa (ECFF8274) - no crash, tray progression present (2026-12-07, Sandbox)

### Goal / constraints
- One authorized Sandbox pass on unchanged `46b57aa` (`wrp81.dll=ECFF8274...`). No source/test/def edits.

### Preflight
- `main` @ `46b57aa35119784f16570b0ba7a44bc2bcf96849`. Lockstep verified (root/dist/sandbox\payload identical): `wrp81.dll=ECFF827470A92E944DAEA4DFF8A36C17B99118474B9194BCDE068BC3959686A2`, `explorer=28423A417...`, `settingsyncpolicy.dll=03C6D5D5...`. Sandbox count 0.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10bd`; stale payload log cleared.
- Summary SHA256 `4FB7E38A0F98E90BF16552BF079326107D26215F95F8BCCFEEC689DA10955DA2` (9638 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=5080`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=151819`.
- Log SHA256 `8F7144303BDA4AB57BB49BAEA2D9D48C6A543FECB4544A00D9A1F15AD87005AB` (151819 bytes, 541 lines, pid 5080 only). Capture SHA256 `49EE914B5199A4857E7128DB5C08A73709C2FA2FCC0842A7D0EB94D9EDDDBDFF` (4705974 bytes).

### Progression / probe evidence
- Shell progression: reached `Shell_TrayWnd` register/create/show and `ApplicationManager_DesktopShellWindow` create; tray/start message markers present (`msg=0x0428` count 13, `msg=0xC028` count 5). Still `TARGET_EXITED=0` / no WER.
- `[pid=5080 tid=3356] wrp81: twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`
- 4/4 out-of-range sample logs only (cap respected), all inRange=0:
  - `rip=0x00007FFFD651B514 off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFD6B305E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD656FA00 r13=0x0000000000000001 r14d=0xD64E0000`
  - `rip=0x00007FFFD651B51B off=0x0003B51B inRange=0 logs=1 rcx=0x00007FFFD6B305E0 rax=0x00007FFFD6B321F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD656FA00 r13=0x0000000000000001 r14d=0xD64E0000`
  - `rip=0x00007FFFD651B514 off=0x0003B514 inRange=0 logs=2 rcx=0x00007FFFD6A24170 rax=0x00007FFFD656F630 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD656FA00 r13=0x0000000000000001 r14d=0xD64E0000`
  - `rip=0x00007FFFD651B51B off=0x0003B51B inRange=0 logs=3 rcx=0x00007FFFD6A24170 rax=0x00007FFFD6B321F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD656FA00 r13=0x0000000000000001 r14d=0xD64E0000`
- `INRANGE_COUNT=0`. No `twinui-loop off=` DR0 record. No `wrp81: veh code=` crash-context line. No `sp-probe` correlation.

### Interpretation
- 5th consecutive no-crash run on `ECFF8274...`. This run reached tray/start progression (Shell_TrayWnd + 0x0428/0xC028 + ApplicationManager_DesktopShellWindow) but still did not hit the failing twinui list state; crash remains intermittent.

## 10be. Sandbox rerun on 1a0bd6c (ECFF8274) - no crash, tray progression present (2026-12-07, Sandbox)

### Goal / constraints
- One authorized Sandbox pass on unchanged `1a0bd6c` (`wrp81.dll=ECFF8274...`). No source/test/def edits.

### Preflight
- `main` @ `1a0bd6c389cc8a58a81abc065a38b4f31fba31d4`. Lockstep verified (root/dist/sandbox\payload identical): `wrp81.dll=ECFF827470A92E944DAEA4DFF8A36C17B99118474B9194BCDE068BC3959686A2`, `explorer=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`. Sandbox count 0.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10be`; stale payload log cleared.
- Summary SHA256 `C0C275C0CEA696CAF48BF44422248C9FD0BE86388BE24C7B749C245CD331614D` (9888 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4940`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=152625`.
- Log SHA256 `A58555CA97C2690DCB701BBF50B7EA80BAA387906A0C694E029F0015A500745A` (152625 bytes, 546 lines, pid 4940 only). Capture SHA256 `E6B2EFB0CC06C8379EC56204ECC184605A294F8863023176C76F19FF6D9F3ED2` (4705974 bytes).

### Progression / probe evidence
- Shell progression: reached `Shell_TrayWnd` register/create/show and `ApplicationManager_DesktopShellWindow` create; tray/start message markers present (`msg=0x0428` count 13, `msg=0xC028` count 5). Still `TARGET_EXITED=0` / no WER.
- `[pid=4940 tid=5004] wrp81: twinui-loop-probe armed (dr0+guard) threads=14 self=1 guard=1`
- 4/4 out-of-range sample logs only (cap respected), all inRange=0:
  - `rip=0x00007FFFD64DB514 off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFD6AF05E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD652FA00 r13=0x0000000000000001 r14d=0xD64A0000`
  - `rip=0x00007FFFD64DB51B off=0x0003B51B inRange=0 logs=1 rcx=0x00007FFFD6AF05E0 rax=0x00007FFFD6AF21F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD652FA00 r13=0x0000000000000001 r14d=0xD64A0000`
  - `rip=0x00007FFFD64DB514 off=0x0003B514 inRange=0 logs=2 rcx=0x00007FFFD69E4170 rax=0x00007FFFD652F630 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD652FA00 r13=0x0000000000000001 r14d=0xD64A0000`
  - `rip=0x00007FFFD64DB51B off=0x0003B51B inRange=0 logs=3 rcx=0x00007FFFD69E4170 rax=0x00007FFFD6AF21F8 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD652FA00 r13=0x0000000000000001 r14d=0xD64A0000`
- `INRANGE_COUNT=0`. No `twinui-loop off=` DR0 record. No `wrp81: veh code=` crash-context line. No `sp-probe` correlation.

### Interpretation
- 6th consecutive no-crash run on `ECFF8274...`. Tray/start progression observed (Shell_TrayWnd + 0x0428/0xC028 + ApplicationManager_DesktopShellWindow) but the `twinui.pcshell+0x3BBCF` bad-vptr/list-state condition did not reproduce; in-range capture remains blocked on reproduction.

## 10bf. Compact guard-rearm/loop-array telemetry (RED->GREEN) + sandbox pass (2026-12-07, Sandbox)

### Goal / constraints
- Add compact guard-tripwire/rearm counts and safe `[r13+0x120, r13+0x128)` array-bounds/element-count telemetry; keep inRange=1 capture and existing caps. One Sandbox pass. No C:\Windows/System32/registry writes.

### Preflight / baseline
- Baseline `main` @ `f691277227607376368088c657f10dea6097571f`. Lockstep before edits: `wrp81.dll=ECFF827470A92E944DAEA4DFF8A36C17B99118474B9194BCDE068BC3959686A2`, `explorer=28423A417...`, `settingsyncpolicy.dll=03C6D5D5...`. Sandbox count 0.

### RED -> GREEN
- RED: added tests in `tools/test_taskbar_theme_layout.cpp` for `Wrp81TwinuiLoopArrayElementCount` + `Wrp81FormatTwinuiLoopProbeSummary` (symbol + behavior/content). Built test exe and ran against existing ECFF8274 DLL: FAIL `twinui-loop-array-count-symbol hr=0x8007007F`, FAIL `twinui-loop-summary-format-symbol hr=0x8007007F` (existing tests passed). Misaligned-diff test case corrected after first GREEN attempt (diff-multiple-of-8 but pointer offset case) to assert non-8-diff rejection.
- GREEN: implemented/exported `Wrp81TwinuiLoopArrayElementCount` and `Wrp81FormatTwinuiLoopProbeSummary` in `src/dllmain.cpp`/`wrp81.def`; added bounded counters (`g_twinuiGuardTripwireTotalHits/OutOfRangeHits/Rearms/SummaryLogs`) and bounded summary logging on guard-hit and inRange/dr0-hit paths (reads r13+0x120/+0x128 safely via ReadProcessMemory). Preserved existing guard/inRange capture and caps.
- Tests: `make -B tests` EXIT=0. Targeted `tools/test_taskbar_theme_layout.exe` RESULT failures=0 (includes new array-count/summary PASS cases).

### Build / lockstep
- `make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist` (PATCH ALL_OK). Synced payload. Verified identical SHA-256:
  - `wrp81.dll = B0DE3B2369F38A9178BDA7F062B45B1E73DC84ECD0B2B44B3513F6A695A71E33` (root/dist/sandbox\payload)
  - `explorer_wrp.exe` / `dist\explorer.exe` / `sandbox\payload\explorer.exe` = `28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`
  - `settingsyncpolicy.dll = 03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10bf`; stale payload log cleared.
- Summary SHA256 `537769A7F53E04056FDD8DFEA22DE998D06E7837FE3FCA91EF71C8B42B4A1E1B` (9758 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4980`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=152297`.
- Log SHA256 `6C2D3DD94F931A088CDA05CAFB0A3905CF0162AD4099EE04875B37DA0EF4D381` (152297 bytes, 545 lines, pid 4980 only). Capture SHA256 `CFEA77546AB9A9F50AF668E611DC26E25C8BAC31B533DC01F9E6D168A4598836` (4705974 bytes).
- Progression: `Shell_TrayWnd` register/create/show + `ApplicationManager_DesktopShellWindow` present; `msg=0x0428` count 13, `msg=0xC028` count 5.
- Armed: `[pid=4980 tid=5044] wrp81: twinui-loop-probe armed (dr0+guard) threads=14 self=1 guard=1`
- Guard/loop telemetry (4 out-of-range samples + 4 bounded summaries, INRANGE_COUNT=0):
  - `guard-tripwire rip=0x00007FFFD647B514 off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFD6A905E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD64CFA00 r13=0x0000000000000001 r14d=0xD6440000`
  - `twinui-loop-summary guardHits=1 outOfRange=1 rearms=0 inRangeLogs=0 r13=0x0000000000000001 begin=0x0000000000000000 end=0x0000000000000000 elems=-1 arrayReadable=0`
  - `guard-tripwire rip=0x00007FFFD647B51B off=0x0003B51B inRange=0 logs=1 ... r13=0x0000000000000001 ...`
  - `twinui-loop-summary guardHits=2 outOfRange=2 rearms=1 inRangeLogs=0 ... elems=-1 arrayReadable=0`
  - `guard-tripwire rip=0x00007FFFD647B514 off=0x0003B514 inRange=0 logs=2 ...`
  - `twinui-loop-summary guardHits=3 outOfRange=3 rearms=2 inRangeLogs=0 ... elems=-1 arrayReadable=0`
  - `guard-tripwire rip=0x00007FFFD647B51B off=0x0003B51B inRange=0 logs=3 ...`
  - `twinui-loop-summary guardHits=4 outOfRange=4 rearms=3 inRangeLogs=0 ... elems=-1 arrayReadable=0`
- No `twinui-loop off=` inRange record, no `wrp81: veh code=` crash-context, no `sp-probe` correlation.

### Interpretation
- New telemetry works and is bounded; rearm counter increments after actual guard rearm (0 then 1..3). r13 array unreadable in sampled out-of-range context (`r13=0x1`), so elems=-1/arrayReadable=0 as designed. No crash reproduced (TARGET_EXITED=0/WER 0); inRange capture still blocked on reproduction.

## 10bg. Runner/wsb timing audit + sandbox rerun on b303c3e (B0DE3B23) - no crash (2026-12-07, Sandbox)

### Preflight
- `main` @ `b303c3e9bcc36914a6056c748c545ca73c85717f`. Lockstep verified (root/dist/sandbox\payload identical): `wrp81.dll=B0DE3B2369F38A9178BDA7F062B45B1E73DC84ECD0B2B44B3513F6A695A71E33`, `explorer=28423A417...`, `settingsyncpolicy.dll=03C6D5D5...`. Sandbox count 0. No source/test/def edits.

### Runner/wsb audit (read-only)
- `sandbox\wrp81_sandbox.wsb`: maps host `sandbox\payload` -> `C:\wrp81_test` and `sandbox\output` -> `C:\wrp81_out` (ReadOnly=false), logon runs `powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\wrp81_test\run_wrp81_sandbox.ps1`.
- `sandbox\run_wrp81_sandbox.ps1`: verifies WDAGUtilityAccount; kills preexisting sandbox explorer; launches `C:\wrp81_test\explorer.exe`; kills other explorer PIDs; fixed `Start-Sleep -Seconds 8` observation window; records exit/WER/eventlog/window enum/screenshot; copies `wrp81.log`; stops target if still running; writes `RUN_COMPLETE=1`; requests sandbox shutdown. No run-to-run timing/trigger difference in script.
- Comparison: crash runs (10av/10aw/10ax) exited within window (`EXIT_CODE=0x000005BB`, WER=2, 703-765 log lines, heavier tray/start burst). No-crash runs (10ay-10bf/this) stayed alive to 8s (`TARGET_EXITED=0`, WER 0, 541-548 lines), some with tray/start progression present; runner stopped target. Crash is intermittent startup-state/data timing, not runner difference.

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10bg`; stale payload log cleared.
- Summary SHA256 `A0B11A447095421970F05F1E6311C73A6B2578C6205FAD863B8E584360062325` (9639 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4984`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=151473`.
- Log SHA256 `852C876FB94F2A59EAE7ACC213E13CB41A3D90CF0EAEC6CF0E98302AEC89E938` (151473 bytes, 548 lines, pid 4984 only). Capture SHA256 `49EE914B5199A4857E7128DB5C08A73709C2FA2FCC0842A7D0EB94D9EDDDBDFF` (4705974 bytes).

### Progression / probe / telemetry
- Shell progression: `Shell_TrayWnd` register/create/show + `ApplicationManager_DesktopShellWindow` present; `msg=0x0428` count 13, `msg=0xC028` count 5.
- Armed: `[pid=4984 tid=5052] wrp81: twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`
- Guard/summary (4/4 out-of-range samples, bounded; INRANGE_COUNT=0):
  - `guard-tripwire ... off=0x0003B514 inRange=0 logs=0 rcx=0x00007FFFD6AA05E0 rax=0x0000000000000001 vptr=0x0000000000000000 vptrReadable=1 rsi=0x0000000000000000 r12=0x00007FFFD64DFA00 r13=0x0000000000000001 r14d=0xD6450000`
  - `twinui-loop-summary guardHits=1 outOfRange=1 rearms=0 inRangeLogs=0 r13=0x0000000000000001 begin=0x0000000000000000 end=0x0000000000000000 elems=-1 arrayReadable=0`
  - `... off=0x0003B51B logs=1 ... summary guardHits=2 outOfRange=2 rearms=1 ...`
  - `... off=0x0003B514 logs=2 ... summary guardHits=3 outOfRange=3 rearms=2 ...`
  - `... off=0x0003B51B logs=3 ... summary guardHits=4 outOfRange=4 rearms=3 ...`
- No `twinui-loop off=` inRange record. No `wrp81: veh code=` crash-context. No `sp-probe` correlation.

### Interpretation
- Runner timing is fixed (8s) and not the crash/no-crash discriminator. This pass: no crash, telemetry confirms bounded guard/rearm counting and safe unreadable-array reporting; inRange capture still blocked on intermittent reproduction.

## 10bh. Populated r13+0x120/+0x128 array-sample telemetry (RED->GREEN) + sandbox pass (2026-12-07, Sandbox)

### Preflight
- Baseline `main` @ `366d2bb8474801f6354c22fe0492a65d599ef4fd`. Lockstep before edits: `wrp81.dll=B0DE3B2369F38A9178BDA7F062B45B1E73DC84ECD0B2B44B3513F6A695A71E33`, `explorer=28423A417...`, `settingsyncpolicy.dll=03C6D5D5...`. Sandbox count 0.

### RED -> GREEN
- RED: added tests for `Wrp81TwinuiLoopArrayShouldSample` and `Wrp81FormatTwinuiLoopArraySample` (symbol + behavior/content, including unreadable/misaligned/reversed/null/truncation). Targeted run against old DLL: FAIL `twinui-loop-array-should-sample-symbol hr=0x8007007F`, FAIL `twinui-loop-array-sample-format-symbol hr=0x8007007F`.
- GREEN: implemented/exported `Wrp81TwinuiLoopArrayShouldSample` and `Wrp81FormatTwinuiLoopArraySample`; added bounded `g_twinuiLoopArraySampleLogs` (cap 8) and `Wrp81LogTwinuiLoopArraySampleIfPopulated()` which safely reads first 4 element pointers + dereferenced vptrs via ReadProcessMemory and emits `wrp81: twinui-loop-array ...` only when bounds readable/valid and `elems>0`. Wired into guard-hit and inRange/dr0-hit paths; preserves existing inRange/guard/rearm capture and caps.
- Tests: `make -B tests` EXIT=0. Targeted `tools/test_taskbar_theme_layout.exe` RESULT failures=0.

### Build / lockstep
- `make -B all && tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe && make dist`; synced payloads. Verified identical SHA-256:
  - `wrp81.dll = 8E640C3DF97F748C7723D4CC1FFB016F4D15D4CC50B802B84DD6161DA955B766` (root/dist/sandbox\payload)
  - `explorer_wrp.exe` / `dist\explorer.exe` / `sandbox\payload\explorer.exe` = `28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`
  - `settingsyncpolicy.dll = 03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`

### Authorized Sandbox live pass (ONE)
- Prior `sandbox\output` archived to `sandbox\output_archive_10bh`; stale payload log cleared.
- Summary SHA256 `D8BD68C7F027D9DD02811271FC32C1E426D040F1140FC39F7B7C5529A39B356F` (9760 bytes): `RUN_COMPLETE=1`, `LAUNCH_PID=4980`, `TARGET_EXITED=0`, `WER_FILE_COUNT=0`, `CAPTURE_FILE=C:\wrp81_out\desktop_capture.bmp`, `LOG_COPY_BYTES=149239`.
- Log SHA256 `F4EFE6B58A6E9165469906B335454890F2D30B3448D7BAD45BE222E2CE312B9C` (149239 bytes, 545 lines, pid 4980 only). Capture SHA256 `49EE914B5199A4857E7128DB5C08A73709C2FA2FCC0842A7D0EB94D9EDDDBDFF` (4705974 bytes).

### Progression / probe / telemetry
- Progression: `Shell_TrayWnd` + `ApplicationManager_DesktopShellWindow` present; `msg=0x0428` count 13, `msg=0xC028` count 5.
- Armed: `[pid=4980 tid=5044] wrp81: twinui-loop-probe armed (dr0+guard) threads=13 self=1 guard=1`
- Guard/summary (4 out-of-range samples; INRANGE_COUNT=0; ARRAY_COUNT=0):
  - `guard-tripwire ... off=0x0003B514 inRange=0 logs=0 ... r13=0x0000000000000001 r14d=0xD6480000`
  - `twinui-loop-summary guardHits=1 outOfRange=1 rearms=0 inRangeLogs=0 r13=0x0000000000000001 begin=0x0000000000000000 end=0x0000000000000000 elems=-1 arrayReadable=0`
  - (then logs=1/2/3 with rearms 1/2/3, same unreadable r13 array state)
- No `twinui-loop off=` inRange record. No `twinui-loop-array` line (r13 not a readable populated array in sampled out-of-range context). No `wrp81: veh code=` crash-context. No `sp-probe` correlation.

### Interpretation
- New array-sample helper/formatter/export is in place (GREEN). No populated-array line emitted because sampled hits had unreadable/invalid r13 array bounds (`r13=0x1`, elems=-1) — expected safe rejection. No crash reproduced; inRange + populated-array capture remains blocked on reproduction.

## 10bi. twinui.pcshell.dll+0x3BA70 function bounds / r13-r14d setup / xrefs (read-only, 2026-12-07)

### Scope / preflight (no code/build/sandbox changes)
- `main` @ `eac58dc15a125b0d2f4a7190b17eb112662783bf`, dirty only with pre-existing unrelated deletions/untracked files (no `src/`, `tools/`, `wrp81.def`, `sandbox/` changes).
- Lockstep SHA-256 confirmed (root/dist/sandbox\payload identical): `wrp81.dll=8E640C3DF97F748C7723D4CC1FFB016F4D15D4CC50B802B84DD6161DA955B766`, `explorer_wrp.exe`/`dist\explorer.exe`/`sandbox\payload\explorer.exe=28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030`, `settingsyncpolicy.dll=03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B`.
- Sandbox process count: `0` (no `WindowsSandbox/WindowsSandboxClient/vmwp`). No rebuild, no Sandbox launch.

### Target binary
- `C:\Windows\System32\twinui.pcshell.dll` (PE32+ x64, imagebase `0x180000000`, `.text` RVA `0x1000` size `0x4F7400`).
- Disassembly command (w64devkit objdump): `objdump -d --start-address=0x18003ba70 --stop-address=0x18003c020 C:\Windows\System32\twinui.pcshell.dll` (and adjacent ranges for context).

### Function containing crash loop RVA 0x3BBC0..0x3BBD6
- **Pdata (.pdata) bounds:** begin `0x3BA70`, end `0x3BFFC`, unwind `0x5D7C3C` (one exact pdata entry; function size `0x58C`). Disassembly confirms prologue at `0x18003BA70` and int3 padding ending at `0x18003BFFF` / next function at `0x18003C010`.
- **Prologue / arg setup (0x3BA70..):** saves `rbx,rsi,rdi,r12-r15`, `sub rsp,0x60`; `r15=r8 (arg3)`, `r12=rdx (arg2/index)`, `r13=rcx (arg1/this)`; `r14d=0` stored to `[rsp+0xA8]`; dispatches by `r12` (index/switch cases; jump-table data visible near `0x3BF9C..`).
- **Crash-relevant loop (0x3BBC0..0x3BBED):** reloads `r14d=[rsp+0xA8]`; loads `rsi=[r13+0x120]` (cursor/begin), `r12=[r13+0x128]` (end) (overwriting saved arg2 in r12); loops while `rsi!=r12`: `rcx=[rsi]` (element), null-check, `rax=[rcx]` (vptr), `rax=[rax+0x120]` (**faulting load in 10be crash at +0x3BBCF**), CFG icall (`call *...#0x180544000`), compares `eax` to `r14d`; on match jumps to `0x18018AFD4`, else `rsi+=8` and continue. This is a linear scan of a pointer vector at `this+0x120..+0x128` calling vtable slot +0x120.
- **Related second loop (0x3BDC0..0x3BE01):** same `[r13+0x120]/[r13+0x128]` range, calls slot `+0x100`, compares result to `r15` (arg3).
- **Other `r13`/state uses:** lock object at `[r13+0x188]` (SRW/lock calls via IAT 0x542F28), compares `[r13+0x178]` to `r14d`, passes `[r13-0x50]` as `this` to helpers (`0x38FDC`, `0x26EE8`), reads `[r13+0x170]` etc. `r14d` is mutable state (initialized 0, stored at `rsp+0xA8`; loop reloads it).

### Callers / xrefs / nearby tripwire context
- **No direct rel32 `call`/`jmp` into RVA `0x3BA70..0x3BD60`** found by .text scan.
- **.data vtable-like pointer table (va64):** `0x18003BA70` appears once at file off `0x523DD8` (RVA `0xB6ADD8`, `.data`) amid consecutive code pointers (`... 0x1800169A10, 0x18003BA70, 0x18001698C0 ...`), consistent with a vtable slot; no symbol name available.
- **Metadata/data RVA refs (rva32 = 0x3BA70):** off `0x5440C1` (RVA `0xB8B0C1`, `.data`, table containing RVAs incl. 0x3BA70/0x3C010/...), off `0x5D645C` (RVA `0xC1D45C`, `.data`, contains begin/end pair `0003BFFC0003BA70` and unwind `0x5D7C3C` nearby), off `0x5D64E8` (RVA `0xC1D4E8`, `.data`, same begin/end pair), off `0x650D2C` (RVA `0xCEED2C`, `.didat`, begin/end pair `0003BFFC0003BA70` followed by `0x5D7C3C` / next entry `0x3C010...`).
- **`+0x3B514`/`+0x3B51B` (logged guard tripwires):** not callers/helpers of 0x3BA70. RVA `0x3B514` is a tiny function `lea rax,[rip+0x616cdd] ; ret` (returns pointer to `.rdata` RVA `0x6521F8`); `0x3B51B` is its `ret`. Same 4K page (`0x3B000`) as target function, explaining the prior out-of-range guard hits.

### Interpretation (evidence-bounded)
- Crash site is inside a vtable-dispatched method (this=`r13`) scanning `this+0x120..+0x128` object-pointer vector and calling slot `+0x120`. The fault (`mov 0x120(%rax),%rax` with bad/unreadable vptr) means an element pointer or its vptr was invalid at crash time. Current telemetry shows sampled out-of-range guard hits with `r13=0x1`/unreadable bounds (not the in-range crash state); no in-range capture yet.
