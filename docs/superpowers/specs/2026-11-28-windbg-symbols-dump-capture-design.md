# Design: WinDbg/CDB symbol resolution and automatic fail-fast dump capture

Date: 2026-11-28

## Intent

Resolve the exact public symbols behind the remaining `twinui.pcshell.dll+0x3bb81f` fail-fast chain with WinDbg/CDB and Microsoft public symbols, and make the **next** disposable Windows Sandbox run automatically capture a minidump for any `0xc0000409` fail-fast and print `!analyze -v`, `r r9`, and `k`.

This is a harness/diagnostics change only. It must not change `wrp81.dll`, the patched `explorer.exe`, the DLL payload, or target runtime behavior, and it must not produce a Windows 8.1 shell-success claim.

## Why

The prior REA pass pinned WER offset `0x3bb81f` to a non-returning WIL helper call after `touchkeyboardexperiencemanager.cpp` failure code `0xB03`, but Ghidra had no procedure at that exact offset and could not identify the COM vtable methods from the private PDB. Microsoft's public PDB for the exact WER build is available and can provide authoritative symbol names. A runtime minidump can additionally capture the real `r9` value and stack at the fail-fast without adding more hand-written C++ probes.

## Goals

- Install/locate x64 `cdb.exe` and use `srv*C:\Symbols*https://msdl.microsoft.com/download/symbols`.
- Resolve symbols for `+0x3bb880`, `+0x3bb5d4`, `+0x3b85c8`, `+0x3bb81f`, and the vtable/COM call sites in `FUN_1803B85C8` where public symbols permit.
- Configure WER LocalDumps inside the disposable Sandbox so `explorer.exe` fail-fasts write minidumps to the mapped output folder.
- Add a host-side launcher that runs the Sandbox once, then invokes CDB on any captured dump and records `!analyze -v`, `r r9`, `k`, and `ln` results.
- Execute exactly one authorized disposable Sandbox run and report exact observed commands/output.

## Non-goals / anti-goals

- No C++ hook, HRESULT, argument, object, vtable, COM-identity, message, style, or parent mutation.
- No Windows 8.1 shell-success claim.
- No host `explorer.exe` launch.
- No retry of a failed Sandbox run without new authorization.
- No claim that private symbol details are present if Microsoft public PDBs omit them.

## Constraints

- Locked project toolchain applies to C++ code; this design changes only PowerShell harness scripts and documentation.
- Windows Sandbox maps only `sandbox\payload` → `C:\wrp81_test` and `sandbox\output` → `C:\wrp81_out`; a host-installed WinDbg package is not visible inside the VM.
- The exact PDB is already cached at `C:\Symbols\twinui.pcshell.pdb\a6a1f65c037c7b7b553f07a318466e511\twinui.pcshell.pdb` (20,425,728 bytes; SHA-256 `3B937E758E29BFF1BE182DF1E5F0572DD42134CD07DE5BCA84ED338111CCE1B4`).
- x64 CDB is at `C:\Program Files\WindowsApps\Microsoft.WinDbg_1.2611.4001.0_x64__8wekyb3d8bbwe\amd64\cdb.exe`.

## Approaches considered

1. **LocalDumps in Sandbox + host-side CDB analysis (chosen).** Configure WER LocalDumps for `explorer.exe` inside the VM, writing to `C:\wrp81_out\dumps`; after the VM exits, run host CDB on the dump with a command file. This preserves crash timing and requires no debugger inside the VM. Trade-off: analysis is post-run rather than live.
2. **Map/copy WinDbg into the Sandbox and run CDB inside the VM.** More literal but adds a large mapped read-only folder, Store-package ACL complexity, and debugger overhead before the fail-fast. Rejected.
3. **Static symbol resolution only.** Fastest, and useful as a fallback, but cannot capture `r9` or the runtime stack. Rejected as the sole approach.

## Chosen design

- `sandbox\run_wrp81_sandbox.ps1`:
  - create `C:\wrp81_out\dumps`;
  - set HKLM (with HKCU fallback) `...\Windows Error Reporting\LocalDumps\explorer.exe` values `DumpFolder`, `DumpCount=5`, `DumpType=1`;
  - log `LOCALDUMPS_CONFIGURED=1` before launching the target.
- `sandbox\analyze_cdb_dumps.ps1` (new, host side):
  - discover x64 `cdb.exe`;
  - set `_NT_SYMBOL_PATH=srv*C:\Symbols*https://msdl.microsoft.com/download/symbols`;
  - generate a CDB command file containing `.sympath`, `!sym noisy`, `.reload /f twinui.pcshell.dll`, `!analyze -v`, `r r9`, `k`, and `ln` for the four pinned RVAs;
  - run CDB on each `.dmp`, write full output under `sandbox\output`, and append bounded key lines to `sandbox_summary.txt`.
- `sandbox\run_sandbox_with_cdb.ps1` (new, host side):
  - clear prior summary/log/capture/dumps;
  - launch `WindowsSandbox.exe` with `sandbox\wrp81_sandbox.wsb`, wait for `RUN_COMPLETE=1`;
  - invoke `analyze_cdb_dumps.ps1`.
- Add a PowerShell harness test that fails before these changes and passes after them, then parse-check all changed scripts.

## Verification

- TDD RED before implementation, GREEN after.
- Exact parse check of all changed scripts.
- Exactly one Windows Sandbox launch, no host `explorer.exe` launch.
- Confirm dump presence, CDB output file, `!analyze -v` / `r r9` / `k` markers, and resolved `ln` lines.
- Report exact command and exact observed output for every verification claim.
