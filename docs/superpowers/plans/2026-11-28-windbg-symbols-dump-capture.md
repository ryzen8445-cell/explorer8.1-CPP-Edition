# WinDbg/CDB Symbols and Fail-Fast Dump Capture Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add disposable-Sandbox WER LocalDumps capture and host-side CDB symbol analysis for the `twinui.pcshell.dll+0x3bb81f` fail-fast, then execute one authorized Sandbox run and report resolved symbols.

**Architecture:** The in-VM Sandbox script configures WER LocalDumps to write `explorer.exe` minidumps into the mapped `sandbox\output` folder. A host launcher runs the existing Sandbox once and, after it completes, invokes a host-side analyzer that runs x64 `cdb.exe` on each dump with Microsoft public symbols and a fixed command file. Nothing in the DLL payload or target behavior changes.

**Tech Stack:** PowerShell 5.1, Windows Error Reporting LocalDumps registry, Windows Sandbox, Microsoft WinDbg 1.2611.4001.0 x64 CDB, Microsoft public symbol server.

**Spec:** `docs/superpowers/specs/2026-11-28-windbg-symbols-dump-capture-design.md`

## Global Constraints

- Use only PowerShell 5.1-compatible syntax for harness scripts.
- Do not modify `src/`, `wrp81.def`, `Makefile`, `sandbox/payload`, or any C++ source.
- Do not launch `explorer.exe` or `explorer_wrp.exe` on the host.
- Execute exactly one new disposable Windows Sandbox run in this cycle; no retry without new authorization.
- Symbol path must be exactly `srv*C:\Symbols*https://msdl.microsoft.com/download/symbols`.
- x64 CDB is `C:\Program Files\WindowsApps\Microsoft.WinDbg_1.2611.4001.0_x64__8wekyb3d8bbwe\amd64\cdb.exe`.
- Exact cached PDB is `C:\Symbols\twinui.pcshell.pdb\a6a1f65c037c7b7b553f07a318466e511\twinui.pcshell.pdb`, 20,425,728 bytes, SHA-256 `3B937E758E29BFF1BE182DF1E5F0572DD42134CD07DE5BCA84ED338111CCE1B4`.
- Do not commit the six legacy untracked root source files listed by `git status` (`loader.cpp`, `settingsyncpolicy.def`, `test_explorer.cpp`, `test_explorer2.cpp`, `test_load.c`, `test_simple.cpp`).
- Do not claim Windows 8.1 x64 shell success.

## Review Focus

- **Truncated WinDbg bundle:** verified before install by comparing local bytes to server `Content-Length` and recording SHA-256. Pinned by Task 3 preflight output.
- **Wrong LocalDumps registry key or value type:** test asserts `explorer.exe` key, `DumpFolder`, `DumpCount=5`, `DumpType=1`, `REG_EXPAND_SZ`/`REG_DWORD`, and marker before target launch. Pinned by Task 1 test.
- **CDB not discoverable from a Store package:** analyzer must search `Get-AppxPackage Microsoft.WinDbg` install location and known SDK paths. Pinned by Task 2 test and Task 3 preflight.
- **Symbols not actually loaded:** command file must set exact symbol path, call `!sym noisy`, and `.reload /f twinui.pcshell.dll`. Pinned by Task 2 test and Task 3 output check.
- **No dump produced for the fail-fast:** Task 3 must check for a `.dmp` and report absence honestly instead of claiming analysis.
- **Accidental second Sandbox run:** launcher must launch exactly once and record `SANDBOX_LAUNCH_PID`; Task 3 records the single launch only.

---

### Task 1: Harness test and LocalDumps wiring

**Files:**
- Create: `tools/test_cdb_dump_wiring.ps1`
- Modify: `sandbox/run_wrp81_sandbox.ps1`

**Interfaces:**
- Consumes: existing Sandbox script text and the approved LocalDumps values from the spec.
- Produces: `tools/test_cdb_dump_wiring.ps1` with exit code 0/1; `sandbox\run_wrp81_sandbox.ps1` emits `LOCALDUMPS_CONFIGURED=1` before `Start-Process -FilePath $exe`.

- [ ] **Step 1: Write the failing LocalDumps test**

Create `tools/test_cdb_dump_wiring.ps1` with PowerShell 5.1 syntax. It must:
- resolve the repository root as the parent of `tools`;
- read `sandbox\run_wrp81_sandbox.ps1` as raw text;
- fail if the text lacks `LocalDumps`, `DumpFolder`, `DumpCount`, `DumpType`, `DUMP_TYPE=1`, or `LOCALDUMPS_CONFIGURED=1`;
- fail if the index of `LOCALDUMPS_CONFIGURED=1` is after the index of `Start-Process -FilePath $exe`;
- print `FAIL <reason>` per failed assertion, `PASS cdb dump wiring` on success, and exit 1/0 accordingly.

- [ ] **Step 2: Run the test to verify RED**

Run: `& 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\tools\test_cdb_dump_wiring.ps1'; 'TEST_EXIT=' + $LASTEXITCODE`

Expected: one or more `FAIL ...` lines and `TEST_EXIT=1`.

- [ ] **Step 3: Implement LocalDumps configuration**

In `sandbox/run_wrp81_sandbox.ps1`, after the existing path/EXE guards and before `$before = @(Get-Process ...)`:
- define `$dumpDir = Join-Path $outDir 'dumps'` and create it;
- attempt `HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting\LocalDumps\explorer.exe`; if that fails, use the equivalent `HKCU:` key;
- set `DumpFolder` as `REG_EXPAND_SZ`, `DumpCount=5`, `DumpType=1` as `REG_DWORD`;
- write `LOCALDUMPS_CONFIGURED=1 KEY=<key> DUMP_FOLDER=<dumpDir> DUMP_TYPE=1 DUMP_COUNT=5`;
- on failure write `LOCALDUMPS_ERROR=<message>` and continue rather than aborting the Sandbox run.

- [ ] **Step 4: Run the test to verify GREEN**

Run the exact command from Step 2.

Expected: `PASS cdb dump wiring` and `TEST_EXIT=0`.

- [ ] **Step 5: Commit**

```powershell
git add tools/test_cdb_dump_wiring.ps1 sandbox/run_wrp81_sandbox.ps1
git commit -m "test: wire sandbox local dumps capture"
```

---

### Task 2: CDB analysis script and host launcher

**Files:**
- Create: `sandbox/analyze_cdb_dumps.ps1`
- Create: `sandbox/run_sandbox_with_cdb.ps1`
- Modify: `tools/test_cdb_dump_wiring.ps1`

**Interfaces:**
- Consumes: LocalDumps output folder from Task 1 (`sandbox\output\dumps`), exact CDB path and symbol path from Global Constraints.
- Produces: `sandbox\output\cdb_analysis_<dump>.txt`, bounded `CDB_ANALYSIS_*` lines appended to `sandbox_summary.txt`, and a host launcher with exit code 0/1.

- [ ] **Step 1: Extend the test for analyzer and launcher**

Add assertions to `tools/test_cdb_dump_wiring.ps1` that fail unless:
- `sandbox\analyze_cdb_dumps.ps1` exists and contains `_NT_SYMBOL_PATH`, the exact symbol path, `Get-AppxPackage`, `!analyze -v`, `r r9`, a standalone `k` command line, and `ln` commands for `0x3bb880`, `0x3bb5d4`, `0x3b85c8`, and `0x3bb81f`;
- `sandbox\run_sandbox_with_cdb.ps1` exists and contains `WindowsSandbox.exe`, `wrp81_sandbox.wsb`, `RUN_COMPLETE=1`, and `analyze_cdb_dumps.ps1`;
- all three changed `.ps1` files parse with zero errors via `[System.Management.Automation.Language.Parser]::ParseFile`.

- [ ] **Step 2: Run the test to verify RED**

Run the exact command from Task 1 Step 2.

Expected: new `FAIL ...` lines for missing analyzer/launcher and `TEST_EXIT=1`.

- [ ] **Step 3: Create the analyzer**

Create `sandbox/analyze_cdb_dumps.ps1` that:
- accepts optional `-OutDir` and defaults to the `output` folder beside the script;
- locates x64 CDB by checking `Get-Command cdb.exe`, then `Get-AppxPackage Microsoft.WinDbg` install location `amd64\cdb.exe`, then known Windows Kit paths;
- sets `$env:_NT_SYMBOL_PATH` to the exact symbol path;
- writes a command file containing, in order: `.sympath srv*C:\Symbols*https://msdl.microsoft.com/download/symbols`, `!sym noisy`, `.reload /f twinui.pcshell.dll`, `!analyze -v`, `r r9`, `k`, four `ln twinui.pcshell.dll+0x...` lines, and `q`;
- runs CDB with `-y $env:_NT_SYMBOL_PATH -z <dump> -cf <commandFile>` for each `.dmp` in `sandbox\output\dumps`, tees full output to `cdb_analysis_<dump>.txt`, and appends bounded `CDB_ANALYSIS_BEGIN`, selected output lines, dump path, analysis path, and `CDB_ANALYSIS_END` to `sandbox_summary.txt`;
- writes `CDB_ANALYSIS_NO_DUMP=1` to the summary if no dump exists, and `CDB_NOT_FOUND=1` if CDB cannot be located.

- [ ] **Step 4: Create the launcher**

Create `sandbox/run_sandbox_with_cdb.ps1` that:
- aborts if `$env:USERNAME -eq 'WDAGUtilityAccount'`;
- clears previous `sandbox_summary.txt`, `wrp81.log`, `desktop_capture.bmp`, and `dumps\*.dmp`;
- launches `C:\Windows\System32\WindowsSandbox.exe` exactly once with `sandbox\wrp81_sandbox.wsb` via `Start-Process -PassThru`;
- writes `SANDBOX_LAUNCH_PID`, waits until `RUN_COMPLETE=1` appears in the summary or a 20-minute deadline, then writes `SANDBOX_COMPLETE` and `SANDBOX_EXIT`;
- invokes `sandbox\analyze_cdb_dumps.ps1` once after the Sandbox run and writes `HOST_CDB_LAUNCH_COMPLETE=1`.

- [ ] **Step 5: Run the test to verify GREEN**

Run the exact command from Task 1 Step 2.

Expected: `PASS cdb dump wiring` and `TEST_EXIT=0`.

- [ ] **Step 6: Commit**

```powershell
git add tools/test_cdb_dump_wiring.ps1 sandbox/analyze_cdb_dumps.ps1 sandbox/run_sandbox_with_cdb.ps1
git commit -m "test: analyze sandbox fail-fast dumps with cdb"
```

---

### Task 3: Single Sandbox run, symbol report, and documentation

**Files:**
- Modify: `docs/real-target-report.md`
- Modify: `docs/superpowers/plans/ledger-wrp81.md`

**Interfaces:**
- Consumes: Task 2 launcher and analyzer.
- Produces: exact command/output evidence in the report and one ledger entry.

- [ ] **Step 1: Preflight verification**

Run exact commands that:
- print the test result from Task 2;
- print x64 CDB path, version, and hash;
- print cached PDB path, byte count, and SHA-256;
- print parse-error counts for the three changed scripts.

Expected: test exit 0, CDB and PDB hashes match Global Constraints, parse errors are 0.

- [ ] **Step 2: Execute exactly one Sandbox run**

Run: `& 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\run_sandbox_with_cdb.ps1'`

Record exact observed `SANDBOX_LAUNCH_PID`, `SANDBOX_COMPLETE`, `SANDBOX_EXIT`, `RUN_COMPLETE`, `TARGET_EXITED`, and `HOST_CDB_LAUNCH_COMPLETE` lines. Do not launch a second Sandbox run.

- [ ] **Step 3: Verify dump and CDB output**

Check:
- `sandbox\output\dumps\*.dmp` count and byte sizes;
- `cdb_analysis_*.txt` files and byte sizes;
- summary contains `!analyze -v`, `r r9`, `k`, and four `ln` results or explicit `CDB_ANALYSIS_NO_DUMP=1`;
- no host `explorer.exe` launch was performed.

Expected: exact observed values recorded. If no dump exists, state that plainly and do not infer symbol results from a dump.

- [ ] **Step 4: Resolve and report symbols**

From the CDB output, extract the exact `ln` lines for `+0x3bb880`, `+0x3bb5d4`, `+0x3b85c8`, and `+0x3bb81f`, plus any resolved vtable/COM method names visible in the dump stack. If public symbols provide only nearest symbols or no name, report exactly that limitation.

- [ ] **Step 5: Append documentation**

Append a new section to `docs/real-target-report.md` and a new numbered entry to `docs/superpowers/plans/ledger-wrp81.md` with exact commands, exact observed outputs, OBSERVED/INFERENCE/UNKNOWN separation, and an explicit `No Windows 8.1 shell success claim`.

- [ ] **Step 6: Commit**

```powershell
git add docs/real-target-report.md docs/superpowers/plans/ledger-wrp81.md
git commit -m "docs: report windbg symbol resolution and dump capture"
```
