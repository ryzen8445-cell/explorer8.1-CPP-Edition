# SETTINGSYNCPOLICY.dll ordinal-3 shim Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a local, ordinal-only `SETTINGSYNCPOLICY.dll` shim that lets the Windows 8.1 explorer wrapper get past the `0x505` delay-load failure, with a test-first proof and recorded evidence.

**Architecture:** A single `extern "C" DWORD f(DWORD)` export at ordinal 3 is loaded from the sandbox app directory, so the existing delay-load IAT call resolves without touching explorer's bytes or System32. The implementation ignores the policy id and returns `1`, the value inferred from explorer's call-site branches; a headless Win32 test loads the DLL by ordinal and calls it before and after implementation, then the real-target harness decides whether the value is right.

**Tech Stack:** C++20, w64devkit GCC 16.2.0, GNU Make 4.4.1, Win32 SDK (`windows.h`), `.def`-based ordinal export, `objdump` PE inspection.

**Spec:** `docs/superpowers/specs/2026-11-22-settingsyncpolicy-ordinal3-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0) and GNU Make 4.4.1 via `Makefile`.
- C++20, x64 Windows. Only standard Win32 SDK headers (`windows.h`, `objbase.h`, `shlwapi.h`) plus standard C++ headers shipped with w64devkit.
- No MinHook, detours, ATL, WRL, Visual Studio, `.sln`, `.vcxproj`, or MSVC `#pragma comment(linker, ...)`.
- The shim's only export is ordinal 3, `NONAME`; no named exports.
- Do not read, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `.gemini` derivatives.
- Do not claim the 8.1 shell works unless a real Windows 8.1 x64 `explorer.exe` was run and observed.
- Every verification report must state the exact command and the exact observed output.
- Logs go beside the DLL: `wrp81.log`; the shim emits only one `OutputDebugStringA` diagnostic line.
- Workspace is not a git repository: replace every "commit" step with a ledger entry in `docs/superpowers/plans/ledger-wrp81.md`.

## Review Focus

- **Ordinal-only export:** the DLL must expose ordinal 3 with `NONAME` and no named exports — pinned by Task 2's `objdump -p` step.
- **Missing DLL / wrong search path:** `LoadLibraryA` must fail before the shim exists, and succeed from the sandbox app directory after — pinned by Task 1's RED run and Task 3's `OutputDebugStringA` observation.
- **ABI mismatch:** a `DWORD` argument in ECX and a 32-bit `DWORD` result in EAX must survive calls with policy ids `0` and `1` — pinned by Task 1's test assertions, reused in Task 2.
- **Wrong return value:** if `1` does not remove the `0x505`, the target still dies — pinned by Task 3's baseline run; the fallback is `0`, re-run through both tests.
- **Unintended extra exports or dependencies:** the shim must not pull in a framework DLL or shadow a system DLL — pinned by Task 2's `objdump -p` export check and Task 3's module list.

---

### Task 1: Load-and-call test (RED)

**Files:**
- Create: `tools/test_settingsync_policy.cpp`
- Modify: `Makefile` (add `tools/test_settingsync_policy.exe` target only)

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `tools/test_settingsync_policy.exe`, invoked as `tools\test_settingsync_policy.exe <dll-path>`; exits `0` only when ordinal 3 resolves and returns `1` for policy ids `0` and `1`.

- [ ] **Step 1: Write the failing test**

Create `tools/test_settingsync_policy.cpp` using only `windows.h` and `<cstdio>`. It must: take the DLL path from `argv[1]`; call `LoadLibraryA`; on failure print `LOAD_FAILED=<gle>` and return `1`; resolve ordinal 3 with `GetProcAddress(h, MAKEINTRESOURCEA(3))`; on failure print `ORDINAL3_FAILED=<gle>` and return `1`; typedef the pointer as `DWORD (*Ordinal3Fn)(DWORD)`; call it with `0` and `1`; print `RESULT policy0=<v0> policy1=<v1>`; return `0` only when both values are `1`, otherwise return `1`; print `SETTINGS_SYNC_TEST_EXIT=<return-code>` before returning.

- [ ] **Step 2: Add the test executable target to `Makefile`**

Add a target `tools/test_settingsync_policy.exe: tools/test_settingsync_policy.cpp` compiled with `$(CXX) $(CXXFLAGS) -o $@ $<`. Do NOT add a dependency on `settingsyncpolicy.dll`.

- [ ] **Step 3: Build the test and watch it fail**

Run:
```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -o tools\test_settingsync_policy.exe tools\test_settingsync_policy.cpp; 'TEST_BUILD_EXIT=' + $LASTEXITCODE
& '.\tools\test_settingsync_policy.exe' 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\settingsyncpolicy.dll'; 'RED_EXIT=' + $LASTEXITCODE
```
Expected: `TEST_BUILD_EXIT=0`, then `LOAD_FAILED=<nonzero>` and `RED_EXIT=1` because the DLL does not exist yet. Record the exact output in the ledger.

- [ ] **Step 4: Record RED in the ledger**

Append a ledger entry with the exact command and observed output. No git commit (workspace is not a repository).

---

### Task 2: Ordinal-3 stub (GREEN)

**Files:**
- Create: `src/settingsyncpolicy.cpp`
- Create: `settingsyncpolicy.def`
- Modify: `Makefile` (`settingsyncpolicy.dll` target, `all`, `clean`)

**Interfaces:**
- Consumes: the test contract from Task 1 (`tools\test_settingsync_policy.exe <dll-path>`).
- Produces: `settingsyncpolicy.dll` exporting only `DWORD Wrp81SettingSyncPolicyOrdinal3(DWORD)` at ordinal 3; `all` builds it and `clean` removes it.

- [ ] **Step 1: Implement the stub**

Create `src/settingsyncpolicy.cpp`: include `windows.h`; define `extern "C" DWORD Wrp81SettingSyncPolicyOrdinal3(DWORD policyId)`; cast `policyId` to void; call `OutputDebugStringA("wrp81: SETTINGSYNCPOLICY.dll ordinal 3 stub\n")`; return `1`. No other exported functions.

- [ ] **Step 2: Create the export definition**

Create `settingsyncpolicy.def` containing:
```
LIBRARY SETTINGSYNCPOLICY
EXPORTS
    Wrp81SettingSyncPolicyOrdinal3 @3 NONAME
```

- [ ] **Step 3: Add build rules**

Add `settingsyncpolicy.dll: src/settingsyncpolicy.cpp settingsyncpolicy.def` with command `$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ src/settingsyncpolicy.cpp settingsyncpolicy.def`. Change `all: wrp81.dll` to `all: wrp81.dll settingsyncpolicy.dll`. Add `settingsyncpolicy.dll` and `tools\test_settingsync_policy.exe` to the `clean` del list.

- [ ] **Step 4: Build and verify the export table**

Run:
```
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe' -std=c++20 -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -shared -o settingsyncpolicy.dll src\settingsyncpolicy.cpp settingsyncpolicy.def; 'DLL_BUILD_EXIT=' + $LASTEXITCODE
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\objdump.exe' -p settingsyncpolicy.dll | Select-String 'Export Address Table|\[ *3\]|base\[ *3\]'
```
Expected: `DLL_BUILD_EXIT=0` and an export table entry at ordinal/base `3` with no exported name. Record the exact output.

- [ ] **Step 5: Run the test to GREEN**

Run:
```
& '.\tools\test_settingsync_policy.exe' '.\settingsyncpolicy.dll'; 'GREEN_EXIT=' + $LASTEXITCODE
```
Expected: `RESULT policy0=1 policy1=1`, `SETTINGS_SYNC_TEST_EXIT=0`, `GREEN_EXIT=0`. Record the exact output.

- [ ] **Step 6: Record GREEN in the ledger**

Append a ledger entry with the exact commands and observed outputs. No git commit.

---

### Task 3: Real-target integration

**Files:**
- Runtime artifact only: copy `settingsyncpolicy.dll` into `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\settingsyncpolicy.dll`. No source change unless Step 4 requires flipping the return value.

**Interfaces:**
- Consumes: `settingsyncpolicy.dll` from Task 2; `%TEMP%\opencode\test_explorer_real.exe` built earlier with `raise_trace` and `baseline` modes.
- Produces: an observed decision — either `1` is kept, or the stub returns `0` and both Task 2 verification steps are repeated.

- [ ] **Step 1: Place the shim in the sandbox and confirm it is local**

Run:
```
Copy-Item '.\settingsyncpolicy.dll' 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\settingsyncpolicy.dll' -Force
Get-Item 'C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_sandbox\settingsyncpolicy.dll' | Select-Object FullName,Length
```
Expected: the sandbox path with nonzero `Length`. Record the exact output.

- [ ] **Step 2: Run the real target in baseline mode**

Run:
```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' baseline > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\settingsync_baseline.txt' 2>&1; 'BASELINE_EXIT=' + $LASTEXITCODE
Select-String -Path 'C:\Users\Ryzen\AppData\Local\Temp\opencode\settingsync_baseline.txt' -Pattern 'ordinal 3 stub|0x00000505|EXIT_PROCESS|FINAL exit|OEP_REACHED|OUTPUT_DEBUG_STRING' | ForEach-Object { $_.Line }
```
Expected: the stub's `OutputDebugStringA` line is present; record whether any `0x00000505` remains. Do not assert success here — record the observation.

- [ ] **Step 3: Run the real target in raise_trace mode**

Run:
```
& 'C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.exe' raise_trace > 'C:\Users\Ryzen\AppData\Local\Temp\opencode\settingsync_raise.txt' 2>&1; 'RAISE_EXIT=' + $LASTEXITCODE
Select-String -Path 'C:\Users\Ryzen\AppData\Local\Temp\opencode\settingsync_raise.txt' -Pattern 'RAISE first|RAISE_ARG|RAISE_CALL|ordinal 3 stub|EXIT_PROCESS|FINAL exit|OEP_REACHED' | ForEach-Object { $_.Line }
```
Expected: exact captured lines recorded. If a new first-chance `RaiseException` appears, record its code, address, and parameters but do not implement a second shim.

- [ ] **Step 4: Decide the return value**

If Step 2 or 3 still ends in `0x00000505` from the same `SETTINGSYNCPOLICY.dll` lookup, change only the `return 1;` in `src/settingsyncpolicy.cpp` to `return 0;`, rebuild with the Task 2 Step 4 command, and repeat Task 2 Step 5 and Task 3 Steps 2-3. Record both values' observed outcomes. If the `0x505` is gone, keep `1` and record that. Either way, do not add exports or extra behaviour.

- [ ] **Step 5: Record the integration result in the ledger**

Append a ledger entry with the exact commands and observed outputs, including the chosen return value and the explicit statement of whether the `0x505` disappeared. No git commit.

---

### Task 4: Documentation

**Files:**
- Modify: `docs/real-target-report.md` (append section `10g`)
- Modify: `docs/superpowers/plans/ledger-wrp81.md` (append entries after 65)

**Interfaces:**
- Consumes: exact command/output records from Tasks 1-3.
- Produces: a report section and ledger entries that let a reader reproduce the shim build, the RED/GREEN test, and the real-target observation.

- [ ] **Step 1: Append report section 10g**

Write a section titled `10g. SETTINGSYNCPOLICY.dll ordinal-3 shim (2026-11-22)` containing: the design decision and return value; the exact RED command/output; the exact DLL build, `objdump -p`, and GREEN command/output; the exact baseline and raise_trace command/output; and a final sentence stating whether the `0x505` disappeared and that no Windows 8.1 shell success is claimed unless actually observed.

- [ ] **Step 2: Append ledger entries**

Append one ledger entry per task with the exact commands and observed outputs, numbered after entry 65. End with a final-state entry naming the built artifacts and the still-open question (genuine ordinal-3 semantics) without claiming 8.1 shell success.

- [ ] **Step 3: Verify the docs**

Run:
```
Get-Content '.\docs\real-target-report.md' -Tail 60
Get-Content '.\docs\superpowers\plans\ledger-wrp81.md' -Tail 12
```
Expected: the new section and entries are present with no truncated commands. Record the exact output. No git commit.
