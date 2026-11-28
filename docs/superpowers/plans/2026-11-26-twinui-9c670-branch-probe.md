# Twinui 9C670 Branch Probe Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a signature-checked, log-only diagnostic around the two `FUN_18009c670` branches and the `FUN_18009c728` vtable+`0x38` call so one disposable Sandbox run identifies the source of `0x8007139F` without changing behavior.

**Architecture:** Three near-stub call-site hooks are installed from the existing `twinui.dll` loader notification. Each hook calls the real target first, logs a fixed-layout snapshot, and returns the unchanged `HRESULT`. Pure formatter/patch-builder helpers are exported for TDD; no function-entry prologue emulation or vtable data patching is used.

**Tech Stack:** C++20, `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe`, GNU Make 4.4.1, Win32 SDK headers only, direct `VirtualProtect` byte patching, Windows Sandbox, REA/Ghidra 12.2.

**Spec:** `docs\superpowers\specs\2026-11-26-twinui-9c670-branch-probe-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0) and GNU Make 4.4.1 via a `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` plus standard C++ headers.
- No MinHook, detours, ATL, WRL, third-party hooking library, or new install.
- All hooking is direct export overrides plus manual IAT/vtable patching via `VirtualProtect`.
- Every exported forwarder is declared in `wrp81.def`; `CoCreateInstance` is intercepted, not forwarded.
- `override` on every COM method and SDK vtable order remain unchanged.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- Do not claim the 8.1 shell works unless a real Windows 8.1 x64 `explorer.exe` was run and observed.
- Every verification report must state the exact command and exact observed output.
- Logs go beside the DLL: `wrp81.log`.
- No host `explorer_wrp.exe` launch, no Windows 8.1 shell-success claim, no commit, no push.
- Workspace is not a Git repository; do not add commit steps. Use exact hashes as checkpoints.

## Review Focus

- Wrong host build: patch must refuse if any of the three pinned byte signatures differs; Task 2 pins all three expected byte arrays.
- ABI damage at the toast call: the custom stub must set `R9=RBX` before the hook and the hook must preserve `RBX`; Task 2 pins the stub bytes and Task 3 preserves the real one-argument call.
- Nested hooks: the vtable-branch hook calls real `FUN_18009c728`, which contains the indirect hook; Task 3 logs both lines and returns the inner `HRESULT` unchanged.
- Wrong inner target attribution: module leaf and RVA must resolve from the runtime target address; Task 2 pins formatter output for `module.dll+RVA`.
- Overclaim/fail-fast suppression: no hook may rewrite `0x8007139F` or `RaiseFailFastException`; Task 4 verifies unchanged fail-fast hash/pattern and Task 5 records OBSERVED/INFERENCE/UNKNOWN.

---

### Task 1: TDD RED fixture

**Files:**
- Create: `tools\test_twinui_9c670_branch_probe.cpp`
- Modify: `Makefile` (`tests` target and new tool target)

**Interfaces:**
- Consumes: existing `wrp81.dll` build and `wrp81.def` export mechanism.
- Produces: a test binary that fails before new exports exist.

- [ ] **Step 1: Write the failing test file**

Create a standalone x64 test that declares a local byte-for-byte mirror of `Wrp81Twinui9C670BranchSnapshot` with these offsets and asserts them with `static_assert`: `siteRva=0`, `param1=8`, `slot2b8=16`, `slot98=24`, `objectPtr=32`, `innerVtable=40`, `targetFn=48`, `arg1=56`, `arg2=64`, `arg3=72`, `module=80`, `moduleRva=208`, `hr=216`, `sizeof=224`. It must load `.\wrp81.dll` and require exports, in this order: `Wrp81FormatTwinui9C670BranchProbeDiagnostic`, `Wrp81BuildTwinui9C670VtableCallPatch`, `Wrp81BuildTwinui9C670ToastCallPatch`, `Wrp81BuildTwinui9C728IndirectCallPatch`, `Wrp81BuildTwinui9C670NearStub`, `Wrp81BuildTwinui9C670ToastStub`, `Wrp81InstallTwinui9C670BranchProbe`, `Wrp81GetTwinui9C670BranchProbeState`. Print `TWINUI_9C670_PROBE_TEST_EXIT=1` on any failure.

- [ ] **Step 2: Add the Makefile target**

Add `tools/test_twinui_9c670_branch_probe.exe: tools/test_twinui_9c670_branch_probe.cpp` using `$(CXX) $(CXXFLAGS) -o $@ $<`, add it to `tests`, and add it to `clean`.

- [ ] **Step 3: Run RED**

Run:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make tools/test_twinui_9c670_branch_probe.exe
& .\tools\test_twinui_9c670_branch_probe.exe
```

Expected: compile succeeds; test fails with `FAIL: missing Wrp81FormatTwinui9C670BranchProbeDiagnostic export` and `TWINUI_9C670_PROBE_TEST_EXIT=1`. Record exact command and output.

### Task 2: Snapshot and pure helpers

**Files:**
- Modify: `src\diagnostic_classes.h`
- Modify: `src\dllmain.cpp`
- Modify: `wrp81.def`

**Interfaces:**
- Consumes: Task 1 snapshot layout and export names.
- Produces: formatter and builders below; installer/hook task consumes them.

- [ ] **Step 1: Add the snapshot struct**

Add `Wrp81Twinui9C670BranchSnapshot` to `src\diagnostic_classes.h` with the exact field order and offsets pinned in Task 1. Add a comment that the layout must match `tools\test_twinui_9c670_branch_probe.cpp` byte-for-byte.

- [ ] **Step 2: Add the pure formatter**

Implement `extern "C" size_t WINAPI Wrp81FormatTwinui9C670BranchProbeDiagnostic(const Wrp81Twinui9C670BranchSnapshot*, char*, size_t) noexcept`. It must render one `\r\n`-terminated line containing: `wrp81: 9c670-probe site=twinui.dll+0x%06llX branch=%s param1=0x%016llX slot2b8=0x%016llX slot98=0x%016llX object=0x%016llX vtable=0x%016llX target_fn=%s+0x%llX target=0x%016llX arg1=0x%016llX arg2=0x%016llX arg3=0x%016llX -> hr=0x%08lX`. Branch names are `vtable38-call` for site RVA `0x9C6BA`, `toast-call` for `0x1241F3`, `indirect38-call` for `0x9C74B`, otherwise `unknown`.

- [ ] **Step 3: Add the pure patch builders**

Implement these exact signatures in `src\dllmain.cpp`:

```cpp
extern "C" void WINAPI Wrp81BuildTwinui9C670VtableCallPatch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[5], BYTE replacement[5]) noexcept;
extern "C" void WINAPI Wrp81BuildTwinui9C670ToastCallPatch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[5], BYTE replacement[5]) noexcept;
extern "C" void WINAPI Wrp81BuildTwinui9C728IndirectCallPatch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[6], BYTE replacement[6]) noexcept;
extern "C" void WINAPI Wrp81BuildTwinui9C670NearStub(
    ULONG_PTR hook, BYTE stub[14]) noexcept;
extern "C" void WINAPI Wrp81BuildTwinui9C670ToastStub(
    ULONG_PTR hook, BYTE stub[18]) noexcept;
```

Pin these expected bytes: `0x9C6BA` = `E8 69 00 00 00`; `0x1241F3` = `E8 54 81 2B 00`; `0x9C74B` = `FF 15 97 5A 3F 00`. Direct call replacements are `E8 rel32` to the stub. Indirect replacement is `E8 rel32` plus trailing `0x90`. Near stub is the standard 14-byte `FF 25` absolute jump. Toast stub is `49 89 D9` (`MOV R9,RBX`) followed by the same 14-byte absolute jump.

- [ ] **Step 4: Export the helpers**

Add the six helper names plus `Wrp81InstallTwinui9C670BranchProbe` and `Wrp81GetTwinui9C670BranchProbeState` to `wrp81.def` under local hooks. Do not add whole-DLL forwarders.

- [ ] **Step 5: Extend the GREEN test assertions**

In `tools\test_twinui_9c670_branch_probe.cpp`, after all exports resolve, assert formatter fields for a synthetic snapshot: site RVA `0x9C6BA`, branch `vtable38-call`, `param1=0x1111`, `slot2b8=0x00000005`, `slot98=0x2B`, `objectPtr=0x2222`, `innerVtable=0x3333`, `targetFn=0x180004444`, `arg1=0x1`, `arg2=0x2`, `arg3=0x3`, module `twinui.pcshell.dll`, `moduleRva=0x4444`, `hr=0x8007139F`. Assert all three expected byte arrays, all three replacement lengths/opcodes, exact rel32 landing addresses, near-stub jump bytes, and toast-stub `49 89 D9` prefix. Reserve `Wrp81FormatTwinui9C670BranchProbeDiagnostic` output buffer at 1024 bytes.

### Task 3: Hooks, installer, and loader notification

**Files:**
- Modify: `src\dllmain.cpp`
- Modify: `docs\superpowers\specs\2026-11-26-twinui-9c670-branch-probe-design.md` only if an ABI detail changes (normally no change)

**Interfaces:**
- Consumes: Task 2 formatter, builders, snapshot, and exports.
- Produces: installer called by loader notification; no new exports beyond Task 2.

- [ ] **Step 1: Add module-base storage and resolver**

Add a static `ULONG_PTR g_twinui9C670ModuleBase` and a static resolver that fills `char module[128]` and `ULONG_PTR* rva` from a runtime address using `GetModuleHandleExA`, `GetModuleFileNameA`, and leaf extraction. Follow the existing pattern in `Wrp81TwinuiVtable38ProbeHook`; do not add new headers.

- [ ] **Step 2: Add the vtable-branch hook**

Implement `static LONG WINAPI Wrp81Twinui9C670VtableHook(ULONG_PTR rcx, ULONG_PTR rdx, ULONG_PTR r8, ULONG_PTR r9) noexcept`. Compute `param1 = rcx + 0x28`, `slot2b8 = *(ULONG_PTR*)(param1 + 0x2b8)`, `slot98 = *(ULONG_PTR*)(param1 + 0x98)`, `objectPtr = *(ULONG_PTR*)(rcx + 0xe8)`, `innerVtable = *(ULONG_PTR*)objectPtr`, `targetFn = *(ULONG_PTR*)(innerVtable + 0x38)`. Resolve module/RVA from `targetFn`. Call `g_twinui9C670ModuleBase + 0x9C728` with `(rcx, rdx, r8, r9)`, store its return in `snapshot.hr`, log through the formatter and `Wrp81LogMessage`, flush, and return the same value. Use `std::memcpy` for function-pointer conversion.

- [ ] **Step 3: Add the toast-branch hook**

Implement `static LONG WINAPI Wrp81Twinui9C670ToastHook(ULONG_PTR ecx, ULONG_PTR rdx, ULONG_PTR r8, ULONG_PTR param1) noexcept`. Use the fourth argument as `param1` (set from `RBX` by the toast stub). Fill `siteRva=0x1241F3`, `slot2b8=*(ULONG_PTR*)(param1+0x2b8)`, `slot98=*(ULONG_PTR*)(param1+0x98)`, `objectPtr=*(ULONG_PTR*)(param1+0xe8)`, and leave `innerVtable/targetFn/module/moduleRva` zero with module string `?`. Call `g_twinui9C670ModuleBase + 0x1803DC34C` with `ecx` only, log the unchanged return, flush, and return it.

- [ ] **Step 4: Add the indirect-call hook**

Implement `static LONG WINAPI Wrp81Twinui9C728IndirectHook(ULONG_PTR rcx, ULONG_PTR rdx, ULONG_PTR r8, ULONG_PTR r9) noexcept`. Resolve `innerVtable=*(ULONG_PTR*)rcx` and `targetFn=*(ULONG_PTR*)(innerVtable+0x38)`, fill snapshot with `siteRva=0x9C74B`, `objectPtr=rcx`, `arg1=rcx`, `arg2=rdx`, `arg3=r8`, and module/RVA from `targetFn`. Call `targetFn(rcx,rdx,r8,r9)`, log the unchanged return, flush, and return it.

- [ ] **Step 5: Add the installer**

Implement `extern "C" BOOL WINAPI Wrp81InstallTwinui9C670BranchProbe(HMODULE module) noexcept` with one `volatile LONG` state `0=untried,1=installed,2=in-progress,3=terminal failure`. Validate non-null module and `SizeOfImage` covers `0x1241F8` and `0x9C751`. Store module base before patching. Allocate three near stubs with `AllocateNearStub`; write each stub after `VirtualProtect(stub,256,PAGE_READWRITE,...)`, then `FlushInstructionCache`. Build and apply the three patches with `WriteCheckedCodeBytes`. If any allocation or patch fails, set state `3`, log a bounded failure line, and return `FALSE`. On success log one line with the three site RVAs and stub addresses, set state `1`, and return `TRUE`.

- [ ] **Step 6: Wire loader notification**

In `Wrp81DllNotification`, inside the existing `twinuiSystem` branch after `Wrp81InstallTwinuiVtable38Probe(module)`, call `Wrp81InstallTwinui9C670BranchProbe(module)`. Do not change any other module branch.

- [ ] **Step 7: Rebuild and run GREEN**

Run:

```powershell
$make='C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe'
& $make all
& $make tools/test_twinui_9c670_branch_probe.exe
& .\tools\test_twinui_9c670_branch_probe.exe
```

Expected: no compile/link errors and `TWINUI_9C670_PROBE_TEST_EXIT=0`. Record exact output.

### Task 4: Full regression, build, and one disposable Sandbox run

**Files:**
- Generated: `wrp81.dll`, `explorer_wrp.exe`, `dist\*`, `sandbox\payload\*`, `sandbox\output\wrp81.log`, `sandbox\output\sandbox_summary.txt`

**Interfaces:**
- Consumes: Task 3 GREEN DLL.
- Produces: authoritative runtime log and artifact hashes for documentation.

- [ ] **Step 1: Full regression**

Run `& $make tests` and execute every `tools\test_*.exe` that the prior phase ran. Expected: all exit `0`. Record exact command and output.

- [ ] **Step 2: Exact requested build sequence**

Run, after `& $make all`:

```powershell
& $make tools
& .\tools\pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe
& $make dist sandbox-payload
```

Expected: all commands exit `0`. Record exact output and SHA-256 of `wrp81.dll`, `explorer_wrp.exe`, payload copies, and new test executable.

- [ ] **Step 3: Clear only disposable outputs**

Delete `sandbox\output\wrp81.log`, `sandbox\output\sandbox_summary.txt`, and `sandbox\output\desktop_capture.bmp`. Do not delete source files or prior archived logs.

- [ ] **Step 4: One disposable Sandbox run**

Run `Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList '"C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb"' -PassThru`, wait for exit, and record `SANDBOX_LAUNCH_PID`, `SANDBOX_COMPLETE`, `SANDBOX_EXIT`, `LAUNCH_PID`, `TARGET_EXITED`, `EXIT_CODE`, and `RUN_COMPLETE`. Do not launch the payload on the host. Archive the fresh log to `C:\Users\Ryzen\AppData\Local\Temp\opencode\wrp81_9c670_probe_sandbox_20261126\wrp81.log` before any further modification.

- [ ] **Step 5: Extract probe evidence**

From the fresh `sandbox\output\wrp81.log`, extract every line containing `9c670-probe`, plus the existing `sp-probe` and `raise-fail-fast` lines. Record exact command and output. Identify the resolved `target_fn=...+0x...` from the `indirect38-call` line.

### Task 5: REA decompilation and documentation

**Files:**
- Modify: `docs\real-target-report.md`
- Modify: `docs\superpowers\plans\ledger-wrp81.md`

**Interfaces:**
- Consumes: Task 4 log target and REA proxy `C:\Windows\System32\twinui.dll`.
- Produces: final OBSERVED/INFERENCE/UNKNOWN record and Evidence IDs.

- [ ] **Step 1: REA decompile the logged target**

Load the `reverse-engineer-anything` skill first. Open `C:\Windows\System32\twinui.dll` read-only in REA, confirm the same target identity hash `384CF937D902E01C198FDC1FF877A4DA30B679413F34621B31CBB392E0DE575D`, then analyze/decompile the runtime-resolved target RVA. Search its instructions/pseudocode for the exact `0x8007139F` check and record every Evidence ID. Export the Evidence bundle and close the binary with a snapshot.

- [ ] **Step 2: Append report section**

Append `12.21.11` to `docs\real-target-report.md` with exact commands/outputs for RED, GREEN, full regression, build hashes, Sandbox, probe log extraction, REA identity, decompilation, and lifecycle. Keep OBSERVED, INFERENCE, and UNKNOWN separate. State explicitly that no host launch, commit, push, behavior change, or Windows 8.1 shell-success claim occurred.

- [ ] **Step 3: Append ledger entry**

Append entry `201` to `docs\superpowers\plans\ledger-wrp81.md` summarizing the same evidence and hashes, with pointers to report section `12.21.11`.

- [ ] **Step 4: Final verification**

Run invariant checks for: one `12.21.11` heading, one `201:` ledger entry, unchanged `12.21.10`/`200`, strict UTF-8, no `DBG` source instrumentation, unchanged prior artifact hashes except the rebuilt DLL/payload/test exe, and exact final hashes. Record exact command and output.

- [ ] **Step 5: Request review**

Invoke `requesting-code-review` and run a read-only independent review against the spec, plan, pure helpers, hooks, installer, TDD evidence, Sandbox log, REA evidence, and both docs. Record exact result; fix only findings that are real defects, with re-verification.
