# FrameWrapper SetWindowBand Log-Only Hook Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a log-only, fail-closed hook on `twinui.pcshell.dll!FrameWrapper::SetWindowBand` that records `this`, requested band, `HWND`, returned HRESULT, and `GetLastError()` without changing behavior, then capture one 300-second Sandbox pass.

**Architecture:** Mirror the existing ApplicationFrame `CreateWindowInBandEx` IAT hook: a pure formatter plus exported discovery/state/install entry points in `wrp81.dll`, a synthetic PE/vtable fixture in `tools\`, and a manual `VirtualProtect` write of one vtable slot. The slot RVA pin is `0x50EE70`; the verified target RVA pin is `0x1B5930` (corrected from the request's `0x1F5930` based on dump addresses `dc1b5930 - dbfc0000`).

**Tech Stack:** C++20, x64 Windows, w64devkit GCC 16.2.0, GNU Make 4.4.1, Win32 SDK only, manual IAT/vtable patching via `VirtualProtect`, no third-party hooks.

**Spec:** `docs\real-target-report.md` §12.21.21 and the user's 2026-11-29 request.

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via `Makefile`.
- Use C++20, target x64 Windows.
- Use only `windows.h`, `objbase.h`, `shlwapi.h`, and standard C++ headers shipped with w64devkit.
- No MinHook, detours, ATL, WRL, VS projects, MSVC linker pragmas, or new installs.
- Every exported forwarder is declared in `wrp81.def`; `CoCreateInstance` remains intercepted, not forwarded.
- COM wrappers use exact SDK vtable order with `STDMETHODCALLTYPE` and `override`; never define `CINTERFACE`.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or `loader.c`.
- No Windows 8.1 shell-success claim unless observed on a real Windows 8.1 x64 `explorer.exe`.
- Every verification report states the exact command and exact observed output.
- Logs go beside the DLL: `wrp81.log`.
- Exactly one disposable Sandbox pass with a 300-second deadline and 600-second tool timeout; restore `.sandbox_run_once` afterward; no push.

## Review Focus

- Wrong target RVA pin: test must reject `0x1F5930`-style mismatches and require `0x1B5930`.
- Wrong slot write: test must prove only `0x50EE70` changes and neighboring vtable slots are untouched.
- Broken forwarding: test must prove `this`, `band`, returned HRESULT, and `GetLastError()` are unchanged.
- Missing failure logging: test must assert the formatted line contains `this`, `band`, `hwnd`, `hr`, and `err=5`.
- Guard violation: one harness invocation only, with guard cleared/restored and exact marker recorded.

---

### Task 1: RED test contract

**Files:**
- Modify: `Makefile`
- Create: `tools\test_twinui_framewrapper_setwindowband_hook.cpp`

**Interfaces:**
- Consumes: existing `Wrp81LogWideLine` behavior and test fixture patterns from `tools\test_applicationframe_iat_hook.cpp`.
- Produces: test executable `tools\test_twinui_framewrapper_setwindowband_hook.exe`.

- [ ] **Step 1: Add Makefile rule and aggregate/clean entries** for the new test executable.
- [ ] **Step 2: Write the failing test** with a synthetic PE image containing a writable vtable at RVA `0x50EE40`, slot at `0x50EE70` targeting RVA `0x1B5930`, and a fake object whose `[this+0x20]` is `0x200d4`.
- [ ] **Step 3: Run `make.exe tests`** and observe RED with missing exports.
- [ ] **Step 4: Commit RED** (test-only).

### Task 2: GREEN hook implementation

**Files:**
- Modify: `src\com_hooks.h`, `src\com_hooks.cpp`, `src\dllmain.cpp`, `wrp81.def`

**Interfaces:**
- Consumes: `Wrp81LogWideLine`, `WriteIatSlot`/`VirtualProtect` pattern, loader notification dispatch.
- Produces: `Wrp81FormatFrameWrapperSetWindowBandDiagnostic`, `Wrp81FindFrameWrapperSetWindowBandVtableSlotRva`, `Wrp81GetFrameWrapperSetWindowBandHookState`, `Wrp81ResetFrameWrapperSetWindowBandHookState`, `Wrp81InstallFrameWrapperSetWindowBandHook`.

- [ ] **Step 1: Add snapshot struct and declarations** in `src\com_hooks.h`; export the five entry points in `wrp81.def`.
- [ ] **Step 2: Add pure formatter and forwarding hook** in `src\com_hooks.cpp`; capture `GetLastError()` immediately after the real call, log, restore error, return HRESULT unchanged.
- [ ] **Step 3: Add finder/state/installer** in `src\dllmain.cpp`; pin slot RVA `0x50EE70` and target RVA `0x1B5930`, fail closed on mismatch, patch only one slot by name-independent vtable address.
- [ ] **Step 4: Call installer** from both the loader-notification `twinui.pcshell.dll` branch and the already-loaded path.
- [ ] **Step 5: Run `make.exe tests`** and observe GREEN.
- [ ] **Step 6: Commit GREEN** (implementation + tests).

### Task 3: Payload build and one Sandbox pass

**Files:**
- Generated: `sandbox\output\` evidence, `sandbox\output\.sandbox_run_once`

**Interfaces:**
- Consumes: built `wrp81.dll`, one authorized Sandbox run.
- Produces: captured `FrameWrapper::SetWindowBand` log line and dump/analyzer evidence.

- [ ] **Step 1: Build payload** with exact `make -o settingsyncpolicy.def -o settingsyncpolicy.dll sandbox-payload`.
- [ ] **Step 2: Archive prior `4928` evidence** under a timestamped `sandbox\output\prior_*` directory.
- [ ] **Step 3: Create a one-run wrapper** that requires the current guard marker, creates a temporary 300-second harness, clears the guard, invokes the harness exactly once, restores the guard, and deletes the temporary harness.
- [ ] **Step 4: Run the wrapper once** with a 600-second tool timeout and record exact output.
- [ ] **Step 5: Extract the exact `FrameWrapper::SetWindowBand` log line** and artifact hashes.

### Task 4: Report and ledger

**Files:**
- Modify: `docs\real-target-report.md`, `docs\superpowers\plans\ledger-wrp81.md`

- [ ] **Step 1: Append §12.21.22** with exact commands, observed RED/GREEN/build/run output, captured log line, and guard/hash verification.
- [ ] **Step 2: Append ledger entry `213`**.
- [ ] **Step 3: Run `git diff --check`, status, hash, and guard checks; commit without push.**

## Execution

The user supplied the execution method explicitly: native implementation in this session, one Sandbox pass, commit without push.
