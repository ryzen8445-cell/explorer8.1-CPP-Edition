# Taskbar COM Proxy and Direct-Launch Runtime Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** remove the observed `E_NOINTERFACE` for the taskbar-related CLSID/IID, verify whether `Shell_TrayWnd` and visible desktop content appear, and stage a clean `dist` runtime that launches without an ordinal error.

**Architecture:** Extend the existing `CoCreateInstance` interception in `src/com_hooks.cpp` with a second IID-remap proxy, following the already-proven start-menu-cache proxy pattern. Add a RED/GREEN test, rebuild the DLL, repatch the explorer wrapper, rerun `visual_check`, and add a Makefile `dist` target that stages only verified runtime files.

**Tech Stack:** w64devkit g++ 16.2.0, GNU Make 4.4.1, C++20, Win32 SDK, objdump for PE evidence.

**Spec:** `docs/superpowers/specs/2026-11-22-taskbar-com-proxy-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0) and GNU Make 4.4.1 via a `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` plus standard C++ headers already shipped with w64devkit.
- No MinHook, detours, third-party hooking library, ATL, WRL, Visual Studio, MSVC, `.sln`, `.vcxproj`, or MSVC linker pragmas.
- Every exported forwarder is declared in `wrp81.def` as `ExportName = realdll.ExportName`; `CoCreateInstance` is intercepted, not forwarded.
- COM wrappers use `STDMETHODCALLTYPE`, SDK vtable order, derive from the SDK interface, and mark every method `override`; never define `CINTERFACE`.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- No raw Win8.1 system DLL may be copied into the sandbox execution directory.
- After every fresh `wrp81.dll` rebuild, run `make patch` before copying to sandbox.
- Sandbox `explorer.exe` byte at file offset `0x16E83C` must be restored to `0x01`.
- Every verification report must state the exact command and the exact observed output.
- Logs go beside the DLL: `wrp81.log`.
- Host is Windows 10 Pro `10.0.19045`; no Windows 8.1 shell success may be claimed.

## Review Focus

- Wrong IID replacement: the registry/disassembly evidence must name the actual Win10 IID and vtable slots; test asserts the proxy returns the old IID view and forwards exactly those slots.
- Missing taskbar: after the proxy is installed, `visual_check` must explicitly report `VISUAL_CLASS Shell_TrayWnd=FOUND` or explain why it remains absent with evidence.
- Invisible/black desktop: `visual_check` must report `Progman visible=1` and `NONBLACK > 0` if the proxy changed rendering; otherwise report the unchanged counts honestly.
- Reintroduced recursion: the new factory must resolve the real `CoCreateInstance` from `ole32.dll` and log the proxy context exactly once; test asserts no repeated `ctx=taskbar-proxy` per activation.
- Broken direct launch: `dist` must contain the exact runtime files needed for ordinal-free startup; verify by launching `dist\explorer_wrp.exe` and observing no ordinal dialog.

---

### Task 1: Evidence for the taskbar CLSID and direct-launch failure

**Files:**
- Report: `docs/real-target-report.md`
- Ledger: `docs/superpowers/plans/ledger-wrp81.md`

**Interfaces:**
- Consumes: `wrp81.log` line `CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474} IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D} hr=0x80004002`.
- Produces: exact implementing DLL, replacement IID or "removed", vtable slot map, exact ordinal-missing file set, proposed `dist` layout.

- [x] **Step 1: Query registry and disassemble**
  - [x] Registry shows `LocalServer32` only, no `InprocServer32`; old IID unregistered. GUID byte search and `objdump -d` found five `CLSCTX_LOCAL_SERVER` call sites and vtable slots 3,4,5,7. Win10 DLLs contain new IID `{9C0CE862-...}` = `ISettingSyncTask`.
  - [x] Live probe confirmed new IID activation succeeds; old IID activation and QI return `E_NOINTERFACE`.

- [x] **Step 2: Inspect direct-launch imports**
  - [x] Project-root Win8.1 `dwmapi.dll`/`uxtheme.dll` import host-invalid `ntdll` ordinals 1/6; `dist` staging excludes them.

- [x] **Step 3: Record evidence**
  - [x] Appended exact commands/outputs and the proxy-vs-stub ruling to report §10m.3-10m.4 and ledger 126-127.

### Task 2: TDD taskbar COM proxy

**Files:**
- Modify: `src/com_hooks.h`, `src/com_hooks.cpp`, `wrp81.def`
- Create test: `tools/test_taskbar_com_proxy.cpp` (or temp equivalent if the locked Makefile test pattern is used)
- Modify: `Makefile`

**Interfaces:**
- Consumes: Task 1 replacement IID and vtable slot map.
- Produces: `Wrp81TryCreateTaskbarProxy(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*)` exported from `wrp81.dll`; `Hooked_CoCreateInstance` branch for the old CLSID/IID.

- [x] **Step 1: Write the failing test**
  - [x] Assert factory symbol exists.
  - [x] Assert old CLSID + old IID returns `S_OK` and non-null pointer.
  - [x] Assert `QueryInterface` on old IID and `IID_IUnknown` succeeds; bad IID returns `0x80004002`.
  - [x] Assert all vtable slots identified by Task 1 are non-null.
  - [x] Assert no recursion by counting `ctx=taskbar-proxy` lines.
  - [x] Later strengthened with `taskbar-called-slots-safe` after the forwarding crash (report 10m.5).

- [x] **Step 2: Run test to verify it fails**
  - [x] Observed: missing export (`0x8007007F`) and unhandled `0x80040154`; exact output recorded in report §10m.1 and ledger 122.

- [x] **Step 3: Implement the minimal proxy**
  - [x] Added GUID constants, 10-slot SDK-order `IWrp81SettingSyncTask` proxy, exported `Wrp81TryCreateTaskbarProxy`, and the `Hooked_CoCreateInstance` branch. Factory forces `CLSCTX_LOCAL_SERVER`; no raw IID remap. Ledger 128. Final form is a non-forwarding activation shim: methods return `E_NOTIMPL` because forwarding faulted with `0xC0000005` (ledger 129/130, report 10m.5).

- [x] **Step 4: Run test to verify it passes**
  - [x] 13 PASS lines including `taskbar-called-slots-safe`, `RESULT failures=0`, `TEST_EXIT=0`; log shows `hr=0x00000000 ctx=taskbar-proxy`.

- [x] **Step 5: Run full regression suite**
  - [x] All 9 exit codes 0 including `TASKBAR_EXIT=0`. Ledger 128 and 130.

### Task 3: Visual verification of taskbar creation

**Files:**
- Report: `docs/real-target-report.md`
- Ledger: `docs/superpowers/plans/ledger-wrp81.md`

**Interfaces:**
- Consumes: built `wrp81.dll`, `make patch` output, `visual_check` harness.
- Produces: exact window counts, `Shell_TrayWnd` state, `Progman` visibility, `NONBLACK` count, fresh COM log lines.

- [x] **Step 1: Rebuild and patch**
  - [x] `make all patch` exited 0 with `PATCH: ALL_OK`; copy to sandbox followed. Ledger 131.
  - [x] Sandbox flag byte `0x01` and code bytes `85 C0 74 54` unchanged before and after.

- [x] **Step 2: Run `visual_check`**
  - [x] Exact output in `visual_check_taskbar_final.txt`; reported in 10m.5.4.
  - [x] Flag byte stayed `0x01`.

- [x] **Step 3: Analyze screenshot**
  - [x] `BMP_SIGNATURE=42 4D`, `BMP_SIZE=8294454`, `NONBLACK=0`, `UNIQUE_COLORS=1`, `NONBLACK_BBOX=(1920,1080)-(-1,-1)`.

- [x] **Step 4: Compare to baseline**
  - [x] Baseline `top=13`, `child=3`, `Shell_TrayWnd=ABSENT`, `Progman visible=0`, `NONBLACK=0`; final run identical. Only change: taskbar activation `hr=0x00000000 ctx=taskbar-proxy` instead of `0x80004002`. No Windows 8.1 shell success claimed.

### Task 4: `dist` target and direct-launch verification

**Files:**
- Modify: `Makefile`
- Create: `dist/` directory contents

**Interfaces:**
- Consumes: Task 1 exact runtime file set.
- Produces: `make dist` target and exact direct-launch evidence.

- [x] **Step 1: Write failing check**
  - [x] Verified `DIST_EXISTS=False`, `DIST_EXPLORER_EXISTS=False`, `RED_CHECK_EXIT=0`.

- [x] **Step 2: Add target**
  - [x] Added `dist` target staging `explorer_wrp.exe`, `explorer.exe`, zero-byte `explorer.exe.local`, `wrp81.dll`, and `settingsyncpolicy.dll`. Ruling: no `en-US` directory or MUI files are needed; evidence in report §10m.2 and ledger 123 showed none in the working sandbox. Cost if wrong: unnecessary files would be staged.

- [x] **Step 3: Verify**
  - [x] `make dist` exited `0`; direct launch showed no ordinal dialog for either name. Staged `explorer.exe` stayed alive 8 seconds with 13 windows; `explorer_wrp.exe` exited `1` through a separate COM `E_NOINTERFACE`.

### Task 5: Documentation

**Files:**
- `docs/real-target-report.md`
- `docs/superpowers/plans/ledger-wrp81.md`

- [x] Append exact commands and outputs for all tasks (report §10m.5, ledger 128-131).
- [x] State exact findings and disclaim Windows 8.1 shell success.
- [x] No git repository exists; ledger is the durable record.
