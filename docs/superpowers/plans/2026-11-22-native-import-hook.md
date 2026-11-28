# Native Import Hook Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Produce `explorer_wrp.exe` that natively imports `wrp81.dll`, with a
load-time TLS callback that installs the IAT hooks, then capture real-target
evidence.

**Architecture:** A g++-built PE patcher edits the TLS callback pointer of
`wrp81.dll` and appends a new import section to a copy of `explorer.exe`. The
wrapper's existing `InstallWrp81Hooks()` stays the single installer; a real PE
TLS callback invokes it during loader initialization.

**Tech Stack:** C++20, w64devkit g++, GNU Make, Win32 PE structures from
`windows.h` only.

**Spec:** `docs/superpowers/specs/2026-11-22-native-import-hook-design.md`

## Global Constraints
- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via a `Makefile`; C++20, x64 Windows.
- Headers: `windows.h`, `objbase.h`, `shlwapi.h` plus standard C++ headers.
- No third-party tools, no installs, no MSVC/ATL/WRL/hooking libraries.
- `CoCreateInstance` stays intercepted, never forwarded.
- Never use `C:\Users\Ryzen\Desktop\WIN81SHELL` or `loader.c`.
- Do not claim the 8.1 shell works without an observed successful real run.
- Every report must state the exact command and exact observed output.

## Review Focus
- Appended section must not overwrite explorer.exe's certificate overlay; verify with a byte-range check.
- New import descriptor must be first and null-terminated; verify with `objdump -p`.
- TLS `AddressOfCallBacks` must point at a null-terminated array; verify the callback actually fires before claiming hooks installed.
- `wrp81.log` from the real target must be distinguished from synthetic harness logs.
- The isolated launch must not touch the live Win10 shell.

---

### Task 1: Load-time TLS callback in wrp81.dll

**Files:**
- Modify: `src/dllmain.cpp`
- Modify: `wrp81.def`
- Test: `%TEMP%\opencode\tls_wrp_probe` harness

**Interfaces:**
- Produces: exported symbol `Wrp81TlsCallbacks` — a null-terminated array of two `PIMAGE_TLS_CALLBACK` pointers, first = callback that calls `InstallWrp81Hooks()` on `DLL_PROCESS_ATTACH`.
- Consumes: existing `extern "C" BOOL InstallWrp81Hooks()`.

- [x] **Step 1: Write the failing test** — a harness that loads `wrp81.dll` and asserts `wrp81.log` contains `iat: hooks installed` without any explicit call. Expected: FAIL, only `wrp81: attached`.
- [x] **Step 2: Implement the callback and exported array** in `src/dllmain.cpp`, add `Wrp81TlsCallbacks` to `wrp81.def`.
- [x] **Step 3: Patch the built DLL's TLS directory** with the PE tool (Task 2) and rerun the harness. Expected: PASS with `iat: hooks installed`.
- [x] **Step 4: Rebuild with `make clean && make`; confirm zero warnings.**

### Task 2: PE patch tool and explorer_wrp.exe

**Files:**
- Create: `tools/pe_patch.cpp`
- Modify: `Makefile`
- Test: `objdump -p explorer_wrp.exe`

**Interfaces:**
- Produces: `tools/pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe`
- Consumes: exported `Wrp81TlsCallbacks` in `wrp81.dll`.

- [x] **Step 1: Implement TLS patch** — locate data directory 9, resolve export RVA, write `AddressOfCallBacks = ImageBase + RVA`, verify read-back.
- [x] **Step 2: Implement import patch** — count original descriptors, append new section after EOF, write new descriptor first, copy originals, add null terminator, update section count/SizeOfImage/import data directory.
- [x] **Step 3: Build via Makefile; run `objdump -p explorer_wrp.exe`** and confirm a `wrp81.dll` import descriptor with `InstallWrp81Hooks` plus all original imports.
- [x] **Step 4: Confirm original bytes preserved** — compare first `fileLength` bytes of output with input.

### Task 3: Real-target launch and report

**Files:**
- Create: `docs/real-target-import-report.md`
- Modify: `docs/superpowers/plans/ledger-wrp81.md`

- [x] **Step 1:** Keep local dwmapi/uxtheme moved out of the launch folder; copy in `explorer_wrp.exe` and rebuilt `wrp81.dll`.
- [x] **Step 2:** Run `%TEMP%\opencode\test_explorer_real.exe baseline` on the isolated desktop; capture full output.
- [x] **Step 3:** Report exact `wrp81.log` entries, SHCORE#130 result, the module/offset of the failure, exit code, and any `CoCreateInstance` lines. Do not claim shell success.

## Implementation record (2026-11-22)

- Task 1 RED: before the TLS callback, a load of `wrp81.dll` logged only
  `wrp81: attached`, never `iat: hooks installed`. GREEN after the patcher
  redirected TLS `AddressOfCallBacks` to the exported `Wrp81TlsCallbacks` array:
  the callback fires before `DllMain`, producing the three `iat:` lines first.
- Task 2: `PATCH: TLS_PATCH=OK ... callbacks_va=0x37A887000`,
  `PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1`,
  `PATCH: IMPORT_PATCH=OK descriptors=69 ...`, `PATCH: ALL_OK`;
  `objdump -p explorer_wrp.exe` shows `DLL Name: wrp81.dll` with
  `InstallWrp81Hooks` as the first descriptor and all 69 originals intact.
- Task 3: real target produced the four-line `wrp81.log` and exit
  `0xC0000142` with `oep_reached=0`; no COM activation captured; identical
  failure with all local 8.1 DLLs removed. Exact commands and output are in
  `docs/real-target-report.md` sections 6-7. No 8.1 shell success is claimed.
