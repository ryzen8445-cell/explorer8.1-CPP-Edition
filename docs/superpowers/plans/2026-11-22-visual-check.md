# Visual Check Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** add and run an evidence-only `visual_check` mode that enumerates and captures the isolated desktop created by `explorer_wrp.exe`.

**Architecture:** Extend the existing single-file diagnostic harness with a no-debug visual branch. The branch launches the wrapped explorer on the already-used isolated desktop, enumerates windows through the desktop handle, captures the desktop from a worker thread after switching that thread's input desktop, then prints fresh COM log lines and documentation-ready output.

**Tech Stack:** w64devkit g++ 16.2.0, C++20, Win32 SDK, GNU Make 4.4.1.

**Spec:** `docs/superpowers/specs/2026-11-22-visual-check-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1.
- Use C++20, target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` plus standard C++ headers already shipped with w64devkit.
- No third-party hooking library, ATL, WRL, MSVC, `.sln`, `.vcxproj`, or MSVC `#pragma comment(linker, ...)`.
- No raw Win8.1 system DLL may be copied into the sandbox execution directory.
- Sandbox `explorer.exe` byte at file offset `0x16E83C` must stay `0x01`.
- Every verification report must state the exact command and exact observed output.
- Logs go beside the DLL: `wrp81.log`.
- Never claim Windows 8.1 shell success; the host is Windows 10 Pro `10.0.19045`.

## Review Focus

- Wrong desktop capture: the worker thread must switch to `wrp81_isolated_desktop` before `GetDesktopWindow`/`BitBlt`; test asserts `VISUAL_CAPTURE_THREAD_SWITCH=1`.
- Missing live windows: enumeration must use `EnumDesktopWindows` on the isolated desktop handle; test asserts at least `TOP` lines are printed and the four requested class names are explicitly reported as found or absent.
- Stale COM evidence: the fresh log must be deleted before launch and filtered lines printed after the wait; test asserts `VISUAL_COM_ACTIVATIONS_BEGIN`.
- Screenshot not written: test asserts `desktop_capture.bmp` exists and `VISUAL_CAPTURE_BYTES` is nonzero.
- Process cleanup: harness must terminate a still-running explorer and restore the original input desktop; test asserts `VISUAL_TERMINATED=1` or explicit exit code and `VISUAL_CAPTURE_THREAD_RESTORE=1`.

---

### Task 1: `visual_check` harness mode and evidence run

**Files:**
- Modify: `C:\Users\Ryzen\AppData\Local\Temp\opencode\test_explorer_real.cpp`
- Create test: `C:\Users\Ryzen\AppData\Local\Temp\opencode\test_visual_check.ps1`
- Document: `docs/real-target-report.md`, `docs/superpowers/plans/ledger-wrp81.md`

**Interfaces:**
- Consumes: existing `kSandbox`, `kDesktop`, `PrintSandboxLog()`, no-debug launch path.
- Produces: `MODE=visual_check`, window enumeration lines, BMP file, COM activation lines, final status line.

- [x] **Step 1: Write the failing test**

Create `test_visual_check.ps1`. It must delete any old `desktop_capture.bmp`, run `test_explorer_real.exe visual_check`, save stdout/stderr, and fail unless the output contains `MODE=visual_check`, `VISUAL_DESKTOP_ENUM_BEGIN`, `VISUAL_DESKTOP_ENUM_END`, `VISUAL_CAPTURE_FILE=`, `VISUAL_CAPTURE_BYTES=` with a nonzero value, `VISUAL_COM_ACTIVATIONS_BEGIN`, and an explicit report of each of `Progman`, `Shell_TrayWnd`, `WorkerW`, `Start`, and `Button`. It must also require the BMP file to exist.

- [x] **Step 2: Run the test to verify it fails**

Run the PowerShell test and confirm it fails before harness changes because `visual_check` is not implemented and no BMP is created.

- [x] **Step 3: Implement the minimal harness change**

Add `visualCheck` mode parsing and a no-debug launch branch that waits 8000 ms without terminating before evidence collection. Add `EnumDesktopWindows` callback helpers that print `TOP` and `CHILD` lines with class name, title, visibility, and `GetWindowRect`. Add a 32-bit BMP writer fed by `GetDesktopWindow`/`GetDC`/`BitBlt`/`GetDIBits` from a worker thread that switches to the isolated desktop and restores the previous input desktop. Add a fresh-log COM activation printer filtered to `CoCreateInstance`. Terminate the still-running process after capture and print the final status line.

- [x] **Step 4: Run the test to verify it passes**

Run `test_visual_check.ps1`; expect exit 0 and all required markers.

- [x] **Step 5: Run full regression and exact evidence run**

Rebuild the harness with the locked g++, rerun `test_explorer_real.exe visual_check` directly, capture exact output, inspect the BMP file signature/size, and rerun the existing suite gates (`make all`, COM tests, DLL main tests, load test, settingsync, delay patch, desktop check).

- [x] **Step 6: Document exact evidence**

Append the exact command and exact observed output to `docs/real-target-report.md` as a new section and add ledger entries. State the exact window findings, screenshot path/size, COM activations, and explicitly disclaim Windows 8.1 shell success.

- [x] **Step 7: Commit**

No git repository exists; the ledger is the durable record. Do not invent a commit.
