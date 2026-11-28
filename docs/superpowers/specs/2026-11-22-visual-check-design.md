# Visual Check Design

> Status: approved by the user's standing instruction to continue without design pauses.

**Goal:** prove, from live Win32 evidence only, what `explorer_wrp.exe` created and rendered on the isolated desktop after `SHCreateDesktop` was reached.

**Constraints:**
- Toolchain: `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0), GNU Make 4.4.1, C++20, x64 Windows.
- Headers: standard Win32 SDK only (`windows.h`, `tlhelp32.h`, standard C++ headers already used by the harness).
- Zero external dependencies; no MinHook, detours, ATL, WRL, MSVC projects, or `.sln`/`.vcxproj`.
- No raw Win8.1 system DLL may be copied into the sandbox execution directory.
- Sandbox `explorer.exe` byte at file offset `0x16E83C` must remain `0x01`.
- Every report must include exact commands and exact observed outputs.
- Host is Windows 10 Pro `10.0.19045`; no Windows 8.1 shell success may be claimed.

**Approach:** add a `visual_check` mode to the existing `%TEMP%\opencode\test_explorer_real.cpp` harness. It reuses the existing isolated desktop and no-debug launch path, waits 8 seconds, enumerates every top-level window on that desktop with `EnumDesktopWindows`, enumerates child windows for Start/Button evidence, captures a 32-bit BMP from a thread that switches to the isolated desktop and calls `GetDesktopWindow`/`BitBlt`, prints COM activation lines from the fresh `wrp81.log`, then terminates the still-running process and restores the original input desktop.

**Alternatives rejected:**
- Capturing the default desktop would not prove what the isolated shell rendered.
- Taking a screenshot without `SwitchDesktop` would capture the wrong window station state.
- Inferring shell creation from `wrp81.log` alone would be an assumption, not evidence.

**Output contract:**
- `MODE=visual_check`
- `VISUAL_WAIT_RESULT`, `VISUAL_STILL_RUNNING`
- `VISUAL_DESKTOP_ENUM_BEGIN/END` with `TOP` and `CHILD` lines carrying class, title, visibility, and rect.
- `VISUAL_CAPTURE_THREAD_*`, `VISUAL_CAPTURE_FILE=...`, `VISUAL_CAPTURE_BYTES=...`
- `VISUAL_COM_ACTIVATIONS_BEGIN/END` with `CoCreateInstance` lines from the fresh log.
- `FINAL visual_check exit=... exited=... windows=...`
