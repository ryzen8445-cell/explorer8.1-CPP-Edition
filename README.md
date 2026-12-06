# explorer8.1-CPP-Edition

Just explorer8.1 but rewritten in C++.

## What this is

A zero-dependency C++ wrapper that puts the genuine Windows 8.1 `explorer.exe`
(6.3.9600, x64) into the desktop shell on a modern Windows 10 x64 host, without
MinHook / Detours / ATL / WRL / any third-party hooking library. All hooking is done
with direct export forwarders plus manual IAT/vtable patching via `VirtualProtect`.

- `explorer.exe` — extracted genuine Windows 8.1 x64 `explorer.exe`.
- `explorer_wrp.exe` — the same 8.1 binary with the patch stage applied
  (`tools/pe_patch.exe explorer.exe wrp81.dll explorer_wrp.exe`).
- `WIN81SHELL CPP EDITION/` — local sibling DLL folder holding the genuine 8.1
  dependency copies used by the extracted 8.1 binary (shell32, uxtheme, dwmapi,
  SHCore, ...) plus a small C++ loader for them.
- `wrp81.dll` / `wrp81.def` — the C++ wrapper library (forwarders + local hooks).
- `settingsyncpolicy.dll` / `settingsyncpolicy.def` — the settingsync-policy
  ordinal-only forwarder consumed by the 8.1 explorer.
- `src/` — implementation (dllmain, COM hooks, diagnostics).
- `tools/` — `pe_patch.exe` and all `test_*.exe` regression tests.
- `dist/` — build outputs (`explorer_wrp.exe`, `explorer.exe`, `wrp81.dll`,
  `settingsyncpolicy.dll`).

## Install

1. Build (toolchain: `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0),
   C++20, GNU Make 4.4.1; target x64 Windows):

   ```text
   make -B all
   make -B patch
   make -B dist
   make -B sandbox-payload
   ```

2. Install: replace the running shell binary with the patched build and drop the
   wrapper + policy next to it, e.g.

   ```text
   copy /Y explorer_wrp.exe C:\Windows\explorer.exe
   copy /Y wrp81.dll        C:\Windows\wrp81.dll
   copy /Y settingsyncpolicy.dll C:\Windows\settingsyncpolicy.dll
   ```

   The local 8.1 sibling DLLs from `WIN81SHELL CPP EDITION\` must be resolvable by
   the shell loader as well.

3. Visual style: stage the genuine Windows 8.1 theme from the local ISO and apply
   the anti-revert guard:

   ```text
   make theme-assets
   ```

   (`WIN81_THEME_SRC` defaults to `D:/WINDOWS ISOS/Resources/Themes/aero`; override
   with `make theme-assets WIN81_THEME_SRC=<path>`.)

4. Sandbox usage: `sandbox\run_sandbox_with_cdb.ps1` launches the patched shell
   inside a Windows Sandbox guest with the harness, theme guard, screenshots and
   CDB analysis.

## Dependencies

- Host OS: Windows 10 x64 (observed build 19045.x) — required for the Win8.1-style
  ABI surface the 8.1 explorer binary was built against.
- Windows 8.1 x64 `explorer.exe` (6.3.9600.x) and the local 8.1 dependency folder
  (`WIN81SHELL CPP EDITION\`).
- Toolchain: w64devkit `g++.exe` (GCC 16.2.0), GNU Make 4.4.1, C++20 — no package
  installs; nothing third-party is used.
- Theme assets: genuine 8.1 `aero.msstyles` / `aerolite.msstyles` / `shellstyle.dll`
  MUI files from the Windows 8.1 ISO (`D:\WINDOWS ISOS\...`), applied by
  `tools/theme/Apply-Win81Theme.ps1` (PowerShell 5.1).

## Build and test

```text
make -B tests
tools\test_*.exe     # regression tests, observed 25/25 PASS locally
tools\test_theme_guard.exe          # CHECKS=22 FAILURES=0
tools\test_theme_signature_bypass.exe
tools\test_theme_probe.exe
```

## Screenshots

Live sandbox run (Windows Sandbox guest, patched 8.1 shell + 8.1 theme):

![screenshot_shell_1](docs/screenshots/screenshot_shell_1.png)

![screenshot_shell_2](docs/screenshots/screenshot_shell_2.png)

![image](docs/screenshots/image.png)

## Honesty / status notes

- No claim of "the 8.1 shell works" is made unless a real Windows 8.1 x64
  `explorer.exe` run has been observed and captured.
- Logs go beside the DLL: `wrp81.log`.

## License / contact

See repository metadata for author and license.
