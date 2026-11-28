# Taskbar COM Proxy and Direct-Launch Runtime Design

> Status: approved by the user's standing instruction to continue without design pauses.

**Goal:** remove the observed `E_NOINTERFACE` (`0x80004002`) for
`CLSID={4AA0A5C4-1B9B-4F2E-99D7-99C6AEC83474}` /
`IID={B00F21CD-FE89-47C7-9EB0-29348EAF996D}` so the wrapped Win8.1 explorer can
create `Shell_TrayWnd` and make `Progman` visible on this Windows 10 host; then
make `explorer_wrp.exe` launchable from a clean `dist` directory without an
"Ordinal Not Found" dialog.

**Constraints:**
- w64devkit `g++` 16.2.0, GNU Make 4.4.1, C++20, x64 Windows.
- Standard Win32 SDK headers only; no ATL/WRL, MinHook, detours, MSVC projects, or installs.
- `CoCreateInstance` stays intercepted; forwarders stay name-based in `wrp81.def`.
- COM wrappers derive from SDK interfaces with `STDMETHODCALLTYPE`, SDK vtable order, and `override`.
- Every fresh `wrp81.dll` build is followed by `make patch` before sandbox copy.
- Sandbox `explorer.exe` byte at file offset `0x16E83C` must remain `0x01`.
- No raw Win8.1 system DLL may be copied into the execution directory.
- Exact commands and exact observed outputs go into `docs/real-target-report.md` and the ledger.
- Host is Windows 10 Pro `10.0.19045`; no Windows 8.1 shell success claim.

**Approach:**
1. Registry and `objdump` evidence first: identify the Win10 implementing DLL for the CLSID, locate the Win8.1 explorer call site, and determine whether the exact interface still exists under a new IID.
2. If a real Win10 interface exists, add a C++20 proxy in `src/com_hooks.cpp` that remaps the Win8.1 IID to the Win10 IID and preserves the exact vtable slots observed in explorer. If the interface was removed, use a minimal SDK-order vtable stub only for the slots explorer actually calls.
3. Add a RED/GREEN regression test before changing production code, then rebuild `wrp81.dll`, run `make patch`, copy artifacts, and rerun `test_explorer_real.exe visual_check`.
4. Investigate the direct-launch ordinal failure with `objdump -p` and file inventories; add a `dist` target that stages the minimal verified runtime set.

**Alternatives rejected:**
- Blindly returning `S_OK` with no object: would hide the failure and likely crash on the first vtable call.
- Copying Win8.1 system DLLs: explicitly forbidden and would not prove a Win10-hosted shim.
- Running only the existing sandbox harness: would not fix direct launch from a staged directory.

**Success evidence:**
- `visual_check` reports `Shell_TrayWnd=FOUND` and/or `Progman visible=1`.
- `NONBLACK` pixel count in `desktop_capture.bmp` increases from the baseline `0`.
- `wrp81.log` no longer shows `hr=0x80004002` for the target IID, or shows an explicit proxy outcome.
- `dist\explorer_wrp.exe` launches without the ordinal dialog.
