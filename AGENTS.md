# AGENTS.md — wrp81 project rules

## Toolchain (locked)
- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0) and GNU Make 4.4.1 via a `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` (plus standard C++ headers already shipped with w64devkit).
- No Visual Studio, MSVC, `.sln`, `.vcxproj`, or MSVC `#pragma comment(linker, ...)`.

## Zero dependencies (locked)
- No MinHook, detours, or any third-party hooking library.
- No ATL, WRL, or other COM framework.
- All hooking is done with direct export overrides plus manual IAT/vtable patching via `VirtualProtect`.
- No new installs; use what is already on the desktop.

## DLL exports (locked)
- Every exported forwarder is declared in `wrp81.def` as `ExportName = realdll.ExportName`.
- Never shadow a whole system DLL with an incomplete stub. Forward by name; patch only specific IAT slots.
- `CoCreateInstance` is intercepted, not forwarded.

## COM ABI (locked)
- COM wrappers are C++ classes with `STDMETHODCALLTYPE` methods, vtables in exact SDK order.
- With C++20 and no `CINTERFACE`, w64devkit's `objbase.h` defines `IClassFactory : public IUnknown` with virtual `STDMETHODCALLTYPE` methods; derive directly from the SDK interface. Never define `CINTERFACE`.
- `override` on every COM method keeps vtable slots checked by the compiler; never invent slots or reorder methods.

## Scope and honesty (locked)
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- Do not claim the 8.1 shell works unless a real Windows 8.1 x64 `explorer.exe` was run and observed.
- Every verification report must state the exact command and the exact observed output.
- Logs go beside the DLL: `wrp81.log`.
