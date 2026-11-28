# wrp81.dll — design (approved 2026-11-22)

## Intent
Create a clean, zero-dependency DLL wrapper starter that can be placed in the import chain of the extracted Windows 8.1 `explorer.exe` (6.3.9600.17415) running on Windows 10 x64. The starter must fail loudly and specifically: any COM activation that fails gets logged with its CLSID/IID so the next iteration knows exactly what to implement. This replaces the earlier stub loader work; nothing from that C-style code is carried over.

## Goals
- Build `wrp81.dll` with **only** w64devkit `g++` + GNU Make and standard Win32 SDK headers.
- Forward exports explicitly through `wrp81.def` using `Name = realdll.Name`.
- Provide raw COM wrapper objects with exact x64 vtable ABI (`IUnknown`, `STDMETHODCALLTYPE`).
- Patch IAT/vtable slots manually with `VirtualProtect`; no third-party hooking library.
- Log failing 8.1 COM activations (CLSID/IID/HRESULT) to `OutputDebugStringW` and `wrp81.log`.

## Non-goals
- No full 8.1 shell rendering, theme mapping, or taskbar work in this starter.
- No claim of "explorer works" until a real 8.1 `explorer.exe` run is verified.
- No rewriting or use of the old `WIN81SHELL` folder or its `loader.c`.

## Anti-goals
- No MinHook, no ATL/WRL, no `.sln`/`.vcxproj`, no MSVC `#pragma comment(linker, ...)`, no extra dependencies.

## Constraints
- Toolchain: `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` (GCC 16.2.0), `make.exe` (GNU Make 4.4.1).
- Headers: `windows.h`, `objbase.h`, `shlwapi.h` only (plus standard C++ headers).
- Exports: explicit `wrp81.def`; forwarders named, never blanket DLL replacement.
- ABI: COM wrapper classes inherit the SDK `IClassFactory`/`IUnknown` interfaces, all methods `STDMETHODCALLTYPE` with `override`, x64 only. `objbase.h` in C++ mode provides virtual SDK interfaces; `CINTERFACE` is never defined.

## Recon findings (evidence)
`objdump -p explorer.exe` on the extracted 8.1 binary shows these ordinal imports:

| DLL | Ordinal imports |
|---|---|
| SHELL32.dll | 66 (137, 893, 132, 91, 254, 54, 61, 64, 896, 60, 2, 244, 711, 4, 731, 644, 753, 733, 21, 25, 17, 16, 19, 67, 892, 206, 201, 904, 188, 899, 68, 200, 245, 89, 723, 190, 155, 18, 85, 100, 905, 526, 23, 134, 22, 764, 727, 850, 95, 152, 840, 680, 165, 885, 787, 193, 88, 895, 74, 792, 790, 906, 181, 894, 162, 645) |
| SHLWAPI.dll | 25 (548, 172, 193, 236, 278, 24, 225, 178, 484, 509, 635, 163, 571, 467, 433, 279, 413, 478, 204, 165, 197, 292, 479, 388, 164) |
| SHCORE.dll | 21 (130, 145, 126, 162, 213, 120, 183, 200, 186, 187, 190, 191, 122, 123, 121, 170, 193, 143, 142, 141, 184) |
| UxTheme.dll | 8 (122, 86, 106, 104, 121, 120, 118, 98) |
| dwmapi.dll | 7 (138, 141, 113, 127, 114, 124, 140) |
| OLEAUT32.dll | 6 (6, 2, 4, 277, 8, 150) |
| USER32.dll | 3 (2005, 2530, 2522) |
| TWINAPI.dll, profapi.dll, dcomp.dll | 9, 104, 1017 respectively |

Every one of these ordinals is exported by the corresponding **Windows 10** System32 DLL, and every one exported by the matching local 8.1 DLL present in the folder is also present (OLEAUT32.dll is not in the local folder, so it must come from the OS). dwmapi's export base is 100 and uxtheme's is 2 — ordinal 1 of dwmapi is invalid by construction, and no local DLL imports dwmapi#1 or uxtheme#6. Therefore the reported "ordinal not found" errors are caused by a replacement/stub in the load chain, not by the OS or ISO DLLs. Design consequence: forward by name, patch only specific ordinal IAT slots, and never shadow a whole system DLL with an incomplete stub.

## Approaches
1. **Name-only `.def` forwarding** — safest, least code, but cannot touch ordinal IAT slots or COM.
2. **Full IAT/vtable patching only** — maximum control, but reimplements the whole import surface and is fragile.
3. **Chosen hybrid** — name forwarding in `wrp81.def` plus a narrow IAT patcher for explicitly selected ordinal slots, and a `CoCreateInstance` interceptor for COM diagnostics. Smallest surface that can grow incrementally.

## Decisions
- Files: `AGENTS.md`, `Makefile`, `wrp81.def`, `src/dllmain.cpp`, `src/com_hooks.cpp`, `src/com_hooks.h`, `docs/explorer-imports.md`.
- Build: `g++ -std=c++20 -shared -O2 -Wall -Wextra -static-libgcc -static-libstdc++ -Wl,--subsystem,windows ... wrp81.def`.
- `Hooked_CoCreateInstance` forwards to the real `CoCreateInstance` via `ole32.dll`; on failure it writes `CLSID/IID/HRESULT` to `OutputDebugStringW` and `wrp81.log`, and returns the original HRESULT unchanged.
- No automatic hooking inside `DllMain`: installation remains the explicit
  `InstallWrp81Hooks()` export, and a stub that silently does nothing is not
  acceptable. Approved amendment (2026-11-22, user decision): native-import
  builds add a PE TLS callback that calls `InstallWrp81Hooks()` on
  `DLL_PROCESS_ATTACH`, so real-target loads get hooks before the loader reaches
  the entry point. See `docs/superpowers/specs/2026-11-22-native-import-hook-design.md`.
  The same TLS callback also calls `AddAtomW(L"FailObsoleteShellAPIs")` before
  installing hooks: Win10's `SHUNIMPL.DLL` returns `FALSE` from its DllMain
  when that shim-engine atom is absent, which otherwise kills the 8.1 explorer
  with `STATUS_DLL_INIT_FAILED` before OEP. Evidence: `docs/real-target-report.md`
  section 9.
- The `.def` forwards a minimal, real set (`CoCreateInstance` is NOT forwarded — hooking must override it).

## What is left to the builder
- Implement the files above, compile with `make`, and report the exact compiler/linker output.
- Verify exported symbols and forwarders with `objdump -p wrp81.dll`.
- Do not claim the shell works; state precisely what was verified.
