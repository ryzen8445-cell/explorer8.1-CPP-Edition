# Native import + load-time hook — design (approved 2026-11-22)

## Intent
Get `wrp81.dll` loaded into the real 8.1 `explorer.exe` by the Windows loader
instead of by a remote thread, so both `wrp81: attached` and
`iat: hooks installed` appear in a real-target `wrp81.log`, and any COM
activation failure during loader initialization is captured with CLSID/IID.

## Why the obvious approaches don't fit
- Remote-thread injection at the initial loader breakpoint deadlocks on the
  loader lock (observed: `INJECT: wrp81.dll not found in debuggee module list`).
- Redirecting an existing SHCORE/UxTheme/dwmapi import descriptor to
  `wrp81.dll` reintroduces `0xC0000138`: explorer imports those DLLs by ordinal
  and `wrp81.def` exports no ordinals.
- An entry-point stub cannot install hooks: with System32 dwmapi/UxTheme the
  process dies at `ntdll+0xD08A0` (`0x80000003`) during loader init, before OEP
  (`oep_reached=0`).

## Approaches considered
1. Auto-install in `DllMain` — smallest change, but contradicts approved
   DESIGN line 52 ("no automatic hooking on DLL_PROCESS_ATTACH").
2. GCC constructor — source-level load-time init, but not a real TLS callback
   and depends on CRT behavior.
3. **Chosen: native import + real TLS callback** — append a new import
   descriptor so the loader maps wrp81.dll before other imports, and register a
   PE TLS callback that calls the existing explicit `InstallWrp81Hooks()`.
   Keeps the installer explicit; only its *invocation* is at load time.

## Decisions (all mine unless stated)
- Keep local 8.1 `dwmapi.dll`/`uxtheme.dll` out of the launch folder; use
  System32 versions. (User's step 1.)
- Add a **new** `IMAGE_IMPORT_DESCRIPTOR` for `wrp81.dll` importing
  `InstallWrp81Hooks` by name, placed **first** in the descriptor array, in a
  new appended section. (My call; redirecting breaks ordinals.)
- Register the TLS callback by editing `IMAGE_TLS_DIRECTORY64.AddressOfCallBacks`
  to point at an exported, null-terminated callback array in `wrp81.dll`.
  MinGW's linker emits the directory but does not consume `.tls`/`.CRT$XIL`
  pointer declarations; this was verified empirically, not assumed.
- Patch both PEs with one zero-dependency C++20 tool built by the same g++/Make
  toolchain. No third-party tools, no installs.
- The patcher appends after the existing certificate overlay so the original
  explorer.exe bytes are preserved.

## Files
- Modify `src/dllmain.cpp`: TLS callback + exported callback array.
- Modify `wrp81.def`: export `Wrp81TlsCallbacks` (local, not a forwarder).
- Add `tools/pe_patch.cpp`: patches `wrp81.dll` TLS directory and writes
  `explorer_wrp.exe` with the new import descriptor.
- Modify `Makefile`: build the tool, add `explorer_wrp.exe` target.
- Add `docs/real-target-import-report.md`: exact commands and observed output.

## What is left to the builder
- Build, patch, run under the isolated-desktop debugger, and report:
  `wrp81: attached`, `iat: hooks installed`, SHCORE#130 patch result, the module
  raising the loader failure, and any `CoCreateInstance` lines.
- Do not claim the 8.1 shell works.
