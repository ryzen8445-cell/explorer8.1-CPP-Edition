# 2026-11-23 APVisual CoCreateInstance failure investigation

Read-only REA/Ghidra analysis first; NO behavioral changes until a fix option is chosen.

- [x] 1. REA decompile `FUN_14003db44`: one CoCreateInstance at `0x14003dcf7` (IAT `0x1401871b0`); CLSID `{61625667-893E-4707-B925-A82B528C00B8}` at `0x140077170`; full IID `{22B3E85F-7280-49EE-BE04-99394C5DF367}` at `0x140073ec8`. Returned interface vtable slots: +0x18 `(this,0xd,QI-result,IDCompositionVisual*)`, +0x28 `(this,&struct)`, +0x10 Release via helper; +0x20 unused. Also found hidden `RoGetAgileReference` requirement via `FUN_140010adc` store helper.
- [x] 2. Host registry/binaries: CLSID registered to Win10 twinui.dll (stale 8.1 entry), requested IID absent from HKCR\Interface; byte patterns absent from all 3672 System32 DLLs and WinSxS twinui 10.0.19041.7802. No 8.1 twinui.dll in workspace; one exists only in AGENTS.md-forbidden `WIN81SHELL\orig_win81_dumps` and was NOT used.
- [x] 3. Fix options proposed in report §10v.4: (a) targeted singleton stub COM object with IAgileObject marker RECOMMENDED; (b) 8.1 twinui.dll redirect REJECTED (forbidden directory + compatibility risk). NO implementation performed.
- [x] 4. Documented in `docs/real-target-report.md` §10v and ledger entries 158-160.

Constraints: Win32 SDK only, w64devkit g++ 16.2.0 / GNU Make 4.4.1, C++20; no third-party hooking libs; no host explorer launch; no 8.1 success claim; exact command + exact observed output for every verification claim. Read-only analysis only in this pass.
