# 2026-11-23 dcomp ordinal fix checklist

User-requested 5-step plan. Uses REA (Ghidra) static analysis first, then a log-forwarding fix, then Sandbox verification only. No host `explorer.exe` launch.

- [x] 1. REA static: opened `explorer.exe` (6.3.9600.17415) in Ghidra. `inspect_pe_imports` found exactly one dcomp.dll import — ordinal 1017 at IAT `0x140188CA0` (0 delay dcomp imports). `inspect_native_exports` on local dcomp.dll `10.0.19041.7802`: 1017=`DCompositionAttachMouseDragToHwnd`, 1020=`DCompositionCreateDevice`. No secondary mismatch.
- [x] 2. REA callers: `xrefs` found one caller `0x14003dc2a`; `procedure_assembly`/`procedure_pseudo_code` of `FUN_14003db44` confirm 3-arg x64 fastcall (RCX=IDXGIDevice*, RDX=IID_IDCompositionDevice at `0x140077160`, R8=&out) with `test eax,eax; js 0x14003dcbc` failure check. Decompiler names the slot `DCompositionAttachMouseDragToHwnd`.
- [x] 3. Implemented fix in `src/dllmain.cpp`: `ResolveDCompositionCreateDevice()` resolves `GetProcAddress(hDcomp, "DCompositionCreateDevice")` by name; `Hooked_DCompositionOrdinal1017` forwards the 3-arg call and logs resolved target/IID/HRESULT/out. No additional dcomp ordinals existed to redirect. `make all patch dist sandbox-payload` → `MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0`, `wrp81.dll` size 245755 with new strings.
- [x] 4. Sandbox verification: `SANDBOX_LAUNCH_PID=2684`, `SANDBOX_COMPLETE=True`, PID 4844. `dcomp-ordinal-1017 -> DCompositionCreateDevice@00007ffae5b27d20 ... hr=0x00000000` (was `0x80070057`) — dcomp fix VERIFIED. But `lifecycle CREATE class=Shell_TrayWnd ... hwnd=0` and `CLASS Shell_TrayWnd=ABSENT` — tray creation still FAILS. New next check: `CoCreateInstance CLSID={61625667-...} (APVisual, twinui.dll) hr=0x80040111` at decompiler line 69 of `FUN_14003db44`.
- [x] 5. Documented REA Evidence IDs + static findings in `docs/real-target-report.md` §10u and ledger entries 155-157. No 8.1 shell-success claim.

## Result / remaining work

The §10t dcomp ordinal-drift root cause is fixed and verified (`hr=0x00000000`), but **the Windows 8.1 shell still does not work on this Windows 10 host**. A second, newly exposed compatibility break remains: `CoCreateInstance` of CLSID `{61625667-893E-4707-B925-A82B528C00B8}` (`APVisual`) with IID `{22B3E85F-7280-49EE-BE04-99394C5DF367}` returns `0x80040111` (`CLASS_E_CLASSNOTAVAILABLE`) from Windows 10 `twinui.dll`, propagating to `WM_CREATE = -1`. Do not claim shell success. Any further fix needs its own design decision. **No real Windows 8.1 x64 system was used.**

Constraints: Win32 SDK only, w64devkit g++ 16.2.0 / GNU Make 4.4.1, C++20, x64 Windows; no third-party hooking libs; no host explorer launch; no Windows 8.1 success claim without a real 8.1 run; exact command + exact observed output for every verification claim.
