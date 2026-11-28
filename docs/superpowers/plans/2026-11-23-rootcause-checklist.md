# 2026-11-23 root-cause/sandbox checklist

Process: systematic-debugging + reverse-engineer + verification-before-completion. No behavioral fix is applied. No host `explorer.exe` launch was used.

- [x] 1. Append the Shell_TrayWnd WM_CREATE / COM / D3D11 findings to `docs/real-target-report.md` after §10q (now §10r).
- [x] 2. Append the matching ledger entries to `docs/superpowers/plans/ledger-wrp81.md` after entry 147 (now entries 148-154).
- [x] 3. Determine Windows Sandbox enablement exactly: `WindowsSandbox.exe` present (10.0.19041.4957), CBS feature packages `CurrentState=112`, `CmService`/`HvHost` running, hypervisor detected; elevated `Get-WindowsOptionalFeature`/DISM queries were unavailable, but a minimal `.wsb` run succeeded. No enablement/reboot needed.
- [x] 4. Create `sandbox/wrp81_sandbox.wsb` mapping the distilled `dist\` payload to `C:\wrp81_test` and `sandbox\output` to `C:\wrp81_out`.
- [x] 5. Create `sandbox/run_wrp81_sandbox.ps1` (owner-PID window enumeration, screenshot, `wrp81.log` copy, clean shutdown) and `make sandbox-payload`.
- [x] 6. Run `make dist` and `make sandbox-payload` without launching `explorer.exe` on the host: `MAKE_DIST_EXIT=0`, `MAKE_SANDBOX_PAYLOAD_EXIT=0`.
- [x] 7. Continue root-cause from existing logs/disassembly: D3D11CreateDevice ruled out (`hr=0x00000000`); exact failing check localised to `0x14003DB44`.
- [x] 8. Ran the Sandbox flow and captured `sandbox_summary.txt`, `desktop_capture.bmp`, and `wrp81.log`; reported exact commands and observed outputs. No 8.1 shell-success claim.
- [x] 9. Added a log-only `dcomp.dll!ordinal#1017` probe and rebuilt: `MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0`, probe strings present in `wrp81.dll`.
- [x] 10. Fresh static anchors: IAT `0x140188CA0 => dcomp.dll!ordinal#1017`; local dcomp 10.0.19041.7802 maps 1017 to `DCompositionAttachMouseDragToHwnd`, 1020 to `DCompositionCreateDevice`; wrong function returns `0x80070057` on QI failure for `IID_IDCompositionVisual`.
- [x] 11. Fresh runtime proof: `d3d11-create hr=0x00000000`, `dcomp-ordinal-1017 iid=C37EA93A-E7AA-450D-B16F9746CB0407F3 hr=0x80070057`, synchronous tray teardown, `Shell_TrayWnd=ABSENT` in clean Sandbox (PID 4796 / launch 20440).

## Root cause (proven)

Windows 8.1 `explorer.exe` `6.3.9600.17415` calls `dcomp.dll!ordinal#1017` with `DCompositionCreateDevice(IDXGIDevice*, IID_IDCompositionDevice, void**)` arguments at `0x14003DC2A`. The host's Windows 10 `dcomp.dll` `10.0.19041.7802` maps ordinal 1017 to `DCompositionAttachMouseDragToHwnd`, which fails the QueryInterface and returns `E_INVALIDARG (0x80070057)`. The failed HRESULT is tested at `0x14003DC34` and propagates to `WM_CREATE = -1`, so `CreateWindowExW` destroys the window and returns NULL. `err=183` is an artifact, not the cause.

## Remaining decision (not executed)

No behavioral fix has been applied. Fixing requires an explicit decision to redirect the ordinal-1017 import to the correct `DCompositionCreateDevice` target — a behavior change out of scope for this root-cause task. Do not apply it without user approval. **No Windows 8.1 shell success is claimed.**
