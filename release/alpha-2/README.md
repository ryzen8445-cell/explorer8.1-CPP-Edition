# alpha-2 runnable bundle

Prebuilt, self-contained run for **Windows Sandbox / disposable VM**. Nothing here needs a
compiler.

| File | SHA-256 (full values in `SHA256SUMS.txt`) | Role |
|---|---|---|
| `explorer.exe` | `28423a41…99a030` | Windows 8.1 x64 `explorer.exe` `6.3.9600.17415` after `pe_patch` (TLS callback + `wrp81.dll` import added, `FORCE_INTEGRITY` cleared) |
| `explorer.exe.local` | `e3b0c442…7852b855` | Empty marker that forces the loader to use the local `wrp81.dll` / `settingsyncpolicy.dll` |
| `wrp81.dll` | `31fe8847…1bac9c` | Compatibility shim: 25 forwarders, `CoCreateInstance` interception, COM proxies, IAT/vtable patches, taskband probes |
| `settingsyncpolicy.dll` | `03c6d5d5…176f1b` | Export-ordinal-3 delay-load shim for the 8.1 shell |
| `run_wrp81_sandbox.ps1` | `5bc215c8…96bd47a` | In-guest harness: stops the stock shell, launches the patched one, drives Notepad, collects the log |
| `en-US/*.mui` | see `SHA256SUMS.txt` | English resources for `explorer.exe` / `shell32.dll` |

## Run

1. Copy this folder to the host.
2. Create an empty folder for output.
3. Use a `.wsb` that maps this folder to `C:\wrp81_test` (writable), the output folder to
   `C:\wrp81_out` (writable), and runs:

   ```
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\wrp81_test\run_wrp81_sandbox.ps1
   ```

   A ready template is `sandbox\wrp81_sandbox.wsb` in the repository; edit its two
   `<HostFolder>` paths.
4. Read `C:\wrp81_out\sandbox_summary.txt` and `C:\wrp81_out\wrp81.log` on the host.

Optional: map `sandbox\taskprobe_script\` to `C:\wrp81_taskprobe` (read-only) to get the
`TASKPROBE` live-window poller. Without it the run still completes and records
`TASKPROBE_MISSING=1`.

## Expected result (alpha-2)

Healthy markers: `RUN_COMPLETE=1`, `WER_FILE_COUNT=0`, `TASKPROBE_WATCH_HUNG=0`,
`code: explorer+0x3AF88 tray sink bypass installed` present exactly once.

Known limitations, unchanged in alpha-2: **no taskbar buttons and no desktop icons**. The
taskbar frame, tray and desktop window do appear and stay responsive.
`buttons_best=0` is a `TB_BUTTONCOUNT` measurement artifact — `MSTaskListWClass` is a
custom-drawn control that answers `TB_BUTTONCOUNT` with `DefWindowProcW`'s `0`, and the two
real `ToolbarWindow32` children are only initialised, never filled. See
`docs/real-target-report.md` §16.

**This is not a working Windows 8.1 shell, and no success is claimed.** Run it only in
Windows Sandbox or a disposable VM.
