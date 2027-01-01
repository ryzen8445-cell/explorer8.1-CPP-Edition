# Explorer8.1 Controller Alpha 4 (Experimental Shell Alpha 4, Non-Final)

MinGW/C++20 per-session controller for the experimental Explorer8.1 shell payload.
This bundle is a **prerelease and not a final Windows 8.1 shell**. The wrapped
shell is experimental: taskbar/tray items or desktop icons may be incomplete, and
the shell may crash as described below.

## Scope guarantee

- **Per-session only.** The controller never modifies `%WINDIR%`, `HKLM`, or
  `Winlogon\Shell`.
- It never runs `taskkill`. It stops only a shell PID whose image path was
  verified; unknown or foreign shell owners are not stopped.
- Keep `explorer81_controller.exe` and `manifest.txt` together and keep the
  controller window open while experimental Explorer is active.
- `Restore Native Explorer` is always one click away.

## Bundle contents

The release tree pins the verified Alpha 4 payload bytes that `manifest.txt`
downloads from git tag `alpha-4` (`release/alpha-4/`), plus the Alpha 4 controller:

| Path | Bytes | SHA-256 |
| --- | ---: | --- |
| `explorer.exe` | 2503168 | `28423a41704a1e27a7bf12cbc8df14c250c4f306f8d0e869c0b1d2760999a030` |
| `explorer.exe.local` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `wrp81.dll` | 710733 | `fa838af54412341d3f6789e0125937ca8803a207ae12b67748906515e89e4993` |
| `settingsyncpolicy.dll` | 38888 | `03c6d5d5161349edd07c033f96c34d8137eed28d468b1327da4f84781e176f1b` |
| `en-US/explorer.exe.mui` | 18944 | `c9134b7bd3fe2e207d941bee83981f6a7328cc66a8266fe80d017adbe1e898ae` |
| `en-US/shell32.dll.mui` | 417280 | `442f5b6ab511f1326f40825ace9c1ce535b487d36515e03630b1999e0baa1e33` |
| `themes/win81/aerolite.msstyles` | 750736 | `38736a0949af1d5a41a93af14d6978653a107a9921a9eac2ace44fb205de1a83` |
| `themes/win81/en-US/aerolite.msstyles.mui` | 4096 | `5aba3408a43e08bc82adc4b2a2332c97440b3c91f2eef08d460ae0f493539a8b` |
| `start81/start_normal.bmp` | 8694 | `882a557940be78c721cfaa5cbd7f6b2b6eb8d6d08576dca7311bc8ea1373672b` |
| `start81/start_hover.bmp` | 8694 | `5c7c1cdc5edf42e64eedf90f55735bebca37da04b001eb75277a6422a167aa9b` |
| `start81/start_pressed.bmp` | 8694 | `5e8088a1f8d4edca4dca94e0cb961b4c52e7c06932b04bf7426b879d2ae4e0da` |
| `explorer81_controller.exe` | 3485980 | `e679453c70bbe86c4f422cb24bb532dd50eb535b272e694864dec5dfe6c8c2c4` |
| `manifest.txt` | 2785 | `d9329c03e77b8aa6156d9b62c2669c1a6ce22392f20f3c4af22db1d96c8e2c7d` |

`SHA256SUMS.txt` lists the payload, controller and manifest hashes. The controller
downloads each payload item over HTTPS and checks exact byte size plus SHA-256
before atomically installing it into the private cache. Default paths:

- Cache: `%LOCALAPPDATA%\Explorer8.1\cache`
- Log: `%LOCALAPPDATA%\Explorer8.1\controller.log`

Override for isolated testing with `--manifest <file> --cache <dir> --log <file>`.
The optional `--experimental-name <file>` selects a plain filename under the cache
directory instead of the default `explorer.exe`.

## Alpha 4 changes

- **Alpha 4 shell payload.** `wrp81.dll` adds the legacy Control Panel namespace
  rewrite shim, action markers (`toolbar_click`, `overflow_customize`,
  `aero_peek`), allocation-free VEH/UEF crash telemetry, clock-state probes, and
  detailed pinned-list adapter diagnostics (every `Modify` call, unimplemented
  slots 14-20, and failing `QueryInterface` calls).
- **Theme and Start-button assets.** The manifest installs the
  `themes/win81/aerolite.msstyles` pair and the `start81` normal, hover, and
  pressed bitmaps alongside the shell binaries and MUI resources.
- **Controller recovery and shell state.** The controller now tracks shell state
  after launch, logs `SHELL_CHILD_EXIT` and `SHELL_RECOVERY_*` events, and
  auto-launches verified native `C:\Windows\explorer.exe` when the experimental
  shell exits and no valid shell owner remains. Restore Native Explorer remains
  available at all times.
- **Delayed readiness check.** About 7 seconds after launch the monitor probes
  the Start button, tray clock, desktop icon view, taskbar and taskbar window
  count. It logs `SHELL_READY` or `SHELL_PARTIAL_INIT` without blocking the UI
  or disabling Restore. `taskbar_windows=0` is diagnostic only because
  `MSTaskListWClass` answers `TB_BUTTONCOUNT` with the documented `0`
  measurement artifact; do not treat `SHELL_READY` as proof that taskbar
  buttons or desktop icons are complete.
- **Allocation-free crash logger.** A pre-opened log handle, pinned module,
  VEH + UEF handlers and fixed static buffer write `[CRASH] event=VEH|UEF ...`
  with `WriteFile` + `FlushFileBuffers`; no STL allocation occurs on the crash
  path.

## Experimental shell behavior

This is a prerelease and is not a complete Windows 8.1 shell. Taskbar/tray
behavior, pin/unpin handling, and desktop icon population may remain incomplete.
The experimental shell may also exit unexpectedly; when that happens the
controller logs `SHELL_CHILD_EXIT`, attempts native Explorer recovery if the
shell owner is unknown, and leaves **Restore Native Explorer** available.

If the shell exits or the desktop becomes unusable:

1. Check `controller.log` for `SHELL_CHILD_EXIT` and `SHELL_RECOVERY_*` lines.
2. Click **Restore Native Explorer** if native Explorer is not already back.
3. Confirm the desktop/taskbar return to native Windows Explorer. Do not run
   `taskkill` or edit registry/Winlogon settings manually.

## Logs and Event Viewer entries

Collect the controller log from:

- `%LOCALAPPDATA%\Explorer8.1\controller.log` by default, or the `--log` path.
- Controller crash records appear in that same file as
  `[CRASH] event=VEH ...` / `[CRASH] event=UEF ...` with PID/TID, exception code,
  address and module offset.

If Windows Error Reporting records a shell crash, look in **Event Viewer ->
Windows Logs -> Application** around the crash timestamp for **Windows Error
Reporting** (Event ID 1001), **Application Error** (Event ID 1000), or
**Microsoft-Windows-Winlogon** (Event ID 1002).

WER report archives are under
`C:\ProgramData\Microsoft\Windows\WER\ReportArchive\` (or the user's
`%LOCALAPPDATA%\Microsoft\Windows\WER\ReportArchive\`). A quick Application log
capture:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=(Get-Date).AddMinutes(-30)} |
  Where-Object { $_.ProviderName -in @('Windows Error Reporting','Application Error','Microsoft-Windows-Winlogon') } |
  Select-Object TimeCreated, ProviderName, Id, Message
```

## Testing checklist

- [ ] Verify every file in this bundle against `SHA256SUMS.txt` and verify the
      eleven manifest URLs resolve to matching size/SHA-256 from tag `alpha-4`.
- [ ] Start `explorer81_controller.exe`; confirm the Alpha 4 per-session scope
      text and that the crash logger initialized.
- [ ] Click **Prepare Files**; confirm `Prepare complete: OK - 11/11 items verified`
      appears exactly once in `controller.log`.
- [ ] Click **Use Experimental Explorer**, accept the Alpha 4 warning, and keep
      the controller open. About 7 seconds later confirm one of
      `SHELL_READY` / `SHELL_PARTIAL_INIT` with readiness telemetry.
- [ ] If the experimental shell exits, confirm `SHELL_CHILD_EXIT`,
      `SHELL_RECOVERY_BEGIN`, and either `SHELL_RECOVERY_OK` or
      `SHELL_RECOVERY_FAILED` appear in `controller.log`.
- [ ] Click **Restore Native Explorer** after a NULL/dead/foreign owner state;
      confirm native `C:\Windows\explorer.exe` owns the shell.
- [ ] Confirm no `%WINDIR%`, `HKLM`, or `Winlogon\Shell` changes were made and no
      `taskkill` was used.
- [ ] Known diagnostic limitation: `taskbar_windows=0` remains compatible with
      `SHELL_READY` because of the documented `TB_BUTTONCOUNT` measurement
      artifact; do not use it as a completeness gate.
