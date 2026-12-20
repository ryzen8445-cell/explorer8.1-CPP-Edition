# Explorer8.1 Controller Alpha 3 (Experimental Shell Alpha 2, Non-Final)

MinGW/C++20 per-session controller for the experimental Explorer8.1 shell payload.
This bundle is a **prerelease and not a final Windows 8.1 shell**. The wrapped
shell is still Alpha 2 (known incomplete taskbar/tray buttons and desktop icons)
and may crash as described below.

## Scope guarantee

- **Per-session only.** The controller never modifies `%WINDIR%`, `HKLM`, or
  `Winlogon\Shell`.
- It never runs `taskkill`. It stops only a shell PID whose image path was
  verified; unknown or foreign shell owners are not stopped.
- Keep `explorer81_controller.exe` and `manifest.txt` together and keep the
  controller window open while experimental Explorer is active.
- `Restore Native Explorer` is always one click away.

## Bundle contents

The release tree pins the same verified Alpha 2 payload bytes that `manifest.txt`
downloads from git tag `alpha-3` (`release/alpha-3/`), plus the Alpha 3 controller:

| Path | Bytes | SHA-256 |
| --- | ---: | --- |
| `explorer.exe` | 2503168 | `28423a41704a1e27a7bf12cbc8df14c250c4f306f8d0e869c0b1d2760999a030` |
| `explorer.exe.local` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `wrp81.dll` | 391565 | `31fe88474c2ba170df4ae441fb6146cd818e0ec090e14a111db1b948791bac9c` |
| `settingsyncpolicy.dll` | 38888 | `03c6d5d5161349edd07c033f96c34d8137eed28d468b1327da4f84781e176f1b` |
| `en-US/explorer.exe.mui` | 18944 | `c9134b7bd3fe2e207d941bee83981f6a7328cc66a8266fe80d017adbe1e898ae` |
| `en-US/shell32.dll.mui` | 417280 | `442f5b6ab511f1326f40825ace9c1ce535b487d36515e03630b1999e0baa1e33` |
| `explorer81_controller.exe` | 3471880 | `a8fcd75a7a9345f2074213aeecbb85ef01f78e366f712a0192a9601794d660f7` |
| `manifest.txt` | 1671 | `820dc0feffd4c5dd9b1d0be6239209e4dd3b03d8344c139e42dccfd068930c46` |

`SHA256SUMS.txt` lists the payload, controller and manifest hashes. The controller
downloads each payload item over HTTPS and checks exact byte size plus SHA-256
before atomically installing it into the private cache. Default paths:

- Cache: `%LOCALAPPDATA%\Explorer8.1\cache`
- Log: `%LOCALAPPDATA%\Explorer8.1\controller.log`

Override for isolated testing with `--manifest <file> --cache <dir> --log <file>`.

## Alpha 3 changes

- **Recovery-safe Restore Native Explorer.** When `GetShellWindow()` is NULL, the
  shell owner is dead, or a foreign process owns the shell, Restore logs the
  observed pre-owner state (`Restore pre-owner: ...`), does not stop anything
  unverified, and launches `C:\Windows\explorer.exe`. It logs
  `Restore post-owner: ...` after the ownership wait. The old
  `ABORT: current shell is unknown/unverified` path no longer blocks recovery.
- **Child-lifetime watcher.** The launched experimental PID is held under an
  `hProcess` watcher after SwitchShell completes and logs
  `SHELL_CHILD_EXIT pid=... exit_code=... elapsed_ms=... shell_owner=...`.
- **Delayed readiness check.** About 7 seconds after launch the monitor probes
  the Start button, tray clock, desktop icon view, taskbar and taskbar window
  count. It logs `SHELL_READY` or
  `SHELL_PARTIAL_INIT ... recovery=Restore Native Explorer` without blocking the
  UI or disabling Restore.
  `taskbar_windows` is diagnostic only: `taskbar_windows=0` still allows
  `SHELL_READY` because `MSTaskListWClass` answers `TB_BUTTONCOUNT` with the
  documented `0` measurement artifact. Do not treat `SHELL_READY` as proof that
  Alpha 2 taskbar buttons or desktop icons are functional.
- **Allocation-free crash logger.** A pre-opened log handle, pinned module,
  VEH + UEF handlers and fixed static buffer write `[CRASH] event=VEH|UEF ...`
  with `WriteFile` + `FlushFileBuffers`; no STL allocation occurs on the crash
  path.
- **Single Prepare completion line.** `Prepare complete: ...` is emitted once
  (from `CacheInstaller::prepare`); the duplicate UI-worker line was removed.

## Known Alpha 2 shell crash behavior

The experimental Alpha 2 shell is not stable. The documented crash is a host
`twinui.pcshell.dll` fail-fast (`0x80270233`,
`IMSC_E_SHELL_COMPONENT_STARTUP_FAILURE`); Windows Error Reporting records the
crash and Winlogon may restart native Explorer. The controller observes the
child exit as **`exit_code=1467` (`0x000005BB`)** — `ERROR_RESTART_APPLICATION`.
After the shell dies, `GetShellWindow()` can return NULL and the shell owner is
unknown/dead.

When that happens:

1. Click **Restore Native Explorer** once in the still-open controller.
2. Confirm the log contains `Restore pre-owner:` with the unknown/dead/foreign
   state, then `Restore: launched native Explorer PID ...`, and
   `Restore complete: native Windows Explorer PID ... owns the shell`.
3. Confirm the desktop/taskbar return to native Windows Explorer. Do not run
   `taskkill` or edit registry/Winlogon settings manually.

## Logs and matching Event Viewer entries

Collect the controller log from:

- `%LOCALAPPDATA%\Explorer8.1\controller.log` by default, or the `--log` path.
- Controller crash records appear in that same file as
  `[CRASH] event=VEH ...` / `[CRASH] event=UEF ...` with PID/TID, exception code,
  address and module offset.

Matching Windows Event Viewer entries are in **Event Viewer -> Windows Logs ->
Application**, around the crash timestamp:

- **Windows Error Reporting**, Event ID **1001** (`APPCRASH` / BEX64; faulting
  module `twinui.pcshell.dll`, exception code `0x80270233` or `0xc0000409`).
- **Application Error**, Event ID **1000** (faulting application `explorer.exe`
  and faulting module `twinui.pcshell.dll`).
- **Microsoft-Windows-Winlogon**, Event ID **1002** (`The shell stopped
  unexpectedly and explorer.exe was restarted.`).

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
      six manifest URLs resolve to matching size/SHA-256 from tag `alpha-3`.
- [ ] Start `explorer81_controller.exe`; confirm per-session scope text and that
      the crash logger initialized.
- [ ] Click **Prepare Files**; confirm `Prepare complete: OK - 6/6 items verified`
      appears exactly once in `controller.log`.
- [ ] Click **Use Experimental Explorer**, accept the Alpha 2 warning, and keep
      the controller open. About 7 seconds later confirm exactly one of
      `SHELL_READY` / `SHELL_PARTIAL_INIT` with readiness telemetry.
- [ ] If the Alpha 2 shell crashes (`exit_code=1467 (0x000005BB)`), confirm
      `SHELL_CHILD_EXIT ... shell_owner=unknown` (or dead) in `controller.log`
      and matching Application Event Log entries above.
- [ ] Click **Restore Native Explorer** after a NULL/dead/foreign owner state;
      confirm `Restore pre-owner`, `Restore post-owner`/launched native PID lines
      and that native `C:\Windows\explorer.exe` owns the shell.
- [ ] Confirm no `%WINDIR%`, `HKLM`, or `Winlogon\Shell` changes were made and no
      `taskkill` was used.
- [ ] Known open readiness flag: `taskbar_windows=0` currently remains
      compatible with `SHELL_READY` (diagnostic-only due to the documented
      `TB_BUTTONCOUNT` artifact); future shell work should replace that probe
      with a real taskbar-control/UIA count before using it as a gate.
