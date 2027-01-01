# Explorer8.1 Controller (Alpha 4, Non-Final)

Minimal single-screen Win32 C++20 controller for preparing the pinned
Explorer8.1 experimental shell payload (Alpha 4 artifacts) and switching the
**current signed-in session** between the experimental private `explorer.exe`
and native Windows Explorer.

> **Experimental Alpha 4 shell, controller Alpha 4 (non-final).** The UI banner
> and switch confirmation state this explicitly. Known experimental shell
> behavior can leave taskbar/tray items or desktop icons incomplete, and the
> shell may crash. The controller keeps one-click Restore Native Explorer
> available and can auto-launch native Explorer after an unrecovered child
> exit.

## Scope guarantees

- Per-session only. The controller never modifies `%WINDIR%`, `HKLM`, or
  `Winlogon\Shell`.
- Never runs `taskkill /IM explorer.exe`. It resolves the current shell with
  `GetShellWindow` -> `GetWindowThreadProcessId` -> `QueryFullProcessImageNameW`,
  requests graceful exit, waits up to `2500 ms`, and only then stops that
  verified PID after re-checking its image path.
- If the current shell image is not exactly the native path or the private
  cached experimental path, the switch aborts without stopping or launching
  anything.
- Launches the private cached `explorer.exe` and waits up to `10000 ms` for it
  to own the shell. On failure it stops only the launched PID if the PID is
  still alive with the expected image, then relaunches native Explorer.
- The controller window stays open while experimental Explorer is active, and
  **Restore Native Explorer** remains enabled.

## Alpha 4 shell and recovery telemetry

- **Alpha 4 shell payload.** `wrp81.dll` adds the legacy Control Panel
  namespace rewrite shim, the three action markers (`toolbar_click`,
  `overflow_customize`, `aero_peek`), allocation-free VEH/UEF crash telemetry,
  clock-state probes, and detailed pinned-list adapter diagnostics.
- **Additional payload assets.** The manifest installs the Windows 8.1
  `themes/win81/aerolite.msstyles` theme pair and the `start81` normal, hover,
  and pressed bitmaps alongside the patched shell binaries and MUI resources.
- **Restore Native Explorer is a recovery path, not a switch validator.** If
  `GetShellWindow()` is NULL, the shell owner is dead, or a foreign process owns
  the shell, restore logs the observed pre-owner state, does not stop that
  unverified process, and launches `C:\Windows\explorer.exe`. It logs the
  post-owner PID/image on both confirmed and failed ownership waits.
- **Child-lifetime watcher and automatic recovery.** A `WinProcessWatcher`
  opens an `hProcess` handle
  (`SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`) for the launched
  experimental PID. A background `ShellMonitor` waits on that handle and logs
  `SHELL_CHILD_EXIT pid=... exit_code=... elapsed_ms=... shell_owner=...`. If
  the child exits and no valid shell owner remains, it logs
  `SHELL_RECOVERY_BEGIN` and launches the verified native
  `C:\Windows\explorer.exe`.
- **Delayed readiness check.** Seven seconds after launch, the monitor probes
  the Start button, tray clock, desktop icon view and taskbar window count.
  Full readiness logs `SHELL_READY`; incomplete initialization logs
  `SHELL_PARTIAL_INIT ... recovery=Restore Native Explorer` and updates the
  status line without blocking the UI or disabling Restore.
  `taskbar_windows` is diagnostic telemetry only: `taskbar_windows=0` does not
  by itself downgrade `SHELL_READY`, because `MSTaskListWClass` answers
  `TB_BUTTONCOUNT` with `DefWindowProcW`'s `0` even when taskbar buttons exist.
- **Controller crash logger.** `crash_logger.cpp` pre-opens the log handle at
  startup, pins the module with `GetModuleHandleExW`, installs a vectored
  exception handler and unhandled exception filter, and writes a fixed-buffer
  ASCII record with `WriteFile` + `FlushFileBuffers` from the crash path. No
  dynamic allocation or STL is used in the exception handlers.
- **Optional experimental filename.** `--experimental-name <file>` selects a
  plain filename under the cache directory instead of the default
  `explorer.exe` for isolated payload testing.
- The single canonical prepare-completion log line is emitted by
  `CacheInstaller::prepare` (`Prepare complete: ...`); the duplicate
  `Prepare complete; ...` line was removed from `main.cpp`.

## Prepare files / cache verification

The manifest format is one artifact per line:

```text
<exact-byte-size> <sha256> <https-url> <relative-path>
```

`manifest.txt` pins the alpha-4 release tree's payload copies at git tag
`alpha-4`:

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

Prepare behavior:

- Disabled while another action is running.
- HTTPS only (`WinHTTP`, `WINHTTP_FLAG_SECURE`, normal certificate validation,
  redirects disabled).
- Downloads stream to a unique `*.wrp81-tmp-*.part` file beside the cache
  target and hash while writing.
- Rejects data that exceeds the pinned byte count and verifies exact byte size
  plus SHA-256 before the atomic `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING |
  MOVEFILE_WRITE_THROUGH)` into the private cache.
- Partial/failed/mismatched downloads are deleted; an existing cache target is
  not touched when a new download fails verification.
- **Use Experimental Explorer** stays disabled until cache verification passes
  and re-verifies the cache immediately before switching.

Default paths:

- Manifest: `manifest.txt` beside `explorer81_controller.exe`
- Cache: `%LocalAppData%\Explorer8.1\cache`
- Log: `%LocalAppData%\Explorer8.1\controller.log`

Override for testing with `--manifest <file> --cache <dir> --log <file>`.

## Build (locked toolchain: w64devkit g++ + GNU Make via CMake)

Zero third-party dependencies. Links only Windows SDK libraries:
`winhttp`, `advapi32`, `user32`, `shell32`, `comctl32`, `gdi32`.

From the repository root in PowerShell:

```powershell
$env:Path = 'C:\Users\Ryzen\Desktop\w64devkit\bin;' + $env:Path
cmake -S controller -B controller/build -G "MinGW Makefiles" `
  -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_CXX_COMPILER=g++ `
  -DCMAKE_MAKE_PROGRAM=mingw32-make
cmake --build controller/build -j 4
```

Outputs:

- `controller/build/explorer81_controller.exe`
- `controller/build/manifest.txt`
- `controller/build/explorer81_core_tests.exe`

MSVC is intentionally rejected by `CMakeLists.txt` per project rules.

## Run

Keep `explorer81_controller.exe` and `manifest.txt` in the same folder:

```powershell
.\controller\build\explorer81_controller.exe
```

Optional overrides:

```powershell
.\controller\build\explorer81_controller.exe `
  --manifest .\controller\manifest.txt `
  --cache "$env:TEMP\wrp81_controller_smoke\cache" `
  --log "$env:TEMP\wrp81_controller_smoke\controller.log"
```

## Automated tests

```powershell
$env:Path = 'C:\Users\Ryzen\Desktop\w64devkit\bin;' + $env:Path
ctest --test-dir controller/build --output-on-failure
# or directly:
.\controller\build\explorer81_core_tests.exe
```

The core test binary uses injected fake transport and fake shell-system seams;
it does not switch the live shell or require network access.

## Verification checklist

1. **Alpha 4 recovery, monitor and crash logger**
   - Automated: `Restore with NULL shell window launches native Explorer`,
     `Restore from foreign shell does not abort and launches native Explorer`,
     `Restore with dead shell owner launches native without aborting`,
     `ShellMonitor logs SHELL_PARTIAL_INIT readiness failure`,
     `ShellMonitor logs child exit after launch instead of forgetting PID`, and
     `VEH writes crash record with fixed buffer, module, offset and params`.
   - Quick duplicate-log checklist: search `controller/src` for
     `Prepare complete`; only `cache_installer.cpp` should match. The UI worker
     must set its status/result message without emitting a second completion
     log line.
   - Manual check on Windows 10: after switching, close/kill the experimental
     shell in a test session and confirm `SHELL_CHILD_EXIT` appears; confirm a
     delayed `SHELL_READY` or `SHELL_PARTIAL_INIT` line appears about 7 seconds
     after launch; click Restore after a NULL/dead shell state and confirm
     `Restore pre-owner` and `Restore post-owner`/launched native PID lines are
     logged without the old `ABORT: current shell is unknown/unverified`.

2. **Bad SHA-256 rollback**
   - Automated: `prepare rejects bad SHA-256 with explicit mismatch`,
     `bad SHA-256 leaves existing cache target untouched (atomic rollback)`,
     `bad SHA-256 deletes partial temp file`, and
     `cache verification remains failed after bad SHA-256`.
   - Manual check: prepare a test manifest whose served body has the wrong
     digest for a target that already exists in the test cache; expect error
     `SHA-256 mismatch`, old target bytes unchanged, no `*.part` file left, and
     Use Experimental still disabled.
3. **Aborted download cleanup**
   - Automated: `aborted download reports transport failure`,
     `aborted download never installs target`, and
     `aborted download deletes partial temp file`.
   - Manual check: interrupt a test download; expect failure logged, no target
     installed, and no `*.wrp81-tmp-*.part` file under the test cache.
4. **SwitchShell fallback to native Explorer**
   - Automated: `SwitchShell failure falls back to native Explorer`,
     `fallback path waits full 2500 ms before stopping verified current shell`,
     `fallback stops verified current PID then verified launched experiment PID`,
     `fallback relaunches native explorer.exe after experimental timeout`, and
     `fallback still restores native when launched PID no longer matches`.
   - Manual check on Windows 10: click **Use Experimental Explorer**, confirm
     the warning, and verify that success establishes the private shell and
     keeps the controller open; a forced ownership timeout/launch failure logs
     the failure and relaunches `C:\Windows\explorer.exe`. Never claim the real
     8.1 shell works unless a real 8.1 `explorer.exe` has been observed running
     as the shell.
