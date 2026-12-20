# Explorer8.1 Controller (Alpha 3, Non-Final)

Minimal single-screen Win32 C++20 controller for preparing the pinned
Explorer8.1 experimental shell payload (Alpha 2 artifacts) and switching the
**current signed-in session** between the experimental private `explorer.exe`
and native Windows Explorer.

> **Experimental Alpha 2 shell, controller Alpha 3 (non-final).** The UI banner
> and switch confirmation state this explicitly. Known alpha-2 shell behavior
> leaves the taskbar/tray without normal buttons and the desktop without icons;
> it may also crash with exit code `1467` (`0x000005BB`) after a
> `twinui.pcshell.dll` fail-fast (`0x80270233`).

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

## Alpha 3 recovery and telemetry

- **Restore Native Explorer is a recovery path, not a switch validator.** If
  `GetShellWindow()` is NULL, the shell owner is dead, or a foreign process owns
  the shell, restore logs the observed pre-owner state, does not stop that
  unverified process, and launches `C:\Windows\explorer.exe`. It logs the
  post-owner PID/image on both confirmed and failed ownership waits.
- **Child-lifetime watcher.** A `WinProcessWatcher` opens an `hProcess` handle
  (`SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION`) for the launched
  experimental PID. A background `ShellMonitor` waits on that handle and logs
  `SHELL_CHILD_EXIT pid=... exit_code=... elapsed_ms=... shell_owner=...`
  instead of dropping the PID when SwitchShell returns.
- **Delayed readiness check.** Seven seconds after launch, the monitor probes
  the Start button, tray clock, desktop icon view and taskbar window count.
  Full readiness logs `SHELL_READY`; incomplete initialization logs
  `SHELL_PARTIAL_INIT ... recovery=Restore Native Explorer` and updates the
  status line without blocking the UI or disabling Restore.
  `taskbar_windows` is diagnostic telemetry only: `taskbar_windows=0` does not
  by itself downgrade `SHELL_READY`, because `MSTaskListWClass` answers
  `TB_BUTTONCOUNT` with `DefWindowProcW`'s `0` even when taskbar buttons exist
  (documented alpha-2 measurement artifact).
- **Controller crash logger.** `crash_logger.cpp` pre-opens the log handle at
  startup, pins the module with `GetModuleHandleExW`, installs a vectored
  exception handler and unhandled exception filter, and writes a fixed-buffer
  ASCII record with `WriteFile` + `FlushFileBuffers` from the crash path. No
  dynamic allocation or STL is used in the exception handlers.
- The single canonical prepare-completion log line is emitted by
  `CacheInstaller::prepare` (`Prepare complete: ...`); the duplicate
  `Prepare complete; ...` line was removed from `main.cpp`.

## Prepare files / cache verification

The manifest format is one artifact per line:

```text
<exact-byte-size> <sha256> <https-url> <relative-path>
```

`manifest.txt` pins the alpha-3 release tree's payload copies of these alpha-2
artifacts at git tag `alpha-3` (payload bytes unchanged from alpha-2):

| Path | Bytes | SHA-256 |
| --- | ---: | --- |
| `explorer.exe` | 2503168 | `28423a41704a1e27a7bf12cbc8df14c250c4f306f8d0e869c0b1d2760999a030` |
| `explorer.exe.local` | 0 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `wrp81.dll` | 391565 | `31fe88474c2ba170df4ae441fb6146cd818e0ec090e14a111db1b948791bac9c` |
| `settingsyncpolicy.dll` | 38888 | `03c6d5d5161349edd07c033f96c34d8137eed28d468b1327da4f84781e176f1b` |
| `en-US/explorer.exe.mui` | 18944 | `c9134b7bd3fe2e207d941bee83981f6a7328cc66a8266fe80d017adbe1e898ae` |
| `en-US/shell32.dll.mui` | 417280 | `442f5b6ab511f1326f40825ace9c1ce535b487d36515e03630b1999e0baa1e33` |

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

1. **Alpha 3 recovery, monitor and crash logger**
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
