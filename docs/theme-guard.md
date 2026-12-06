# Windows 8.1 visual style: assets and anti-revert guard

Status: assets located and verified; guard implemented and tested; **not applied to
any live desktop** and **no sandbox run was started** for this milestone.

## 1. What was searched

| Location | Result |
| --- | --- |
| `src/`, `sandbox/`, `tools/`, `dist/` | 0 `.msstyles` files |
| `%TEMP%\opencode\wrp81-interactive` | 0 `.msstyles` files |
| `%TEMP%\opencode\` (scratch area) | 8 extracted/candidate `.msstyles` (see below) |
| `C:\Windows\Resources\Themes` | 4 `.msstyles`, all Windows 10 build 19041 |
| `D:\WINDOWS ISOS\Resources\Themes\aero` | **genuine 8.1 style** (extracted from the ISO) |
| `D:\WINDOWS ISOS\Win8.1_English_x64.iso` | 4,320,526,336 bytes, source image |

Nothing was downloaded.

### Genuine Windows 8.1 assets (local, verified)

```
D:\WINDOWS ISOS\Resources\Themes\aero\aero.msstyles
    bytes=1082512  PE build 6.3.9600.17284  SHA256=3596E63317A963ABD7B180487157D6B0AE01695E9C70026FCF70466BE9E96E63
D:\WINDOWS ISOS\Resources\Themes\aero\aerolite.msstyles
    bytes=750736   PE build 6.3.9600.17284  SHA256=38736A0949AF1D5A41A93AF14D6978653A107A9921A9EAC2ACE44FB205DE1A83
D:\WINDOWS ISOS\Resources\Themes\aero\en-US\aero.msstyles.mui            (4096 bytes)
D:\WINDOWS ISOS\Resources\Themes\aero\en-US\aerolite.msstyles.mui       (4096 bytes)
D:\WINDOWS ISOS\Resources\Themes\aero\Shell\NormalColor\shellstyle.dll  (353792 bytes)
D:\WINDOWS ISOS\Resources\Themes\aero\Shell\NormalColor\en-US\shellstyle.dll.mui (123392 bytes)
```

Version metadata caveat: `FileVersion` (the string) is merged with the
neighbouring `.mui` string table, so the same bytes can report `6.3.9600.17031`
next to the ISO `.mui` and `6.3.9600.17284` after being copied alone. Build
classification therefore uses `FileVersionRaw` / `VS_FIXEDFILEINFO`, and the
guard compares SHA-256 for identity, never the version string.

### Not Windows 8.1

```
C:\Windows\Resources\Themes\aero\aero.msstyles        10.0.19041.4529  1322640 bytes
C:\Windows\Resources\Themes\aero\aerolite.msstyles    10.0.19041.4529   862352 bytes
C:\Windows\Resources\Themes\Win8\Win8.msstyles        10.0.19041.1     1343120 bytes
C:\Windows\Resources\Themes\Win8\aerolite.msstyles    10.0.19041.1      862352 bytes
```

`C:\Windows\Resources\Themes\Win8\*` is a Windows 10 resource folder whose
`Win8.theme` only *claims* `DisplayName=Windows 8.1`; the binaries are 19041.
It is useful as a decoy for the guard's build check, not as an 8.1 style.

## 2. Why Windows reverts

Windows only keeps a style it considers valid. A custom style falls back to the
shipped one when any of these stop pointing at it:

1. `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\CurrentTheme` — the
   active `.theme` file;
2. `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\ThemeManager\DllName` — the
   active `.msstyles` module;
3. the per-user cache in `%LOCALAPPDATA%\Microsoft\Windows\Themes\CachedFiles`
   and the pending-edit queue under
   `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\PendingEdits`;
4. the `.theme` file itself, which Windows can rewrite back to a stock `Path=`.

Overwriting `aero.msstyles` in place does not help: the file is protected and a
mismatched binary breaks the theme service instead of keeping the style.

## 3. The mechanism

`src/theme_guard.h` is the pure policy (data in, decision out) and is covered by
`tools/test_theme_guard.cpp` (28 checks). It defines:

* classification: `6.3.9600` -> `GenuineWin81`, anything else -> `WrongBuild`,
  absent -> `Missing`;
* the side-by-side layout `<Windows>\Resources\Themes\Win81Wrp\aero81.msstyles`
  plus `Win81Wrp.theme`, deliberately *outside* `aero\` and `Win8\`;
* an invariant that the guard may never write a stock style path
  (`IsStockThemePath` / `CanWriteDestination`);
* the decision table:
  * no genuine asset -> `BlockedNoGenuineAsset` (change nothing, say so);
  * copy missing/hash mismatch -> `ReinstallThenReapply`;
  * theme file, `CurrentTheme`, `DllName` or the cache drifted -> `Reapply`;
  * everything consistent -> `None`.

`tools/theme/Apply-Win81Theme.ps1` implements it for the guest:

* `-Mode Check` only reads state and prints the planned action;
* `-Mode Apply` installs the style + MUI + shellstyle side by side, writes the
  `.theme` file, clears the stale cache, sets `CurrentTheme`/`DllName` and
  broadcasts `WM_THEMECHANGED`;
* `-Mode Watch` repeats the check on an interval and repairs any drift
  (re-apply, up to 3 verify attempts per cycle);
* `-TargetRoot <dir>` redirects the install away from `%WINDIR%` and skips the
  registry/broadcast steps, so install and revert handling can be tested
  without touching a live desktop.

`tools/theme/Stage-Win81Theme.ps1` copies the genuine assets into
`sandbox\payload\themes\win81` (renamed `aero81.msstyles`), records SHA-256 in
`asset_manifest.txt`, and refuses to copy anything that is not build 6.3.9600.

Wiring:

* `make theme-assets` stages the assets and the apply script into the payload;
* `sandbox\harness\run_wrp81_sandbox.ps1` runs the guard after the shell is
  launched, but only when `WRP81_THEME_GUARD=1` is set in the guest, and only
  if the script was staged (otherwise `THEME_GUARD_SCRIPT_MISSING=`).

## 4. Verification

```
make -B tests                      # includes tools/test_theme_guard.exe
tools/test_theme_guard.exe         # CHECKS=28 FAILURES=0
make theme-assets                  # STAGE_EXIT=0, 4 assets staged
powershell -File tools/theme/Test-ThemeGuard.ps1   # CHECKS=22 FAILURES=0
```

The script harness proves, against a temp root only: read-only `Check`,
first install, idempotent second apply, repair after a deleted style file,
repair after the `.theme` file is reset to the stock `aero.msstyles` path, a
quiet watch loop, and `BlockedNoGenuineAsset` (exit 3) when no genuine asset is
present.

## 5. Limitations

* Applied once in a disposable Windows Sandbox guest on 2026-12-03:
  `THEME_GUARD_CYCLE=1 ACTION=ReinstallThenReapply ASSET_BUILD=6.3.9600`,
  `THEME_GUARD_RESULT=Reapplied`, `THEME_GUARD_VERIFY attempt=1 ACTION=None`,
  `THEME_GUARD_EXIT=0`. The guard has still not been applied to the host, and
  applying it there would change the desktop appearance.
* A genuine 8.1 `en-US\aero.msstyles.mui` is staged; other locales would need
  their `.mui` from the same ISO.
* The style is applied per user session; a new user profile starts from the
  stock style until the guard runs there.
