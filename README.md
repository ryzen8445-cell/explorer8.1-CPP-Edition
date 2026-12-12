# explorer8.1-CPP-Edition

Windows 8.1 x64 `explorer.exe` (`6.3.9600.17415`) running on Windows 10 x64, carried by a
zero-dependency C++20 compatibility shim built with `w64devkit`.

**Current state (alpha-2): experimental. Not a working Windows 8.1 shell.**
The 8.1 shell process starts, stays responsive, creates its taskbar/tray windows, and no
longer hangs or fast-fails. Taskbar buttons and desktop icons are still **not** populated.
Every claim in this file is backed by a recorded run in
[`docs/real-target-report.md`](docs/real-target-report.md); nothing here is aspirational.

---

## 1. What this is

The project runs the **real, unmodified-in-behaviour** Windows 8.1 `explorer.exe` on top of a
Windows 10 shell component set. It does that by adding one extra import to the 8.1 binary and
resolving the 8.1/10 mismatches from a small DLL of our own, instead of replacing system DLLs
with incomplete stubs:

```
explorer.exe (8.1, 6.3.9600.17415)
  └── .wrp81 section  ──imports──▶  wrp81.dll        (compat shim + COM hooks + probes)
  └── TLS callbacks   ──────────▶  Wrp81TlsCallbacks (install order, before OEP)
  └── delay-load      ──ordinal──▶  settingsyncpolicy.dll (ordinal-3 shim)
```

The repository is deliberately **zero-dependency**: no MinHook/detours, no ATL/WRL, no
MSVC project files. All hooking is direct export forwarding plus manual IAT/vtable patching
through `VirtualProtect`.

## 2. How it works

### 2.1 `tools/pe_patch.exe` — PE surgery on the 8.1 binary

`pe_patch.exe wrp81.dll explorer.exe explorer_wrp.exe` performs three verified edits and
prints one line per edit (the run recorded for alpha-2):

| Step | Observed output | What it does |
|---|---|---|
| TLS | `PATCH: TLS_PATCH=OK tls_rva=0x35040 callbacks_rva=0x47000 callbacks_va=0x37A8B7000` | Points the existing TLS callback array at `wrp81.dll!Wrp81TlsCallbacks`, so hooks are installed by the loader **before** the shell entry point runs. |
| Integrity | `PATCH: FORCE_INTEGRITY old=0xC1C0 new=0xC140 cleared=1` | Clears `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`; the original signature cannot survive any edit. |
| Imports | `PATCH: IMPORT_PATCH=OK descriptors=69 new_section_rva=0x261000 file_offset=0x262C00 raw_size=0x600` | Appends one import descriptor for `wrp81.dll!InstallWrp81Hooks` in a new `.wrp81` section. |

The patcher refuses to write unless the original bytes it expects are still there, and it
never rewrites an existing descriptor. It has no third-party dependencies and is built from
`tools/pe_patch.cpp` with the same toolchain.

### 2.2 `wrp81.dll` — compatibility shim, COM hooks, and probes

* **25 named forwarders** in `wrp81.def` (`ExportName = realdll.ExportName`). A missing
  export in a system DLL is never masked by shadowing the whole DLL.
* **`CoCreateInstance` is intercepted, not forwarded.** The interceptor logs
  `CLSID/IID/HRESULT` for every 8.1 activation that Windows 10 cannot satisfy and returns the
  original HRESULT unchanged. It is the main source of the `wrp81.log` evidence.
* **Hand-written COM wrappers** (C++ classes deriving from the SDK interfaces, exact x64
  vtable order, `STDMETHODCALLTYPE` + `override` on every method) implement the 8.1-only
  activation paths that 10 no longer provides: Start-menu cache proxy, taskbar proxy,
  explorer-launcher proxy, and the IID-remap proxy.
* **Ordinal IAT patches** for the specific 8.1 ordinals whose Windows 10 meaning changed
  (`SHELL32#2564` / `#2567` paired decision helpers, `USER32#2564` log shim).
* **Code patches** on 8.1 code paths that are wrong on 10, each signature-checked before the
  write and logged as `installed` or `signature MISMATCH`:
  * `explorer+0x3AF88` (`48 8B 3E` → `48 31 FF`) — tray immersive-sink bypass. This is the
    `0x000000FF` freeze fix: the shell no longer blocks ~120 s inside
    `WaitForMultipleObjects` on the shell UI thread.
  * `explorer+0x35457` and `explorer+0x320A0` — gate-byte checks NOP'd.
  * `explorer+0xB094`, `explorer+0x32060`, `explorer+0x3547C` — entry probes (observe only).
* **alpha-2 call-site probes** (`bandprobe`): the 5-byte `call rel32` at `explorer+0xB1F4`,
  `+0xB2AE`, `+0xB2C1`, `+0x3619C`, `+0x361AF` is redirected to a near stub that logs the
  arguments and the returned value, then calls the original function exactly once and
  returns its result unchanged. Behaviour-preserving; no register or flag state is altered.
* **TLS install order**: `AddAtomW(L"FailObsoleteShellAPIs")` first (without it Win10's
  `SHUNIMPL.DLL` fails `DllMain` and kills the process with `STATUS_DLL_INIT_FAILED`), then
  `InstallWrp81Hooks()`.

### 2.3 `settingsyncpolicy.dll` — delay-load ordinal shim

The 8.1 shell delay-loads `SETTINGSYNCPOLICY.dll` **ordinal 3**. That DLL does not exist on
Windows 10, so `LdrResolveDelayLoadedAPI` raises non-continuable `0x505` and the target exits
`0x00000505`. The shim exports ordinal 3 (`NONAME`) only, matching the
`IMAGE_ORDINAL_FLAG64 | 3` INT entry. It is a diagnostic compatibility step, not a claim that
the shell works.

### 2.4 Taskband probes (`wrp81.log`)

`tbentry kind=1|2|3` lines report the shell's own taskband state (`this`, `a2`, `enable171`),
and `bandprobe stage=sched|regtask|resolve` lines report the task-registration path. The
`TASKPROBE` executable (`sandbox\taskprobe_script\probe_taskband.exe`) additionally polls the
live windows. See section 5 for what alpha-2 measured.

## 3. Repository layout

```
Makefile                     w64devkit build (all / dist / sandbox-payload / tests / clean)
wrp81.def                    forwarders + exported hook/probe entry points
src/dllmain.cpp              hook installation, code patches, probes, logging
src/com_hooks.cpp/.h         COM interceptor + wrappers
src/settingsyncpolicy.cpp    ordinal-3 delay-load shim
src/desktop_probe.h          read-only desktop-state probe formatting (shared with tests)
src/desktop_context_probe.h  read-only desktop-context probe formatting
src/apvisual_stub.h          APVisual vtable ABI stub
src/diagnostic_classes.h     diagnostic class/atom helpers
tools/pe_patch.cpp           TLS / import / integrity patcher
tools/test_*.cpp             self-tests (no Windows 8.1 binaries required)
sandbox/                     Windows Sandbox harness (script, .wsb template, probe)
release/alpha-2/             runnable alpha-2 bundle (binaries + checksums + run guide)
docs/real-target-report.md   every recorded run: exact commands and observed output
docs/superpowers/plans/ledger-wrp81.md   chronological engineering ledger
```

## 4. Build and run

### 4.1 Build from source

Requirements: Windows x64, a `w64devkit` install (GCC 16.2.0 + GNU Make 4.4.1; `AGENTS.md`
pins the reference toolchain to `C:\Users\Ryzen\Desktop\w64devkit` — substitute your own path
on other machines), and a Windows 8.1 x64 `explorer.exe` (`6.3.9600.17415`) placed in the
repository root.

```cmd
cd /d "C:\path\to\explorer8.1-CPP-Edition"
C:\path\to\w64devkit\bin\make.exe SHELL=cmd.exe all
C:\path\to\w64devkit\bin\make.exe SHELL=cmd.exe dist sandbox-payload
```

`make all` builds `wrp81.dll` and `settingsyncpolicy.dll`; `dist` builds
`explorer_wrp.exe` with `pe_patch` and copies a bundle into `dist\`.
`make SHELL=cmd.exe tests` builds the self-tests.

The only warnings emitted by a clean build are two pre-existing
`-Wmisleading-indentation` notes in the TaskBand2 shim
(`src/dllmain.cpp:5303`, `src/dllmain.cpp:5308`); there are no errors.

### 4.2 Run it (Windows Sandbox or an isolated VM)

Do **not** run this on your daily-driver desktop. Use Windows Sandbox, Hyper-V, or a virtual
machine you can throw away, with a snapshot taken first.

1. Copy the runnable bundle (`release\alpha-2\`) to any folder on the host.
2. Generate the sandbox config from that folder. All paths are resolved from the script's own
   location, so this works wherever you extracted the bundle:

```powershell
cd <bundle>
powershell -NoProfile -ExecutionPolicy Bypass -File .\run_wrp81_sandbox.ps1 -GenerateWsb
```

   This writes `wrp81_sandbox.generated.wsb` beside the script, mapping the bundle to
   `C:\wrp81_test` (read-write) and `<bundle>\out` to `C:\wrp81_out` (read-write). Windows
   Sandbox does not accept relative `<HostFolder>` paths (environment variables only work from
   Windows 11 23H2), so the `.wsb` must be generated on the machine that will run it.

3. Double-click the generated `.wsb` (or add `-Launch` to step 2). The script stops the stock
   shell, launches the patched 8.1 `explorer.exe`, starts Notepad as a test window, polls the
   task list, and writes `sandbox_summary.txt` plus `wrp81.log` into `<bundle>\out\`.
4. Read `out\sandbox_summary.txt`; `RUN_COMPLETE=1`, `WER_FILE_COUNT=0`,
   `TASKPROBE_WATCH_HUNG=0` are the healthy markers.

Optional: add `-TaskProbeDir C:\path\to\sandbox\taskprobe_script` to map the `TASKPROBE`
poller read-only to `C:\wrp81_taskprobe`; without it the run still completes and records
`TASKPROBE_MISSING=1`. Other parameters: `-TestDir`, `-OutDir`, `-WsbPath`, `-ShowPaths`
(prints the resolved paths and exits without writing anything).

From a source tree, build the payload first (`make sandbox-payload`), then run the same script
from `sandbox\`, overriding the output folder to keep the historical location:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\sandbox\run_wrp81_sandbox.ps1 -GenerateWsb -OutDir .\sandbox\output
```

### 4.3 What you should expect to see

A taskbar frame, a tray, and a working desktop window (responsive to input, no busy cursor),
with a live `wrp81.log`. **No taskbar buttons and no desktop icons** — see below.

## 5. alpha-2 verification findings

Recorded in `docs/real-target-report.md` §16 and ledger entry 276. Guest image
`10.0.19041.0`, host `19045`; host symbolization is inference only.

**Artifacts (identical in root / `dist` / `sandbox\payload`)**

```
wrp81.dll           31FE88474C2BA170DF4AE441FB6146CD818E0EC090E14A111DB1B948791BAC9C
explorer_wrp.exe    28423A41704A1E27A7BF12CBC8DF14C250C4F306F8D0E869C0B1D2760999A030
settingsyncpolicy.dll 03C6D5D5161349EDD07C033F96C34D8137EED28D468B1327DA4F84781E176F1B
input explorer.exe  72BAC2F0DD3A84E4AA587D6F2DBFCAE485E3CB0E26DDA75BDA206626B2361450
```

**Stability is intact.** In the alpha-2 pass: `code: explorer+0x3AF88 tray sink bypass
installed` 1×, `TASKPROBE WATCH` 20/20 `responsive=1 hung=0`, `hung=1` 0,
`watchdog-stack` 0, `0xc0000409` 0, `AppHang` 0, `WER_FILE_COUNT=0`.

**The task-registration path completes.** All five call-site probes installed, and the
scheduler/registration/AppUserModelID stages all return success:

```
bandprobe stage=sched   self=0000000002810580 hr=0x00000000 iface=00000000056471a0 vtbl=00007ff827adbdd8 slot3=windows.storage.dll+0xE3EB0
bandprobe stage=regtask self=0000000002810580 hwnd=0000000000020130 hr=0x00000000
bandprobe stage=resolve self=0000000002810580 hwnd=0000000000020130 result=0x0
bandprobe stage=regtask self=0000000002810580 hwnd=00000000000700c8 hr=0x00000000
bandprobe stage=resolve self=0000000002810580 hwnd=00000000000700c8 result=0x0
```

* `explorer+0x91F0` creates/queries the interface at `taskband+0xE8`. That object is the
  **"Background Task Scheduler"** (`CLSID {603D3800-BD81-11D0-A3A5-00C04FD706EC}`,
  `windows.storage.dll`), and `explorer+0xB22E` calls its vtable slot 3
  (`slot3=windows.storage.dll+0xE3EB0`). It is **not** a toolbar insert.
* `explorer+0xB094` returns `hr=0x00000000` for every call, so the callers at `0xB2B3` and
  `0x361A1` do **not** take the skip branch.
* `explorer+0xCBF0` (the `SHGetPropertyStoreForWindow` / AppUserModelID stage) therefore runs
  every time and returns success.

**`buttons_best=0` is a measurement artifact, not a button count.**

* `MSTaskListWClass` is a custom-drawn explorer control (wndproc `explorer+0x21160`), not a
  `ToolbarWindow32`. `TB_BUTTONCOUNT` (`0x0418`) falls through to `DefWindowProcW` and is
  answered with `0`, so this window can never report a non-zero count.
* The two real `ToolbarWindow32` children of `Shell_TrayWnd` are only initialised in the
  whole run (`TB_BUTTONSTRUCTSIZE` `0x041E`); no `TB_ADDBUTTONS` (`0x0414`) or
  `TB_INSERTBUTTON` (`0x0415`) is ever sent, so `0` is their true count.
* Consequence: the alpha-2 metric cannot observe 8.1 task items either way. A correct metric
  has to come from UI Automation / `IAccessible` on `MSTaskListWClass` or from a screenshot.

**Correction to earlier reporting.** §11 and ledger entry 271 described `explorer+0xB094` as
an "add-task/button-insert". The alpha-2 probes show it registers a task object with the
Background Task Scheduler. The `enable171` gate at `0xB0C9` is real, but it is not the last
stage of the button path.

## 6. Known limitations

* Taskbar buttons, desktop icons, and the Start menu are not populated on Windows 10.
* The immersive-shell activation `CLSID {C2F03A33-...}` / `IID {6D5140C1-...}` still fails
  with `hr=0x80040154` (class not registered) in every run.
* `tools\test_apvisual_stub.exe` builds but one check fails
  (`vtable +0x38 writes third argument and returns S_OK`) — pre-existing and unrelated.
* No Windows 8.1 shell success is claimed anywhere, and none was observed.

## 7. Documentation

| File | Contents |
|---|---|
| `docs/real-target-report.md` | Sections 1-16: every measurement, exact commands, exact output |
| `docs/superpowers/plans/ledger-wrp81.md` | Entries 1-276: chronological decisions and evidence |
| `docs/DESIGN-wrp81.md` | Architecture and constraints of the shim |
| `docs/explorer-imports.md` | Import-table recon that justifies forward-by-name |
| `docs/superpowers/plans/*` | Per-feature plans and checklists |
| `release/alpha-2/README.md` | How to use the prebuilt bundle |

## 8. Rules of the project

* Build only with `w64devkit` (`g++.exe` + GNU Make, C++20, x64). No MSVC, no `.sln`.
* No third-party hooking or COM framework. Manual IAT/vtable patching only.
* Never shadow a whole system DLL with an incomplete stub; forward by name.
* Never claim the 8.1 shell works unless a real 8.1 `explorer.exe` run was observed.
* Report the exact command and the exact observed output for every verification.
