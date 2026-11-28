# Tray teardown root-cause checklist

Evidence boundary: static RVAs come from local `objdump`; runtime RVAs come from
the wrapped Windows 8.1 `explorer.exe` in `wrp81_sandbox`. REA tools and CLI are
not available in this session, and no install is authorized by project rules.
No production fix is allowed until the chain is verified.

Host under test: Windows 10 Pro `10.0.19045` (host `ntdll.dll` file version
`10.0.19041.7725`). A real Windows 8.1 x64 `explorer.exe` was **not** run, so no
Windows 8.1 shell success is claimed.

- [x] Reproduce deterministic failure: `Progman=FOUND`, `Shell_TrayWnd=ABSENT`.
- [x] Verify first `Shell_TrayWnd` and child `Start` creation succeed.
- [x] Capture teardown order and duplicate creation `err=183`.
- [x] Prove cleanup at `0x140059320` destroys `[obj+0x428]` (`Start`).
- [x] Resolve cleanup caller and message that triggers it. Cleanup stack is
      `0x5930D → 0x11DA → 0x5FAC5 → 0x3C503 → 0x3BC36`; trigger is `WM_DESTROY`
      (`0x0002`) on the tray, immediately preceded by `0x0090`
      (`WM_UAHDESTROYWINDOW`) handled by `DefWindowProcW`.
- [x] Resolve `edi==2` dispatch branch that reaches `0x140059305`. The branch at
      `explorer+0x12F8A` is taken from the subclass proc `explorer+0x12F20`
      (message `0x0002`) reached via `USER32!CallWindowProcW`
      (`explorer+0x11DA`), during the first `CreateWindowExW` at
      `explorer+0x5FAC5`.
- [x] Resolve why duplicate `CreateWindowExW` reports `183` with no live window.
      It is the same first create call returning after the in-call destruction;
      the object exists transiently but no live `Shell_TrayWnd` remains, hence
      `ERROR_ALREADY_EXISTS=183` with `FindWindowW("Shell_TrayWnd")==0`.
- [x] Identify who destroys the tray. `NtUserDestroyWindow` and usermode
      `DestroyWindow` hooks logged `Start`, `WorkerW`, `OleMainThreadWndClass`
      but never `Shell_TrayWnd`; the tray's `0x0090`/`WM_DESTROY` arrive inside
      `CreateWindowExW`. The destruction is performed by the Windows 10 host's
      `user32`/`win32k` internally, plausibly because a taskbar/shell window
      already exists on the host (`FindWindow("Shell_TrayWnd")=65850`,
      `GetShellWindow()=65936`). No wrapped-explorer usermode destroy exists.
- [x] Evaluate whether `0x0090` is causal. Suppressing `0x0090` on
      `Shell_TrayWnd` still produced `WM_DESTROY` and cleanup
      (`UAH_SUPPRESS_COUNT=1`, `WM_DESTROY_BRANCH_COUNT=1`,
      `CLEANUP_COUNT=1`); that behavior-changing experiment was reverted.
      `0x0090` is a symptom (pre-destroy notification), not the trigger.
- [x] Evaluate user32-internal patching. `USER32+0x94CB0` is
      `ntdll!RtlRetrieveNtUserPfn` at runtime (`ntdll.dll+0x8CD10`); patching it
      crashed the process (`0xC0000005`, `windows=0`) and was fully reverted.
      `NtUserMessageCall` is at `USER32+0x94108` and was not the message path
      (`NTMSG_COUNT=0`).
- [x] Decide: implement one minimal verified fix, or report unresolved.
      **Report unresolved / not fixable in usermode.** The destruction happens
      inside the host kernel/user32 and cannot be cancelled by the window
      procedure's return value; the only attempted user32-internal patch
      crashed. No safe minimal production fix exists on this host, so no
      production fix was applied.
- [x] Restore warning-free diagnostics if retained. The unsafe USER32 callback
      thunk was removed; all remaining diagnostics are log-only. Clean rebuild:
      `make all tests patch dist` → `MAKE_ALL_EXIT=0`, `ERRORS=0`, `WARNINGS=0`.
      Full suite green (`COM_IID_EXIT=0`, `COM_REAL_EXIT=0`, `DLLMAIN_EXIT=0`,
      `LOAD_EXIT=0`, `SETTINGSYNC_EXIT=0`, `PATCH_TEST_EXIT=0`,
      `DESKTOP_CHECK_EXIT=0`, `TASKBAR_EXIT=0`).
- [x] Append exact commands/outputs to `docs/real-target-report.md` (section
      10o) and ledger (`ledger-wrp81.md` entries 136-140).

## Retained web references

- `https://ulib.sourceforge.io/doxy/a00239.html` — undocumented window
  messages, including `WM_UAHDESTROYWINDOW 0x0090`.
- `https://github.com/adzm/win32-custom-menubar-aero-theme/blob/main/UAHMenuBar.h`
  — `WM_UAHDESTROYWINDOW 0x0090 // handled by DefWindowProc`.
- `https://learn.microsoft.com/en-us/windows/win32/winmsg/wm-destroy`
- `https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-destroywindow`
- `https://learn.microsoft.com/en-us/windows/win32/winmsg/wm-close`

## Final statement

The wrapped Win8.1 explorer loads, reaches OEP, creates `Progman`/`WorkerW`
window objects, and survives on an isolated desktop, but on Windows 10 Pro
`10.0.19045` the host `user32`/`win32k` destroys the `Shell_TrayWnd` during its
own `CreateWindowExW`. This is a host-version incompatibility, not a wrapper
bug, and there is no safe minimal usermode fix. **No Windows 8.1 shell success
is claimed.**
