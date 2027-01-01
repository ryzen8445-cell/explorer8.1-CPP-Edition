# Clock Phase-3b instrumentation — design

Date: 2026-12-15
Status: awaiting approval
Scope: instrumentation only. No fixes, no behaviour fixes, no shell success claim.

## Intent

Close the two measurement gaps left by Phase 3 (`sandbox\clock_phase3_report.md`
§7 and §9):

1. The clock's own text-measure path formats the time/date at `0x1400327xx`
   (`0x1400326F4`, `0x1400327D8`, `0x140032A28`), but Phase 3 gated its three
   time hooks to `0x140069A00..0x140069C10`, so those calls were never logged and
   the formatted text is unproven.
2. The message that carries the single painted entry into the paint routine
   `0x140069234` is unobserved: the routine's only call site is `0x140069222`,
   reached through `cmp $0xf,%r8d` at `0x140069045`, and no IAT hook sees that
   direct call.

## Non-goals

- No code fix, no registry write, no `0x0469` emulation.
- No change to any argument, return value, or hook ordering.
- No claim that the Windows 8.1 shell works.

## Constraints

- `AGENTS.md`: build only with
  `C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe sandbox-payload`; C++20, x64;
  hooking only by export override plus IAT/vtable patching via `VirtualProtect`;
  no third-party hooking/COM framework; logs beside the DLL (`wrp81.log`).
- Probe run only in Windows Sandbox; never stage deletions, logs, or
  `sandbox\output*`.

## Approaches for gap 1 (time formatting)

- **A1 (chosen):** widen the gate to
  `rva ∈ [0x140032000, 0x140033000) ∪ [0x140069A00, 0x140069C10)` through one
  shared predicate, `Wrp81InClockTimeGate(rva)`. Every line keeps caller RVA,
  flags, format string, and resulting text, so unrelated callers can be filtered
  after the fact.
- A2: remove the gate and log every caller. Same evidence, more log volume, no
  filtering benefit.
- A3: gate on the clock window/object (read the class name per call). Extra
  user32 calls inside a formatting path; more risk for no extra evidence.

Cost of A1: log growth measured against run 1's 761,922 B.

## Approaches for gap 2 (paint-entry message)

- **B1 (chosen): subclass probe.** On the first clock-class sighting inside an
  existing paint hook, install
  `SetWindowLongPtrW(hwnd, GWLP_WNDPROC, &Wrp81ClockWndProcProbe)` once and store
  the original procedure pointer. The probe logs
  `clockwndprobe hwnd=… msg=0x%04X wp=… lp=… -> result` and returns the original's
  result through the stored pointer.
  Honest cost: this changes the window's procedure pointer — the only Phase-3b
  item that is not purely passive. It stays installed for the process lifetime
  (the DLL never unloads), and the probe is re-entrancy-guarded.
- B2: inline trampoline at `0x140068fe0`. Most invasive (executable-section
  patch, displaced-prologue relocation) and outside `AGENTS.md`'s allowed
  hooking methods. Rejected.
- B3: infer the message from existing logs. Impossible — no hook observes a
  direct wndproc call.
- B0: skip gap 2 and leave it documented as a blind spot.

If B1 is rejected, Phase-3b is A1 + B0.

## Design

- `src\dllmain.cpp`: add `Wrp81InClockTimeGate(ULONG_PTR rva)` and use it in
  `Hooked_GetLocalTime`, `Hooked_GetTimeFormatEx`, `Hooked_GetDateFormatEx`.
- `src\dllmain.cpp`: add `Wrp81ClockWndProcProbe`, the stored original `WNDPROC`,
  and a one-shot installer called from the existing clock-class code path after
  `Wrp81ClockClassMatches` succeeds. No new IAT hook, so the install line stays
  `paint-probe installed 28/30`.
- Log formats: `clockrefresh …` unchanged; new `clockwndprobe install …` and
  `clockwndprobe hwnd=… msg=…` lines.
- Verification: build (`EXITCODE=0`, `PATCH: ALL_OK`), fresh `RUN_AT`, archive to
  `sandbox\output_archive_clockphase3b_run1`, then check
  (a) `clockrefresh GetTimeFormatEx|GetDateFormatEx` with caller RVAs in
  `0x1400327xx..0x1400329xx` and non-empty `text=`;
  (b) `clockwndprobe` records bracketing the single `BeginPaint`, including the
  message count by `msg`;
  (c) regression: 1 `BeginPaint`, ≥7 `ValidateRect`, ≥9 `InvalidateRect`, clock
  rect still blank in `desktop_capture.bmp`.
- Write-up: extend `sandbox\clock_phase3_report.md` with a Phase-3b section, or a
  sibling `clock_phase3b_report.md` if it grows past a few pages.

## Risks

- B1 could disturb the clock (it is the wndproc identity). Mitigation: revert the
  subclass and keep A1 if the clock stops painting or explorer misbehaves.
- The widened gate may log a large volume of unrelated formatting. Mitigation:
  caller RVA is on every line; log size is compared to run 1.
