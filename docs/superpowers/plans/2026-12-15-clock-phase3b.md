# Clock Phase-3b instrumentation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the clock's own time/date formatting and the message that enters its paint routine observable, without changing any behaviour.

**Architecture:** Two log-only additions to `src\dllmain.cpp`: (A1) one shared predicate widens the caller-RVA gate of the three time hooks from the refresh helper `0x140069A00..0x140069C10` to also cover the measure path `0x140032000..0x140033000`; (B1) a one-shot wndproc subclass probe on the clock window, installed from the existing clock-class code path, which logs each delivered message and forwards to the stored original procedure.

**Tech Stack:** C++20, x64 Windows, w64devkit GCC 16.2.0 + GNU Make, Win32 SDK headers only, IAT patch via `VirtualProtect`, `wrp81.def` forwarders.

**Spec:** `docs\superpowers\specs\2026-12-15-clock-phase3b-design.md`

## Global Constraints

- Build only with `C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe sandbox-payload`, run from the repo root. C++20, x64.
- Headers limited to `windows.h`, `objbase.h`, `shlwapi.h` plus already-shipped C++ headers. No MSVC, no `#pragma comment(linker, ...)`.
- Log-and-forward only: never change an argument, a return value, or hook order. The subclass probe forwards to the original procedure.
- No third-party hooking (no MinHook/detours) and no COM framework beyond the SDK interfaces.
- Logs go to `wrp81.log` beside the DLL, through `Wrp81LogMessage`.
- No commits in this plan: the tree carries the unrelated `D "WIN81SHELL CPP EDITION/..."` deletions, and `git add -A` / `git add .` / `git clean` / `git reset --hard` are forbidden. Never stage `*.log`, `sandbox/output_archive*`, `_dis*.txt`.
- Every verification states the exact command and the exact observed output. Anything not observed is an **unverified blind spot**.
- Never claim the Windows 8.1 shell works.

## Review Focus

- **The probe changes window identity.** If the clock stops painting or explorer misbehaves in the Phase-3b run, the run's evidence is void and the subclass must be reverted (keep A1). Task 3 checks `TARGET_STOPPED=1`, exactly one `BeginPaint`, and the surviving `ValidateRect`/`InvalidateRect` counts.
- **Log flooding from the widened gate.** The measure path can format on every refresh; the log could grow far past run 1's 761,922 B. Task 3 records `LOG_COPY_BYTES` and the per-caller counts so noise stays attributable.
- **Re-entrancy in the probe.** `Wrp81LogMessage` must not pump messages or call the wndproc. Task 2 keeps the probe to logging plus one forwarding call, and Task 3 checks for repeated identical records (a signature of recursion).
- **Message attribution.** The probe only proves what the window procedure received; it cannot prove which caller inside explorer sent it. Task 4 records that limit instead of over-claiming.
- **Installer failures are silent.** `SetWindowLongPtrW` returning 0 installs nothing; Task 2 logs that case explicitly and Task 3 requires exactly one successful `clockwndprobe install` line.

---

### Task 1: Widen the time-format gate (A1)

**Files:**
- Modify: `src\dllmain.cpp:6117-6233` (the three time hooks)
- Modify: `src\dllmain.cpp` near line 6110 (add the predicate)

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `static bool Wrp81InClockTimeGate(ULONG_PTR rva) noexcept;` — true for `[0x140032000,0x140033000) ∪ [0x140069A00,0x140069C10)`.

- [ ] **Step 1: Record the failing state**

Run:
```
Select-String -LiteralPath .\sandbox\output_archive_clockphase3_run1\wrp81.log -Pattern 'clockrefresh (GetTimeFormatEx|GetDateFormatEx) caller=explorer\.exe\+0x32'
```
Expected: no output (0 matches). That is the RED state: the clock's measure-path formatting is invisible through the current gate.

- [ ] **Step 2: Confirm the RED state**

Run the same command with a count:
```
(Select-String -LiteralPath .\sandbox\output_archive_clockphase3_run1\wrp81.log -Pattern 'clockrefresh (GetTimeFormatEx|GetDateFormatEx) caller=explorer\.exe\+0x32').Count
```
Expected: `0`.

- [ ] **Step 3: Add the predicate and use it in all three hooks**

Above `Hooked_GetLocalTime` (near `src\dllmain.cpp:6112`):

```cpp
// Phase-3b: the clock object also formats its time/date from the measure path
// (0x1400326F4, 0x1400327D8, 0x140032A28). Log those callers as well; every line
// still carries the caller RVA, so unrelated callers stay filterable afterwards.
static bool Wrp81InClockTimeGate(ULONG_PTR rva) noexcept {
    return (rva >= 0x140032000u && rva < 0x140033000u) ||
           (rva >= 0x140069A00u && rva < 0x140069C10u);
}
```

Replace the identical condition in `Hooked_GetLocalTime` (`:6131`), `Hooked_GetTimeFormatEx` (`:6170`) and `Hooked_GetDateFormatEx` (`:6209`):

`if (rva >= 0x140069A00u && rva < 0x140069C10u) {` → `if (Wrp81InClockTimeGate(rva)) {`

Leave `Hooked_NotifyWinEvent` and `Hooked_SetWindowTextW` unchanged.

- [ ] **Step 4: Build**

Run:
```
C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe sandbox-payload
```
Expected: `EXITCODE=0`, `PATCH: ALL_OK`, and only the two pre-existing `-Wmisleading-indentation` warnings at `src\dllmain.cpp:6392`/`:6397`. No new warnings.

- [ ] **Step 5: Verify the edit statically**

Run:
```
Select-String -LiteralPath .\src\dllmain.cpp -Pattern 'Wrp81InClockTimeGate'
```
Expected: 4 hits — 1 definition plus 3 call sites — and:
```
(Select-String -LiteralPath .\src\dllmain.cpp -Pattern 'rva >= 0x140069A00u && rva < 0x140069C10u').Count
```
Expected: `0`.

- [ ] **Step 6: Commit**

None — see Global Constraints. Phase-3b stays uncommitted like Phase 3.

---

### Task 2: Wndproc subclass probe (B1)

**Files:**
- Modify: `src\dllmain.cpp` after `Wrp81ClockPaintIsClockName` (`:5738-5740`) — probe, stored original, installer
- Modify: `src\dllmain.cpp:5354` — forward declaration
- Modify: `src\dllmain.cpp:5364` (`Hooked_BeginPaint`) and `:5838` (`Hooked_InvalidateRect`) — one install call each

**Interfaces:**
- Consumes: `Wrp81LogMessage` (`src\com_hooks.h`), `realSetWindowLongPtrW` (file-scope `void*` in `src\dllmain.cpp:8414`).
- Produces: `static LRESULT WINAPI Wrp81ClockWndProcProbe(HWND, UINT, WPARAM, LPARAM) noexcept;` and `static void Wrp81ClockEnsureWndProcProbe(HWND) noexcept;` — both stay private to `dllmain.cpp`.

- [ ] **Step 1: Record the failing state**

Run:
```
(Select-String -LiteralPath .\sandbox\output_archive_clockphase3_run1\wrp81.log -Pattern 'clockwndprobe').Count
```
Expected: `0` (RED: nothing observes the window procedure's incoming messages).

- [ ] **Step 2: Add the probe, the stored original, and the installer**

After `Wrp81ClockPaintIsClockName` (`:5740`):

```cpp
// Phase-3b: the paint routine 0x140069234 is called straight from the window
// procedure (0x140069222), so no IAT hook observes the message that enters it.
// Install our own procedure once and forward every call to the original.
using SetWindowLongPtrWfn = LONG_PTR (WINAPI *)(HWND, int, LONG_PTR);

static WNDPROC g_wrp81ClockOriginalWndProc = nullptr;
static HWND g_wrp81ClockProbedHwnd = nullptr;

static LRESULT WINAPI Wrp81ClockWndProcProbe(HWND hWnd, UINT msg,
    WPARAM wParam, LPARAM lParam) noexcept {
    WNDPROC original = g_wrp81ClockOriginalWndProc;
    const LRESULT result = original != nullptr
        ? original(hWnd, msg, wParam, lParam) : 0;
    char line[320] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: clockwndprobe hwnd=%p msg=0x%04X wp=0x%llX lp=0x%llX -> %lld\r\n",
        reinterpret_cast<void*>(hWnd), static_cast<unsigned>(msg),
        static_cast<unsigned long long>(wParam),
        static_cast<unsigned long long>(lParam),
        static_cast<long long>(result));
    Wrp81LogMessage(line);
    return result;
}

static void Wrp81ClockEnsureWndProcProbe(HWND hwnd) noexcept {
    if (hwnd == nullptr || g_wrp81ClockOriginalWndProc != nullptr) {
        return;
    }
    SetWindowLongPtrWfn setLong =
        reinterpret_cast<SetWindowLongPtrWfn>(realSetWindowLongPtrW);
    if (setLong == nullptr) {
        return;
    }
    const LONG_PTR previous = setLong(hwnd, GWLP_WNDPROC,
        reinterpret_cast<LONG_PTR>(&Wrp81ClockWndProcProbe));
    char line[352] = {0};
    if (previous == 0) {
        std::snprintf(line, sizeof(line),
            "wrp81: clockwndprobe install hwnd=%p -> failed err=%lu\r\n",
            reinterpret_cast<void*>(hwnd),
            static_cast<unsigned long>(GetLastError()));
        Wrp81LogMessage(line);
        return;
    }
    g_wrp81ClockOriginalWndProc = reinterpret_cast<WNDPROC>(previous);
    g_wrp81ClockProbedHwnd = hwnd;
    std::snprintf(line, sizeof(line),
        "wrp81: clockwndprobe install hwnd=%p original=%p -> %p\r\n",
        reinterpret_cast<void*>(hwnd), reinterpret_cast<void*>(previous),
        reinterpret_cast<void*>(
            reinterpret_cast<LONG_PTR>(&Wrp81ClockWndProcProbe)));
    Wrp81LogMessage(line);
}
```

- [ ] **Step 3: Declare the installer before its first use**

Next to the existing `Wrp81ClockPaintIsClockName` forward declaration (`:5354`):

```cpp
static void Wrp81ClockEnsureWndProcProbe(HWND hwnd) noexcept;
```

- [ ] **Step 4: Call the installer from the two clock-class sites**

In `Hooked_BeginPaint`, inside `if (clockClass || Wrp81ClockPaintActive()) { ... }`, immediately after `Wrp81LogMessage(line);` (`:5380`):

```cpp
        if (clockClass) {
            Wrp81ClockEnsureWndProcProbe(hWnd);
        }
```

In `Hooked_InvalidateRect`, inside the clock branch, immediately after `Wrp81LogMessage(line);` (`:5852`):

```cpp
        Wrp81ClockEnsureWndProcProbe(hWnd);
```

- [ ] **Step 5: Build**

Run:
```
C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe sandbox-payload
```
Expected: `EXITCODE=0`, `PATCH: ALL_OK`, no new warnings.

- [ ] **Step 6: Verify the edit statically**

Run:
```
Select-String -LiteralPath .\src\dllmain.cpp -Pattern 'clockwndprobe|Wrp81ClockEnsureWndProcProbe|g_wrp81ClockOriginalWndProc'
```
Expected: the install-failure line, the install-success line, the per-message line, one definition, one forward declaration, and two call sites — and no `SetWindowLongPtrW(` call other than through the `setLong` pointer.

---

### Task 3: Phase-3b evidence run (Windows Sandbox)

**Files:**
- Copy: `sandbox\output\*` → `sandbox\output_archive_clockphase3b_run1\`
- Verify: `sandbox\output_archive_clockphase3b_run1\wrp81.log`, `clock_probe.txt`, `sandbox_summary.txt`, `desktop_capture.bmp`

**Interfaces:**
- Consumes: the DLL built by Tasks 1-2 (`sandbox\payload\wrp81.dll`) and the unchanged test-only `sandbox\wrp81_sandbox.probe.wsb`.
- Produces: the archive the report cites.

- [ ] **Step 1: Launch the sandbox (host)**

Run:
```
Start-Process C:\Windows\System32\WindowsSandbox.exe -ArgumentList '"C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.probe.wsb"' -PassThru
```
Expected: a sandbox window; the orchestrator deletes `clock_probe.txt` first and writes a fresh `RUN_AT`.

- [ ] **Step 2: Wait for completion and read the summary**

Poll `sandbox\output\sandbox_summary.txt` until it contains `RUN_DONE=1`, then read it. Expected: `RUN_DONE=1 elapsed=…`, `RUN_COMPLETE=1`, `TARGET_STOPPED=1`, `TARGET_COMMANDLINE="C:\wrp81_test\explorer.exe"`, `CLOCKPROBE RESULT=…`, `LOG_COPY_BYTES=…`. Record every value verbatim.

- [ ] **Step 3: Archive**

Copy `sandbox\output\*` to `sandbox\output_archive_clockphase3b_run1\` (never delete the output directory). Record the new `wrp81.dll` SHA-256 with `Get-FileHash -Algorithm SHA256`.

- [ ] **Step 4: Verify A1 evidence**

Run:
```
Select-String -LiteralPath .\sandbox\output_archive_clockphase3b_run1\wrp81.log -Pattern 'clockrefresh (GetTimeFormatEx|GetDateFormatEx) caller=explorer\.exe\+0x32'
```
Expected: at least one line per hook, with caller RVAs inside `0x1400327xx..0x1400329xx` and a non-empty `text="…"`. Record the exact caller RVAs, format strings, and texts.

- [ ] **Step 5: Verify B1 evidence**

Run:
```
(Select-String -LiteralPath .\sandbox\output_archive_clockphase3b_run1\wrp81.log -Pattern 'clockwndprobe install').Count
(Select-String -LiteralPath .\sandbox\output_archive_clockphase3b_run1\wrp81.log -Pattern 'clockwndprobe hwnd=').Count
```
Expected: `1` install line and a non-zero message count. Then extract the records in order and quote the `clockwndprobe` record that immediately precedes the single `BeginPaint` record — that message value is the Phase-3b answer for the paint-entry trigger.

- [ ] **Step 6: Regression checks**

Run, in one PowerShell block, counts over the new log:
```
Select-String ... -Pattern 'clockpaint BeginPaint'      -> 1
Select-String ... -Pattern 'clockpaint EndPaint'        -> 1
Select-String ... -Pattern 'clockpaint ValidateRect'    -> >= 7
Select-String ... -Pattern 'clockpaint InvalidateRect'  -> >= 9
```
Also read the final `desktop_capture.bmp` clock rectangle and confirm it is still pure white (blank), and confirm the install line still reads `paint-probe installed 28/30`.

- [ ] **Step 7: Verdict**

If the clock stopped painting, the install failed, or explorer misbehaved: stop, report the exact failing line, and treat B1 as rejected (keep A1, re-run once without the subclass). Otherwise record the verdict with the exact commands and outputs.

- [ ] **Step 8: Commit**

None.

---

### Task 4: Phase-3b report section

**Files:**
- Modify: `sandbox\clock_phase3_report.md` (append a Phase-3b section) or create `sandbox\clock_phase3b_report.md` if it exceeds a few pages

**Interfaces:**
- Consumes: the Task 3 archive and counts.
- Produces: the evidence write-up.

- [ ] **Step 1: Write the section**

Structure identical to the Phase-3 report: scope; build command and exact output; run identity (`RUN_AT`, `RUN_DONE`, `RUN_COMPLETE`, `TARGET_STOPPED`, DLL SHA-256); verified observations with quoted log records and physical line numbers; gate/install facts with quoted disassembly; corrections to the Phase-3 report if any claim changed.

- [ ] **Step 2: State the limits explicitly**

Record as unverified blind spots: which internal explorer code delivered the paint-entry message (the probe proves only what the window procedure received); whether the shell later replaces our procedure (check for the absence of `clockwndprobe` records in a later phase of the log); any measure-path caller outside `0x140032000..0x140033000`.

- [ ] **Step 3: Verify every quote**

For each address, count, and log line in the section, run the exact command that produced it and paste the observed output. Mark anything unobserved as a blind spot. Confirm the closing statement: no fix applied, clock text still blank, no Windows 8.1 shell success claimed.

- [ ] **Step 4: Commit**

None.

---

## Self-Review

- Spec coverage: A1 → Task 1; B1 → Task 2; verification → Task 3; write-up → Task 4; risks → Review Focus and Task 3 Step 7.
- Step scan: every step names one action and the output that proves it; no step says "handle edge cases" or similar.
- Type consistency: `Wrp81InClockTimeGate(ULONG_PTR)`, `Wrp81ClockEnsureWndProcProbe(HWND)`, `Wrp81ClockWndProcProbe(HWND, UINT, WPARAM, LPARAM)`, `g_wrp81ClockOriginalWndProc`, `realSetWindowLongPtrW` are used with the same types in every task.
- Review Focus: five failure modes, each pinned to a Task 3 check or Task 2 log line.
- Proportion: four tasks, no function bodies beyond the probe and the predicate; the rest is commands and expected output.
