# Pcshell Site-Vtable ABI Probe Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add a temporary, signature-gated, log-only inline probe at `twinui.pcshell.dll+0x28BAEC` that identifies the exact runtime `[site_vtable+0x60]` target and its returned HRESULT, then use that result in a Sandbox run and REA follow-up.

**Architecture:** Replace the six-byte CFG indirect call with a near call plus NOP into a nearby absolute-jump stub. The stub enters a C++ logger that recomputes `target_fn` from `site`, resolves it to `module.dll+RVA`, forwards through it with the original `RCX/RDX/R8` and restored `R9`, and returns the exact HRESULT. Installation is tied to the existing `twinui.pcshell.dll` loader notification.

**Tech Stack:** C++20, x64 Windows, w64devkit GCC 16.2.0, GNU Make 4.4.1, raw Win32 SDK, REA/Ghidra 12.2, Windows Sandbox.

**Spec:** `docs/superpowers/specs/2026-11-25-pcshell-site-vtable-abi-probe-design.md`

## Global Constraints

- Build ONLY with `C:\Users\Ryzen\Desktop\w64devkit\bin\g++.exe` and GNU Make 4.4.1 via a `Makefile`.
- Use C++20. Target x64 Windows.
- Use only standard Win32 SDK headers: `windows.h`, `objbase.h`, `shlwapi.h` (plus standard C++ headers already shipped with w64devkit).
- No Visual Studio, MSVC, `.sln`, `.vcxproj`, or MSVC `#pragma comment(linker, ...)`.
- No MinHook, detours, or any third-party hooking library; no ATL/WRL; all patches use direct export overrides plus manual IAT/vtable/code patching via `VirtualProtect`.
- Every exported forwarder is declared in `wrp81.def` as `ExportName = realdll.ExportName`; `CoCreateInstance` is intercepted, not forwarded.
- COM wrappers use `STDMETHODCALLTYPE` and exact SDK vtable order; never define `CINTERFACE`.
- Never use, copy, or adapt `C:\Users\Ryzen\Desktop\WIN81SHELL` or its `loader.c`.
- Logs go beside the DLL: `wrp81.log`.
- No host `explorer.exe` launch; Sandbox only.
- Do not suppress, rewrite, or mutate the fail-fast HRESULT/context; this change is log-and-forward only.
- Every PowerShell command sets `$ErrorActionPreference = 'Stop'` and runs in the foreground.
- PE arithmetic uses `[int64]`: `file_off = PointerToRawData + (VA - ImageBase - VirtualAddress)`.
- This workspace is not a git repo; no commit/push steps apply.

## Review Focus

- Wrong `twinui.pcshell.dll` build: six-byte signature mismatch must be logged and skipped, never blindly patched. Task 3 adds the signature-gate check; Task 4 verifies the host build is untouched.
- Target expecting a fourth register argument: the logger must restore `R9=site` before forwarding. Task 3 adds the code-inspection step.
- Re-installation or self-patch recursion: the interlocked state must reject a second install and detect an already-patched site. Task 3 adds the state-machine check.
- HRESULT fidelity: the logger must return the exact `EAX` from the target. Task 2 tests formatter fidelity; Task 4 verifies `hr=0x80070057` in the Sandbox log.
- Sandbox-only execution: `GUARD_FAIL_NOT_SANDBOX=1` must be absent and no host `explorer.exe` may be started. Task 4 verifies the summary and launch command.

---

### Task 1: RED test and Makefile target

**Files:**
- Create: `tools/test_pcshell_site_probe.cpp`
- Modify: `Makefile:18-50` (add target and add it to `tests`)

**Interfaces:**
- Consumes: planned exports `Wrp81FormatSiteProbeDiagnostic`, `Wrp81BuildSiteProbePatch`, `Wrp81InstallSiteProbe` (all absent at RED).
- Produces: `tools/test_pcshell_site_probe.exe`; test assertions pinned below.

- [ ] **Step 1: Write `tools/test_pcshell_site_probe.cpp`**

Use the same `LoadLibraryA(".\\wrp81.dll")` pattern as `tools/test_raise_fail_fast_hook.cpp`. Define the mirrored struct exactly as:

```cpp
struct Wrp81SiteProbeSnapshot {
    ULONG_PTR site;
    ULONG_PTR siteVtable;
    ULONG_PTR targetFn;
    ULONG_PTR arg2;
    ULONG_PTR arg3;
    LONG hr;
    char module[128];
    ULONG_PTR moduleRva;
};
```

Assertions:

```cpp
// Missing exports are the RED failure.
formatterProc == nullptr -> Fail("missing Wrp81FormatSiteProbeDiagnostic export")
builderProc == nullptr -> Fail("missing Wrp81BuildSiteProbePatch export")
installerProc == nullptr -> Fail("missing Wrp81InstallSiteProbe export")

// Formatter: snapshot with site=0x1111, vtable=0x2222, targetFn=0x18028BC10,
// arg2=0x3333, arg3=0x4444, hr=0x80070057,
// module="twinui.pcshell.dll", moduleRva=0x28BC10.
line must contain "site=0x0000000000001111"
line must contain "vtable=0x0000000000002222"
line must contain "target_fn=twinui.pcshell.dll+0x28BC10"
line must contain "target=0x000000018028BC10"
line must contain "arg2=0x0000000000003333"
line must contain "arg3=0x0000000000004444"
line must contain "-> hr=0x80070057"

// Patch builder: call Wrp81BuildSiteProbePatch(0x18028BAEC, 0x180290000, expected, replacement).
expected[6] == {0xFF, 0x15, 0x06, 0x75, 0x2B, 0x00}
replacement[0] == 0xE8
replacement[5] == 0x90
rel32 = replacement[1..4] as INT32
assert 0x18028BAEC + 5 + rel32 == 0x180290000
```

- [ ] **Step 2: Add Makefile target**

Add exactly:

```make
tools/test_pcshell_site_probe.exe: tools/test_pcshell_site_probe.cpp src/diagnostic_classes.h wrp81.def
	$(CXX) $(CXXFLAGS) -o $@ $<
```

Add `tools/test_pcshell_site_probe.exe` to the `tests` prerequisite list and to `clean`.

- [ ] **Step 3: Run RED**

Run:

```powershell
$ErrorActionPreference = 'Stop'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' wrp81.dll | Out-Null
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools/test_pcshell_site_probe.exe | Out-Null
& '.\tools\test_pcshell_site_probe.exe'
'RED_EXIT=' + $LASTEXITCODE
```

Expected output includes `RED_EXIT=1` and `FAIL: missing Wrp81FormatSiteProbeDiagnostic export`.

---

### Task 2: Pure formatter and patch builder

**Files:**
- Modify: `src/diagnostic_classes.h` (add `Wrp81SiteProbeSnapshot`)
- Modify: `src/dllmain.cpp` (add formatter and patch builder)
- Modify: `wrp81.def` (export formatter and builder)

**Interfaces:**
- Consumes: `Wrp81SiteProbeSnapshot` from `src/diagnostic_classes.h`.
- Produces:
  - `size_t WINAPI Wrp81FormatSiteProbeDiagnostic(const Wrp81SiteProbeSnapshot*, char*, size_t) noexcept`
  - `void WINAPI Wrp81BuildSiteProbePatch(ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[6], BYTE replacement[6]) noexcept`

- [ ] **Step 1: Add the snapshot struct**

Add the exact struct from Task 1 to `src/diagnostic_classes.h` after the include block.

- [ ] **Step 2: Implement the formatter**

Implement in `src/dllmain.cpp` using `std::snprintf`. Exact format:

```text
wrp81: site-probe site=0x%016llX vtable=0x%016llX target_fn=%s+0x%llX target=0x%016llX arg2=0x%016llX arg3=0x%016llX -> hr=0x%08lX\r\n
```

Return the same clamped length convention as `Wrp81FormatRaiseFailFastDiagnostic`.

- [ ] **Step 3: Implement the patch builder**

`expected` must be the fixed bytes `FF 15 06 75 2B 00`. `replacement` must be `E8 <little-endian rel32 from callSite+5 to stub> 90`. Do not touch memory; this is a pure helper for the signature gate and test.

- [ ] **Step 4: Export both functions**

Add to `wrp81.def`:

```def
    Wrp81FormatSiteProbeDiagnostic
    Wrp81BuildSiteProbePatch
```

- [ ] **Step 5: Run partial GREEN**

Run the Task 1 command. Expected: formatter and patch-builder assertions pass; output now fails with `FAIL: missing Wrp81InstallSiteProbe export` and `RED_EXIT=1`.

---

### Task 3: Hook, installer, and loader wiring

**Files:**
- Modify: `src/dllmain.cpp` (hook, installer, notification wiring)
- Modify: `wrp81.def` (export installer)

**Interfaces:**
- Consumes: `Wrp81BuildSiteProbePatch`, `WriteCheckedCodeBytes`, `AllocateNearStub`, `Wrp81LogMessage`, `Wrp81FlushLog`.
- Produces:
  - `BOOL WINAPI Wrp81InstallSiteProbe(HMODULE module) noexcept`
  - `static LONG WINAPI Wrp81SiteProbeHook(ULONG_PTR site, ULONG_PTR arg2, ULONG_PTR arg3) noexcept`

- [ ] **Step 1: Implement `Wrp81SiteProbeHook`**

Compute `vtable = *(ULONG_PTR*)site` and `targetFn = *(ULONG_PTR*)(vtable + 0x60)`. Resolve `targetFn` to `module.dll+0xRVA` using `GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT)` and `GetModuleFileNameA`, following `LogRaiseFailFastStack`. Call:

```cpp
using SiteFn = LONG (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
SiteFn fn = nullptr;
std::memcpy(&fn, &targetFn, sizeof(fn));
const LONG hr = fn(site, arg2, arg3, site); // fourth arg restores original R9=site
```

Log via `Wrp81FormatSiteProbeDiagnostic`, call `Wrp81FlushLog()`, and return `hr` unchanged.

- [ ] **Step 2: Implement `Wrp81InstallSiteProbe`**

Use interlocked state `0` untried, `2` in progress, `1` installed, `3` terminal failure. Verify `0x28BAEC + 6 <= SizeOfImage`. Allocate a near stub with `AllocateNearStub`, write the 14-byte absolute jump (`FF 25 00000000 <hook address>`), flush the instruction cache, build expected/replacement with `Wrp81BuildSiteProbePatch`, then call `WriteCheckedCodeBytes` on the six-byte call site. On any failure log the reason and set state `3`; on success log `site-probe installed stub=%p` and set state `1`.

- [ ] **Step 3: Wire installation**

In `Wrp81DllNotification`, inside the `twinui` branch, call `Wrp81InstallSiteProbe(module)` after `Wrp81InstallTwinuiCreateWindowInBandShim(module)`. In `InstallWrp81Hooks`, call it for `existingTwinui` as well.

- [ ] **Step 4: Export installer**

Add `Wrp81InstallSiteProbe` to `wrp81.def`.

- [ ] **Step 5: Full GREEN**

Run the Task 1 command. Expected: all assertions pass, `SITE_PROBE_TEST_EXIT=0`, `RED_EXIT=0`.

- [ ] **Step 6: Review Focus checks**

Inspect the final diff and confirm: `R9=site` is passed as the fourth argument; state `3` is terminal; no code path writes the hook address back as the "previous" target; `Wrp81FormatRaiseFailFastDiagnostic` and `real(exceptionRecord, contextRecord, dwFlags);` are unchanged.

---

### Task 4: Build and disposable Sandbox run

**Files:** Build outputs only (`wrp81.dll`, `explorer_wrp.exe`, `dist\`, `sandbox\payload\`, `sandbox\output\`).

**Interfaces:**
- Consumes: GREEN DLL and the existing `sandbox\wrp81_sandbox.wsb`.
- Produces: `sandbox\output\wrp81.log`, `sandbox\output\sandbox_summary.txt`, `sandbox\output\desktop_capture.bmp`.

- [ ] **Step 1: Exact build command**

```powershell
$ErrorActionPreference = 'Stop'
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' tools | Out-Null
& '.\tools\pe_patch.exe' wrp81.dll explorer.exe explorer_wrp.exe
& 'C:\Users\Ryzen\Desktop\w64devkit\bin\make.exe' dist sandbox-payload | Out-Null
'BUILD_EXIT=' + $LASTEXITCODE
```

Expected: `BUILD_EXIT=0` and patched payload files copied.

- [ ] **Step 2: Clear prior Sandbox output**

```powershell
$ErrorActionPreference = 'Stop'
$out = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output'
foreach ($f in @('sandbox_summary.txt','wrp81.log','desktop_capture.bmp')) {
    Remove-Item -LiteralPath (Join-Path $out $f) -Force -ErrorAction SilentlyContinue
}
'OUTPUT_CLEARED=1'
```

- [ ] **Step 3: Run disposable Sandbox only**

```powershell
$ErrorActionPreference = 'Stop'
$wsb = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\wrp81_sandbox.wsb'
$p = Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList ('"' + $wsb + '"') -PassThru
'SANDBOX_LAUNCH_PID=' + $p.Id
$p.WaitForExit()
'SANDBOX_COMPLETE=' + $p.HasExited
'SANDBOX_EXIT=' + $p.ExitCode
```

Expected: `SANDBOX_COMPLETE=True`, no host `explorer.exe` launched by this command.

- [ ] **Step 4: Verify Sandbox guard and probe log**

```powershell
$ErrorActionPreference = 'Stop'
$out = 'C:\Users\Ryzen\Desktop\WIN81SHELL CPP EDITION\sandbox\output'
$summary = Get-Content -LiteralPath (Join-Path $out 'sandbox_summary.txt')
$log = Get-Content -LiteralPath (Join-Path $out 'wrp81.log')
'GUARD_FAIL_NOT_SANDBOX_COUNT=' + @($summary | Where-Object { $_ -match 'GUARD_FAIL_NOT_SANDBOX=1' }).Count
'RUN_COMPLETE_COUNT=' + @($summary | Where-Object { $_ -match '^RUN_COMPLETE=1$' }).Count
'SITE_PROBE_INSTALLED_COUNT=' + @($log | Where-Object { $_ -match 'site-probe installed' }).Count
'SITE_PROBE_LINE_COUNT=' + @($log | Where-Object { $_ -match 'wrp81: site-probe site=' }).Count
$log | Where-Object { $_ -match 'wrp81: site-probe site=' } | Select-Object -First 8
```

Expected: guard count `0`, `RUN_COMPLETE_COUNT=1`, `SITE_PROBE_INSTALLED_COUNT>=1`, `SITE_PROBE_LINE_COUNT>=1`, and at least one line containing `-> hr=0x80070057`.

---

### Task 5: REA decompile and documentation

**Files:**
- Modify: `docs/real-target-report.md`
- Modify: `docs/superpowers/plans/ledger-wrp81.md`

**Interfaces:**
- Consumes: logged `target_fn = <module.dll>+0x<RVA>` from Task 4.
- Produces: exact commands, outputs, Evidence IDs, and Observation/Inference/Unknown labels in both docs.

- [ ] **Step 1: Open the logged module in REA**

If the logged module is `twinui.pcshell.dll`, reopen `C:\Windows\System32\twinui.pcshell.dll`; if it is `twinui.dll`, reopen `C:\Windows\System32\twinui.dll`; if it is `windows.immersiveshell.serviceprovider.dll`, reopen `C:\Windows\System32\windows.immersiveshell.serviceprovider.dll`. Record the exact SHA-256 and Ghidra image base.

- [ ] **Step 2: Decompile the exact RVA**

Use `procedure_pseudo_code` and `procedure_assembly` on the logged RVA. Do not call procedures on an explorer target. Record exact Evidence IDs and the exact branch/API that returns `0x80070057`.

- [ ] **Step 3: Append documentation**

Append a new `### 12.12` subsection to `docs/real-target-report.md` and ledger entry `185` to `docs/superpowers/plans/ledger-wrp81.md`. Include the exact build, Sandbox, log, and REA commands and outputs; label Observations, Inferences, and Unknowns; and state explicitly whether the root cause is now proven. No Windows 8.1 shell-success claim.

- [ ] **Step 4: Close REA and verify docs**

Export an Evidence bundle and close the target with a snapshot. Verify with a foreground PowerShell command that the new section and ledger entry exist, `src\dllmain.cpp` still contains the unchanged `real(exceptionRecord, contextRecord, dwFlags);`, and no source file was changed after the documented verification.
