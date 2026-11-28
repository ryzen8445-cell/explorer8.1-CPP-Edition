# 2026-11-23 dcomp-device {75F6468D-...} E_NOINTERFACE investigation

Strictly read-only REA/Ghidra analysis. NO behavioral/code changes in this pass.

- [x] 1. Decompile `FUN_14003db44` around `0x14003dd59` via REA: extracted full 16-byte GUID at `0x140077140` = `8d46f6758e1b7c449bc675fea80b5b25` = `{75F6468D-1B8E-447C-9BC6-75FEA80B5B25}`, confirmed **IDCompositionDevice2** via `dcomp.h:455` (IDCompositionDesktopDevice is `5F4633FE-...` at `:487`). Mapped every vtable call: D3D11 `+0x00` QI(IDXGIDevice); dcomp device `+0x30` CreateTargetForHwnd, `+0x38` CreateVisual, `+0x00` QI(IDCompositionDevice2) at `0x14003dd59` (gate, `JS 0x14003ddd6`); target `+0x18` SetRoot; APVisual `+0x18` Method03(0x0d, device2, visual) and `+0x28` Method05(struct). No direct calls on the QI'd device2 in function/callees.
- [x] 2. Inspected Windows 10 `dcomp.dll` via REA: `DCompositionCreateDevice` (ord 1020) accepts only `C37EA93A` and calls factory with mode **0**; `DCompositionCreateDevice2` (ord 1021) accepts `C37EA93A`, `5F4633FE`, `D14B6158` and calls factory with mode **1**. Factory QI gates `75F6468D` on `dword [rcx+0x158] > 0`. Conclusion: mode-1 device supports BOTH `C37EA93A` (unconditional) and `75F6468D`; mode-0 device cannot. No COM wrapper needed.
- [x] 3. Proposed fix options: (a) redirect ordinal-1017 shim to `DCompositionCreateDevice2` with unchanged 3-arg call and `IID_IDCompositionDevice` — **RECOMMENDED** (one-line export-name swap, SDK-only); passing `IID_IDCompositionDevice2` directly would fail validation. (b) COM wrapper delegating to a second device — **REJECTED** (cross-device visual/device pairing, ~20-method forwarding). NO implementation.
- [x] 4. Documented all REA Evidence IDs, GUID bytes, vtable slots, and findings in `docs/real-target-report.md` §10x and `docs/superpowers/plans/ledger-wrp81.md` entries 163–165.

Constraints honored: REA Ghidra backend, read-only; no code/registry/binary modification; no host explorer launch; no 8.1 success claim; exact command + exact observed output recorded for every verification claim.

## Key evidence

- explorer.exe sha256 `72bac2f0dd3a84e4aa587d6f2dbfcae485e3cb0e26dda75bda206626b2361450`
  - FUN_14003db44 pseudo `ev_ffdbf8fa9102ce26e335e096de5f2d04743fc0844513f8c223cfdb7c5f58cadb`, asm `ev_161728d726b86108790e3480ee69d2efd626f12eeeb8dd59bbecd72f8c7a7d26`
  - PE imports `ev_1e0ae54d0327a5b815f8d7eb3d5e4dcc6c496954ddc9df16c60057318a80e344`
- dcomp.dll sha256 `810c376cda7092f614cdad4e3124b0f7dc21937df92232cd850dff31ce30a9b4`
  - exports `ev_4dbd099775b2d569240bb1d75874be07a240679a14504b3190fd1bd7c6d8b098`
  - CreateDevice `ev_d009014e37fa2c69be8b09597ae4f1ae00fc4744895a6309afb1d695b9723b2e`
  - CreateDevice2 `ev_cc8713c60bf7cd492424cc3304b97d6856dd6221e5e9b4de4fdeeb696a944cf3` / asm `ev_a5e113fedb6c78b936937cc3753301937c1b54fa55a20afb07752ba44a0dd9ff`
  - factory init `ev_c03ecd2e0186dc962eb787202df79300465d784e137601a901e22206178d509b`, `ev_47b3c1d324508785fb7c6f1f7b69644aa36f82bb26c23c82611f1d3507b229c3`, `ev_92e8b82c16234f117b9cc26238b92e3e159ab4d9e2d8e55633081032246438fd`
  - factory QI `ev_f1d88619509846c91f8d5eca1c53a891f56de6cb61559ffcf0d720b070627873` / asm `ev_4c5ad7ad1948d8ff384bd02e8d9981fef17da34089d5ef66d411aedb2133e47d`
