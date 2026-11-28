# 2026-11-23 Option (a) implementation — DCompositionCreateDevice2 shim

Authorized implementation of report §10x Option (a). TDD + build + disposable Windows Sandbox.

- [x] 1. Wrote `tools/test_dcomp_create_device.cpp` FIRST (real wrp81.dll export + real D3D11/DXGI device, hand-derived IIDs). Added Makefile target. Watched RED #1: `FAIL: shim export Wrp81DcompOrdinal1017Shim missing hr=0x0000007F`, `DCOMP_SHIM_EXIT=1`, `TEST_EXIT=1`.
- [x] 2. Added export seam only (`extern "C"` on `Hooked_DCompositionOrdinal1017`, alias in `wrp81.def`) and fixed test setup (explicit D3D11 feature level). Watched behavioral RED #2: `QI_IDCOMPOSITIONDEVICE2_HR=0x80004002 PTR=0000000000000000`, `FAIL: device QI IDCompositionDevice2 (mode-1 device required) hr=0x80004002`, `TEST_EXIT=1`.
- [x] 3. Minimal GREEN: `GetProcAddress(dcomp, "DCompositionCreateDevice2")` + log text. Observed `QI_IDCOMPOSITIONDEVICE2_HR=0x00000000`, `DCOMP_SHIM_EXIT=0`, `TEST_EXIT=0`.
- [x] 4. REFACTOR: accurate comments/names (`g_realDCompositionCreateDevice2`, `ResolveDCompositionCreateDevice2`), full suite re-run — all 6 tests EXIT=0.
- [x] 5. `make all patch dist sandbox-payload` — `PATCH: ALL_OK`, `MAKE_ALL_PATCH_DIST_SANDBOX_EXIT=0`.
- [x] 6. Disposable Windows Sandbox only (PID 4468, no host launch) — `dcomp-device-QI 75F6468D hr=0x00000000`; `APVISUAL_METHOD_CALLS=2` (`+0x18` and `+0x28`); tray still ABSENT, next blocker = `CreateWindowExW` at `explorer.exe+0x5FAC5` returning NULL (class registered, atom 49440, err=183 pre-existing).
- [x] 7. Documented in `docs/real-target-report.md` §10y and `docs/superpowers/plans/ledger-wrp81.md` entries 166–168.

Constraints: locked w64devkit toolchain, no third-party libs, no host explorer launch, no 8.1 success claim, exact command + exact observed output recorded.
