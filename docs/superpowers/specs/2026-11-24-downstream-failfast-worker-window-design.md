# Design: downstream fail-fast diagnostic + `Worker Window` fallback (2026-11-24)

## Intent

The authorized `ApplicationManager_ImmersiveShellWindow` fallback now succeeds
(`hwnd=0x20166`), and `twinui.pcshell.dll` no longer fails with `0x80070005`.
The fail-fast `0x80270233` moved downstream into
`windows.immersiveshell.serviceprovider.dll`. This change adds read-only
diagnostic coverage there and expands the existing narrow fallback to the one
other class that was observed failing with the same `ERROR_ACCESS_DENIED`.

## Goals

1. Extend the loader notification to `windows.immersiveshell.serviceprovider.dll`.
   On load, patch (a) `RaiseFailFastException` → `Hooked_RaiseFailFastException`,
   (b) `GetProcAddress` → the narrow shim, and (c) attempt `CreateWindowInBand`
   with explicit diagnostic logging of whether that import exists.
2. Broaden the `CreateWindowInBand` fallback gate to accept `L"Worker Window"`
   as a wide string or as an integer atom resolving to that name. Resolution
   uses `GlobalGetAtomNameW` first, backed by an atom→name map populated by the
   existing `Hooked_RegisterClassExW`.
3. Prove both changes with TDD (RED → GREEN), the exact build/patch/dist chain,
   and a disposable Windows Sandbox run.

## Non-goals / anti-goals

- No suppression, rewriting, or swallowing of `RaiseFailFastException` or any
  HRESULT. The hook remains log-and-forward.
- No COM synthesis, context mutation, token/band privilege changes, or fail-fast
  suppression.
- No retry for classes other than the two authorized names, no retry on success,
  no retry when the error is not `5`.
- No host `explorer.exe` launch and no Windows 8.1 shell success claim.

## Constraints

- `AGENTS.md` locked toolchain, zero dependencies, named forwarders, SDK-order
  COM ABI, and honesty rules remain in force.
- REA evidence: `windows.immersiveshell.serviceprovider.dll`
  (SHA256 `98ffcfe39f5a80fa50529ba342bcbdf553ced4e871b068b98362edea586388d3`)
  imports `RaiseFailFastException`, `GetProcAddress`, and `GlobalGetAtomNameW`,
  but **no** `CreateWindowInBand`. The `GetProcAddress` shim is therefore the
  meaningful dynamic-resolution hook; the static `CreateWindowInBand` patch is
  expected to be a logged no-op.
- Sandbox evidence: `guard CreateWindowInBand class=atom=49464 ... band=14 ...
  -> 0000000000000000 err=5` and `RegisterClassExW class=Worker Window ... ->
  49464 err=0`. `GetAtomNameW` returned 0 for that class atom.

## Approaches considered

- **A (chosen):** one generalized loader-notification callback dispatches to a
  separate installer and state machine per module. Keeps the proven twinui path
  unchanged, adds independent serviceprovider state, and avoids cross-module
  state contamination.
- **B:** a second independent notification/callback for serviceprovider. Less
  risk to twinui code but duplicated registration and ABI declarations.
- **C:** patch only `RaiseFailFastException` in serviceprovider. Cheaper but
  omits the requested `GetProcAddress` shim and `CreateWindowInBand` attempt.

## How it gets built

1. Generalize the base-name predicate to recognize both DLL names; the callback
   dispatches by identity to `Wrp81InstallTwinuiCreateWindowInBandShim` or a new
   `Wrp81InstallServiceProviderHooks`.
2. New serviceprovider installer uses its own `g_serviceProviderHookState`
   (terminal failure state, self-pointer rejection) and patches each slot
   independently so a missing `CreateWindowInBand` import is only logged.
3. Add `Wrp81IsAuthorizedFallbackClass(className, band)` used by the seam: the
   existing exact `ApplicationManager_ImmersiveShellWindow` string, or
   `Worker Window` as a string or resolved atom. Resolution tries
   `GlobalGetAtomNameW`, then `GetAtomNameW`, then the registration map.
4. Log the resolved class on the retry line so the audit trail is unambiguous.
5. Focused tests cover: atom resolution via the map, string `Worker Window`
   retry, non-authorized class rejection, and the serviceprovider installer's
   independent state/missing-import behavior.

## Builder's calls (open to correction)

- No band restriction on `Worker Window` retries, matching the existing class
  gate's treatment of `ApplicationManager_ImmersiveShellWindow`.
- The `RaiseFailFastException` real pointer remains a single global; both
  modules import the same kernelbase function, so the value is identical.
