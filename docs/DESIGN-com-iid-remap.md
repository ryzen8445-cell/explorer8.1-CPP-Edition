# Design: Start-menu cache IID-remap forwarding proxy

## Evidence (measured, not assumed)

| Item | Value |
|---|---|
| Failing call site | `explorer.exe+0x582DF` (post-call `+0x582FD`, `rax=0x80040154`) |
| Requested CLSID | `{660B90C8-73A9-4B58-8CAE-355B7F55341B}` ("Start menu cache") |
| Requested IID (8.1) | `{934332DD-B0FE-41F9-BC63-9C7F9F3C3AEC}` |
| Real Win10 IID | `{BA5A92AE-BFD7-4916-854F-6B3A402B84A8}` |
| Real object QI | `QueryInterface({BA5A92AE-...})` → `S_OK`, same pointer |
| Requested IID QI | `QueryInterface({934332DD-...})` → `0x80004002` |
| Real vtable | 13 populated slots (0–12) in `appresolver.dll` |
| Slots explorer calls | 4 (`[vtab+0x20]`, 1 arg), 5 (`+0x28`), 10 (`+0x50`) |

Conclusion: a **versioned IID**, not a shifted vtable. Win8.1 and Win10 ask for
the same interface under different IIDs.

## Chosen approach: C++20 forwarding proxy

User selected the IID-remap forwarding proxy over in-memory GUID patching and a
no-op stub.

### Shape

- `src/com_hooks.h` declares:
  - `CLSID_StartMenuCache81` and the two IID constants.
  - `IWrp81StartMenuCache : public IUnknown` with 10 additional pure virtual
    `STDMETHODCALLTYPE` methods, giving exactly 13 vtable slots in declaration
    order. This is a local declaration of an undocumented interface; the slot
    count comes from the measured Win10 vtable, not from guesswork.
  - `Wrp81StartMenuCacheProxy final : public IWrp81StartMenuCache` with
    `override` on **every** method. No `CINTERFACE`, no hand-built vtable array.
- `src/com_hooks.cpp` implements the proxy:
  - Factory `Wrp81TryCreateStartMenuCacheProxy(rclsid, outer, context, riid, ppv)`
    calls the real `CoCreateInstance` with the **Win10 IID**, then wraps the
    result. Non-null `outer` is rejected with `CLASS_E_NOAGGREGATION`.
  - `QueryInterface` accepts the 8.1 IID and `IID_IUnknown` by returning the
    proxy itself; all other IIDs delegate to the real object.
  - `AddRef`/`Release` manage the proxy lifetime and hold exactly one real
    object reference.
  - All 10 interface methods forward to the same-numbered slot on the real
    object. Each has four `ULONG_PTR` value parameters so `RDX/R8/R9` and the
    first stack argument are preserved on x64 regardless of how many arguments
    the original caller supplied (observed calls use at most one). The return
    value is passed through unchanged.
- `Hooked_CoCreateInstance` intercepts only the exact CLSID+IID pair and logs
  `ctx=proxy-start-menu-cache` on success; every other activation keeps the
  current real-call-plus-logging path.

### ABI rules

- Derive from the SDK `IUnknown`; `STDMETHODCALLTYPE` on every method.
- `override` on every COM method; compiler checks slot order.
- No ATL/WRL, no third-party code, no `.CINTERFACE`.
- Proxy stores the real interface as `IWrp81StartMenuCache*`; calls go through
  its vtable, so no raw address arithmetic on system module memory.

### Risks and mitigations

- **Unknown method signatures.** Only slots 4/5/10 are observed. Declaring all
  methods with four pointer-sized value parameters preserves x64 register
  arguments; stack arguments beyond the fourth are logged as a warning if ever
  observed. Per-slot logging makes the first failing slot identifiable.
- **Recursion.** The factory requests the Win10 IID, which the hook does not
  intercept, so the real path is taken.
- **Lifetime.** Proxy `Release` at zero releases the real object and deletes
  the proxy; no globals are retained.

## Verification plan

1. Add a focused regression to `test_com_real.exe`: hooked CLSID+IID returns
   `S_OK` and a non-null proxy; proxy QI for 8.1 IID and `IID_IUnknown` succeeds;
   unknown IID returns `E_NOINTERFACE`; vtable has 13 slots.
2. Clean build with the locked w64devkit toolchain; run all existing harnesses.
3. Run `test_explorer_real.exe nodebug` and `baseline`; record exact exit code,
   OEP status, new proxy log lines, and the next failing CLSID/IID, if any.
4. Do not claim 8.1 shell success unless a real Windows 8.1 x64 explorer
   session is observed working.
