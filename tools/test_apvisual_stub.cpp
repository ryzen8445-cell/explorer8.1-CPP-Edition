// TDD test for the APVisual stub COM object.
// Verifies the exact behavior FUN_14003db44 requires:
//   - factory succeeds for the requested IID, IUnknown, and IAgileObject
//   - QueryInterface AddRefs and returns S_OK for those three IIDs
//   - unknown IIDs return E_NOINTERFACE with a nulled out pointer
//   - AddRef/Release are atomic and balanced
//   - vtable slots +0x18 (idx 3) and +0x28 (idx 5) return S_OK
//   - vtable slot +0x20 (idx 4) exists as a dummy
//   - vtable slot +0x30 (idx 6) exists as a dummy for FUN_140013ce4
//   - vtable slot +0x38 (idx 7) takes (a1, a2, out) and returns S_OK
#include "../src/apvisual_stub.h"

#include <cstdio>

namespace {

int g_failures = 0;

void Check(bool condition, const char* what) {
    if (condition) {
        std::printf("PASS: %s\n", what);
    } else {
        std::printf("FAIL: %s\n", what);
        ++g_failures;
    }
}

}  // namespace

int main() {
    using namespace wrp81;

    void* raw = nullptr;
    HRESULT hr = Wrp81CreateApVisualStub(IID_Wrp81ApVisual, &raw);
    Check(hr == S_OK, "factory returns S_OK for requested IID");
    Check(raw != nullptr, "factory returns non-null interface pointer");
    if (FAILED(hr) || raw == nullptr) {
        return g_failures == 0 ? 0 : 1;
    }

    IWrp81ApVisual* obj = static_cast<IWrp81ApVisual*>(raw);

    // The vtable layout must match both observed call paths:
    // +0x00 QI, +0x08 AddRef, +0x10 Release, +0x18 Method03,
    // +0x20 Method04, +0x28 Method05, +0x30 Method06, +0x38 Method07.
    void** vtable = *reinterpret_cast<void***>(raw);
    Check(vtable[3] != nullptr, "vtable slot +0x18 (idx 3) present");
    Check(vtable[4] != nullptr, "vtable slot +0x20 (idx 4) present");
    Check(vtable[5] != nullptr, "vtable slot +0x28 (idx 5) present");
    Check(vtable[6] != nullptr, "vtable slot +0x30 (idx 6) present");
    Check(vtable[7] != nullptr, "vtable slot +0x38 (idx 7) present");

    void* qi = nullptr;
    Check(obj->QueryInterface(IID_Wrp81Unknown, &qi) == S_OK && qi == raw,
        "QueryInterface(IID_IUnknown) -> S_OK, same object");
    if (qi != nullptr) {
        static_cast<IUnknown*>(qi)->Release();
    }

    qi = nullptr;
    Check(obj->QueryInterface(IID_Wrp81ApVisual, &qi) == S_OK && qi == raw,
        "QueryInterface(requested IID) -> S_OK, same object");
    if (qi != nullptr) {
        static_cast<IUnknown*>(qi)->Release();
    }

    qi = nullptr;
    Check(obj->QueryInterface(IID_Wrp81AgileObject, &qi) == S_OK && qi == raw,
        "QueryInterface(IID_IAgileObject) -> S_OK, same object");
    if (qi != nullptr) {
        static_cast<IUnknown*>(qi)->Release();
    }

    const IID unknown = {0x12345678, 0x1234, 0x5678, {1, 2, 3, 4, 5, 6, 7, 8}};
    qi = raw;
    Check(obj->QueryInterface(unknown, &qi) == E_NOINTERFACE && qi == nullptr,
        "QueryInterface(unknown IID) -> E_NOINTERFACE, out nulled");

    Check(obj->AddRef() == 2, "AddRef increments from 1 to 2 atomically");
    Check(obj->Release() == 1, "Release decrements from 2 to 1 atomically");

    Check(obj->Method03(0x0d, nullptr, nullptr) == S_OK,
        "vtable +0x18 method returns S_OK");
    Check(obj->Method04() != S_OK, "vtable +0x20 dummy does not claim success");
    Check(obj->Method05(nullptr) == S_OK, "vtable +0x28 method returns S_OK");
    Check(obj->Method06(0, 0, 0) != S_OK,
        "vtable +0x30 dummy does not claim success");
    int out = 0x7fffffff;
    Check(obj->Method07(1, 2, reinterpret_cast<ULONG_PTR>(&out)) == S_OK &&
        out == 54, "vtable +0x38 writes the shimmed Start width and returns S_OK");

    Check(obj->Release() == 0, "final Release brings refcount to zero");

    std::printf("%s: %d failure(s)\n", g_failures == 0 ? "PASS" : "FAIL", g_failures);
    return g_failures == 0 ? 0 : 1;
}
