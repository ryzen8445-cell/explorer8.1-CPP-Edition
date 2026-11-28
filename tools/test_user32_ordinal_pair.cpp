// TDD test for paired USER32 ordinal-2564 / ordinal-2567 behavior.
//
// RED condition: wrp81.dll has none of the new paired decision exports. GREEN
// exercises the real exported helpers loaded from the built DLL. No explorer is
// launched and no process state outside this test is changed.
#include <windows.h>

#include <cstdio>
#include <cstring>

namespace {

using Decide2564Fn = int (WINAPI *)(int, ULONG_PTR, DWORD, BOOL, BOOL);
using Decide2567Fn = ULONG_PTR (WINAPI *)(int, ULONG_PTR, DWORD, ULONG_PTR,
    ULONG_PTR, ULONG_PTR*, ULONG_PTR*, DWORD*);
using GetStageFn = int (WINAPI *)();
using ResetFn = void (WINAPI *)();

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("ORDINAL_PAIR_TEST_EXIT=1\n");
    return 1;
}

template <typename Fn>
Fn LoadExport(HMODULE module, const char* name)
{
    FARPROC proc = GetProcAddress(module, name);
    if (proc == nullptr) {
        std::printf("MISSING_EXPORT=%s\n", name);
        return nullptr;
    }
    Fn fn = nullptr;
    std::memcpy(&fn, &proc, sizeof(fn));
    return fn;
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA("wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    Decide2564Fn decide2564 = LoadExport<Decide2564Fn>(hooks,
        "Wrp81DecideOrdinal2564Stage");
    if (decide2564 == nullptr) {
        return Fail("missing Wrp81DecideOrdinal2564Stage");
    }
    Decide2567Fn decide2567 = LoadExport<Decide2567Fn>(hooks,
        "Wrp81DecideOrdinal2567");
    if (decide2567 == nullptr) {
        return Fail("missing Wrp81DecideOrdinal2567");
    }
    GetStageFn getStage = LoadExport<GetStageFn>(hooks,
        "Wrp81GetOrdinalPairStage");
    if (getStage == nullptr) {
        return Fail("missing Wrp81GetOrdinalPairStage");
    }
    ResetFn reset = LoadExport<ResetFn>(hooks,
        "Wrp81ResetOrdinalPairState");
    if (reset == nullptr) {
        return Fail("missing Wrp81ResetOrdinalPairState");
    }
    std::printf("ORDINAL_PAIR_EXPORT_OK=1\n");

    reset();
    if (getStage() != 0) {
        return Fail("initial stage");
    }

    if (decide2564(0, 0, ERROR_INVALID_PARAMETER, TRUE, TRUE) != 1) {
        return Fail("2564 err87 real available activates emulation");
    }
    if (decide2564(0, 0, ERROR_INVALID_PARAMETER, TRUE, FALSE) != 1) {
        return Fail("2564 absent ordinal activates emulation");
    }
    if (decide2564(0, 1, 0, TRUE, TRUE) != 2) {
        return Fail("2564 real success");
    }
    if (decide2564(0, 0, ERROR_INVALID_PARAMETER, FALSE, TRUE) != 0) {
        return Fail("2564 non-WME caller keeps prior stage");
    }

    ULONG_PTR storedMask = 0;
    ULONG_PTR storedFlags = 0;
    DWORD outError = 0xFFFFFFFFu;
    ULONG_PTR result = decide2567(0, 1, 0, 0xFF, 0x41, &storedMask,
        &storedFlags, &outError);
    if (result != 0 || outError != 5023) {
        return Fail("2567 before registration fails with ERROR_INVALID_STATE");
    }

    storedMask = 0;
    storedFlags = 0;
    outError = 0xFFFFFFFFu;
    result = decide2567(1, 0, 0, 0xFF, 0x41, &storedMask,
        &storedFlags, &outError);
    if (result != 1 || outError != 0 || storedMask != 0xFF ||
        storedFlags != 0x41) {
        return Fail("2567 emulated registration stores mask and flags");
    }

    storedMask = 0;
    storedFlags = 0;
    outError = 0xFFFFFFFFu;
    result = decide2567(2, 1, 0, 0xFF, 0x41, &storedMask,
        &storedFlags, &outError);
    if (result != 1 || outError != 0) {
        return Fail("2567 real registration forwards real success");
    }

    std::printf("ORDINAL_PAIR_DECISIONS_OK=1\n");
    std::printf("ORDINAL_PAIR_TEST_EXIT=0\n");
    return 0;
}
