#include <windows.h>
#include <uxtheme.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

// The test lives in tools\ beside the repository root. Resolve wrp81.dll from the
// directory holding this executable, then from its parent, so the tool works from any
// checkout location instead of a hardcoded absolute path.
std::wstring ExeDirectory() {
    wchar_t buffer[MAX_PATH] = {};
    const DWORD length = GetModuleFileNameW(nullptr, buffer, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        return std::wstring();
    }
    std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::wstring ResolveBesideExe(const wchar_t* name) {
    const std::wstring directory = ExeDirectory();
    if (directory.empty()) {
        return std::wstring(name);
    }
    const std::wstring local = directory + L"\\" + name;
    if (GetFileAttributesW(local.c_str()) != INVALID_FILE_ATTRIBUTES) {
        return local;
    }
    const size_t slash = directory.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        const std::wstring parent = directory.substr(0, slash) + L"\\" + name;
        if (GetFileAttributesW(parent.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return parent;
        }
    }
    return std::wstring(name);
}

int g_failures = 0;

void Check(bool condition, const char* name, HRESULT hr = S_OK) {
    if (condition) {
        std::printf("PASS %s\n", name);
        return;
    }
    std::printf("FAIL %s hr=0x%08lX\n", name, static_cast<unsigned long>(hr));
    ++g_failures;
}

using ThemeInstallFn = BOOL (WINAPI *)(HMODULE);
using FmtPartSize = size_t (WINAPI *)(const wchar_t*, void*, int, int, int,
    long, int, int, unsigned long, char*, size_t);
using FmtMargins = size_t (WINAPI *)(const wchar_t*, void*, int, int, int,
    long, int, int, int, int, unsigned long, char*, size_t);
using FmtColor = size_t (WINAPI *)(const wchar_t*, void*, int, int, int,
    unsigned long, char*, size_t);
using FmtDrawThemeText = size_t (WINAPI *)(const wchar_t*, void*, int, int,
    const wchar_t*, unsigned long, long, char*, size_t);
using FmtDrawThemeTextEx = size_t (WINAPI *)(const wchar_t*, void*, int, int,
    unsigned long, void*, long, char*, size_t);
using FmtOpenThemeData = size_t (WINAPI *)(const wchar_t*, void*, void*,
    unsigned long, char*, size_t);
using FmtSetWindowPos = size_t (WINAPI *)(const wchar_t*, void*, int, int,
    int, int, unsigned long, int, unsigned long, char*, size_t);
using FmtMoveWindow = size_t (WINAPI *)(const wchar_t*, void*, int, int, int,
    int, int, int, unsigned long, char*, size_t);

using ShimSizeFn = BOOL (WINAPI *)(const wchar_t*, int, long, int*, int*, long*);
using ShimMarginsFn = BOOL (WINAPI *)(const wchar_t*, int, long, int*, int*, int*, int*, long*);
using ApVisualWidthShimFn = BOOL (WINAPI *)(long, int, int*);
using OptionalMissingFn = BOOL (WINAPI *)(const char*, const char*);

using VehFormatFn = int (WINAPI *)(unsigned long code, unsigned long long rip,
    unsigned long long moduleOffset, unsigned long long rcxReg, unsigned long long raxReg,
    unsigned long long rsiReg, unsigned long long r12Reg, unsigned long long r13Reg,
    unsigned int r14d, char* out, unsigned int outCap);

using VehShouldCaptureFn = BOOL (WINAPI *)(unsigned long code, unsigned int seenCount, unsigned int maxCount);
using VehFormatExFn = int (WINAPI *)(unsigned long code, const char* moduleName,
    unsigned long long moduleOffset, unsigned long long rip, unsigned long long rsp,
    unsigned long long rcxReg, unsigned long long raxReg, unsigned long long rsiReg,
    unsigned long long r12Reg, unsigned long long r13Reg, unsigned int r14d,
    const unsigned long long* stackWords, unsigned int stackWordCount,
    char* out, unsigned int outCap);
using SehPolicyFn = int (WINAPI *)(unsigned long code, unsigned int seenCount, unsigned int maxCount);
using TwinuiLoopFmtFn = int (WINAPI *)(unsigned long long rcxReg, unsigned long long vptr,
    int vptrReadable, unsigned long long rsiReg, unsigned long long r12Reg,
    unsigned long long r13Reg, unsigned int r14d, char* out, unsigned int outCap);
using TwinuiLoopFmtExFn = int (WINAPI *)(unsigned int ripOff, unsigned long long rcxReg,
    unsigned long long raxReg, unsigned long long vptr, int vptrReadable,
    unsigned long long rsiReg, unsigned long long r12Reg, unsigned long long r13Reg,
    unsigned int r14d, char* out, unsigned int outCap);
using TwinuiLoopRangeFn = BOOL (WINAPI *)(unsigned int ripOff);
using TwinuiLoopBytesFn = BOOL (WINAPI *)(const unsigned char* bytes, unsigned int len);
using Dr7EnableFn = unsigned long long (WINAPI *)(unsigned long long dr7);
using Dr7DisableFn = unsigned long long (WINAPI *)(unsigned long long dr7);
using Dr6HitFn = BOOL (WINAPI *)(unsigned long long dr6);
using GuardTripwireFn = BOOL (WINAPI *)(unsigned long code, unsigned long long rip,
    unsigned long long pageBase, unsigned long long pageSize);
using RearmGuardFn = BOOL (WINAPI *)(int isDr0Hit, long logs, long maxLogs);
using TripwireLogFn = BOOL (WINAPI *)(int inRange, long logs, long maxLogs);
using GuardTripwirePolicyFn = BOOL (WINAPI *)(int inRange, long inRangeLogs, long inRangeMax,
    long outSampleLogs, long outSampleMax);
using ArmThreadSnapshotFn = BOOL (WINAPI *)(unsigned long currentTid, unsigned long candidateTid);
using GuardTripwireFmtFn = int (WINAPI *)(unsigned long long rip, unsigned int off, int inRange,
    long logs, unsigned long long rcxReg, unsigned long long raxReg, unsigned long long vptr,
    int vptrReadable, unsigned long long rsiReg, unsigned long long r12Reg,
    unsigned long long r13Reg, unsigned int r14d, char* out, unsigned int outCap);
using TwinuiLoopArrayCountFn = BOOL (WINAPI *)(unsigned long long beginPtr, unsigned long long endPtr,
    int beginReadable, int endReadable, long long* outCount);
using TwinuiLoopSummaryFmtFn = int (WINAPI *)(long totalGuardHits, long totalOutOfRangeHits, long totalRearms,
    long inRangeLogs, unsigned long long r13, unsigned long long beginPtr, unsigned long long endPtr,
    int beginReadable, int endReadable, char* out, unsigned int outCap);

using TwinuiLoopArrayShouldSampleFn = BOOL (WINAPI *)(int beginReadable, int endReadable,
    unsigned long long beginPtr, unsigned long long endPtr, long long* outElems);
using TwinuiLoopArraySampleFmtFn = int (WINAPI *)(unsigned long long r13,
    unsigned long long beginPtr, unsigned long long endPtr, long long elems,
    unsigned int sampleCount,
    const unsigned long long* elemPtrs, const int* elemPtrReadable,
    const unsigned long long* vptrs, const int* vptrReadable,
    char* out, unsigned int outCap);

using TwinuiLoopArrayRangePlausibleFn = BOOL (WINAPI *)(int beginReadable, int endReadable,
    unsigned long long beginPtr, unsigned long long endPtr, long long* outElems);

using TwinuiR13NonTrivialFn = BOOL (WINAPI *)(unsigned long long r13);
using TwinuiR13CandidateFmtFn = int (WINAPI *)(unsigned long long r13, unsigned int off, int inRange,
    int beginReadable, unsigned long long beginPtr, int endReadable, unsigned long long endPtr,
    char* out, unsigned int outCap);

using TwinuiThreadAttachShouldArmDr0Fn = BOOL (WINAPI *)(int probeArmed, unsigned long long target);
using TwinuiThreadArmSummaryFmtFn = int (WINAPI *)(long newThreadsArmed, long dr0Failures, int guardArmed, char* out, unsigned int outCap);

using TwinuiLoopContextShouldLogFn = BOOL (WINAPI *)(int inRange, int r13NonTrivial, int arrayReadable);
using TwinuiLoopContextFmtFn = int (WINAPI *)(unsigned long long r13, unsigned int off, int inRange,
    int beginReadable, unsigned long long beginPtr, int endReadable, unsigned long long endPtr,
    unsigned long long slotRva, unsigned long long slotValue,
    char* out, unsigned int outCap);

using TwinuiLoopElementShouldSkipFn = BOOL (WINAPI *)(int inRange, unsigned long long elementPtr, int elementReadable, int vptrReadable, unsigned long long vptr);
using TwinuiLoopHoldUpFmtFn = int (WINAPI *)(unsigned long long r13, unsigned int off, unsigned long long elementPtr, int elementReadable, unsigned long long vptr, int vptrReadable, char* out, unsigned int outCap);

using ShellHookRegisterFmtFn = int (WINAPI *)(unsigned long long hwnd, int ret, unsigned long err, char* out, unsigned int outCap);
using SetTaskmanWindowFmtFn = int (WINAPI *)(unsigned long long hwnd, int ret, unsigned long err, char* out, unsigned int outCap);
using ChangeWindowMessageFilterExFmtFn = int (WINAPI *)(unsigned long long hwnd, unsigned int msg, unsigned long action, int ret, unsigned long err, char* out, unsigned int outCap);

using IatHookStatusFmtFn = int (WINAPI *)(const char* name, int hooked, char* out, unsigned int outCap);
using ShouldLogGetProcAddressNameFn = int (WINAPI *)(const char* name);
using GetProcAddressLookupFmtFn = int (WINAPI *)(const char* procName, unsigned long long moduleBase, unsigned long long ret, unsigned long err, char* out, unsigned int outCap);

using ModuleIatStatusFmtFn = int (WINAPI *)(const char* moduleName, const char* apiName, int hooked, char* out, unsigned int outCap);
using ShouldProbeShellHookModuleFn = int (WINAPI *)(const wchar_t* baseName);

using PreloadedProbeFmtFn = int (WINAPI *)(const char* moduleName, int found, char* out, unsigned int outCap);

using ShellHookCallerFmtFn = int (WINAPI *)(const char* apiName, unsigned long long hwnd, int ret,
    unsigned long err, unsigned long long callerAddr, unsigned long long moduleBase,
    const char* moduleName, char* out, unsigned int outCap);
using ResolveAddressModuleFn = int (WINAPI *)(unsigned long long addr, char* nameOut,
    unsigned int nameCap, unsigned long long* baseOut);
using ShellHookNotifyFmtFn = int (WINAPI *)(unsigned long long hwnd, unsigned int msg,
    unsigned long long wp, unsigned long long lp, char* out, unsigned int outCap);
using NotepadSetFn = void (WINAPI *)(unsigned long long hwnd);
using NotepadMatchFn = BOOL (WINAPI *)(unsigned long long hwnd);
using WindowBandFmtFn = int (WINAPI *)(unsigned long long callerRva,
    const char* callerModule, unsigned long long hwnd, int ret, long long band,
    char* out, unsigned int outCap);

using GetThemeColorFn = HRESULT (WINAPI *)(HTHEME, int, int, int, COLORREF*);
using ForwardGetThemeColorFn = HRESULT (WINAPI *)(GetThemeColorFn, HTHEME,
    int, int, int, COLORREF*);

struct GetThemeColorMockState {
    int calls;
    HTHEME hTheme;
    int iPartId;
    int iStateId;
    int iPropId;
    COLORREF* pColor;
    HRESULT result;
    bool writeColor;
    COLORREF color;
};

GetThemeColorMockState g_getThemeColorMock = {};

HRESULT WINAPI MockGetThemeColor(HTHEME hTheme, int iPartId, int iStateId,
    int iPropId, COLORREF* pColor) noexcept {
    ++g_getThemeColorMock.calls;
    g_getThemeColorMock.hTheme = hTheme;
    g_getThemeColorMock.iPartId = iPartId;
    g_getThemeColorMock.iStateId = iStateId;
    g_getThemeColorMock.iPropId = iPropId;
    g_getThemeColorMock.pColor = pColor;
    if (g_getThemeColorMock.writeColor && pColor != nullptr) {
        *pColor = g_getThemeColorMock.color;
    }
    return g_getThemeColorMock.result;
}

void ResetGetThemeColorMock(HRESULT result) {
    g_getThemeColorMock.calls = 0;
    g_getThemeColorMock.hTheme = nullptr;
    g_getThemeColorMock.iPartId = 0;
    g_getThemeColorMock.iStateId = 0;
    g_getThemeColorMock.iPropId = 0;
    g_getThemeColorMock.pColor = nullptr;
    g_getThemeColorMock.result = result;
    g_getThemeColorMock.writeColor = false;
    g_getThemeColorMock.color = 0;
}

void ModuleResolveAnchor() {}

using TwinuiLoopHoldUpShouldRearmGuardFn = BOOL (WINAPI *)(int skipped);
using SeqMarkerFn = int (WINAPI *)(const char* phase, unsigned long pid, unsigned long tid,
    const char* status, int flushed, char* out, unsigned int outCap);

} // namespace

int main() {
    const std::wstring dllPath = ResolveBesideExe(L"wrp81.dll");
    HMODULE dll = LoadLibraryW(dllPath.c_str());
    Check(dll != nullptr, "load-dll", HRESULT_FROM_WIN32(GetLastError()));
    if (dll == nullptr) {
        std::printf("RESULT failures=%d\n", g_failures);
        return 1;
    }

    FARPROC rawThemeInstall = GetProcAddress(dll, "Wrp81InstallThemeLayoutProbe");
    ThemeInstallFn themeInstall = nullptr;
    std::memcpy(&themeInstall, &rawThemeInstall, sizeof(themeInstall));
    Check(themeInstall != nullptr, "theme-layout-install-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawFmtPartSize = GetProcAddress(dll, "Wrp81FormatThemePartSizeDiagnostic");
    FmtPartSize fmtPartSize = nullptr;
    std::memcpy(&fmtPartSize, &rawFmtPartSize, sizeof(fmtPartSize));
    Check(fmtPartSize != nullptr, "fmt-part-size-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawFmtMargins = GetProcAddress(dll, "Wrp81FormatThemeMarginsDiagnostic");
    FmtMargins fmtMargins = nullptr;
    std::memcpy(&fmtMargins, &rawFmtMargins, sizeof(fmtMargins));
    Check(fmtMargins != nullptr, "fmt-margins-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawFmtColor = GetProcAddress(dll, "Wrp81FormatThemeColorDiagnostic");
    FmtColor fmtColor = nullptr;
    std::memcpy(&fmtColor, &rawFmtColor, sizeof(fmtColor));
    Check(fmtColor != nullptr, "fmt-color-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawForwardGetThemeColor = GetProcAddress(dll, "Wrp81ForwardGetThemeColor");
    ForwardGetThemeColorFn forwardGetThemeColor = nullptr;
    std::memcpy(&forwardGetThemeColor, &rawForwardGetThemeColor,
        sizeof(forwardGetThemeColor));
    Check(forwardGetThemeColor != nullptr, "forward-get-theme-color-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    if (forwardGetThemeColor != nullptr) {
        const HTHEME expectedTheme =
            reinterpret_cast<HTHEME>(static_cast<ULONG_PTR>(0x0000000000020008ull));
        COLORREF color = 0x00DEADBEEFul;
        ResetGetThemeColorMock(E_FAIL);
        HRESULT hr = forwardGetThemeColor(&MockGetThemeColor, expectedTheme,
            5, 0, 1627, nullptr);
        Check(hr == E_POINTER, "forward-get-theme-color-null-color-e-pointer", hr);
        Check(g_getThemeColorMock.calls == 0,
            "forward-get-theme-color-null-color-does-not-call-real");

        ResetGetThemeColorMock(E_FAIL);
        hr = forwardGetThemeColor(nullptr, expectedTheme, 5, 0, 1627, &color);
        Check(hr == E_FAIL, "forward-get-theme-color-null-real-e-fail", hr);
        Check(g_getThemeColorMock.calls == 0,
            "forward-get-theme-color-null-real-does-not-call");
        Check(color == 0x00DEADBEEFul,
            "forward-get-theme-color-null-real-leaves-color");

        ResetGetThemeColorMock(S_OK);
        g_getThemeColorMock.writeColor = true;
        g_getThemeColorMock.color = 0x00123456ul;
        color = CLR_INVALID;
        hr = forwardGetThemeColor(&MockGetThemeColor, expectedTheme, 5, 0, 1627,
            &color);
        Check(hr == S_OK, "forward-get-theme-color-success-hresult", hr);
        Check(g_getThemeColorMock.calls == 1,
            "forward-get-theme-color-success-calls-real-once");
        Check(g_getThemeColorMock.hTheme == expectedTheme &&
            g_getThemeColorMock.iPartId == 5 &&
            g_getThemeColorMock.iStateId == 0 &&
            g_getThemeColorMock.iPropId == 1627,
            "forward-get-theme-color-success-forwards-inputs");
        Check(g_getThemeColorMock.pColor == &color,
            "forward-get-theme-color-success-forwards-fifth-argument");
        Check(color == 0x00123456ul,
            "forward-get-theme-color-success-propagates-output-color");

        ResetGetThemeColorMock(E_INVALIDARG);
        color = 0x00ABCDEFul;
        hr = forwardGetThemeColor(&MockGetThemeColor, expectedTheme, 5, 0, 1627,
            &color);
        Check(hr == E_INVALIDARG, "forward-get-theme-color-propagates-failure", hr);
        Check(g_getThemeColorMock.calls == 1,
            "forward-get-theme-color-failure-calls-real-once");
        Check(color == 0x00ABCDEFul,
            "forward-get-theme-color-failure-does-not-overwrite-color");
    }

    FARPROC rawFmtDrawText = GetProcAddress(dll, "Wrp81FormatDrawThemeTextDiagnostic");
    FmtDrawThemeText fmtDrawText = nullptr;
    std::memcpy(&fmtDrawText, &rawFmtDrawText, sizeof(fmtDrawText));
    Check(fmtDrawText != nullptr, "fmt-draw-theme-text-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawFmtDrawTextEx = GetProcAddress(dll, "Wrp81FormatDrawThemeTextExDiagnostic");
    FmtDrawThemeTextEx fmtDrawTextEx = nullptr;
    std::memcpy(&fmtDrawTextEx, &rawFmtDrawTextEx, sizeof(fmtDrawTextEx));
    Check(fmtDrawTextEx != nullptr, "fmt-draw-theme-text-ex-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawFmtOpen = GetProcAddress(dll, "Wrp81FormatOpenThemeDataDiagnostic");
    FmtOpenThemeData fmtOpen = nullptr;
    std::memcpy(&fmtOpen, &rawFmtOpen, sizeof(fmtOpen));
    Check(fmtOpen != nullptr, "fmt-open-theme-data-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawFmtSetPos = GetProcAddress(dll, "Wrp81FormatSetWindowPosDiagnostic");
    FmtSetWindowPos fmtSetPos = nullptr;
    std::memcpy(&fmtSetPos, &rawFmtSetPos, sizeof(fmtSetPos));
    Check(fmtSetPos != nullptr, "fmt-set-window-pos-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawFmtMove = GetProcAddress(dll, "Wrp81FormatMoveWindowDiagnostic");
    FmtMoveWindow fmtMove = nullptr;
    std::memcpy(&fmtMove, &rawFmtMove, sizeof(fmtMove));
    Check(fmtMove != nullptr, "fmt-move-window-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawShimSize = GetProcAddress(dll, "Wrp81TaskBand2Part13ShimSize");
    ShimSizeFn shimSize = nullptr;
    std::memcpy(&shimSize, &rawShimSize, sizeof(shimSize));
    Check(shimSize != nullptr, "shim-size-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawShimMargins = GetProcAddress(dll, "Wrp81TaskBand2Part13ShimMargins");
    ShimMarginsFn shimMargins = nullptr;
    std::memcpy(&shimMargins, &rawShimMargins, sizeof(shimMargins));
    Check(shimMargins != nullptr, "shim-margins-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawApVisualWidth = GetProcAddress(dll, "Wrp81ApVisualSlot38ShouldShimStartWidth");
    ApVisualWidthShimFn apVisualWidthShim = nullptr;
    std::memcpy(&apVisualWidthShim, &rawApVisualWidth, sizeof(apVisualWidthShim));
    Check(apVisualWidthShim != nullptr, "apvisual-slot38-width-shim-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawOptionalMissing = GetProcAddress(dll, "Wrp81ThemeLayoutProbeImportOptional");
    OptionalMissingFn optionalMissing = nullptr;
    std::memcpy(&optionalMissing, &rawOptionalMissing, sizeof(optionalMissing));
    Check(optionalMissing != nullptr, "theme-layout-optional-import-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawVehFmt = GetProcAddress(dll, "Wrp81FormatTwinuiCrashVehContext");
    VehFormatFn vehFmt = nullptr;
    std::memcpy(&vehFmt, &rawVehFmt, sizeof(vehFmt));
    Check(vehFmt != nullptr, "veh-crash-context-format-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawVehShould = GetProcAddress(dll, "Wrp81VehShouldCaptureCrash");
    VehShouldCaptureFn vehShould = nullptr;
    std::memcpy(&vehShould, &rawVehShould, sizeof(vehShould));
    Check(vehShould != nullptr, "veh-should-capture-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawVehFmtEx = GetProcAddress(dll, "Wrp81FormatCrashVehContextEx");
    VehFormatExFn vehFmtEx = nullptr;
    std::memcpy(&vehFmtEx, &rawVehFmtEx, sizeof(vehFmtEx));
    Check(vehFmtEx != nullptr, "veh-format-ex-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawSehPolicy = GetProcAddress(dll, "Wrp81SehCrashDisposition");
    SehPolicyFn sehPolicy = nullptr;
    std::memcpy(&sehPolicy, &rawSehPolicy, sizeof(sehPolicy));
    Check(sehPolicy != nullptr, "seh-crash-disposition-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawLoopFmt = GetProcAddress(dll, "Wrp81FormatTwinuiLoopProbe");
    TwinuiLoopFmtFn loopFmt = nullptr;
    std::memcpy(&loopFmt, &rawLoopFmt, sizeof(loopFmt));
    Check(loopFmt != nullptr, "twinui-loop-probe-format-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawLoopFmtEx = GetProcAddress(dll, "Wrp81FormatTwinuiLoopProbeEx");
    TwinuiLoopFmtExFn loopFmtEx = nullptr;
    std::memcpy(&loopFmtEx, &rawLoopFmtEx, sizeof(loopFmtEx));
    Check(loopFmtEx != nullptr, "twinui-loop-probe-format-ex-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawLoopRange = GetProcAddress(dll, "Wrp81TwinuiLoopProbeOffsetInRange");
    TwinuiLoopRangeFn loopRange = nullptr;
    std::memcpy(&loopRange, &rawLoopRange, sizeof(loopRange));
    Check(loopRange != nullptr, "twinui-loop-probe-range-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawDr7Enable = GetProcAddress(dll, "Wrp81Dr7EnableLocalDr0");
    Dr7EnableFn dr7Enable = nullptr;
    std::memcpy(&dr7Enable, &rawDr7Enable, sizeof(dr7Enable));
    Check(dr7Enable != nullptr, "dr7-enable-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawDr7Disable = GetProcAddress(dll, "Wrp81Dr7DisableLocalDr0");
    Dr7DisableFn dr7Disable = nullptr;
    std::memcpy(&dr7Disable, &rawDr7Disable, sizeof(dr7Disable));
    Check(dr7Disable != nullptr, "dr7-disable-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawDr6Hit = GetProcAddress(dll, "Wrp81Dr6IsDr0Hit");
    Dr6HitFn dr6Hit = nullptr;
    std::memcpy(&dr6Hit, &rawDr6Hit, sizeof(dr6Hit));
    Check(dr6Hit != nullptr, "dr6-dr0-hit-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawGuardTripwire = GetProcAddress(dll, "Wrp81TwinuiLoopProbeIsGuardTripwireHit");
    GuardTripwireFn guardTripwire = nullptr;
    std::memcpy(&guardTripwire, &rawGuardTripwire, sizeof(guardTripwire));
    Check(guardTripwire != nullptr, "guard-tripwire-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawRearmGuard = GetProcAddress(dll, "Wrp81TwinuiLoopProbeShouldRearmGuard");
    RearmGuardFn rearmGuard = nullptr;
    std::memcpy(&rearmGuard, &rawRearmGuard, sizeof(rearmGuard));
    Check(rearmGuard != nullptr, "guard-rearm-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawTripwireLog = GetProcAddress(dll, "Wrp81TwinuiLoopProbeShouldLogTripwire");
    TripwireLogFn tripwireLog = nullptr;
    std::memcpy(&tripwireLog, &rawTripwireLog, sizeof(tripwireLog));
    Check(tripwireLog != nullptr, "tripwire-log-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawGuardPolicy = GetProcAddress(dll, "Wrp81TwinuiLoopProbeShouldLogGuardTripwire");
    GuardTripwirePolicyFn guardPolicy = nullptr;
    std::memcpy(&guardPolicy, &rawGuardPolicy, sizeof(guardPolicy));
    Check(guardPolicy != nullptr, "guard-tripwire-policy-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawArmThread = GetProcAddress(dll, "Wrp81TwinuiLoopProbeShouldArmThreadSnapshot");
    ArmThreadSnapshotFn armThread = nullptr;
    std::memcpy(&armThread, &rawArmThread, sizeof(armThread));
    Check(armThread != nullptr, "guard-arm-thread-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawGuardFmt = GetProcAddress(dll, "Wrp81FormatTwinuiGuardTripwireHit");
    GuardTripwireFmtFn guardFmt = nullptr;
    std::memcpy(&guardFmt, &rawGuardFmt, sizeof(guardFmt));
    Check(guardFmt != nullptr, "guard-tripwire-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawArrayCount = GetProcAddress(dll, "Wrp81TwinuiLoopArrayElementCount");
    TwinuiLoopArrayCountFn arrayCount = nullptr;
    std::memcpy(&arrayCount, &rawArrayCount, sizeof(arrayCount));
    Check(arrayCount != nullptr, "twinui-loop-array-count-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawLoopSummary = GetProcAddress(dll, "Wrp81FormatTwinuiLoopProbeSummary");
    TwinuiLoopSummaryFmtFn loopSummary = nullptr;
    std::memcpy(&loopSummary, &rawLoopSummary, sizeof(loopSummary));
    Check(loopSummary != nullptr, "twinui-loop-summary-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawArrayShouldSample = GetProcAddress(dll, "Wrp81TwinuiLoopArrayShouldSample");
    TwinuiLoopArrayShouldSampleFn arrayShouldSample = nullptr;
    std::memcpy(&arrayShouldSample, &rawArrayShouldSample, sizeof(arrayShouldSample));
    Check(arrayShouldSample != nullptr, "twinui-loop-array-should-sample-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawArrayRangePlausible = GetProcAddress(dll, "Wrp81TwinuiLoopArrayRangePlausible");
    TwinuiLoopArrayRangePlausibleFn arrayRangePlausible = nullptr;
    std::memcpy(&arrayRangePlausible, &rawArrayRangePlausible, sizeof(arrayRangePlausible));
    Check(arrayRangePlausible != nullptr, "twinui-loop-array-range-plausible-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawR13NonTrivial = GetProcAddress(dll, "Wrp81TwinuiLoopR13IsNonTrivialCanonical");
    TwinuiR13NonTrivialFn r13NonTrivial = nullptr;
    std::memcpy(&r13NonTrivial, &rawR13NonTrivial, sizeof(r13NonTrivial));
    Check(r13NonTrivial != nullptr, "twinui-r13-nontrivial-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawR13CandFmt = GetProcAddress(dll, "Wrp81FormatTwinuiR13CandidateLine");
    TwinuiR13CandidateFmtFn r13CandFmt = nullptr;
    std::memcpy(&r13CandFmt, &rawR13CandFmt, sizeof(r13CandFmt));
    Check(r13CandFmt != nullptr, "twinui-r13-candidate-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawThreadAttachShouldArm = GetProcAddress(dll, "Wrp81TwinuiThreadAttachShouldArmDr0");
    TwinuiThreadAttachShouldArmDr0Fn threadAttachShouldArm = nullptr;
    std::memcpy(&threadAttachShouldArm, &rawThreadAttachShouldArm, sizeof(threadAttachShouldArm));
    Check(threadAttachShouldArm != nullptr, "twinui-thread-attach-should-arm-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawThreadArmSummaryFmt = GetProcAddress(dll, "Wrp81FormatTwinuiThreadArmSummary");
    TwinuiThreadArmSummaryFmtFn threadArmSummaryFmt = nullptr;
    std::memcpy(&threadArmSummaryFmt, &rawThreadArmSummaryFmt, sizeof(threadArmSummaryFmt));
    Check(threadArmSummaryFmt != nullptr, "twinui-thread-arm-summary-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawLoopContextShouldLog = GetProcAddress(dll, "Wrp81TwinuiLoopContextShouldLog");
    TwinuiLoopContextShouldLogFn loopContextShouldLog = nullptr;
    std::memcpy(&loopContextShouldLog, &rawLoopContextShouldLog, sizeof(loopContextShouldLog));
    Check(loopContextShouldLog != nullptr, "twinui-loop-context-should-log-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawLoopContextFmt = GetProcAddress(dll, "Wrp81FormatTwinuiLoopContextLine");
    TwinuiLoopContextFmtFn loopContextFmt = nullptr;
    std::memcpy(&loopContextFmt, &rawLoopContextFmt, sizeof(loopContextFmt));
    Check(loopContextFmt != nullptr, "twinui-loop-context-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawShouldSkip = GetProcAddress(dll, "Wrp81TwinuiLoopElementShouldSkip");
    TwinuiLoopElementShouldSkipFn shouldSkip = nullptr;
    std::memcpy(&shouldSkip, &rawShouldSkip, sizeof(shouldSkip));
    Check(shouldSkip != nullptr, "twinui-loop-element-should-skip-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawHoldUpFmt = GetProcAddress(dll, "Wrp81FormatTwinuiLoopHoldUpLine");
    TwinuiLoopHoldUpFmtFn holdUpFmt = nullptr;
    std::memcpy(&holdUpFmt, &rawHoldUpFmt, sizeof(holdUpFmt));
    Check(holdUpFmt != nullptr, "twinui-loop-holdup-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawHoldUpRearm = GetProcAddress(dll, "Wrp81TwinuiLoopHoldUpShouldRearmGuard");
    TwinuiLoopHoldUpShouldRearmGuardFn holdUpRearm = nullptr;
    std::memcpy(&holdUpRearm, &rawHoldUpRearm, sizeof(holdUpRearm));
    Check(holdUpRearm != nullptr, "twinui-loop-holdup-rearm-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawShellHookReg = GetProcAddress(dll, "Wrp81FormatRegisterShellHookWindowLine");
    ShellHookRegisterFmtFn shellHookReg = nullptr;
    std::memcpy(&shellHookReg, &rawShellHookReg, sizeof(shellHookReg));
    Check(shellHookReg != nullptr, "shellhook-register-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawSetTaskman = GetProcAddress(dll, "Wrp81FormatSetTaskmanWindowLine");
    SetTaskmanWindowFmtFn setTaskman = nullptr;
    std::memcpy(&setTaskman, &rawSetTaskman, sizeof(setTaskman));
    Check(setTaskman != nullptr, "settaskman-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawCwmf = GetProcAddress(dll, "Wrp81FormatChangeWindowMessageFilterExLine");
    ChangeWindowMessageFilterExFmtFn cwmf = nullptr;
    std::memcpy(&cwmf, &rawCwmf, sizeof(cwmf));
    Check(cwmf != nullptr, "cwmfex-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawIatStatus = GetProcAddress(dll, "Wrp81FormatIatHookStatusLine");
    IatHookStatusFmtFn iatStatus = nullptr;
    std::memcpy(&iatStatus, &rawIatStatus, sizeof(iatStatus));
    Check(iatStatus != nullptr, "iat-hook-status-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawGpaShouldLog = GetProcAddress(dll, "Wrp81ShouldLogGetProcAddressName");
    ShouldLogGetProcAddressNameFn gpaShouldLog = nullptr;
    std::memcpy(&gpaShouldLog, &rawGpaShouldLog, sizeof(gpaShouldLog));
    Check(gpaShouldLog != nullptr, "getprocaddress-should-log-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawGpaFmt = GetProcAddress(dll, "Wrp81FormatGetProcAddressLookupLine");
    GetProcAddressLookupFmtFn gpaFmt = nullptr;
    std::memcpy(&gpaFmt, &rawGpaFmt, sizeof(gpaFmt));
    Check(gpaFmt != nullptr, "getprocaddress-lookup-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawModIat = GetProcAddress(dll, "Wrp81FormatModuleIatStatusLine");
    ModuleIatStatusFmtFn modIat = nullptr;
    std::memcpy(&modIat, &rawModIat, sizeof(modIat));
    Check(modIat != nullptr, "module-iat-status-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawProbeMod = GetProcAddress(dll, "Wrp81ShouldProbeShellHookModuleW");
    ShouldProbeShellHookModuleFn probeMod = nullptr;
    std::memcpy(&probeMod, &rawProbeMod, sizeof(probeMod));
    Check(probeMod != nullptr, "should-probe-shellhook-module-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawPreloadFmt = GetProcAddress(dll, "Wrp81FormatPreloadedModuleProbeLine");
    PreloadedProbeFmtFn preloadFmt = nullptr;
    std::memcpy(&preloadFmt, &rawPreloadFmt, sizeof(preloadFmt));
    Check(preloadFmt != nullptr, "preload-probe-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawCallerFmt = GetProcAddress(dll, "Wrp81FormatShellHookCallerLine");
    ShellHookCallerFmtFn callerFmt = nullptr;
    std::memcpy(&callerFmt, &rawCallerFmt, sizeof(callerFmt));
    Check(callerFmt != nullptr, "shellhook-caller-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawResolveMod = GetProcAddress(dll, "Wrp81ResolveAddressModule");
    ResolveAddressModuleFn resolveMod = nullptr;
    std::memcpy(&resolveMod, &rawResolveMod, sizeof(resolveMod));
    Check(resolveMod != nullptr, "resolve-address-module-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawArraySampleFmt = GetProcAddress(dll, "Wrp81FormatTwinuiLoopArraySample");
    TwinuiLoopArraySampleFmtFn arraySampleFmt = nullptr;
    std::memcpy(&arraySampleFmt, &rawArraySampleFmt, sizeof(arraySampleFmt));
    Check(arraySampleFmt != nullptr, "twinui-loop-array-sample-format-symbol", HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawLoopBytes = GetProcAddress(dll, "Wrp81TwinuiLoopProbeExpectedBytes");
    TwinuiLoopBytesFn loopBytes = nullptr;
    std::memcpy(&loopBytes, &rawLoopBytes, sizeof(loopBytes));
    Check(loopBytes != nullptr, "twinui-loop-probe-bytes-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawSeq = GetProcAddress(dll, "Wrp81FormatSeqMarker");
    SeqMarkerFn seqFmt = nullptr;
    std::memcpy(&seqFmt, &rawSeq, sizeof(seqFmt));
    Check(seqFmt != nullptr, "seq-marker-format-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    // Formatter content checks (pure; no hooked calls required).
    char fmtBuf[512] = {0};
    if (fmtPartSize != nullptr) {
        const size_t used = fmtPartSize(L"TestClass", nullptr, 7, 3, 0,
            0, 123, 456, 0, fmtBuf, sizeof(fmtBuf));
        Check(used != 0 && std::strstr(fmtBuf, "class=TestClass") != nullptr &&
                  std::strstr(fmtBuf, "iPartId=7") != nullptr &&
                  std::strstr(fmtBuf, "iStateId=3") != nullptr &&
                  std::strstr(fmtBuf, "hr=0x00000000") != nullptr &&
                  std::strstr(fmtBuf, "size=(123,456)") != nullptr,
            "fmt-part-size-content");
    }
    fmtBuf[0] = '\0';
    if (fmtMargins != nullptr) {
        const size_t used = fmtMargins(L"TestClass", nullptr, 4, 2, 42,
            1, 1, 2, 3, 4, 0, fmtBuf, sizeof(fmtBuf));
        Check(used != 0 && std::strstr(fmtBuf, "class=TestClass") != nullptr &&
                  std::strstr(fmtBuf, "iPropId=42") != nullptr &&
                  std::strstr(fmtBuf, "hr=0x00000001") != nullptr &&
                  std::strstr(fmtBuf, "margins=(1,2,3,4)") != nullptr,
            "fmt-margins-content");
    }
    fmtBuf[0] = '\0';
    if (fmtColor != nullptr) {
        const size_t used = fmtColor(L"TestClass", nullptr, 9, 1, 7,
            0xFF0000UL, fmtBuf, sizeof(fmtBuf));
        const bool ok = used != 0 && std::strstr(fmtBuf, "class=TestClass") != nullptr &&
                  std::strstr(fmtBuf, "iPartId=9") != nullptr &&
                  std::strstr(fmtBuf, "iPropId=7") != nullptr &&
                  std::strstr(fmtBuf, "color=0x00FF0000") != nullptr;
        if (!ok) std::printf("DBG color: %s\n", fmtBuf);
        Check(ok, "fmt-color-content");
    }
    fmtBuf[0] = '\0';
    if (fmtDrawText != nullptr) {
        const size_t used = fmtDrawText(L"TestClass", nullptr, 2, 1,
            L"Hello theme", 0x203UL, 0x80004005L, fmtBuf, sizeof(fmtBuf));
        Check(used != 0 && std::strstr(fmtBuf, "class=TestClass") != nullptr &&
                  std::strstr(fmtBuf, "iPartId=2") != nullptr &&
                  std::strstr(fmtBuf, "iStateId=1") != nullptr &&
                  std::strstr(fmtBuf, "text=Hello theme") != nullptr &&
                  std::strstr(fmtBuf, "hr=0x80004005") != nullptr,
            "fmt-draw-theme-text-content");
    }
    fmtBuf[0] = '\0';
    if (fmtDrawTextEx != nullptr) {
        const size_t used = fmtDrawTextEx(L"TestClass", nullptr, 3, 0,
            0x8C24UL, nullptr, 0, fmtBuf, sizeof(fmtBuf));
        Check(used != 0 && std::strstr(fmtBuf, "class=TestClass") != nullptr &&
                  std::strstr(fmtBuf, "iPartId=3") != nullptr &&
                  std::strstr(fmtBuf, "flags=0x00008C24") != nullptr &&
                  std::strstr(fmtBuf, "hr=0x00000000") != nullptr,
            "fmt-draw-theme-text-ex-content");
    }
    fmtBuf[0] = '\0';
    if (fmtOpen != nullptr) {
        const size_t used = fmtOpen(L"Button", reinterpret_cast<void*>(0x11),
            reinterpret_cast<void*>(0x22), 5, fmtBuf, sizeof(fmtBuf));
        Check(used != 0 && std::strstr(fmtBuf, "class=Button") != nullptr &&
                  std::strstr(fmtBuf, "hTheme=0000000000000022") != nullptr &&
                  std::strstr(fmtBuf, "err=5") != nullptr,
            "fmt-open-theme-data-content");
    }
    fmtBuf[0] = '\0';
    if (fmtSetPos != nullptr) {
        const size_t used = fmtSetPos(L"SysPager", reinterpret_cast<void*>(0x31),
            0, 0, 100, 50, 0x00000001UL, 1, 0, fmtBuf, sizeof(fmtBuf));
        Check(used != 0 && std::strstr(fmtBuf, "class=SysPager") != nullptr &&
                  std::strstr(fmtBuf, "rect=(0,0)-(100,50)") != nullptr &&
                  std::strstr(fmtBuf, "flags=0x00000001") != nullptr &&
                  std::strstr(fmtBuf, "-> 1") != nullptr,
            "fmt-set-window-pos-content");
    }
    fmtBuf[0] = '\0';
    if (fmtMove != nullptr) {
        const size_t used = fmtMove(L"TrayClockWClass", reinterpret_cast<void*>(0x41),
            1441, 735, 70, 38, 0, 1, 183, fmtBuf, sizeof(fmtBuf));
        Check(used != 0 && std::strstr(fmtBuf, "class=TrayClockWClass") != nullptr &&
                  std::strstr(fmtBuf, "rect=(1441,735)-(1511,773)") != nullptr &&
                  std::strstr(fmtBuf, "repaint=0") != nullptr &&
                  std::strstr(fmtBuf, "-> 1") != nullptr &&
                  std::strstr(fmtBuf, "err=183") != nullptr,
            "fmt-move-window-content");
    }

    if (shimSize != nullptr) {
        int cx=0, cy=0; long hr=0x80070490L;
        const BOOL applied = shimSize(L"TaskBand2", 13, 0x80070490L, &cx, &cy, &hr);
        Check(applied == TRUE && hr == 0 && cx == 54 && cy == 40,
            "shim-size-taskband2-part13-e_element_not_found");
        cx=1; cy=2; hr=0;
        Check(shimSize(L"TaskBand2", 12, 0x80070490L, &cx, &cy, &hr) == FALSE && hr == 0x80070490L,
            "shim-size-other-part-noop");
        cx=1; cy=2; hr=0;
        Check(shimSize(L"Button", 13, 0x80070490L, &cx, &cy, &hr) == FALSE && hr == 0x80070490L,
            "shim-size-other-class-noop");
        cx=1; cy=2; hr=0;
        Check(shimSize(L"TaskBand2Composited::TaskBand2", 13, 0x80070490L, &cx, &cy, &hr) == TRUE && hr == 0 && cx == 54 && cy == 40,
            "shim-size-composited-taskband2-part13");
    }
    if (shimMargins != nullptr) {
        int l=9,r=9,t=9,b=9; long hr=0x80070490L;
        const BOOL applied = shimMargins(L"TaskBand2", 13, 0x80070490L, &l,&r,&t,&b,&hr);
        Check(applied == TRUE && hr == 0 && l==0 && r==0 && t==0 && b==0,
            "shim-margins-taskband2-part13-e_element_not_found");
        l=1;r=2;t=3;b=4; hr=0;
        Check(shimMargins(L"TaskBand2", 1, 0x80070490L, &l,&r,&t,&b,&hr) == FALSE && hr == 0x80070490L,
            "shim-margins-other-part-noop");
    }

    if (apVisualWidthShim != nullptr) {
        int out = -1;
        // S_OK + width==0 => shim to 54 (Start sizing path fallback).
        Check(apVisualWidthShim(0 /*S_OK*/, 0, &out) == TRUE && out == 54,
            "apvisual-slot38-shim-zero-width-to-54");
        // Non-zero width must be preserved.
        out = -1;
        Check(apVisualWidthShim(0 /*S_OK*/, 80, &out) == FALSE && out == 80,
            "apvisual-slot38-preserve-nonzero-width");
        // Failed HRESULT must not shim.
        out = -1;
        Check(apVisualWidthShim(static_cast<long>(0x80004005L) /*E_FAIL*/, 0, &out) == FALSE && out == 0,
            "apvisual-slot38-no-shim-on-failure");
        // Negative/odd values should not be treated as the zero-width case.
        out = -1;
        Check(apVisualWidthShim(0 /*S_OK*/, -1, &out) == FALSE && out == -1,
            "apvisual-slot38-preserve-negative-width");
    }

    if (optionalMissing != nullptr) {
        // OpenThemeDataEx is not imported by 8.1 explorer.exe; missing it must not
        // fail the probe when all present slots succeed.
        Check(optionalMissing("uxtheme.dll", "OpenThemeDataEx") == TRUE,
            "openthemedataex-import-optional");
        Check(optionalMissing("uxtheme.dll", "OpenThemeData") == FALSE,
            "openthemedata-import-required");
        Check(optionalMissing("user32.dll", "SetWindowPos") == FALSE,
            "setwindowpos-import-required");
    }

    if (vehFmt != nullptr) {
        char buf[512] = {};
        const int n = vehFmt(0xC0000409ul, 0x00007FFFD687BBCFull, 0x3BBCFull,
            0x0000000001111111ull, 0x0000000002222222ull, 0x0000000003333333ull,
            0x0000000004444444ull, 0x0000000005555555ull, 0x26u, buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: veh twinui.pcshell.dll+0x3BBCF code=0xC0000409 rip=0x00007FFFD687BBCF "
            "rcx=0x0000000001111111 rax=0x0000000002222222 rsi=0x0000000003333333 "
            "r12=0x0000000004444444 r13=0x0000000005555555 r14d=0x00000026";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "veh-crash-context-format-content");
        char small[32] = {};
        const int n2 = vehFmt(0xC0000005ul, 0x1ull, 0x2ull, 3ull, 4ull, 5ull, 6ull, 7ull, 8u,
            small, (unsigned)sizeof(small));
        Check(n2 == -1, "veh-crash-context-format-truncates");
    }

    if (vehShould != nullptr) {
        Check(vehShould(0xC0000409ul, 0, 4) == TRUE, "veh-should-capture-fastfail-first");
        Check(vehShould(0xC0000005ul, 3, 4) == TRUE, "veh-should-capture-av-last-slot");
        Check(vehShould(0xC0000005ul, 4, 4) == FALSE, "veh-should-capture-bounded");
        Check(vehShould(0x80000003ul, 0, 4) == FALSE, "veh-should-capture-ignores-other-code");
    }

    if (vehFmtEx != nullptr) {
        const unsigned long long stackWords[3] = {
            0x00007FFFD687BBCFull, 0x00007FF612345678ull, 0x0000000000000001ull
        };
        char buf[1024] = {};
        const int n = vehFmtEx(0xC0000409ul, "ntdll.dll", 0x1234ull,
            0x00007FF900001234ull, 0x0000000000AA0000ull,
            0x0000000001111111ull, 0x0000000002222222ull, 0x0000000003333333ull,
            0x0000000004444444ull, 0x0000000005555555ull, 0x26u,
            stackWords, 3u, buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: veh code=0xC0000409 mod=ntdll.dll+0x1234 rip=0x00007FF900001234 "
            "rsp=0x0000000000AA0000 rcx=0x0000000001111111 rax=0x0000000002222222 "
            "rsi=0x0000000003333333 r12=0x0000000004444444 r13=0x0000000005555555 "
            "r14d=0x00000026 stk[0]=0x00007FFFD687BBCF stk[1]=0x00007FF612345678 "
            "stk[2]=0x0000000000000001";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "veh-crash-context-format-ex-content");
    }

    if (sehPolicy != nullptr) {
        // 0 = EXCEPTION_CONTINUE_SEARCH, 1 = EXCEPTION_EXECUTE_HANDLER
        Check(sehPolicy(0xC0000409ul, 0, 4) == 0, "seh-policy-fastfail-continue-search");
        Check(sehPolicy(0xC0000005ul, 0, 4) == 0, "seh-policy-av-continue-search");
        Check(sehPolicy(0xC0000409ul, 4, 4) == 0, "seh-policy-over-budget-continue-search");
        Check(sehPolicy(0x80000003ul, 0, 4) == 0, "seh-policy-other-continue-search");
    }

    if (loopFmt != nullptr) {
        char buf[512] = {};
        const int n = loopFmt(0x0000000001111111ull, 0x00007FFFD69D0000ull, 1,
            0x0000000003333333ull, 0x0000000004444444ull, 0x0000000005555555ull,
            0x26u, buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: twinui-loop rcx=0x0000000001111111 vptr=0x00007FFFD69D0000 vptrReadable=1 "
            "rsi=0x0000000003333333 r12=0x0000000004444444 r13=0x0000000005555555 r14d=0x00000026";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "twinui-loop-probe-format-content");
    }

    if (loopFmtEx != nullptr) {
        char buf[640] = {};
        const int n = loopFmtEx(0x3BBCFu, 0x0000000001111111ull, 0x0000000002222222ull,
            0x00007FFFD69D0000ull, 1,
            0x0000000003333333ull, 0x0000000004444444ull, 0x0000000005555555ull,
            0x26u, buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: twinui-loop off=0x0003BBCF rcx=0x0000000001111111 rax=0x0000000002222222 "
            "vptr=0x00007FFFD69D0000 vptrReadable=1 "
            "rsi=0x0000000003333333 r12=0x0000000004444444 r13=0x0000000005555555 r14d=0x00000026";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "twinui-loop-probe-format-ex-content");
    }

    if (loopRange != nullptr) {
        Check(loopRange(0x3BBC0u) == TRUE, "twinui-loop-range-start");
        Check(loopRange(0x3BBCFu) == TRUE, "twinui-loop-range-crash-offset");
        Check(loopRange(0x3BBD6u) == TRUE, "twinui-loop-range-end-inclusive");
        Check(loopRange(0x3BBBFu) == FALSE, "twinui-loop-range-before");
        Check(loopRange(0x3BBD7u) == FALSE, "twinui-loop-range-after");
    }

    if (dr7Enable != nullptr && dr7Disable != nullptr) {
        const unsigned long long enabled = dr7Enable(0);
        Check((enabled & 0x1ull) == 0x1ull, "dr7-enable-l0");
        Check((enabled & 0x2ull) == 0, "dr7-enable-g0-clear");
        Check((enabled & (0x3ull << 16)) == 0, "dr7-enable-rw00-exec");
        Check((enabled & (0x3ull << 18)) == 0, "dr7-enable-len00-1byte");
        const unsigned long long disabled = dr7Disable(enabled);
        Check((disabled & 0x1ull) == 0, "dr7-disable-l0");
        Check((disabled & (0x3ull << 16)) == 0, "dr7-disable-preserve-rw");
    }

    if (dr6Hit != nullptr) {
        Check(dr6Hit(0x1ull) == TRUE, "dr6-dr0-hit");
        Check(dr6Hit(0x0ull) == FALSE, "dr6-dr0-nohit");
        Check(dr6Hit(0xEull) == FALSE, "dr6-dr0-other-bits");
    }

    if (guardTripwire != nullptr) {
        const unsigned long guardCode = 0x80000001ul; // STATUS_GUARD_PAGE_VIOLATION
        Check(guardTripwire(guardCode, 0x18003BBCCull, 0x18003B000ull, 0x1000ull) == TRUE,
            "guard-tripwire-hit-target-page");
        Check(guardTripwire(guardCode, 0x18003BFFFull, 0x18003B000ull, 0x1000ull) == TRUE,
            "guard-tripwire-hit-page-end");
        Check(guardTripwire(guardCode, 0x18003C000ull, 0x18003B000ull, 0x1000ull) == FALSE,
            "guard-tripwire-miss-next-page");
        Check(guardTripwire(0xC0000005ul, 0x18003BBCCull, 0x18003B000ull, 0x1000ull) == FALSE,
            "guard-tripwire-wrong-code");
    }

    if (rearmGuard != nullptr) {
        Check(rearmGuard(0, 0, 8) == TRUE, "guard-rearm-when-no-dr0-hit-under-budget");
        Check(rearmGuard(1, 0, 8) == FALSE, "guard-rearm-skip-on-dr0-hit");
        Check(rearmGuard(0, 8, 8) == FALSE, "guard-rearm-skip-at-budget");
    }

    if (tripwireLog != nullptr) {
        Check(tripwireLog(1, 0, 64) == TRUE, "tripwire-log-in-range-under-budget");
        Check(tripwireLog(1, 63, 64) == TRUE, "tripwire-log-last-slot");
        Check(tripwireLog(1, 64, 64) == FALSE, "tripwire-log-over-budget");
        Check(tripwireLog(0, 0, 64) == TRUE, "tripwire-log-out-of-range-under-budget");
        Check(tripwireLog(0, 63, 64) == TRUE, "tripwire-log-out-of-range-last-slot");
        Check(tripwireLog(0, 64, 64) == FALSE, "tripwire-log-out-of-range-over-budget");
    }

    if (guardPolicy != nullptr) {
        // inRange=1 consumes main budget
        Check(guardPolicy(1, 0, 8, 0, 4) == TRUE, "guard-policy-inrange-under-main-budget");
        Check(guardPolicy(1, 7, 8, 0, 4) == TRUE, "guard-policy-inrange-last-slot");
        Check(guardPolicy(1, 8, 8, 0, 4) == FALSE, "guard-policy-inrange-over-main-budget");
        // inRange=0 does NOT consume main budget; only tiny out-of-range sample cap
        Check(guardPolicy(0, 0, 8, 0, 4) == TRUE, "guard-policy-outrange-sample-under-cap");
        Check(guardPolicy(0, 0, 8, 3, 4) == TRUE, "guard-policy-outrange-sample-last-slot");
        Check(guardPolicy(0, 0, 8, 4, 4) == FALSE, "guard-policy-outrange-sample-over-cap");
        Check(guardPolicy(0, 99, 8, 0, 4) == TRUE, "guard-policy-outrange-ignores-main-budget");
        Check(guardPolicy(0, 0, 8, 0, 0) == FALSE, "guard-policy-outrange-zero-sample-cap");
    }

    if (armThread != nullptr) {
        Check(armThread(100, 200) == TRUE, "guard-arm-thread-other");
        Check(armThread(100, 100) == FALSE, "guard-arm-thread-skip-current");
        Check(armThread(100, 0) == FALSE, "guard-arm-thread-skip-zero");
    }

    if (guardFmt != nullptr) {
        char buf[640] = {};
        const int n = guardFmt(0x00007FFD1234BBCF, 0x3BBCFu, 1, 2,
            0x1111111111111111ull, 0x2222222222222222ull, 0x3333333333333333ull, 1,
            0x4444444444444444ull, 0x5555555555555555ull, 0x6666666666666666ull, 0x26u,
            buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: twinui-guard-tripwire rip=0x00007FFD1234BBCF off=0x0003BBCF inRange=1 logs=2 "
            "rcx=0x1111111111111111 rax=0x2222222222222222 vptr=0x3333333333333333 vptrReadable=1 "
            "rsi=0x4444444444444444 r12=0x5555555555555555 r13=0x6666666666666666 r14d=0x00000026";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "guard-tripwire-format-content");

        char buf2[640] = {};
        const int n2 = guardFmt(0x00007FFFD647B514ull, 0x3B514u, 0, 7,
            0xAAAAAAAAAAAAAAAAull, 0xBBBBBBBBBBBBBBBBull, 0x0ull, 1,
            0xCCCCCCCCCCCCCCCCull, 0xDDDDDDDDDDDDDDDDull, 0xEEEEEEEEEEEEEEEEull, 0x11u,
            buf2, (unsigned)sizeof(buf2));
        const char* expected2 =
            "wrp81: twinui-guard-tripwire rip=0x00007FFFD647B514 off=0x0003B514 inRange=0 logs=7 "
            "rcx=0xAAAAAAAAAAAAAAAA rax=0xBBBBBBBBBBBBBBBB vptr=0x0000000000000000 vptrReadable=1 "
            "rsi=0xCCCCCCCCCCCCCCCC r12=0xDDDDDDDDDDDDDDDD r13=0xEEEEEEEEEEEEEEEE r14d=0x00000011";
        Check(n2 > 0 && std::strcmp(buf2, expected2) == 0, "guard-tripwire-format-out-of-range-content");
    }

    if (arrayCount != nullptr) {
        long long count = -99;
        Check(arrayCount(0x1000ull, 0x1020ull, 1, 1, &count) == TRUE && count == 4,
            "twinui-loop-array-count-basic");
        count = -99;
        Check(arrayCount(0x1000ull, 0x1000ull, 1, 1, &count) == TRUE && count == 0,
            "twinui-loop-array-count-empty");
        count = 7;
        Check(arrayCount(0x1020ull, 0x1000ull, 1, 1, &count) == FALSE && count == -1,
            "twinui-loop-array-count-reversed");
        count = 7;
        Check(arrayCount(0x1000ull, 0x1005ull, 1, 1, &count) == FALSE && count == -1,
            "twinui-loop-array-count-misaligned");
        count = 7;
        Check(arrayCount(0x1000ull, 0x1020ull, 0, 1, &count) == FALSE && count == -1,
            "twinui-loop-array-count-unreadable-begin");
        count = 7;
        Check(arrayCount(0x1000ull, 0x1020ull, 1, 0, &count) == FALSE && count == -1,
            "twinui-loop-array-count-unreadable-end");
        Check(arrayCount(0x1000ull, 0x1020ull, 1, 1, nullptr) == FALSE,
            "twinui-loop-array-count-null-out");
    }

    if (loopSummary != nullptr) {
        char buf[512] = {};
        const int n = loopSummary(64, 64, 63, 0,
            0x0000000000000001ull, 0x0000020000001000ull, 0x0000020000001020ull, 1, 1,
            buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: twinui-loop-summary guardHits=64 outOfRange=64 rearms=63 inRangeLogs=0 "
            "r13=0x0000000000000001 begin=0x0000020000001000 end=0x0000020000001020 elems=4 arrayReadable=1";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "twinui-loop-summary-format-readable");

        char buf2[512] = {};
        const int n2 = loopSummary(5, 4, 5, 1,
            0x00007FFFD651FA00ull, 0x0ull, 0x0ull, 0, 0,
            buf2, (unsigned)sizeof(buf2));
        const char* expected2 =
            "wrp81: twinui-loop-summary guardHits=5 outOfRange=4 rearms=5 inRangeLogs=1 "
            "r13=0x00007FFFD651FA00 begin=0x0000000000000000 end=0x0000000000000000 elems=-1 arrayReadable=0";
        Check(n2 > 0 && std::strcmp(buf2, expected2) == 0, "twinui-loop-summary-format-unreadable");
    }

    if (arrayShouldSample != nullptr) {
        long long elems = -99;
        Check(arrayShouldSample(1, 1, 0x1000ull, 0x1018ull, &elems) == TRUE && elems == 3,
            "twinui-loop-array-should-sample-basic");
        elems = 77;
        Check(arrayShouldSample(1, 1, 0x1000ull, 0x1000ull, &elems) == FALSE && elems == 0,
            "twinui-loop-array-should-sample-empty");
        elems = 77;
        Check(arrayShouldSample(0, 1, 0x1000ull, 0x1018ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-should-sample-unreadable-begin");
        elems = 77;
        Check(arrayShouldSample(1, 0, 0x1000ull, 0x1018ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-should-sample-unreadable-end");
        elems = 77;
        Check(arrayShouldSample(1, 1, 0x1000ull, 0x1005ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-should-sample-misaligned");
        elems = 77;
        Check(arrayShouldSample(1, 1, 0x1020ull, 0x1000ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-should-sample-reversed");
        Check(arrayShouldSample(1, 1, 0x1000ull, 0x1018ull, nullptr) == FALSE,
            "twinui-loop-array-should-sample-null-out");
    }

    if (arrayRangePlausible != nullptr) {
        long long elems = -99;
        Check(arrayRangePlausible(1, 1, 0x0000020000001000ull, 0x0000020000001020ull, &elems) == TRUE && elems == 4,
            "twinui-loop-array-range-plausible-basic");
        elems = 77;
        Check(arrayRangePlausible(1, 1, 0x0000020000001000ull, 0x0000020000001000ull, &elems) == TRUE && elems == 0,
            "twinui-loop-array-range-plausible-empty");
        elems = 77;
        Check(arrayRangePlausible(0, 1, 0x1000ull, 0x1018ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-range-plausible-unreadable-begin");
        elems = 77;
        Check(arrayRangePlausible(1, 0, 0x1000ull, 0x1018ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-range-plausible-unreadable-end");
        elems = 77;
        Check(arrayRangePlausible(1, 1, 0x1001ull, 0x1018ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-range-plausible-misaligned-begin");
        elems = 77;
        Check(arrayRangePlausible(1, 1, 0x1000ull, 0x1019ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-range-plausible-misaligned-end");
        elems = 77;
        Check(arrayRangePlausible(1, 1, 0x1020ull, 0x1000ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-range-plausible-reversed");
        elems = 77;
        Check(arrayRangePlausible(1, 1, 0x0000800000000000ull, 0x0000800000000008ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-range-plausible-noncanonical");
        elems = 77;
        Check(arrayRangePlausible(1, 1, 0x0ull, 0x8ull, &elems) == FALSE && elems == -1,
            "twinui-loop-array-range-plausible-null-begin");
        elems = 77;
        Check(arrayRangePlausible(1, 1, 0x1000ull, 0x1000ull + (8ull * 5000ull), &elems) == FALSE && elems == -1,
            "twinui-loop-array-range-plausible-too-large");
        Check(arrayRangePlausible(1, 1, 0x1000ull, 0x1018ull, nullptr) == FALSE,
            "twinui-loop-array-range-plausible-null-out");
    }

    if (r13NonTrivial != nullptr) {
        Check(r13NonTrivial(0x0000000000010000ull) == TRUE, "twinui-r13-nontrivial-min");
        Check(r13NonTrivial(0x00007FFFD651FA00ull) == TRUE, "twinui-r13-nontrivial-canonical");
        Check(r13NonTrivial(0x0000000000000001ull) == FALSE, "twinui-r13-nontrivial-small");
        Check(r13NonTrivial(0x000000000000FFFFull) == FALSE, "twinui-r13-nontrivial-below-min");
        Check(r13NonTrivial(0x0000800000000000ull) == FALSE, "twinui-r13-nontrivial-kernel");
        Check(r13NonTrivial(0x0ull) == FALSE, "twinui-r13-nontrivial-null");
    }

    if (r13CandFmt != nullptr) {
        char buf[512] = {};
        const int n = r13CandFmt(0x00007FFFD651FA00ull, 0x3BBCF, 1,
            1, 0x0000020000001000ull, 1, 0x0000020000001020ull,
            buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: twinui-r13-candidate r13=0x00007FFFD651FA00 off=0x0003BBCF inRange=1 begin=0x0000020000001000 end=0x0000020000001020";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "twinui-r13-candidate-format-readable");

        char buf2[512] = {};
        const int n2 = r13CandFmt(0x0000000000010000ull, 0x3B514, 0,
            0, 0x0ull, 0, 0x0ull,
            buf2, (unsigned)sizeof(buf2));
        const char* expected2 =
            "wrp81: twinui-r13-candidate r13=0x0000000000010000 off=0x0003B514 inRange=0 begin=? end=?";
        Check(n2 > 0 && std::strcmp(buf2, expected2) == 0, "twinui-r13-candidate-format-unreadable");
        char small[16] = {};
        Check(r13CandFmt(1,2,3,1,4,1,5,small,(unsigned)sizeof(small)) < 0, "twinui-r13-candidate-format-truncates");
    }

    if (threadAttachShouldArm != nullptr) {
        Check(threadAttachShouldArm(1, 0x00007FFFD585BBCCull) == TRUE, "twinui-thread-attach-should-arm-when-armed");
        Check(threadAttachShouldArm(0, 0x00007FFFD585BBCCull) == FALSE, "twinui-thread-attach-should-arm-not-armed");
        Check(threadAttachShouldArm(1, 0x0ull) == FALSE, "twinui-thread-attach-should-arm-no-target");
    }

    if (threadArmSummaryFmt != nullptr) {
        char buf[256] = {};
        const int n = threadArmSummaryFmt(3, 1, 1, buf, (unsigned)sizeof(buf));
        const char* expected = "wrp81: twinui-thread-arm newThreadsArmed=3 dr0Failures=1 guardArmed=1";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "twinui-thread-arm-summary-format");
        char small[16] = {};
        Check(threadArmSummaryFmt(1,2,3,small,(unsigned)sizeof(small)) < 0, "twinui-thread-arm-summary-format-truncates");
    }

    if (loopContextShouldLog != nullptr) {
        Check(loopContextShouldLog(1, 0, 0) == TRUE, "twinui-loop-context-should-log-inrange");
        Check(loopContextShouldLog(0, 1, 0) == TRUE, "twinui-loop-context-should-log-r13");
        Check(loopContextShouldLog(0, 0, 1) == TRUE, "twinui-loop-context-should-log-array");
        Check(loopContextShouldLog(0, 0, 0) == FALSE, "twinui-loop-context-should-log-none");
    }

    if (loopContextFmt != nullptr) {
        char buf[512] = {};
        const int n = loopContextFmt(0x00007FFFD651FA00ull, 0x3BBCF, 1,
            1, 0x0000020000001000ull, 1, 0x0000020000001020ull,
            0x00000000000B6ADD8ull, 0x000000018003BA70ull,
            buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: twinui-loop-context this=0x00007FFFD651FA00 off=0x0003BBCF inRange=1 begin=0x0000020000001000 end=0x0000020000001020 slotRva=0x0000000000B6ADD8 slot=0x000000018003BA70";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "twinui-loop-context-format-readable");

        char buf2[512] = {};
        const int n2 = loopContextFmt(0x0000000000010000ull, 0x3B514, 0,
            0, 0x0ull, 0, 0x0ull,
            0x00000000000B6ADD8ull, 0x000000018003BA70ull,
            buf2, (unsigned)sizeof(buf2));
        const char* expected2 =
            "wrp81: twinui-loop-context this=0x0000000000010000 off=0x0003B514 inRange=0 begin=? end=? slotRva=0x0000000000B6ADD8 slot=0x000000018003BA70";
        Check(n2 > 0 && std::strcmp(buf2, expected2) == 0, "twinui-loop-context-format-unreadable");
        char small[32] = {};
        Check(loopContextFmt(1,2,3,1,4,1,5,6,7,small,(unsigned)sizeof(small)) < 0, "twinui-loop-context-format-truncates");
    }

    if (shouldSkip != nullptr) {
        Check(shouldSkip(1, 0x0ull, 0, 0, 0x0ull) == TRUE, "twinui-loop-element-skip-null");
        Check(shouldSkip(1, 0x1ull, 0, 0, 0x0ull) == TRUE, "twinui-loop-element-skip-noncanonical");
        Check(shouldSkip(1, 0x0000020000001000ull, 0, 0, 0x0ull) == TRUE, "twinui-loop-element-skip-unreadable-element");
        Check(shouldSkip(1, 0x0000020000001000ull, 1, 0, 0x0ull) == TRUE, "twinui-loop-element-skip-unreadable-vptr");
        Check(shouldSkip(1, 0x0000020000001000ull, 1, 1, 0x0ull) == TRUE, "twinui-loop-element-skip-null-vptr");
        Check(shouldSkip(1, 0x0000020000001000ull, 1, 1, 0x0000800000000000ull) == TRUE, "twinui-loop-element-skip-kernel-vptr");
        Check(shouldSkip(1, 0x0000020000001000ull, 1, 1, 0x00007FF712340000ull) == FALSE, "twinui-loop-element-skip-good");
        Check(shouldSkip(0, 0x0ull, 0, 0, 0x0ull) == FALSE, "twinui-loop-element-skip-out-of-range");
    }

    if (holdUpFmt != nullptr) {
        char buf[512] = {};
        const int n = holdUpFmt(0x00007FFFD651FA00ull, 0x3BBCC, 0x0000020000001000ull, 1, 0x0ull, 0, buf, (unsigned)sizeof(buf));
        const char* expected = "wrp81: twinui-loop-holdup this=0x00007FFFD651FA00 off=0x0003BBCC elem=0x0000020000001000 elemReadable=1 vptr=0x0000000000000000 vptrReadable=0 action=skip";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "twinui-loop-holdup-format");
        char small[16] = {};
        Check(holdUpFmt(1,2,3,4,5,6,small,(unsigned)sizeof(small)) < 0, "twinui-loop-holdup-format-truncates");
    }

    if (holdUpRearm != nullptr) {
        Check(holdUpRearm(1) == TRUE, "twinui-loop-holdup-rearm-on-skip");
        Check(holdUpRearm(0) == FALSE, "twinui-loop-holdup-rearm-no-skip");
    }

    if (shellHookReg != nullptr) {
        char buf[256] = {};
        const int n = shellHookReg(0x0000000000030192ull, 1, 0, buf, (unsigned)sizeof(buf));
        const char* expected = "wrp81: shellhook RegisterShellHookWindow hwnd=0x0000000000030192 ret=1 err=0";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "shellhook-register-format");
        char small[16] = {};
        Check(shellHookReg(1,0,5,small,(unsigned)sizeof(small)) < 0, "shellhook-register-format-truncates");
    }

    if (setTaskman != nullptr) {
        char buf[256] = {};
        const int n = setTaskman(0x0000000000030192ull, 1, 0, buf, (unsigned)sizeof(buf));
        const char* expected = "wrp81: taskman SetTaskmanWindow hwnd=0x0000000000030192 ret=1 err=0";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "settaskman-format");
        char small[16] = {};
        Check(setTaskman(1,0,5,small,(unsigned)sizeof(small)) < 0, "settaskman-format-truncates");
    }

    if (cwmf != nullptr) {
        char buf[320] = {};
        const int n = cwmf(0x0000000000030192ull, 0xC028u, 1ul, 1, 0, buf, (unsigned)sizeof(buf));
        const char* expected = "wrp81: cwmfex ChangeWindowMessageFilterEx hwnd=0x0000000000030192 msg=0x0000C028 action=1 ret=1 err=0";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "cwmfex-format");
        char small[16] = {};
        Check(cwmf(1,2,3,0,5,small,(unsigned)sizeof(small)) < 0, "cwmfex-format-truncates");
    }

    if (iatStatus != nullptr) {
        char buf[192] = {};
        int n = iatStatus("RegisterShellHookWindow", 1, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "iat: RegisterShellHookWindow hooked") == 0, "iat-status-hooked-registershellhookwindow");
        n = iatStatus("RegisterShellHookWindow", 0, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "iat: RegisterShellHookWindow slot not found") == 0, "iat-status-missing-registershellhookwindow");
        n = iatStatus("DeregisterShellHookWindow", 0, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "iat: DeregisterShellHookWindow slot not found") == 0, "iat-status-missing-deregistershellhookwindow");
        n = iatStatus("SetTaskmanWindow", 1, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "iat: SetTaskmanWindow hooked") == 0, "iat-status-hooked-settaskmanwindow");
        n = iatStatus("GetTaskmanWindow", 0, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "iat: GetTaskmanWindow slot not found") == 0, "iat-status-missing-gettaskmanwindow");
        n = iatStatus("SetShellWindow", 1, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "iat: SetShellWindow hooked") == 0, "iat-status-hooked-setshellwindow");
        n = iatStatus("SetShellWindowEx", 0, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "iat: SetShellWindowEx slot not found") == 0, "iat-status-missing-setshellwindowex");
        n = iatStatus("ChangeWindowMessageFilter", 1, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "iat: ChangeWindowMessageFilter hooked") == 0, "iat-status-hooked-cwmf");
        char small[16] = {};
        Check(iatStatus("SetTaskmanWindow", 1, small, (unsigned)sizeof(small)) < 0, "iat-status-truncates");
    }

    if (gpaShouldLog != nullptr) {
        Check(gpaShouldLog("RegisterShellHookWindow") == 1, "gpa-should-log-registershellhookwindow");
        Check(gpaShouldLog("DeregisterShellHookWindow") == 1, "gpa-should-log-deregistershellhookwindow");
        Check(gpaShouldLog("SetTaskmanWindow") == 1, "gpa-should-log-settaskmanwindow");
        Check(gpaShouldLog("GetTaskmanWindow") == 1, "gpa-should-log-gettaskmanwindow");
        Check(gpaShouldLog("SetShellWindow") == 1, "gpa-should-log-setshellwindow");
        Check(gpaShouldLog("SetShellWindowEx") == 1, "gpa-should-log-setshellwindowex");
        Check(gpaShouldLog("ChangeWindowMessageFilter") == 1, "gpa-should-log-cwmf");
        Check(gpaShouldLog("ChangeWindowMessageFilterEx") == 0, "gpa-should-not-log-cwmfex");
        Check(gpaShouldLog("CreateWindowExW") == 0, "gpa-should-not-log-unrelated");
        Check(gpaShouldLog(nullptr) == 0, "gpa-should-not-log-null");
    }

    if (gpaFmt != nullptr) {
        char buf[320] = {};
        const int n = gpaFmt("RegisterShellHookWindow", 0x00007FFF12340000ull, 0x00007FFF56780000ull, 0, buf, (unsigned)sizeof(buf));
        const char* expected = "wrp81: getprocaddress name=RegisterShellHookWindow module=0x00007FFF12340000 ret=0x00007FFF56780000 err=0";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "gpa-lookup-format");
        char small[16] = {};
        Check(gpaFmt("SetTaskmanWindow", 1, 2, 3, small, (unsigned)sizeof(small)) < 0, "gpa-lookup-format-truncates");
    }

    if (modIat != nullptr) {
        char buf[192] = {};
        int n = modIat("twinui.pcshell.dll", "RegisterShellHookWindow", 1, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "wrp81: module-probe module=twinui.pcshell.dll api=RegisterShellHookWindow status=hooked") == 0, "module-iat-status-hooked");
        n = modIat("explorerframe.dll", "SetTaskmanWindow", 0, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "wrp81: module-probe module=explorerframe.dll api=SetTaskmanWindow status=slot-not-found") == 0, "module-iat-status-missing");
        char small[16] = {};
        Check(modIat("m.dll", "SetTaskmanWindow", 1, small, (unsigned)sizeof(small)) < 0, "module-iat-status-truncates");
    }

    if (probeMod != nullptr) {
        Check(probeMod(L"twinui.pcshell.dll") == 1, "probe-mod-twinui-pcshell");
        Check(probeMod(L"ExplorerFrame.dll") == 1, "probe-mod-explorerframe");
        Check(probeMod(L"twinui.dll") == 1, "probe-mod-twinui");
        Check(probeMod(L"windows.immersiveshell.serviceprovider.dll") == 1, "probe-mod-serviceprovider");
        Check(probeMod(L"shell32.dll") == 1, "probe-mod-shell32");
        Check(probeMod(L"notepad.exe") == 0, "probe-mod-notepad-no");
        Check(probeMod(nullptr) == 0, "probe-mod-null");
    }

    if (preloadFmt != nullptr) {
        char buf[192] = {};
        int n = preloadFmt("shell32.dll", 1, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "wrp81: preload-probe module=shell32.dll found=1") == 0, "preload-probe-format-found");
        n = preloadFmt("explorerframe.dll", 0, buf, (unsigned)sizeof(buf));
        Check(n > 0 && std::strcmp(buf, "wrp81: preload-probe module=explorerframe.dll found=0") == 0, "preload-probe-format-missing");
        char small[16] = {};
        Check(preloadFmt("shell32.dll", 1, small, (unsigned)sizeof(small)) < 0, "preload-probe-format-truncates");
    }

    if (callerFmt != nullptr) {
        char buf[320] = {};
        const int n = callerFmt("SetTaskmanWindow", 0x000000000002012Cull, 1, 0,
            0x00007FFF12345678ull, 0x00007FFF12340000ull, "twinui.dll", buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: shellhook-caller api=SetTaskmanWindow hwnd=0x000000000002012C ret=1 err=0 "
            "caller=0x00007FFF12345678 module=0x00007FFF12340000 name=twinui.dll";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "shellhook-caller-format-content");
        char buf2[320] = {};
        const int n2 = callerFmt("RegisterShellHookWindow", 0x401A0ull, 0, 5,
            0ull, 0ull, nullptr, buf2, (unsigned)sizeof(buf2));
        Check(n2 > 0 &&
                  std::strcmp(buf2, "wrp81: shellhook-caller api=RegisterShellHookWindow hwnd=0x00000000000401A0 ret=0 err=5 caller=0x0000000000000000 module=0x0000000000000000 name=?") == 0,
            "shellhook-caller-format-unresolved");
        char small[16] = {};
        Check(callerFmt("SetTaskmanWindow", 1, 1, 0, 2, 3, "x.dll", small, (unsigned)sizeof(small)) < 0,
            "shellhook-caller-format-truncates");
    }

    if (resolveMod != nullptr) {
        char name[256] = {};
        unsigned long long base = 0;
        const int ok = resolveMod(reinterpret_cast<unsigned long long>(&ModuleResolveAnchor),
            name, (unsigned)sizeof(name), &base);
        Check(ok == 1, "resolve-address-module-self-found");
        Check(base != 0, "resolve-address-module-self-base");
        Check(std::strstr(name, "test_taskbar_theme_layout") != nullptr, "resolve-address-module-self-name");
        char bad[256] = {};
        unsigned long long badBase = 123;
        Check(resolveMod(1ull, bad, (unsigned)sizeof(bad), &badBase) == 0, "resolve-address-module-invalid-fails");
        Check(badBase == 0, "resolve-address-module-invalid-clears-base");
        Check(resolveMod(0ull, bad, (unsigned)sizeof(bad), &badBase) == 0, "resolve-address-module-null-fails");
    }

    FARPROC rawNotifyFmt = GetProcAddress(dll, "Wrp81FormatShellHookNotifyLine");
    ShellHookNotifyFmtFn notifyFmt = nullptr;
    std::memcpy(&notifyFmt, &rawNotifyFmt, sizeof(notifyFmt));
    Check(notifyFmt != nullptr, "shellhook-notify-format-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawSetNotepad = GetProcAddress(dll, "Wrp81SetNotepadHwnd");
    NotepadSetFn setNotepad = nullptr;
    std::memcpy(&setNotepad, &rawSetNotepad, sizeof(setNotepad));
    Check(setNotepad != nullptr, "set-notepad-hwnd-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    FARPROC rawIsNotepad = GetProcAddress(dll, "Wrp81IsNotepadHwnd");
    NotepadMatchFn isNotepad = nullptr;
    std::memcpy(&isNotepad, &rawIsNotepad, sizeof(isNotepad));
    Check(isNotepad != nullptr, "is-notepad-hwnd-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    if (notifyFmt != nullptr) {
        char buf[320] = {};
        const int n = notifyFmt(0x000000000002016Eull, 0xC028u, 0x10ull, 0x000000000002012Cull,
            buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: shellhook-notify hwnd=0x000000000002016E msg=0x0000C028 "
            "wp=0x0000000000000010 lp=0x000000000002012C";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "shellhook-notify-format-content");
        char small[16] = {};
        Check(notifyFmt(1, 2, 3, 4, small, (unsigned)sizeof(small)) < 0,
            "shellhook-notify-format-truncates");
    }

    if (setNotepad != nullptr && isNotepad != nullptr) {
        setNotepad(0x000000000002012Cull);
        Check(isNotepad(0x000000000002012Cull) == TRUE, "is-notepad-hwnd-match");
        Check(isNotepad(0x0000000000030192ull) == FALSE, "is-notepad-hwnd-no-match");
        Check(isNotepad(0x0ull) == FALSE, "is-notepad-hwnd-null");
        setNotepad(0x0ull);
        Check(isNotepad(0x000000000002012Cull) == FALSE, "is-notepad-hwnd-cleared");
    }

    FARPROC rawBandFmt = GetProcAddress(dll, "Wrp81FormatWindowBandLine");
    WindowBandFmtFn bandFmt = nullptr;
    std::memcpy(&bandFmt, &rawBandFmt, sizeof(bandFmt));
    Check(bandFmt != nullptr, "window-band-format-symbol",
        HRESULT_FROM_WIN32(GetLastError()));

    if (bandFmt != nullptr) {
        char buf[256] = {};
        const int n = bandFmt(0x1890ull, "explorer.exe", 0x0000000000020134ull, 1, 1,
            buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: band GetWindowBand caller_module=explorer.exe caller_rva=0x1890 "
            "hwnd=0x0000000000020134 ret=1 band=1";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "window-band-format-content");
        char buf2[256] = {};
        const int n2 = bandFmt(0ull, nullptr, 0x0000000000020134ull, 0, -1, buf2,
            (unsigned)sizeof(buf2));
        Check(n2 > 0 && std::strcmp(buf2,
                  "wrp81: band GetWindowBand caller_module=? caller_rva=0x0 "
                  "hwnd=0x0000000000020134 ret=0 band=-1") == 0,
            "window-band-format-failed");
        char small[16] = {};
        Check(bandFmt(1, "explorer.exe", 2, 1, 1, small, (unsigned)sizeof(small)) < 0,
            "window-band-format-truncates");
    }

    if (arraySampleFmt != nullptr) {
        const unsigned long long elemPtrs[3] = { 0x0000000000AA0001ull, 0x0000000000AA0002ull, 0x0000000000AA0003ull };
        const int elemPtrReadable[3] = { 1, 0, 1 };
        const unsigned long long vptrs[3] = { 0x00007FF712340000ull, 0x0ull, 0x00007FF712350000ull };
        const int vptrReadable[3] = { 1, 0, 0 };
        char buf[768] = {};
        const int n = arraySampleFmt(0x00000000DEADBEEFull, 0x1000ull, 0x1018ull, 3,
            3, elemPtrs, elemPtrReadable, vptrs, vptrReadable, buf, (unsigned)sizeof(buf));
        const char* expected =
            "wrp81: twinui-loop-array r13=0x00000000DEADBEEF begin=0x0000000000001000 end=0x0000000000001018 elems=3 n=3 "
            "[0]=0x0000000000AA0001:vptr=0x00007FF712340000 "
            "[1]=?:vptr=? "
            "[2]=0x0000000000AA0003:vptr=?";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "twinui-loop-array-sample-format-content");
        char small[32] = {};
        Check(arraySampleFmt(1,2,3,1,0,nullptr,nullptr,nullptr,nullptr,small,(unsigned)sizeof(small)) < 0,
            "twinui-loop-array-sample-format-truncates");
    }

    if (loopBytes != nullptr) {
        // Expected bytes at twinui.pcshell.dll+0x3bbc0:
        // 49 3B F4 0F 84 0E 01 00 00 48 8B 0E 48 8B 01
        const unsigned char good[] = {
            0x49,0x3B,0xF4, 0x0F,0x84,0x0E,0x01,0x00,0x00, 0x48,0x8B,0x0E, 0x48,0x8B,0x01
        };
        Check(loopBytes(good, (unsigned)sizeof(good)) == TRUE, "twinui-loop-probe-bytes-match");
        unsigned char bad[sizeof(good)];
        std::memcpy(bad, good, sizeof(good));
        bad[0] = 0x90;
        Check(loopBytes(bad, (unsigned)sizeof(bad)) == FALSE, "twinui-loop-probe-bytes-reject");
        Check(loopBytes(good, 4u) == FALSE, "twinui-loop-probe-bytes-short");
    }

    if (seqFmt != nullptr) {
        char buf[256] = {};
        const int n = seqFmt("tls_attach", 1234ul, 5678ul, "ok", 1, buf, (unsigned)sizeof(buf));
        const char* expected = "wrp81: seq phase=tls_attach pid=1234 tid=5678 status=ok flush=1";
        Check(n > 0 && std::strcmp(buf, expected) == 0, "seq-marker-format-content");
        Check(seqFmt("dllmain_attach", 1ul, 2ul, "begin", 0, buf, (unsigned)sizeof(buf)) > 0,
            "seq-marker-format-basic");
        Check(std::strstr(buf, "phase=dllmain_attach") != nullptr, "seq-marker-phase");
        Check(std::strstr(buf, "status=begin") != nullptr, "seq-marker-status");
        Check(std::strstr(buf, "flush=0") != nullptr, "seq-marker-flush");
        Check(seqFmt(nullptr, 1ul, 2ul, "ok", 1, buf, (unsigned)sizeof(buf)) < 0,
            "seq-marker-null-phase");
    }

    std::printf("RESULT failures=%d\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
