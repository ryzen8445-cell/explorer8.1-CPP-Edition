#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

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

void Check(bool condition, const char* name) {
    if (condition) {
        std::printf("PASS: %s\n", name);
        return;
    }
    std::printf("FAIL: %s\n", name);
    ++g_failures;
}

using ForceEnabledFn = BOOL (WINAPI *)();
using BuildPathFn = BOOL (WINAPI *)(const wchar_t*, BOOL, wchar_t*, size_t);
using PartShimFn = BOOL (WINAPI *)(BOOL, const wchar_t*, int, long, int, int,
    int*, int*, long*);
using MarginsShimFn = BOOL (WINAPI *)(BOOL, const wchar_t*, int, long,
    int, int, int, int, int*, int*, int*, int*, long*);

} // namespace

int main() {
    const std::wstring dllPath = ResolveBesideExe(L"wrp81.dll");
    HMODULE dll = LoadLibraryW(dllPath.c_str());
    Check(dll != nullptr, "load wrp81.dll");
    if (dll == nullptr) {
        std::printf("AEROLITE_TEST_FAILURES=%d\n", g_failures);
        return 1;
    }

    ForceEnabledFn forceEnabled = nullptr;
    FARPROC rawForce = GetProcAddress(dll, "Wrp81ForceAeroliteEnabled");
    std::memcpy(&forceEnabled, &rawForce, sizeof(forceEnabled));
    BuildPathFn buildPath = nullptr;
    FARPROC rawBuild = GetProcAddress(dll, "Wrp81BuildTheme81PathForMode");
    std::memcpy(&buildPath, &rawBuild, sizeof(buildPath));
    PartShimFn partShim = nullptr;
    FARPROC rawPart = GetProcAddress(dll, "Wrp81AeroliteThemePartSizeShim");
    std::memcpy(&partShim, &rawPart, sizeof(partShim));
    MarginsShimFn marginsShim = nullptr;
    FARPROC rawMargins = GetProcAddress(dll, "Wrp81AeroliteThemeMarginsShim");
    std::memcpy(&marginsShim, &rawMargins, sizeof(marginsShim));

    Check(forceEnabled != nullptr, "export Wrp81ForceAeroliteEnabled");
    Check(buildPath != nullptr, "export Wrp81BuildTheme81PathForMode");
    Check(partShim != nullptr, "export Wrp81AeroliteThemePartSizeShim");
    Check(marginsShim != nullptr, "export Wrp81AeroliteThemeMarginsShim");

    if (forceEnabled != nullptr) {
        wchar_t saved[16] = {};
        const DWORD savedLen = GetEnvironmentVariableW(
            L"EXPLORER81_FORCE_AEROLITE", saved, ARRAYSIZE(saved));
        const bool hadSaved = savedLen > 0 && savedLen < ARRAYSIZE(saved);

        SetEnvironmentVariableW(L"EXPLORER81_FORCE_AEROLITE", nullptr);
        Check(forceEnabled() == FALSE, "env unset disables aerolite");
        SetEnvironmentVariableW(L"EXPLORER81_FORCE_AEROLITE", L"1");
        Check(forceEnabled() == TRUE, "env exact value 1 enables aerolite");
        SetEnvironmentVariableW(L"EXPLORER81_FORCE_AEROLITE", L"0");
        Check(forceEnabled() == FALSE, "env value 0 disables aerolite");
        SetEnvironmentVariableW(L"EXPLORER81_FORCE_AEROLITE", L"true");
        Check(forceEnabled() == FALSE, "env non-numeric enables nothing");
        SetEnvironmentVariableW(L"EXPLORER81_FORCE_AEROLITE", L"1 ");
        Check(forceEnabled() == FALSE, "env trailing space enables nothing");

        if (hadSaved) {
            saved[savedLen] = L'\0';
            SetEnvironmentVariableW(L"EXPLORER81_FORCE_AEROLITE", saved);
        } else {
            SetEnvironmentVariableW(L"EXPLORER81_FORCE_AEROLITE", nullptr);
        }
    }

    if (buildPath != nullptr) {
        wchar_t path[64] = {};
        Check(buildPath(L"C:\\cache\\", FALSE, path, ARRAYSIZE(path)) == TRUE &&
                  std::wcscmp(path, L"C:\\cache\\themes\\win81\\aero.msstyles") == 0,
            "default path stays aero.msstyles");
        Check(buildPath(L"C:\\cache\\", TRUE, path, ARRAYSIZE(path)) == TRUE &&
                  std::wcscmp(path, L"C:\\cache\\themes\\win81\\aerolite.msstyles") == 0,
            "forced path selects aerolite.msstyles");
        Check(buildPath(nullptr, TRUE, path, ARRAYSIZE(path)) == TRUE &&
                  std::wcscmp(path, L"themes\\win81\\aerolite.msstyles") == 0,
            "forced fallback path is relative aerolite.msstyles");
        Check(buildPath(L"C:\\cache", TRUE, path, ARRAYSIZE(path)) == TRUE &&
                  std::wcscmp(path, L"C:\\cache\\themes\\win81\\aerolite.msstyles") == 0,
            "forced path adds missing directory separator");
        path[0] = L'X';
        Check(buildPath(L"C:\\cache\\", TRUE, path, 8) == FALSE && path[0] == L'\0',
            "path builder rejects short buffer safely");
    }

    if (partShim != nullptr) {
        int cx = 1, cy = 2;
        long hr = static_cast<long>(0x80070490L);
        Check(partShim(FALSE, L"TaskBand2", 13, hr, cx, cy, &cx, &cy, &hr) == FALSE &&
                  cx == 1 && cy == 2 && hr == static_cast<long>(0x80070490L),
            "aerolite size shim inactive without env gate");
        Check(partShim(TRUE, L"TaskBand2", 13, hr, 1, 1, &cx, &cy, &hr) == TRUE &&
                  cx == 54 && cy == 40 && hr == 0,
            "aerolite size shim repairs E_ELEMENT_NOT_FOUND to 54x40");
        cx = 1; cy = 1; hr = 0;
        Check(partShim(TRUE, L"TaskBand2", 13, hr, cx, cy, &cx, &cy, &hr) == TRUE &&
                  cx == 54 && cy == 40 && hr == 0,
            "aerolite size shim repairs degenerate 1x1 success");
        cx = 8; cy = 40; hr = 0;
        Check(partShim(TRUE, L"TaskBand2", 13, hr, cx, cy, &cx, &cy, &hr) == FALSE &&
                  cx == 8 && cy == 40 && hr == 0,
            "aerolite size shim preserves valid 8x40 result");
        cx = 1; cy = 1; hr = static_cast<long>(0x80070490L);
        Check(partShim(TRUE, L"Button", 13, hr, 1, 1, &cx, &cy, &hr) == FALSE &&
                  cx == 1 && cy == 1 && hr == static_cast<long>(0x80070490L),
            "aerolite size shim ignores other classes");
        Check(partShim(TRUE, L"TaskBand2", 12, hr, 1, 1, &cx, &cy, &hr) == FALSE &&
                  cx == 1 && cy == 1 && hr == static_cast<long>(0x80070490L),
            "aerolite size shim ignores other parts");
    }

    if (marginsShim != nullptr) {
        int l = 4, r = 5, t = 6, b = 7;
        long hr = static_cast<long>(0x80070490L);
        Check(marginsShim(FALSE, L"TaskBand2", 13, hr, l, r, t, b,
                  &l, &r, &t, &b, &hr) == FALSE &&
                  l == 4 && r == 5 && t == 6 && b == 7 &&
                  hr == static_cast<long>(0x80070490L),
            "aerolite margins shim inactive without env gate");
        Check(marginsShim(TRUE, L"TaskBand2", 13, hr, l, r, t, b,
                  &l, &r, &t, &b, &hr) == TRUE &&
                  l == 0 && r == 0 && t == 0 && b == 0 && hr == 0,
            "aerolite margins shim repairs E_ELEMENT_NOT_FOUND to zeros");
        l = 1; r = 2; t = 3; b = 4; hr = static_cast<long>(0x80004005L);
        Check(marginsShim(TRUE, L"TaskBand2", 13, hr, l, r, t, b,
                  &l, &r, &t, &b, &hr) == TRUE &&
                  l == 0 && r == 0 && t == 0 && b == 0 && hr == 0,
            "aerolite margins shim repairs failed margins to zeros");
        l = 1; r = 2; t = 3; b = 4; hr = 0;
        Check(marginsShim(TRUE, L"TaskBand2", 13, hr, l, r, t, b,
                  &l, &r, &t, &b, &hr) == FALSE &&
                  l == 1 && r == 2 && t == 3 && b == 4 && hr == 0,
            "aerolite margins shim preserves successful margins");
        Check(marginsShim(TRUE, L"Button", 13, static_cast<long>(0x80070490L),
                  l, r, t, b, &l, &r, &t, &b, &hr) == FALSE,
            "aerolite margins shim ignores other classes");
    }

    std::printf("AEROLITE_TEST_FAILURES=%d\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
