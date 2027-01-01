// Alpha 4 payload verification:
// - legacy Control Panel namespace shim table and command construction
// - interactive action marker state
// - allocation-free crash telemetry formatter and real VEH/UEF crash output
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>

namespace {

int g_failures = 0;

void Check(bool condition, const char* what)
{
    if (condition) {
        std::printf("PASS: %s\n", what);
    } else {
        std::printf("FAIL: %s\n", what);
        ++g_failures;
    }
}

bool Contains(const std::string& text, const std::string& needle)
{
    return text.find(needle) != std::string::npos;
}

std::string ReadFileBytes(const std::wstring& path)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return {};
    }
    std::string bytes;
    char buffer[4096];
    DWORD read = 0;
    while (ReadFile(file, buffer, sizeof(buffer), &read, nullptr) && read > 0) {
        bytes.append(buffer, read);
    }
    CloseHandle(file);
    return bytes;
}

std::wstring JoinPath(const wchar_t* dir, const wchar_t* name)
{
    std::wstring result(dir);
    if (!result.empty() && result.back() != L'\\') {
        result.push_back(L'\\');
    }
    result += name;
    return result;
}

using RewriteShimFn = BOOL (WINAPI*)(const wchar_t*, wchar_t*, DWORD,
    wchar_t*, DWORD);
using KnownMarkerFn = BOOL (WINAPI*)(const char*);
using SetMarkerFn = void (WINAPI*)(const char*);
using GetMarkerFn = const char* (WINAPI*)(void);
using CrashKindFn = const char* (WINAPI*)(unsigned long);
using CrashFormatFn = size_t (WINAPI*)(unsigned long, unsigned long long,
    const char*, unsigned long long, const char*, unsigned long,
    unsigned long, char*, size_t);

void RunCrashChild(const wchar_t* dllPath, unsigned long code)
{
    HMODULE dll = LoadLibraryW(dllPath);
    if (dll == nullptr) {
        ExitProcess(90);
    }
    auto setMarker = reinterpret_cast<SetMarkerFn>(
        GetProcAddress(dll, "Wrp81SetActionMarker"));
    if (setMarker == nullptr) {
        ExitProcess(91);
    }
    setMarker("overflow_customize");
    if (code == 0xC000041Dul) {
        RaiseException(code, 0, 0, nullptr);
    } else {
        volatile ULONG_PTR address = 0;
        volatile int* target = reinterpret_cast<volatile int*>(address);
        *target = 0x1234;
    }
    ExitProcess(92);
}

bool RunCrashChildAndCheck(unsigned long code, const char* kind,
    const char* moduleNeedle)
{
    wchar_t tempDir[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, tempDir);
    wchar_t dirName[64] = {};
    std::swprintf(dirName, 64, L"wrp81_a4_%lu_%lu",
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(code));
    std::wstring workDir = JoinPath(tempDir, dirName);
    CreateDirectoryW(workDir.c_str(), nullptr);

    std::wstring sourceDll = L"wrp81.dll";
    wchar_t fullSource[MAX_PATH] = {};
    if (GetFullPathNameW(sourceDll.c_str(), MAX_PATH, fullSource, nullptr) > 0) {
        sourceDll = fullSource;
    }
    const std::wstring tempDll = JoinPath(workDir.c_str(), L"wrp81.dll");
    const std::wstring logPath = JoinPath(workDir.c_str(), L"wrp81.log");
    DeleteFileW(tempDll.c_str());
    DeleteFileW(logPath.c_str());
    if (!CopyFileW(sourceDll.c_str(), tempDll.c_str(), FALSE)) {
        std::printf("FAIL: copy wrp81.dll to temp for crash child err=%lu\n",
            static_cast<unsigned long>(GetLastError()));
        ++g_failures;
        RemoveDirectoryW(workDir.c_str());
        return false;
    }

    wchar_t selfPath[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, selfPath, MAX_PATH);
    wchar_t command[2048] = {};
    std::swprintf(command, 2048, L"\"%ls\" --crash-child %lu \"%ls\"",
        selfPath, static_cast<unsigned long>(code), tempDll.c_str());

    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process = {};
    const BOOL created = CreateProcessW(nullptr, command, nullptr, nullptr,
        FALSE, 0, nullptr, nullptr, &startup, &process);
    bool ok = false;
    if (!created) {
        std::printf("FAIL: spawn crash child code=0x%08lX err=%lu\n",
            static_cast<unsigned long>(code),
            static_cast<unsigned long>(GetLastError()));
    } else {
        const DWORD wait = WaitForSingleObject(process.hProcess, 15000);
        if (wait != WAIT_OBJECT_0) {
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 2000);
        }
        DWORD exitCode = 0;
        GetExitCodeProcess(process.hProcess, &exitCode);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        const std::string log = ReadFileBytes(logPath);
        const std::string codeHex = [&]() {
            char buffer[32] = {};
            std::snprintf(buffer, sizeof(buffer), "code=0x%08lX",
                static_cast<unsigned long>(code));
            return std::string(buffer);
        }();
        const std::string kindNeedle =
            std::string("kind=") + kind;
        const bool moduleOk = moduleNeedle[0] != '\0'
            ? Contains(log, std::string("mod=") + moduleNeedle + "+0x")
            : (Contains(log, "mod=") && !Contains(log, "mod=?+0x"));
        Check(wait == WAIT_OBJECT_0,
            "crash child exits without timeout");
        Check(Contains(log, "wrp81: CRASH") &&
                  Contains(log, codeHex) &&
                  Contains(log, kindNeedle) &&
                  Contains(log, "last_action=overflow_customize") &&
                  moduleOk && Contains(log, "fault=0x") &&
                  Contains(log, "pid=") && Contains(log, "tid="),
            "VEH/UEF writes pre-opened crash telemetry with code, kind, "
            "module offset and last action");
        if (!Contains(log, "wrp81: CRASH")) {
            std::printf("  child exit=0x%08lX log=%s\n",
                static_cast<unsigned long>(exitCode), log.c_str());
        }
        ok = true;
    }

    DeleteFileW(tempDll.c_str());
    DeleteFileW(logPath.c_str());
    RemoveDirectoryW(workDir.c_str());
    return ok;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc >= 4 && std::strcmp(argv[1], "--crash-child") == 0) {
        const unsigned long code = static_cast<unsigned long>(
            std::strtoul(argv[2], nullptr, 0));
        const int wideLength = MultiByteToWideChar(CP_UTF8, 0, argv[3], -1,
            nullptr, 0);
        if (wideLength > 0) {
            std::wstring dllPath(static_cast<size_t>(wideLength - 1), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, argv[3], -1, dllPath.data(),
                wideLength);
            RunCrashChild(dllPath.c_str(), code);
        }
        return 93;
    }

    HMODULE dll = LoadLibraryW(L".\\wrp81.dll");
    if (dll == nullptr) {
        std::printf("FAIL: load wrp81.dll err=%lu\n",
            static_cast<unsigned long>(GetLastError()));
        return 1;
    }

    auto rewriteShim = reinterpret_cast<RewriteShimFn>(
        GetProcAddress(dll, "Wrp81RewriteLegacyNamespaceShim"));
    auto isKnownMarker = reinterpret_cast<KnownMarkerFn>(
        GetProcAddress(dll, "Wrp81IsKnownActionMarker"));
    auto setMarker = reinterpret_cast<SetMarkerFn>(
        GetProcAddress(dll, "Wrp81SetActionMarker"));
    auto getMarker = reinterpret_cast<GetMarkerFn>(
        GetProcAddress(dll, "Wrp81GetActionMarker"));
    auto crashKind = reinterpret_cast<CrashKindFn>(
        GetProcAddress(dll, "Wrp81CrashExceptionKind"));
    auto formatCrash = reinterpret_cast<CrashFormatFn>(
        GetProcAddress(dll, "Wrp81FormatCrashTelemetry"));

    Check(rewriteShim != nullptr, "export Wrp81RewriteLegacyNamespaceShim");
    Check(isKnownMarker != nullptr, "export Wrp81IsKnownActionMarker");
    Check(setMarker != nullptr, "export Wrp81SetActionMarker");
    Check(getMarker != nullptr, "export Wrp81GetActionMarker");
    Check(crashKind != nullptr, "export Wrp81CrashExceptionKind");
    Check(formatCrash != nullptr, "export Wrp81FormatCrashTelemetry");

    if (rewriteShim != nullptr) {
        wchar_t executable[64] = {};
        wchar_t parameters[256] = {};
        const wchar_t* legacy =
            L"::{26EE0668-A00A-44D7-9371-BEB064C98683}\\0::"
            L"{05D7B0F4-2121-4EFF-BF6B-ED3F69B894D9}";
        Check(rewriteShim(legacy, executable, ARRAYSIZE(executable),
                  parameters, ARRAYSIZE(parameters)) == TRUE &&
                  std::wcscmp(executable, L"explorer.exe") == 0 &&
                  std::wcscmp(parameters,
                      L"\"shell:::{05d7b0f4-2121-4eff-bf6b-ed3f69b894d9}\"") == 0,
            "legacy Customize namespace rewrites to explorer.exe shell:::{...}");

        Check(rewriteShim(
                  L"::{05d7b0f4-2121-4eff-bf6b-ed3f69b894d9}", executable,
                  ARRAYSIZE(executable), parameters,
                  ARRAYSIZE(parameters)) == TRUE &&
                  std::wcscmp(executable, L"explorer.exe") == 0,
            "shim matches target CLSID case-insensitively without host path");

        Check(rewriteShim(
                  L"shell:::{05d7b0f4-2121-4eff-bf6b-ed3f69b894d9}", executable,
                  ARRAYSIZE(executable), parameters,
                  ARRAYSIZE(parameters)) == FALSE,
            "already rewritten shell::: path is not intercepted again");

        Check(rewriteShim(
                  L"::{26EE0668-A00A-44D7-9371-BEB064C98683}\\0::"
                  L"{00000000-0000-0000-0000-000000000000}",
                  executable, ARRAYSIZE(executable), parameters,
                  ARRAYSIZE(parameters)) == FALSE,
            "unrelated namespace CLSID is not rewritten");
    }

    if (isKnownMarker != nullptr && setMarker != nullptr &&
        getMarker != nullptr) {
        Check(isKnownMarker("toolbar_click") == TRUE &&
                  isKnownMarker("overflow_customize") == TRUE &&
                  isKnownMarker("aero_peek") == TRUE &&
                  isKnownMarker("unknown") == FALSE,
            "known action marker whitelist");
        setMarker("toolbar_click");
        Check(std::strcmp(getMarker(), "toolbar_click") == 0,
            "action marker stores toolbar_click");
        setMarker("aero_peek");
        Check(std::strcmp(getMarker(), "aero_peek") == 0,
            "action marker stores aero_peek");
        setMarker("overflow_customize");
        Check(std::strcmp(getMarker(), "overflow_customize") == 0,
            "action marker stores overflow_customize");
        setMarker("unknown");
        Check(std::strcmp(getMarker(), "overflow_customize") == 0,
            "unknown action marker is ignored");
    }

    if (crashKind != nullptr && formatCrash != nullptr) {
        Check(std::strcmp(crashKind(0xC0000005ul), "access_violation") == 0 &&
                  std::strcmp(crashKind(0xC000041Dul),
                      "fatal_user_callback") == 0,
            "crash exception kind distinguishes 0xC0000005 and 0xC000041D");
        char line[512] = {};
        const size_t length = formatCrash(0xC0000005ul, 0x123456789ABBull,
            "explorer.exe", 0x1234ull, "overflow_customize", 4242ul, 77ul,
            line, sizeof(line));
        const std::string text(line, length);
        Check(length > 0 && Contains(text, "wrp81: CRASH") &&
                  Contains(text, "code=0xC0000005") &&
                  Contains(text, "kind=access_violation") &&
                  Contains(text, "fault=0x0000123456789ABB") &&
                  Contains(text, "mod=explorer.exe+0x1234") &&
                  Contains(text, "last_action=overflow_customize") &&
                  Contains(text, "pid=4242") && Contains(text, "tid=77"),
            "crash telemetry formatter includes code, kind, fault, module "
            "offset, last action, pid and tid");
        char small[20] = {};
        formatCrash(0xC000041Dul, 0x1ull, nullptr, 0ull, nullptr, 1ul, 2ul,
            small, sizeof(small));
        Check(small[sizeof(small) - 1] == '\0',
            "crash telemetry formatter truncates safely");
    }

    RunCrashChildAndCheck(0xC0000005ul, "access_violation",
        "test_alpha4_features.exe");
    RunCrashChildAndCheck(0xC000041Dul, "fatal_user_callback", "");

    std::printf("ALPHA4_TEST_FAILURES=%d\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
