// TDD test for the diagnostic RaiseFailFastException hook.
//
// RED condition: wrp81.dll has no formatter export, no lazy-installer export,
// and no RaiseFailFastException/twinui strings. GREEN requires the exact
// ExceptionInformation[0] log shape used by the real Sandbox hook.
//
// This test never calls the real RaiseFailFastException hook, so it cannot
// terminate the process. It calls only the pure formatter.
#include <windows.h>

#include <cstdio>
#include <cstring>
#include <cwchar>

namespace {

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("RAISE_FAIL_FAST_TEST_EXIT=1\n");
    return 1;
}

bool Contains(const char* haystack, const char* needle)
{
    return std::strstr(haystack, needle) != nullptr;
}

bool ContainsBytes(const char* data, size_t length, const char* needle)
{
    const size_t needleLength = std::strlen(needle);
    if (needleLength == 0 || length < needleLength) {
        return false;
    }
    for (size_t i = 0; i <= length - needleLength; ++i) {
        if (std::memcmp(data + i, needle, needleLength) == 0) {
            return true;
        }
    }
    return false;
}

bool ReadFileBytes(const char* path, char** out, size_t* outLength)
{
    HANDLE file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 ||
        size.QuadPart > 64LL * 1024 * 1024) {
        CloseHandle(file);
        return false;
    }
    char* data = new char[static_cast<size_t>(size.QuadPart)];
    DWORD read = 0;
    const bool ok = ReadFile(file, data, static_cast<DWORD>(size.QuadPart),
        &read, nullptr) && read > 0;
    CloseHandle(file);
    if (!ok) {
        delete[] data;
        return false;
    }
    *out = data;
    *outLength = read;
    return true;
}

bool FileContains(const char* path, const char* needle)
{
    char* data = nullptr;
    size_t length = 0;
    if (!ReadFileBytes(path, &data, &length)) {
        return false;
    }
    const bool found = ContainsBytes(data, length, needle);
    delete[] data;
    return found;
}

bool FileContainsWide(const char* path, const wchar_t* needle)
{
    char* data = nullptr;
    size_t length = 0;
    if (!ReadFileBytes(path, &data, &length)) {
        return false;
    }
    const size_t needleLength = std::wcslen(needle) * sizeof(wchar_t);
    bool found = false;
    if (needleLength > 0 && length >= needleLength) {
        for (size_t i = 0; i <= length - needleLength; ++i) {
            if (std::memcmp(data + i, needle, needleLength) == 0) {
                found = true;
                break;
            }
        }
    }
    delete[] data;
    return found;
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    FARPROC formatterProc = GetProcAddress(hooks,
        "Wrp81FormatRaiseFailFastDiagnostic");
    if (formatterProc == nullptr) {
        return Fail("missing Wrp81FormatRaiseFailFastDiagnostic export");
    }
    FARPROC installerProc = GetProcAddress(hooks,
        "Wrp81EnsureRaiseFailFastDiagnostic");
    if (installerProc == nullptr) {
        return Fail("missing Wrp81EnsureRaiseFailFastDiagnostic export");
    }
    std::printf("FORMATTER_EXPORT=%p INSTALLER_EXPORT=%p\n",
        reinterpret_cast<void*>(formatterProc),
        reinterpret_cast<void*>(installerProc));

    using FormatterFn = size_t (WINAPI *)(const EXCEPTION_RECORD*, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatterProc, sizeof(formatter));

    EXCEPTION_RECORD record = {};
    record.ExceptionCode = 0x80270233u;
    record.ExceptionFlags = 1;
    record.NumberParameters = 4;
    record.ExceptionInformation[0] = 0xFFFFFFFF80070490ULL;
    record.ExceptionInformation[1] = 0x0000000000000011ULL;
    record.ExceptionInformation[2] = 0x0000000000000022ULL;
    record.ExceptionInformation[3] = 0x0000000000000033ULL;

    char line[512] = {0};
    const size_t used = formatter(&record, line, sizeof(line));
    std::printf("FORMATTER_USED=%zu LINE=%s", used, line);

    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter length");
    }
    if (!Contains(line, "raise-fail-fast code=0x80270233")) {
        return Fail("formatter code");
    }
    if (!Contains(line, "flags=0x00000001 n=4")) {
        return Fail("formatter flags/count");
    }
    if (!Contains(line, "hresult=0x80070490")) {
        return Fail("formatter hresult");
    }
    if (!Contains(line, "p0=0xFFFFFFFF80070490")) {
        return Fail("formatter p0");
    }
    if (!Contains(line, "p1=0x0000000000000011")) {
        return Fail("formatter p1");
    }
    if (!Contains(line, "p2=0x0000000000000022")) {
        return Fail("formatter p2");
    }
    if (!Contains(line, "p3=0x0000000000000033")) {
        return Fail("formatter p3");
    }
    if (!Contains(line, "record=")) {
        return Fail("formatter record field");
    }

    if (!FileContains(".\\wrp81.dll", "RaiseFailFastException")) {
        return Fail("wrp81.dll missing RaiseFailFastException string");
    }
    if (!FileContainsWide(".\\wrp81.dll", L"twinui.pcshell.dll")) {
        return Fail("wrp81.dll missing twinui.pcshell.dll wide string");
    }

    FreeLibrary(hooks);
    std::printf("RAISE_FAIL_FAST_TEST_EXIT=0\n");
    return 0;
}
