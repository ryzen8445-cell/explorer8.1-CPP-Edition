#include "crash_logger.h"

#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <cstdint>
#include <mutex>

namespace wrp81 {

namespace {

constexpr size_t kCrashBufferChars = 2048;

HANDLE g_logHandle = INVALID_HANDLE_VALUE;
PVOID g_vehHandle = nullptr;
LPTOP_LEVEL_EXCEPTION_FILTER g_previousFilter = nullptr;
HMODULE g_pinnedModule = nullptr;
std::mutex g_installMutex;

char g_buffer[kCrashBufferChars] = {};
volatile LONG g_writing = 0;
volatile LONG g_lastVehLogged = 0;
uintptr_t g_lastVehAddress = 0;
bool g_installed = false;

void appendChar(char*& cursor, char* end, char value)
{
    if (cursor < end) {
        *cursor++ = value;
    }
}

void appendText(char*& cursor, char* end, const char* text)
{
    while (text != nullptr && *text != '\0') {
        appendChar(cursor, end, *text++);
    }
}

void appendUnsigned(char*& cursor, char* end, uint64_t value)
{
    char digits[32] = {};
    int count = 0;
    do {
        digits[count++] = static_cast<char>('0' + (value % 10));
        value /= 10;
    } while (value != 0 && count < static_cast<int>(sizeof(digits)));
    while (count > 0) {
        appendChar(cursor, end, digits[--count]);
    }
}

void appendHex(char*& cursor, char* end, uint64_t value, int minimumDigits)
{
    static const char digits[] = "0123456789ABCDEF";
    char reversed[16] = {};
    int count = 0;
    do {
        reversed[count++] = digits[value & 0x0F];
        value >>= 4;
    } while (value != 0 && count < static_cast<int>(sizeof(reversed)));
    while (count < minimumDigits && count < static_cast<int>(sizeof(reversed))) {
        reversed[count++] = '0';
    }
    while (count > 0) {
        appendChar(cursor, end, reversed[--count]);
    }
}

void appendTwo(char*& cursor, char* end, uint32_t value)
{
    appendChar(cursor, end, static_cast<char>('0' + ((value / 10) % 10)));
    appendChar(cursor, end, static_cast<char>('0' + (value % 10)));
}

void appendFour(char*& cursor, char* end, uint32_t value)
{
    appendChar(cursor, end, static_cast<char>('0' + ((value / 1000) % 10)));
    appendChar(cursor, end, static_cast<char>('0' + ((value / 100) % 10)));
    appendChar(cursor, end, static_cast<char>('0' + ((value / 10) % 10)));
    appendChar(cursor, end, static_cast<char>('0' + (value % 10)));
}

void appendTimestamp(char*& cursor, char* end)
{
    SYSTEMTIME local = {};
    GetLocalTime(&local);
    appendFour(cursor, end, local.wYear);
    appendChar(cursor, end, '-');
    appendTwo(cursor, end, local.wMonth);
    appendChar(cursor, end, '-');
    appendTwo(cursor, end, local.wDay);
    appendChar(cursor, end, 'T');
    appendTwo(cursor, end, local.wHour);
    appendChar(cursor, end, ':');
    appendTwo(cursor, end, local.wMinute);
    appendChar(cursor, end, ':');
    appendTwo(cursor, end, local.wSecond);
    appendChar(cursor, end, '.');
    appendUnsigned(cursor, end, local.wMilliseconds);
}

bool isFatalVehCode(DWORD code)
{
    switch (code) {
    case EXCEPTION_ACCESS_VIOLATION:
    case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:
    case EXCEPTION_DATATYPE_MISALIGNMENT:
    case EXCEPTION_ILLEGAL_INSTRUCTION:
    case EXCEPTION_IN_PAGE_ERROR:
    case EXCEPTION_INT_DIVIDE_BY_ZERO:
    case EXCEPTION_INT_OVERFLOW:
    case EXCEPTION_NONCONTINUABLE_EXCEPTION:
    case EXCEPTION_PRIV_INSTRUCTION:
    case EXCEPTION_STACK_OVERFLOW:
        return true;
    default:
        return false;
    }
}

void writeCrashRecord(const char* kind, EXCEPTION_POINTERS* info)
{
    if (g_logHandle == INVALID_HANDLE_VALUE || info == nullptr ||
        info->ExceptionRecord == nullptr) {
        return;
    }
    if (InterlockedCompareExchange(&g_writing, 1, 0) != 0) {
        return;
    }

    const EXCEPTION_RECORD* record = info->ExceptionRecord;
    const uintptr_t address =
        reinterpret_cast<uintptr_t>(record->ExceptionAddress);

    HMODULE faultModule = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(record->ExceptionAddress), &faultModule)) {
        faultModule = nullptr;
    }
    const uintptr_t moduleBase = reinterpret_cast<uintptr_t>(faultModule);
    const uintptr_t moduleOffset =
        faultModule != nullptr ? address - moduleBase : address;

    char* cursor = g_buffer;
    char* const end = g_buffer + kCrashBufferChars - 2;
    appendChar(cursor, end, '[');
    appendTimestamp(cursor, end);
    appendText(cursor, end, "] [CRASH] event=");
    appendText(cursor, end, kind);
    appendText(cursor, end, " pid=");
    appendUnsigned(cursor, end, GetCurrentProcessId());
    appendText(cursor, end, " tid=");
    appendUnsigned(cursor, end, GetCurrentThreadId());
    appendText(cursor, end, " code=0x");
    appendHex(cursor, end, record->ExceptionCode, 8);
    appendText(cursor, end, " addr=0x");
    appendHex(cursor, end, address, 16);
    appendText(cursor, end, " module=0x");
    appendHex(cursor, end, moduleBase, 16);
    appendText(cursor, end, " offset=0x");
    appendHex(cursor, end, moduleOffset, 16);
    appendText(cursor, end, " params=");
    appendUnsigned(cursor, end, record->NumberParameters);
    const DWORD parameterCount = record->NumberParameters > 4
                                     ? 4
                                     : record->NumberParameters;
    for (DWORD i = 0; i < parameterCount; ++i) {
        appendText(cursor, end, " p");
        appendUnsigned(cursor, end, i);
        appendText(cursor, end, "=0x");
        appendHex(cursor, end,
                  static_cast<uint64_t>(record->ExceptionInformation[i]), 16);
    }
    appendText(cursor, end, "\r\n");

    const DWORD bytes =
        static_cast<DWORD>(reinterpret_cast<char*>(cursor) - g_buffer);
    DWORD written = 0;
    if (bytes > 0) {
        WriteFile(g_logHandle, g_buffer, bytes, &written, nullptr);
        FlushFileBuffers(g_logHandle);
    }
    InterlockedExchange(&g_writing, 0);
}

LONG CALLBACK vectoredHandler(EXCEPTION_POINTERS* info)
{
    if (info != nullptr && info->ExceptionRecord != nullptr &&
        isFatalVehCode(info->ExceptionRecord->ExceptionCode)) {
        writeCrashRecord("VEH", info);
        g_lastVehLogged = 1;
        g_lastVehAddress =
            reinterpret_cast<uintptr_t>(info->ExceptionRecord->ExceptionAddress);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

LONG WINAPI unhandledFilter(EXCEPTION_POINTERS* info)
{
    if (info != nullptr && info->ExceptionRecord != nullptr) {
        const uintptr_t address =
            reinterpret_cast<uintptr_t>(info->ExceptionRecord->ExceptionAddress);
        if (g_lastVehLogged != 0 && g_lastVehAddress == address) {
            g_lastVehLogged = 0;
        } else {
            writeCrashRecord("UEF", info);
        }
    }
    if (g_previousFilter != nullptr) {
        return g_previousFilter(info);
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

} // namespace

bool installCrashLogger(const std::filesystem::path& logPath,
                        std::wstring& error)
{
    std::lock_guard<std::mutex> lock(g_installMutex);
    if (g_logHandle != INVALID_HANDLE_VALUE) {
        return true;
    }
    if (logPath.empty()) {
        error = L"Crash logger path is empty";
        return false;
    }

    std::error_code ec;
    if (!logPath.parent_path().empty()) {
        std::filesystem::create_directories(logPath.parent_path(), ec);
        if (ec) {
            error = L"Cannot create crash log directory: " +
                    wideFromUtf8(ec.message());
            return false;
        }
    }

    HANDLE handle = CreateFileW(
        logPath.wstring().c_str(), FILE_APPEND_DATA | SYNCHRONIZE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        error = L"Cannot open crash log '" + logPath.wstring() + L"': " +
                win32ErrorText(GetLastError());
        return false;
    }

    HMODULE module = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(&installCrashLogger), &module)) {
        error = L"GetModuleHandleExW pin failed: " +
                win32ErrorText(GetLastError());
        CloseHandle(handle);
        return false;
    }

    g_logHandle = handle;
    g_pinnedModule = module;
    g_vehHandle = AddVectoredExceptionHandler(1, &vectoredHandler);
    if (g_vehHandle == nullptr) {
        error = L"AddVectoredExceptionHandler failed: " +
                win32ErrorText(GetLastError());
        g_logHandle = INVALID_HANDLE_VALUE;
        CloseHandle(handle);
        if (g_pinnedModule != nullptr) {
            FreeLibrary(g_pinnedModule);
            g_pinnedModule = nullptr;
        }
        return false;
    }
    g_previousFilter = SetUnhandledExceptionFilter(&unhandledFilter);
    g_installed = true;
    return true;
}

void uninstallCrashLogger()
{
    std::lock_guard<std::mutex> lock(g_installMutex);
    if (!g_installed) {
        return;
    }
    if (g_vehHandle != nullptr) {
        RemoveVectoredExceptionHandler(g_vehHandle);
        g_vehHandle = nullptr;
    }
    SetUnhandledExceptionFilter(g_previousFilter);
    g_previousFilter = nullptr;
    g_installed = false;
    if (g_logHandle != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_logHandle);
        CloseHandle(g_logHandle);
        g_logHandle = INVALID_HANDLE_VALUE;
    }
    if (g_pinnedModule != nullptr) {
        FreeLibrary(g_pinnedModule);
        g_pinnedModule = nullptr;
    }
}

} // namespace wrp81
