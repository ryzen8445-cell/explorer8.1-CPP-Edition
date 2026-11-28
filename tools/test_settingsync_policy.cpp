#include <windows.h>

#include <cstdio>
#include <cstring>

using Ordinal3Fn = DWORD (*)(DWORD);

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::printf("USAGE=test_settingsync_policy.exe <dll-path>\n");
        std::printf("SETTINGS_SYNC_TEST_EXIT=1\n");
        return 1;
    }

    HMODULE module = LoadLibraryA(argv[1]);
    if (module == nullptr)
    {
        std::printf("LOAD_FAILED=%lu\n", GetLastError());
        std::printf("SETTINGS_SYNC_TEST_EXIT=1\n");
        return 1;
    }

    FARPROC proc = GetProcAddress(module, MAKEINTRESOURCEA(3));
    if (proc == nullptr)
    {
        std::printf("ORDINAL3_FAILED=%lu\n", GetLastError());
        std::printf("SETTINGS_SYNC_TEST_EXIT=1\n");
        FreeLibrary(module);
        return 1;
    }

    Ordinal3Fn ordinal3 = nullptr;
    std::memcpy(&ordinal3, &proc, sizeof(ordinal3));
    DWORD policy0 = ordinal3(0);
    DWORD policy1 = ordinal3(1);
    std::printf("RESULT policy0=%lu policy1=%lu\n", policy0, policy1);

    const int exitCode = (policy0 == 1 && policy1 == 1) ? 0 : 1;
    FreeLibrary(module);
    std::printf("SETTINGS_SYNC_TEST_EXIT=%d\n", exitCode);
    return exitCode;
}
