// Test fixture for the serviceprovider installer: imports the two required
// slots (RaiseFailFastException and GetProcAddress) but deliberately has no
// CreateWindowInBand import. This pins the import-optional success path.
#include <windows.h>

extern "C" {
__declspec(dllimport) void WINAPI RaiseFailFastException(
    PEXCEPTION_RECORD, PCONTEXT, DWORD);
__declspec(dllimport) FARPROC WINAPI GetProcAddress(HMODULE, LPCSTR);

__declspec(dllexport) void* WINAPI Wrp81FixtureRaiseAddress()
{
    return reinterpret_cast<void*>(&RaiseFailFastException);
}

__declspec(dllexport) void* WINAPI Wrp81FixtureGetProcAddressAddress()
{
    return reinterpret_cast<void*>(&GetProcAddress);
}
}

BOOL APIENTRY DllMain(HINSTANCE, DWORD, LPVOID)
{
    return TRUE;
}
