#include <windows.h>

extern "C" DWORD Wrp81SettingSyncPolicyOrdinal3(DWORD policyId)
{
    (void)policyId;
    OutputDebugStringA("wrp81: SETTINGSYNCPOLICY.dll ordinal 3 stub\n");
    return 1;
}
