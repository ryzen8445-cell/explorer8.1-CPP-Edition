// TDD test for the in-process .msstyles signature-verification bypass.
//
// RED: wrp81.dll does not export the bypass state/installer.
// GREEN: loading uxtheme.dll in this process and installing the bypass patches
// only its CRYPTSP.dll!CryptVerifySignatureW delay-import IAT slot; the hook
// answers TRUE, preserves GetLastError(), and logs a bypass line. Decoy delay
// slots are untouched, a second install is idempotent, and a module without the
// target reports failure without changing any slot.
//
// The Windows 10 theme DLLs delay-import CryptVerifySignatureW from CRYPTSP.dll
// (it is not in the regular import directory), so the regular PatchImport path
// cannot see it. The installer must walk IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT.

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>

namespace {

using StateFn = LONG (WINAPI *)();
using ResetFn = void (WINAPI *)();
using InstallFn = BOOL (WINAPI *)(HMODULE);
using CryptVerifyFn = BOOL (WINAPI *)(void*, const unsigned char*, DWORD,
    void*, const wchar_t*, DWORD);

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("THEME_SIG_BYPASS_TEST_EXIT=1\n");
    return 1;
}

LONG_PTR LogSize()
{
    HANDLE file = CreateFileA("wrp81.log", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return -1;
    }
    LARGE_INTEGER size = {};
    const BOOL ok = GetFileSizeEx(file, &size);
    CloseHandle(file);
    return ok ? static_cast<LONG_PTR>(size.QuadPart) : -1;
}

bool LogContainsSince(LONG_PTR start, const char* needle)
{
    HANDLE file = CreateFileA("wrp81.log", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE || start < 0) {
        return false;
    }
    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= start ||
        size.QuadPart - start > 0x100000) {
        CloseHandle(file);
        return false;
    }
    LARGE_INTEGER position = {};
    position.QuadPart = start;
    if (!SetFilePointerEx(file, position, nullptr, FILE_BEGIN)) {
        CloseHandle(file);
        return false;
    }
    const DWORD bytes = static_cast<DWORD>(size.QuadPart - start);
    std::string data(bytes, '\0');
    DWORD read = 0;
    const BOOL ok = ReadFile(file, &data[0], bytes, &read, nullptr);
    CloseHandle(file);
    return ok && read == bytes && data.find(needle) != std::string::npos;
}

struct DelaySlot {
    ULONG_PTR* slot;
    size_t index;
};

// Locates a named delay-import IAT slot. Returns false if the module has no
// delay directory or no matching name.
bool FindDelaySlot(HMODULE module, const char* dllName, const char* functionName,
    DelaySlot* found)
{
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<BYTE*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    auto& directory =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (directory.VirtualAddress == 0 || directory.Size == 0) {
        return false;
    }
    auto* base = reinterpret_cast<BYTE*>(module);
    auto* descriptor = reinterpret_cast<IMAGE_DELAYLOAD_DESCRIPTOR*>(
        base + directory.VirtualAddress);
    const size_t count =
        directory.Size / sizeof(IMAGE_DELAYLOAD_DESCRIPTOR);
    for (size_t d = 0; d < count && descriptor[d].DllNameRVA != 0; ++d) {
        // Bit 0 is IMAGE_DELAYLOAD_RVA_BASED; this build's theme DLLs are
        // RVA-based. A VA-based descriptor is not part of the tested contract.
        if ((descriptor[d].Attributes.AllAttributes & 1u) == 0) {
            continue;
        }
        const char* dll = reinterpret_cast<const char*>(
            base + descriptor[d].DllNameRVA);
        if (_stricmp(dll, dllName) != 0) {
            continue;
        }
        if (descriptor[d].ImportNameTableRVA == 0 ||
            descriptor[d].ImportAddressTableRVA == 0) {
            continue;
        }
        auto* lookup = reinterpret_cast<IMAGE_THUNK_DATA*>(
            base + descriptor[d].ImportNameTableRVA);
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA*>(
            base + descriptor[d].ImportAddressTableRVA);
        for (size_t k = 0; lookup[k].u1.AddressOfData != 0; ++k) {
            if ((lookup[k].u1.Ordinal & IMAGE_ORDINAL_FLAG) != 0) {
                continue;
            }
            auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                base + lookup[k].u1.AddressOfData);
            if (std::strcmp(byName->Name, functionName) != 0) {
                continue;
            }
            found->slot = &iat[k].u1.Function;
            found->index = k;
            return true;
        }
    }
    return false;
}

bool WriteSlot(ULONG_PTR* slot, ULONG_PTR value)
{
    DWORD oldProtection = 0;
    if (!VirtualProtect(slot, sizeof(ULONG_PTR), PAGE_READWRITE,
            &oldProtection)) {
        return false;
    }
    *slot = value;
    DWORD ignored = 0;
    VirtualProtect(slot, sizeof(ULONG_PTR), oldProtection, &ignored);
    return *slot == value;
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("LoadLibrary wrp81.dll");
    }
    FARPROC stateProc =
        GetProcAddress(hooks, "Wrp81GetThemeSignatureBypassState");
    FARPROC resetProc =
        GetProcAddress(hooks, "Wrp81ResetThemeSignatureBypassState");
    FARPROC installProc =
        GetProcAddress(hooks, "Wrp81InstallThemeSignatureBypass");
    std::printf("EXPORTS state=%p reset=%p install=%p\n",
        reinterpret_cast<void*>(stateProc),
        reinterpret_cast<void*>(resetProc),
        reinterpret_cast<void*>(installProc));
    if (stateProc == nullptr || resetProc == nullptr || installProc == nullptr) {
        return Fail("missing theme signature bypass export");
    }
    StateFn state = nullptr;
    ResetFn reset = nullptr;
    InstallFn install = nullptr;
    std::memcpy(&state, &stateProc, sizeof(state));
    std::memcpy(&reset, &resetProc, sizeof(reset));
    std::memcpy(&install, &installProc, sizeof(install));

    // Force uxtheme.dll into this process. The bypass only needs the loaded
    // module's delay-import table; no theme is ever opened here.
    HMODULE uxtheme = LoadLibraryW(L"uxtheme.dll");
    if (uxtheme == nullptr) {
        return Fail("LoadLibrary uxtheme.dll");
    }

    DelaySlot target = {};
    DelaySlot decoy = {};
    if (!FindDelaySlot(uxtheme, "CRYPTSP.dll", "CryptVerifySignatureW",
            &target)) {
        return Fail("uxtheme CRYPTSP!CryptVerifySignatureW delay slot");
    }
    if (!FindDelaySlot(uxtheme, "CRYPTSP.dll", "CryptAcquireContextW",
            &decoy)) {
        return Fail("uxtheme CRYPTSP!CryptAcquireContextW decoy slot");
    }
    const ULONG_PTR targetOriginal = *target.slot;
    const ULONG_PTR decoyOriginal = *decoy.slot;
    HMODULE targetModule = nullptr;
    GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCSTR>(targetOriginal), &targetModule);
    const bool prePatchedByLoad = targetModule == hooks;
    std::printf("DELAY_SLOT target_index=%lu target=0x%llX decoy_index=%lu "
        "decoy=0x%llX pre_patched_by_load=%d\n",
        static_cast<unsigned long>(target.index),
        static_cast<unsigned long long>(targetOriginal),
        static_cast<unsigned long>(decoy.index),
        static_cast<unsigned long long>(decoyOriginal),
        prePatchedByLoad ? 1 : 0);

    reset();
    const LONG initial = state();
    std::printf("STATE_INITIAL=%ld\n", static_cast<long>(initial));
    if (initial != 0) {
        return Fail("initial bypass state was not reset");
    }

    const BOOL installed = install(uxtheme);
    const LONG installedState = state();
    std::printf("INSTALL installed=%d state=%ld target_changed=%d "
        "decoy_unchanged=%d\n",
        static_cast<int>(installed), static_cast<long>(installedState),
        (*target.slot != targetOriginal || prePatchedByLoad) ? 1 : 0,
        *decoy.slot == decoyOriginal ? 1 : 0);
    if (installed != TRUE || installedState != 1) {
        return Fail("install uxtheme bypass failed");
    }
    if (!prePatchedByLoad && *target.slot == targetOriginal) {
        return Fail("target delay slot was not patched");
    }
    if (*decoy.slot != decoyOriginal) {
        return Fail("non-target delay slot changed");
    }

    CryptVerifyFn hook = nullptr;
    const ULONG_PTR hookAddress = *target.slot;
    std::memcpy(&hook, &hookAddress, sizeof(hook));
    const LONG_PTR logStart = LogSize();
    SetLastError(1234);
    const BOOL hookReturn = hook(nullptr, nullptr, 0, nullptr, L"(test)", 0);
    const DWORD hookError = GetLastError();
    std::printf("HOOK return=%d err=%lu logged=%d\n",
        static_cast<int>(hookReturn), static_cast<unsigned long>(hookError),
        LogContainsSince(logStart,
            "wrp81: theme signature verify bypass") ? 1 : 0);
    if (hookReturn != TRUE) {
        return Fail("bypass hook did not accept the signature");
    }
    if (hookError != 1234) {
        return Fail("bypass hook did not preserve GetLastError");
    }
    if (!LogContainsSince(logStart,
            "wrp81: theme signature verify bypass")) {
        return Fail("bypass hook did not log");
    }

    const BOOL repeated = install(uxtheme);
    const LONG repeatedState = state();
    std::printf("INSTALL_REPEAT installed=%d state=%ld slot_same=%d\n",
        static_cast<int>(repeated), static_cast<long>(repeatedState),
        *target.slot == hookAddress ? 1 : 0);
    if (repeated != TRUE || repeatedState != 1 ||
        *target.slot != hookAddress) {
        return Fail("repeat install was not idempotent");
    }

    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    const BOOL noTarget = install(kernel32);
    std::printf("INSTALL_NO_TARGET installed=%d state=%ld\n",
        static_cast<int>(noTarget), static_cast<long>(state()));
    if (noTarget != FALSE) {
        return Fail("installer accepted a module without the target");
    }
    if (*target.slot != hookAddress) {
        return Fail("no-target install changed the patched uxtheme slot");
    }

    reset();
    std::printf("STATE_RESET=%ld\n", static_cast<long>(state()));
    if (state() != 0) {
        return Fail("reset did not clear bypass state");
    }

    if (!WriteSlot(target.slot, targetOriginal)) {
        return Fail("restore uxtheme delay slot");
    }
    if (*target.slot != targetOriginal || *decoy.slot != decoyOriginal) {
        return Fail("restore changed a slot value");
    }

    FreeLibrary(uxtheme);
    FreeLibrary(hooks);
    std::printf("THEME_SIG_BYPASS_TEST_EXIT=0\n");
    return 0;
}
