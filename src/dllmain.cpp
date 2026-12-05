#include <windows.h>
#include <commctrl.h>

#include "com_hooks.h"
#include "diagnostic_classes.h"

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string.h>

static BYTE* AllocateNearStub(ULONG_PTR site);

struct Wrp81AppFrameBoundarySnapshot {
    ULONG_PTR siteRva;
    ULONG_PTR thisPtr;
    ULONG_PTR arg2;
    ULONG_PTR arg3;
    ULONG_PTR vtable;
    ULONG_PTR targetFn;
    LONG hr;
    char name[64];
};

namespace {

const GUID kIidClassFactoryForTest = {
    0x00000001, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

HMODULE g_vehHostModule = nullptr;
PVOID g_vehHandle = nullptr;

LONG CALLBACK Wrp81VectoredExceptionHandler(EXCEPTION_POINTERS* info) {
    if (info == nullptr || info->ExceptionRecord == nullptr) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const DWORD code = info->ExceptionRecord->ExceptionCode;
    // Ignore benign/expected/non-fatal exceptions to keep log signal high.
    switch (code) {
        case 0x406D1388u:  // SetThreadName
        case 0x80010108u:  // RPC_E_DISCONNECTED / expected COM disconnect noise
        case 0x000006BAu:  // RPC_S_SERVER_UNAVAILABLE
        case 0xE06D7363u:  // C++ exception (logged only if we later see fatal callback)
        case 0x80010012u:  // RPC_E_SERVER_DIED_DNE
            return EXCEPTION_CONTINUE_SEARCH;
        default:
            break;
    }
    // Focus on fatal/crash-relevant codes; log them before KiUserCallbackDispatcher wraps.
    const bool fatal =
        code == 0xC0000005u || code == 0xC0000096u || code == 0xC000001Du ||
        code == 0xC000041Du || code == 0xC0000409u || code == 0xC00000FDu ||
        code == 0xC0000374u;
    if (!fatal) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    const auto* rec = info->ExceptionRecord;
    const auto* ctx = info->ContextRecord;
    const uintptr_t fault = reinterpret_cast<uintptr_t>(rec->ExceptionAddress);
    uintptr_t hostBase = reinterpret_cast<uintptr_t>(g_vehHostModule);
    if (hostBase == 0) hostBase = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    uintptr_t hostEnd = hostBase;
    if (hostBase != 0) {
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hostBase);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(hostBase + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                hostEnd = hostBase + nt->OptionalHeader.SizeOfImage;
            }
        }
    }

    char modName[128] = "?";
    uintptr_t modBase = 0;
    HMODULE mod = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(fault), &mod) && mod != nullptr) {
        modBase = reinterpret_cast<uintptr_t>(mod);
        char path[MAX_PATH] = {0};
        DWORD n = GetModuleFileNameA(mod, path, MAX_PATH);
        if (n > 0) {
            const char* base = path;
            for (DWORD i = 0; i < n; ++i) {
                if (path[i] == '\\' || path[i] == '/') base = path + i + 1;
            }
            std::snprintf(modName, sizeof(modName), "%s", base);
        }
    }

    const uintptr_t hostRva = (hostBase != 0 && fault >= hostBase && fault < hostEnd)
        ? (fault - hostBase) : 0;
    const uintptr_t modRva = (modBase != 0 && fault >= modBase) ? (fault - modBase) : 0;

    char line[640] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: VEH code=0x%08lX flags=0x%08lX fault=%p mod=%s+0x%llX host_rva=0x%llX\r\n",
        static_cast<unsigned long>(code),
        static_cast<unsigned long>(rec->ExceptionFlags),
        rec->ExceptionAddress, modName,
        static_cast<unsigned long long>(modRva),
        static_cast<unsigned long long>(hostRva));
    Wrp81LogMessage(line);

    if (ctx != nullptr) {
        char regs[640] = {0};
        std::snprintf(regs, sizeof(regs),
            "wrp81: VEH regs RIP=%p RSP=%p RBP=%p RAX=%p RBX=%p RCX=%p RDX=%p R8=%p R9=%p R10=%p R11=%p R12=%p R13=%p R14=%p R15=%p\r\n",
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->Rip)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->Rsp)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->Rbp)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->Rax)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->Rbx)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->Rcx)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->Rdx)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->R8)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->R9)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->R10)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->R11)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->R12)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->R13)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->R14)),
            reinterpret_cast<void*>(static_cast<uintptr_t>(ctx->R15)));
        Wrp81LogMessage(regs);
    }

    if (rec->NumberParameters > 0) {
        char params[320] = {0};
        std::snprintf(params, sizeof(params),
            "wrp81: VEH params n=%lu p0=%p p1=%p\r\n",
            static_cast<unsigned long>(rec->NumberParameters),
            reinterpret_cast<void*>(static_cast<uintptr_t>(rec->ExceptionInformation[0])),
            rec->NumberParameters > 1
                ? reinterpret_cast<void*>(static_cast<uintptr_t>(rec->ExceptionInformation[1]))
                : nullptr);
        Wrp81LogMessage(params);
    }

    void* frames[32] = {};
    USHORT captured = CaptureStackBackTrace(0, 32, frames, nullptr);
    for (USHORT i = 0; i < captured; ++i) {
        const uintptr_t addr = reinterpret_cast<uintptr_t>(frames[i]);
        HMODULE fm = nullptr;
        char fmod[128] = "?";
        uintptr_t fbase = 0;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCSTR>(addr), &fm) && fm != nullptr) {
            fbase = reinterpret_cast<uintptr_t>(fm);
            char path[MAX_PATH] = {0};
            DWORD n = GetModuleFileNameA(fm, path, MAX_PATH);
            if (n > 0) {
                const char* base = path;
                for (DWORD j = 0; j < n; ++j) {
                    if (path[j] == '\\' || path[j] == '/') base = path + j + 1;
                }
                std::snprintf(fmod, sizeof(fmod), "%s", base);
            }
        }
        const uintptr_t frva = fbase != 0 ? (addr - fbase) : 0;
        char fline[320] = {0};
        std::snprintf(fline, sizeof(fline),
            "wrp81: VEH stack[%u]=%p %s+0x%llX\r\n",
            static_cast<unsigned>(i), frames[i], fmod,
            static_cast<unsigned long long>(frva));
        Wrp81LogMessage(fline);
    }
    Wrp81LogMessage("wrp81: VEH end\r\n");
    Wrp81FlushLog();
    return EXCEPTION_CONTINUE_SEARCH;
}

IMAGE_NT_HEADERS* GetNtHeaders(HMODULE module) {
    if (module == nullptr) {
        return nullptr;
    }
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(module);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
        reinterpret_cast<BYTE*>(module) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return nullptr;
    }
    return nt;
}

// Swaps one IAT slot under PAGE_READWRITE, restores the old protection, then
// reads the slot back so a failed write cannot be reported as success.
bool WriteIatSlot(ULONG_PTR* slot, ULONG_PTR value) {
    DWORD oldProtection = 0;
    if (!VirtualProtect(slot, sizeof(ULONG_PTR), PAGE_READWRITE, &oldProtection)) {
        return false;
    }
    *slot = value;
    DWORD ignored = 0;
    VirtualProtect(slot, sizeof(ULONG_PTR), oldProtection, &ignored);
    return *slot == value;
}

// Rewrites a short, signature-checked code sequence under PAGE_READWRITE.
// Refusing to write unless the exact expected bytes are present keeps this
// patch scoped to the explorer build whose flow was traced on the real target.
bool WriteCheckedCodeBytes(BYTE* target, const BYTE* expected,
    const BYTE* replacement, size_t count) {
    if (std::memcmp(target, replacement, count) == 0) {
        return true; // already patched (idempotent across repeated hook install)
    }
    if (std::memcmp(target, expected, count) != 0) {
        return false;
    }
    DWORD oldProtection = 0;
    if (!VirtualProtect(target, count, PAGE_READWRITE, &oldProtection)) {
        return false;
    }
    std::memcpy(target, replacement, count);
    DWORD ignored = 0;
    VirtualProtect(target, count, oldProtection, &ignored);
    return std::memcmp(target, replacement, count) == 0;
}

// Walks one module's import table and swaps a slot. When newFunction is null,
// the original value is written back through VirtualProtect unchanged (used to
// prove ordinal slots are patchable without changing what they call).
BOOL PatchImport(HMODULE module, const char* dllName, const char* functionName,
    WORD ordinal, bool byOrdinal, void* newFunction, void** previousFunction) {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr) {
        return FALSE;
    }

    IMAGE_DATA_DIRECTORY* directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory->VirtualAddress == 0 || directory->Size == 0) {
        return FALSE;
    }

    auto* base = reinterpret_cast<BYTE*>(module);
    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        base + directory->VirtualAddress);

    for (; descriptor->Name != 0; ++descriptor) {
        const char* importedDll = reinterpret_cast<const char*>(base + descriptor->Name);
        if (dllName != nullptr && _stricmp(importedDll, dllName) != 0) {
            continue;
        }

        const DWORD lookupRva = descriptor->OriginalFirstThunk != 0
            ? descriptor->OriginalFirstThunk
            : descriptor->FirstThunk;
        auto* lookup = reinterpret_cast<IMAGE_THUNK_DATA*>(base + lookupRva);
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA*>(base + descriptor->FirstThunk);

        for (; lookup->u1.AddressOfData != 0; ++lookup, ++iat) {
            const bool isOrdinal = (lookup->u1.Ordinal & IMAGE_ORDINAL_FLAG) != 0;
            if (isOrdinal != byOrdinal) {
                continue;
            }

            if (byOrdinal) {
                if (static_cast<WORD>(lookup->u1.Ordinal) != ordinal) {
                    continue;
                }
            } else {
                auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                    base + lookup->u1.AddressOfData);
                if (strcmp(byName->Name, functionName) != 0) {
                    continue;
                }
            }

            ULONG_PTR* slot = &iat->u1.Function;
            const ULONG_PTR previous = *slot;
            const ULONG_PTR replacement = newFunction != nullptr
                ? reinterpret_cast<ULONG_PTR>(newFunction)
                : previous;
            const bool writeOk = WriteIatSlot(slot, replacement);

            if (previousFunction != nullptr) {
                *previousFunction = reinterpret_cast<void*>(previous);
            }

            char line[360] = {0};
            const char* result = writeOk ? "ok" : "FAIL";
            if (byOrdinal) {
                std::snprintf(line, sizeof(line),
                    "iat: %s#%u old=%p writeback=%s\r\n",
                    importedDll, static_cast<unsigned>(ordinal),
                    reinterpret_cast<void*>(previous), result);
            } else {
                std::snprintf(line, sizeof(line),
                    "iat: %s!%s old=%p new=%p writeback=%s\r\n",
                    importedDll, functionName,
                    reinterpret_cast<void*>(previous), newFunction, result);
            }
            Wrp81LogMessage(line);
            return writeOk ? TRUE : FALSE;
        }
    }
    return FALSE;
}

// Read-only locator for the pinned ApplicationFrame import slot. Returns the
// matched entry's IAT slot RVA, not the USER32 descriptor's FirstThunk base;
// CreateWindowInBandEx is not the first import in the real module.
extern "C" ULONG_PTR WINAPI Wrp81FindApplicationFrameIatSlotRva(
    HMODULE module) noexcept {
    if (module == nullptr) {
        return 0;
    }
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr) {
        return 0;
    }
    IMAGE_DATA_DIRECTORY* directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory->VirtualAddress == 0 || directory->Size == 0) {
        return 0;
    }

    auto* base = reinterpret_cast<BYTE*>(module);
    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        base + directory->VirtualAddress);
    for (; descriptor->Name != 0; ++descriptor) {
        const char* importedDll =
            reinterpret_cast<const char*>(base + descriptor->Name);
        if (_stricmp(importedDll, "USER32.dll") != 0 ||
            descriptor->OriginalFirstThunk == 0 ||
            descriptor->FirstThunk == 0) {
            continue;
        }
        auto* lookupBase = reinterpret_cast<IMAGE_THUNK_DATA*>(
            base + descriptor->OriginalFirstThunk);
        for (auto* lookup = lookupBase; lookup->u1.AddressOfData != 0;
            ++lookup) {
            if ((lookup->u1.Ordinal & IMAGE_ORDINAL_FLAG) != 0) {
                continue;
            }
            auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                base + lookup->u1.AddressOfData);
            if (std::strcmp(byName->Name, "CreateWindowInBandEx") == 0) {
                const ULONG_PTR entryIndex =
                    static_cast<ULONG_PTR>(lookup - lookupBase);
                return descriptor->FirstThunk +
                    entryIndex * sizeof(IMAGE_THUNK_DATA64);
            }
        }
    }
    return 0;
}

static volatile LONG g_appFrameIatHookState = 0;

extern "C" LONG WINAPI Wrp81GetApplicationFrameIatHookState() noexcept {
    return InterlockedCompareExchange(&g_appFrameIatHookState, 0, 0);
}

extern "C" void WINAPI Wrp81ResetApplicationFrameIatHookState() noexcept {
    InterlockedExchange(&g_appFrameIatHookState, 0);
}

extern "C" BOOL Wrp81InstallApplicationFrameIatHook(HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    HMODULE self = nullptr;
    GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCSTR>(&Wrp81InstallApplicationFrameIatHook), &self);
    if (module == self) {
        return FALSE;
    }

    const LONG prior =
        InterlockedCompareExchange(&g_appFrameIatHookState, 2, 0);
    if (prior != 0) {
        return prior == 1 ? TRUE : FALSE;
    }

    const ULONG_PTR slotRva = Wrp81FindApplicationFrameIatSlotRva(module);
    void* const hook = reinterpret_cast<void*>(&Hooked_CreateWindowInBandEx);
    void* previous = nullptr;
    BOOL ok = FALSE;
    if (slotRva != 0x6AE08) {
        char line[192] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: ApplicationFrame CreateWindowInBandEx IAT hook FAILED "
            "rva=0x%llX expected=0x6AE08\r\n",
            static_cast<unsigned long long>(slotRva));
        Wrp81LogMessage(line);
    } else {
        ok = PatchImport(module, "USER32.dll", "CreateWindowInBandEx", 0,
            false, hook, &previous);
        const BOOL previousIsSelf = ok && previous == hook;
        if (ok && previous != nullptr && !previousIsSelf) {
            Wrp81SetRealApplicationFrameCreateWindowInBandEx(previous);
        } else {
            ok = FALSE;
        }
        char line[256] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: ApplicationFrame CreateWindowInBandEx IAT hook %s "
            "rva=0x%llX real=%p\r\n",
            ok ? "installed" : "FAILED",
            static_cast<unsigned long long>(slotRva), previous);
        Wrp81LogMessage(line);
    }

    InterlockedExchange(&g_appFrameIatHookState, ok ? 1 : 3);
    return ok ? TRUE : FALSE;
}

// ---- UxTheme theme-metric IAT probe ---------------------------------------
// Bitmask: 1=OpenThemeData, 2=GetThemePartSize, 4=IsThemePartDefined,
// 8=part13 diagnostic ready, 16=GetThemeFilename, 32=GetThemeInt,
// 64=GetThemeMargins, 128=GetThemePropertyOrigin, 0x100=installing.
// Log-and-forward only; no return value or argument changes.
static constexpr LONG kThemeProbeInstalling = 0x100L;
static volatile LONG g_themeProbeState = 0;

extern "C" LONG WINAPI Wrp81GetThemeProbeState() noexcept {
    return InterlockedCompareExchange(&g_themeProbeState, 0, 0);
}

extern "C" void WINAPI Wrp81ResetThemeProbeState() noexcept {
    // TDD state seam only. Real pointers stay valid so any still-patched IAT
    // slot keeps forwarding to UxTheme instead of becoming a NULL-returning
    // stub.
    InterlockedExchange(&g_themeProbeState, 0);
}

extern "C" BOOL WINAPI Wrp81InstallThemeProbe(HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    HMODULE self = nullptr;
    GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCSTR>(&Wrp81InstallThemeProbe), &self);
    if (module == self) {
        return FALSE;
    }

    const LONG current =
        InterlockedCompareExchange(&g_themeProbeState, 0, 0);
    if ((current & kThemeProbeInstalling) != 0) {
        return FALSE;
    }
    InterlockedOr(&g_themeProbeState, kThemeProbeInstalling);

    void* const hookOpen = reinterpret_cast<void*>(&Hooked_OpenThemeData);
    void* const hookPartSize =
        reinterpret_cast<void*>(&Hooked_GetThemePartSize);
    void* const hookPartDefined =
        reinterpret_cast<void*>(&Hooked_IsThemePartDefined);
    void* const hookFilename =
        reinterpret_cast<void*>(&Hooked_GetThemeFilename);
    void* const hookInt = reinterpret_cast<void*>(&Hooked_GetThemeInt);
    void* const hookMargins =
        reinterpret_cast<void*>(&Hooked_GetThemeMargins);
    void* const hookOrigin =
        reinterpret_cast<void*>(&Hooked_GetThemePropertyOrigin);
    void* previousOpen = nullptr;
    void* previousPartSize = nullptr;
    void* previousPartDefined = nullptr;
    void* previousFilename = nullptr;
    void* previousInt = nullptr;
    void* previousMargins = nullptr;
    void* previousOrigin = nullptr;
    const BOOL patchedOpen = PatchImport(module, "UxTheme.dll",
        "OpenThemeData", 0, false, hookOpen, &previousOpen);
    const BOOL patchedPartSize = PatchImport(module, "UxTheme.dll",
        "GetThemePartSize", 0, false, hookPartSize, &previousPartSize);
    const BOOL patchedPartDefined = PatchImport(module, "UxTheme.dll",
        "IsThemePartDefined", 0, false, hookPartDefined, &previousPartDefined);
    const BOOL patchedFilename = PatchImport(module, "UxTheme.dll",
        "GetThemeFilename", 0, false, hookFilename, &previousFilename);
    const BOOL patchedInt = PatchImport(module, "UxTheme.dll",
        "GetThemeInt", 0, false, hookInt, &previousInt);
    const BOOL patchedMargins = PatchImport(module, "UxTheme.dll",
        "GetThemeMargins", 0, false, hookMargins, &previousMargins);
    const BOOL patchedOrigin = PatchImport(module, "UxTheme.dll",
        "GetThemePropertyOrigin", 0, false, hookOrigin, &previousOrigin);

    const bool openInstalled =
        patchedOpen != FALSE && previousOpen != nullptr;
    const bool partSizeInstalled =
        patchedPartSize != FALSE && previousPartSize != nullptr;
    const bool partDefinedInstalled =
        patchedPartDefined != FALSE && previousPartDefined != nullptr;
    const bool filenameInstalled =
        patchedFilename != FALSE && previousFilename != nullptr;
    const bool intInstalled =
        patchedInt != FALSE && previousInt != nullptr;
    const bool marginsInstalled =
        patchedMargins != FALSE && previousMargins != nullptr;
    const bool originInstalled =
        patchedOrigin != FALSE && previousOrigin != nullptr;

    // Real pointers are monotonic: a later module with no target slot must
    // never clear pointers still used by an already-patched module.
    bool realApisChanged = false;
    if (openInstalled && previousOpen != hookOpen) {
        realApisChanged = true;
    }
    if (partSizeInstalled && previousPartSize != hookPartSize) {
        realApisChanged = true;
    }
    if (partDefinedInstalled && previousPartDefined != hookPartDefined) {
        realApisChanged = true;
    }
    if (filenameInstalled && previousFilename != hookFilename) {
        realApisChanged = true;
    }
    if (intInstalled && previousInt != hookInt) {
        realApisChanged = true;
    }
    if (marginsInstalled && previousMargins != hookMargins) {
        realApisChanged = true;
    }
    if (originInstalled && previousOrigin != hookOrigin) {
        realApisChanged = true;
    }
    const bool anyInstalled = openInstalled || partSizeInstalled ||
        partDefinedInstalled || filenameInstalled || intInstalled ||
        marginsInstalled || originInstalled;
    if (realApisChanged) {
        Wrp81SetRealThemeProbeApis(previousOpen, previousPartSize,
            previousPartDefined, previousFilename, previousInt,
            previousMargins, previousOrigin);
    }

    if (openInstalled) {
        InterlockedOr(&g_themeProbeState, 1L);
    }
    if (partSizeInstalled) {
        InterlockedOr(&g_themeProbeState, 2L);
    }
    if (partDefinedInstalled) {
        InterlockedOr(&g_themeProbeState, 4L);
    }
    if (filenameInstalled) {
        InterlockedOr(&g_themeProbeState, 16L);
    }
    if (intInstalled) {
        InterlockedOr(&g_themeProbeState, 32L);
    }
    if (marginsInstalled) {
        InterlockedOr(&g_themeProbeState, 64L);
    }
    if (originInstalled) {
        InterlockedOr(&g_themeProbeState, 128L);
    }
    // explorer.exe imports only some of the query APIs; the rest are resolved
    // from the loaded UxTheme export table, so the diagnostic can still run.
    if (anyInstalled && Wrp81ThemeDiagReady()) {
        InterlockedOr(&g_themeProbeState, 8L);
    }
    InterlockedAnd(&g_themeProbeState, ~kThemeProbeInstalling);

    const LONG published =
        InterlockedCompareExchange(&g_themeProbeState, 0, 0);
    char line[288] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme probe installed open=%d partSize=%d partDefined=%d "
        "filename=%d int=%d margins=%d origin=%d state=0x%lX\r\n",
        openInstalled ? 1 : 0, partSizeInstalled ? 1 : 0,
        partDefinedInstalled ? 1 : 0, filenameInstalled ? 1 : 0,
        intInstalled ? 1 : 0, marginsInstalled ? 1 : 0,
        originInstalled ? 1 : 0,
        static_cast<unsigned long>(published));
    Wrp81LogMessage(line);
    return openInstalled && partSizeInstalled && partDefinedInstalled
        ? TRUE : FALSE;
}

// ---- user32 TrackPopupMenu / TrackPopupMenuEx log-only IAT hooks ----------
// State is a bitmask so one wrp81.dll can instrument explorer.exe and a
// later-loaded twinui module independently: 1=Ex, 2=Plain, 4=installing.
static volatile LONG g_trackPopupMenuIatHookState = 0;
static void* g_trackPopupMenuRealEx = nullptr;
static void* g_trackPopupMenuRealPlain = nullptr;

extern "C" LONG WINAPI Wrp81GetTrackPopupMenuIatHookState() noexcept {
    return InterlockedCompareExchange(&g_trackPopupMenuIatHookState, 0, 0);
}

extern "C" void WINAPI Wrp81ResetTrackPopupMenuIatHookState() noexcept {
    // TDD state seam only. Real pointers stay valid so any still-patched IAT
    // slot keeps forwarding to USER32 instead of becoming a FALSE-returning
    // stub.
    InterlockedExchange(&g_trackPopupMenuIatHookState, 0);
}

extern "C" BOOL Wrp81InstallTrackPopupMenuIatHook(HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    HMODULE self = nullptr;
    GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCSTR>(&Wrp81InstallTrackPopupMenuIatHook), &self);
    if (module == self) {
        return FALSE;
    }

    const LONG current =
        InterlockedCompareExchange(&g_trackPopupMenuIatHookState, 0, 0);
    if ((current & 4L) != 0) {
        return FALSE;
    }
    InterlockedOr(&g_trackPopupMenuIatHookState, 4L);

    void* const hookEx = reinterpret_cast<void*>(&Hooked_TrackPopupMenuEx);
    void* const hookPlain = reinterpret_cast<void*>(&Hooked_TrackPopupMenu);
    void* previousEx = nullptr;
    void* previousPlain = nullptr;
    const BOOL patchedEx = PatchImport(module, "USER32.dll",
        "TrackPopupMenuEx", 0, false, hookEx, &previousEx);
    const BOOL patchedPlain = PatchImport(module, "USER32.dll",
        "TrackPopupMenu", 0, false, hookPlain, &previousPlain);

    const bool exInstalled = patchedEx != FALSE && previousEx != nullptr;
    const bool plainInstalled = patchedPlain != FALSE &&
        previousPlain != nullptr;
    // Real pointers are monotonic: a later module with no target slot must
    // never clear pointers still used by an already-patched module.
    bool realApisChanged = false;
    if (exInstalled && previousEx != hookEx) {
        g_trackPopupMenuRealEx = previousEx;
        realApisChanged = true;
    }
    if (plainInstalled && previousPlain != hookPlain) {
        g_trackPopupMenuRealPlain = previousPlain;
        realApisChanged = true;
    }
    if (realApisChanged) {
        Wrp81SetRealTrackPopupMenuApis(g_trackPopupMenuRealEx,
            g_trackPopupMenuRealPlain);
    }

    if (exInstalled) {
        InterlockedOr(&g_trackPopupMenuIatHookState, 1L);
    }
    if (plainInstalled) {
        InterlockedOr(&g_trackPopupMenuIatHookState, 2L);
    }
    InterlockedAnd(&g_trackPopupMenuIatHookState, ~4L);

    char line[192] = {0};
    std::snprintf(line, sizeof(line),
        "iat: diag TrackPopupMenu slots ex=%d plain=%d\r\n",
        exInstalled ? 1 : 0, plainInstalled ? 1 : 0);
    Wrp81LogMessage(line);
    return exInstalled || plainInstalled ? TRUE : FALSE;
}

// ---- twinui.pcshell.dll FrameWrapper::SetWindowBand vtable slot hook -------
// Log only. The slot RVAs come from direct-CDB passes recorded in
// docs/real-target-report.md section 12.21.21 (10.0.19041.7844 as shipped) and
// the dump recovered from Sandbox run 4940. Two known releases are supported:
//   slot 0x50EE70, SetWindowBand low 16 bits 0x5930 (original pin)
//   slot 0x50FE70, SetWindowBand low 16 bits 0x5CE0 (10.0.19041.7844)
// Both use the same 30-byte non-relocatable prologue. The target is validated
// fail-closed: it must be inside an executable section, its low 16 bits must
// be one of the observed page-relative function offsets, and its full 30-byte
// non-relocatable prologue must match byte-for-byte. Any mismatch leaves the
// slot unchanged and sets terminal hook state 3. Rejection logs name the
// candidate target RVA and the failing sub-condition.
constexpr ULONG_PTR kFrameWrapperSlotRvas[] = {0x50EE70, 0x50FE70};
constexpr ULONG_PTR kFrameWrapperTargetRvaLow16s[] = {0x5930, 0x5CE0};
constexpr DWORD kFrameWrapperExecutableSectionFlags =
    IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE;
constexpr BYTE kFrameWrapperSetWindowBandPrologue[] = {
    0x40, 0x53,                         // push rbx
    0x48, 0x83, 0xEC, 0x30,             // sub rsp,30h
    0x4C, 0x8B, 0x51, 0x18,             // mov r10,[rcx+18h]
    0x44, 0x8B, 0xCA,                   // mov r9d,edx
    0x48, 0x8B, 0x51, 0x20,             // mov rdx,[rcx+20h]
    0x45, 0x33, 0xC0,                   // xor r8d,r8d
    0x49, 0x8B, 0xCA,                   // mov rcx,r10
    0x49, 0x8B, 0x02,                   // mov rax,[r10]
    0x48, 0x8B, 0x40, 0x20,             // mov rax,[rax+20h]
};

enum class Wrp81FrameWrapperReject : unsigned char {
    None = 0,
    NoModule,
    NoNtHeaders,
    ImageTooSmall,
    TargetBelowBase,
    NotExecutableSection,
    WrongLow16,
    PrologueMismatch,
};

static const char* Wrp81FrameWrapperRejectName(
    Wrp81FrameWrapperReject reject) noexcept {
    switch (reject) {
        case Wrp81FrameWrapperReject::None:
            return "none";
        case Wrp81FrameWrapperReject::NoModule:
            return "no_module";
        case Wrp81FrameWrapperReject::NoNtHeaders:
            return "no_nt_headers";
        case Wrp81FrameWrapperReject::ImageTooSmall:
            return "image_too_small";
        case Wrp81FrameWrapperReject::TargetBelowBase:
            return "target_below_base";
        case Wrp81FrameWrapperReject::NotExecutableSection:
            return "not_executable_section";
        case Wrp81FrameWrapperReject::WrongLow16:
            return "wrong_low16";
        case Wrp81FrameWrapperReject::PrologueMismatch:
            return "prologue_mismatch";
        default:
            return "unknown";
    }
}

static bool Wrp81RvaInsideExecutableSection(
    const IMAGE_NT_HEADERS* nt, ULONG_PTR rva, ULONG_PTR length) noexcept {
    if (nt == nullptr || length == 0) {
        return false;
    }
    const ULONG_PTR imageEnd = nt->OptionalHeader.SizeOfImage;
    if (rva >= imageEnd || length > imageEnd - rva) {
        return false;
    }
    const auto* section = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        reinterpret_cast<const BYTE*>(nt) +
        FIELD_OFFSET(IMAGE_NT_HEADERS, OptionalHeader) +
        nt->FileHeader.SizeOfOptionalHeader);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++section) {
        if ((section->Characteristics & kFrameWrapperExecutableSectionFlags) !=
            kFrameWrapperExecutableSectionFlags) {
            continue;
        }
        const ULONG_PTR sectionRva = section->VirtualAddress;
        ULONG_PTR sectionSize = section->Misc.VirtualSize != 0
            ? section->Misc.VirtualSize
            : section->SizeOfRawData;
        if (sectionSize == 0 || sectionRva >= imageEnd) {
            continue;
        }
        if (sectionSize > imageEnd - sectionRva) {
            sectionSize = imageEnd - sectionRva;
        }
        if (sectionSize < length || rva < sectionRva) {
            continue;
        }
        if (rva - sectionRva <= sectionSize - length) {
            return true;
        }
    }
    return false;
}

static bool Wrp81IsAllowedFrameWrapperSetWindowBandTarget(
    HMODULE module, ULONG_PTR target, ULONG_PTR* outTargetRva,
    Wrp81FrameWrapperReject* outReject) noexcept {
    if (outTargetRva != nullptr) {
        *outTargetRva = 0;
    }
    if (outReject != nullptr) {
        *outReject = Wrp81FrameWrapperReject::None;
    }
    if (module == nullptr) {
        if (outReject != nullptr) {
            *outReject = Wrp81FrameWrapperReject::NoModule;
        }
        return false;
    }
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr) {
        if (outReject != nullptr) {
            *outReject = Wrp81FrameWrapperReject::NoNtHeaders;
        }
        return false;
    }
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(module);
    if (target < base) {
        if (outReject != nullptr) {
            *outReject = Wrp81FrameWrapperReject::TargetBelowBase;
        }
        return false;
    }
    const ULONG_PTR targetRva = target - base;
    if (outTargetRva != nullptr) {
        *outTargetRva = targetRva;
    }
    if (!Wrp81RvaInsideExecutableSection(nt, targetRva,
            sizeof(kFrameWrapperSetWindowBandPrologue))) {
        if (outReject != nullptr) {
            *outReject = Wrp81FrameWrapperReject::NotExecutableSection;
        }
        return false;
    }
    bool low16Allowed = false;
    for (const ULONG_PTR allowedLow16 : kFrameWrapperTargetRvaLow16s) {
        if ((targetRva & 0xFFFF) == allowedLow16) {
            low16Allowed = true;
            break;
        }
    }
    if (!low16Allowed) {
        if (outReject != nullptr) {
            *outReject = Wrp81FrameWrapperReject::WrongLow16;
        }
        return false;
    }
    if (std::memcmp(reinterpret_cast<const void*>(target),
            kFrameWrapperSetWindowBandPrologue,
            sizeof(kFrameWrapperSetWindowBandPrologue)) != 0) {
        if (outReject != nullptr) {
            *outReject = Wrp81FrameWrapperReject::PrologueMismatch;
        }
        return false;
    }
    return true;
}

static ULONG_PTR Wrp81FindFrameWrapperSetWindowBandVtableSlotRvaImpl(
    HMODULE module, ULONG_PTR* outTargetRva,
    Wrp81FrameWrapperReject* outReject) noexcept {
    if (outTargetRva != nullptr) {
        *outTargetRva = 0;
    }
    if (outReject != nullptr) {
        *outReject = Wrp81FrameWrapperReject::None;
    }
    if (module == nullptr) {
        if (outReject != nullptr) {
            *outReject = Wrp81FrameWrapperReject::NoModule;
        }
        return 0;
    }
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr) {
        if (outReject != nullptr) {
            *outReject = Wrp81FrameWrapperReject::NoNtHeaders;
        }
        return 0;
    }
    ULONG_PTR primaryTargetRva = 0;
    Wrp81FrameWrapperReject primaryReject = Wrp81FrameWrapperReject::None;
    bool havePrimary = false;
    for (const ULONG_PTR slotRva : kFrameWrapperSlotRvas) {
        if (nt->OptionalHeader.SizeOfImage <= slotRva + sizeof(ULONG_PTR)) {
            if (!havePrimary) {
                primaryReject = Wrp81FrameWrapperReject::ImageTooSmall;
                havePrimary = true;
            }
            continue;
        }
        const ULONG_PTR* slot = reinterpret_cast<const ULONG_PTR*>(
            reinterpret_cast<BYTE*>(module) + slotRva);
        ULONG_PTR candidateTargetRva = 0;
        Wrp81FrameWrapperReject candidateReject = Wrp81FrameWrapperReject::None;
        if (Wrp81IsAllowedFrameWrapperSetWindowBandTarget(module, *slot,
                &candidateTargetRva, &candidateReject)) {
            if (outTargetRva != nullptr) {
                *outTargetRva = candidateTargetRva;
            }
            if (outReject != nullptr) {
                *outReject = Wrp81FrameWrapperReject::None;
            }
            return slotRva;
        }
        if (!havePrimary) {
            primaryTargetRva = candidateTargetRva;
            primaryReject = candidateReject;
            havePrimary = true;
        }
    }
    if (outTargetRva != nullptr) {
        *outTargetRva = primaryTargetRva;
    }
    if (outReject != nullptr) {
        *outReject = primaryReject;
    }
    return 0;
}

extern "C" ULONG_PTR WINAPI
Wrp81FindFrameWrapperSetWindowBandVtableSlotRva(HMODULE module) noexcept {
    return Wrp81FindFrameWrapperSetWindowBandVtableSlotRvaImpl(
        module, nullptr, nullptr);
}

static volatile LONG g_frameWrapperSetWindowBandHookState = 0;
static volatile ULONG_PTR g_frameWrapperSetWindowBandAcceptedRva = 0;

extern "C" LONG WINAPI
Wrp81GetFrameWrapperSetWindowBandHookState() noexcept {
    return InterlockedCompareExchange(&g_frameWrapperSetWindowBandHookState,
        0, 0);
}

extern "C" void WINAPI
Wrp81ResetFrameWrapperSetWindowBandHookState() noexcept {
    InterlockedExchange(&g_frameWrapperSetWindowBandHookState, 0);
}

extern "C" BOOL Wrp81InstallFrameWrapperSetWindowBandHook(
    HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    HMODULE self = nullptr;
    GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCSTR>(&Wrp81InstallFrameWrapperSetWindowBandHook),
        &self);
    if (module == self) {
        return FALSE;
    }

    const LONG prior = InterlockedCompareExchange(
        &g_frameWrapperSetWindowBandHookState, 2, 0);
    if (prior != 0) {
        return prior == 1 ? TRUE : FALSE;
    }

    ULONG_PTR targetRva = 0;
    Wrp81FrameWrapperReject reject = Wrp81FrameWrapperReject::None;
    const ULONG_PTR slotRva =
        Wrp81FindFrameWrapperSetWindowBandVtableSlotRvaImpl(
            module, &targetRva, &reject);
    ULONG_PTR* slot = nullptr;
    ULONG_PTR previous = 0;
    BOOL ok = FALSE;
    if (slotRva == 0) {
        char line[384] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: twinui FrameWrapper SetWindowBand vtable hook FAILED "
            "rva=0x%llX expected=0x%llX|0x%llX targetRva=0x%llX reason=%s\r\n",
            static_cast<unsigned long long>(slotRva),
            static_cast<unsigned long long>(kFrameWrapperSlotRvas[0]),
            static_cast<unsigned long long>(kFrameWrapperSlotRvas[1]),
            static_cast<unsigned long long>(targetRva),
            Wrp81FrameWrapperRejectName(reject));
        Wrp81LogMessage(line);
    } else {
        slot = reinterpret_cast<ULONG_PTR*>(
            reinterpret_cast<BYTE*>(module) + slotRva);
        previous = *slot;
        const bool allowed = Wrp81IsAllowedFrameWrapperSetWindowBandTarget(
            module, previous, &targetRva, &reject);
        const ULONG_PTR hook =
            reinterpret_cast<ULONG_PTR>(&Hooked_FrameWrapperSetWindowBand);
        if (previous == hook) {
            targetRva = g_frameWrapperSetWindowBandAcceptedRva;
            ok = TRUE;
        } else if (!allowed) {
            char line[384] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: twinui FrameWrapper SetWindowBand vtable hook FAILED "
                "slotRva=0x%llX target=%p targetRva=0x%llX target_rejected "
                "reason=%s\r\n",
                static_cast<unsigned long long>(slotRva),
                reinterpret_cast<void*>(previous),
                static_cast<unsigned long long>(targetRva),
                Wrp81FrameWrapperRejectName(reject));
            Wrp81LogMessage(line);
        } else {
            Wrp81SetRealFrameWrapperSetWindowBand(
                reinterpret_cast<void*>(previous), targetRva, slotRva);
            ok = WriteIatSlot(slot, hook) ? TRUE : FALSE;
        }
        if (ok) {
            g_frameWrapperSetWindowBandAcceptedRva = targetRva;
        }
        if (ok || previous == hook) {
            char line[256] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: twinui FrameWrapper SetWindowBand vtable hook %s "
                "rva=0x%llX real=%p targetRva=0x%llX\r\n",
                ok ? "installed" : "FAILED",
                static_cast<unsigned long long>(slotRva),
                reinterpret_cast<void*>(previous),
                static_cast<unsigned long long>(targetRva));
            Wrp81LogMessage(line);
        }
    }

    InterlockedExchange(&g_frameWrapperSetWindowBandHookState,
        ok ? 1 : 3);
    return ok ? TRUE : FALSE;
}

// ---- Diagnostic RaiseFailFastException capture -----------------------------
// Read-only/log-and-forward only. The hook records the exact EXCEPTION_RECORD,
// flushes the log, then calls the original function with the same arguments.
// It never changes arguments, flags, context, or exception disposition.
using RaiseFailFastExceptionFn = void (WINAPI *)(PEXCEPTION_RECORD, PCONTEXT, DWORD);
static RaiseFailFastExceptionFn g_realRaiseFailFastException = nullptr;

extern "C" size_t WINAPI Wrp81FormatRaiseFailFastDiagnostic(
    const EXCEPTION_RECORD* record, char* out, size_t outSize) noexcept {
    if (record == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const ULONG_PTR p0 = record->NumberParameters > 0
        ? record->ExceptionInformation[0] : 0;
    const ULONG_PTR p1 = record->NumberParameters > 1
        ? record->ExceptionInformation[1] : 0;
    const ULONG_PTR p2 = record->NumberParameters > 2
        ? record->ExceptionInformation[2] : 0;
    const ULONG_PTR p3 = record->NumberParameters > 3
        ? record->ExceptionInformation[3] : 0;
    const int used = std::snprintf(out, outSize,
        "raise-fail-fast code=0x%08lX flags=0x%08lX n=%lu hresult=0x%08lX "
        "p0=0x%016llX p1=0x%016llX p2=0x%016llX p3=0x%016llX record=%p\r\n",
        static_cast<unsigned long>(record->ExceptionCode),
        static_cast<unsigned long>(record->ExceptionFlags),
        static_cast<unsigned long>(record->NumberParameters),
        static_cast<unsigned long>(static_cast<unsigned int>(p0)),
        static_cast<unsigned long long>(p0),
        static_cast<unsigned long long>(p1),
        static_cast<unsigned long long>(p2),
        static_cast<unsigned long long>(p3),
        record);
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

static void LogRaiseFailFastStack() noexcept {
    using CaptureStackFn = USHORT (NTAPI *)(DWORD, DWORD, PVOID*, PDWORD);
    FARPROC raw = GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
        "RtlCaptureStackBackTrace");
    if (raw == nullptr) {
        Wrp81LogMessage("wrp81: raise-fail-fast-stack unavailable\r\n");
        return;
    }
    CaptureStackFn capture = nullptr;
    std::memcpy(&capture, &raw, sizeof(capture));
    void* frames[24] = {};
    const USHORT count = capture(0, ARRAYSIZE(frames), frames, nullptr);
    for (USHORT i = 0; i < count; ++i) {
        const uintptr_t address = reinterpret_cast<uintptr_t>(frames[i]);
        HMODULE module = nullptr;
        char path[MAX_PATH] = {0};
        char name[128] = "?";
        uintptr_t base = 0;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                   GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCSTR>(address), &module) &&
            module != nullptr) {
            base = reinterpret_cast<uintptr_t>(module);
            const DWORD length = GetModuleFileNameA(module, path, ARRAYSIZE(path));
            if (length > 0) {
                const char* leaf = path;
                for (DWORD j = 0; j < length; ++j) {
                    if (path[j] == '\\' || path[j] == '/') {
                        leaf = path + j + 1;
                    }
                }
                std::snprintf(name, sizeof(name), "%s", leaf);
            }
        }
        const uintptr_t rva = base != 0 && address >= base
            ? address - base : 0;
        char line[320] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: raise-fail-fast-stack[%u]=%p %s+0x%llX\r\n",
            static_cast<unsigned>(i), frames[i], name,
            static_cast<unsigned long long>(rva));
        Wrp81LogMessage(line);
    }
}

// ---- Read-only pcshell global +0x98 chain diagnostic -----------------------
// FUN_1801cc9f0 loads [twinui.pcshell.dll+0x652290], then [+0x98], then the
// vtable's +0x20 slot and tail-jumps through the CFG dispatch IAT. This helper
// only reads those pointers under IsBadReadPtr guards and renders a log line.
// It never writes memory, calls a vtable slot, or changes an HRESULT/object.
constexpr ULONG_PTR kWrp81PcshellGlobalRva = 0x652290;

extern "C" size_t WINAPI Wrp81FormatPcshellGlobalDiagnostic(
    const Wrp81PcshellGlobalSnapshot* snapshot, char* out,
    size_t outSize) noexcept {
    if (snapshot == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    char module[128] = {0};
    if (snapshot->stage == 0) {
        std::snprintf(module, sizeof(module), "%.*s", 127, snapshot->module);
    }
    if (module[0] == '\0') {
        std::snprintf(module, sizeof(module), "?");
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: pcshell-global base=0x%016llX global=0x%016llX "
        "obj=0x%016llX slot98=0x%016llX vtable=0x%016llX target=0x%016llX "
        "resolved=%s+0x%llX stage=%u\r\n",
        static_cast<unsigned long long>(snapshot->moduleBase),
        static_cast<unsigned long long>(snapshot->globalAddress),
        static_cast<unsigned long long>(snapshot->objectPtr),
        static_cast<unsigned long long>(snapshot->slot98),
        static_cast<unsigned long long>(snapshot->vtable),
        static_cast<unsigned long long>(snapshot->target),
        module,
        static_cast<unsigned long long>(snapshot->stage == 0
            ? snapshot->targetRva : 0),
        snapshot->stage);
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" size_t WINAPI Wrp81ReadPcshellGlobalDiagnostic(
    ULONG_PTR moduleBase, char* out, size_t outSize) noexcept {
    Wrp81PcshellGlobalSnapshot snapshot = {};
    snapshot.moduleBase = moduleBase;
    snapshot.globalRva = kWrp81PcshellGlobalRva;
    snapshot.globalAddress = moduleBase + kWrp81PcshellGlobalRva;
    const auto emit = [&snapshot, out, outSize]() -> size_t {
        return Wrp81FormatPcshellGlobalDiagnostic(&snapshot, out, outSize);
    };

    if (moduleBase == 0) {
        snapshot.stage = 1;
        return emit();
    }
    if (IsBadReadPtr(reinterpret_cast<const void*>(snapshot.globalAddress),
            sizeof(ULONG_PTR))) {
        snapshot.stage = 2;
        return emit();
    }
    snapshot.objectPtr = *reinterpret_cast<const ULONG_PTR*>(
        snapshot.globalAddress);
    if (snapshot.objectPtr == 0) {
        snapshot.stage = 3;
        return emit();
    }
    const ULONG_PTR slotAddress = snapshot.objectPtr + 0x98;
    if (IsBadReadPtr(reinterpret_cast<const void*>(slotAddress),
            sizeof(ULONG_PTR))) {
        snapshot.stage = 4;
        return emit();
    }
    snapshot.slot98 = *reinterpret_cast<const ULONG_PTR*>(slotAddress);
    if (snapshot.slot98 == 0 ||
        IsBadReadPtr(reinterpret_cast<const void*>(snapshot.slot98),
            sizeof(ULONG_PTR))) {
        snapshot.stage = 4;
        return emit();
    }
    snapshot.vtable = *reinterpret_cast<const ULONG_PTR*>(snapshot.slot98);
    if (snapshot.vtable == 0) {
        snapshot.stage = 5;
        return emit();
    }
    const ULONG_PTR targetSlot = snapshot.vtable + 0x20;
    if (IsBadReadPtr(reinterpret_cast<const void*>(targetSlot),
            sizeof(ULONG_PTR))) {
        snapshot.stage = 6;
        return emit();
    }
    snapshot.target = *reinterpret_cast<const ULONG_PTR*>(targetSlot);
    if (snapshot.target == 0) {
        snapshot.stage = 6;
        return emit();
    }

    HMODULE module = nullptr;
    char path[MAX_PATH] = {0};
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCSTR>(snapshot.target),
                            &module) ||
        module == nullptr ||
        GetModuleFileNameA(module, path, ARRAYSIZE(path)) == 0) {
        snapshot.stage = 7;
        return emit();
    }
    snapshot.targetBase = reinterpret_cast<ULONG_PTR>(module);
    snapshot.targetRva = snapshot.target >= snapshot.targetBase
        ? snapshot.target - snapshot.targetBase : 0;
    const char* leaf = path;
    for (DWORD j = 0; path[j] != '\0'; ++j) {
        if (path[j] == '\\' || path[j] == '/') {
            leaf = path + j + 1;
        }
    }
    std::snprintf(snapshot.module, sizeof(snapshot.module), "%s", leaf);
    snapshot.stage = 0;
    return emit();
}

extern "C" void WINAPI Hooked_RaiseFailFastException(
    PEXCEPTION_RECORD exceptionRecord, PCONTEXT contextRecord,
    DWORD dwFlags) noexcept {
    char line[512] = {0};
    if (Wrp81FormatRaiseFailFastDiagnostic(exceptionRecord, line,
            sizeof(line)) != 0) {
        Wrp81LogMessage(line);
    }
    char contextLine[192] = {0};
    std::snprintf(contextLine, sizeof(contextLine),
        "wrp81: raise-fail-fast-context context=%p flags=0x%08lX\r\n",
        contextRecord, static_cast<unsigned long>(dwFlags));
    Wrp81LogMessage(contextLine);
    LogRaiseFailFastStack();

    // Diagnostic-only: resolve the pcshell global +0x98 -> vtable+0x20 target
    // that FUN_1801cc9f0 tail-jumps through, immediately before forwarding.
    HMODULE pcshell = GetModuleHandleW(L"twinui.pcshell.dll");
    char pcshellLine[512] = {0};
    if (Wrp81ReadPcshellGlobalDiagnostic(
            reinterpret_cast<ULONG_PTR>(pcshell), pcshellLine,
            sizeof(pcshellLine)) != 0) {
        Wrp81LogMessage(pcshellLine);
    }
    Wrp81FlushLog();

    RaiseFailFastExceptionFn real = g_realRaiseFailFastException;
    if (real == nullptr) {
        FARPROC proc = GetProcAddress(GetModuleHandleW(L"kernelbase.dll"),
            "RaiseFailFastException");
        if (proc != nullptr) {
            std::memcpy(&real, &proc, sizeof(real));
        }
    }
    if (real != nullptr) {
        real(exceptionRecord, contextRecord, dwFlags);
    }
}

extern "C" BOOL Wrp81EnsureRaiseFailFastDiagnostic() noexcept {
    static volatile LONG state = 0; // 0 untried/failed, 1 installed, 2 in progress
    const LONG prior = InterlockedCompareExchange(&state, 2, 0);
    if (prior == 1 || prior == 2) {
        return prior == 1;
    }

    HMODULE twinui = GetModuleHandleW(L"twinui.pcshell.dll");
    if (twinui == nullptr) {
        InterlockedExchange(&state, 0);
        return FALSE;
    }

    void* previous = nullptr;
    const BOOL patched = PatchImport(twinui, nullptr,
        "RaiseFailFastException", 0, false,
        reinterpret_cast<void*>(&Hooked_RaiseFailFastException), &previous);
    if (!patched || previous == nullptr) {
        Wrp81LogMessage("wrp81: raise-fail-fast diagnostic install FAILED\r\n");
        InterlockedExchange(&state, 0);
        return FALSE;
    }

    RaiseFailFastExceptionFn real = nullptr;
    std::memcpy(&real, &previous, sizeof(real));
    g_realRaiseFailFastException = real;
    Wrp81LogMessage("wrp81: raise-fail-fast diagnostic installed\r\n");
    InterlockedExchange(&state, 1);
    return TRUE;
}

// ---- twinui.pcshell.dll site ABI probe diagnostic ---------------------------
// Pure helpers: the formatter only renders a snapshot, and the patch builder
// only computes bytes into caller-provided buffers. Neither patches memory.
extern "C" size_t WINAPI Wrp81FormatSiteProbeDiagnostic(
    const Wrp81SiteProbeSnapshot* snapshot, char* out,
    size_t outSize) noexcept {
    if (snapshot == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: site-probe site=0x%016llX vtable=0x%016llX "
        "target_fn=%s+0x%llX target=0x%016llX arg2=0x%016llX "
        "arg3=0x%016llX -> hr=0x%08lX\r\n",
        static_cast<unsigned long long>(snapshot->site),
        static_cast<unsigned long long>(snapshot->siteVtable),
        snapshot->module,
        static_cast<unsigned long long>(snapshot->moduleRva),
        static_cast<unsigned long long>(snapshot->targetFn),
        static_cast<unsigned long long>(snapshot->arg2),
        static_cast<unsigned long long>(snapshot->arg3),
        static_cast<unsigned long>(static_cast<unsigned int>(snapshot->hr)));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" void WINAPI Wrp81BuildSiteProbePatch(ULONG_PTR callSite,
    ULONG_PTR stub, BYTE expected[6], BYTE replacement[6]) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    static const BYTE kExpected[6] = {0xFF, 0x15, 0x06, 0x75, 0x2B, 0x00};
    std::memcpy(expected, kExpected, sizeof(kExpected));

    const INT64 distance = static_cast<INT64>(stub) -
        (static_cast<INT64>(callSite) + 5);
    const INT32 rel32 = static_cast<INT32>(distance);
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
    replacement[5] = 0x90;
}

// ---- serviceprovider.dll vtable+0x28 ABI probe pure helpers -----------------
// Formatter renders a captured snapshot; patch builder only computes the six
// replacement bytes into caller-provided buffers. Neither touches process
// memory, so both can be verified without loading a wrapped explorer.exe.
extern "C" size_t WINAPI Wrp81FormatServiceProviderProbeDiagnostic(
    const Wrp81ServiceProviderProbeSnapshot* snapshot, char* out,
    size_t outSize) noexcept {
    if (snapshot == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: sp-probe component_this=0x%016llX vtable=0x%016llX "
        "target_fn=%s+0x%llX target=0x%016llX -> hr=0x%08lX\r\n",
        static_cast<unsigned long long>(snapshot->componentThis),
        static_cast<unsigned long long>(snapshot->vtable),
        snapshot->module,
        static_cast<unsigned long long>(snapshot->moduleRva),
        static_cast<unsigned long long>(snapshot->targetFn),
        static_cast<unsigned long>(static_cast<unsigned int>(snapshot->hr)));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" void WINAPI Wrp81BuildServiceProviderProbePatch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[6],
    BYTE replacement[6]) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    static const BYTE kExpected[6] = {0xFF, 0x15, 0xA7, 0x5A, 0x08, 0x00};
    std::memcpy(expected, kExpected, sizeof(kExpected));

    // E8 rel32 is five bytes; the displacement base (and pushed return
    // address) is callSite + 5. The trailing 0x90 occupies that address,
    // so execution resumes at callSite + 6 on return from the hook.
    const INT64 distance = static_cast<INT64>(stub) -
        (static_cast<INT64>(callSite) + 5);
    const INT32 rel32 = static_cast<INT32>(distance);
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
    replacement[5] = 0x90;
}

// Log-and-forward probe for the serviceprovider component's vtable+0x28 entry.
// All four incoming argument registers and the returned HRESULT are passed
// through unchanged; the snapshot only observes them.
static LONG WINAPI Wrp81ServiceProviderProbeHook(ULONG_PTR componentThis,
    ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4) noexcept {
    Wrp81ServiceProviderProbeSnapshot snapshot = {};
    snapshot.componentThis = componentThis;
    std::snprintf(snapshot.module, sizeof(snapshot.module), "?");

    ULONG_PTR vtable = 0;
    std::memcpy(&vtable, reinterpret_cast<const void*>(componentThis),
        sizeof(vtable));
    ULONG_PTR targetFn = 0;
    std::memcpy(&targetFn, reinterpret_cast<const void*>(vtable + 0x28),
        sizeof(targetFn));
    snapshot.vtable = vtable;
    snapshot.targetFn = targetFn;

    HMODULE module = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(targetFn), &module) &&
        module != nullptr) {
        const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(module);
        char path[MAX_PATH] = {0};
        const DWORD length = GetModuleFileNameA(module, path, ARRAYSIZE(path));
        if (length > 0) {
            const char* leaf = path;
            for (DWORD i = 0; i < length; ++i) {
                if (path[i] == '\\' || path[i] == '/') {
                    leaf = path + i + 1;
                }
            }
            std::snprintf(snapshot.module, sizeof(snapshot.module), "%s", leaf);
        }
        if (targetFn >= base) {
            snapshot.moduleRva = targetFn - base;
        }
    }

    using ServiceProviderFn =
        LONG (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    ServiceProviderFn fn = nullptr;
    std::memcpy(&fn, &targetFn, sizeof(fn));
    const LONG hr = fn(componentThis, arg2, arg3, arg4);
    snapshot.hr = hr;

    char line[512] = {0};
    if (Wrp81FormatServiceProviderProbeDiagnostic(&snapshot, line,
            sizeof(line)) != 0) {
        Wrp81LogMessage(line);
    }
    Wrp81FlushLog();
    return hr;
}

static volatile LONG g_serviceProviderProbeState = 0;
// 0 untried, 1 installed, 2 in progress, 3 terminal failure

extern "C" BOOL WINAPI Wrp81InstallServiceProviderProbe(HMODULE module) noexcept {
    const LONG prior = InterlockedCompareExchange(
        &g_serviceProviderProbeState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }

    if (module == nullptr) {
        Wrp81LogMessage(
            "wrp81: serviceprovider probe install FAILED (null module)\r\n");
        InterlockedExchange(&g_serviceProviderProbeState, 3);
        return FALSE;
    }

    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr ||
        static_cast<DWORD64>(0x969B) + 6 > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage(
            "wrp81: serviceprovider probe install FAILED (image too small)\r\n");
        InterlockedExchange(&g_serviceProviderProbeState, 3);
        return FALSE;
    }

    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(module) + 0x969B;
    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage(
            "wrp81: serviceprovider probe install FAILED (no near stub)\r\n");
        InterlockedExchange(&g_serviceProviderProbeState, 3);
        return FALSE;
    }

    const ULONG_PTR hook = reinterpret_cast<ULONG_PTR>(
        &Wrp81ServiceProviderProbeHook);
    const BYTE jump[14] = {
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        static_cast<BYTE>(hook & 0xFF),
        static_cast<BYTE>((hook >> 8) & 0xFF),
        static_cast<BYTE>((hook >> 16) & 0xFF),
        static_cast<BYTE>((hook >> 24) & 0xFF),
        static_cast<BYTE>((hook >> 32) & 0xFF),
        static_cast<BYTE>((hook >> 40) & 0xFF),
        static_cast<BYTE>((hook >> 48) & 0xFF),
        static_cast<BYTE>((hook >> 56) & 0xFF)};
    std::memcpy(stub, jump, sizeof(jump));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(jump));

    BYTE expected[6] = {0};
    BYTE replacement[6] = {0};
    Wrp81BuildServiceProviderProbePatch(site, reinterpret_cast<ULONG_PTR>(stub),
        expected, replacement);
    if (!WriteCheckedCodeBytes(reinterpret_cast<BYTE*>(site), expected,
            replacement, sizeof(replacement))) {
        Wrp81LogMessage(
            "wrp81: serviceprovider probe install FAILED (signature MISMATCH)\r\n");
        InterlockedExchange(&g_serviceProviderProbeState, 3);
        return FALSE;
    }

    char line[200] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: serviceprovider probe installed stub=%p\r\n",
        reinterpret_cast<void*>(stub));
    Wrp81LogMessage(line);
    InterlockedExchange(&g_serviceProviderProbeState, 1);
    return TRUE;
}

// ---- twinui.dll FUN_1800873d0 vtable+0x38 diagnostic ------------------------
// Pure helpers: render a captured snapshot and compute the six replacement
// bytes only. Neither helper touches process memory.
extern "C" size_t WINAPI Wrp81FormatTwinuiVtable38ProbeDiagnostic(
    const Wrp81TwinuiVtable38ProbeSnapshot* snapshot, char* out,
    size_t outSize) noexcept {
    if (snapshot == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: twinui38-probe dat=0x%016llX rcx=0x%016llX "
        "vtable=0x%016llX target_fn=%s+0x%llX target=0x%016llX "
        "rdx_hwnd=0x%016llX r8=0x%016llX r9=0x%016llX -> hr=0x%08lX\r\n",
        static_cast<unsigned long long>(snapshot->dat),
        static_cast<unsigned long long>(snapshot->rcx),
        static_cast<unsigned long long>(snapshot->vtable),
        snapshot->module,
        static_cast<unsigned long long>(snapshot->moduleRva),
        static_cast<unsigned long long>(snapshot->targetFn),
        static_cast<unsigned long long>(snapshot->rdxHwnd),
        static_cast<unsigned long long>(snapshot->r8),
        static_cast<unsigned long long>(snapshot->r9),
        static_cast<unsigned long>(static_cast<unsigned int>(snapshot->hr)));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" void WINAPI Wrp81BuildTwinuiVtable38ProbePatch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[6],
    BYTE replacement[6]) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    // REA read_bytes at 0x18008750e: ff15d4ac4000.
    static const BYTE kExpected[6] = {0xFF, 0x15, 0xD4, 0xAC, 0x40, 0x00};
    std::memcpy(expected, kExpected, sizeof(kExpected));

    // E8 rel32 is five bytes; callSite + 5 is the displacement base and the
    // pushed return address, where the trailing 0x90 resumes execution.
    const INT64 distance = static_cast<INT64>(stub) -
        (static_cast<INT64>(callSite) + 5);
    const INT32 rel32 = static_cast<INT32>(distance);
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
    replacement[5] = 0x90;
}

// Log-and-forward hook for the [DAT_1805bcff8 + 0x38] call in FUN_1800873d0.
// RCX is the DAT pointer, RDX the WindowManagementEvents HWND, R8 the literal
// 1, and R9 the incoming fourth register. The resolved target is invoked with
// the same four registers and its EAX is returned unchanged.
static LONG WINAPI Wrp81TwinuiVtable38ProbeHook(ULONG_PTR rcx,
    ULONG_PTR rdx, ULONG_PTR r8, ULONG_PTR r9) noexcept {
    Wrp81TwinuiVtable38ProbeSnapshot snapshot = {};
    snapshot.dat = rcx;
    snapshot.rcx = rcx;
    snapshot.rdxHwnd = rdx;
    snapshot.r8 = r8;
    snapshot.r9 = r9;
    std::snprintf(snapshot.module, sizeof(snapshot.module), "?");

    ULONG_PTR vtable = 0;
    std::memcpy(&vtable, reinterpret_cast<const void*>(rcx),
        sizeof(vtable));
    ULONG_PTR targetFn = 0;
    std::memcpy(&targetFn, reinterpret_cast<const void*>(vtable + 0x38),
        sizeof(targetFn));
    snapshot.vtable = vtable;
    snapshot.targetFn = targetFn;

    HMODULE module = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(targetFn), &module) &&
        module != nullptr) {
        const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(module);
        char path[MAX_PATH] = {0};
        const DWORD length = GetModuleFileNameA(module, path, ARRAYSIZE(path));
        if (length > 0) {
            const char* leaf = path;
            for (DWORD i = 0; i < length; ++i) {
                if (path[i] == '\\' || path[i] == '/') {
                    leaf = path + i + 1;
                }
            }
            std::snprintf(snapshot.module, sizeof(snapshot.module), "%s",
                leaf);
        }
        if (targetFn >= base) {
            snapshot.moduleRva = targetFn - base;
        }
    }

    using Vtable38Fn =
        LONG (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    Vtable38Fn fn = nullptr;
    std::memcpy(&fn, &targetFn, sizeof(fn));
    const LONG hr = fn(rcx, rdx, r8, r9);
    snapshot.hr = hr;

    char line[768] = {0};
    if (Wrp81FormatTwinuiVtable38ProbeDiagnostic(&snapshot, line,
            sizeof(line)) != 0) {
        Wrp81LogMessage(line);
    }
    Wrp81FlushLog();
    return hr;
}

static volatile LONG g_twinuiVtable38ProbeState = 0;
// 0 untried, 1 installed, 2 in progress, 3 terminal failure

extern "C" BOOL WINAPI Wrp81InstallTwinuiVtable38Probe(
    HMODULE module) noexcept {
    const LONG prior = InterlockedCompareExchange(
        &g_twinuiVtable38ProbeState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }

    if (module == nullptr) {
        Wrp81LogMessage(
            "wrp81: twinui vtable+0x38 probe install FAILED (null module)\r\n");
        InterlockedExchange(&g_twinuiVtable38ProbeState, 3);
        return FALSE;
    }

    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr ||
        static_cast<DWORD64>(0x8750E) + 6 > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage(
            "wrp81: twinui vtable+0x38 probe install FAILED (image too small)\r\n");
        InterlockedExchange(&g_twinuiVtable38ProbeState, 3);
        return FALSE;
    }

    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(module) + 0x8750E;
    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage(
            "wrp81: twinui vtable+0x38 probe install FAILED (no near stub)\r\n");
        InterlockedExchange(&g_twinuiVtable38ProbeState, 3);
        return FALSE;
    }

    const ULONG_PTR hook = reinterpret_cast<ULONG_PTR>(
        &Wrp81TwinuiVtable38ProbeHook);
    const BYTE jump[14] = {
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        static_cast<BYTE>(hook & 0xFF),
        static_cast<BYTE>((hook >> 8) & 0xFF),
        static_cast<BYTE>((hook >> 16) & 0xFF),
        static_cast<BYTE>((hook >> 24) & 0xFF),
        static_cast<BYTE>((hook >> 32) & 0xFF),
        static_cast<BYTE>((hook >> 40) & 0xFF),
        static_cast<BYTE>((hook >> 48) & 0xFF),
        static_cast<BYTE>((hook >> 56) & 0xFF)};
    std::memcpy(stub, jump, sizeof(jump));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(jump));

    BYTE expected[6] = {0};
    BYTE replacement[6] = {0};
    Wrp81BuildTwinuiVtable38ProbePatch(site, reinterpret_cast<ULONG_PTR>(stub),
        expected, replacement);
    if (!WriteCheckedCodeBytes(reinterpret_cast<BYTE*>(site), expected,
            replacement, sizeof(replacement))) {
        Wrp81LogMessage(
            "wrp81: twinui vtable+0x38 probe install FAILED (signature MISMATCH)\r\n");
        InterlockedExchange(&g_twinuiVtable38ProbeState, 3);
        return FALSE;
    }

    char line[200] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: twinui vtable+0x38 probe installed stub=%p\r\n",
        reinterpret_cast<void*>(stub));
    Wrp81LogMessage(line);
    InterlockedExchange(&g_twinuiVtable38ProbeState, 1);
    return TRUE;
}

// ---- twinui.dll FUN_18009c670 branch probe diagnostic -----------------------
// Three signature-checked call sites are intercepted from the existing
// twinui.dll loader notification. Every hook calls the real target first and
// returns its exact HRESULT; the snapshot is observation only. Two sites are
// the mutually exclusive branches of FUN_18009c670 (the vtable+0x38 path via
// FUN_18009c728 and the toast path via FUN_1803dc34c); the third site is the
// guarded indirect call inside FUN_18009c728 itself.

static ULONG_PTR g_twinui9C670ModuleBase = 0;

extern "C" size_t WINAPI Wrp81FormatTwinui9C670BranchProbeDiagnostic(
    const Wrp81Twinui9C670BranchSnapshot* snapshot, char* out,
    size_t outSize) noexcept {
    if (snapshot == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const char* branch = "unknown";
    if (snapshot->siteRva == 0x9C6BA) {
        branch = "vtable38-call";
    } else if (snapshot->siteRva == 0x1241F3) {
        branch = "toast-call";
    } else if (snapshot->siteRva == 0x9C74B) {
        branch = "indirect38-call";
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: 9c670-probe site=twinui.dll+0x%06llX branch=%s "
        "param1=0x%016llX slot2b8=0x%016llX slot98=0x%016llX "
        "object=0x%016llX vtable=0x%016llX target_fn=%s+0x%llX "
        "target=0x%016llX arg1=0x%016llX arg2=0x%016llX "
        "arg3=0x%016llX -> hr=0x%08lX\r\n",
        static_cast<unsigned long long>(snapshot->siteRva),
        branch,
        static_cast<unsigned long long>(snapshot->param1),
        static_cast<unsigned long long>(snapshot->slot2b8),
        static_cast<unsigned long long>(snapshot->slot98),
        static_cast<unsigned long long>(snapshot->objectPtr),
        static_cast<unsigned long long>(snapshot->innerVtable),
        snapshot->module,
        static_cast<unsigned long long>(snapshot->moduleRva),
        static_cast<unsigned long long>(snapshot->targetFn),
        static_cast<unsigned long long>(snapshot->arg1),
        static_cast<unsigned long long>(snapshot->arg2),
        static_cast<unsigned long long>(snapshot->arg3),
        static_cast<unsigned long>(static_cast<unsigned int>(snapshot->hr)));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" void WINAPI Wrp81BuildTwinui9C670VtableCallPatch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[5],
    BYTE replacement[5]) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    // objdump -d twinui.dll: 18009c6ba: e8 69 00 00 00 call 18009c728.
    static const BYTE kExpected[5] = {0xE8, 0x69, 0x00, 0x00, 0x00};
    std::memcpy(expected, kExpected, sizeof(kExpected));
    const INT32 rel32 = static_cast<INT32>(
        static_cast<INT64>(stub) - (static_cast<INT64>(callSite) + 5));
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
}

extern "C" void WINAPI Wrp81BuildTwinui9C670ToastCallPatch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[5],
    BYTE replacement[5]) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    // objdump -d twinui.dll: 1801241f3: e8 54 81 2b 00 call 1803dc34c.
    static const BYTE kExpected[5] = {0xE8, 0x54, 0x81, 0x2B, 0x00};
    std::memcpy(expected, kExpected, sizeof(kExpected));
    const INT32 rel32 = static_cast<INT32>(
        static_cast<INT64>(stub) - (static_cast<INT64>(callSite) + 5));
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
}

extern "C" void WINAPI Wrp81BuildTwinui9C728IndirectCallPatch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE expected[6],
    BYTE replacement[6]) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    // objdump -d twinui.dll: 18009c74b: ff 15 97 5a 3f 00
    //   call *0x3f5a97(%rip) # 0x1804921e8 (CFG dispatch, RAX holds target).
    static const BYTE kExpected[6] = {0xFF, 0x15, 0x97, 0x5A, 0x3F, 0x00};
    std::memcpy(expected, kExpected, sizeof(kExpected));
    const INT32 rel32 = static_cast<INT32>(
        static_cast<INT64>(stub) - (static_cast<INT64>(callSite) + 5));
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
    // E8 is five bytes; the trailing 0x90 is the pushed return address where
    // execution resumes, matching the existing twinui38 probe patch.
    replacement[5] = 0x90;
}

extern "C" void WINAPI Wrp81BuildTwinui9C670NearStub(
    ULONG_PTR hook, BYTE stub[14]) noexcept {
    if (stub == nullptr) {
        return;
    }
    static const BYTE kJump[6] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    std::memcpy(stub, kJump, sizeof(kJump));
    for (unsigned i = 0; i < 8; ++i) {
        stub[6 + i] = static_cast<BYTE>((hook >> (8 * i)) & 0xFF);
    }
}

extern "C" void WINAPI Wrp81BuildTwinui9C670ToastStub(
    ULONG_PTR hook, BYTE stub[18]) noexcept {
    if (stub == nullptr) {
        return;
    }
    // The original toast call site only sets ECX; RBX holds param_1. R9 is a
    // volatile argument register that FUN_1803dc34c does not consume and that
    // this function overwrites before its next use, so carrying RBX in R9 does
    // not change any observed argument or result.
    stub[0] = 0x49; // MOV R9,RBX
    stub[1] = 0x89;
    stub[2] = 0xD9;
    Wrp81BuildTwinui9C670NearStub(hook, stub + 3);
}

static void Wrp81ResolveTwinui9C670Module(ULONG_PTR targetFn,
    char module[128], ULONG_PTR* moduleRva) noexcept {
    if (module != nullptr) {
        module[0] = '?';
        module[1] = '\0';
    }
    if (moduleRva != nullptr) {
        *moduleRva = 0;
    }
    if (targetFn == 0) {
        return;
    }
    HMODULE owner = nullptr;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCSTR>(targetFn), &owner) ||
        owner == nullptr) {
        return;
    }
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(owner);
    char path[MAX_PATH] = {0};
    const DWORD length = GetModuleFileNameA(owner, path, ARRAYSIZE(path));
    if (length > 0 && module != nullptr) {
        const char* leaf = path;
        for (DWORD i = 0; i < length; ++i) {
            if (path[i] == '\\' || path[i] == '/') {
                leaf = path + i + 1;
            }
        }
        std::snprintf(module, 128, "%s", leaf);
    }
    if (moduleRva != nullptr && targetFn >= base) {
        *moduleRva = targetFn - base;
    }
}

static void Wrp81LogTwinui9C670Snapshot(
    const Wrp81Twinui9C670BranchSnapshot& snapshot) noexcept {
    char line[768] = {0};
    if (Wrp81FormatTwinui9C670BranchProbeDiagnostic(&snapshot, line,
            sizeof(line)) != 0) {
        Wrp81LogMessage(line);
    }
    Wrp81FlushLog();
}

// Site 0x9C6BA: RCX is RSI = param_1-0x28, EDX is *(param_1+0x98). The real
// FUN_18009c728 is invoked with the same four register arguments.
static LONG WINAPI Wrp81Twinui9C670VtableHook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    Wrp81Twinui9C670BranchSnapshot snapshot = {};
    snapshot.siteRva = 0x9C6BA;
    snapshot.param1 = rcx + 0x28;
    snapshot.arg1 = rcx;
    snapshot.arg2 = rdx;
    snapshot.arg3 = r8;
    snapshot.slot98 = rdx;
    snapshot.module[0] = '?';
    DWORD slot2b8 = 0;
    std::memcpy(&slot2b8, reinterpret_cast<const void*>(
        snapshot.param1 + 0x2B8), sizeof(slot2b8));
    snapshot.slot2b8 = slot2b8;

    ULONG_PTR objectPtr = 0;
    std::memcpy(&objectPtr, reinterpret_cast<const void*>(rcx + 0xE8),
        sizeof(objectPtr));
    snapshot.objectPtr = objectPtr;
    if (objectPtr != 0) {
        ULONG_PTR vtable = 0;
        std::memcpy(&vtable, reinterpret_cast<const void*>(objectPtr),
            sizeof(vtable));
        snapshot.innerVtable = vtable;
        if (vtable != 0) {
            ULONG_PTR targetFn = 0;
            std::memcpy(&targetFn, reinterpret_cast<const void*>(vtable + 0x38),
                sizeof(targetFn));
            snapshot.targetFn = targetFn;
            Wrp81ResolveTwinui9C670Module(targetFn, snapshot.module,
                &snapshot.moduleRva);
        }
    }

    using BranchFn =
        LONG (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    BranchFn fn = nullptr;
    const ULONG_PTR real = g_twinui9C670ModuleBase + 0x9C728;
    std::memcpy(&fn, &real, sizeof(fn));
    const LONG hr = fn(rcx, rdx, r8, r9);
    snapshot.hr = hr;
    Wrp81LogTwinui9C670Snapshot(snapshot);
    return hr;
}

// Site 0x1241F3: the original instruction sets only ECX from *(param_1+0x98)
// while RBX holds param_1. The custom stub passes RBX as the fourth register.
static LONG WINAPI Wrp81Twinui9C670ToastHook(ULONG_PTR ecx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR param1) noexcept {
    Wrp81Twinui9C670BranchSnapshot snapshot = {};
    snapshot.siteRva = 0x1241F3;
    snapshot.param1 = param1;
    snapshot.arg1 = ecx;
    snapshot.arg2 = rdx;
    snapshot.arg3 = r8;
    snapshot.module[0] = '?';
    if (param1 != 0) {
        DWORD slot2b8 = 0;
        std::memcpy(&slot2b8, reinterpret_cast<const void*>(param1 + 0x2B8),
            sizeof(slot2b8));
        snapshot.slot2b8 = slot2b8;
        DWORD slot98 = 0;
        std::memcpy(&slot98, reinterpret_cast<const void*>(param1 + 0x98),
            sizeof(slot98));
        snapshot.slot98 = slot98;
        ULONG_PTR objectPtr = 0;
        std::memcpy(&objectPtr, reinterpret_cast<const void*>(param1 + 0xE8),
            sizeof(objectPtr));
        snapshot.objectPtr = objectPtr;
    }

    using ToastFn =
        LONG (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    ToastFn fn = nullptr;
    const ULONG_PTR real = g_twinui9C670ModuleBase + 0x1803DC34C;
    std::memcpy(&fn, &real, sizeof(fn));
    // FUN_1803dc34c consumes at most two arguments; the fourth register is an
    // overwritten volatile and is ignored by the real function.
    const LONG hr = fn(ecx, rdx, r8, param1);
    snapshot.hr = hr;
    Wrp81LogTwinui9C670Snapshot(snapshot);
    return hr;
}

// Site 0x9C74B: RAX held the vtable+0x38 target for the CFG dispatch call. The
// hook recomputes the same target from RCX (the object) and calls it directly.
static LONG WINAPI Wrp81Twinui9C728IndirectHook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    Wrp81Twinui9C670BranchSnapshot snapshot = {};
    snapshot.siteRva = 0x9C74B;
    snapshot.objectPtr = rcx;
    snapshot.arg1 = rcx;
    snapshot.arg2 = rdx;
    snapshot.arg3 = r8;
    snapshot.module[0] = '?';
    if (rcx != 0) {
        ULONG_PTR vtable = 0;
        std::memcpy(&vtable, reinterpret_cast<const void*>(rcx),
            sizeof(vtable));
        snapshot.innerVtable = vtable;
        if (vtable != 0) {
            ULONG_PTR targetFn = 0;
            std::memcpy(&targetFn, reinterpret_cast<const void*>(vtable + 0x38),
                sizeof(targetFn));
            snapshot.targetFn = targetFn;
            Wrp81ResolveTwinui9C670Module(targetFn, snapshot.module,
                &snapshot.moduleRva);
        }
    }

    using IndirectFn =
        LONG (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    IndirectFn fn = nullptr;
    const ULONG_PTR target = snapshot.targetFn;
    std::memcpy(&fn, &target, sizeof(fn));
    const LONG hr = fn(rcx, rdx, r8, r9);
    snapshot.hr = hr;
    Wrp81LogTwinui9C670Snapshot(snapshot);
    return hr;
}

static volatile LONG g_twinui9C670BranchProbeState = 0;
// 0 untried, 1 installed, 2 in progress, 3 terminal failure

extern "C" LONG WINAPI Wrp81GetTwinui9C670BranchProbeState() noexcept {
    return g_twinui9C670BranchProbeState;
}

extern "C" BOOL WINAPI Wrp81InstallTwinui9C670BranchProbe(
    HMODULE module) noexcept {
    const LONG prior = InterlockedCompareExchange(
        &g_twinui9C670BranchProbeState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }
    if (module == nullptr) {
        Wrp81LogMessage(
            "wrp81: 9c670-probe install FAILED (null module)\r\n");
        InterlockedExchange(&g_twinui9C670BranchProbeState, 3);
        return FALSE;
    }
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr ||
        static_cast<DWORD64>(0x1241F8) > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage(
            "wrp81: 9c670-probe install FAILED (image too small)\r\n");
        InterlockedExchange(&g_twinui9C670BranchProbeState, 3);
        return FALSE;
    }

    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(module);
    const ULONG_PTR sites[3] = {
        base + 0x9C6BA, base + 0x1241F3, base + 0x9C74B};
    BYTE* stubs[3] = {nullptr, nullptr, nullptr};
    for (unsigned i = 0; i < 3; ++i) {
        stubs[i] = AllocateNearStub(sites[i]);
        if (stubs[i] == nullptr) {
            char line[200] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: 9c670-probe install FAILED (no near stub %u)\r\n", i);
            Wrp81LogMessage(line);
            InterlockedExchange(&g_twinui9C670BranchProbeState, 3);
            return FALSE;
        }
    }

    const ULONG_PTR hooks[3] = {
        reinterpret_cast<ULONG_PTR>(&Wrp81Twinui9C670VtableHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81Twinui9C670ToastHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81Twinui9C728IndirectHook)};
    for (unsigned i = 0; i < 3; ++i) {
        BYTE* stub = stubs[i];
        DWORD oldProtection = 0;
        if (!VirtualProtect(stub, 256, PAGE_READWRITE, &oldProtection)) {
            Wrp81LogMessage(
                "wrp81: 9c670-probe install FAILED (stub protect)\r\n");
            InterlockedExchange(&g_twinui9C670BranchProbeState, 3);
            return FALSE;
        }
        if (i == 1) {
            Wrp81BuildTwinui9C670ToastStub(hooks[i], stub);
        } else {
            Wrp81BuildTwinui9C670NearStub(hooks[i], stub);
        }
        DWORD ignored = 0;
        VirtualProtect(stub, 256, oldProtection, &ignored);
        FlushInstructionCache(GetCurrentProcess(), stub, 18);
    }

    BYTE expected[3][6] = {};
    BYTE replacement[3][6] = {};
    Wrp81BuildTwinui9C670VtableCallPatch(sites[0],
        reinterpret_cast<ULONG_PTR>(stubs[0]), expected[0], replacement[0]);
    Wrp81BuildTwinui9C670ToastCallPatch(sites[1],
        reinterpret_cast<ULONG_PTR>(stubs[1]), expected[1], replacement[1]);
    Wrp81BuildTwinui9C728IndirectCallPatch(sites[2],
        reinterpret_cast<ULONG_PTR>(stubs[2]), expected[2], replacement[2]);

    // Confirm all three signatures before writing any of them so a partial
    // patch cannot be left behind on a different twinui.dll build.
    const size_t counts[3] = {5, 5, 6};
    for (unsigned i = 0; i < 3; ++i) {
        if (std::memcmp(reinterpret_cast<const void*>(sites[i]),
                replacement[i], counts[i]) == 0) {
            continue;
        }
        if (std::memcmp(reinterpret_cast<const void*>(sites[i]),
                expected[i], counts[i]) != 0) {
            char line[200] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: 9c670-probe install FAILED (signature MISMATCH site=%u)\r\n",
                i);
            Wrp81LogMessage(line);
            InterlockedExchange(&g_twinui9C670BranchProbeState, 3);
            return FALSE;
        }
    }

    g_twinui9C670ModuleBase = base;
    for (unsigned i = 0; i < 3; ++i) {
        if (WriteCheckedCodeBytes(reinterpret_cast<BYTE*>(sites[i]),
                expected[i], replacement[i], counts[i])) {
            continue;
        }
        char failure[200] = {0};
        std::snprintf(failure, sizeof(failure),
            "wrp81: 9c670-probe install FAILED (write site=%u)\r\n", i);
        Wrp81LogMessage(failure);
        InterlockedExchange(&g_twinui9C670BranchProbeState, 3);
        return FALSE;
    }

    char line[320] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: 9c670-probe installed sites=0x9C6BA,0x1241F3,0x9C74B "
        "stubs=%p,%p,%p\r\n",
        reinterpret_cast<void*>(stubs[0]),
        reinterpret_cast<void*>(stubs[1]),
        reinterpret_cast<void*>(stubs[2]));
    Wrp81LogMessage(line);
    InterlockedExchange(&g_twinui9C670BranchProbeState, 1);
    return TRUE;
}

// ---- twinui.pcshell.dll 9c670 subcall probe (log-only) ----------------------
// Pure contracts first: the snapshot formatter, the exact pinned-byte builders
// and the state getter. Hooks and the installer are added only after the test
// proves these contracts. Call sites are identified by their low 16 bits: the
// pinned image base is 0x180000000 and every site RVA below 0x4E7200 has a
// distinct low half-word, which survives ordinary 64 KiB-aligned rebasing.

static volatile LONG g_twinui9C670SubcallProbeState = 0;
// 0 untried, 1 installed, 2 in progress, 3 terminal failure

static void Wrp81Build9C670SubcallExpectedSignature(ULONG_PTR callSite,
    BYTE expected[6], size_t count) noexcept {
    if (expected == nullptr) {
        return;
    }
    std::memset(expected, 0, 6);
    static const BYTE kHelper[5] =
        {0xE8, 0x04, 0xF3, 0xFF, 0xFF};
    static const BYTE kPrimary1[6] =
        {0xFF, 0x15, 0xA9, 0x0B, 0x1F, 0x00};
    static const BYTE kRecovery[6] =
        {0xFF, 0x15, 0x88, 0x0B, 0x1F, 0x00};
    static const BYTE kPrimaryRetry[6] =
        {0xFF, 0x15, 0x49, 0x0B, 0x1F, 0x00};
    static const BYTE kCoCreate[5] =
        {0xE8, 0xEF, 0xA1, 0xBA, 0xFF};
    static const BYTE kGit6da0[5] =
        {0xE8, 0xA4, 0xFB, 0xFF, 0xFF};
    static const BYTE kGit7394[5] =
        {0xE8, 0x9C, 0x05, 0x00, 0x00};
    static const BYTE kGitQi[6] =
        {0xFF, 0x15, 0xE1, 0xC1, 0x05, 0x00};

    switch (static_cast<unsigned>(callSite & 0xFFFFULL)) {
        case 0x30AF:
            if (count >= sizeof(kHelper)) {
                std::memcpy(expected, kHelper, sizeof(kHelper));
            }
            break;
        case 0x2449:
            if (count >= sizeof(kPrimary1)) {
                std::memcpy(expected, kPrimary1, sizeof(kPrimary1));
            }
            break;
        case 0x246A:
            if (count >= sizeof(kRecovery)) {
                std::memcpy(expected, kRecovery, sizeof(kRecovery));
            }
            break;
        case 0x24A9:
            if (count >= sizeof(kPrimaryRetry)) {
                std::memcpy(expected, kPrimaryRetry, sizeof(kPrimaryRetry));
            }
            break;
        case 0x717B:
            if (count >= sizeof(kCoCreate)) {
                std::memcpy(expected, kCoCreate, sizeof(kCoCreate));
            }
            break;
        case 0x71F7:
            if (count >= sizeof(kGit6da0)) {
                std::memcpy(expected, kGit6da0, sizeof(kGit6da0));
            }
            break;
        case 0x6DF3:
            if (count >= sizeof(kGit7394)) {
                std::memcpy(expected, kGit7394, sizeof(kGit7394));
            }
            break;
        case 0x6E11:
            if (count >= sizeof(kGitQi)) {
                std::memcpy(expected, kGitQi, sizeof(kGitQi));
            }
            break;
        default:
            break;
    }
}

extern "C" size_t WINAPI Wrp81FormatTwinui9C670SubcallProbeDiagnostic(
    const Wrp81Twinui9C670SubcallSnapshot* snapshot, char* out,
    size_t outSize) noexcept {
    if (snapshot == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const char* phase = "unknown";
    switch (static_cast<unsigned long long>(snapshot->siteRva)) {
        case 0x3530AFULL: phase = "helper3523b8"; break;
        case 0x352449ULL: phase = "primary1"; break;
        case 0x35246AULL: phase = "recovery80"; break;
        case 0x3524A9ULL: phase = "primary-retry"; break;
        case 0x4E717BULL: phase = "cocreate"; break;
        case 0x4E71F7ULL: phase = "git6da0"; break;
        case 0x4E6DF3ULL: phase = "git7394"; break;
        case 0x4E6E11ULL: phase = "git-qi"; break;
        default: break;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: 9c670-subcall site=twinui.pcshell.dll+0x%06llX phase=%s "
        "object=0x%016llX target_fn=%s+0x%llX "
        "target=0x%016llX arg2=0x%016llX arg3=0x%016llX "
        "state_before=0x%016llX state_after=0x%016llX "
        "detail=0x%016llX -> hr=0x%08lX\r\n",
        static_cast<unsigned long long>(snapshot->siteRva),
        phase,
        static_cast<unsigned long long>(snapshot->arg1),
        snapshot->module[0] != '\0' ? snapshot->module : "?",
        static_cast<unsigned long long>(snapshot->moduleRva),
        static_cast<unsigned long long>(snapshot->targetFn),
        static_cast<unsigned long long>(snapshot->arg2),
        static_cast<unsigned long long>(snapshot->arg3),
        static_cast<unsigned long long>(snapshot->stateBefore),
        static_cast<unsigned long long>(snapshot->stateAfter),
        static_cast<unsigned long long>(snapshot->detail),
        static_cast<unsigned long>(static_cast<unsigned int>(snapshot->hr)));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" void WINAPI Wrp81BuildTwinui9C670SubcallDirect5Patch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE* expected,
    BYTE* replacement) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    Wrp81Build9C670SubcallExpectedSignature(callSite, expected, 5);
    const INT32 rel32 = static_cast<INT32>(
        static_cast<INT64>(stub) - (static_cast<INT64>(callSite) + 5));
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
}

extern "C" void WINAPI Wrp81BuildTwinui9C670SubcallIndirect6Patch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE* expected,
    BYTE* replacement) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    Wrp81Build9C670SubcallExpectedSignature(callSite, expected, 6);
    const INT32 rel32 = static_cast<INT32>(
        static_cast<INT64>(stub) - (static_cast<INT64>(callSite) + 5));
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
    // E8 occupies five bytes; the sixth keeps the original CFG call boundary.
    replacement[5] = 0x90;
}

extern "C" void WINAPI Wrp81BuildTwinui9C670SubcallNearStub(
    ULONG_PTR hook, BYTE* stub) noexcept {
    if (stub == nullptr) {
        return;
    }
    static const BYTE kJump[6] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    std::memcpy(stub, kJump, sizeof(kJump));
    for (unsigned i = 0; i < 8; ++i) {
        stub[6 + i] = static_cast<BYTE>((hook >> (8 * i)) & 0xFF);
    }
}

extern "C" LONG WINAPI Wrp81GetTwinui9C670SubcallProbeState() noexcept {
    return g_twinui9C670SubcallProbeState;
}

namespace {

struct Wrp81AppFrameBoundarySite {
    ULONG_PTR rva;
    const char* name;
    size_t length;
    BYTE expected[6];
};

static LONG g_appFrameBoundaryProbeState = 0;
static ULONG_PTR g_appFrameBoundaryModuleBase = 0;

static const Wrp81AppFrameBoundarySite kAppFrameBoundarySites[] = {
    {0x3B8607ULL, "CreateFrameWithWrapper", 6,
        {0xFF, 0x15, 0xEB, 0xA9, 0x18, 0x00}},
    {0x1F47ECULL, "nested159", 6,
        {0xFF, 0x15, 0x06, 0xE8, 0x34, 0x00}},
    {0x1F4844ULL, "nested160", 5,
        {0xE8, 0x43, 0xFC, 0xFF, 0xFF, 0x00}},
    {0x3B8653ULL, "GetFrame", 6,
        {0xFF, 0x15, 0x9F, 0xA9, 0x18, 0x00}},
    {0x3B8678ULL, "GetFrameWindow", 6,
        {0xFF, 0x15, 0x7A, 0xA9, 0x18, 0x00}},
    {0x3B8719ULL, "SetShellCloak", 6,
        {0xFF, 0x15, 0xD9, 0xA8, 0x18, 0x00}},
};

static void Wrp81BuildAppFrameExpectedSignature(ULONG_PTR callSite,
    BYTE* expected, size_t count) noexcept {
    if (expected == nullptr) {
        return;
    }
    std::memset(expected, 0, count);
    // The runtime installer and the test pass absolute image addresses, while
    // hooks and the formatter use raw RVAs. Prefer the active module base, then
    // the pinned raw DLL base; the low-24-bit fallback only covers synthetic
    // callers whose base is not registered.
    ULONG_PTR siteRva = callSite & 0x00FFFFFFULL;
    if (g_appFrameBoundaryModuleBase != 0 &&
        callSite >= g_appFrameBoundaryModuleBase &&
        callSite < g_appFrameBoundaryModuleBase + 0x400000ULL) {
        siteRva = callSite - g_appFrameBoundaryModuleBase;
    } else if (callSite >= 0x180000000ULL &&
        callSite < 0x180000000ULL + 0x400000ULL) {
        siteRva = callSite - 0x180000000ULL;
    }
    for (const auto& site : kAppFrameBoundarySites) {
        if (site.rva == siteRva && site.length >= count) {
            std::memcpy(expected, site.expected, count);
            return;
        }
    }
}

} // namespace

extern "C" size_t WINAPI Wrp81FormatAppFrameBoundaryDiagnostic(
    const Wrp81AppFrameBoundarySnapshot* snapshot, char* out,
    size_t outSize) noexcept {
    if (snapshot == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const char* name = snapshot->name[0] != '\0' ? snapshot->name : "unknown";
    const int used = std::snprintf(out, outSize,
        "wrp81: appframe-boundary site=twinui.pcshell.dll+0x%06llX name=%s "
        "this=0x%016llX arg2=0x%016llX arg3=0x%016llX "
        "vtable=0x%016llX target=0x%016llX -> hr=0x%08lX\r\n",
        static_cast<unsigned long long>(snapshot->siteRva),
        name,
        static_cast<unsigned long long>(snapshot->thisPtr),
        static_cast<unsigned long long>(snapshot->arg2),
        static_cast<unsigned long long>(snapshot->arg3),
        static_cast<unsigned long long>(snapshot->vtable),
        static_cast<unsigned long long>(snapshot->targetFn),
        static_cast<unsigned long>(static_cast<unsigned int>(snapshot->hr)));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" void WINAPI Wrp81BuildAppFrameIndirect6Patch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE* expected,
    BYTE* replacement) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    Wrp81BuildAppFrameExpectedSignature(callSite, expected, 6);
    const INT32 rel32 = static_cast<INT32>(
        static_cast<INT64>(stub) - (static_cast<INT64>(callSite) + 5));
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
    replacement[5] = 0x90;
}

extern "C" void WINAPI Wrp81BuildAppFrameDirect5Patch(
    ULONG_PTR callSite, ULONG_PTR stub, BYTE* expected,
    BYTE* replacement) noexcept {
    if (expected == nullptr || replacement == nullptr) {
        return;
    }
    Wrp81BuildAppFrameExpectedSignature(callSite, expected, 5);
    const INT32 rel32 = static_cast<INT32>(
        static_cast<INT64>(stub) - (static_cast<INT64>(callSite) + 5));
    replacement[0] = 0xE8;
    std::memcpy(replacement + 1, &rel32, sizeof(rel32));
}

extern "C" void WINAPI Wrp81BuildAppFrameNearStub(
    ULONG_PTR hook, BYTE* stub) noexcept {
    if (stub == nullptr) {
        return;
    }
    static const BYTE kJump[6] = {0xFF, 0x25, 0x00, 0x00, 0x00, 0x00};
    std::memcpy(stub, kJump, sizeof(kJump));
    for (unsigned i = 0; i < 8; ++i) {
        stub[6 + i] = static_cast<BYTE>((hook >> (8 * i)) & 0xFF);
    }
}

extern "C" LONG WINAPI Wrp81GetAppFrameBoundaryProbeState() noexcept {
    return g_appFrameBoundaryProbeState;
}

extern "C" void WINAPI Wrp81ResetAppFrameBoundaryProbeState() noexcept {
    InterlockedExchange(&g_appFrameBoundaryProbeState, 0);
}

using Wrp81AppFrameFn = HRESULT (WINAPI *)(ULONG_PTR, ULONG_PTR,
    ULONG_PTR, ULONG_PTR);

static void Wrp81LogAppFrameBoundary(ULONG_PTR siteRva, const char* name,
    ULONG_PTR thisPtr, ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR vtable,
    ULONG_PTR targetFn, HRESULT hr) noexcept {
    Wrp81AppFrameBoundarySnapshot snapshot = {};
    snapshot.siteRva = siteRva;
    snapshot.thisPtr = thisPtr;
    snapshot.arg2 = arg2;
    snapshot.arg3 = arg3;
    snapshot.vtable = vtable;
    snapshot.targetFn = targetFn;
    snapshot.hr = static_cast<LONG>(hr);
    std::snprintf(snapshot.name, sizeof(snapshot.name), "%s", name);
    char line[1024] = {0};
    if (Wrp81FormatAppFrameBoundaryDiagnostic(&snapshot, line,
            sizeof(line)) != 0) {
        Wrp81LogMessage(line);
        Wrp81FlushLog();
    }
}

// The original CFG-dispatch sites put the real target in RAX immediately
// before the call. Read the same vtable slot here and forward with the exact
// incoming register values; no HRESULT or object identity is changed.
static HRESULT Wrp81InvokeAppFrameCfgBoundary(ULONG_PTR siteRva,
    const char* name, ULONG_PTR slot, ULONG_PTR thisPtr, ULONG_PTR arg2,
    ULONG_PTR arg3, ULONG_PTR arg4) noexcept {
    ULONG_PTR vtable = 0;
    ULONG_PTR targetFn = 0;
    if (thisPtr != 0 &&
        !IsBadReadPtr(reinterpret_cast<const void*>(thisPtr),
            sizeof(ULONG_PTR))) {
        std::memcpy(&vtable, reinterpret_cast<const void*>(thisPtr),
            sizeof(vtable));
        if (vtable != 0 &&
            !IsBadReadPtr(reinterpret_cast<const void*>(vtable + slot),
                sizeof(ULONG_PTR))) {
            std::memcpy(&targetFn,
                reinterpret_cast<const void*>(vtable + slot),
                sizeof(targetFn));
        }
    }

    Wrp81AppFrameFn fn = nullptr;
    std::memcpy(&fn, &targetFn, sizeof(fn));
    Wrp81AppFrameScopeEnter();
    const HRESULT hr = fn(thisPtr, arg2, arg3, arg4);
    Wrp81AppFrameScopeLeave();

    Wrp81LogAppFrameBoundary(siteRva, name, thisPtr, arg2, arg3, vtable,
        targetFn, hr);
    return hr;
}

static HRESULT WINAPI Wrp81AppFrameFactoryHook(ULONG_PTR thisPtr,
    ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4) noexcept {
    return Wrp81InvokeAppFrameCfgBoundary(0x3B8607,
        "CreateFrameWithWrapper", 0x18, thisPtr, arg2, arg3, arg4);
}

static HRESULT WINAPI Wrp81AppFrameNested159Hook(ULONG_PTR thisPtr,
    ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4) noexcept {
    return Wrp81InvokeAppFrameCfgBoundary(0x1F47EC,
        "nested159", 0x18, thisPtr, arg2, arg3, arg4);
}

static HRESULT WINAPI Wrp81AppFrameGetFrameHook(ULONG_PTR thisPtr,
    ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4) noexcept {
    return Wrp81InvokeAppFrameCfgBoundary(0x3B8653,
        "GetFrame", 0x20, thisPtr, arg2, arg3, arg4);
}

static HRESULT WINAPI Wrp81AppFrameGetFrameWindowHook(ULONG_PTR thisPtr,
    ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4) noexcept {
    return Wrp81InvokeAppFrameCfgBoundary(0x3B8678,
        "GetFrameWindow", 0x18, thisPtr, arg2, arg3, arg4);
}

static HRESULT WINAPI Wrp81AppFrameSetShellCloakHook(ULONG_PTR thisPtr,
    ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4) noexcept {
    return Wrp81InvokeAppFrameCfgBoundary(0x3B8719,
        "SetShellCloak", 0x28, thisPtr, arg2, arg3, arg4);
}

// Direct MakeAndInitialize<FrameWrapper,...> call at +0x1F4844. The target is
// pinned by the exact PDB and the original call supplies three arguments.
static HRESULT WINAPI Wrp81AppFrameNested160Hook(ULONG_PTR out,
    ULONG_PTR frame, ULONG_PTR privileged, ULONG_PTR unused) noexcept {
    const ULONG_PTR targetFn = g_appFrameBoundaryModuleBase + 0x1F448CULL;
    using DirectFn = HRESULT (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR);
    DirectFn fn = nullptr;
    std::memcpy(&fn, &targetFn, sizeof(fn));
    Wrp81AppFrameScopeEnter();
    const HRESULT hr = fn(out, frame, privileged);
    Wrp81AppFrameScopeLeave();
    Wrp81LogAppFrameBoundary(0x1F4844, "nested160", out, frame, privileged,
        0, targetFn, hr);
    (void)unused;
    return hr;
}

extern "C" BOOL WINAPI Wrp81InstallAppFrameBoundaryProbe(
    HMODULE module) noexcept {
    const LONG prior = InterlockedCompareExchange(
        &g_appFrameBoundaryProbeState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }
    if (module == nullptr) {
        Wrp81LogMessage(
            "wrp81: appframe-boundary install FAILED (null module)\r\n");
        InterlockedExchange(&g_appFrameBoundaryProbeState, 3);
        return FALSE;
    }
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr ||
        static_cast<DWORD64>(0x3B871FULL) > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage(
            "wrp81: appframe-boundary install FAILED (image too small)\r\n");
        InterlockedExchange(&g_appFrameBoundaryProbeState, 3);
        return FALSE;
    }

    constexpr size_t kSiteCount =
        sizeof(kAppFrameBoundarySites) / sizeof(kAppFrameBoundarySites[0]);
    const ULONG_PTR hooks[kSiteCount] = {
        reinterpret_cast<ULONG_PTR>(&Wrp81AppFrameFactoryHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81AppFrameNested159Hook),
        reinterpret_cast<ULONG_PTR>(&Wrp81AppFrameNested160Hook),
        reinterpret_cast<ULONG_PTR>(&Wrp81AppFrameGetFrameHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81AppFrameGetFrameWindowHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81AppFrameSetShellCloakHook),
    };
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(module);
    g_appFrameBoundaryModuleBase = base;
    ULONG_PTR sites[kSiteCount] = {};
    BYTE* stubs[kSiteCount] = {};
    for (size_t i = 0; i < kSiteCount; ++i) {
        sites[i] = base + kAppFrameBoundarySites[i].rva;
        stubs[i] = AllocateNearStub(sites[i]);
        if (stubs[i] == nullptr) {
            char line[200] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: appframe-boundary install FAILED (no near stub %zu)\r\n",
                i);
            Wrp81LogMessage(line);
            InterlockedExchange(&g_appFrameBoundaryProbeState, 3);
            return FALSE;
        }
    }

    for (size_t i = 0; i < kSiteCount; ++i) {
        DWORD oldProtection = 0;
        if (!VirtualProtect(stubs[i], 256, PAGE_READWRITE, &oldProtection)) {
            Wrp81LogMessage(
                "wrp81: appframe-boundary install FAILED (stub protect)\r\n");
            InterlockedExchange(&g_appFrameBoundaryProbeState, 3);
            return FALSE;
        }
        Wrp81BuildAppFrameNearStub(hooks[i], stubs[i]);
        DWORD ignored = 0;
        VirtualProtect(stubs[i], 256, oldProtection, &ignored);
        FlushInstructionCache(GetCurrentProcess(), stubs[i], 14);
    }

    BYTE expected[kSiteCount][6] = {};
    BYTE replacement[kSiteCount][6] = {};
    for (size_t i = 0; i < kSiteCount; ++i) {
        if (kAppFrameBoundarySites[i].length == 5) {
            Wrp81BuildAppFrameDirect5Patch(sites[i],
                reinterpret_cast<ULONG_PTR>(stubs[i]), expected[i],
                replacement[i]);
        } else {
            Wrp81BuildAppFrameIndirect6Patch(sites[i],
                reinterpret_cast<ULONG_PTR>(stubs[i]), expected[i],
                replacement[i]);
        }
    }

    // Every pinned signature is checked before the first byte is written; a
    // different twinui.pcshell.dll build is left completely untouched.
    for (size_t i = 0; i < kSiteCount; ++i) {
        const size_t count = kAppFrameBoundarySites[i].length;
        if (std::memcmp(reinterpret_cast<const void*>(sites[i]),
                replacement[i], count) == 0) {
            continue;
        }
        if (std::memcmp(reinterpret_cast<const void*>(sites[i]),
                expected[i], count) != 0) {
            char line[256] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: appframe-boundary install FAILED (signature MISMATCH "
                "site=%zu rva=0x%06llX)\r\n",
                i,
                static_cast<unsigned long long>(
                    kAppFrameBoundarySites[i].rva));
            Wrp81LogMessage(line);
            InterlockedExchange(&g_appFrameBoundaryProbeState, 3);
            return FALSE;
        }
    }

    g_appFrameBoundaryModuleBase = base;
    for (size_t i = 0; i < kSiteCount; ++i) {
        if (WriteCheckedCodeBytes(reinterpret_cast<BYTE*>(sites[i]),
                expected[i], replacement[i],
                kAppFrameBoundarySites[i].length)) {
            continue;
        }
        char failure[200] = {0};
        std::snprintf(failure, sizeof(failure),
            "wrp81: appframe-boundary install FAILED (write site=%zu)\r\n", i);
        Wrp81LogMessage(failure);
        InterlockedExchange(&g_appFrameBoundaryProbeState, 3);
        return FALSE;
    }
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<LPCVOID>(base),
        0x3B871F);

    Wrp81LogMessage(
        "wrp81: appframe-boundary probe installed sites=6 state=1\r\n");
    InterlockedExchange(&g_appFrameBoundaryProbeState, 1);
    return TRUE;
}

static ULONG_PTR g_twinui9C670SubcallModuleBase = 0;

static void Wrp81Init9C670SubcallSnapshot(
    Wrp81Twinui9C670SubcallSnapshot& snapshot, ULONG_PTR siteRva,
    ULONG_PTR arg1, ULONG_PTR arg2, ULONG_PTR arg3, ULONG_PTR arg4,
    ULONG_PTR detail) noexcept {
    std::memset(&snapshot, 0, sizeof(snapshot));
    snapshot.siteRva = siteRva;
    snapshot.arg1 = arg1;
    snapshot.arg2 = arg2;
    snapshot.arg3 = arg3;
    snapshot.arg4 = arg4;
    snapshot.detail = detail;
    std::memcpy(snapshot.module, "twinui.pcshell.dll",
        sizeof("twinui.pcshell.dll"));
}

static void Wrp81Set9C670SubcallTargetModule(
    Wrp81Twinui9C670SubcallSnapshot& snapshot, ULONG_PTR targetFn) noexcept {
    const ULONG_PTR base = g_twinui9C670SubcallModuleBase;
    if (base != 0 && targetFn >= base &&
        targetFn < base + 0x4E7200ULL) {
        std::memcpy(snapshot.module, "twinui.pcshell.dll",
            sizeof("twinui.pcshell.dll"));
        snapshot.moduleRva = targetFn - base;
        return;
    }
    Wrp81ResolveTwinui9C670Module(targetFn, snapshot.module,
        &snapshot.moduleRva);
}

static void Wrp81Log9C670SubcallSnapshot(
    const Wrp81Twinui9C670SubcallSnapshot& snapshot) noexcept {
    char line[1024] = {0};
    if (Wrp81FormatTwinui9C670SubcallProbeDiagnostic(&snapshot, line,
            sizeof(line)) != 0) {
        Wrp81LogMessage(line);
    }
    Wrp81FlushLog();
}

using Wrp81SubcallFn = LONG (WINAPI *)(ULONG_PTR, ULONG_PTR,
    ULONG_PTR, ULONG_PTR);

// Site 0x3530AF: read the physical state dword at object+0x130 immediately
// before and after the real FUN_1803523B8 call. No state byte is written here.
static LONG WINAPI Wrp81SubcallHelperHook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    Wrp81Twinui9C670SubcallSnapshot snapshot = {};
    Wrp81Init9C670SubcallSnapshot(snapshot, 0x3530AF, rcx, rdx, r8, r9, 0);
    snapshot.targetFn = g_twinui9C670SubcallModuleBase + 0x3523B8ULL;
    Wrp81Set9C670SubcallTargetModule(snapshot, snapshot.targetFn);
    if (rcx != 0) {
        DWORD stateBefore = 0;
        std::memcpy(&stateBefore,
            reinterpret_cast<const void*>(rcx + 0x130), sizeof(stateBefore));
        snapshot.stateBefore = stateBefore;
    }

    Wrp81SubcallFn fn = nullptr;
    const ULONG_PTR target = snapshot.targetFn;
    std::memcpy(&fn, &target, sizeof(fn));
    const LONG hr = fn(rcx, rdx, r8, r9);

    if (rcx != 0) {
        DWORD stateAfter = 0;
        std::memcpy(&stateAfter,
            reinterpret_cast<const void*>(rcx + 0x130), sizeof(stateAfter));
        snapshot.stateAfter = stateAfter;
    }
    snapshot.hr = hr;
    Wrp81Log9C670SubcallSnapshot(snapshot);
    return hr;
}

// CFG sites: the patched instruction used a CFG dispatch slot. Recompute the
// same pointer from the object vtable and call it with the original registers.
static LONG Wrp81Invoke9C670CfgSubcall(ULONG_PTR siteRva, ULONG_PTR slot,
    ULONG_PTR rcx, ULONG_PTR rdx, ULONG_PTR r8, ULONG_PTR r9) noexcept {
    Wrp81Twinui9C670SubcallSnapshot snapshot = {};
    Wrp81Init9C670SubcallSnapshot(snapshot, siteRva, rcx, rdx, r8, r9, 0);
    ULONG_PTR target = 0;
    if (rcx != 0) {
        ULONG_PTR vtable = 0;
        std::memcpy(&vtable, reinterpret_cast<const void*>(rcx),
            sizeof(vtable));
        snapshot.detail = vtable;
        if (vtable != 0) {
            std::memcpy(&target,
                reinterpret_cast<const void*>(vtable + slot),
                sizeof(target));
        }
    }
    snapshot.targetFn = target;
    Wrp81Set9C670SubcallTargetModule(snapshot, target);

    Wrp81SubcallFn fn = nullptr;
    std::memcpy(&fn, &target, sizeof(fn));
    const LONG hr = fn(rcx, rdx, r8, r9);
    snapshot.hr = hr;
    Wrp81Log9C670SubcallSnapshot(snapshot);
    return hr;
}

static LONG WINAPI Wrp81SubcallPrimary1Hook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    return Wrp81Invoke9C670CfgSubcall(0x352449, 0x18, rcx, rdx, r8, r9);
}

static LONG WINAPI Wrp81SubcallRecoveryHook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    return Wrp81Invoke9C670CfgSubcall(0x35246A, 0x80, rcx, rdx, r8, r9);
}

static LONG WINAPI Wrp81SubcallPrimaryRetryHook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    return Wrp81Invoke9C670CfgSubcall(0x3524A9, 0x18, rcx, rdx, r8, r9);
}

static LONG Wrp81Invoke9C670DirectSubcall(ULONG_PTR siteRva,
    ULONG_PTR targetRva, ULONG_PTR rcx, ULONG_PTR rdx, ULONG_PTR r8,
    ULONG_PTR r9) noexcept {
    Wrp81Twinui9C670SubcallSnapshot snapshot = {};
    Wrp81Init9C670SubcallSnapshot(snapshot, siteRva, rcx, rdx, r8, r9, 0);
    snapshot.targetFn = g_twinui9C670SubcallModuleBase + targetRva;
    Wrp81Set9C670SubcallTargetModule(snapshot, snapshot.targetFn);

    Wrp81SubcallFn fn = nullptr;
    const ULONG_PTR target = snapshot.targetFn;
    std::memcpy(&fn, &target, sizeof(fn));
    const LONG hr = fn(rcx, rdx, r8, r9);
    snapshot.hr = hr;
    Wrp81Log9C670SubcallSnapshot(snapshot);
    return hr;
}

static LONG WINAPI Wrp81SubcallGit6da0Hook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    return Wrp81Invoke9C670DirectSubcall(0x4E71F7, 0x4E6DA0,
        rcx, rdx, r8, r9);
}

static LONG WINAPI Wrp81SubcallGit7394Hook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    return Wrp81Invoke9C670DirectSubcall(0x4E6DF3, 0x4E7394,
        rcx, rdx, r8, r9);
}

// GIT QueryInterface: slot 0 is the IUnknown::QueryInterface method.
static LONG WINAPI Wrp81SubcallGitQiHook(ULONG_PTR rcx, ULONG_PTR rdx,
    ULONG_PTR r8, ULONG_PTR r9) noexcept {
    return Wrp81Invoke9C670CfgSubcall(0x4E6E11, 0, rcx, rdx, r8, r9);
}

// The original direct call at 0x4E717B already supplies the fifth stack
// argument; a five-parameter hook reads that same slot and forwards it.
static HRESULT STDMETHODCALLTYPE Wrp81SubcallCoCreateHook(
    ULONG_PTR clsid, ULONG_PTR outer, ULONG_PTR context, ULONG_PTR iid,
    ULONG_PTR ppv) noexcept {
    Wrp81Twinui9C670SubcallSnapshot snapshot = {};
    Wrp81Init9C670SubcallSnapshot(snapshot, 0x4E717B, clsid,
        static_cast<ULONG_PTR>(static_cast<DWORD>(context)), iid, ppv, clsid);
    snapshot.targetFn = g_twinui9C670SubcallModuleBase + 0x9136FULL;
    Wrp81Set9C670SubcallTargetModule(snapshot, snapshot.targetFn);

    const HRESULT hr = Hooked_CoCreateInstance(
        *reinterpret_cast<const GUID*>(clsid),
        reinterpret_cast<LPUNKNOWN>(outer),
        static_cast<DWORD>(context),
        *reinterpret_cast<const GUID*>(iid),
        reinterpret_cast<LPVOID*>(ppv));
    snapshot.hr = static_cast<LONG>(hr);
    Wrp81Log9C670SubcallSnapshot(snapshot);
    return hr;
}

extern "C" BOOL WINAPI Wrp81InstallTwinui9C670SubcallProbe(
    HMODULE module) noexcept {
    const LONG prior = InterlockedCompareExchange(
        &g_twinui9C670SubcallProbeState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }
    if (module == nullptr) {
        Wrp81LogMessage(
            "wrp81: 9c670-subcall install FAILED (null module)\r\n");
        InterlockedExchange(&g_twinui9C670SubcallProbeState, 3);
        return FALSE;
    }
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr ||
        static_cast<DWORD64>(0x4E7200ULL) > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage(
            "wrp81: 9c670-subcall install FAILED (image too small)\r\n");
        InterlockedExchange(&g_twinui9C670SubcallProbeState, 3);
        return FALSE;
    }

    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(module);
    static const ULONG_PTR kRvas[8] = {
        0x3530AFULL, 0x352449ULL, 0x35246AULL, 0x3524A9ULL,
        0x4E717BULL, 0x4E71F7ULL, 0x4E6DF3ULL, 0x4E6E11ULL};
    static const size_t kCounts[8] = {5, 6, 6, 6, 5, 5, 5, 6};
    const ULONG_PTR hooks[8] = {
        reinterpret_cast<ULONG_PTR>(&Wrp81SubcallHelperHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81SubcallPrimary1Hook),
        reinterpret_cast<ULONG_PTR>(&Wrp81SubcallRecoveryHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81SubcallPrimaryRetryHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81SubcallCoCreateHook),
        reinterpret_cast<ULONG_PTR>(&Wrp81SubcallGit6da0Hook),
        reinterpret_cast<ULONG_PTR>(&Wrp81SubcallGit7394Hook),
        reinterpret_cast<ULONG_PTR>(&Wrp81SubcallGitQiHook)};
    ULONG_PTR sites[8] = {0};
    BYTE* stubs[8] = {nullptr, nullptr, nullptr, nullptr,
                      nullptr, nullptr, nullptr, nullptr};
    for (unsigned i = 0; i < 8; ++i) {
        sites[i] = base + kRvas[i];
        stubs[i] = AllocateNearStub(sites[i]);
        if (stubs[i] == nullptr) {
            char line[200] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: 9c670-subcall install FAILED (no near stub %u)\r\n", i);
            Wrp81LogMessage(line);
            InterlockedExchange(&g_twinui9C670SubcallProbeState, 3);
            return FALSE;
        }
    }

    for (unsigned i = 0; i < 8; ++i) {
        DWORD oldProtection = 0;
        if (!VirtualProtect(stubs[i], 256, PAGE_READWRITE,
                &oldProtection)) {
            Wrp81LogMessage(
                "wrp81: 9c670-subcall install FAILED (stub protect)\r\n");
            InterlockedExchange(&g_twinui9C670SubcallProbeState, 3);
            return FALSE;
        }
        Wrp81BuildTwinui9C670SubcallNearStub(hooks[i], stubs[i]);
        DWORD ignored = 0;
        VirtualProtect(stubs[i], 256, oldProtection, &ignored);
        FlushInstructionCache(GetCurrentProcess(), stubs[i], 14);
    }

    BYTE expected[8][6] = {};
    BYTE replacement[8][6] = {};
    for (unsigned i = 0; i < 8; ++i) {
        if (kCounts[i] == 5) {
            Wrp81BuildTwinui9C670SubcallDirect5Patch(sites[i],
                reinterpret_cast<ULONG_PTR>(stubs[i]), expected[i],
                replacement[i]);
        } else {
            Wrp81BuildTwinui9C670SubcallIndirect6Patch(sites[i],
                reinterpret_cast<ULONG_PTR>(stubs[i]), expected[i],
                replacement[i]);
        }
    }

    // All eight signatures are checked before any target byte is written, so a
    // different twinui.pcshell.dll build is left completely untouched.
    for (unsigned i = 0; i < 8; ++i) {
        if (std::memcmp(reinterpret_cast<const void*>(sites[i]),
                replacement[i], kCounts[i]) == 0) {
            continue;
        }
        if (std::memcmp(reinterpret_cast<const void*>(sites[i]),
                expected[i], kCounts[i]) != 0) {
            char line[256] = {0};
            std::snprintf(line, sizeof(line),
                "wrp81: 9c670-subcall install FAILED (signature MISMATCH "
                "site=%u rva=0x%06llX)\r\n",
                i, static_cast<unsigned long long>(kRvas[i]));
            Wrp81LogMessage(line);
            InterlockedExchange(&g_twinui9C670SubcallProbeState, 3);
            return FALSE;
        }
    }

    g_twinui9C670SubcallModuleBase = base;
    for (unsigned i = 0; i < 8; ++i) {
        if (WriteCheckedCodeBytes(reinterpret_cast<BYTE*>(sites[i]),
                expected[i], replacement[i], kCounts[i])) {
            continue;
        }
        char failure[200] = {0};
        std::snprintf(failure, sizeof(failure),
            "wrp81: 9c670-subcall install FAILED (write site=%u)\r\n", i);
        Wrp81LogMessage(failure);
        InterlockedExchange(&g_twinui9C670SubcallProbeState, 3);
        return FALSE;
    }
    FlushInstructionCache(GetCurrentProcess(),
        reinterpret_cast<LPCVOID>(base), 0x4E7200);

    char line[1024] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: 9c670-subcall installed sites=0x3530AF,0x352449,0x35246A,"
        "0x3524A9,0x4E717B,0x4E71F7,0x4E6DF3,0x4E6E11 "
        "stubs=%p,%p,%p,%p,%p,%p,%p,%p\r\n",
        reinterpret_cast<void*>(stubs[0]), reinterpret_cast<void*>(stubs[1]),
        reinterpret_cast<void*>(stubs[2]), reinterpret_cast<void*>(stubs[3]),
        reinterpret_cast<void*>(stubs[4]), reinterpret_cast<void*>(stubs[5]),
        reinterpret_cast<void*>(stubs[6]), reinterpret_cast<void*>(stubs[7]));
    Wrp81LogMessage(line);
    InterlockedExchange(&g_twinui9C670SubcallProbeState, 1);
    return TRUE;
}

// Log-and-forward probe for the indirect call at twinui.pcshell.dll+0x28BAEC.
// The original call passes R9=site; the fourth argument restores that register
// so the real target observes the exact incoming ABI.
static LONG WINAPI Wrp81SiteProbeHook(ULONG_PTR site, ULONG_PTR arg2,
    ULONG_PTR arg3) noexcept {
    Wrp81SiteProbeSnapshot snapshot = {};
    snapshot.site = site;
    snapshot.arg2 = arg2;
    snapshot.arg3 = arg3;
    std::snprintf(snapshot.module, sizeof(snapshot.module), "?");

    ULONG_PTR vtable = 0;
    std::memcpy(&vtable, reinterpret_cast<const void*>(site), sizeof(vtable));
    ULONG_PTR targetFn = 0;
    std::memcpy(&targetFn, reinterpret_cast<const void*>(vtable + 0x60),
        sizeof(targetFn));
    snapshot.siteVtable = vtable;
    snapshot.targetFn = targetFn;

    HMODULE module = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                               GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(targetFn), &module) &&
        module != nullptr) {
        const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(module);
        char path[MAX_PATH] = {0};
        const DWORD length = GetModuleFileNameA(module, path, ARRAYSIZE(path));
        if (length > 0) {
            const char* leaf = path;
            for (DWORD i = 0; i < length; ++i) {
                if (path[i] == '\\' || path[i] == '/') {
                    leaf = path + i + 1;
                }
            }
            std::snprintf(snapshot.module, sizeof(snapshot.module), "%s", leaf);
        }
        if (targetFn >= base) {
            snapshot.moduleRva = targetFn - base;
        }
    }

    using SiteFn = LONG (WINAPI *)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    SiteFn fn = nullptr;
    std::memcpy(&fn, &targetFn, sizeof(fn));
    const LONG hr = fn(site, arg2, arg3, site); // fourth arg restores original R9=site
    snapshot.hr = hr;

    char line[512] = {0};
    if (Wrp81FormatSiteProbeDiagnostic(&snapshot, line, sizeof(line)) != 0) {
        Wrp81LogMessage(line);
    }
    Wrp81FlushLog();
    return hr;
}

static volatile LONG g_siteProbeState = 0;
// 0 untried, 1 installed, 2 in progress, 3 terminal failure

extern "C" BOOL WINAPI Wrp81InstallSiteProbe(HMODULE module) noexcept {
    const LONG prior = InterlockedCompareExchange(&g_siteProbeState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }

    if (module == nullptr) {
        Wrp81LogMessage("wrp81: site-probe install FAILED (null module)\r\n");
        InterlockedExchange(&g_siteProbeState, 3);
        return FALSE;
    }

    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr ||
        static_cast<DWORD64>(0x28BAEC) + 6 > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("wrp81: site-probe install FAILED (image too small)\r\n");
        InterlockedExchange(&g_siteProbeState, 3);
        return FALSE;
    }

    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(module) + 0x28BAEC;
    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage("wrp81: site-probe install FAILED (no near stub)\r\n");
        InterlockedExchange(&g_siteProbeState, 3);
        return FALSE;
    }

    const ULONG_PTR hook = reinterpret_cast<ULONG_PTR>(&Wrp81SiteProbeHook);
    const BYTE jump[14] = {
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        static_cast<BYTE>(hook & 0xFF),
        static_cast<BYTE>((hook >> 8) & 0xFF),
        static_cast<BYTE>((hook >> 16) & 0xFF),
        static_cast<BYTE>((hook >> 24) & 0xFF),
        static_cast<BYTE>((hook >> 32) & 0xFF),
        static_cast<BYTE>((hook >> 40) & 0xFF),
        static_cast<BYTE>((hook >> 48) & 0xFF),
        static_cast<BYTE>((hook >> 56) & 0xFF)};
    std::memcpy(stub, jump, sizeof(jump));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(jump));

    BYTE expected[6] = {0};
    BYTE replacement[6] = {0};
    Wrp81BuildSiteProbePatch(site, reinterpret_cast<ULONG_PTR>(stub),
        expected, replacement);
    if (!WriteCheckedCodeBytes(reinterpret_cast<BYTE*>(site), expected,
            replacement, sizeof(replacement))) {
        Wrp81LogMessage(
            "wrp81: site-probe install FAILED (signature MISMATCH)\r\n");
        InterlockedExchange(&g_siteProbeState, 3);
        return FALSE;
    }

    char line[200] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: site-probe installed stub=%p\r\n",
        reinterpret_cast<void*>(stub));
    Wrp81LogMessage(line);
    InterlockedExchange(&g_siteProbeState, 1);
    return TRUE;
}

// ---- Narrow window-lifecycle IAT hooks -------------------------------------
// These replace the three verbose guard hooks for CreateWindowExW/ShowWindow/
// DestroyWindow. They log only Shell_TrayWnd and Progman, resolving the caller
// return address to module+RVA for explorer.exe/shell32.dll/explorerframe.dll.
// They are log-and-forward only: arguments, return values and call order are
// unchanged. GetLastError is captured immediately after the real API returns,
// before any logging call can overwrite it.
using LifecycleCreateWindowExWFn = HWND (WINAPI *)(DWORD, const wchar_t*,
    const wchar_t*, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void*);
using LifecycleShowWindowFn = BOOL (WINAPI *)(HWND, int);
using LifecycleDestroyWindowFn = BOOL (WINAPI *)(HWND);

static LifecycleCreateWindowExWFn g_lifecycleCreate = nullptr;
static LifecycleShowWindowFn g_lifecycleShow = nullptr;
static LifecycleDestroyWindowFn g_lifecycleDestroy = nullptr;

// FUN_14005fa10 gates every nested tray create on FUN_14005fb20, which returns
// 0 (and therefore NULL from CreateWindowExW) when the process activation
// context is invalid or ActivateActCtx fails. These log-and-forward probes
// expose that gate without changing its arguments or return values.
using ActivateActCtxFn = BOOL (WINAPI *)(HANDLE, ULONG_PTR*);
using DeactivateActCtxFn = BOOL (WINAPI *)(DWORD, ULONG_PTR);
using CreateActCtxWFn = HANDLE (WINAPI *)(const void*);

static ActivateActCtxFn g_realActivateActCtx = nullptr;
static DeactivateActCtxFn g_realDeactivateActCtx = nullptr;
static CreateActCtxWFn g_realCreateActCtxW = nullptr;

static const char* DescribeLifecycleCaller(ULONG_PTR address, char* out,
    size_t outSize) noexcept {
    struct Candidate {
        const wchar_t* name;
        const char* label;
    };
    static const Candidate candidates[] = {
        {nullptr, "explorer.exe"},
        {L"shell32.dll", "shell32.dll"},
        {L"explorerframe.dll", "explorerframe.dll"},
        {L"user32.dll", "user32.dll"},
        {L"wrp81.dll", "wrp81.dll"}};
    for (const Candidate& candidate : candidates) {
        HMODULE module = candidate.name == nullptr
            ? GetModuleHandleW(nullptr) : GetModuleHandleW(candidate.name);
        if (module == nullptr) {
            continue;
        }
        IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
        if (nt == nullptr) {
            continue;
        }
        const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(module);
        if (address >= base &&
            address - base < nt->OptionalHeader.SizeOfImage) {
            std::snprintf(out, outSize, "%s+0x%llX", candidate.label,
                static_cast<unsigned long long>(address - base));
            return out;
        }
    }
    std::snprintf(out, outSize, "unmapped+0x%llX",
        static_cast<unsigned long long>(address));
    return out;
}

static bool IsTrackedClass(const wchar_t* cls) noexcept {
    return Wrp81IsDiagnosticWindowClass(cls);
}

static bool TrackedClassName(HWND window, wchar_t* out, size_t count) noexcept {
    out[0] = L'\0';
    if (window == nullptr || !IsWindow(window)) {
        return false;
    }
    const int length = GetClassNameW(window, out, static_cast<int>(count));
    return length > 0 && IsTrackedClass(out);
}

static void NarrowClassName(const wchar_t* cls, char* out,
    size_t outSize) noexcept {
    wchar_t atomName[256] = {0};
    if (cls != nullptr && IS_INTRESOURCE(cls)) {
        const int length = GetAtomNameW(
            static_cast<ATOM>(reinterpret_cast<ULONG_PTR>(cls)),
            atomName, ARRAYSIZE(atomName));
        if (length > 0) {
            cls = atomName;
        } else {
            std::snprintf(out, outSize, "(atom=%u)",
                static_cast<unsigned>(reinterpret_cast<ULONG_PTR>(cls)));
            return;
        }
    }
    if (cls == nullptr) {
        std::snprintf(out, outSize, "(null)");
        return;
    }
    WideCharToMultiByte(CP_UTF8, 0, cls, -1, out,
        static_cast<int>(outSize), nullptr, nullptr);
    out[outSize - 1] = '\0';
}

// Logs the real stack of a failed Shell_TrayWnd create. The retry failure is
// the last unresolved link in the tray shutdown chain; frame RVAs let us prove
// whether it is reentrant, sequential cleanup, or a fresh restart path.
static void LogCreateFailStack() noexcept {
    using CaptureStackFn = USHORT(NTAPI*)(DWORD, DWORD, PVOID*, PDWORD);
    FARPROC raw = GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
        "RtlCaptureStackBackTrace");
    if (raw == nullptr) {
        Wrp81LogMessage("wrp81: create-fail-stack unavailable\r\n");
        return;
    }
    CaptureStackFn capture = nullptr;
    std::memcpy(&capture, &raw, sizeof(capture));
    void* frames[16] = {};
    DWORD hash = 0;
    const USHORT count = capture(0, ARRAYSIZE(frames), frames, &hash);
    char line[768] = {0};
    int used = std::snprintf(line, sizeof(line),
        "wrp81: create-fail-stack count=%u rvas:",
        static_cast<unsigned>(count));
    for (USHORT i = 0; i < count && used < static_cast<int>(sizeof(line)) - 64; ++i) {
        char caller[160] = {0};
        DescribeLifecycleCaller(reinterpret_cast<ULONG_PTR>(frames[i]),
            caller, sizeof(caller));
        used += std::snprintf(line + used, sizeof(line) - used, " %s", caller);
    }
    Wrp81LogMessage(line);
}

// Log-and-forward activation-context probes. GetLastError is restored before
// returning so the caller observes exactly what the real API produced.
extern "C" BOOL WINAPI Wrp81DiagnosticActivateActCtx(HANDLE actctx,
    ULONG_PTR* cookie) noexcept {
    const BOOL result = g_realActivateActCtx != nullptr
        ? g_realActivateActCtx(actctx, cookie) : FALSE;
    const DWORD error = GetLastError();
    char line[320] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: diag ActivateActCtx actctx=%p cookie=%p -> %d err=%lu\r\n",
        actctx, static_cast<void*>(cookie), static_cast<int>(result),
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(error);
    return result;
}

extern "C" BOOL WINAPI Wrp81DiagnosticDeactivateActCtx(DWORD flags,
    ULONG_PTR cookie) noexcept {
    const BOOL result = g_realDeactivateActCtx != nullptr
        ? g_realDeactivateActCtx(flags, cookie) : FALSE;
    const DWORD error = GetLastError();
    char line[320] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: diag DeactivateActCtx flags=0x%lX cookie=0x%llX -> %d err=%lu\r\n",
        static_cast<unsigned long>(flags),
        static_cast<unsigned long long>(cookie), static_cast<int>(result),
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(error);
    return result;
}

extern "C" HANDLE WINAPI Wrp81DiagnosticCreateActCtxW(const void* actctx) noexcept {
    const HANDLE result = g_realCreateActCtxW != nullptr
        ? g_realCreateActCtxW(actctx) : INVALID_HANDLE_VALUE;
    const DWORD error = GetLastError();
    char line[320] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: diag CreateActCtxW actctx=%p -> %p err=%lu\r\n",
        actctx, static_cast<void*>(result), static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(error);
    return result;
}

extern "C" HWND WINAPI Wrp81LifecycleCreateWindowExW(DWORD exStyle,
    const wchar_t* className, const wchar_t* windowName, DWORD style,
    int x, int y, int width, int height, HWND parent, HMENU menu,
    HINSTANCE instance, void* param) noexcept {
    const DWORD installError = GetLastError();
    Wrp81EnsureRaiseFailFastDiagnostic();
    SetLastError(installError);
    const bool tracked = IsTrackedClass(className);
    char caller[160] = {0};
    if (tracked) {
        DescribeLifecycleCaller(
            reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
            caller, sizeof(caller));
    }
    HINSTANCE createInstance = instance;
    if (tracked) {
        // Explorer7-style normalization: tracked shell classes are registered with
        // hInstance normalized to GetModuleHandleW(NULL). Passing a different module
        // instance can make Win10 CreateWindowExW resolve the wrong class record.
        createInstance = GetModuleHandleW(nullptr);
    }

    // Clear the thread last-error before the real call so err=183 cannot be a
    // stale value left by the caller resolver or an earlier log-file open.
    const DWORD preError = GetLastError();
    SetLastError(0);
    const HWND result = g_lifecycleCreate != nullptr
        ? g_lifecycleCreate(exStyle, className, windowName, style, x, y,
            width, height, parent, menu, createInstance, param)
        : nullptr;
    const DWORD postError = GetLastError();
    if (tracked) {
        char line[768] = {0};
        char narrowClass[256] = {0};
        char narrowName[256] = {0};
        NarrowClassName(className, narrowClass, sizeof(narrowClass));
        NarrowClassName(windowName, narrowName, sizeof(narrowName));
        std::snprintf(line, sizeof(line),
            "wrp81: lifecycle CREATE class=%s name=%s hwnd=%p style=0x%08lX ex=0x%08lX "
            "x=%d y=%d w=%d h=%d parent=%p menu=%p instance=%p param=%p caller=%s preErr=%lu err=%lu\r\n",
            narrowClass, narrowName, reinterpret_cast<void*>(result),
            static_cast<unsigned long>(style), static_cast<unsigned long>(exStyle),
            x, y, width, height, reinterpret_cast<void*>(parent),
            reinterpret_cast<void*>(menu), reinterpret_cast<void*>(instance),
            param, caller, static_cast<unsigned long>(preError),
            static_cast<unsigned long>(postError));
        Wrp81LogMessage(line);
        if (result == nullptr && std::wcscmp(className, L"Shell_TrayWnd") == 0) {
            // Diagnostic-only post-failure probes. These run AFTER the real call and
            // after postError was captured, so they cannot perturb err=183. They tell
            // us whether the class is still registered and whether any tray window
            // (including a hidden/destroy-pending one) still exists.
            WNDCLASSW probeClass = {};
            const BOOL classFound = GetClassInfoW(instance, L"Shell_TrayWnd", &probeClass);
            const DWORD classError = GetLastError();
            const HWND foundWindow = FindWindowW(L"Shell_TrayWnd", nullptr);
            const DWORD findError = GetLastError();
            char probe[640] = {0};
            std::snprintf(probe, sizeof(probe),
                "wrp81: lifecycle CREATE-FAIL-PROBE classFound=%d classErr=%lu wndProc=%p classStyle=0x%08lX found=%p findErr=%lu\r\n",
                static_cast<int>(classFound), static_cast<unsigned long>(classError),
                reinterpret_cast<void*>(probeClass.lpfnWndProc),
                static_cast<unsigned long>(probeClass.style),
                reinterpret_cast<void*>(foundWindow),
                static_cast<unsigned long>(findError));
            Wrp81LogMessage(probe);
            LogCreateFailStack();
        }
    }
    return result;
}

extern "C" BOOL WINAPI Wrp81LifecycleShowWindow(HWND window,
    int command) noexcept {
    const DWORD installError = GetLastError();
    Wrp81EnsureRaiseFailFastDiagnostic();
    SetLastError(installError);
    wchar_t wideClass[128] = {0};
    const bool tracked = TrackedClassName(window, wideClass,
        ARRAYSIZE(wideClass));
    char caller[160] = {0};
    if (tracked) {
        DescribeLifecycleCaller(
            reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
            caller, sizeof(caller));
    }
    const BOOL result = g_lifecycleShow != nullptr
        ? g_lifecycleShow(window, command) : FALSE;
    const DWORD error = GetLastError();
    if (tracked) {
        char line[640] = {0};
        char narrowClass[128] = {0};
        NarrowClassName(wideClass, narrowClass, sizeof(narrowClass));
        std::snprintf(line, sizeof(line),
            "wrp81: lifecycle SHOW class=%s hwnd=%p cmd=%d visible=%d -> %d caller=%s err=%lu\r\n",
            narrowClass, reinterpret_cast<void*>(window), command,
            IsWindowVisible(window) ? 1 : 0, static_cast<int>(result),
            caller, static_cast<unsigned long>(error));
        Wrp81LogMessage(line);
    }
    return result;
}

extern "C" BOOL WINAPI Wrp81LifecycleDestroyWindow(HWND window) noexcept {
    const DWORD installError = GetLastError();
    Wrp81EnsureRaiseFailFastDiagnostic();
    SetLastError(installError);
    wchar_t wideClass[128] = {0};
    const bool tracked = TrackedClassName(window, wideClass,
        ARRAYSIZE(wideClass));
    char caller[160] = {0};
    if (tracked) {
        DescribeLifecycleCaller(
            reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
            caller, sizeof(caller));
    }
    const BOOL result = g_lifecycleDestroy != nullptr
        ? g_lifecycleDestroy(window) : FALSE;
    const DWORD error = GetLastError();
    if (tracked) {
        char line[640] = {0};
        char narrowClass[128] = {0};
        NarrowClassName(wideClass, narrowClass, sizeof(narrowClass));
        std::snprintf(line, sizeof(line),
            "wrp81: lifecycle DESTROY class=%s hwnd=%p -> %d caller=%s err=%lu\r\n",
            narrowClass, reinterpret_cast<void*>(window),
            static_cast<int>(result), caller,
            static_cast<unsigned long>(error));
        Wrp81LogMessage(line);
    }
    return result;
}

} // namespace

// ---- Narrow CreateWindowInBand fallback -------------------------------------
// Static REA evidence (twinui.pcshell.dll FUN_1801cd37c) shows the failing call
// passes L"ApplicationManager_ImmersiveShellWindow", ex-style 0x8200000,
// style 0x80000000, hInstance=image base, lpParam=this+0x18 and band 0xC.
// Only the three authorized classes are retried, and only on NULL +
// ERROR_ACCESS_DENIED. An integer atom is resolved through GlobalGetAtomNameW,
// GetAtomNameW, then the map populated by Hooked_RegisterClassExW; GetAtomNameW
// returned 0 for the observed class atom in the disposable Sandbox.

static bool Wrp81IsAuthorizedFallbackClass(const wchar_t* className) noexcept {
    if (className == nullptr) {
        return false;
    }
    if (!IS_INTRESOURCE(className)) {
        return std::wcscmp(className,
            L"ApplicationManager_ImmersiveShellWindow") == 0 ||
            std::wcscmp(className, L"Worker Window") == 0 ||
            std::wcscmp(className, L"ForegroundStaging") == 0;
    }
    const ATOM atom = static_cast<ATOM>(reinterpret_cast<ULONG_PTR>(className));
    wchar_t resolved[128] = {0};
    if (!Wrp81ResolveClassAtom(atom, resolved, ARRAYSIZE(resolved))) {
        return false;
    }
    return std::wcscmp(resolved,
        L"ApplicationManager_ImmersiveShellWindow") == 0 ||
        std::wcscmp(resolved, L"Worker Window") == 0 ||
        std::wcscmp(resolved, L"ForegroundStaging") == 0;
}

static const wchar_t* Wrp81ClassForLog(const wchar_t* className,
    wchar_t* buffer, DWORD bufferChars) noexcept {
    if (className != nullptr && IS_INTRESOURCE(className)) {
        const ATOM atom = static_cast<ATOM>(reinterpret_cast<ULONG_PTR>(className));
        if (Wrp81ResolveClassAtom(atom, buffer, bufferChars)) {
            return buffer;
        }
        std::swprintf(buffer, bufferChars, L"atom=%u",
            static_cast<unsigned>(atom));
        return buffer;
    }
    return className != nullptr ? className : L"(null)";
}

using Wrp81CreateWindowExWFallbackFn = HWND (WINAPI *)(DWORD, LPCWSTR,
    LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static Wrp81CreateWindowExWFallbackFn g_realCreateWindowExWForFallback =
    nullptr;

static Wrp81CreateWindowExWFallbackFn
Wrp81ResolveCreateWindowExWForFallback() noexcept {
    if (g_realCreateWindowExWForFallback != nullptr) {
        return g_realCreateWindowExWForFallback;
    }
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32 == nullptr) {
        return nullptr;
    }
    FARPROC raw = GetProcAddress(user32, "CreateWindowExW");
    if (raw == nullptr) {
        return nullptr;
    }
    Wrp81CreateWindowExWFallbackFn resolved = nullptr;
    std::memcpy(&resolved, &raw, sizeof(resolved));
    g_realCreateWindowExWForFallback = resolved;
    return resolved;
}

extern "C" HWND WINAPI Wrp81CreateWindowInBandFallback(HWND originalHwnd,
    DWORD originalError, DWORD exStyle, const wchar_t* className,
    const wchar_t* windowName, DWORD style, int x, int y, int width,
    int height, HWND parent, HMENU menu, HINSTANCE instance, void* param,
    DWORD band) noexcept {
    if (originalHwnd != nullptr || originalError != ERROR_ACCESS_DENIED ||
        !Wrp81IsAuthorizedFallbackClass(className)) {
        SetLastError(originalError);
        return nullptr;
    }

    const Wrp81CreateWindowExWFallbackFn realCreateWindowExW =
        Wrp81ResolveCreateWindowExWForFallback();
    const HWND result = realCreateWindowExW != nullptr
        ? realCreateWindowExW(exStyle, className, windowName, style,
            x, y, width, height, parent, menu, instance, param)
        : nullptr;
    const DWORD retryError = GetLastError();
    wchar_t resolvedClass[128] = {0};
    const wchar_t* logClass =
        Wrp81ClassForLog(className, resolvedClass, ARRAYSIZE(resolvedClass));
    char narrowClass[256] = {0};
    NarrowClassName(logClass, narrowClass, sizeof(narrowClass));
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: CreateWindowInBand fallback class=%s style=0x%08lX ex=0x%08lX "
        "band=%lu parent=%p -> %p err=%lu\r\n",
        narrowClass, static_cast<unsigned long>(style),
        static_cast<unsigned long>(exStyle), static_cast<unsigned long>(band),
        reinterpret_cast<void*>(parent), reinterpret_cast<void*>(result),
        static_cast<unsigned long>(retryError));
    Wrp81LogMessage(line);
    SetLastError(retryError);
    return result;
}

using Wrp81GetProcAddressFn = FARPROC (WINAPI *)(HMODULE, LPCSTR);
static_assert(sizeof(Wrp81GetProcAddressFn) == sizeof(ULONG_PTR),
    "x64 function pointer and ULONG_PTR sizes must match");
// GetProcAddress is not caller-affine: any genuine resolver works for every
// patched module. Keeping the first real pointer prevents a later module's IAT
// value from overwriting a working forwarder. Caller identification by return
// address was rejected because GetModuleHandleEx under loader lock is unsafe.
static volatile ULONG_PTR g_realGetProcAddressBits = 0;

static void Wrp81StoreRealGetProcAddress(void* previous) noexcept {
    if (previous == nullptr) {
        return;
    }
    ULONG_PTR bits = 0;
    std::memcpy(&bits, &previous, sizeof(bits));
    if (bits != 0) {
        InterlockedCompareExchange(&g_realGetProcAddressBits, bits, 0);
    }
}

extern "C" FARPROC WINAPI Wrp81CreateWindowInBandProcAddressShim(
    HMODULE module, LPCSTR name) noexcept {
    if (name != nullptr && std::strcmp(name, "CreateWindowInBand") == 0) {
        Wrp81LogMessage(
            "wrp81: GetProcAddress shim returned CreateWindowInBand hook\r\n");
        FARPROC result = nullptr;
        void* address = reinterpret_cast<void*>(&Hooked_CreateWindowInBand);
        std::memcpy(&result, &address, sizeof(result));
        return result;
    }
    Wrp81GetProcAddressFn real = nullptr;
    const ULONG_PTR bits =
        InterlockedCompareExchange(&g_realGetProcAddressBits, 0, 0);
    if (bits != 0) {
        std::memcpy(&real, &bits, sizeof(real));
    }
    if (real == nullptr) {
        real = &GetProcAddress;
    }
    return real(module, name);
}

// Minimal ntdll loader-notification ABI. Declared locally instead of adding a
// new SDK header; the loaded/unloaded payloads have identical layouts.
struct Wrp81UnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};
struct Wrp81DllNotificationData {
    ULONG Flags;
    const Wrp81UnicodeString* FullDllName;
    const Wrp81UnicodeString* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
};
using Wrp81LdrRegisterDllNotificationFn =
    NTSTATUS (NTAPI *)(ULONG, void*, PVOID, PVOID*);
using Wrp81DllNotificationFn =
    void (NTAPI *)(ULONG, Wrp81DllNotificationData*, PVOID);

template<size_t N>
static bool Wrp81BaseNameEquals(const Wrp81UnicodeString* name,
    const wchar_t (&expected)[N]) noexcept {
    if (name == nullptr || name->Buffer == nullptr) {
        return false;
    }
    constexpr USHORT expectedBytes =
        static_cast<USHORT>((N - 1) * sizeof(wchar_t));
    if (name->Length != expectedBytes) {
        return false;
    }
    for (USHORT i = 0; i < expectedBytes / sizeof(wchar_t); ++i) {
        wchar_t value = name->Buffer[i];
        if (value >= L'A' && value <= L'Z') {
            value = static_cast<wchar_t>(value + (L'a' - L'A'));
        }
        if (value != expected[i]) {
            return false;
        }
    }
    return true;
}

static bool Wrp81IsTwinuiBaseName(const Wrp81UnicodeString* name) noexcept {
    return Wrp81BaseNameEquals(name, L"twinui.pcshell.dll");
}

static bool Wrp81IsTwinuiSystemBaseName(
    const Wrp81UnicodeString* name) noexcept {
    return Wrp81BaseNameEquals(name, L"twinui.dll");
}

static bool Wrp81IsServiceProviderBaseName(
    const Wrp81UnicodeString* name) noexcept {
    return Wrp81BaseNameEquals(name,
        L"windows.immersiveshell.serviceprovider.dll");
}

static bool Wrp81IsApplicationFrameBaseName(
    const Wrp81UnicodeString* name) noexcept {
    return Wrp81BaseNameEquals(name, L"applicationframe.dll");
}

static bool Wrp81IsUxThemeBaseName(const Wrp81UnicodeString* name) noexcept {
    return Wrp81BaseNameEquals(name, L"uxtheme.dll");
}

static bool Wrp81IsThemeUiBaseName(const Wrp81UnicodeString* name) noexcept {
    return Wrp81BaseNameEquals(name, L"themeui.dll");
}

static bool Wrp81IsUxInitBaseName(const Wrp81UnicodeString* name) noexcept {
    return Wrp81BaseNameEquals(name, L"uxinit.dll");
}

static volatile LONG g_twinuiShimState = 0;
static PVOID g_twinuiNotificationCookie = nullptr;

extern "C" LONG WINAPI Wrp81GetTwinuiShimState() noexcept {
    return InterlockedCompareExchange(&g_twinuiShimState, 0, 0);
}

extern "C" BOOL Wrp81InstallTwinuiCreateWindowInBandShim(
    HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    const LONG prior = InterlockedCompareExchange(&g_twinuiShimState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }

    // State 3 is terminal failure. A retry after a partial patch would observe
    // our own hook as the "previous" IAT value and make the forwarder recurse.
    void* const createHook = reinterpret_cast<void*>(&Hooked_CreateWindowInBand);
    void* previousCreate = nullptr;
    const BOOL patchedCreate = PatchImport(module, nullptr,
        "CreateWindowInBand", 0, false, createHook, &previousCreate);
    const BOOL createIsSelf = patchedCreate && previousCreate == createHook;
    if (patchedCreate && previousCreate != nullptr && !createIsSelf) {
        Wrp81SetRealCreateWindowInBand(previousCreate);
    }

    void* const procAddressHook =
        reinterpret_cast<void*>(&Wrp81CreateWindowInBandProcAddressShim);
    void* previousGetProcAddress = nullptr;
    const BOOL patchedGetProcAddress = PatchImport(module, nullptr,
        "GetProcAddress", 0, false, procAddressHook, &previousGetProcAddress);
    const BOOL procAddressIsSelf = patchedGetProcAddress &&
        previousGetProcAddress == procAddressHook;
    if (patchedGetProcAddress && previousGetProcAddress != nullptr &&
        !procAddressIsSelf) {
        Wrp81StoreRealGetProcAddress(previousGetProcAddress);
    }

    const BOOL ok = patchedCreate && previousCreate != nullptr &&
        !createIsSelf && patchedGetProcAddress &&
        previousGetProcAddress != nullptr && !procAddressIsSelf;
    char line[256] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: twinui CreateWindowInBand shim %s\r\n",
        ok ? "installed" : "install FAILED");
    Wrp81LogMessage(line);
    InterlockedExchange(&g_twinuiShimState, ok ? 1 : 3);
    return ok ? TRUE : FALSE;
}

static volatile LONG g_serviceProviderHookState = 0;

extern "C" LONG WINAPI Wrp81GetServiceProviderHookState() noexcept {
    return InterlockedCompareExchange(&g_serviceProviderHookState, 0, 0);
}

// Bare test seam only; the production installer never reopens a failed state.
extern "C" void WINAPI Wrp81ResetServiceProviderHookState() noexcept {
    InterlockedExchange(&g_serviceProviderHookState, 0);
}

// windows.immersiveshell.serviceprovider.dll is downstream of the now-successful
// ApplicationManager_ImmersiveShellWindow fallback. Its observed PE imports the
// two required slots below but not CreateWindowInBand, so that patch is
// diagnostic-only. Every hook remains log-and-forward; nothing suppresses the
// fail-fast or changes an HRESULT.
extern "C" BOOL Wrp81InstallServiceProviderHooks(HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    const LONG prior = InterlockedCompareExchange(&g_serviceProviderHookState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }

    void* const raiseHook = reinterpret_cast<void*>(&Hooked_RaiseFailFastException);
    void* previousRaise = nullptr;
    const BOOL patchedRaise = PatchImport(module, nullptr,
        "RaiseFailFastException", 0, false, raiseHook, &previousRaise);
    const BOOL raiseIsSelf = patchedRaise && previousRaise == raiseHook;
    if (!patchedRaise || previousRaise == nullptr || raiseIsSelf) {
        Wrp81LogMessage("wrp81: serviceprovider RaiseFailFastException patch FAILED\r\n");
        InterlockedExchange(&g_serviceProviderHookState, 3);
        return FALSE;
    }
    RaiseFailFastExceptionFn realRaise = nullptr;
    std::memcpy(&realRaise, &previousRaise, sizeof(realRaise));
    g_realRaiseFailFastException = realRaise;

    void* const procAddressHook =
        reinterpret_cast<void*>(&Wrp81CreateWindowInBandProcAddressShim);
    void* previousGetProcAddress = nullptr;
    const BOOL patchedGetProcAddress = PatchImport(module, nullptr,
        "GetProcAddress", 0, false, procAddressHook, &previousGetProcAddress);
    const BOOL procAddressIsSelf = patchedGetProcAddress &&
        previousGetProcAddress == procAddressHook;
    if (!patchedGetProcAddress || previousGetProcAddress == nullptr ||
        procAddressIsSelf) {
        Wrp81LogMessage("wrp81: serviceprovider GetProcAddress patch FAILED\r\n");
        InterlockedExchange(&g_serviceProviderHookState, 3);
        return FALSE;
    }
    Wrp81StoreRealGetProcAddress(previousGetProcAddress);

    void* const createHook = reinterpret_cast<void*>(&Hooked_CreateWindowInBand);
    void* previousCreate = nullptr;
    const BOOL patchedCreate = PatchImport(module, nullptr,
        "CreateWindowInBand", 0, false, createHook, &previousCreate);
    if (!patchedCreate) {
        Wrp81LogMessage(
            "wrp81: serviceprovider CreateWindowInBand import absent (diagnostic only)\r\n");
    } else if (previousCreate == createHook) {
        Wrp81LogMessage(
            "wrp81: serviceprovider CreateWindowInBand self-pointer rejected\r\n");
        InterlockedExchange(&g_serviceProviderHookState, 3);
        return FALSE;
    } else if (previousCreate != nullptr) {
        Wrp81SetRealCreateWindowInBand(previousCreate);
        Wrp81LogMessage("wrp81: serviceprovider CreateWindowInBand slot patched\r\n");
    } else {
        Wrp81LogMessage(
            "wrp81: serviceprovider CreateWindowInBand slot present but null (diagnostic only)\r\n");
    }

    Wrp81LogMessage("wrp81: serviceprovider hooks installed\r\n");
    InterlockedExchange(&g_serviceProviderHookState, 1);
    return TRUE;
}

// Defined with the delay-import helpers later in this translation unit.
extern "C" BOOL Wrp81InstallOrdinal2564LogHook(HMODULE module) noexcept;
extern "C" BOOL Wrp81InstallOrdinal2567Hook(HMODULE module) noexcept;
extern "C" BOOL WINAPI Wrp81InstallTwinui9C670SubcallProbe(
    HMODULE module) noexcept;

static void NTAPI Wrp81DllNotification(ULONG reason,
    Wrp81DllNotificationData* data, PVOID) noexcept {
    if (reason != 1 || data == nullptr) {
        return;
    }
    const bool uxTheme = Wrp81IsUxThemeBaseName(data->BaseDllName);
    const bool themeUi = Wrp81IsThemeUiBaseName(data->BaseDllName);
    const bool uxInit = Wrp81IsUxInitBaseName(data->BaseDllName);
    if (uxTheme || themeUi || uxInit) {
        HMODULE themeModule = static_cast<HMODULE>(data->DllBase);
        if (Wrp81InstallThemeSignatureBypass(themeModule)) {
            Wrp81LogMessage("wrp81: loader notification theme signature bypass\r\n");
        }
        return;
    }
    const bool twinui = Wrp81IsTwinuiBaseName(data->BaseDllName);
    const bool twinuiSystem = Wrp81IsTwinuiSystemBaseName(data->BaseDllName);
    const bool serviceProvider =
        Wrp81IsServiceProviderBaseName(data->BaseDllName);
    const bool applicationFrame =
        Wrp81IsApplicationFrameBaseName(data->BaseDllName);
    if (!twinui && !twinuiSystem && !serviceProvider && !applicationFrame) {
        return;
    }
    if (twinui) {
        Wrp81LogMessage("wrp81: loader notification twinui.pcshell.dll\r\n");
    } else if (twinuiSystem) {
        Wrp81LogMessage("wrp81: loader notification twinui.dll\r\n");
    } else if (applicationFrame) {
        Wrp81LogMessage("wrp81: loader notification applicationframe.dll\r\n");
    } else {
        Wrp81LogMessage(
            "wrp81: loader notification windows.immersiveshell.serviceprovider.dll\r\n");
    }
    HMODULE module = static_cast<HMODULE>(data->DllBase);
    if (twinui) {
        Wrp81InstallTwinuiCreateWindowInBandShim(module);
        Wrp81InstallSiteProbe(module);
        Wrp81InstallOrdinal2564LogHook(module);
        Wrp81InstallOrdinal2567Hook(module);
        Wrp81InstallTwinui9C670SubcallProbe(module);
        Wrp81InstallAppFrameBoundaryProbe(module);
        Wrp81InstallFrameWrapperSetWindowBandHook(module);
        Wrp81InstallTrackPopupMenuIatHook(module);
    } else if (twinuiSystem) {
        Wrp81InstallTwinuiVtable38Probe(module);
        Wrp81InstallTwinui9C670BranchProbe(module);
        Wrp81InstallTrackPopupMenuIatHook(module);
    } else if (applicationFrame) {
        Wrp81InstallApplicationFrameIatHook(module);
    } else {
        Wrp81InstallServiceProviderHooks(module);
        Wrp81InstallServiceProviderProbe(module);
    }
}

static void Wrp81RegisterDllNotification() noexcept {
    static volatile LONG state = 0;
    if (InterlockedCompareExchange(&state, 2, 0) != 0) {
        return;
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    FARPROC raw = ntdll != nullptr
        ? GetProcAddress(ntdll, "LdrRegisterDllNotification") : nullptr;
    if (raw != nullptr) {
        Wrp81LdrRegisterDllNotificationFn reg = nullptr;
        std::memcpy(&reg, &raw, sizeof(reg));
        const NTSTATUS status = reg(0,
            reinterpret_cast<void*>(&Wrp81DllNotification), nullptr,
            &g_twinuiNotificationCookie);
        char line[256] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: LdrRegisterDllNotification status=0x%08lX\r\n",
            static_cast<unsigned long>(static_cast<unsigned int>(status)));
        Wrp81LogMessage(line);
    } else {
        Wrp81LogMessage("wrp81: LdrRegisterDllNotification unavailable\r\n");
    }
    InterlockedExchange(&state, 1);
}

// Genuine Win8.1 Bcp47Langs.dll!SqmLanguageProfileData takes no arguments and
// returns a 32-bit HRESULT; the genuine export returns 0 (S_OK) in a direct
// probe. explorer ignores the result, so this stub reproduces the observed
// behavior without needing any Win8.1 system DLL in the sandbox.
extern "C" DWORD Wrp81SqmLanguageProfileDataStub()
{
    OutputDebugStringA("wrp81: Bcp47Langs.dll!SqmLanguageProfileData stub\r\n");
    return 0;
}

// Walks one RVA-based PE delay-import descriptor. Named and ordinal thunks use
// the same bounded walk; only the thunk matcher differs.
static BOOL PatchDelayImportSlotCore(HMODULE module, const char* dllName,
    const char* functionName, WORD ordinal, bool byOrdinal,
    void* newFunction, void** previousFunction) {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr) {
        return FALSE;
    }

    const DWORD imageSize = nt->OptionalHeader.SizeOfImage;
    IMAGE_DATA_DIRECTORY* directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (directory->VirtualAddress == 0 || directory->Size < 32 ||
        directory->VirtualAddress >= imageSize ||
        directory->Size > imageSize - directory->VirtualAddress) {
        return FALSE;
    }

    auto insideImage = [imageSize](DWORD rva, DWORD bytes) noexcept {
        return rva < imageSize && bytes <= imageSize - rva;
    };
    auto* base = reinterpret_cast<BYTE*>(module);

    // IMAGE_DELAYLOAD_DESCRIPTOR is 32 bytes: attrs, name, hmod, IAT, INT.
    for (DWORD d = 0; d + 32 <= directory->Size; d += 32) {
        const DWORD descriptorRva = directory->VirtualAddress + d;
        if (!insideImage(descriptorRva, 32)) {
            return FALSE;
        }
        auto* desc = reinterpret_cast<DWORD*>(base + descriptorRva);
        const DWORD nameRva = desc[1];
        if (nameRva == 0) {
            break;
        }
        if (!insideImage(nameRva, 1)) {
            return FALSE;
        }
        const char* importedDll = reinterpret_cast<const char*>(base + nameRva);
        if (dllName != nullptr && _stricmp(importedDll, dllName) != 0) {
            continue;
        }

        const DWORD iatRva = desc[3];
        const DWORD lookupRva = desc[4];
        if (!insideImage(iatRva, sizeof(ULONG_PTR)) ||
            !insideImage(lookupRva, sizeof(ULONG_PTR))) {
            return FALSE;
        }
        auto* lookup = reinterpret_cast<ULONG_PTR*>(base + lookupRva);
        auto* iat = reinterpret_cast<ULONG_PTR*>(base + iatRva);
        const DWORD maxEntries =
            (imageSize - lookupRva) / static_cast<DWORD>(sizeof(ULONG_PTR));

        for (DWORD i = 0; i < maxEntries && lookup[i] != 0; ++i) {
            const DWORD slotRva =
                iatRva + i * static_cast<DWORD>(sizeof(ULONG_PTR));
            if (!insideImage(slotRva, sizeof(ULONG_PTR))) {
                return FALSE;
            }
            const ULONG_PTR entry = lookup[i];
            const bool isOrdinal =
                (entry & static_cast<ULONG_PTR>(IMAGE_ORDINAL_FLAG64)) != 0;
            if (isOrdinal != byOrdinal) {
                continue;
            }
            if (byOrdinal) {
                if (static_cast<WORD>(entry) != ordinal) {
                    continue;
                }
            } else {
                const DWORD byNameRva = static_cast<DWORD>(entry);
                if (!insideImage(byNameRva, sizeof(IMAGE_IMPORT_BY_NAME))) {
                    return FALSE;
                }
                auto* byName = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(
                    base + byNameRva);
                if (std::strcmp(byName->Name, functionName) != 0) {
                    continue;
                }
            }

            ULONG_PTR* slot = &iat[i];
            const ULONG_PTR previous = *slot;
            const ULONG_PTR replacement = newFunction != nullptr
                ? reinterpret_cast<ULONG_PTR>(newFunction)
                : previous;
            const bool writeOk = WriteIatSlot(slot, replacement);
            if (previousFunction != nullptr) {
                *previousFunction = reinterpret_cast<void*>(previous);
            }

            char line[360] = {0};
            if (byOrdinal) {
                std::snprintf(line, sizeof(line),
                    "delay-iat: %s#%u old=%p new=%p writeback=%s\r\n",
                    importedDll, static_cast<unsigned>(ordinal),
                    reinterpret_cast<void*>(previous), newFunction,
                    writeOk ? "ok" : "FAIL");
            } else {
                std::snprintf(line, sizeof(line),
                    "delay-iat: %s!%s old=%p new=%p writeback=%s\r\n",
                    importedDll, functionName,
                    reinterpret_cast<void*>(previous), newFunction,
                    writeOk ? "ok" : "FAIL");
            }
            Wrp81LogMessage(line);
            return writeOk ? TRUE : FALSE;
        }
    }
    return FALSE;
}

// Patches one named slot of a PE delay-import table. The Win10 System32
// Bcp47Langs.dll is already loaded under that base name before explorer's
// delay-load runs, so a same-named local DLL cannot win the lookup; the IAT
// slot itself has to be redirected.
extern "C" BOOL Wrp81PatchDelayImportSlot(HMODULE module, const char* dllName,
    const char* functionName, void* newFunction, void** previousFunction) {
    return PatchDelayImportSlotCore(module, dllName, functionName, 0, false,
        newFunction, previousFunction);
}

// Ordinal-only delay imports have no readable name. Match the exported ordinal
// encoded in the INT thunk and patch only that IAT slot.
extern "C" BOOL Wrp81PatchDelayImportOrdinalSlot(HMODULE module,
    const char* dllName, WORD ordinal, void* newFunction,
    void** previousFunction) {
    return PatchDelayImportSlotCore(module, dllName, nullptr, ordinal, true,
        newFunction, previousFunction);
}

// ---- Win8.1 .msstyles signature-verification bypass -----------------------
// Windows 10 validates the embedded signature of an .msstyles before adopting
// it. The genuine 8.1 style already carries the format trailer the parser
// requires (magic 0x84692426, 128-byte signature region, matching file size),
// but that signature does not chain to a key this host trusts, so the theme
// DLLs reject it and fall back to the stock style. uxtheme.dll, themeui.dll
// and UXInit.dll each delay-import CRYPTSP.dll!CryptVerifySignatureW, so the
// in-process check can be answered here. This changes no file bytes and no
// other import: only the signature verdict is replaced.
static volatile LONG g_themeSignatureBypassState = 0;
static volatile LONG g_themeSignatureModulesPatched = 0;

extern "C" LONG WINAPI Wrp81GetThemeSignatureBypassState() noexcept {
    return InterlockedCompareExchange(&g_themeSignatureBypassState, 0, 0);
}

extern "C" void WINAPI Wrp81ResetThemeSignatureBypassState() noexcept {
    // TDD state seam only. A module that was already patched keeps pointing at
    // the hook, so a later install is an idempotent rewrite of the same slot.
    InterlockedExchange(&g_themeSignatureBypassState, 0);
    InterlockedExchange(&g_themeSignatureModulesPatched, 0);
}

static BOOL WINAPI Hooked_CryptVerifySignatureW(void*, const BYTE*, DWORD,
    void*, LPCWSTR, DWORD) noexcept {
    // The check is a pure predicate: accept the signature, keep the caller's
    // last error unchanged so unrelated error handling is not disturbed.
    const DWORD savedError = GetLastError();
    Wrp81LogMessage("wrp81: theme signature verify bypass\r\n");
    SetLastError(savedError);
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81InstallThemeSignatureBypass(
    HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    HMODULE self = nullptr;
    GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
        reinterpret_cast<LPCSTR>(&Wrp81InstallThemeSignatureBypass), &self);
    if (module == self) {
        return FALSE;
    }

    void* const hook = reinterpret_cast<void*>(&Hooked_CryptVerifySignatureW);
    void* previous = nullptr;
    const BOOL patched = Wrp81PatchDelayImportSlot(module, "CRYPTSP.dll",
        "CryptVerifySignatureW", hook, &previous);
    if (!patched) {
        return FALSE;
    }
    if (previous != hook) {
        char line[256] = {0};
        std::snprintf(line, sizeof(line),
            "wrp81: theme signature bypass installed old=%p new=%p\r\n",
            previous, hook);
        Wrp81LogMessage(line);
    }
    InterlockedExchange(&g_themeSignatureBypassState, 1);
    return TRUE;
}

// Patches each theme DLL that is already mapped. Called at process attach and
// again from the OpenThemeData hook so a theme module loaded after startup is
// patched before uxtheme can verify a style. A per-module bit keeps repeated
// calls from rewriting and re-logging an already patched slot.
bool Wrp81EnsureThemeSignatureBypass() noexcept {
    struct Entry {
        const wchar_t* name;
        LONG bit;
    };
    static constexpr Entry kEntries[] = {
        {L"uxtheme.dll", 1},
        {L"themeui.dll", 2},
        {L"UXInit.dll", 4},
    };
    bool any = false;
    for (const Entry& entry : kEntries) {
        const LONG patched =
            InterlockedCompareExchange(&g_themeSignatureModulesPatched, 0, 0);
        if ((patched & entry.bit) != 0) {
            continue;
        }
        HMODULE module = GetModuleHandleW(entry.name);
        if (module == nullptr) {
            continue;
        }
        if (Wrp81InstallThemeSignatureBypass(module)) {
            InterlockedOr(&g_themeSignatureModulesPatched, entry.bit);
            any = true;
        }
    }
    return any;
}

extern "C" BOOL WINAPI Wrp81EnableThemeSignatureBypass() noexcept {
    // Convenience export for out-of-process callers (e.g. the theme-apply PS1).
    // It patches any currently loaded theme DLL in the caller's process.
    Wrp81EnsureThemeSignatureBypass();
    return Wrp81GetThemeSignatureBypassState() != 0 ? TRUE : FALSE;
}

extern "C" size_t WINAPI Wrp81FormatOrdinal2564Diagnostic(
    const Wrp81Ordinal2564Snapshot* snapshot, char* out, size_t outSize) noexcept {
    if (snapshot == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: ord2564 hwnd=0x%016llX class=%s opcode=0x%08lX "
        "ret=0x%016llX ret32=0x%08lX err=%lu iat=0x%llX target=%s\r\n",
        static_cast<unsigned long long>(snapshot->hwnd),
        snapshot->className,
        static_cast<unsigned long>(snapshot->opcode),
        static_cast<unsigned long long>(snapshot->ret),
        static_cast<unsigned long>(static_cast<DWORD>(snapshot->ret)),
        static_cast<unsigned long>(snapshot->error),
        static_cast<unsigned long long>(snapshot->iatRva),
        snapshot->targetModule);
    if (used <= 0 || static_cast<size_t>(used) >= outSize) {
        return 0;
    }
    return static_cast<size_t>(used) + 1;
}

// Approved narrow correction: only WindowManagementEvents with ret32==0 and
// ERROR_INVALID_PARAMETER is converted to a successful ordinal-2564 result.
extern "C" BOOL WINAPI Wrp81ShouldOverrideOrdinal2564(
    const Wrp81Ordinal2564Snapshot* snapshot) noexcept {
    return snapshot != nullptr &&
        std::strcmp(snapshot->className, "WindowManagementEvents") == 0 &&
        static_cast<DWORD>(snapshot->ret) == 0 &&
        snapshot->error == ERROR_INVALID_PARAMETER;
}

// Paired ordinal state: 0 never registered, 1 emulated registration active,
// 2 real registration succeeded. The accessors are also the test reset seam.
static volatile LONG g_ordinalPairStage = 0;
static volatile ULONG_PTR g_ordinalPairMask = 0;
static volatile ULONG_PTR g_ordinalPairFlags = 0;

extern "C" int WINAPI Wrp81DecideOrdinal2564Stage(int priorStage,
    ULONG_PTR ret, DWORD error, BOOL isWindowManagementEvents,
    BOOL realAvailable) noexcept {
    if (isWindowManagementEvents == FALSE) {
        return priorStage;
    }
    if (realAvailable == FALSE ||
        (ret == 0 && error == ERROR_INVALID_PARAMETER)) {
        return 1;
    }
    if (ret != 0 && error == 0) {
        return 2;
    }
    return priorStage;
}

extern "C" ULONG_PTR WINAPI Wrp81DecideOrdinal2567(int registrationStage,
    ULONG_PTR realRet, DWORD realError, ULONG_PTR mask, ULONG_PTR flags,
    ULONG_PTR* storedMask, ULONG_PTR* storedFlags,
    DWORD* outError) noexcept {
    if (outError != nullptr) {
        *outError = 0;
    }
    if (registrationStage == 1) {
        if (storedMask != nullptr) {
            *storedMask = mask;
        }
        if (storedFlags != nullptr) {
            *storedFlags = flags;
        }
        return 1;
    }
    if (registrationStage == 2) {
        if (outError != nullptr) {
            *outError = realError;
        }
        return realRet;
    }
    if (outError != nullptr) {
        *outError = ERROR_INVALID_STATE;
    }
    return 0;
}

extern "C" int WINAPI Wrp81GetOrdinalPairStage() noexcept {
    return static_cast<int>(InterlockedCompareExchange(
        &g_ordinalPairStage, 0, 0));
}

extern "C" void WINAPI Wrp81ResetOrdinalPairState() noexcept {
    InterlockedExchange(&g_ordinalPairStage, 0);
    g_ordinalPairMask = 0;
    g_ordinalPairFlags = 0;
}

// ---- ext-ms-win-ntuser-window-l1-1-4.dll ordinal-2564 log hook -------------
using Ordinal2564Fn = ULONG_PTR (WINAPI *)(HWND, UINT);
static Ordinal2564Fn g_realOrdinal2564 = nullptr;
static char g_ordinal2564TargetModule[128] = "unresolved";
static ULONG_PTR g_ordinal2564IatRva = 0x69D990;

extern "C" void WINAPI Wrp81SetRealOrdinal2564(void* realFunction) noexcept {
    Ordinal2564Fn fn = nullptr;
    if (realFunction != nullptr) {
        std::memcpy(&fn, &realFunction, sizeof(fn));
    }
    g_realOrdinal2564 = fn;
}

static void Wrp81Ordinal2564ClassName(HWND hwnd, char* out,
    size_t outSize) noexcept {
    if (hwnd == nullptr) {
        std::snprintf(out, outSize, "(null)");
        return;
    }
    if (!IsWindow(hwnd)) {
        std::snprintf(out, outSize, "(invalid)");
        return;
    }
    wchar_t wide[256] = {0};
    const int length = GetClassNameW(hwnd, wide, ARRAYSIZE(wide));
    if (length <= 0) {
        std::snprintf(out, outSize, "(unknown)");
        return;
    }
    const int converted = WideCharToMultiByte(CP_UTF8, 0, wide, length, out,
        static_cast<int>(outSize) - 1, nullptr, nullptr);
    if (converted <= 0) {
        std::snprintf(out, outSize, "(unknown)");
        return;
    }
    out[converted] = '\0';
}

extern "C" ULONG_PTR WINAPI Wrp81Ordinal2564LogHook(HWND hwnd,
    UINT opcode) noexcept {
    const DWORD entryError = GetLastError();
    Ordinal2564Fn real = g_realOrdinal2564;

    Wrp81Ordinal2564Snapshot snapshot = {};
    snapshot.hwnd = reinterpret_cast<ULONG_PTR>(hwnd);
    snapshot.opcode = opcode;
    snapshot.iatRva = g_ordinal2564IatRva;
    Wrp81Ordinal2564ClassName(hwnd, snapshot.className,
        sizeof(snapshot.className));

    if (real == nullptr) {
        snapshot.ret = 0;
        snapshot.error = entryError;
        std::snprintf(snapshot.targetModule, sizeof(snapshot.targetModule),
            "%s", "absent (emulated)");
    } else {
        snapshot.ret = real(hwnd, opcode);
        snapshot.error = GetLastError();
        std::snprintf(snapshot.targetModule, sizeof(snapshot.targetModule),
            "%s", g_ordinal2564TargetModule);
    }

    char line[512] = {0};
    Wrp81FormatOrdinal2564Diagnostic(&snapshot, line, sizeof(line));
    Wrp81LogMessage(line);

    const BOOL isWindowManagementEvents =
        std::strcmp(snapshot.className, "WindowManagementEvents") == 0
            ? TRUE : FALSE;
    const int priorStage = Wrp81GetOrdinalPairStage();
    const int stage = Wrp81DecideOrdinal2564Stage(priorStage, snapshot.ret,
        snapshot.error, isWindowManagementEvents,
        real == nullptr ? FALSE : TRUE);
    if (stage != priorStage) {
        InterlockedExchange(&g_ordinalPairStage, stage);
        char stageLine[256] = {0};
        std::snprintf(stageLine, sizeof(stageLine),
            "wrp81: ord2564 stage=%d (was %d) target=%s\r\n",
            stage, priorStage,
            real == nullptr ? "absent" : g_ordinal2564TargetModule);
        Wrp81LogMessage(stageLine);
    }

    const BOOL emulate = (real == nullptr && isWindowManagementEvents != FALSE)
        || Wrp81ShouldOverrideOrdinal2564(&snapshot) != FALSE;
    if (emulate != FALSE) {
        char overrideLine[512] = {0};
        if (Wrp81ShouldOverrideOrdinal2564(&snapshot) != FALSE) {
            std::snprintf(overrideLine, sizeof(overrideLine),
                "wrp81: ord2564 override applied class=%s opcode=0x%08lX "
                "ret32=0x%08lX err=%lu -> "
                "ret=0x0000000000000001 err=0\r\n",
                snapshot.className,
                static_cast<unsigned long>(snapshot.opcode),
                static_cast<unsigned long>(static_cast<DWORD>(snapshot.ret)),
                static_cast<unsigned long>(snapshot.error));
        } else {
            std::snprintf(overrideLine, sizeof(overrideLine),
                "wrp81: ord2564 emulated registration class=%s opcode=0x%08lX "
                "ret32=0x%08lX err=%lu -> "
                "ret=0x0000000000000001 err=0\r\n",
                snapshot.className,
                static_cast<unsigned long>(snapshot.opcode),
                static_cast<unsigned long>(static_cast<DWORD>(snapshot.ret)),
                static_cast<unsigned long>(snapshot.error));
        }
        Wrp81LogMessage(overrideLine);
        Wrp81FlushLog();
        SetLastError(0);
        return 1;
    }

    Wrp81FlushLog();
    SetLastError(snapshot.error);
    return snapshot.ret;
}

static volatile LONG g_ordinal2564HookState = 0;

extern "C" LONG WINAPI Wrp81GetOrdinal2564HookState() noexcept {
    return InterlockedCompareExchange(&g_ordinal2564HookState, 0, 0);
}

// Resolves ordinal 2564 without loading a new module from inside the loader
// notification. The API-set contract is preferred; user32.dll is the observed
// final provider of the ordinal stub.
extern "C" BOOL Wrp81InstallOrdinal2564LogHook(HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    const LONG prior = InterlockedCompareExchange(&g_ordinal2564HookState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }

    void* target = nullptr;
    const char* targetModule = "absent (emulated)";
    HMODULE contract = GetModuleHandleW(L"ext-ms-win-ntuser-window-l1-1-4.dll");
    if (contract != nullptr) {
        FARPROC proc = GetProcAddress(contract, MAKEINTRESOURCEA(2564));
        if (proc != nullptr) {
            std::memcpy(&target, &proc, sizeof(target));
            targetModule = "ext-ms-win-ntuser-window-l1-1-4.dll#2564";
        }
    }
    if (target == nullptr) {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (user32 != nullptr) {
            FARPROC proc = GetProcAddress(user32, MAKEINTRESOURCEA(2564));
            if (proc != nullptr) {
                std::memcpy(&target, &proc, sizeof(target));
                targetModule = "user32.dll#2564";
            }
        }
    }
    void* const hook = reinterpret_cast<void*>(&Wrp81Ordinal2564LogHook);
    if (target == hook) {
        Wrp81LogMessage(
            "wrp81: ord2564 hook install FAILED (hook already bound)\r\n");
        InterlockedExchange(&g_ordinal2564HookState, 3);
        return FALSE;
    }

    void* previous = nullptr;
    const BOOL patched = Wrp81PatchDelayImportOrdinalSlot(module,
        "ext-ms-win-ntuser-window-l1-1-4.dll", 2564, hook, &previous);
    if (patched == FALSE || previous == hook) {
        Wrp81LogMessage(
            "wrp81: ord2564 hook install FAILED (delay slot not patched)\r\n");
        InterlockedExchange(&g_ordinal2564HookState, 3);
        return FALSE;
    }

    Wrp81SetRealOrdinal2564(target);
    std::snprintf(g_ordinal2564TargetModule, sizeof(g_ordinal2564TargetModule),
        "%s", targetModule);
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: ord2564 hook installed target=%s old=%p\r\n",
        targetModule, previous);
    Wrp81LogMessage(line);
    Wrp81FlushLog();
    InterlockedExchange(&g_ordinal2564HookState, 1);
    return TRUE;
}

// ---- ext-ms-win-ntuser-window-l1-1-4.dll ordinal-2567 paired hook ----------
using Ordinal2567Fn = ULONG_PTR (WINAPI *)(ULONG_PTR, ULONG_PTR);
static Ordinal2567Fn g_realOrdinal2567 = nullptr;
static char g_ordinal2567TargetModule[128] = "absent (emulated)";

extern "C" void WINAPI Wrp81SetRealOrdinal2567(void* realFunction) noexcept {
    Ordinal2567Fn fn = nullptr;
    if (realFunction != nullptr) {
        std::memcpy(&fn, &realFunction, sizeof(fn));
    }
    g_realOrdinal2567 = fn;
}

extern "C" ULONG_PTR WINAPI Wrp81Ordinal2567Hook(ULONG_PTR mask,
    ULONG_PTR flags) noexcept {
    const DWORD entryError = GetLastError();
    Ordinal2567Fn real = g_realOrdinal2567;
    ULONG_PTR realRet = 0;
    DWORD realError = entryError;
    if (real != nullptr) {
        realRet = real(mask, flags);
        realError = GetLastError();
    }

    const int stage = Wrp81GetOrdinalPairStage();
    ULONG_PTR storedMask = 0;
    ULONG_PTR storedFlags = 0;
    DWORD outError = 0;
    const ULONG_PTR result = Wrp81DecideOrdinal2567(stage, realRet, realError,
        mask, flags, &storedMask, &storedFlags, &outError);
    if (stage == 1) {
        g_ordinalPairMask = mask;
        g_ordinalPairFlags = flags;
    }

    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: ord2567 mask=0x%016llX flags=0x%016llX stage=%d "
        "target=%s real_ret=0x%016llX real_err=%lu "
        "-> ret=0x%016llX err=%lu\r\n",
        static_cast<unsigned long long>(mask),
        static_cast<unsigned long long>(flags), stage,
        real == nullptr ? "absent" : g_ordinal2567TargetModule,
        static_cast<unsigned long long>(realRet),
        static_cast<unsigned long>(realError),
        static_cast<unsigned long long>(result),
        static_cast<unsigned long>(outError));
    Wrp81LogMessage(line);
    Wrp81FlushLog();
    SetLastError(outError);
    return result;
}

static volatile LONG g_ordinal2567HookState = 0;

extern "C" LONG WINAPI Wrp81GetOrdinal2567HookState() noexcept {
    return InterlockedCompareExchange(&g_ordinal2567HookState, 0, 0);
}

// Resolution is dynamic and deliberately permits nullptr: Windows 8.1's
// user32.dll stops at ordinal 2563, so the IAT slot must still be redirected.
extern "C" BOOL Wrp81InstallOrdinal2567Hook(HMODULE module) noexcept {
    if (module == nullptr) {
        return FALSE;
    }
    const LONG prior = InterlockedCompareExchange(&g_ordinal2567HookState, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }

    void* target = nullptr;
    const char* targetModule = "absent (emulated)";
    HMODULE contract = GetModuleHandleW(L"ext-ms-win-ntuser-window-l1-1-4.dll");
    if (contract != nullptr) {
        FARPROC proc = GetProcAddress(contract, MAKEINTRESOURCEA(2567));
        if (proc != nullptr) {
            std::memcpy(&target, &proc, sizeof(target));
            targetModule = "ext-ms-win-ntuser-window-l1-1-4.dll#2567";
        }
    }
    if (target == nullptr) {
        HMODULE user32 = GetModuleHandleW(L"user32.dll");
        if (user32 != nullptr) {
            FARPROC proc = GetProcAddress(user32, MAKEINTRESOURCEA(2567));
            if (proc != nullptr) {
                std::memcpy(&target, &proc, sizeof(target));
                targetModule = "user32.dll#2567";
            }
        }
    }

    void* const hook = reinterpret_cast<void*>(&Wrp81Ordinal2567Hook);
    if (target == hook) {
        Wrp81LogMessage(
            "wrp81: ord2567 hook install FAILED (hook already bound)\r\n");
        InterlockedExchange(&g_ordinal2567HookState, 3);
        return FALSE;
    }

    void* previous = nullptr;
    const BOOL patched = Wrp81PatchDelayImportOrdinalSlot(module,
        "ext-ms-win-ntuser-window-l1-1-4.dll", 2567, hook, &previous);
    if (patched == FALSE || previous == hook) {
        Wrp81LogMessage(
            "wrp81: ord2567 hook install FAILED (delay slot not patched)\r\n");
        InterlockedExchange(&g_ordinal2567HookState, 3);
        return FALSE;
    }

    Wrp81SetRealOrdinal2567(target);
    std::snprintf(g_ordinal2567TargetModule, sizeof(g_ordinal2567TargetModule),
        "%s", targetModule);
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: ord2567 hook installed target=%s old=%p\r\n",
        targetModule, previous);
    Wrp81LogMessage(line);
    Wrp81FlushLog();
    InterlockedExchange(&g_ordinal2567HookState, 1);
    return TRUE;
}

// explorer+0x3BA6E is `je 0x3BAC4` after `test eax,eax` at +0x3BA6C. The call
// at +0x3BA67 (sub_3C13C) returns 0 on Win10 because its condition on
// [explorer+0x171678] is never satisfied, so sub_3BA04 returns NULL and
// WinMain skips SHCreateDesktop and shuts down through exit(1)/ExitProcess(1).
// The desktop call itself succeeds when reached; only this guard is wrong on
// the host, so NOP the two jump bytes and let control fall through to +0x3BA70.
extern "C" BOOL Wrp81PatchDesktopCreationCheck(HMODULE host) {
    const DWORD rva = 0x3BA6E;
    const BYTE expected[2] = {0x74, 0x54};
    const BYTE replacement[2] = {0x90, 0x90};

    // InstallWrp81Hooks passes the current process module, which is only the
    // traced explorer in the wrapped target. Never dereference the fixed RVA
    // in another host: its image can be smaller and the address unmapped.
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr ||
        static_cast<DWORD64>(rva) + sizeof(replacement) >
            nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for explorer guard patch\r\n");
        return FALSE;
    }

    BYTE* target = reinterpret_cast<BYTE*>(host) + rva;
    const bool patched = WriteCheckedCodeBytes(
        target, expected, replacement, sizeof(replacement));
    char line[200] = {0};
    std::snprintf(line, sizeof(line),
        "code: explorer+0x%X %s (before=%02X %02X after=%02X %02X)\r\n",
        static_cast<unsigned>(rva), patched ? "patched" : "signature MISMATCH",
        expected[0], expected[1], replacement[0], replacement[1]);
    Wrp81LogMessage(line);
    return patched ? TRUE : FALSE;
}

// Diagnostic-only: redirect the single call site at explorer+0x59308 so the
// cleanup entry can log its object pointer and fields before the original
// destructor runs. The original function is called unchanged.
static BYTE* AllocateNearStub(ULONG_PTR site) {
    static const long long offsets[] = {
        0x10000000LL, -0x10000000LL, 0x20000000LL, -0x20000000LL,
        0x08000000LL, -0x08000000LL, 0x40000000LL, -0x40000000LL};
    for (long long offset : offsets) {
        const ULONG_PTR address = site + static_cast<ULONG_PTR>(offset);
        MEMORY_BASIC_INFORMATION info;
        std::memset(&info, 0, sizeof(info));
        if (VirtualQuery(reinterpret_cast<LPCVOID>(address), &info, sizeof(info)) !=
            sizeof(info) || info.State != MEM_FREE) {
            continue;
        }
        void* allocated = VirtualAlloc(reinterpret_cast<LPVOID>(address), 0x1000,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        if (allocated != nullptr) {
            return static_cast<BYTE*>(allocated);
        }
    }
    return nullptr;
}

static BOOL PatchCleanupCall(HMODULE host) {
    const DWORD rva = 0x59308;
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr ||
        static_cast<DWORD64>(rva) + 5 > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for cleanup probe\r\n");
        return FALSE;
    }
    const BYTE expected[5] = {0xE8, 0x13, 0x00, 0x00, 0x00};
    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(host) + rva;
    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage("code: cleanup probe no near stub allocation\r\n");
        return FALSE;
    }
    const ULONG_PTR target = reinterpret_cast<ULONG_PTR>(&Wrp81CleanupHook);
    const BYTE jump[14] = {
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        static_cast<BYTE>(target & 0xFF),
        static_cast<BYTE>((target >> 8) & 0xFF),
        static_cast<BYTE>((target >> 16) & 0xFF),
        static_cast<BYTE>((target >> 24) & 0xFF),
        static_cast<BYTE>((target >> 32) & 0xFF),
        static_cast<BYTE>((target >> 40) & 0xFF),
        static_cast<BYTE>((target >> 48) & 0xFF),
        static_cast<BYTE>((target >> 56) & 0xFF)};
    std::memcpy(stub, jump, sizeof(jump));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(jump));

    const long long delta = static_cast<long long>(reinterpret_cast<ULONG_PTR>(stub)) -
        static_cast<long long>(site + 5);
    if (delta < -2147483648LL || delta > 2147483647LL) {
        Wrp81LogMessage("code: cleanup probe stub out of range\r\n");
        return FALSE;
    }
    const INT32 rel = static_cast<INT32>(delta);
    const BYTE replacement[5] = {
        0xE8,
        static_cast<BYTE>(rel & 0xFF),
        static_cast<BYTE>((rel >> 8) & 0xFF),
        static_cast<BYTE>((rel >> 16) & 0xFF),
        static_cast<BYTE>((rel >> 24) & 0xFF)};
    const bool patched = WriteCheckedCodeBytes(
        reinterpret_cast<BYTE*>(site), expected, replacement, sizeof(replacement));
    char line[240] = {0};
    std::snprintf(line, sizeof(line),
        "code: explorer+0x%X cleanup probe %s stub=%p target=%p\r\n",
        static_cast<unsigned>(rva), patched ? "installed" : "signature MISMATCH",
        reinterpret_cast<void*>(stub), reinterpret_cast<void*>(target));
    Wrp81LogMessage(line);
    return patched ? TRUE : FALSE;
}

static ULONG_PTR Wrp81DispatchHook(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c,
    ULONG_PTR d) noexcept {
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR caller = reinterpret_cast<ULONG_PTR>(__builtin_return_address(0));
    char before[384] = {0};
    std::snprintf(before, sizeof(before),
        "wrp81: dispatch-enter caller_rva=0x%llX a=0x%llX b=0x%llX c=0x%llX d=0x%llX\r\n",
        static_cast<unsigned long long>(caller >= base ? caller - base : 0),
        static_cast<unsigned long long>(a), static_cast<unsigned long long>(b),
        static_cast<unsigned long long>(c), static_cast<unsigned long long>(d));
    Wrp81LogMessage(before);

    using DispatchFn = ULONG_PTR(WINAPI*)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
    const auto original = reinterpret_cast<DispatchFn>(base + 0x12F20);
    const ULONG_PTR result = original(a, b, c, d);

    char after[256] = {0};
    std::snprintf(after, sizeof(after),
        "wrp81: dispatch-exit result=0x%llX\r\n",
        static_cast<unsigned long long>(result));
    Wrp81LogMessage(after);
    return result;
}

// Both callback registrations pass explorer+0x12F20 as the dispatcher address.
// Redirecting those LEA operands to a near absolute-jump stub makes every
// dispatcher invocation log its four arguments before running unchanged.
static BOOL PatchDispatchCallbacks(HMODULE host) {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr ||
        static_cast<DWORD64>(0x5976B) + 7 > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for dispatch probe\r\n");
        return FALSE;
    }
    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(host) + 0x4BE11;
    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage("code: dispatch probe no near stub allocation\r\n");
        return FALSE;
    }
    const ULONG_PTR target = reinterpret_cast<ULONG_PTR>(&Wrp81DispatchHook);
    const BYTE jump[14] = {
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        static_cast<BYTE>(target & 0xFF),
        static_cast<BYTE>((target >> 8) & 0xFF),
        static_cast<BYTE>((target >> 16) & 0xFF),
        static_cast<BYTE>((target >> 24) & 0xFF),
        static_cast<BYTE>((target >> 32) & 0xFF),
        static_cast<BYTE>((target >> 40) & 0xFF),
        static_cast<BYTE>((target >> 48) & 0xFF),
        static_cast<BYTE>((target >> 56) & 0xFF)};
    std::memcpy(stub, jump, sizeof(jump));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(jump));

    struct Site {
        DWORD rva;
        BYTE expected[7];
    };
    static const Site sites[] = {
        {0x4BE11, {0x48, 0x8D, 0x15, 0x08, 0x71, 0xFC, 0xFF}},
        {0x5976B, {0x48, 0x8D, 0x15, 0xAE, 0x97, 0xFB, 0xFF}}};
    BOOL allPatched = TRUE;
    for (const Site& entry : sites) {
        const ULONG_PTR callSite = reinterpret_cast<ULONG_PTR>(host) + entry.rva;
        const long long delta = static_cast<long long>(reinterpret_cast<ULONG_PTR>(stub)) -
            static_cast<long long>(callSite + 7);
        if (delta < -2147483648LL || delta > 2147483647LL) {
            Wrp81LogMessage("code: dispatch probe stub out of range\r\n");
            return FALSE;
        }
        const INT32 rel = static_cast<INT32>(delta);
        const BYTE replacement[7] = {
            0x48, 0x8D, 0x15,
            static_cast<BYTE>(rel & 0xFF),
            static_cast<BYTE>((rel >> 8) & 0xFF),
            static_cast<BYTE>((rel >> 16) & 0xFF),
            static_cast<BYTE>((rel >> 24) & 0xFF)};
        const bool patched = WriteCheckedCodeBytes(
            reinterpret_cast<BYTE*>(callSite), entry.expected,
            replacement, sizeof(replacement));
        char line[240] = {0};
        std::snprintf(line, sizeof(line),
            "code: explorer+0x%X dispatch probe %s\r\n",
            static_cast<unsigned>(entry.rva),
            patched ? "installed" : "signature MISMATCH");
        Wrp81LogMessage(line);
        if (!patched) {
            allPatched = FALSE;
        }
    }
    return allPatched;
}

// Diagnostic-only: explorer+0x12F8A is the WM_DESTROY branch that calls the
// cleanup at explorer+0x59305. Redirect the conditional jump through a stub
// that logs the object and incoming arguments, then jumps to the original
// cleanup. All registers, XMM0-XMM5, flags, and stack alignment are restored
// before the original target executes.
static BOOL PatchDestroyMessageProbe(HMODULE host) {
    constexpr DWORD kBranchRva = 0x12F8A;
    constexpr DWORD kOriginalRva = 0x59305;
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr || kBranchRva + 6 > nt->OptionalHeader.SizeOfImage ||
        kOriginalRva > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for WM_DESTROY probe\r\n");
        return FALSE;
    }

    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(host) + kBranchRva;
    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage("code: WM_DESTROY probe no near stub allocation\r\n");
        return FALSE;
    }

    const ULONG_PTR hook = reinterpret_cast<ULONG_PTR>(&Wrp81DestroyMessageHook);
    const ULONG_PTR target = reinterpret_cast<ULONG_PTR>(host) + kOriginalRva;
    BYTE code[256] = {0};
    size_t used = 0;
    auto put = [&code, &used](BYTE byte) { code[used++] = byte; };
    auto putDword = [&put](DWORD value) {
        for (int i = 0; i < 4; ++i) {
            put(static_cast<BYTE>(value >> (8 * i)));
        }
    };
    auto putUlongPtr = [&put](ULONG_PTR value) {
        for (int i = 0; i < 8; ++i) {
            put(static_cast<BYTE>(value >> (8 * i)));
        }
    };

    // Save every volatile GPR, the flags, and volatile XMM0-XMM5. The C++
    // logging hook is free to clobber any of them.
    put(0x50); put(0x51); put(0x52);                 // push rax, rcx, rdx
    put(0x41); put(0x50);                            // push r8
    put(0x41); put(0x51);                            // push r9
    put(0x41); put(0x52);                            // push r10
    put(0x41); put(0x53);                            // push r11
    put(0x9C);                                       // pushfq
    put(0x48); put(0x81); put(0xEC);                 // sub rsp,0xE0
    putDword(0xE0);
    for (int i = 0; i < 6; ++i) {
        put(0xF3); put(0x0F); put(0x7F);             // movdqu [rsp+off],xmmN
        put(static_cast<BYTE>(0x84 | (i << 3)));     // mod=10 disp32
        put(0x24);
        putDword(0x30 + 16 * i);
    }

    put(0x4C); put(0x8B); put(0xD2);                 // mov r10,rdx
    put(0x48); put(0x8B); put(0xCE);                 // mov rcx,rsi
    put(0x8B); put(0xD7);                            // mov edx,edi
    put(0x4C); put(0x89); put(0x4C); put(0x24); put(0x20); // mov [rsp+20],r9
    put(0x4C); put(0x89); put(0x54); put(0x24); put(0x28); // mov [rsp+28],r10
    put(0x48); put(0xB8); putUlongPtr(hook);         // mov rax,hook
    put(0xFF); put(0xD0);                            // call rax

    for (int i = 0; i < 6; ++i) {
        put(0xF3); put(0x0F); put(0x6F);             // movdqu xmmN,[rsp+off]
        put(static_cast<BYTE>(0x84 | (i << 3)));     // mod=10 disp32
        put(0x24);
        putDword(0x30 + 16 * i);
    }
    put(0x48); put(0x81); put(0xC4);                 // add rsp,0xE0
    putDword(0xE0);
    put(0x9D);                                       // popfq
    put(0x41); put(0x5B);                            // pop r11
    put(0x41); put(0x5A);                            // pop r10
    put(0x41); put(0x59);                            // pop r9
    put(0x41); put(0x58);                            // pop r8
    put(0x5A); put(0x59); put(0x58);                 // pop rdx, rcx, rax
    put(0xFF); put(0x25); putDword(0);               // jmp [rip+0]
    putUlongPtr(target);

    // VirtualAlloc commits zero-filled pages. Normalize the scratch page to
    // NOPs first so WriteCheckedCodeBytes has a stable expected signature and
    // repeated installations remain idempotent.
    DWORD stubProtection = 0;
    if (!VirtualProtect(stub, 256, PAGE_READWRITE, &stubProtection)) {
        Wrp81LogMessage("code: WM_DESTROY probe stub protect FAILED\r\n");
        return FALSE;
    }
    std::memset(stub, 0x90, 256);
    DWORD ignoredProtection = 0;
    VirtualProtect(stub, 256, stubProtection, &ignoredProtection);

    BYTE expectedStub[256];
    std::memset(expectedStub, 0x90, sizeof(expectedStub));
    const bool stubPatched = WriteCheckedCodeBytes(
        stub, expectedStub, code, used);
    if (!stubPatched) {
        Wrp81LogMessage("code: WM_DESTROY probe stub signature MISMATCH\r\n");
        return FALSE;
    }
    FlushInstructionCache(GetCurrentProcess(), stub, used);

    const long long delta = static_cast<long long>(reinterpret_cast<ULONG_PTR>(stub)) -
        static_cast<long long>(site + 6);
    if (delta < -2147483648LL || delta > 2147483647LL) {
        Wrp81LogMessage("code: WM_DESTROY probe stub out of range\r\n");
        return FALSE;
    }
    const INT32 rel = static_cast<INT32>(delta);
    const BYTE expected[6] = {0x0F, 0x84, 0x75, 0x63, 0x04, 0x00};
    const BYTE replacement[6] = {
        0x0F, 0x84,
        static_cast<BYTE>(rel & 0xFF),
        static_cast<BYTE>((rel >> 8) & 0xFF),
        static_cast<BYTE>((rel >> 16) & 0xFF),
        static_cast<BYTE>((rel >> 24) & 0xFF)};
    const bool patched = WriteCheckedCodeBytes(
        reinterpret_cast<BYTE*>(site), expected, replacement,
        sizeof(replacement));
    char line[240] = {0};
    std::snprintf(line, sizeof(line),
        "code: explorer+0x%X WM_DESTROY branch probe %s, stub %s\r\n",
        static_cast<unsigned>(kBranchRva),
        patched ? "installed" : "signature MISMATCH",
        stubPatched ? "installed" : "signature MISMATCH");
    Wrp81LogMessage(line);
    return patched ? TRUE : FALSE;
}

// Diagnostic-only: log every message entering the shared vtable dispatcher at
// explorer+0x1460. The first five original bytes (push rbp/rbx/rsi/rdi) are
// replayed before returning to explorer+0x1465, so behaviour is unchanged.
static BOOL PatchVtableEntryProbe(HMODULE host) {
    constexpr DWORD kRva = 0x1460;
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr || kRva + 5 > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for vtable entry probe\r\n");
        return FALSE;
    }
    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(host) + kRva;
    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage("code: vtable entry probe no near stub allocation\r\n");
        return FALSE;
    }
    const ULONG_PTR hook = reinterpret_cast<ULONG_PTR>(&Wrp81VtableEntryHook);
    const ULONG_PTR resume = reinterpret_cast<ULONG_PTR>(host) + kRva + 5;

    BYTE code[256] = {0};
    size_t used = 0;
    auto put = [&code, &used](BYTE byte) { code[used++] = byte; };
    auto putDword = [&put](DWORD value) {
        for (int i = 0; i < 4; ++i) {
            put(static_cast<BYTE>(value >> (8 * i)));
        }
    };
    auto putUlongPtr = [&put](ULONG_PTR value) {
        for (int i = 0; i < 8; ++i) {
            put(static_cast<BYTE>(value >> (8 * i)));
        }
    };

    put(0x50); put(0x51); put(0x52);                 // push rax, rcx, rdx
    put(0x41); put(0x50);                            // push r8
    put(0x41); put(0x51);                            // push r9
    put(0x41); put(0x52);                            // push r10
    put(0x41); put(0x53);                            // push r11
    put(0x9C);                                       // pushfq
    put(0x48); put(0x81); put(0xEC);                 // sub rsp,0xE8
    putDword(0xE8);
    for (int i = 0; i < 6; ++i) {
        put(0xF3); put(0x0F); put(0x7F);             // movdqu [rsp+off],xmmN
        put(static_cast<BYTE>(0x84 | (i << 3)));
        put(0x24);
        putDword(0x30 + 16 * i);
    }
    put(0x48); put(0x8B); put(0x8C); put(0x24); putDword(0x118); // mov rcx,[rsp+0x118] object
    put(0x48); put(0x8B); put(0x94); put(0x24); putDword(0x110); // mov rdx,[rsp+0x110] hwnd
    put(0x4C); put(0x8B); put(0x84); put(0x24); putDword(0x108); // mov r8,[rsp+0x108] msg
    put(0x4C); put(0x8B); put(0x8C); put(0x24); putDword(0x100); // mov r9,[rsp+0x100] wp
    put(0x48); put(0x8B); put(0x84); put(0x24); putDword(0x150); // mov rax,[rsp+0x150] lp
    put(0x48); put(0x89); put(0x44); put(0x24); put(0x20);       // mov [rsp+20],rax
    put(0x48); put(0x8B); put(0x84); put(0x24); putDword(0x128); // mov rax,[rsp+0x128] caller
    put(0x48); put(0x89); put(0x44); put(0x24); put(0x28);       // mov [rsp+28],rax
    put(0x48); put(0xB8); putUlongPtr(hook);         // mov rax,hook
    put(0xFF); put(0xD0);                            // call rax
    for (int i = 0; i < 6; ++i) {
        put(0xF3); put(0x0F); put(0x6F);             // movdqu xmmN,[rsp+off]
        put(static_cast<BYTE>(0x84 | (i << 3)));
        put(0x24);
        putDword(0x30 + 16 * i);
    }
    put(0x48); put(0x81); put(0xC4);                 // add rsp,0xE8
    putDword(0xE8);
    put(0x9D);                                       // popfq
    put(0x41); put(0x5B);                            // pop r11
    put(0x41); put(0x5A);                            // pop r10
    put(0x41); put(0x59);                            // pop r9
    put(0x41); put(0x58);                            // pop r8
    put(0x5A); put(0x59); put(0x58);                 // pop rdx, rcx, rax
    put(0x55); put(0x53); put(0x56); put(0x57);       // replay push rbp,rbx,rsi,rdi
    put(0xFF); put(0x25); putDword(0);               // jmp [rip+0]
    putUlongPtr(resume);

    if (used > 256) {
        Wrp81LogMessage("code: vtable entry probe stub too large\r\n");
        return FALSE;
    }
    DWORD stubProtection = 0;
    if (!VirtualProtect(stub, 256, PAGE_READWRITE, &stubProtection)) {
        Wrp81LogMessage("code: vtable entry probe stub protect FAILED\r\n");
        return FALSE;
    }
    std::memset(stub, 0x90, 256);
    DWORD ignoredProtection = 0;
    VirtualProtect(stub, 256, stubProtection, &ignoredProtection);
    BYTE expectedStub[256];
    std::memset(expectedStub, 0x90, sizeof(expectedStub));
    const bool stubPatched = WriteCheckedCodeBytes(stub, expectedStub, code, used);
    if (!stubPatched) {
        Wrp81LogMessage("code: vtable entry probe stub signature MISMATCH\r\n");
        return FALSE;
    }
    FlushInstructionCache(GetCurrentProcess(), stub, used);

    const long long delta = static_cast<long long>(reinterpret_cast<ULONG_PTR>(stub)) -
        static_cast<long long>(site + 5);
    if (delta < -2147483648LL || delta > 2147483647LL) {
        Wrp81LogMessage("code: vtable entry probe stub out of range\r\n");
        return FALSE;
    }
    const INT32 rel = static_cast<INT32>(delta);
    const BYTE expected[5] = {0xFF, 0xF5, 0x53, 0x56, 0x57};
    const BYTE replacement[5] = {
        0xE9,
        static_cast<BYTE>(rel & 0xFF),
        static_cast<BYTE>((rel >> 8) & 0xFF),
        static_cast<BYTE>((rel >> 16) & 0xFF),
        static_cast<BYTE>((rel >> 24) & 0xFF)};
    const bool patched = WriteCheckedCodeBytes(
        reinterpret_cast<BYTE*>(site), expected, replacement, sizeof(replacement));
    char line[240] = {0};
    std::snprintf(line, sizeof(line),
        "code: explorer+0x%X vtable entry probe %s stub %s\r\n",
        static_cast<unsigned>(kRva), patched ? "installed" : "signature MISMATCH",
        stubPatched ? "installed" : "signature MISMATCH");
    Wrp81LogMessage(line);
    return patched ? TRUE : FALSE;
}

// Log-only probe: explorer's tray init calls D3D11CreateDevice(NULL,
// D3D_DRIVER_TYPE_WARP, ...). The hook records the HRESULT without changing
// the call, so a failing/non-failing D3D11 check can be distinguished.
using D3D11CreateDeviceFn = long(WINAPI*)(void*, unsigned int, void*,
    unsigned int, const void*, unsigned int, unsigned int,
    void**, void**, void**);
static D3D11CreateDeviceFn g_realD3D11CreateDevice = nullptr;

static long WINAPI Hooked_D3D11CreateDevice(void* adapter,
    unsigned int driverType, void* software, unsigned int flags,
    const void* featureLevels, unsigned int featureLevelCount,
    unsigned int sdkVersion, void** device, void** featureLevel,
    void** context) noexcept {
    const long hr = g_realD3D11CreateDevice != nullptr
        ? g_realD3D11CreateDevice(adapter, driverType, software, flags,
            featureLevels, featureLevelCount, sdkVersion, device,
            featureLevel, context)
        : static_cast<long>(0x80004005L);
    char line[320] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: d3d11-create adapter=%p driverType=%u flags=0x%X levels=%u sdk=%u "
        "hr=0x%08lX device=%p context=%p\r\n",
        adapter, driverType, flags, featureLevelCount, sdkVersion,
        static_cast<unsigned long>(hr),
        device != nullptr ? *device : nullptr,
        context != nullptr ? *context : nullptr);
    Wrp81LogMessage(line);
    return hr;
}

// Behavioral fix for the proven dcomp ordinal drift AND the interface gap
// documented in report section 10x. Win8.1 explorer imports dcomp.dll!ordinal#1017
// as DCompositionCreateDevice(IDXGIDevice*, IID_IDCompositionDevice, void**);
// Windows 10 maps 1017 to DCompositionAttachMouseDragToHwnd. Resolving the old
// name creates a factory in mode 0, whose device cannot answer QueryInterface
// for IDCompositionDevice2 {75F6468D-...} — the exact E_NOINTERFACE that blocks
// explorer's FUN_14003db44 at 0x14003dd59. DCompositionCreateDevice2 has the
// identical 3-argument signature, accepts IID_IDCompositionDevice, and creates
// a mode-1 factory whose device natively exposes BOTH IID_IDCompositionDevice
// and IDCompositionDevice2. Same arguments, same IAT slot, same call ABI.
using DCompositionCreateDeviceFn = long(WINAPI*)(void*, const void*, void**);
static DCompositionCreateDeviceFn g_realDCompositionCreateDevice2 = nullptr;

static DCompositionCreateDeviceFn ResolveDCompositionCreateDevice2() noexcept {
    DCompositionCreateDeviceFn target = g_realDCompositionCreateDevice2;
    if (target != nullptr) {
        return target;
    }
    HMODULE dcomp = GetModuleHandleW(L"dcomp.dll");
    if (dcomp == nullptr) {
        dcomp = LoadLibraryW(L"dcomp.dll");
    }
    if (dcomp != nullptr) {
        FARPROC proc = GetProcAddress(dcomp, "DCompositionCreateDevice2");
        if (proc != nullptr) {
            std::memcpy(&target, &proc, sizeof(target));
            g_realDCompositionCreateDevice2 = target;
        }
    }
    return target;
}

extern "C" long WINAPI Hooked_DCompositionOrdinal1017(void* device,
    const void* iid, void** out) noexcept {
    DCompositionCreateDeviceFn target = ResolveDCompositionCreateDevice2();
    const long hr = target != nullptr
        ? target(device, iid, out)
        : static_cast<long>(0x80004005L);
    const auto* b = static_cast<const unsigned char*>(iid);
    const unsigned long data1 = b != nullptr
        ? (static_cast<unsigned long>(b[0]) |
           (static_cast<unsigned long>(b[1]) << 8) |
           (static_cast<unsigned long>(b[2]) << 16) |
           (static_cast<unsigned long>(b[3]) << 24))
        : 0UL;
    const unsigned data2 = b != nullptr
        ? static_cast<unsigned>(b[4]) | (static_cast<unsigned>(b[5]) << 8) : 0U;
    const unsigned data3 = b != nullptr
        ? static_cast<unsigned>(b[6]) | (static_cast<unsigned>(b[7]) << 8) : 0U;
    char line[400] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: dcomp-ordinal-1017 -> DCompositionCreateDevice2@%p device=%p "
        "iid=%08lX-%04X-%04X-%02X%02X%02X%02X%02X%02X%02X%02X "
        "hr=0x%08lX out=%p\r\n",
        reinterpret_cast<void*>(target), device, data1, data2, data3,
        b != nullptr ? b[8] : 0, b != nullptr ? b[9] : 0,
        b != nullptr ? b[10] : 0, b != nullptr ? b[11] : 0,
        b != nullptr ? b[12] : 0, b != nullptr ? b[13] : 0,
        b != nullptr ? b[14] : 0, b != nullptr ? b[15] : 0,
        static_cast<unsigned long>(hr), out != nullptr ? *out : nullptr);
    Wrp81LogMessage(line);

    // Diagnostic probe: FUN_14003db44 calls QueryInterface on this device for
    // IID {75F6468D-1B8E-447C-9BC6-75FEA80B5B25} (the APVisual +0x18 input).
    // Probe it here without changing any behavior; release any returned ref.
    if (hr >= 0 && out != nullptr && *out != nullptr) {
        const IID iid75F6468D = {
            0x75F6468D, 0x1B8E, 0x447C,
            {0x9B, 0xC6, 0x75, 0xFE, 0xA8, 0x0B, 0x5B, 0x25}};
        IUnknown* deviceObject = static_cast<IUnknown*>(*out);
        void* probed = nullptr;
        const HRESULT probeHr = deviceObject->QueryInterface(iid75F6468D, &probed);
        char probeLine[192] = {0};
        std::snprintf(probeLine, sizeof(probeLine),
            "wrp81: dcomp-device-QI 75F6468D hr=0x%08lX ptr=%p\r\n",
            static_cast<unsigned long>(probeHr), probed);
        Wrp81LogMessage(probeLine);
        if (SUCCEEDED(probeHr) && probed != nullptr) {
            static_cast<IUnknown*>(probed)->Release();
        }
    }
    return hr;
}

extern "C" BOOL InstallWrp81Hooks() {
    static BOOL installed = FALSE;
    if (installed) {
        Wrp81LogMessage("iat: already installed\r\n");
        return TRUE;
    }

    HMODULE host = GetModuleHandleW(nullptr);
    {
        char line[160] = {0};
        std::snprintf(line, sizeof(line),
            "iat: host=%p base=0x%p\r\n", reinterpret_cast<void*>(host),
            reinterpret_cast<void*>(host));
        Wrp81LogMessage(line);
    }

    if (!Wrp81InstallThemeProbe(host)) {
        Wrp81LogMessage("iat: theme probe slots not found\r\n");
    }

    // twinui.pcshell.dll is loaded after the wrapped explorer starts. Register
    // loader notification for it and also handle the already-loaded case.
    // twinui.dll is already loaded in the observed wrapped process, so the same
    // narrow installer is invoked here as well as from the notification.
    Wrp81RegisterDllNotification();
    // The genuine 8.1 style fails the in-process signature check, so patch the
    // theme DLLs that are already mapped before explorer adopts a theme.
    Wrp81EnsureThemeSignatureBypass();
    HMODULE existingTwinui = GetModuleHandleW(L"twinui.pcshell.dll");
    if (existingTwinui != nullptr) {
        Wrp81InstallTwinuiCreateWindowInBandShim(existingTwinui);
        Wrp81InstallSiteProbe(existingTwinui);
        Wrp81InstallTwinui9C670SubcallProbe(existingTwinui);
        Wrp81InstallAppFrameBoundaryProbe(existingTwinui);
        Wrp81InstallFrameWrapperSetWindowBandHook(existingTwinui);
        Wrp81InstallTrackPopupMenuIatHook(existingTwinui);
    }
    HMODULE existingSystemTwinui = GetModuleHandleW(L"twinui.dll");
    if (existingSystemTwinui != nullptr) {
        Wrp81InstallTwinuiVtable38Probe(existingSystemTwinui);
        Wrp81InstallTrackPopupMenuIatHook(existingSystemTwinui);
    }
    HMODULE existingApplicationFrame = GetModuleHandleW(L"applicationframe.dll");
    if (existingApplicationFrame != nullptr) {
        Wrp81InstallApplicationFrameIatHook(existingApplicationFrame);
    }

    void* previous = nullptr;
    const BOOL coCreatePatched = PatchImport(host, nullptr, "CoCreateInstance",
        0, false, reinterpret_cast<void*>(&Hooked_CoCreateInstance), &previous);

    void* previousD3D11 = nullptr;
    const BOOL d3d11Patched = PatchImport(host, "d3d11.dll", "D3D11CreateDevice",
        0, false, reinterpret_cast<void*>(&Hooked_D3D11CreateDevice),
        &previousD3D11);
    if (d3d11Patched && previousD3D11 != nullptr) {
        std::memcpy(&g_realD3D11CreateDevice, &previousD3D11,
            sizeof(g_realD3D11CreateDevice));
        Wrp81LogMessage("iat: D3D11CreateDevice hooked\r\n");
    } else {
        Wrp81LogMessage("iat: D3D11CreateDevice slot not found\r\n");
    }

    void* previousDcomp = nullptr;
    const BOOL dcompPatched = PatchImport(host, "dcomp.dll", nullptr, 1017,
        true, reinterpret_cast<void*>(&Hooked_DCompositionOrdinal1017),
        &previousDcomp);
    if (dcompPatched && previousDcomp != nullptr) {
        // previousDcomp is the drifted ordinal-1017 target (AttachMouseDrag on
        // Windows 10). Keep it only as a diagnostic; forwarding now resolves
        // DCompositionCreateDevice2 by export name.
        DCompositionCreateDeviceFn resolved = ResolveDCompositionCreateDevice2();
        char line[240] = {0};
        std::snprintf(line, sizeof(line),
            "iat: dcomp.dll#1017 patched drifted=%p createDevice=%p\r\n",
            previousDcomp, reinterpret_cast<void*>(resolved));
        Wrp81LogMessage(line);
        Wrp81LogMessage("iat: dcomp.dll#1017 hooked\r\n");
    } else {
        Wrp81LogMessage("iat: dcomp.dll#1017 slot not found\r\n");
    }

    // WinRT activation logging. PatchImport with a null DLL name matches the
    // first import of this name regardless of which API-set module owns it.
    void* previousRo = nullptr;
    const BOOL roPatched = PatchImport(host, nullptr, "RoGetActivationFactory",
        0, false, reinterpret_cast<void*>(&Hooked_RoGetActivationFactory),
        &previousRo);
    if (roPatched) {
        Wrp81SetRealRoGetActivationFactory(previousRo);
    } else {
        Wrp81LogMessage("iat: RoGetActivationFactory slot not found\r\n");
    }

    // APVisual store-helper diagnostic: RoGetAgileReference is used by
    // explorer's FUN_14003e020 and gates the APVisual +0x18/+0x28 calls.
    void* previousAgile = nullptr;
    const BOOL agilePatched = PatchImport(host, nullptr, "RoGetAgileReference",
        0, false, reinterpret_cast<void*>(&Hooked_RoGetAgileReference),
        &previousAgile);
    if (agilePatched) {
        Wrp81SetRealRoGetAgileReference(previousAgile);
    } else {
        Wrp81LogMessage("iat: RoGetAgileReference slot not found\r\n");
    }

    // Shell COM activation logging. shell32 exports this function both by name
    // and by ordinal on different Windows builds, so try both forms.
    void* previousShell = nullptr;
    BOOL shellPatched = PatchImport(host, nullptr, "SHCoCreateInstance",
        0, false, reinterpret_cast<void*>(&Hooked_SHCoCreateInstance),
        &previousShell);
    if (!shellPatched) {
        shellPatched = PatchImport(host, "shell32.dll", nullptr, 102, true,
            reinterpret_cast<void*>(&Hooked_SHCoCreateInstance), &previousShell);
    }
    if (!shellPatched) {
        shellPatched = PatchImport(host, "shell32.dll", nullptr, 866, true,
            reinterpret_cast<void*>(&Hooked_SHCoCreateInstance), &previousShell);
    }
    if (shellPatched) {
        Wrp81SetRealSHCoCreateInstance(previousShell);
    } else {
        Wrp81LogMessage("iat: SHCoCreateInstance slot not found\r\n");
    }

    // Diagnostic log-and-forward hooks for the shell-creation guards. They
    // record exactly which conditions explorer evaluates on the primary path
    // without changing any argument or return value.
    void* realGetShellWindow = nullptr;
    void* realFindWindowW = nullptr;
    void* realFindWindowExW = nullptr;
    void* realShowWindow = nullptr;
    void* realCreateWindowExW = nullptr;
    void* realOpenEventW = nullptr;
    void* realRegisterWindowMessageW = nullptr;
    void* realRegisterClassExW = nullptr;
    void* realRegisterClassW = nullptr;
    void* realDefWindowProcW = nullptr;
    void* realSetWindowLongPtrW = nullptr;
    void* realCreateWindowInBand = nullptr;
    void* realDestroyWindow = nullptr;
    void* realPostMessageW = nullptr;
    void* realSendMessageW = nullptr;
    void* realSendMessageTimeoutW = nullptr;
    void* realCallWindowProcW = nullptr;
    void* realDispatchMessageW = nullptr;
    const BOOL guardGetShellWindow = PatchImport(host, nullptr, "GetShellWindow",
        0, false, reinterpret_cast<void*>(&Hooked_GetShellWindow), &realGetShellWindow);
    const BOOL guardFindWindowW = PatchImport(host, nullptr, "FindWindowW",
        0, false, reinterpret_cast<void*>(&Hooked_FindWindowW), &realFindWindowW);
    const BOOL guardFindWindowExW = PatchImport(host, nullptr, "FindWindowExW",
        0, false, reinterpret_cast<void*>(&Hooked_FindWindowExW), &realFindWindowExW);
    // Narrow lifecycle hooks replace the verbose CreateWindowExW/ShowWindow
    // guard hooks. The real pointers are still passed to
    // Wrp81SetRealShellGuardApis so other diagnostics keep using the true APIs.
    const BOOL guardShowWindow = PatchImport(host, nullptr, "ShowWindow",
        0, false, reinterpret_cast<void*>(&Wrp81LifecycleShowWindow),
        &realShowWindow);
    if (guardShowWindow) {
        std::memcpy(&g_lifecycleShow, &realShowWindow, sizeof(g_lifecycleShow));
    }
    const BOOL guardCreateWindowExW = PatchImport(host, nullptr, "CreateWindowExW",
        0, false, reinterpret_cast<void*>(&Wrp81LifecycleCreateWindowExW),
        &realCreateWindowExW);
    if (guardCreateWindowExW) {
        std::memcpy(&g_lifecycleCreate, &realCreateWindowExW,
            sizeof(g_lifecycleCreate));
    }
    const BOOL guardOpenEventW = PatchImport(host, nullptr, "OpenEventW",
        0, false, reinterpret_cast<void*>(&Hooked_OpenEventW), &realOpenEventW);
    const BOOL guardRegisterWindowMessageW = PatchImport(host, nullptr,
        "RegisterWindowMessageW", 0, false,
        reinterpret_cast<void*>(&Hooked_RegisterWindowMessageW), &realRegisterWindowMessageW);
    const BOOL guardRegisterClassExW = PatchImport(host, nullptr, "RegisterClassExW",
        0, false, reinterpret_cast<void*>(&Hooked_RegisterClassExW),
        &realRegisterClassExW);
    const BOOL guardRegisterClassW = PatchImport(host, nullptr, "RegisterClassW",
        0, false, reinterpret_cast<void*>(&Hooked_RegisterClassW),
        &realRegisterClassW);
    const BOOL guardDefWindowProcW = PatchImport(host, nullptr, "DefWindowProcW",
        0, false, reinterpret_cast<void*>(&Hooked_DefWindowProcW),
        &realDefWindowProcW);
    const BOOL guardSetWindowLongPtrW = PatchImport(host, nullptr, "SetWindowLongPtrW",
        0, false, reinterpret_cast<void*>(&Hooked_SetWindowLongPtrW),
        &realSetWindowLongPtrW);
    const BOOL guardCreateWindowInBand = PatchImport(host, nullptr, "CreateWindowInBand",
        0, false, reinterpret_cast<void*>(&Hooked_CreateWindowInBand),
        &realCreateWindowInBand);
    const BOOL guardDestroyWindow = PatchImport(host, nullptr, "DestroyWindow",
        0, false, reinterpret_cast<void*>(&Wrp81LifecycleDestroyWindow),
        &realDestroyWindow);
    if (guardDestroyWindow) {
        std::memcpy(&g_lifecycleDestroy, &realDestroyWindow,
            sizeof(g_lifecycleDestroy));
    }
    const BOOL guardPostMessageW = PatchImport(host, nullptr, "PostMessageW",
        0, false, reinterpret_cast<void*>(&Hooked_PostMessageW),
        &realPostMessageW);
    const BOOL guardSendMessageW = PatchImport(host, nullptr, "SendMessageW",
        0, false, reinterpret_cast<void*>(&Hooked_SendMessageW),
        &realSendMessageW);
    const BOOL guardSendMessageTimeoutW = PatchImport(host, nullptr,
        "SendMessageTimeoutW", 0, false,
        reinterpret_cast<void*>(&Hooked_SendMessageTimeoutW),
        &realSendMessageTimeoutW);
    const BOOL guardCallWindowProcW = PatchImport(host, nullptr,
        "CallWindowProcW", 0, false,
        reinterpret_cast<void*>(&Hooked_CallWindowProcW),
        &realCallWindowProcW);
    const BOOL guardDispatchMessageW = PatchImport(host, nullptr,
        "DispatchMessageW", 0, false,
        reinterpret_cast<void*>(&Hooked_DispatchMessageW),
        &realDispatchMessageW);
    Wrp81SetRealShellGuardApis(realGetShellWindow, realFindWindowW,
        realFindWindowExW, realShowWindow, realCreateWindowExW,
        realOpenEventW, realRegisterWindowMessageW, realRegisterClassExW,
        realRegisterClassW, realDefWindowProcW, realSetWindowLongPtrW,
        realCreateWindowInBand, realDestroyWindow, realPostMessageW,
        realSendMessageW, realSendMessageTimeoutW, realCallWindowProcW,
        realDispatchMessageW);
    Wrp81InstallTrackPopupMenuIatHook(host);

    // Diagnostic/fallback for NotifyIconOverflowWindow WM_CREATE (FUN_14004d210):
    // resource 0x358 ("Customize...") may be missing when explorer.exe.mui is absent.
    // Hooked_LoadStringW logs id==0x358 and supplies a safe fallback only on miss.
    void* realLoadStringW = nullptr;
    const BOOL loadStringPatched = PatchImport(host, nullptr, "LoadStringW",
        0, false, reinterpret_cast<void*>(&Hooked_LoadStringW), &realLoadStringW);
    if (loadStringPatched) {
        Wrp81SetRealLoadStringW(realLoadStringW);
        Wrp81LogMessage("iat: LoadStringW hooked\r\n");
    } else {
        Wrp81LogMessage("iat: LoadStringW slot not found\r\n");
    }

    // Activation-context gate probes for FUN_14005fb20. These are additive:
    // failure to find a slot only removes one diagnostic line, never changes
    // shell behavior.
    void* realActivateActCtx = nullptr;
    void* realDeactivateActCtx = nullptr;
    void* realCreateActCtxW = nullptr;
    const BOOL guardActivateActCtx = PatchImport(host, nullptr,
        "ActivateActCtx", 0, false,
        reinterpret_cast<void*>(&Wrp81DiagnosticActivateActCtx),
        &realActivateActCtx);
    const BOOL guardDeactivateActCtx = PatchImport(host, nullptr,
        "DeactivateActCtx", 0, false,
        reinterpret_cast<void*>(&Wrp81DiagnosticDeactivateActCtx),
        &realDeactivateActCtx);
    const BOOL guardCreateActCtxW = PatchImport(host, nullptr,
        "CreateActCtxW", 0, false,
        reinterpret_cast<void*>(&Wrp81DiagnosticCreateActCtxW),
        &realCreateActCtxW);
    if (guardActivateActCtx) {
        std::memcpy(&g_realActivateActCtx, &realActivateActCtx,
            sizeof(g_realActivateActCtx));
    }
    if (guardDeactivateActCtx) {
        std::memcpy(&g_realDeactivateActCtx, &realDeactivateActCtx,
            sizeof(g_realDeactivateActCtx));
    }
    if (guardCreateActCtxW) {
        std::memcpy(&g_realCreateActCtxW, &realCreateActCtxW,
            sizeof(g_realCreateActCtxW));
    }
    char actctxLine[192] = {0};
    std::snprintf(actctxLine, sizeof(actctxLine),
        "iat: diag actctx slots create=%d activate=%d deactivate=%d\r\n",
        static_cast<int>(guardCreateActCtxW),
        static_cast<int>(guardActivateActCtx),
        static_cast<int>(guardDeactivateActCtx));
    Wrp81LogMessage(actctxLine);

    if (!guardGetShellWindow || !guardFindWindowW || !guardFindWindowExW ||
        !guardShowWindow || !guardCreateWindowExW || !guardOpenEventW ||
        !guardRegisterWindowMessageW || !guardRegisterClassExW ||
        !guardRegisterClassW || !guardDefWindowProcW ||
        !guardSetWindowLongPtrW || !guardCreateWindowInBand ||
        !guardDestroyWindow || !guardPostMessageW || !guardSendMessageW ||
        !guardSendMessageTimeoutW || !guardCallWindowProcW ||
        !guardDispatchMessageW) {
        Wrp81LogMessage("iat: one or more shell guard slots not found\r\n");
    }

    // Proves ordinal slots are writable without changing what they call.
    if (!PatchImport(host, "SHCORE.dll", nullptr, 130, true, nullptr, nullptr)) {
        Wrp81LogMessage("iat: SHCORE.dll#130 slot not found\r\n");
    }

    void* previousSqm = nullptr;
    const BOOL sqmPatched = Wrp81PatchDelayImportSlot(host, "Bcp47Langs.dll",
        "SqmLanguageProfileData",
        reinterpret_cast<void*>(&Wrp81SqmLanguageProfileDataStub), &previousSqm);
    if (!sqmPatched) {
        Wrp81LogMessage("delay-iat: Bcp47Langs.dll!SqmLanguageProfileData slot not found\r\n");
    }

    const BOOL desktopCheckPatched = Wrp81PatchDesktopCreationCheck(host);
    if (!desktopCheckPatched) {
        Wrp81LogMessage("code: desktop creation guard patch skipped\r\n");
    }
    PatchCleanupCall(host);
    PatchDispatchCallbacks(host);
    PatchDestroyMessageProbe(host);
    PatchVtableEntryProbe(host);

    // Diagnostic-only: observe win32k destroy requests made through USER32.
    HMODULE user32Module = GetModuleHandleW(L"user32.dll");
    void* previousNtUserDestroy = nullptr;
    const BOOL ntDestroyPatched = PatchImport(user32Module, "win32u.dll",
        "NtUserDestroyWindow", 0, false,
        reinterpret_cast<void*>(&Hooked_NtUserDestroyWindow),
        &previousNtUserDestroy);
    if (ntDestroyPatched) {
        Wrp81SetRealNtUserDestroyWindow(previousNtUserDestroy);
    }
    char ntLine[256] = {0};
    std::snprintf(ntLine, sizeof(ntLine),
        "iat: USER32!NtUserDestroyWindow probe %s\r\n",
        ntDestroyPatched ? "installed" : "slot not found");
    Wrp81LogMessage(ntLine);

    // Diagnostic-only: identify the caller that sends WM_DESTROY/0x90 to the
    // Win8.1 tray through USER32's win32k message entry point.
    void* previousNtUserMessageCall = nullptr;
    const BOOL ntMessagePatched = PatchImport(user32Module, "win32u.dll",
        "NtUserMessageCall", 0, false,
        reinterpret_cast<void*>(&Hooked_NtUserMessageCall),
        &previousNtUserMessageCall);
    if (ntMessagePatched) {
        Wrp81SetRealNtUserMessageCall(previousNtUserMessageCall);
    }
    char ntMsgLine[256] = {0};
    std::snprintf(ntMsgLine, sizeof(ntMsgLine),
        "iat: USER32!NtUserMessageCall probe %s\r\n",
        ntMessagePatched ? "installed" : "slot not found");
    Wrp81LogMessage(ntMsgLine);

    // Diagnostic-only: correlate the tray window's owner thread with its start
    // routine and detect thread/message-loop shutdown during tray creation.
    void* previousCreateThread = nullptr;
    void* previousPostQuitMessage = nullptr;
    void* previousExitThread = nullptr;
    const BOOL threadPatched = PatchImport(host, nullptr, "CreateThread",
        0, false, reinterpret_cast<void*>(&Hooked_CreateThread),
        &previousCreateThread);
    const BOOL quitPatched = PatchImport(host, nullptr, "PostQuitMessage",
        0, false, reinterpret_cast<void*>(&Hooked_PostQuitMessage),
        &previousPostQuitMessage);
    const BOOL exitPatched = PatchImport(host, nullptr, "ExitThread",
        0, false, reinterpret_cast<void*>(&Hooked_ExitThread),
        &previousExitThread);
    Wrp81SetRealThreadApis(previousCreateThread, previousPostQuitMessage,
        previousExitThread);
    char threadLine[320] = {0};
    std::snprintf(threadLine, sizeof(threadLine),
        "iat: thread probes CreateThread=%d PostQuitMessage=%d ExitThread=%d\r\n",
        threadPatched ? 1 : 0, quitPatched ? 1 : 0, exitPatched ? 1 : 0);
    Wrp81LogMessage(threadLine);

    if (!coCreatePatched) {
        Wrp81LogMessage("iat: CoCreateInstance slot not found\r\n");
        return FALSE;
    }

    installed = TRUE;
    Wrp81LogMessage("iat: hooks installed\r\n");
    return TRUE;
}

// A real PE TLS callback. wrp81.def exports Wrp81TlsCallbacks so the PE patcher
// can point IMAGE_TLS_DIRECTORY64.AddressOfCallBacks at it: MinGW emits the TLS
// directory but does not register source-level pointer declarations itself.
static void NTAPI Wrp81TlsCallback(PVOID, DWORD reason, PVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        // SHUNIMPL.DLL's user DllMain calls FindAtomW(L"FailObsoleteShellAPIs")
        // and returns FALSE when that atom is absent. This host's Win10
        // SHUNIMPL is reached through the 8.1 explorer's import graph without
        // an appcompat shim having created the atom, causing STATUS_DLL_INIT_FAILED
        // before the entry point. This TLS callback runs before the loader
        // initialises SHUNIMPL, so create the atom here. AddAtomW returns the
        // existing atom (and bumps its refcount) when it is already present.
        const ATOM atom = AddAtomW(L"FailObsoleteShellAPIs");
        Wrp81LogMessage(atom != 0
            ? "tls: FailObsoleteShellAPIs atom present\r\n"
            : "tls: AddAtomW(FailObsoleteShellAPIs) FAILED\r\n");
        InstallWrp81Hooks();
    }
}

extern "C" {
__attribute__((section(".tls"), used))
PIMAGE_TLS_CALLBACK Wrp81TlsCallbacks[2] = {&Wrp81TlsCallback, nullptr};
}

extern "C" BOOL Wrp81SelfTest() {
    wchar_t formatted[40] = {0};
    Wrp81FormatGuid(kIidClassFactoryForTest, formatted);
    const bool ok = std::wcscmp(formatted,
        L"{00000001-0000-0000-C000-000000000046}") == 0;
    Wrp81LogMessage(ok
        ? "selftest ok: IID_IClassFactory format\r\n"
        : "selftest FAIL: IID_IClassFactory format\r\n");
    return ok ? TRUE : FALSE;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        Wrp81SetModuleHandle(module);
        DisableThreadLibraryCalls(module);
        g_vehHostModule = GetModuleHandleW(nullptr);
        if (g_vehHandle == nullptr) {
            g_vehHandle = AddVectoredExceptionHandler(1, &Wrp81VectoredExceptionHandler);
        }
        Wrp81LogMessage("wrp81: attached\r\n");
        {
            char vehLine[160] = {0};
            std::snprintf(vehLine, sizeof(vehLine), "wrp81: VEH installed handle=%p\r\n", g_vehHandle);
            Wrp81LogMessage(vehLine);
        }

        // Explorer7-style defensive init: ensure common controls classes used by the
        // Win8.1 tray (ToolbarWindow32/SysPager/tooltips/rebar/SysLink) are registered
        // before explorer creates them. Diagnostic-only in intent, but behaviorally
        // additive and idempotent per Win32 rules. ICC_LINK_CLASS is required by
        // NotifyIconOverflowWindow WM_CREATE (FUN_14004d210 -> SysLink).
        INITCOMMONCONTROLSEX icc = {};
        icc.dwSize = sizeof(icc);
        icc.dwICC = ICC_BAR_CLASSES | ICC_COOL_CLASSES | ICC_TAB_CLASSES |
            ICC_STANDARD_CLASSES | ICC_WIN95_CLASSES | ICC_LINK_CLASS;
        const BOOL iccOk = InitCommonControlsEx(&icc);
        char iccLine[160] = {0};
        std::snprintf(iccLine, sizeof(iccLine),
            "wrp81: InitCommonControlsEx icc=0x%08lX ok=%d err=%lu\r\n",
            static_cast<unsigned long>(icc.dwICC), static_cast<int>(iccOk),
            static_cast<unsigned long>(GetLastError()));
        Wrp81LogMessage(iccLine);
    }
    return TRUE;
}
