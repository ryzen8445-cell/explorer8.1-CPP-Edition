#include <windows.h>
#include <commctrl.h>
#include <tlhelp32.h>

#include "com_hooks.h"
#include "desktop_context_probe.h"
#include "desktop_probe.h"
#include "diagnostic_classes.h"

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string.h>

static BYTE* AllocateNearStub(ULONG_PTR site);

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
        {L"twinui.pcshell.dll", "twinui.pcshell.dll"},
        {L"twinui.dll", "twinui.dll"},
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

static bool Wrp81ProcNameIsOrdinal(LPCSTR name) {
    return reinterpret_cast<uintptr_t>(name) <= 0xFFFFu;
}
extern "C" int WINAPI Wrp81ShouldLogGetProcAddressName(const char* name);
extern "C" int WINAPI Wrp81FormatGetProcAddressLookupLine(
    const char* procName, unsigned long long moduleBase, unsigned long long ret, unsigned long err,
    char* out, unsigned int outCap);

extern "C" FARPROC WINAPI Wrp81CreateWindowInBandProcAddressShim(
    HMODULE module, LPCSTR name) noexcept {
    const bool ordinal = Wrp81ProcNameIsOrdinal(name);
    if (!ordinal && name != nullptr && std::strcmp(name, "CreateWindowInBand") == 0) {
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
    const bool shouldLog = (!ordinal && name != nullptr && Wrp81ShouldLogGetProcAddressName(name) != 0);
    if (!shouldLog) {
        return real(module, name);
    }
    SetLastError(0);
    const FARPROC ret = real(module, name);
    const DWORD err = GetLastError();
    char line[320] = {};
    unsigned long long retBits = 0;
    std::memcpy(&retBits, &ret, sizeof(ret) < sizeof(retBits) ? sizeof(ret) : sizeof(retBits));
    if (Wrp81FormatGetProcAddressLookupLine(name,
            (unsigned long long)(uintptr_t)module, retBits, (unsigned long)err,
            line, (unsigned)sizeof(line)) > 0) {
        std::strcat(line, "\r\n");
        Wrp81LogMessage(line);
    }
    SetLastError(err);
    return ret;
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

extern "C" int WINAPI Wrp81FormatModuleIatStatusLine(
    const char* moduleName, const char* apiName, int hooked, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0 || moduleName == nullptr || apiName == nullptr) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: module-probe module=%s api=%s status=%s",
        moduleName, apiName, hooked ? "hooked" : "slot-not-found");
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

extern "C" int WINAPI Wrp81FormatPreloadedModuleProbeLine(
    const char* moduleName, int found, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0 || moduleName == nullptr) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: preload-probe module=%s found=%d",
        moduleName, found ? 1 : 0);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

static bool Wrp81WideEqualsAsciiInsensitive(const wchar_t* wide, const char* ascii) {
    if (wide == nullptr || ascii == nullptr) return false;
    size_t i = 0;
    for (; ascii[i] != '\0'; ++i) {
        wchar_t w = wide[i];
        if (w == L'\0') return false;
        if (w >= L'A' && w <= L'Z') w = static_cast<wchar_t>(w + (L'a' - L'A'));
        char a = ascii[i];
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + ('a' - 'A'));
        if (static_cast<unsigned int>(w) != static_cast<unsigned char>(a)) return false;
    }
    return wide[i] == L'\0';
}

extern "C" int WINAPI Wrp81ShouldProbeShellHookModuleW(const wchar_t* baseName) {
    if (baseName == nullptr) return 0;
    static const char* const kNames[] = {
        "twinui.pcshell.dll",
        "twinui.dll",
        "windows.immersiveshell.serviceprovider.dll",
        "explorerframe.dll",
        "shell32.dll",
    };
    for (const char* k : kNames) {
        if (Wrp81WideEqualsAsciiInsensitive(baseName, k)) return 1;
    }
    return 0;
}

static void Wrp81WideToAsciiBestEffort(const Wrp81UnicodeString* name, char* out, size_t outCap) {
    if (out == nullptr || outCap == 0) return;
    out[0] = '\0';
    if (name == nullptr || name->Buffer == nullptr || name->Length == 0) return;
    const size_t chars = name->Length / sizeof(wchar_t);
    const size_t n = (chars < (outCap - 1)) ? chars : (outCap - 1);
    for (size_t i = 0; i < n; ++i) {
        const wchar_t w = name->Buffer[i];
        out[i] = (w >= 0x20 && w < 0x7f) ? static_cast<char>(w) : '?';
    }
    out[n] = '\0';
}

static void Wrp81ProbeModuleShellHookIat(HMODULE module, const char* moduleName, bool patchGetProcAddress);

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

extern "C" BOOL WINAPI Wrp81InstallTwinuiLoopProbe(HMODULE module) noexcept;
static void NTAPI Wrp81DllNotification(ULONG reason,
    Wrp81DllNotificationData* data, PVOID) noexcept {
    if (reason != 1 || data == nullptr) {
        return;
    }
    char baseName[260] = {};
    Wrp81WideToAsciiBestEffort(data->BaseDllName, baseName, sizeof(baseName));

    const bool twinui = Wrp81IsTwinuiBaseName(data->BaseDllName);
    const bool twinuiSystem = Wrp81IsTwinuiSystemBaseName(data->BaseDllName);
    const bool serviceProvider =
        Wrp81IsServiceProviderBaseName(data->BaseDllName);

    // Log all DLL loads (non-behavioral observability).
    {
        char line[384] = {};
        const int n = std::snprintf(line, sizeof(line),
            "wrp81: dll-load name=%s base=0x%p\r\n",
            baseName[0] ? baseName : "(null)", data->DllBase);
        if (n > 0) Wrp81LogMessage(line);
    }

    HMODULE module = static_cast<HMODULE>(data->DllBase);
    if (twinui) {
        Wrp81LogMessage("wrp81: loader notification twinui.pcshell.dll\r\n");
        Wrp81InstallTwinuiCreateWindowInBandShim(module);
        Wrp81InstallSiteProbe(module);
        Wrp81InstallOrdinal2564LogHook(module);
        Wrp81InstallOrdinal2567Hook(module);
        Wrp81InstallTwinui9C670SubcallProbe(module);
        Wrp81InstallTwinuiLoopProbe(module);
        // Probe shell-hook/taskman named IAT slots (GetProcAddress already patched by shim).
        Wrp81ProbeModuleShellHookIat(module, "twinui.pcshell.dll", false);
    } else if (twinuiSystem) {
        Wrp81LogMessage("wrp81: loader notification twinui.dll\r\n");
        Wrp81InstallTwinuiVtable38Probe(module);
        Wrp81InstallTwinui9C670BranchProbe(module);
        Wrp81ProbeModuleShellHookIat(module, "twinui.dll", true);
    } else if (serviceProvider) {
        Wrp81LogMessage(
            "wrp81: loader notification windows.immersiveshell.serviceprovider.dll\r\n");
        Wrp81InstallServiceProviderHooks(module);
        Wrp81InstallServiceProviderProbe(module);
        // Probe shell-hook/taskman named IAT slots (GetProcAddress already patched by installer).
        Wrp81ProbeModuleShellHookIat(module, "windows.immersiveshell.serviceprovider.dll", false);
    } else {
        // For other interesting shell/taskband modules, probe IAT slots (no behavior change).
        wchar_t wideBuf[260] = {};
        if (data->BaseDllName && data->BaseDllName->Buffer) {
            const size_t chars = data->BaseDllName->Length / sizeof(wchar_t);
            const size_t n = chars < 259 ? chars : 259;
            for (size_t i = 0; i < n; ++i) wideBuf[i] = data->BaseDllName->Buffer[i];
            wideBuf[n] = L'\0';
        }
        if (Wrp81ShouldProbeShellHookModuleW(wideBuf)) {
            Wrp81ProbeModuleShellHookIat(module, baseName[0] ? baseName : "(unknown)", true);
        }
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

// ---------------------------------------------------------------------------
// Read-only H1 probe: desktop context slot + shell32 ordinal-only imports.
//
// 8.1 explorer.exe keeps its desktop context in the global at explorer+0x171130
// (single writer: the setter thunk at explorer+0x407F0; 37 readers) and calls
// three shell32 exports by ordinal only: 200 (desktop getter at
// explorer+0x3BAA0), 254 (explorer+0xD9104) and 54 (explorer+0xD8BB7). Each of
// those three call sites sets only rcx, so a one-argument forwarder is ABI
// exact on x64: the argument and the return value pass through unchanged.
//
// The probe logs only:
//   * [explorer+0x171130] once per desktop sample,
//   * the context/argument seen at each ordinal, the resolved shell32 target,
//     and the returned value, bounded to 16 calls per ordinal.
// It never writes styles, items, control flow, or registry state. Every memory
// read is guarded by VirtualQuery (committed, readable, not PAGE_GUARD) and the
// first qword is dereferenced only when it cannot cross a page boundary.
using Wrp81OrdinalOneArgFn = unsigned long long (WINAPI *)(unsigned long long);

static Wrp81OrdinalOneArgFn g_realOrdinal200 = nullptr;
static Wrp81OrdinalOneArgFn g_realOrdinal254 = nullptr;
static Wrp81OrdinalOneArgFn g_realOrdinal54 = nullptr;
static volatile LONG g_ordinalProbeCalls[4] = {0, 0, 0, 0};

static unsigned int Wrp81OrdinalForKind(int kind) noexcept {
    if (kind == 1) return 200;
    if (kind == 2) return 254;
    return 54;
}

static void Wrp81DescribeAddress(unsigned long long address, char* module,
    size_t cap, unsigned long long* rva) noexcept {
    if (module != nullptr && cap > 0) {
        module[0] = '\0';
    }
    if (rva != nullptr) {
        *rva = 0;
    }
    if (module == nullptr || cap == 0) {
        return;
    }
    if (address == 0) {
        std::snprintf(module, cap, "null");
        return;
    }
    HMODULE owner = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCSTR>(static_cast<ULONG_PTR>(address)), &owner) &&
        owner != nullptr) {
        char path[MAX_PATH] = {0};
        if (GetModuleFileNameA(owner, path, static_cast<DWORD>(MAX_PATH)) != 0) {
            const char* slash = std::strrchr(path, '\\');
            std::snprintf(module, cap, "%s", slash != nullptr ? slash + 1 : path);
        } else {
            std::snprintf(module, cap, "?");
        }
        if (rva != nullptr) {
            *rva = address - static_cast<unsigned long long>(
                reinterpret_cast<ULONG_PTR>(owner));
        }
    } else {
        std::snprintf(module, cap, "unmapped");
    }
}

static int Wrp81ReadFirstQword(unsigned long long address,
    unsigned long long* value) noexcept {
    if (value == nullptr || address == 0) {
        return 0;
    }
    // Keep the read inside one page.
    if ((address & 0xFFFull) > 0xFF8ull) {
        return 0;
    }
    MEMORY_BASIC_INFORMATION info = {};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(static_cast<ULONG_PTR>(address)),
            &info, sizeof(info)) != sizeof(info)) {
        return 0;
    }
    if (info.State != MEM_COMMIT || (info.Protect & PAGE_GUARD) != 0) {
        return 0;
    }
    const DWORD protect = info.Protect & 0xFFu;
    if (protect == PAGE_NOACCESS || protect == PAGE_EXECUTE) {
        return 0;
    }
    *value = *reinterpret_cast<const unsigned long long*>(
        static_cast<ULONG_PTR>(address));
    return 1;
}

static void Wrp81ReadDesktopContext(wrp81::DesktopContextState* state) noexcept {
    if (state == nullptr) {
        return;
    }
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    state->hostBase = base;
    state->slotVa = base != 0 ? base + 0x171130u : 0;
    state->state = wrp81::kDesktopContextUnknown;
    state->value = 0;
    unsigned long long value = 0;
    if (base != 0 && Wrp81ReadFirstQword(state->slotVa, &value) != 0) {
        state->value = value;
        state->state = value == 0 ? wrp81::kDesktopContextNull
                                  : wrp81::kDesktopContextSet;
    }
}

static void Wrp81LogDesktopContext(const char* tag) noexcept {
    wrp81::DesktopContextState state = {};
    Wrp81ReadDesktopContext(&state);
    char line[320] = {0};
    if (wrp81::FormatDesktopContextLine(line, sizeof(line), tag, state) > 0) {
        Wrp81LogMessage(line);
    }
}

static unsigned long long Wrp81RunOrdinalProbe(int kind,
    Wrp81OrdinalOneArgFn* realSlot, unsigned long long arg0,
    void* caller) noexcept {
    const LONG index = InterlockedIncrement(&g_ordinalProbeCalls[kind]);
    const bool logIt = index <= 16;
    const ULONG_PTR imageBase =
        reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR callerAddress = reinterpret_cast<ULONG_PTR>(caller);
    const unsigned long long callerRva =
        (callerAddress >= imageBase && imageBase != 0)
        ? static_cast<unsigned long long>(callerAddress - imageBase) : 0;

    wrp81::OrdinalCallState state = {};
    if (logIt) {
        state.phase = wrp81::kOrdinalPhaseEnter;
        state.ordinal = Wrp81OrdinalForKind(kind);
        state.callIndex = index;
        state.callerRva = callerRva;
        state.arg0 = arg0;
        state.arg0Read = Wrp81ReadFirstQword(arg0, &state.arg0First);
        Wrp81DescribeAddress(arg0, state.arg0Module, sizeof(state.arg0Module),
            &state.arg0Rva);
        char line[384] = {0};
        if (wrp81::FormatOrdinalCallLine(line, sizeof(line), state) > 0) {
            Wrp81LogMessage(line);
            Wrp81FlushLog();
        }
    }

    Wrp81OrdinalOneArgFn real = realSlot != nullptr ? *realSlot : nullptr;
    const unsigned long long result = real != nullptr ? real(arg0) : 0;

    if (logIt) {
        wrp81::OrdinalCallState exitState = {};
        exitState.phase = wrp81::kOrdinalPhaseExit;
        exitState.ordinal = state.ordinal;
        exitState.callIndex = index;
        exitState.callerRva = callerRva;
        exitState.arg0 = arg0;
        exitState.arg0Read = state.arg0Read;
        exitState.arg0First = state.arg0First;
        std::snprintf(exitState.arg0Module, sizeof(exitState.arg0Module), "%s",
            state.arg0Module);
        exitState.arg0Rva = state.arg0Rva;
        exitState.result = result;
        exitState.resultRead = Wrp81ReadFirstQword(result, &exitState.resultFirst);
        Wrp81DescribeAddress(result, exitState.resultModule,
            sizeof(exitState.resultModule), &exitState.resultRva);
        wrp81::DesktopContextState context = {};
        Wrp81ReadDesktopContext(&context);
        exitState.contextState = context.state;
        char exitLine[384] = {0};
        if (wrp81::FormatOrdinalCallLine(exitLine, sizeof(exitLine), exitState) > 0) {
            Wrp81LogMessage(exitLine);
            Wrp81FlushLog();
        }
    }
    return result;
}

extern "C" unsigned long long WINAPI Wrp81Ordinal200Probe(
    unsigned long long a1) noexcept {
    return Wrp81RunOrdinalProbe(1, &g_realOrdinal200, a1,
        __builtin_return_address(0));
}

extern "C" unsigned long long WINAPI Wrp81Ordinal254Probe(
    unsigned long long a1) noexcept {
    return Wrp81RunOrdinalProbe(2, &g_realOrdinal254, a1,
        __builtin_return_address(0));
}

extern "C" unsigned long long WINAPI Wrp81Ordinal54Probe(
    unsigned long long a1) noexcept {
    return Wrp81RunOrdinalProbe(3, &g_realOrdinal54, a1,
        __builtin_return_address(0));
}

static ULONG_PTR* Wrp81FindImportSlot(HMODULE module, const char* dllName,
    WORD ordinal) noexcept {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(module);
    if (nt == nullptr) {
        return nullptr;
    }
    IMAGE_DATA_DIRECTORY* directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory->VirtualAddress == 0 || directory->Size == 0) {
        return nullptr;
    }
    auto* base = reinterpret_cast<BYTE*>(module);
    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(
        base + directory->VirtualAddress);
    for (; descriptor->Name != 0; ++descriptor) {
        const char* importedDll =
            reinterpret_cast<const char*>(base + descriptor->Name);
        if (dllName != nullptr && _stricmp(importedDll, dllName) != 0) {
            continue;
        }
        const DWORD lookupRva = descriptor->OriginalFirstThunk != 0
            ? descriptor->OriginalFirstThunk : descriptor->FirstThunk;
        auto* lookup = reinterpret_cast<IMAGE_THUNK_DATA*>(base + lookupRva);
        auto* iat = reinterpret_cast<IMAGE_THUNK_DATA*>(base + descriptor->FirstThunk);
        for (; lookup->u1.AddressOfData != 0; ++lookup, ++iat) {
            if ((lookup->u1.Ordinal & IMAGE_ORDINAL_FLAG) == 0) {
                continue;
            }
            if (static_cast<WORD>(lookup->u1.Ordinal) != ordinal) {
                continue;
            }
            return &iat->u1.Function;
        }
    }
    return nullptr;
}

static BOOL Wrp81InstallOrdinalProbe(HMODULE host, WORD ordinal, int kind,
    void* hook) noexcept {
    Wrp81OrdinalOneArgFn* target = kind == 1 ? &g_realOrdinal200
        : kind == 2 ? &g_realOrdinal254 : &g_realOrdinal54;
    ULONG_PTR* slot = Wrp81FindImportSlot(host, "shell32.dll", ordinal);
    const unsigned long long resolved = slot != nullptr
        ? static_cast<unsigned long long>(*slot) : 0;
    // Publish the real target before the slot can reach the forwarder, so the
    // hook can never observe a null forward target.
    if (resolved != 0 && target != nullptr) {
        *target = reinterpret_cast<Wrp81OrdinalOneArgFn>(resolved);
    }

    void* previous = nullptr;
    const BOOL patched = PatchImport(host, "shell32.dll", nullptr, ordinal, true,
        hook, &previous);
    if (patched && previous != nullptr && target != nullptr &&
        reinterpret_cast<unsigned long long>(previous) != resolved) {
        *target = reinterpret_cast<Wrp81OrdinalOneArgFn>(previous);
        char drift[224] = {0};
        std::snprintf(drift, sizeof(drift),
            "wrp81: ordinal-probe shell32.dll#%u slot drifted pre=%p bound=%p\r\n",
            static_cast<unsigned>(ordinal),
            reinterpret_cast<void*>(resolved), previous);
        Wrp81LogMessage(drift);
    }

    wrp81::OrdinalInstallState state = {};
    state.ordinal = ordinal;
    state.iatSlotVa = static_cast<unsigned long long>(
        reinterpret_cast<ULONG_PTR>(slot));
    state.realTarget = resolved;
    Wrp81DescribeAddress(resolved, state.realModule, sizeof(state.realModule),
        &state.realRva);
    state.ok = patched ? 1 : 0;
    char line[384] = {0};
    if (wrp81::FormatOrdinalInstallLine(line, sizeof(line), state) > 0) {
        Wrp81LogMessage(line);
        Wrp81FlushLog();
    }
    return patched;
}

static void Wrp81InstallOrdinalProbes(HMODULE host) noexcept {
    static LONG once = 0;
    if (InterlockedCompareExchange(&once, 1, 0) != 0) {
        return;
    }
    Wrp81InstallOrdinalProbe(host, 200, 1,
        reinterpret_cast<void*>(&Wrp81Ordinal200Probe));
    Wrp81InstallOrdinalProbe(host, 254, 2,
        reinterpret_cast<void*>(&Wrp81Ordinal254Probe));
    Wrp81InstallOrdinalProbe(host, 54, 3,
        reinterpret_cast<void*>(&Wrp81Ordinal54Probe));
    Wrp81LogDesktopContext("install");
}

// Diagnostic-only taskband entry probes. The Win8.1 taskband refuses to add any
// toolbar button until its "tasks enabled" byte (object+0x171) is set by the
// ready routine at explorer+0x3547C, which is only reached from the state
// dispatcher at explorer+0x32060 with state 5. These probes witness those
// entries (and the add-task entry at explorer+0xB094) without changing any
// register, flag, return value, or call path: the overwritten five bytes are
// ---------------------------------------------------------------------------
// Read-only desktop diagnostic.
//
// Logs whether Progman / SHELLDLL_DefView / SysListView32 exist, which process
// owns them, their WS_VISIBLE bit, and the list-view item count. It only reads:
// no ShowWindow, no style writes, no item insertion, no code patch. The desktop
// view is hosted under Progman or (after the 8.1 desktop moves it) under a
// top-level WorkerW, so both hosts are checked. LVM_GETITEMCOUNT carries no
// pointer argument, making a cross-thread SendMessageTimeout safe;
// SMTO_ABORTIFHUNG plus a 100 ms budget keeps a hung list owner from stalling
// the sampler.
struct Wrp81DesktopDefViewSearch {
    HWND defview;
    HWND host;
};

static BOOL CALLBACK Wrp81FindDesktopDefViewUnderWorkerW(HWND window, LPARAM param) {
    wchar_t className[64] = {0};
    if (GetClassNameW(window, className, ARRAYSIZE(className)) == 0) {
        return TRUE;
    }
    if (std::wcscmp(className, L"WorkerW") != 0) {
        return TRUE;
    }
    const HWND defview = FindWindowExW(window, nullptr, L"SHELLDLL_DefView", nullptr);
    if (defview == nullptr) {
        return TRUE;
    }
    auto* search = reinterpret_cast<Wrp81DesktopDefViewSearch*>(param);
    search->defview = defview;
    search->host = window;
    return FALSE;
}

static void Wrp81LogDesktopState(const char* tag) noexcept {
    wrp81::DesktopProbeState state = {};
    state.itemCount = wrp81::kDesktopItemCountAbsent;

    const HWND progman = FindWindowW(L"Progman", nullptr);
    if (progman != nullptr) {
        state.progman = reinterpret_cast<unsigned long long>(progman);
        DWORD pid = 0;
        GetWindowThreadProcessId(progman, &pid);
        state.progmanPid = pid;
        state.progmanOurs = pid == GetCurrentProcessId() ? 1 : 0;
    }

    HWND defview = nullptr;
    HWND host = nullptr;
    int defviewHost = wrp81::kDesktopHostNone;
    if (progman != nullptr) {
        defview = FindWindowExW(progman, nullptr, L"SHELLDLL_DefView", nullptr);
        if (defview != nullptr) {
            host = progman;
            defviewHost = wrp81::kDesktopHostProgman;
        }
    }
    if (defview == nullptr) {
        Wrp81DesktopDefViewSearch search = {nullptr, nullptr};
        EnumWindows(&Wrp81FindDesktopDefViewUnderWorkerW,
            reinterpret_cast<LPARAM>(&search));
        if (search.defview != nullptr) {
            defview = search.defview;
            host = search.host;
            defviewHost = wrp81::kDesktopHostWorkerW;
        }
    }
    if (defview != nullptr) {
        state.defview = reinterpret_cast<unsigned long long>(defview);
        state.hostWindow = reinterpret_cast<unsigned long long>(host);
        state.defviewHost = defviewHost;
        DWORD pid = 0;
        GetWindowThreadProcessId(defview, &pid);
        state.defviewPid = pid;
        state.defviewVisible =
            (GetWindowLongPtrW(defview, GWL_STYLE) & WS_VISIBLE) != 0 ? 1 : 0;

        const HWND listview =
            FindWindowExW(defview, nullptr, L"SysListView32", nullptr);
        if (listview != nullptr) {
            state.listview = reinterpret_cast<unsigned long long>(listview);
            GetWindowThreadProcessId(listview, &pid);
            state.listviewPid = pid;
            state.listviewVisible =
                (GetWindowLongPtrW(listview, GWL_STYLE) & WS_VISIBLE) != 0 ? 1 : 0;
            DWORD_PTR count = 0;
            const LRESULT answered = SendMessageTimeoutW(listview,
                LVM_GETITEMCOUNT, 0, 0, SMTO_ABORTIFHUNG | SMTO_BLOCK, 100, &count);
            state.itemCount = answered != 0
                ? static_cast<int>(count)
                : static_cast<int>(wrp81::kDesktopItemCountTimedOut);
        }
    }

    char line[512] = {0};
    if (wrp81::FormatDesktopProbeLine(line, sizeof(line), tag, state) > 0) {
        Wrp81LogMessage(line);
    }
    Wrp81LogDesktopContext(tag);
}

// One sample per second for 90 s, started from the first tray dispatcher entry
// (kind=1) so the loader lock is long gone. Bounded: 91 lines at most.
static DWORD WINAPI Wrp81DesktopSampleThread(void*) {
    for (int i = 0; i < 90; ++i) {
        Sleep(i == 0 ? 200 : 1000);
        Wrp81LogDesktopState("periodic");
    }
    Wrp81LogDesktopState("final");
    return 0;
}

static void Wrp81StartDesktopSampler() noexcept {
    static volatile LONG started = 0;
    if (InterlockedCompareExchange(&started, 1, 0) != 0) {
        return;
    }
    Wrp81LogDesktopState("tray-init");
    HANDLE thread = CreateThread(nullptr, 0, &Wrp81DesktopSampleThread,
        nullptr, 0, nullptr);
    if (thread != nullptr) {
        CloseHandle(thread);
    } else {
        Wrp81LogMessage("desktop: sampler thread not created\r\n");
    }
}

// replayed verbatim before jumping back to the next instruction.
static volatile LONG g_taskbandEntryCount[4] = {0, 0, 0, 0};

extern "C" void WINAPI Wrp81TaskbandEntryHook(int kind, void* a1, void* a2,
    void* a3, void* a4, unsigned long long caller) noexcept {
    if (kind < 1 || kind > 3) return;
    const LONG n = InterlockedIncrement(&g_taskbandEntryCount[kind]);
    if (n > 400) return;
    const ULONG_PTR base = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    // Validate caller is within explorer.exe image (SizeOfImage ~0x261000).
    // The dispatcher at 0x32060 is entered via callback, not CALL, so the
    // stack slot at [rsp+0x128] contains garbage. Clamp to 0 if out of range.
    unsigned long long rva = 0;
    if (base != 0 && caller >= base && caller < base + 0x300000ULL) {
        rva = caller - base;
    }
    unsigned long flag171 = 0;
    if (a1 != nullptr) {
        flag171 = *reinterpret_cast<unsigned char*>(
            reinterpret_cast<unsigned char*>(a1) + 0x171);
    }
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: tbentry kind=%d #%ld this=%p a2=%p a3=0x%llX a4=%p "
        "enable171=%lu caller_rva=0x%llX\r\n",
        kind, static_cast<long>(n), a1, a2,
        static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(a3)),
        a4, flag171, static_cast<unsigned long long>(rva));
    Wrp81LogMessage(line);
    if (kind == 1) {
        Wrp81StartDesktopSampler();
    } else if (kind == 3) {
        Wrp81LogDesktopState("tray-task");
    }
}

static BOOL PatchTaskbandEntryProbe(HMODULE host, DWORD rva, int kind,
    const BYTE expected[5]) {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr || static_cast<DWORD64>(rva) + 5 > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for taskband entry probe\r\n");
        return FALSE;
    }
    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(host) + rva;
    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage("code: taskband entry probe no near stub allocation\r\n");
        return FALSE;
    }
    const ULONG_PTR hook = reinterpret_cast<ULONG_PTR>(&Wrp81TaskbandEntryHook);
    const ULONG_PTR resume = site + 5;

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
    put(0xB9); putDword(static_cast<DWORD>(kind));   // mov ecx,kind
    put(0x48); put(0x8B); put(0x94); put(0x24); putDword(0x118); // mov rdx,[rsp+0x118] this
    put(0x4C); put(0x8B); put(0x84); put(0x24); putDword(0x110); // mov r8,[rsp+0x110] a2
    put(0x4C); put(0x8B); put(0x8C); put(0x24); putDword(0x108); // mov r9,[rsp+0x108] a3
    put(0x48); put(0x8B); put(0x84); put(0x24); putDword(0x100); // mov rax,[rsp+0x100] a4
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
    for (int i = 0; i < 5; ++i) {                    // replay overwritten bytes
        put(expected[i]);
    }
    put(0xFF); put(0x25); putDword(0);               // jmp [rip+0]
    putUlongPtr(resume);

    if (used > 256) {
        Wrp81LogMessage("code: taskband entry probe stub too large\r\n");
        return FALSE;
    }
    DWORD stubProtection = 0;
    if (!VirtualProtect(stub, 256, PAGE_READWRITE, &stubProtection)) {
        Wrp81LogMessage("code: taskband entry probe stub protect FAILED\r\n");
        return FALSE;
    }
    std::memset(stub, 0x90, 256);
    DWORD ignoredProtection = 0;
    VirtualProtect(stub, 256, stubProtection, &ignoredProtection);
    BYTE expectedStub[256];
    std::memset(expectedStub, 0x90, sizeof(expectedStub));
    const bool stubPatched = WriteCheckedCodeBytes(stub, expectedStub, code, used);
    if (!stubPatched) {
        Wrp81LogMessage("code: taskband entry probe stub signature MISMATCH\r\n");
        return FALSE;
    }
    FlushInstructionCache(GetCurrentProcess(), stub, used);

    const long long delta = static_cast<long long>(reinterpret_cast<ULONG_PTR>(stub)) -
        static_cast<long long>(site + 5);
    if (delta < -2147483648LL || delta > 2147483647LL) {
        Wrp81LogMessage("code: taskband entry probe stub out of range\r\n");
        return FALSE;
    }
    const INT32 rel = static_cast<INT32>(delta);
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
        "code: explorer+0x%X taskband entry probe kind=%d %s stub %s\r\n",
        static_cast<unsigned>(rva), kind,
        patched ? "installed" : "signature MISMATCH",
        stubPatched ? "installed" : "signature MISMATCH");
    Wrp81LogMessage(line);
    return patched ? TRUE : FALSE;
}

static BOOL PatchTaskbandProbes(HMODULE host) {
    const BYTE dispatcher[5] = {0x48, 0x89, 0x5C, 0x24, 0x08};   // 0x32060
    const BYTE ready[5] = {0x48, 0x89, 0x5C, 0x24, 0x10};        // 0x3547C
    const BYTE addTask[5] = {0x48, 0x89, 0x5C, 0x24, 0x10};      // 0xB094
    BOOL ok = FALSE;
    if (PatchTaskbandEntryProbe(host, 0x32060, 1, dispatcher)) ok = TRUE;
    if (PatchTaskbandEntryProbe(host, 0x3547C, 2, ready)) ok = TRUE;
    if (PatchTaskbandEntryProbe(host, 0xB094, 3, addTask)) ok = TRUE;
    return ok;
}

// ---- taskband add-path call-site probes (log-and-forward, no behaviour change)
//
// 0xB094 is not a toolbar insert. It allocates a 0x68-byte task object
// (0xC12C stores the HWND at object+0x48), sets its site to taskband+0x1E0,
// and then calls vtable slot 3 (vtable+0x18) of the interface stored at
// taskband+0xE8 with (taskObject, &GUID{2D7AA53C-61FA-4A86-8D0C-9E4C226533E5},
// 0, 0x10000000). 0x91F0 creates that interface on demand with
// CoCreateInstance(CLSID {603D3800-BD81-11D0-A3A5-00C04FD706EC}
// = "Background Task Scheduler", windows.storage.dll). The callers at 0xB2B3
// and 0x361A1 test the returned HRESULT and skip 0xCBF0 when it is negative.
//
// The probes only rewrite the rel32 of five direct calls; the original
// function is still executed once with the original arguments and its result
// is returned unchanged.
static volatile LONG g_bandProbeCount[3] = {0, 0, 0};

static void Wrp81FormatFnOrigin(ULONG_PTR fn, char* out, size_t outSize) noexcept {
    if (out == nullptr || outSize == 0) return;
    out[0] = '\0';
    HMODULE module = nullptr;
    if (fn == 0) return;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCSTR>(fn), &module) ||
        module == nullptr) {
        return;
    }
    char path[MAX_PATH] = {0};
    const DWORD length = GetModuleFileNameA(module, path, ARRAYSIZE(path));
    const char* leaf = path;
    for (DWORD i = 0; i < length; ++i) {
        if (path[i] == '\\' || path[i] == '/') leaf = path + i + 1;
    }
    std::snprintf(out, outSize, "%s+0x%llX", length > 0 ? leaf : "?",
        static_cast<unsigned long long>(fn - reinterpret_cast<ULONG_PTR>(module)));
}

// stage=sched: wraps explorer+0x91F0 (get-or-create scheduler at this+0xE8).
static LONG WINAPI Wrp81BandSchedulerProbe(void* self) noexcept {
    using Fn = LONG(WINAPI*)(void*);
    const auto host = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const LONG hr = reinterpret_cast<Fn>(host + 0x91F0)(self);
    if (InterlockedIncrement(&g_bandProbeCount[0]) > 24) return hr;
    ULONG_PTR iface = 0;
    ULONG_PTR vtable = 0;
    ULONG_PTR slot3 = 0;
    if (self != nullptr) {
        std::memcpy(&iface, static_cast<BYTE*>(self) + 0xE8, sizeof(iface));
    }
    if (iface != 0) {
        std::memcpy(&vtable, reinterpret_cast<const void*>(iface), sizeof(vtable));
        if (vtable != 0) {
            std::memcpy(&slot3, reinterpret_cast<const void*>(vtable + 0x18),
                sizeof(slot3));
        }
    }
    char origin[96] = {0};
    Wrp81FormatFnOrigin(slot3, origin, sizeof(origin));
    char line[320] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: bandprobe stage=sched self=%p hr=0x%08lX iface=%p vtbl=%p "
        "slot3=%s\r\n",
        self, static_cast<unsigned long>(static_cast<unsigned int>(hr)),
        reinterpret_cast<void*>(iface), reinterpret_cast<void*>(vtable),
        origin[0] != '\0' ? origin : "?");
    Wrp81LogMessage(line);
    return hr;
}

// stage=regtask: wraps calls to explorer+0xB094 and logs the HRESULT the
// callers examine before running 0xCBF0.
static LONG WINAPI Wrp81BandAddTaskProbe(void* self, void* hwnd, void* a3,
    void* a4, void* a5) noexcept {
    using Fn = LONG(WINAPI*)(void*, void*, void*, void*, void*);
    const auto host = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const LONG hr = reinterpret_cast<Fn>(host + 0xB094)(self, hwnd, a3, a4, a5);
    if (InterlockedIncrement(&g_bandProbeCount[1]) > 24) return hr;
    char line[256] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: bandprobe stage=regtask self=%p hwnd=%p hr=0x%08lX\r\n",
        self, hwnd, static_cast<unsigned long>(static_cast<unsigned int>(hr)));
    Wrp81LogMessage(line);
    return hr;
}

// stage=resolve: wraps calls to explorer+0xCBF0 (SHGetPropertyStoreForWindow /
// AppUserModelID stage) to prove whether the task-list add is reached at all.
static ULONG_PTR WINAPI Wrp81BandResolveProbe(void* self, void* hwnd) noexcept {
    using Fn = ULONG_PTR(WINAPI*)(void*, void*);
    const auto host = reinterpret_cast<ULONG_PTR>(GetModuleHandleW(nullptr));
    const ULONG_PTR result = reinterpret_cast<Fn>(host + 0xCBF0)(self, hwnd);
    if (InterlockedIncrement(&g_bandProbeCount[2]) > 24) return result;
    char line[256] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: bandprobe stage=resolve self=%p hwnd=%p result=0x%llX\r\n",
        self, hwnd, static_cast<unsigned long long>(result));
    Wrp81LogMessage(line);
    return result;
}

static BOOL PatchTaskbandCallProbe(HMODULE host, DWORD rva, DWORD targetRva,
    const void* hook, const char* name) {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr ||
        static_cast<DWORD64>(rva) + 5 > nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for band call probe\r\n");
        return FALSE;
    }
    const ULONG_PTR site = reinterpret_cast<ULONG_PTR>(host) + rva;
    const ULONG_PTR target = reinterpret_cast<ULONG_PTR>(host) + targetRva;
    const long long want = static_cast<long long>(target) -
        static_cast<long long>(site + 5);
    if (want < -2147483648LL || want > 2147483647LL) {
        Wrp81LogMessage("code: band call probe target out of rel32 range\r\n");
        return FALSE;
    }
    const INT32 wantRel = static_cast<INT32>(want);
    const BYTE expected[5] = {0xE8,
        static_cast<BYTE>(wantRel & 0xFF),
        static_cast<BYTE>((wantRel >> 8) & 0xFF),
        static_cast<BYTE>((wantRel >> 16) & 0xFF),
        static_cast<BYTE>((wantRel >> 24) & 0xFF)};

    BYTE* stub = AllocateNearStub(site);
    if (stub == nullptr) {
        Wrp81LogMessage("code: band call probe no near stub allocation\r\n");
        return FALSE;
    }
    const ULONG_PTR fn = reinterpret_cast<ULONG_PTR>(hook);
    const BYTE jump[14] = {
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00,
        static_cast<BYTE>(fn & 0xFF),
        static_cast<BYTE>((fn >> 8) & 0xFF),
        static_cast<BYTE>((fn >> 16) & 0xFF),
        static_cast<BYTE>((fn >> 24) & 0xFF),
        static_cast<BYTE>((fn >> 32) & 0xFF),
        static_cast<BYTE>((fn >> 40) & 0xFF),
        static_cast<BYTE>((fn >> 48) & 0xFF),
        static_cast<BYTE>((fn >> 56) & 0xFF)};
    std::memcpy(stub, jump, sizeof(jump));
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof(jump));

    const long long delta = static_cast<long long>(reinterpret_cast<ULONG_PTR>(stub)) -
        static_cast<long long>(site + 5);
    if (delta < -2147483648LL || delta > 2147483647LL) {
        Wrp81LogMessage("code: band call probe stub out of range\r\n");
        return FALSE;
    }
    const INT32 rel = static_cast<INT32>(delta);
    const BYTE replacement[5] = {0xE8,
        static_cast<BYTE>(rel & 0xFF),
        static_cast<BYTE>((rel >> 8) & 0xFF),
        static_cast<BYTE>((rel >> 16) & 0xFF),
        static_cast<BYTE>((rel >> 24) & 0xFF)};
    const bool patched = WriteCheckedCodeBytes(
        reinterpret_cast<BYTE*>(site), expected, replacement, sizeof(replacement));
    char line[256] = {0};
    std::snprintf(line, sizeof(line),
        "code: explorer+0x%X band call probe %s name=%s stub=%p hook=%p\r\n",
        static_cast<unsigned>(rva), patched ? "installed" : "signature MISMATCH",
        name, reinterpret_cast<void*>(stub), reinterpret_cast<void*>(fn));
    Wrp81LogMessage(line);
    return patched ? TRUE : FALSE;
}

static BOOL PatchTaskbandAddPathProbes(HMODULE host) {
    BOOL ok = FALSE;
    if (PatchTaskbandCallProbe(host, 0xB1F4, 0x91F0,
            reinterpret_cast<const void*>(&Wrp81BandSchedulerProbe), "sched")) ok = TRUE;
    if (PatchTaskbandCallProbe(host, 0xB2AE, 0xB094,
            reinterpret_cast<const void*>(&Wrp81BandAddTaskProbe), "regtask-A")) ok = TRUE;
    if (PatchTaskbandCallProbe(host, 0xB2C1, 0xCBF0,
            reinterpret_cast<const void*>(&Wrp81BandResolveProbe), "resolve-A")) ok = TRUE;
    if (PatchTaskbandCallProbe(host, 0x3619C, 0xB094,
            reinterpret_cast<const void*>(&Wrp81BandAddTaskProbe), "regtask-B")) ok = TRUE;
    if (PatchTaskbandCallProbe(host, 0x361AF, 0xCBF0,
            reinterpret_cast<const void*>(&Wrp81BandResolveProbe), "resolve-B")) ok = TRUE;
    return ok;
}

// The tray's shell-event dispatcher (explorer+0x32060) answers the
// {23650F94-13B8-4F39-B2C3-817E6564A756} / event 5 notification - the CLSID
// registered to windows.immersiveshell.serviceprovider.dll - by calling the
// immersive sink it stored at ctx+0x138. On this image that sink blocks in
// KERNELBASE!WaitForMultipleObjectsEx for ~120 s, which freezes Shell_TrayWnd
// (hung=1, busy cursor). explorer already treats an absent sink as "nothing to
// do" at 0x3AF8B (test rdi,rdi / je 0x140032120), so the read at 0x3AF88 is
// forced to null instead of calling into the immersive shell.
//
//   explorer+0x3AF81  lea  0x138(%r14),%rsi
//   explorer+0x3AF88  mov  (%rsi),%rdi     48 8B 3E   ->  48 31 FF  xor rdi,rdi
//   explorer+0x3AF8B  test %rdi,%rdi / je 0x140032120   (unchanged)
//
// Only this branch changes: the {EB0FE172-1A3A-11D0-89B3-00A0C90A90AC} switch
// that drives the readiness states stays untouched.
static BOOL PatchTrayImmersiveSinkBypass(HMODULE host) {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr || static_cast<DWORD64>(0x3AF88) + 3 >
            nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for tray sink bypass\r\n");
        return FALSE;
    }
    BYTE* site = reinterpret_cast<BYTE*>(host) + 0x3AF88;
    const BYTE expected[3] = {0x48, 0x8B, 0x3E};    // mov (%rsi),%rdi
    const BYTE replacement[3] = {0x48, 0x31, 0xFF}; // xor rdi,rdi
    const BOOL patched = WriteCheckedCodeBytes(site, expected, replacement, 3);
    char line[224] = {0};
    std::snprintf(line, sizeof(line),
        "code: explorer+0x3AF88 tray sink bypass %s (%s)\r\n",
        patched ? "installed" : "signature MISMATCH",
        patched ? "48 8B 3E -> 48 31 FF" : "expected 48 8B 3E");
    Wrp81LogMessage(line);
    return patched;
}

// Patch the gate-byte check at explorer+0x35457 (je 0x32120) to NOP.
// This allows state 5 to proceed to the ready routine at 0x3547C even if
// the gate byte at this+0x130 is 0 (which happens when ImmersiveShell
// validation at 0x3207D-0x320A0 fails and state 4 never sets the gate).
// The je is 6 bytes: 0F 84 C3 CC FF FF. Replace with 6 NOPs (90).
static BOOL PatchTaskbandGateByteCheck(HMODULE host) {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr || static_cast<DWORD64>(0x35457) + 6 >
            nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for gate byte patch\r\n");
        return FALSE;
    }
    BYTE* site = reinterpret_cast<BYTE*>(host) + 0x35457;
    const BYTE expected[6] = {0x0F, 0x84, 0xC3, 0xCC, 0xFF, 0xFF}; // je 0x32120
    const BYTE replacement[6] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    const BOOL patched = WriteCheckedCodeBytes(site, expected, replacement, 6);
    char line[224] = {0};
    std::snprintf(line, sizeof(line),
        "code: explorer+0x35457 gate byte check %s (je -> 6 NOP)\r\n",
        patched ? "patched" : "signature MISMATCH");
    Wrp81LogMessage(line);
    return patched;
}

// Patch the dispatcher's validation at explorer+0x320A0 (jne 0x3AF57) to NOP.
// This allows state 4 to pass the ImmersiveShell struct validation and
// proceed to 0x47749 which sets the gate byte at this+0x130=1.
// The jne is 6 bytes: 0F 85 B1 8E 00 00. Replace with 6 NOPs (90).
static BOOL PatchTaskbandDispatcherValidation(HMODULE host) {
    IMAGE_NT_HEADERS* nt = GetNtHeaders(host);
    if (nt == nullptr || static_cast<DWORD64>(0x320A0) + 6 >
            nt->OptionalHeader.SizeOfImage) {
        Wrp81LogMessage("code: host image too small for dispatcher validation patch\r\n");
        return FALSE;
    }
    BYTE* site = reinterpret_cast<BYTE*>(host) + 0x320A0;
    const BYTE expected[6] = {0x0F, 0x85, 0xB1, 0x8E, 0x00, 0x00}; // jne 0x3AF57
    const BYTE replacement[6] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    const BOOL patched = WriteCheckedCodeBytes(site, expected, replacement, 6);
    char line[224] = {0};
    std::snprintf(line, sizeof(line),
        "code: explorer+0x320A0 dispatcher validation %s (jne -> 6 NOP)\r\n",
        patched ? "patched" : "signature MISMATCH");
    Wrp81LogMessage(line);
    return patched;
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

// ---- Taskbar theme/layout uxtheme + user32 log-and-forward probes ---------
// Logs theme class, iPartId, iStateId, iPropId, HRESULT and returned SIZE /
// COLORREF for explorer.exe's uxtheme calls, and class/window/rect/result for
// its SetWindowPos / MoveWindow calls (Start button, SysPager and
// TrayClockWClass among them). Every hook forwards to the real function and
// returns its exact result; nothing is changed yet.

using HTHEME = HANDLE;
struct Wrp81Margins {
    int cxLeftWidth;
    int cxRightWidth;
    int dyTopHeight;
    int dyBottomHeight;
};
struct Wrp81Dtopts;

static const int kWrp81ThemeClassMax = 32;
struct Wrp81ThemeClassEntry {
    HTHEME hTheme;
    wchar_t className[128];
};
static Wrp81ThemeClassEntry g_wrp81ThemeClassMap[kWrp81ThemeClassMax] = {};
static CRITICAL_SECTION g_wrp81ThemeClassLock = {};
static LONG g_wrp81ThemeClassLockInit = 0;

static void Wrp81ThemeClassLockInit() noexcept {
    if (InterlockedCompareExchange(&g_wrp81ThemeClassLockInit, 1, 0) != 0) {
        return;
    }
    InitializeCriticalSection(&g_wrp81ThemeClassLock);
}

static void Wrp81ThemeClassRecord(HTHEME hTheme, LPCWSTR classList) noexcept {
    if (hTheme == nullptr || classList == nullptr) {
        return;
    }
    Wrp81ThemeClassLockInit();
    EnterCriticalSection(&g_wrp81ThemeClassLock);
    int replace = -1;
    for (int i = 0; i < kWrp81ThemeClassMax; ++i) {
        if (g_wrp81ThemeClassMap[i].hTheme == hTheme) {
            replace = i;
            break;
        }
        if (g_wrp81ThemeClassMap[i].hTheme == nullptr && replace < 0) {
            replace = i;
        }
    }
    if (replace >= 0) {
        g_wrp81ThemeClassMap[replace].hTheme = hTheme;
        std::wcsncpy(g_wrp81ThemeClassMap[replace].className, classList, 127);
        g_wrp81ThemeClassMap[replace].className[127] = L'\0';
    }
    LeaveCriticalSection(&g_wrp81ThemeClassLock);
}

static void Wrp81ThemeClassForget(HTHEME hTheme) noexcept {
    if (hTheme == nullptr) {
        return;
    }
    Wrp81ThemeClassLockInit();
    EnterCriticalSection(&g_wrp81ThemeClassLock);
    for (int i = 0; i < kWrp81ThemeClassMax; ++i) {
        if (g_wrp81ThemeClassMap[i].hTheme == hTheme) {
            g_wrp81ThemeClassMap[i].hTheme = nullptr;
            g_wrp81ThemeClassMap[i].className[0] = L'\0';
            break;
        }
    }
    LeaveCriticalSection(&g_wrp81ThemeClassLock);
}

static bool Wrp81ThemeClassLookup(HTHEME hTheme, wchar_t* out,
    int outChars) noexcept {
    out[0] = L'\0';
    if (hTheme == nullptr || outChars <= 0) {
        return false;
    }
    Wrp81ThemeClassLockInit();
    EnterCriticalSection(&g_wrp81ThemeClassLock);
    bool found = false;
    for (int i = 0; i < kWrp81ThemeClassMax; ++i) {
        if (g_wrp81ThemeClassMap[i].hTheme == hTheme &&
            g_wrp81ThemeClassMap[i].className[0] != L'\0') {
            std::wcsncpy(out, g_wrp81ThemeClassMap[i].className,
                static_cast<size_t>(outChars - 1));
            out[outChars - 1] = L'\0';
            found = true;
            break;
        }
    }
    LeaveCriticalSection(&g_wrp81ThemeClassLock);
    return found;
}

using OpenThemeDataFn = HTHEME (WINAPI *)(HWND, LPCWSTR);
using OpenThemeDataExFn = HTHEME (WINAPI *)(HWND, LPCWSTR, DWORD);
using GetThemePartSizeFn = HRESULT (WINAPI *)(HTHEME, HDC, int, int, LPCRECT,
    int, SIZE*);
using GetThemeMarginsFn = HRESULT (WINAPI *)(HTHEME, HDC, int, int, int,
    LPCRECT, Wrp81Margins*);
using GetThemeColorFn = COLORREF (WINAPI *)(HTHEME, int, int, int);
using DrawThemeTextFn = HRESULT (WINAPI *)(HTHEME, HDC, int, int, LPCWSTR,
    int, DWORD, DWORD, LPCRECT);
using DrawThemeTextExFn = HRESULT (WINAPI *)(HTHEME, HDC, int, int, LPCWSTR,
    int, DWORD, LPRECT, const Wrp81Dtopts*);
using CloseThemeDataFn = VOID (WINAPI *)(HTHEME);
using SetWindowPosFn = BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT);
using MoveWindowFn = BOOL (WINAPI *)(HWND, int, int, int, int, BOOL);

static OpenThemeDataFn g_realOpenThemeData = nullptr;
static OpenThemeDataExFn g_realOpenThemeDataEx = nullptr;
static GetThemePartSizeFn g_realGetThemePartSize = nullptr;
static GetThemeMarginsFn g_realGetThemeMargins = nullptr;
static GetThemeColorFn g_realGetThemeColor = nullptr;
static DrawThemeTextFn g_realDrawThemeText = nullptr;
static DrawThemeTextExFn g_realDrawThemeTextEx = nullptr;
static CloseThemeDataFn g_realCloseThemeData = nullptr;
static SetWindowPosFn g_realSetWindowPos = nullptr;
static MoveWindowFn g_realMoveWindow = nullptr;

static HMODULE Wrp81UxthemeModule() noexcept {
    HMODULE module = GetModuleHandleW(L"uxtheme.dll");
    if (module == nullptr) {
        module = LoadLibraryW(L"uxtheme.dll");
    }
    return module;
}

template<typename Fn>
static Fn Wrp81ResolveUxtheme(Fn* slot, LPCSTR name) noexcept {
    if (*slot != nullptr) {
        return *slot;
    }
    HMODULE uxtheme = Wrp81UxthemeModule();
    if (uxtheme == nullptr) {
        return nullptr;
    }
    FARPROC proc = GetProcAddress(uxtheme, name);
    if (proc != nullptr) {
        Fn resolved = nullptr;
        std::memcpy(&resolved, &proc, sizeof(resolved));
        *slot = resolved;
    }
    return *slot;
}

static HTHEME WINAPI Hooked_OpenThemeData(HWND hwnd, LPCWSTR classList)
    noexcept {
    const DWORD entryError = GetLastError();
    OpenThemeDataFn real = Wrp81ResolveUxtheme(&g_realOpenThemeData,
        "OpenThemeData");
    const HTHEME result = real != nullptr ? real(hwnd, classList) : nullptr;
    const DWORD error = GetLastError();
    Wrp81ThemeClassRecord(result, classList);
    char caller[160] = {0};
    DescribeLifecycleCaller(
        reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
        caller, sizeof(caller));
    char narrowClass[256] = {0};
    NarrowClassName(classList, narrowClass, sizeof(narrowClass));
    char line[448] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme OpenThemeData class=%s hwnd=%p -> hTheme=%p caller=%s "
        "err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hwnd),
        reinterpret_cast<void*>(result), caller,
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
    return result;
}

static HTHEME WINAPI Hooked_OpenThemeDataEx(HWND hwnd, LPCWSTR classList,
    DWORD flags) noexcept {
    const DWORD entryError = GetLastError();
    OpenThemeDataExFn real = Wrp81ResolveUxtheme(&g_realOpenThemeDataEx,
        "OpenThemeDataEx");
    const HTHEME result = real != nullptr ? real(hwnd, classList, flags)
        : nullptr;
    const DWORD error = GetLastError();
    Wrp81ThemeClassRecord(result, classList);
    char caller[160] = {0};
    DescribeLifecycleCaller(
        reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
        caller, sizeof(caller));
    char narrowClass[256] = {0};
    NarrowClassName(classList, narrowClass, sizeof(narrowClass));
    char line[448] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme OpenThemeDataEx class=%s hwnd=%p flags=0x%08lX "
        "-> hTheme=%p caller=%s err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hwnd),
        static_cast<unsigned long>(flags),
        reinterpret_cast<void*>(result), caller,
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
    return result;
}

static HRESULT WINAPI Hooked_GetThemePartSize(HTHEME hTheme, HDC hdc,
    int iPartId, int iStateId, LPCRECT prc, int eSize, SIZE* psz) noexcept {
    const DWORD entryError = GetLastError();
    GetThemePartSizeFn real = Wrp81ResolveUxtheme(&g_realGetThemePartSize,
        "GetThemePartSize");
    HRESULT hr = real != nullptr
        ? real(hTheme, hdc, iPartId, iStateId, prc, eSize, psz)
        : E_FAIL;
    const DWORD error = GetLastError();
    wchar_t className[128] = {0};
    if (!Wrp81ThemeClassLookup(hTheme, className, ARRAYSIZE(className))) {
        std::wcsncpy(className, L"(unknown)", 127);
        className[127] = L'\0';
    }
    char narrowClass[256] = {0};
    NarrowClassName(className, narrowClass, sizeof(narrowClass));
    char caller[160] = {0};
    DescribeLifecycleCaller(
        reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
        caller, sizeof(caller));
    bool shimmed = false;
    if (std::wcsstr(className, L"TaskBand2") != nullptr && iPartId == 13 &&
        hr == static_cast<HRESULT>(0x80070490L)) {
        if (psz != nullptr) { psz->cx = 54; psz->cy = 40; }
        hr = S_OK;
        shimmed = true;
    }
    const int cx = psz != nullptr ? psz->cx : 0;
    const int cy = psz != nullptr ? psz->cy : 0;
    char line[640] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme GetThemePartSize class=%s hTheme=%p hdc=%p iPartId=%d "
        "iStateId=%d eSize=%d hr=0x%08lX size=(%d,%d)%s caller=%s err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hTheme),
        reinterpret_cast<void*>(hdc), iPartId, iStateId, eSize,
        static_cast<unsigned long>(hr), cx, cy,
        shimmed ? " shim=TaskBand2-part13-S_OK-54x40" : "",
        caller, static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
    return hr;
}

static HRESULT WINAPI Hooked_GetThemeMargins(HTHEME hTheme, HDC hdc,
    int iPartId, int iStateId, int iPropId, LPCRECT prc,
    Wrp81Margins* margins) noexcept {
    const DWORD entryError = GetLastError();
    GetThemeMarginsFn real = Wrp81ResolveUxtheme(&g_realGetThemeMargins,
        "GetThemeMargins");
    HRESULT hr = real != nullptr
        ? real(hTheme, hdc, iPartId, iStateId, iPropId, prc, margins)
        : E_FAIL;
    const DWORD error = GetLastError();
    wchar_t className[128] = {0};
    if (!Wrp81ThemeClassLookup(hTheme, className, ARRAYSIZE(className))) {
        std::wcsncpy(className, L"(unknown)", 127);
        className[127] = L'\0';
    }
    char narrowClass[256] = {0};
    NarrowClassName(className, narrowClass, sizeof(narrowClass));
    char caller[160] = {0};
    DescribeLifecycleCaller(
        reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
        caller, sizeof(caller));
    bool shimmed = false;
    if (std::wcsstr(className, L"TaskBand2") != nullptr && iPartId == 13 &&
        hr == static_cast<HRESULT>(0x80070490L)) {
        if (margins != nullptr) {
            margins->cxLeftWidth = 0;
            margins->cxRightWidth = 0;
            margins->dyTopHeight = 0;
            margins->dyBottomHeight = 0;
        }
        hr = S_OK;
        shimmed = true;
    }
    const int ml = margins != nullptr ? margins->cxLeftWidth : 0;
    const int mr = margins != nullptr ? margins->cxRightWidth : 0;
    const int mt = margins != nullptr ? margins->dyTopHeight : 0;
    const int mb = margins != nullptr ? margins->dyBottomHeight : 0;
    char line[640] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme GetThemeMargins class=%s hTheme=%p hdc=%p iPartId=%d "
        "iStateId=%d iPropId=%d hr=0x%08lX margins=(%d,%d,%d,%d)%s caller=%s "
        "err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hTheme),
        reinterpret_cast<void*>(hdc), iPartId, iStateId, iPropId,
        static_cast<unsigned long>(hr), ml, mr, mt, mb,
        shimmed ? " shim=TaskBand2-part13-S_OK-0,0,0,0" : "",
        caller, static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
    return hr;
}

static COLORREF WINAPI Hooked_GetThemeColor(HTHEME hTheme, int iPartId,
    int iStateId, int iPropId) noexcept {
    const DWORD entryError = GetLastError();
    GetThemeColorFn real = Wrp81ResolveUxtheme(&g_realGetThemeColor,
        "GetThemeColor");
    const COLORREF color = real != nullptr
        ? real(hTheme, iPartId, iStateId, iPropId) : CLR_INVALID;
    const DWORD error = GetLastError();
    wchar_t className[128] = {0};
    if (!Wrp81ThemeClassLookup(hTheme, className, ARRAYSIZE(className))) {
        std::wcsncpy(className, L"(unknown)", 127);
        className[127] = L'\0';
    }
    char narrowClass[256] = {0};
    NarrowClassName(className, narrowClass, sizeof(narrowClass));
    char caller[160] = {0};
    DescribeLifecycleCaller(
        reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
        caller, sizeof(caller));
    char line[384] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme GetThemeColor class=%s hTheme=%p iPartId=%d iStateId=%d "
        "iPropId=%d color=0x%08lX caller=%s err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hTheme), iPartId, iStateId,
        iPropId, static_cast<unsigned long>(color), caller,
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
    return color;
}

static HRESULT WINAPI Hooked_DrawThemeText(HTHEME hTheme, HDC hdc,
    int iPartId, int iStateId, LPCWSTR text, int iCharCount, DWORD dwTextFlags,
    DWORD dwTextFlags2, LPCRECT pRect) noexcept {
    const DWORD entryError = GetLastError();
    DrawThemeTextFn real = Wrp81ResolveUxtheme(&g_realDrawThemeText,
        "DrawThemeText");
    const HRESULT hr = real != nullptr
        ? real(hTheme, hdc, iPartId, iStateId, text, iCharCount, dwTextFlags,
            dwTextFlags2, pRect)
        : E_FAIL;
    const DWORD error = GetLastError();
    wchar_t className[128] = {0};
    if (!Wrp81ThemeClassLookup(hTheme, className, ARRAYSIZE(className))) {
        std::wcsncpy(className, L"(unknown)", 127);
        className[127] = L'\0';
    }
    char narrowClass[256] = {0};
    NarrowClassName(className, narrowClass, sizeof(narrowClass));
    char caller[160] = {0};
    DescribeLifecycleCaller(
        reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
        caller, sizeof(caller));
    char narrowText[128] = {0};
    if (text != nullptr && iCharCount > 0) {
        const int copied = iCharCount < 127 ? iCharCount : 127;
        WideCharToMultiByte(CP_UTF8, 0, text, copied, narrowText,
            static_cast<int>(sizeof(narrowText)) - 1, nullptr, nullptr);
        narrowText[sizeof(narrowText) - 1] = '\0';
    }
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme DrawThemeText class=%s hTheme=%p hdc=%p iPartId=%d "
        "iStateId=%d text=%.127s flags=0x%08lX hr=0x%08lX caller=%s "
        "err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hTheme),
        reinterpret_cast<void*>(hdc), iPartId, iStateId, narrowText,
        static_cast<unsigned long>(dwTextFlags),
        static_cast<unsigned long>(hr), caller,
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
    return hr;
}

static HRESULT WINAPI Hooked_DrawThemeTextEx(HTHEME hTheme, HDC hdc,
    int iPartId, int iStateId, LPCWSTR text, int iCharCount, DWORD dwFlags,
    LPRECT pRect, const Wrp81Dtopts* pOptions) noexcept {
    const DWORD entryError = GetLastError();
    DrawThemeTextExFn real = Wrp81ResolveUxtheme(&g_realDrawThemeTextEx,
        "DrawThemeTextEx");
    const HRESULT hr = real != nullptr
        ? real(hTheme, hdc, iPartId, iStateId, text, iCharCount, dwFlags,
            pRect, pOptions)
        : E_FAIL;
    const DWORD error = GetLastError();
    wchar_t className[128] = {0};
    if (!Wrp81ThemeClassLookup(hTheme, className, ARRAYSIZE(className))) {
        std::wcsncpy(className, L"(unknown)", 127);
        className[127] = L'\0';
    }
    char narrowClass[256] = {0};
    NarrowClassName(className, narrowClass, sizeof(narrowClass));
    char caller[160] = {0};
    DescribeLifecycleCaller(
        reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
        caller, sizeof(caller));
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme DrawThemeTextEx class=%s hTheme=%p hdc=%p iPartId=%d "
        "iStateId=%d flags=0x%08lX options=%p hr=0x%08lX caller=%s "
        "err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hTheme),
        reinterpret_cast<void*>(hdc), iPartId, iStateId,
        static_cast<unsigned long>(dwFlags),
        reinterpret_cast<const void*>(pOptions),
        static_cast<unsigned long>(hr), caller,
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
    return hr;
}

static VOID WINAPI Hooked_CloseThemeData(HTHEME hTheme) noexcept {
    const DWORD entryError = GetLastError();
    CloseThemeDataFn real = Wrp81ResolveUxtheme(&g_realCloseThemeData,
        "CloseThemeData");
    if (real != nullptr) {
        real(hTheme);
    }
    const DWORD error = GetLastError();
    Wrp81ThemeClassForget(hTheme);
    char caller[160] = {0};
    DescribeLifecycleCaller(
        reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
        caller, sizeof(caller));
    char line[256] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme CloseThemeData hTheme=%p caller=%s err=%lu\r\n",
        reinterpret_cast<void*>(hTheme), caller,
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
}

static BOOL WINAPI Hooked_SetWindowPos(HWND hWnd, HWND hWndInsertAfter,
    int X, int Y, int cx, int cy, UINT uFlags) noexcept {
    const DWORD entryError = GetLastError();
    SetWindowPosFn real = g_realSetWindowPos;
    const BOOL result = real != nullptr
        ? real(hWnd, hWndInsertAfter, X, Y, cx, cy, uFlags) : FALSE;
    const DWORD error = GetLastError();
    wchar_t wideClass[128] = {0};
    const bool tracked = TrackedClassName(hWnd, wideClass,
        ARRAYSIZE(wideClass));
    const bool isStart = wideClass[0] != L'\0' &&
        (std::wcscmp(wideClass, L"Start") == 0);
    char caller[160] = {0};
    if (tracked || isStart) {
        DescribeLifecycleCaller(
            reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
            caller, sizeof(caller));
    }
    char narrowClass[256] = {0};
    NarrowClassName(wideClass[0] != L'\0' ? wideClass : L"", narrowClass,
        sizeof(narrowClass));
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme SetWindowPos class=%s hwnd=%p rect=(%d,%d)-(%d,%d) "
        "flags=0x%08lX -> %d caller=%s err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hWnd), X, Y, X + cx, Y + cy,
        static_cast<unsigned long>(uFlags),
        static_cast<int>(result), caller,
        static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    if (isStart && cx == 0) {
        char note[256] = {0};
        std::snprintf(note, sizeof(note),
            "wrp81: theme Start-width-zero caller=%s hwnd=%p rect=(%d,%d)-(%d,%d)\r\n",
            caller, reinterpret_cast<void*>(hWnd), X, Y, X + cx, Y + cy);
        Wrp81LogMessage(note);
    }
    SetLastError(entryError);
    return result;
}

static BOOL WINAPI Hooked_MoveWindow(HWND hWnd, int X, int Y, int nWidth,
    int nHeight, BOOL bRepaint) noexcept {
    const DWORD entryError = GetLastError();
    MoveWindowFn real = g_realMoveWindow;
    const BOOL result = real != nullptr
        ? real(hWnd, X, Y, nWidth, nHeight, bRepaint) : FALSE;
    const DWORD error = GetLastError();
    wchar_t wideClass[128] = {0};
    const bool tracked = TrackedClassName(hWnd, wideClass,
        ARRAYSIZE(wideClass));
    char caller[160] = {0};
    if (tracked) {
        DescribeLifecycleCaller(
            reinterpret_cast<ULONG_PTR>(__builtin_return_address(0)),
            caller, sizeof(caller));
    }
    char narrowClass[256] = {0};
    NarrowClassName(wideClass[0] != L'\0' ? wideClass : L"", narrowClass,
        sizeof(narrowClass));
    char line[512] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme MoveWindow class=%s hwnd=%p rect=(%d,%d)-(%d,%d) "
        "repaint=%d -> %d caller=%s err=%lu\r\n",
        narrowClass, reinterpret_cast<void*>(hWnd), X, Y, X + nWidth,
        Y + nHeight, static_cast<int>(bRepaint), static_cast<int>(result),
        caller, static_cast<unsigned long>(error));
    Wrp81LogMessage(line);
    SetLastError(entryError);
    return result;
}


extern "C" BOOL WINAPI Wrp81TaskBand2Part13ShimSize(
    const wchar_t* cls, int partId, long hr, int* outCx, int* outCy,
    long* outHr) noexcept {
    if (outCx) *outCx = 0;
    if (outCy) *outCy = 0;
    if (outHr) *outHr = hr;
    if (cls == nullptr || std::wcsstr(cls, L"TaskBand2") == nullptr) return FALSE;
    if (partId != 13) return FALSE;
    if (hr != static_cast<long>(0x80070490L)) return FALSE;
    if (outCx) *outCx = 54;
    if (outCy) *outCy = 40;
    if (outHr) *outHr = 0;
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81TaskBand2Part13ShimMargins(
    const wchar_t* cls, int partId, long hr,
    int* l, int* r, int* t, int* b, long* outHr) noexcept {
    if (l) *l = 0; if (r) *r = 0; if (t) *t = 0; if (b) *b = 0;
    if (outHr) *outHr = hr;
    if (cls == nullptr || std::wcsstr(cls, L"TaskBand2") == nullptr) return FALSE;
    if (partId != 13) return FALSE;
    if (hr != static_cast<long>(0x80070490L)) return FALSE;
    if (l) *l = 0; if (r) *r = 0; if (t) *t = 0; if (b) *b = 0;
    if (outHr) *outHr = 0;
    return TRUE;
}

extern "C" size_t WINAPI Wrp81FormatThemePartSizeDiagnostic(
    const wchar_t* cls, void* hTheme, int iPartId, int iStateId, int eSize,
    long hr, int cx, int cy, unsigned long error,
    char* out, size_t outSize) noexcept {
    if (cls == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: theme GetThemePartSize class=%ls hTheme=%p iPartId=%d "
        "iStateId=%d eSize=%d hr=0x%08lX size=(%d,%d) err=%lu\r\n",
        cls, hTheme, iPartId, iStateId, eSize,
        static_cast<unsigned long>(hr), cx, cy,
        static_cast<unsigned long>(error));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" size_t WINAPI Wrp81FormatThemeMarginsDiagnostic(
    const wchar_t* cls, void* hTheme, int iPartId, int iStateId, int iPropId,
    long hr, int ml, int mr, int mt, int mb, unsigned long error,
    char* out, size_t outSize) noexcept {
    if (cls == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: theme GetThemeMargins class=%ls hTheme=%p iPartId=%d "
        "iStateId=%d iPropId=%d hr=0x%08lX margins=(%d,%d,%d,%d) err=%lu\r\n",
        cls, hTheme, iPartId, iStateId, iPropId,
        static_cast<unsigned long>(hr), ml, mr, mt, mb,
        static_cast<unsigned long>(error));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" size_t WINAPI Wrp81FormatThemeColorDiagnostic(
    const wchar_t* cls, void* hTheme, int iPartId, int iStateId, int iPropId,
    unsigned long color, char* out, size_t outSize) noexcept {
    if (cls == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: theme GetThemeColor class=%ls hTheme=%p iPartId=%d "
        "iStateId=%d iPropId=%d color=0x%08lX\r\n",
        cls, hTheme, iPartId, iStateId, iPropId, color);
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" size_t WINAPI Wrp81FormatDrawThemeTextDiagnostic(
    const wchar_t* cls, void* hTheme, int iPartId, int iStateId,
    const wchar_t* text, unsigned long flags, long hr,
    char* out, size_t outSize) noexcept {
    if (cls == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: theme DrawThemeText class=%ls hTheme=%p iPartId=%d "
        "iStateId=%d text=%.64ls flags=0x%08lX hr=0x%08lX\r\n",
        cls, hTheme, iPartId, iStateId, text, flags,
        static_cast<unsigned long>(hr));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" size_t WINAPI Wrp81FormatDrawThemeTextExDiagnostic(
    const wchar_t* cls, void* hTheme, int iPartId, int iStateId,
    unsigned long flags, void* options, long hr,
    char* out, size_t outSize) noexcept {
    if (cls == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: theme DrawThemeTextEx class=%ls hTheme=%p iPartId=%d "
        "iStateId=%d flags=0x%08lX options=%p hr=0x%08lX\r\n",
        cls, hTheme, iPartId, iStateId, flags, options,
        static_cast<unsigned long>(hr));
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" size_t WINAPI Wrp81FormatOpenThemeDataDiagnostic(
    const wchar_t* cls, void* hwnd, void* hTheme, unsigned long error,
    char* out, size_t outSize) noexcept {
    if (cls == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: theme OpenThemeData class=%ls hwnd=%p -> hTheme=%p err=%lu\r\n",
        cls, hwnd, hTheme, error);
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" size_t WINAPI Wrp81FormatSetWindowPosDiagnostic(
    const wchar_t* cls, void* hwnd, int x, int y, int cx, int cy,
    unsigned long flags, int result, unsigned long error,
    char* out, size_t outSize) noexcept {
    if (cls == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: theme SetWindowPos class=%ls hwnd=%p rect=(%d,%d)-(%d,%d) "
        "flags=0x%08lX -> %d err=%lu\r\n",
        cls, hwnd, x, y, x + cx, y + cy, flags, result, error);
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" size_t WINAPI Wrp81FormatMoveWindowDiagnostic(
    const wchar_t* cls, void* hwnd, int x, int y, int w, int h,
    int repaint, int result, unsigned long error,
    char* out, size_t outSize) noexcept {
    if (cls == nullptr || out == nullptr || outSize == 0) {
        return 0;
    }
    const int used = std::snprintf(out, outSize,
        "wrp81: theme MoveWindow class=%ls hwnd=%p rect=(%d,%d)-(%d,%d) "
        "repaint=%d -> %d err=%lu\r\n",
        cls, hwnd, x, y, x + w, y + h, repaint, result, error);
    if (used <= 0) {
        return 0;
    }
    return static_cast<size_t>(used) < outSize
        ? static_cast<size_t>(used) : outSize - 1;
}

extern "C" int WINAPI Wrp81FormatTwinuiCrashVehContext(
    unsigned long code,
    unsigned long long rip,
    unsigned long long moduleOffset,
    unsigned long long rcxReg,
    unsigned long long raxReg,
    unsigned long long rsiReg,
    unsigned long long r12Reg,
    unsigned long long r13Reg,
    unsigned int r14d,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) {
        return -1;
    }
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: veh twinui.pcshell.dll+0x%llX code=0x%08lX rip=0x%016llX "
        "rcx=0x%016llX rax=0x%016llX rsi=0x%016llX r12=0x%016llX r13=0x%016llX r14d=0x%08X",
        static_cast<unsigned long long>(moduleOffset),
        static_cast<unsigned long>(code),
        static_cast<unsigned long long>(rip),
        static_cast<unsigned long long>(rcxReg),
        static_cast<unsigned long long>(raxReg),
        static_cast<unsigned long long>(rsiReg),
        static_cast<unsigned long long>(r12Reg),
        static_cast<unsigned long long>(r13Reg),
        static_cast<unsigned int>(r14d));
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" BOOL WINAPI Wrp81VehShouldCaptureCrash(
    unsigned long code, unsigned int seenCount, unsigned int maxCount) {
    if (seenCount >= maxCount) {
        return FALSE;
    }
    return (code == 0xC0000409ul || code == 0xC0000005ul) ? TRUE : FALSE;
}

extern "C" int WINAPI Wrp81SehCrashDisposition(
    unsigned long code, unsigned int seenCount, unsigned int maxCount) {
    // Observe-only: we may log (bounded by Wrp81VehShouldCaptureCrash) but never
    // continue execution from a fast-fail/AV. GCC/w64devkit cannot emit MSVC
    // __try/__except, so UEF/VEH are used as SEH-adjacent capture points.
    (void)code;
    (void)seenCount;
    (void)maxCount;
    return 0; // EXCEPTION_CONTINUE_SEARCH
}

extern "C" int WINAPI Wrp81FormatSeqMarker(
    const char* phase,
    unsigned long pid,
    unsigned long tid,
    const char* status,
    int flushed,
    char* out,
    unsigned int outCap) {
    if (phase == nullptr || phase[0] == '\0' || status == nullptr || out == nullptr || outCap == 0) {
        if (out != nullptr && outCap > 0) out[0] = '\0';
        return -1;
    }
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: seq phase=%s pid=%lu tid=%lu status=%s flush=%d",
        phase, pid, tid, status, flushed ? 1 : 0);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

static void Wrp81LogSeqMarker(const char* phase, const char* status) noexcept {
    char line[256] = {};
    const int n = Wrp81FormatSeqMarker(phase,
        static_cast<unsigned long>(GetCurrentProcessId()),
        static_cast<unsigned long>(GetCurrentThreadId()),
        status, 1, line, static_cast<unsigned int>(sizeof(line)));
    if (n > 0) {
        char outLine[280] = {};
        std::snprintf(outLine, sizeof(outLine), "%s\r\n", line);
        Wrp81LogMessage(outLine);
    }
}

extern "C" int WINAPI Wrp81FormatTwinuiLoopProbe(
    unsigned long long rcxReg,
    unsigned long long vptr,
    int vptrReadable,
    unsigned long long rsiReg,
    unsigned long long r12Reg,
    unsigned long long r13Reg,
    unsigned int r14d,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-loop rcx=0x%016llX vptr=0x%016llX vptrReadable=%d "
        "rsi=0x%016llX r12=0x%016llX r13=0x%016llX r14d=0x%08X",
        rcxReg, vptr, vptrReadable ? 1 : 0, rsiReg, r12Reg, r13Reg, r14d);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopProbeOffsetInRange(unsigned int ripOff) {
    return (ripOff >= 0x3BBC0u && ripOff <= 0x3BBD6u) ? TRUE : FALSE;
}

extern "C" unsigned long long WINAPI Wrp81Dr7EnableLocalDr0(unsigned long long dr7) {
    // local enable DR0 (bit 0), clear global enable (bit 1), exec breakpoint len=1/rw=00 (bits 16-19)
    dr7 |= 0x1ull;
    dr7 &= ~(0x2ull);
    dr7 &= ~(0xFull << 16);
    return dr7;
}

extern "C" unsigned long long WINAPI Wrp81Dr7DisableLocalDr0(unsigned long long dr7) {
    dr7 &= ~(0x1ull); // clear L0
    return dr7;
}

extern "C" BOOL WINAPI Wrp81Dr6IsDr0Hit(unsigned long long dr6) {
    return (dr6 & 0x1ull) != 0 ? TRUE : FALSE;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopProbeIsGuardTripwireHit(
    unsigned long code,
    unsigned long long rip,
    unsigned long long pageBase,
    unsigned long long pageSize) {
    if (code != 0x80000001ul) return FALSE; // STATUS_GUARD_PAGE_VIOLATION
    if (pageSize == 0) return FALSE;
    return (rip >= pageBase && rip < (pageBase + pageSize)) ? TRUE : FALSE;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopProbeShouldRearmGuard(int isDr0Hit, long logs, long maxLogs) {
    if (isDr0Hit) return FALSE;
    if (logs >= maxLogs) return FALSE;
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopProbeShouldLogTripwire(int inRange, long logs, long maxLogs) {
    (void)inRange; // log any target-page guard hit (in or out of range) under bounded cap
    if (logs >= maxLogs) return FALSE;
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopProbeShouldLogGuardTripwire(
    int inRange,
    long inRangeLogs,
    long inRangeMax,
    long outSampleLogs,
    long outSampleMax) {
    if (inRange) {
        if (inRangeLogs >= inRangeMax) return FALSE;
        return TRUE;
    }
    if (outSampleLogs >= outSampleMax) return FALSE;
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopProbeShouldArmThreadSnapshot(
    unsigned long currentTid,
    unsigned long candidateTid) {
    if (candidateTid == 0) return FALSE;
    if (candidateTid == currentTid) return FALSE;
    return TRUE;
}

extern "C" int WINAPI Wrp81FormatTwinuiGuardTripwireHit(
    unsigned long long rip,
    unsigned int off,
    int inRange,
    long logs,
    unsigned long long rcxReg,
    unsigned long long raxReg,
    unsigned long long vptr,
    int vptrReadable,
    unsigned long long rsiReg,
    unsigned long long r12Reg,
    unsigned long long r13Reg,
    unsigned int r14d,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-guard-tripwire rip=0x%016llX off=0x%08X inRange=%d logs=%ld "
        "rcx=0x%016llX rax=0x%016llX vptr=0x%016llX vptrReadable=%d "
        "rsi=0x%016llX r12=0x%016llX r13=0x%016llX r14d=0x%08X",
        rip, off, inRange ? 1 : 0, logs,
        rcxReg, raxReg, vptr, vptrReadable ? 1 : 0, rsiReg, r12Reg, r13Reg, r14d);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopArrayElementCount(
    unsigned long long beginPtr,
    unsigned long long endPtr,
    int beginReadable,
    int endReadable,
    long long* outCount) {
    if (outCount != nullptr) *outCount = -1;
    if (outCount == nullptr) return FALSE;
    if (!beginReadable || !endReadable) return FALSE;
    if ((beginPtr % 8ull) != 0ull || (endPtr % 8ull) != 0ull) return FALSE;
    if (endPtr < beginPtr) return FALSE;
    const unsigned long long diff = endPtr - beginPtr;
    if ((diff % 8ull) != 0ull) return FALSE;
    *outCount = static_cast<long long>(diff / 8ull);
    return TRUE;
}

extern "C" int WINAPI Wrp81FormatTwinuiLoopProbeSummary(
    long totalGuardHits,
    long totalOutOfRangeHits,
    long totalRearms,
    long inRangeLogs,
    unsigned long long r13,
    unsigned long long beginPtr,
    unsigned long long endPtr,
    int beginReadable,
    int endReadable,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    long long elems = -1;
    const BOOL readable = Wrp81TwinuiLoopArrayElementCount(beginPtr, endPtr, beginReadable, endReadable, &elems);
    const int arrayReadable = (readable == TRUE) ? 1 : 0;
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-loop-summary guardHits=%ld outOfRange=%ld rearms=%ld inRangeLogs=%ld "
        "r13=0x%016llX begin=0x%016llX end=0x%016llX elems=%lld arrayReadable=%d",
        totalGuardHits, totalOutOfRangeHits, totalRearms, inRangeLogs,
        r13, beginPtr, endPtr, static_cast<long long>(elems), arrayReadable);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopArrayRangePlausible(int beginReadable, int endReadable,
    unsigned long long beginPtr, unsigned long long endPtr, long long* outElems) {
    if (outElems) *outElems = -1;
    if (outElems == nullptr) return FALSE;
    if (beginReadable == 0 || endReadable == 0) { if (outElems) *outElems = -1; return FALSE; }
    const unsigned long long userMax = 0x0000800000000000ull;
    if (beginPtr == 0 || beginPtr >= userMax || endPtr >= userMax) return FALSE;
    if ((beginPtr & 7ull) != 0 || (endPtr & 7ull) != 0) return FALSE;
    if (endPtr < beginPtr) return FALSE;
    const unsigned long long bytes = endPtr - beginPtr;
    const long long elems = static_cast<long long>(bytes / 8ull);
    if (elems < 0 || elems > 4096) return FALSE;
    *outElems = elems;
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopArrayShouldSample(int beginReadable, int endReadable,
    unsigned long long beginPtr, unsigned long long endPtr, long long* outElems) {
    if (outElems) *outElems = -1;
    if (outElems == nullptr) return FALSE;
    long long elems = -1;
    const BOOL ok = Wrp81TwinuiLoopArrayElementCount(beginPtr, endPtr, beginReadable, endReadable, &elems);
    *outElems = elems;
    if (ok != TRUE) return FALSE;
    if (elems <= 0) return FALSE;
    return TRUE;
}

extern "C" int WINAPI Wrp81FormatTwinuiLoopArraySample(
    unsigned long long r13,
    unsigned long long beginPtr,
    unsigned long long endPtr,
    long long elems,
    unsigned int sampleCount,
    const unsigned long long* elemPtrs,
    const int* elemPtrReadable,
    const unsigned long long* vptrs,
    const int* vptrReadable,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-loop-array r13=0x%016llX begin=0x%016llX end=0x%016llX elems=%lld n=%u",
        r13, beginPtr, endPtr, static_cast<long long>(elems), static_cast<unsigned int>(sampleCount));
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    const unsigned int maxN = (sampleCount > 4u) ? 4u : sampleCount;
    for (unsigned int i = 0; i < maxN; ++i) {
        const int ptrOk = (elemPtrs != nullptr && elemPtrReadable != nullptr && elemPtrReadable[i] != 0);
        const int vpOk = (vptrs != nullptr && vptrReadable != nullptr && vptrReadable[i] != 0);
        char part[96] = {};
        int m = 0;
        if (!ptrOk) {
            m = std::snprintf(part, sizeof(part), " [%u]=?:vptr=?", i);
        } else if (!vpOk) {
            m = std::snprintf(part, sizeof(part), " [%u]=0x%016llX:vptr=?", i, elemPtrs[i]);
        } else {
            m = std::snprintf(part, sizeof(part), " [%u]=0x%016llX:vptr=0x%016llX", i, elemPtrs[i], vptrs[i]);
        }
        if (m < 0) { out[outCap - 1] = '\0'; return -1; }
        if (static_cast<unsigned int>(n) + static_cast<unsigned int>(m) >= outCap) {
            out[outCap - 1] = '\0';
            return -1;
        }
        std::memcpy(out + n, part, static_cast<size_t>(m));
        n += m;
        out[n] = '\0';
    }
    return n;
}

static LONG g_twinuiLoopArraySampleLogs = 0;

extern "C" BOOL WINAPI Wrp81TwinuiLoopR13IsNonTrivialCanonical(unsigned long long r13);
extern "C" BOOL WINAPI Wrp81TwinuiLoopElementShouldSkip(int inRange, unsigned long long elementPtr, int elementReadable, int vptrReadable, unsigned long long vptr) {
    if (!inRange) return FALSE;
    const unsigned long long userMax = 0x0000800000000000ull;
    if (elementPtr == 0 || elementPtr >= userMax) return TRUE;
    if (!elementReadable) return TRUE;
    if (!vptrReadable) return TRUE;
    if (vptr == 0 || vptr >= userMax) return TRUE;
    return FALSE;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopHoldUpShouldRearmGuard(int skipped) {
    return skipped ? TRUE : FALSE;
}

extern "C" int WINAPI Wrp81FormatRegisterShellHookWindowLine(
    unsigned long long hwnd, int ret, unsigned long err, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: shellhook RegisterShellHookWindow hwnd=0x%016llX ret=%d err=%lu",
        hwnd, ret ? 1 : 0, err);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

extern "C" int WINAPI Wrp81FormatSetTaskmanWindowLine(
    unsigned long long hwnd, int ret, unsigned long err, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: taskman SetTaskmanWindow hwnd=0x%016llX ret=%d err=%lu",
        hwnd, ret ? 1 : 0, err);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

extern "C" int WINAPI Wrp81ResolveAddressModule(
    unsigned long long addr, char* nameOut, unsigned int nameCap, unsigned long long* baseOut) {
    if (nameOut == nullptr || nameCap == 0) return 0;
    nameOut[0] = '\0';
    if (baseOut != nullptr) *baseOut = 0;
    if (addr == 0) return 0;
    HMODULE module = nullptr;
    if (!GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(static_cast<uintptr_t>(addr)), &module) ||
        module == nullptr) {
        return 0;
    }
    wchar_t path[MAX_PATH] = {};
    const DWORD len = GetModuleFileNameW(module, path, static_cast<DWORD>(MAX_PATH));
    if (len == 0 || len >= static_cast<DWORD>(MAX_PATH)) return 0;
    const wchar_t* baseName = path;
    for (const wchar_t* p = path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') baseName = p + 1;
    }
    const int n = WideCharToMultiByte(CP_UTF8, 0, baseName, -1, nameOut,
        static_cast<int>(nameCap), nullptr, nullptr);
    if (n <= 0) { nameOut[0] = '\0'; return 0; }
    if (baseOut != nullptr) *baseOut = reinterpret_cast<unsigned long long>(module);
    return 1;
}

extern "C" int WINAPI Wrp81FormatShellHookCallerLine(
    const char* apiName, unsigned long long hwnd, int ret, unsigned long err,
    unsigned long long callerAddr, unsigned long long moduleBase, const char* moduleName,
    char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0 || apiName == nullptr) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: shellhook-caller api=%s hwnd=0x%016llX ret=%d err=%lu caller=0x%016llX module=0x%016llX name=%s",
        apiName, hwnd, ret ? 1 : 0, err, callerAddr, moduleBase,
        moduleName != nullptr ? moduleName : "?");
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

// Notified shellhook message (e.g. 0xC028) observability formatter. Pure and
// non-behavioral: it only formats the observed hwnd/msg/wParam/lParam.
extern "C" int WINAPI Wrp81FormatShellHookNotifyLine(
    unsigned long long hwnd, unsigned int msg, unsigned long long wp,
    unsigned long long lp, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: shellhook-notify hwnd=0x%016llX msg=0x%08X wp=0x%016llX lp=0x%016llX",
        hwnd, msg, wp, lp);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

// GetWindowBand observer formatter. Pure formatting of the caller module/RVA
// plus the observed hwnd/return/band values; used by the taskband shellhook band
// gate (explorer.exe+0x1890) and the initial EnumWindows population path.
extern "C" int WINAPI Wrp81FormatWindowBandLine(
    unsigned long long callerRva, const char* callerModule,
    unsigned long long hwnd, int ret, long long band, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: band GetWindowBand caller_module=%s caller_rva=0x%llX "
        "hwnd=0x%016llX ret=%d band=%lld",
        callerModule != nullptr ? callerModule : "?", callerRva, hwnd,
        ret ? 1 : 0, band);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

// Tracked Notepad top-level window for shellhook-notify lParam matching.
// Observable-only decision helper; does not alter any hooked call path.
static unsigned long long g_notepadHwnd = 0;

extern "C" void WINAPI Wrp81SetNotepadHwnd(unsigned long long hwnd) noexcept {
    g_notepadHwnd = hwnd;
}

extern "C" BOOL WINAPI Wrp81IsNotepadHwnd(unsigned long long hwnd) noexcept {
    return hwnd != 0 && hwnd == g_notepadHwnd ? TRUE : FALSE;
}

extern "C" int WINAPI Wrp81FormatChangeWindowMessageFilterExLine(
    unsigned long long hwnd, unsigned int msg, unsigned long action, int ret, unsigned long err, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: cwmfex ChangeWindowMessageFilterEx hwnd=0x%016llX msg=0x%08X action=%lu ret=%d err=%lu",
        hwnd, msg, action, ret ? 1 : 0, err);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

extern "C" int WINAPI Wrp81FormatIatHookStatusLine(
    const char* name, int hooked, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0 || name == nullptr) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "iat: %s %s", name, hooked ? "hooked" : "slot not found");
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}

extern "C" int WINAPI Wrp81ShouldLogGetProcAddressName(const char* name) {
    if (name == nullptr) return 0;
    // Only named exports (ordinal lookups pass nullptr/ordinal in high-word==0 cases handled by caller).
    static const char* const kNames[] = {
        "RegisterShellHookWindow",
        "DeregisterShellHookWindow",
        "SetTaskmanWindow",
        "GetTaskmanWindow",
        "SetShellWindow",
        "SetShellWindowEx",
        "ChangeWindowMessageFilter",
    };
    for (const char* k : kNames) {
        if (std::strcmp(name, k) == 0) return 1;
    }
    return 0;
}

extern "C" int WINAPI Wrp81FormatGetProcAddressLookupLine(
    const char* procName, unsigned long long moduleBase, unsigned long long ret, unsigned long err,
    char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0 || procName == nullptr) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: getprocaddress name=%s module=0x%016llX ret=0x%016llX err=%lu",
        procName, moduleBase, ret, err);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) { out[outCap - 1] = '\0'; return -1; }
    return n;
}


using Fn_RegisterShellHookWindow = BOOL (WINAPI *)(HWND);
using Fn_DeregisterShellHookWindow = BOOL (WINAPI *)(HWND);
using Fn_SetTaskmanWindow = BOOL (WINAPI *)(HWND);
using Fn_SetShellWindow = BOOL (WINAPI *)(HWND);
using Fn_ChangeWindowMessageFilterEx = BOOL (WINAPI *)(HWND, UINT, DWORD, void*);
using Fn_ChangeWindowMessageFilter = BOOL (WINAPI *)(UINT, DWORD);
using Fn_GetWindowBand = BOOL (WINAPI *)(HWND, PDWORD);
static Fn_GetWindowBand g_realGetWindowBand = nullptr;
static Fn_RegisterShellHookWindow g_realRegisterShellHookWindow = nullptr;
static Fn_DeregisterShellHookWindow g_realDeregisterShellHookWindow = nullptr;
static Fn_SetTaskmanWindow g_realSetTaskmanWindow = nullptr;
static Fn_SetShellWindow g_realSetShellWindow = nullptr;
static Fn_ChangeWindowMessageFilterEx g_realChangeWindowMessageFilterEx = nullptr;
static Fn_ChangeWindowMessageFilter g_realChangeWindowMessageFilter = nullptr;

// Observability only: attribute shell-hook/taskman calls to the module whose IAT
// slot was invoked. Never calls back into the hooked function.
static void Wrp81LogShellHookCaller(const char* apiName, HWND hwnd, BOOL ret, DWORD err, void* callerRaw) {
    const unsigned long long callerAddr = static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(callerRaw));
    char moduleName[96] = {};
    unsigned long long moduleBase = 0;
    Wrp81ResolveAddressModule(callerAddr, moduleName, static_cast<unsigned>(sizeof(moduleName)), &moduleBase);
    char line[384] = {};
    if (Wrp81FormatShellHookCallerLine(apiName, static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(hwnd)),
            ret ? 1 : 0, static_cast<unsigned long>(err), callerAddr, moduleBase, moduleName,
            line, static_cast<unsigned>(sizeof(line))) > 0) {
        std::strcat(line, "\r\n");
        Wrp81LogMessage(line);
    }
}

static BOOL WINAPI Hooked_RegisterShellHookWindow(HWND hwnd) {
    void* const callerRaw = __builtin_return_address(0);
    SetLastError(0);
    const BOOL ret = g_realRegisterShellHookWindow ? g_realRegisterShellHookWindow(hwnd) : FALSE;
    const DWORD err = GetLastError();
    char line[256] = {};
    if (Wrp81FormatRegisterShellHookWindowLine((unsigned long long)(uintptr_t)hwnd, ret ? 1 : 0, (unsigned long)err, line, (unsigned)sizeof(line)) > 0) {
        std::strcat(line, "\r\n");
        Wrp81LogMessage(line);
    }
    Wrp81LogShellHookCaller("RegisterShellHookWindow", hwnd, ret, err, callerRaw);
    SetLastError(err);
    return ret;
}

static BOOL WINAPI Hooked_DeregisterShellHookWindow(HWND hwnd) {
    SetLastError(0);
    const BOOL ret = g_realDeregisterShellHookWindow ? g_realDeregisterShellHookWindow(hwnd) : FALSE;
    const DWORD err = GetLastError();
    char line[256] = {};
    const int n = std::snprintf(line, sizeof(line), "wrp81: shellhook DeregisterShellHookWindow hwnd=0x%016llX ret=%d err=%lu\r\n",
        (unsigned long long)(uintptr_t)hwnd, ret ? 1 : 0, (unsigned long)err);
    if (n > 0) Wrp81LogMessage(line);
    SetLastError(err);
    return ret;
}

static BOOL WINAPI Hooked_SetTaskmanWindow(HWND hwnd) {
    void* const callerRaw = __builtin_return_address(0);
    SetLastError(0);
    const BOOL ret = g_realSetTaskmanWindow ? g_realSetTaskmanWindow(hwnd) : FALSE;
    const DWORD err = GetLastError();
    char line[256] = {};
    if (Wrp81FormatSetTaskmanWindowLine((unsigned long long)(uintptr_t)hwnd, ret ? 1 : 0, (unsigned long)err, line, (unsigned)sizeof(line)) > 0) {
        std::strcat(line, "\r\n");
        Wrp81LogMessage(line);
    }
    Wrp81LogShellHookCaller("SetTaskmanWindow", hwnd, ret, err, callerRaw);
    SetLastError(err);
    return ret;
}

static BOOL WINAPI Hooked_SetShellWindow(HWND hwnd) {
    SetLastError(0);
    const BOOL ret = g_realSetShellWindow ? g_realSetShellWindow(hwnd) : FALSE;
    const DWORD err = GetLastError();
    char line[256] = {};
    const int n = std::snprintf(line, sizeof(line), "wrp81: shellwindow SetShellWindow hwnd=0x%016llX ret=%d err=%lu\r\n",
        (unsigned long long)(uintptr_t)hwnd, ret ? 1 : 0, (unsigned long)err);
    if (n > 0) Wrp81LogMessage(line);
    SetLastError(err);
    return ret;
}

// Observability only: logs the caller RVA plus the observed band for every
// GetWindowBand call. Calls the real API unchanged and returns its result.
// This witnesses the taskband shellhook band gate (explorer.exe+0x1890) and the
// initial EnumWindows population path (explorer.exe+0x35190) without altering
// any argument, return value, or call path.
static BOOL WINAPI Hooked_GetWindowBand(HWND hwnd, PDWORD band) {
    void* const callerRaw = __builtin_return_address(0);
    DWORD localBand = 0xFFFFFFFFul;
    PDWORD out = band != nullptr ? band : &localBand;
    SetLastError(0);
    const BOOL ret = g_realGetWindowBand ? g_realGetWindowBand(hwnd, out) : FALSE;
    const DWORD err = GetLastError();
    char moduleName[96] = {};
    unsigned long long moduleBase = 0;
    const unsigned long long callerAddr =
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(callerRaw));
    Wrp81ResolveAddressModule(callerAddr, moduleName,
        static_cast<unsigned>(sizeof(moduleName)), &moduleBase);
    const unsigned long long callerRva =
        moduleBase != 0 && callerAddr >= moduleBase ? callerAddr - moduleBase : 0;
    char line[256] = {};
    if (Wrp81FormatWindowBandLine(callerRva,
            moduleName[0] != '\0' ? moduleName : "?",
            static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(hwnd)),
            ret ? 1 : 0, ret ? static_cast<long long>(*out) : -1LL,
            line, static_cast<unsigned>(sizeof(line))) > 0) {
        std::strcat(line, "\r\n");
        Wrp81LogMessage(line);
    }
    SetLastError(err);
    return ret;
}

static BOOL WINAPI Hooked_ChangeWindowMessageFilterEx(HWND hwnd, UINT msg, DWORD action, void* pChangeFilterStruct) {
    SetLastError(0);
    const BOOL ret = g_realChangeWindowMessageFilterEx ? g_realChangeWindowMessageFilterEx(hwnd, msg, action, pChangeFilterStruct) : FALSE;
    const DWORD err = GetLastError();
    char line[320] = {};
    if (Wrp81FormatChangeWindowMessageFilterExLine((unsigned long long)(uintptr_t)hwnd, (unsigned int)msg, (unsigned long)action, ret ? 1 : 0, (unsigned long)err, line, (unsigned)sizeof(line)) > 0) {
        std::strcat(line, "\r\n");
        Wrp81LogMessage(line);
    }
    SetLastError(err);
    return ret;
}

static BOOL WINAPI Hooked_ChangeWindowMessageFilter(UINT msg, DWORD action) {
    SetLastError(0);
    const BOOL ret = g_realChangeWindowMessageFilter ? g_realChangeWindowMessageFilter(msg, action) : FALSE;
    const DWORD err = GetLastError();
    char line[256] = {};
    const int n = std::snprintf(line, sizeof(line), "wrp81: cwmf ChangeWindowMessageFilter msg=0x%08X action=%lu ret=%d err=%lu\r\n",
        (unsigned int)msg, (unsigned long)action, ret ? 1 : 0, (unsigned long)err);
    if (n > 0) Wrp81LogMessage(line);
    SetLastError(err);
    return ret;
}

static void Wrp81ProbeModuleShellHookIat(HMODULE module, const char* moduleName, bool patchGetProcAddress) {
    if (module == nullptr || moduleName == nullptr) return;
    auto probeOne = [&](const char* apiName, void* hook, void** realStore) {
        void* previous = nullptr;
        const BOOL ok = PatchImport(module, nullptr, apiName, 0, false, hook, &previous);
        if (ok && previous != nullptr && realStore != nullptr && *realStore == nullptr) {
            if (previous != hook) {
                *realStore = previous;
            }
        }
        char line[256] = {};
        if (Wrp81FormatModuleIatStatusLine(moduleName, apiName, ok ? 1 : 0, line, (unsigned)sizeof(line)) > 0) {
            std::strcat(line, "\r\n");
            Wrp81LogMessage(line);
        }
    };
    probeOne("RegisterShellHookWindow", reinterpret_cast<void*>(&Hooked_RegisterShellHookWindow), reinterpret_cast<void**>(&g_realRegisterShellHookWindow));
    probeOne("DeregisterShellHookWindow", reinterpret_cast<void*>(&Hooked_DeregisterShellHookWindow), reinterpret_cast<void**>(&g_realDeregisterShellHookWindow));
    probeOne("SetTaskmanWindow", reinterpret_cast<void*>(&Hooked_SetTaskmanWindow), reinterpret_cast<void**>(&g_realSetTaskmanWindow));
    // GetTaskmanWindow/SetShellWindowEx intentionally not IAT-patched here (no matching-signature wrapper); covered by GetProcAddress name logging.
    probeOne("SetShellWindow", reinterpret_cast<void*>(&Hooked_SetShellWindow), reinterpret_cast<void**>(&g_realSetShellWindow));
    probeOne("ChangeWindowMessageFilter", reinterpret_cast<void*>(&Hooked_ChangeWindowMessageFilter), reinterpret_cast<void**>(&g_realChangeWindowMessageFilter));

    if (patchGetProcAddress) {
        void* previous = nullptr;
        const BOOL ok = PatchImport(module, nullptr, "GetProcAddress", 0, false,
            reinterpret_cast<void*>(&Wrp81CreateWindowInBandProcAddressShim), &previous);
        if (ok && previous != nullptr && previous != reinterpret_cast<void*>(&Wrp81CreateWindowInBandProcAddressShim)) {
            Wrp81StoreRealGetProcAddress(previous);
        }
        char line[256] = {};
        if (Wrp81FormatModuleIatStatusLine(moduleName, "GetProcAddress", ok ? 1 : 0, line, (unsigned)sizeof(line)) > 0) {
            std::strcat(line, "\r\n");
            Wrp81LogMessage(line);
        }
    }
}

extern "C" int WINAPI Wrp81FormatTwinuiLoopHoldUpLine(
    unsigned long long r13,
    unsigned int off,
    unsigned long long elementPtr,
    int elementReadable,
    unsigned long long vptr,
    int vptrReadable,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-loop-holdup this=0x%016llX off=0x%08X elem=0x%016llX elemReadable=%d vptr=0x%016llX vptrReadable=%d action=skip",
        r13, off, elementPtr, elementReadable ? 1 : 0, vptr, vptrReadable ? 1 : 0);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopContextShouldLog(int inRange, int r13NonTrivial, int arrayReadable) {
    if (inRange) return TRUE;
    if (r13NonTrivial) return TRUE;
    if (arrayReadable) return TRUE;
    return FALSE;
}

extern "C" int WINAPI Wrp81FormatTwinuiLoopContextLine(
    unsigned long long r13,
    unsigned int off,
    int inRange,
    int beginReadable,
    unsigned long long beginPtr,
    int endReadable,
    unsigned long long endPtr,
    unsigned long long slotRva,
    unsigned long long slotValue,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    char beginBuf[32] = {};
    char endBuf[32] = {};
    if (beginReadable) std::snprintf(beginBuf, sizeof(beginBuf), "0x%016llX", beginPtr);
    else std::snprintf(beginBuf, sizeof(beginBuf), "?");
    if (endReadable) std::snprintf(endBuf, sizeof(endBuf), "0x%016llX", endPtr);
    else std::snprintf(endBuf, sizeof(endBuf), "?");
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-loop-context this=0x%016llX off=0x%08X inRange=%d begin=%s end=%s slotRva=0x%016llX slot=0x%016llX",
        r13, off, inRange ? 1 : 0, beginBuf, endBuf, slotRva, slotValue);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" BOOL WINAPI Wrp81TwinuiThreadAttachShouldArmDr0(int probeArmed, unsigned long long target) {
    return (probeArmed != 0 && target != 0) ? TRUE : FALSE;
}

extern "C" int WINAPI Wrp81FormatTwinuiThreadArmSummary(long newThreadsArmed, long dr0Failures, int guardArmed, char* out, unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-thread-arm newThreadsArmed=%ld dr0Failures=%ld guardArmed=%d",
        newThreadsArmed, dr0Failures, guardArmed ? 1 : 0);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" int WINAPI Wrp81FormatTwinuiR13CandidateLine(unsigned long long r13, unsigned int off, int inRange, int beginReadable, unsigned long long beginPtr, int endReadable, unsigned long long endPtr, char* out, unsigned int outCap);

static LONG g_twinuiR13CandidateLogs = 0;

static LONG g_twinuiThreadAttachArmed = 0;
static LONG g_twinuiThreadAttachDr0Failures = 0;
static LONG g_twinuiThreadAttachLogs = 0;
static LONG g_twinuiLoopProbeArmedState = 0;

static LONG g_twinuiLoopContextLogs = 0;

static LONG g_twinuiLoopHoldUpLogs = 0;

// Temporary compatibility hold-up guard (not a claimed root-cause fix):
// when the in-range twinui loop probe observes a clearly bad element/vptr at
// +0x3BBCC, skip the element (rsi+=8, rip=loop-top) to keep the shell alive.
static bool Wrp81TryTwinuiLoopHoldUp(_EXCEPTION_POINTERS* info, uintptr_t base, unsigned int off, bool inRange) noexcept {
    if (!inRange || info == nullptr || info->ContextRecord == nullptr) return false;
    const unsigned long long r13 = static_cast<unsigned long long>(info->ContextRecord->R13);
    const unsigned long long elementPtr = static_cast<unsigned long long>(info->ContextRecord->Rcx);
    unsigned long long vptr = 0;
    int vptrReadable = 0;
    SIZE_T got = 0;
    if (elementPtr != 0 && ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(elementPtr)),
            &vptr, sizeof(vptr), &got) && got == sizeof(vptr)) {
        vptrReadable = 1;
    }
    // elementReadable: we could read the vptr slot; treat readable vptr memory as elementReadable.
    const int elementReadable = vptrReadable ? 1 : 0;
    if (Wrp81TwinuiLoopElementShouldSkip(1, elementPtr, elementReadable, vptrReadable, vptr) != TRUE) {
        return false;
    }
    if (g_twinuiLoopHoldUpLogs < 8) {
        const LONG nlog = InterlockedIncrement(&g_twinuiLoopHoldUpLogs) - 1;
        if (nlog < 8) {
            char line[320] = {};
            const int n = Wrp81FormatTwinuiLoopHoldUpLine(r13, off, elementPtr, elementReadable, vptr, vptrReadable, line, static_cast<unsigned int>(sizeof(line)));
            if (n > 0) {
                char outLine[360] = {};
                std::snprintf(outLine, sizeof(outLine), "%s\r\n", line);
                Wrp81LogMessage(outLine);
            }
        } else {
            InterlockedDecrement(&g_twinuiLoopHoldUpLogs);
        }
    }
    // Skip bad element: advance cursor and restart loop compare.
    info->ContextRecord->Rsi = info->ContextRecord->Rsi + 8;
    info->ContextRecord->Rip = static_cast<DWORD64>(base + 0x3BBC0u);
    return true;
}

static void Wrp81LogTwinuiLoopContextIfInteresting(
    unsigned long long r13, unsigned int off, int inRange,
    int beginReadable, unsigned long long beginPtr,
    int endReadable, unsigned long long endPtr) noexcept {
    if (g_twinuiLoopContextLogs >= 8) return;
    const int r13NonTrivial = (Wrp81TwinuiLoopR13IsNonTrivialCanonical(r13) == TRUE) ? 1 : 0;
    const int arrayReadable = (beginReadable && endReadable) ? 1 : 0;
    if (Wrp81TwinuiLoopContextShouldLog(inRange, r13NonTrivial, arrayReadable) != TRUE) return;
    const LONG nlog = InterlockedIncrement(&g_twinuiLoopContextLogs) - 1;
    if (nlog >= 8) {
        InterlockedDecrement(&g_twinuiLoopContextLogs);
        return;
    }
    // Known .data slot context (twinui.pcshell.dll): RVA 0xB6ADD8 -> 0x18003BA70
    const unsigned long long slotRva = 0x00000000000B6ADD8ull;
    unsigned long long slotValue = 0x000000018003BA70ull;
    HMODULE mod = GetModuleHandleW(L"twinui.pcshell.dll");
    if (mod != nullptr) {
        const unsigned long long base = static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(mod));
        const unsigned long long slotAddr = base + slotRva;
        unsigned long long readVal = 0;
        SIZE_T got = 0;
        if (ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(slotAddr)),
                &readVal, sizeof(readVal), &got) && got == sizeof(readVal)) {
            slotValue = readVal;
        }
    }
    char line[420] = {};
    const int n = Wrp81FormatTwinuiLoopContextLine(r13, off, inRange,
        beginReadable, beginPtr, endReadable, endPtr,
        slotRva, slotValue, line, static_cast<unsigned int>(sizeof(line)));
    if (n > 0) {
        char outLine[460] = {};
        std::snprintf(outLine, sizeof(outLine), "%s\r\n", line);
        Wrp81LogMessage(outLine);
    }
}

static void Wrp81LogTwinuiR13CandidateIfNonTrivial(unsigned long long r13, unsigned int off, int inRange) noexcept {
    if (g_twinuiR13CandidateLogs >= 8) return;
    if (Wrp81TwinuiLoopR13IsNonTrivialCanonical(r13) != TRUE) return;
    unsigned long long beginPtr = 0;
    unsigned long long endPtr = 0;
    int beginReadable = 0;
    int endReadable = 0;
    SIZE_T got = 0;
    const unsigned long long beginAddr = r13 + 0x120ull;
    const unsigned long long endAddr = r13 + 0x128ull;
    if (ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(beginAddr)),
            &beginPtr, sizeof(beginPtr), &got) && got == sizeof(beginPtr)) {
        beginReadable = 1;
    }
    got = 0;
    if (ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(endAddr)),
            &endPtr, sizeof(endPtr), &got) && got == sizeof(endPtr)) {
        endReadable = 1;
    }
    const LONG nlog = InterlockedIncrement(&g_twinuiR13CandidateLogs) - 1;
    if (nlog >= 8) {
        InterlockedDecrement(&g_twinuiR13CandidateLogs);
        return;
    }
    char line[320] = {};
    const int n = Wrp81FormatTwinuiR13CandidateLine(r13, off, inRange, beginReadable, beginPtr, endReadable, endPtr, line, static_cast<unsigned int>(sizeof(line)));
    if (n > 0) {
        char outLine[360] = {};
        std::snprintf(outLine, sizeof(outLine), "%s\r\n", line);
        Wrp81LogMessage(outLine);
    }
}

static void Wrp81LogTwinuiLoopArraySampleIfPopulated(unsigned long long r13,
    unsigned long long beginPtr, unsigned long long endPtr, int beginReadable, int endReadable) noexcept {
    if (g_twinuiLoopArraySampleLogs >= 8) return;
    long long elems = -1;
    if (Wrp81TwinuiLoopArrayRangePlausible(beginReadable, endReadable, beginPtr, endPtr, &elems) != TRUE) return;
    if (elems <= 0) return;
    const unsigned int want = (elems > 4) ? 4u : static_cast<unsigned int>(elems);
    unsigned long long elemPtrs[4] = {};
    int elemPtrReadableArr[4] = {};
    unsigned long long vptrsArr[4] = {};
    int vptrReadableArr[4] = {};
    for (unsigned int i = 0; i < want; ++i) {
        const unsigned long long slotAddr = beginPtr + (static_cast<unsigned long long>(i) * 8ull);
        SIZE_T got = 0;
        if (ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(slotAddr)),
                &elemPtrs[i], sizeof(elemPtrs[i]), &got) && got == sizeof(elemPtrs[i])) {
            elemPtrReadableArr[i] = 1;
            unsigned long long vp = 0;
            SIZE_T got2 = 0;
            if (elemPtrs[i] != 0 && ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(elemPtrs[i])),
                    &vp, sizeof(vp), &got2) && got2 == sizeof(vp)) {
                vptrsArr[i] = vp;
                vptrReadableArr[i] = 1;
            }
        }
    }
    const LONG nlog = InterlockedIncrement(&g_twinuiLoopArraySampleLogs) - 1;
    if (nlog >= 8) {
        InterlockedDecrement(&g_twinuiLoopArraySampleLogs);
        return;
    }
    char line[700] = {};
    const int m = Wrp81FormatTwinuiLoopArraySample(r13, beginPtr, endPtr, elems, want,
        elemPtrs, elemPtrReadableArr, vptrsArr, vptrReadableArr, line, static_cast<unsigned int>(sizeof(line)));
    if (m > 0) {
        char outLine[760] = {};
        std::snprintf(outLine, sizeof(outLine), "%s\r\n", line);
        Wrp81LogMessage(outLine);
    }
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopR13IsNonTrivialCanonical(unsigned long long r13) {
    const unsigned long long userMax = 0x0000800000000000ull;
    if (r13 < 0x00010000ull) return FALSE;
    if (r13 >= userMax) return FALSE;
    return TRUE;
}

extern "C" int WINAPI Wrp81FormatTwinuiR13CandidateLine(
    unsigned long long r13,
    unsigned int off,
    int inRange,
    int beginReadable,
    unsigned long long beginPtr,
    int endReadable,
    unsigned long long endPtr,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    char beginBuf[32] = {};
    char endBuf[32] = {};
    if (beginReadable) std::snprintf(beginBuf, sizeof(beginBuf), "0x%016llX", beginPtr);
    else std::snprintf(beginBuf, sizeof(beginBuf), "?");
    if (endReadable) std::snprintf(endBuf, sizeof(endBuf), "0x%016llX", endPtr);
    else std::snprintf(endBuf, sizeof(endBuf), "?");
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-r13-candidate r13=0x%016llX off=0x%08X inRange=%d begin=%s end=%s",
        r13, off, inRange ? 1 : 0, beginBuf, endBuf);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" int WINAPI Wrp81FormatTwinuiLoopProbeEx(
    unsigned int ripOff,
    unsigned long long rcxReg,
    unsigned long long raxReg,
    unsigned long long vptr,
    int vptrReadable,
    unsigned long long rsiReg,
    unsigned long long r12Reg,
    unsigned long long r13Reg,
    unsigned int r14d,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) return -1;
    out[0] = '\0';
    const int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: twinui-loop off=0x%08X rcx=0x%016llX rax=0x%016llX "
        "vptr=0x%016llX vptrReadable=%d "
        "rsi=0x%016llX r12=0x%016llX r13=0x%016llX r14d=0x%08X",
        ripOff, rcxReg, raxReg, vptr, vptrReadable ? 1 : 0, rsiReg, r12Reg, r13Reg, r14d);
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    return n;
}

extern "C" BOOL WINAPI Wrp81TwinuiLoopProbeExpectedBytes(
    const unsigned char* bytes, unsigned int len) {
    static const unsigned char kExpected[] = {
        0x49,0x3B,0xF4,             // cmp %r12,%rsi
        0x0F,0x84,0x0E,0x01,0x00,0x00, // je 0x...bcd7
        0x48,0x8B,0x0E,             // mov (%rsi),%rcx
        0x48,0x8B,0x01              // mov (%rcx),%rax
    };
    if (bytes == nullptr || len < sizeof(kExpected)) return FALSE;
    return std::memcmp(bytes, kExpected, sizeof(kExpected)) == 0 ? TRUE : FALSE;
}

extern "C" int WINAPI Wrp81FormatCrashVehContextEx(
    unsigned long code,
    const char* moduleName,
    unsigned long long moduleOffset,
    unsigned long long rip,
    unsigned long long rsp,
    unsigned long long rcxReg,
    unsigned long long raxReg,
    unsigned long long rsiReg,
    unsigned long long r12Reg,
    unsigned long long r13Reg,
    unsigned int r14d,
    const unsigned long long* stackWords,
    unsigned int stackWordCount,
    char* out,
    unsigned int outCap) {
    if (out == nullptr || outCap == 0) {
        return -1;
    }
    out[0] = '\0';
    if (moduleName == nullptr || moduleName[0] == '\0') {
        moduleName = "<unknown>";
    }
    int n = std::snprintf(out, static_cast<size_t>(outCap),
        "wrp81: veh code=0x%08lX mod=%s+0x%llX rip=0x%016llX rsp=0x%016llX "
        "rcx=0x%016llX rax=0x%016llX rsi=0x%016llX r12=0x%016llX r13=0x%016llX r14d=0x%08X",
        static_cast<unsigned long>(code),
        moduleName,
        static_cast<unsigned long long>(moduleOffset),
        static_cast<unsigned long long>(rip),
        static_cast<unsigned long long>(rsp),
        static_cast<unsigned long long>(rcxReg),
        static_cast<unsigned long long>(raxReg),
        static_cast<unsigned long long>(rsiReg),
        static_cast<unsigned long long>(r12Reg),
        static_cast<unsigned long long>(r13Reg),
        static_cast<unsigned int>(r14d));
    if (n < 0 || static_cast<unsigned int>(n) >= outCap) {
        out[outCap - 1] = '\0';
        return -1;
    }
    const unsigned int maxWords = (stackWordCount > 6u) ? 6u : stackWordCount;
    for (unsigned int i = 0; i < maxWords; ++i) {
        const unsigned long long v = (stackWords != nullptr) ? stackWords[i] : 0ull;
        const int m = std::snprintf(out + n, static_cast<size_t>(outCap - static_cast<unsigned int>(n)),
            " stk[%u]=0x%016llX", i, v);
        if (m < 0 || static_cast<unsigned int>(m) >= (outCap - static_cast<unsigned int>(n))) {
            out[outCap - 1] = '\0';
            return -1;
        }
        n += m;
    }
    return n;
}

static void Wrp81LogCrashExceptionPointers(const char* source, _EXCEPTION_POINTERS* info) noexcept {
    static LONG s_seen = 0;
    if (info == nullptr || info->ExceptionRecord == nullptr || info->ContextRecord == nullptr) {
        return;
    }
    const DWORD code = info->ExceptionRecord->ExceptionCode;
    const LONG seen = InterlockedIncrement(&s_seen) - 1;
    if (!Wrp81VehShouldCaptureCrash(static_cast<unsigned long>(code),
            static_cast<unsigned int>(seen), 4u)) {
        return;
    }

    const unsigned long long rip = static_cast<unsigned long long>(info->ContextRecord->Rip);
    const unsigned long long rsp = static_cast<unsigned long long>(info->ContextRecord->Rsp);

    char modName[128] = "<unknown>";
    unsigned long long modOff = rip;
    HMODULE mod = nullptr;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(static_cast<uintptr_t>(rip)), &mod) && mod != nullptr) {
        char path[MAX_PATH] = {};
        const DWORD n = GetModuleFileNameA(mod, path, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            const char* base = path;
            for (const char* p = path; *p; ++p) {
                if (*p == '\\' || *p == '/') base = p + 1;
            }
            std::snprintf(modName, sizeof(modName), "%s", base);
        }
        const auto baseAddr = reinterpret_cast<unsigned long long>(mod);
        if (rip >= baseAddr) modOff = rip - baseAddr;
    }

    unsigned long long stackWords[6] = {};
    unsigned int stackCount = 0;
    for (unsigned int i = 0; i < 6u; ++i) {
        unsigned long long v = 0;
        SIZE_T got = 0;
        const auto addr = reinterpret_cast<LPCVOID>(
            static_cast<uintptr_t>(rsp + (static_cast<unsigned long long>(i) * 8ull)));
        if (ReadProcessMemory(GetCurrentProcess(), addr, &v, sizeof(v), &got) && got == sizeof(v)) {
            stackWords[stackCount++] = v;
        } else {
            break;
        }
    }

    char line[1024] = {};
    const int n = Wrp81FormatCrashVehContextEx(
        static_cast<unsigned long>(code),
        modName,
        modOff,
        rip,
        rsp,
        static_cast<unsigned long long>(info->ContextRecord->Rcx),
        static_cast<unsigned long long>(info->ContextRecord->Rax),
        static_cast<unsigned long long>(info->ContextRecord->Rsi),
        static_cast<unsigned long long>(info->ContextRecord->R12),
        static_cast<unsigned long long>(info->ContextRecord->R13),
        static_cast<unsigned int>(info->ContextRecord->R14),
        stackWords,
        stackCount,
        line,
        static_cast<unsigned int>(sizeof(line)));
    if (n > 0) {
        char outLine[1150] = {};
        std::snprintf(outLine, sizeof(outLine), "%s [src=%s]\r\n",
            line, (source != nullptr) ? source : "?");
        Wrp81LogMessage(outLine);
    }
}

static LONG g_twinuiLoopProbeLogs = 0;
static LONG g_twinuiGuardTripwireSampleLogs = 0;
static LONG g_twinuiGuardTripwireTotalHits = 0;
static LONG g_twinuiGuardTripwireOutOfRangeHits = 0;
static LONG g_twinuiGuardTripwireRearms = 0;
static LONG g_twinuiLoopProbeSummaryLogs = 0;
static uintptr_t g_twinuiLoopProbeTarget = 0; // base+0x3BBCC anchor (also used to compute base)
static uintptr_t g_twinuiLoopProbePageBase = 0;
static LONG g_twinuiLoopProbeNeedRearmGuard = 0;
extern "C" BOOL WINAPI Wrp81InstallTwinuiLoopProbe(HMODULE module) noexcept;
static int Wrp81ArmTwinuiLoopProbeAllThreads(uintptr_t target) noexcept;

static void Wrp81TwinuiLoopProbeLog(_EXCEPTION_POINTERS* info, unsigned int ripOff) noexcept {
    if (info == nullptr || info->ContextRecord == nullptr) return;
    const LONG n = InterlockedIncrement(&g_twinuiLoopProbeLogs) - 1;
    if (n >= 8) return;
    const unsigned long long rcxReg = static_cast<unsigned long long>(info->ContextRecord->Rcx);
    unsigned long long vptr = 0;
    int readable = 0;
    if (rcxReg != 0) {
        SIZE_T got = 0;
        if (ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(rcxReg)),
                &vptr, sizeof(vptr), &got) && got == sizeof(vptr)) {
            readable = 1;
        }
    }
    char line[420] = {};
    const int m = Wrp81FormatTwinuiLoopProbeEx(
        ripOff,
        rcxReg,
        static_cast<unsigned long long>(info->ContextRecord->Rax),
        vptr, readable,
        static_cast<unsigned long long>(info->ContextRecord->Rsi),
        static_cast<unsigned long long>(info->ContextRecord->R12),
        static_cast<unsigned long long>(info->ContextRecord->R13),
        static_cast<unsigned int>(info->ContextRecord->R14),
        line, static_cast<unsigned int>(sizeof(line)));
    if (m > 0) {
        char outLine[460] = {};
        std::snprintf(outLine, sizeof(outLine), "%s\r\n", line);
        Wrp81LogMessage(outLine);
    }
}

static LONG WINAPI Wrp81TwinuiCrashVeh(_EXCEPTION_POINTERS* info) noexcept {
    // Proactive loop probe: DR0 hw breakpoint + PAGE_GUARD tripwire for new threads.
    if (info != nullptr && info->ExceptionRecord != nullptr && info->ContextRecord != nullptr) {
        const DWORD code = info->ExceptionRecord->ExceptionCode;
        const uintptr_t target = g_twinuiLoopProbeTarget;
        const uintptr_t pageBase = g_twinuiLoopProbePageBase;
        if (target != 0) {
            if (code == STATUS_SINGLE_STEP) {
                const uintptr_t rip = static_cast<uintptr_t>(info->ContextRecord->Rip);
                const uintptr_t base = target - 0x3BBCCu;
                const unsigned int off = (rip >= base) ? static_cast<unsigned int>(rip - base) : 0xFFFFFFFFu;
                const bool dr0Hit = Wrp81Dr6IsDr0Hit(info->ContextRecord->Dr6) == TRUE;
                const bool inRange = Wrp81TwinuiLoopProbeOffsetInRange(off) == TRUE;
                if (dr0Hit || inRange) {
                    if (g_twinuiLoopProbeLogs < 8) {
                        Wrp81TwinuiLoopProbeLog(info, off);
                    }
                    // Temporary hold-up guard: skip clearly bad element/vptr in the in-range loop.
                    if (Wrp81TryTwinuiLoopHoldUp(info, base, off, inRange)) {
                        info->ContextRecord->Dr0 = 0;
                        info->ContextRecord->Dr7 = Wrp81Dr7DisableLocalDr0(info->ContextRecord->Dr7);
                        info->ContextRecord->Dr6 &= ~(1ull);
                        // Keep observing after temporary skip: single-step then re-arm PAGE_GUARD.
                        const bool rearm = Wrp81TwinuiLoopHoldUpShouldRearmGuard(1) == TRUE;
                        if (rearm) {
                            info->ContextRecord->EFlags |= 0x100u; // TF
                            InterlockedExchange(&g_twinuiLoopProbeNeedRearmGuard, 1);
                        } else {
                            info->ContextRecord->EFlags |= 0x10000u; // RF
                            InterlockedExchange(&g_twinuiLoopProbeNeedRearmGuard, 0);
                        }
                        return EXCEPTION_CONTINUE_EXECUTION;
                    }
                    if (g_twinuiLoopProbeSummaryLogs < 12) {
                        InterlockedIncrement(&g_twinuiLoopProbeSummaryLogs);
                        const unsigned long long r13 = static_cast<unsigned long long>(info->ContextRecord->R13);
                        unsigned long long beginPtr = 0;
                        unsigned long long endPtr = 0;
                        int beginReadable = 0;
                        int endReadable = 0;
                        SIZE_T got = 0;
                        if (r13 != 0 && ReadProcessMemory(GetCurrentProcess(),
                                reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(r13 + 0x120ull)),
                                &beginPtr, sizeof(beginPtr), &got) && got == sizeof(beginPtr)) {
                            beginReadable = 1;
                        }
                        got = 0;
                        if (r13 != 0 && ReadProcessMemory(GetCurrentProcess(),
                                reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(r13 + 0x128ull)),
                                &endPtr, sizeof(endPtr), &got) && got == sizeof(endPtr)) {
                            endReadable = 1;
                        }
                        char sline[420] = {};
                        const int sn = Wrp81FormatTwinuiLoopProbeSummary(
                            static_cast<long>(g_twinuiGuardTripwireTotalHits),
                            static_cast<long>(g_twinuiGuardTripwireOutOfRangeHits),
                            static_cast<long>(g_twinuiGuardTripwireRearms),
                            static_cast<long>(g_twinuiLoopProbeLogs),
                            r13, beginPtr, endPtr, beginReadable, endReadable,
                            sline, static_cast<unsigned int>(sizeof(sline)));
                        if (sn > 0) {
                            char sout[460] = {};
                            std::snprintf(sout, sizeof(sout), "%s\r\n", sline);
                            Wrp81LogMessage(sout);
                        }
                        Wrp81LogTwinuiLoopArraySampleIfPopulated(r13, beginPtr, endPtr, beginReadable, endReadable);
                        Wrp81LogTwinuiR13CandidateIfNonTrivial(r13, static_cast<unsigned int>(rip - base), 1);
                        Wrp81LogTwinuiLoopContextIfInteresting(r13, static_cast<unsigned int>(rip - base), 1, beginReadable, beginPtr, endReadable, endPtr);
                    }
                    // disarm DR0 for this thread to avoid infinite breakpoint loop
                    info->ContextRecord->Dr0 = 0;
                    info->ContextRecord->Dr7 = Wrp81Dr7DisableLocalDr0(info->ContextRecord->Dr7);
                    info->ContextRecord->Dr6 &= ~(1ull); // clear B0
                    info->ContextRecord->EFlags |= 0x10000u; // RF: resume past breakpoint once
                    InterlockedExchange(&g_twinuiLoopProbeNeedRearmGuard, 0);
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
                // Tripwire follow-up: re-arm PAGE_GUARD after one-step so new threads can be armed.
                if (InterlockedCompareExchange(&g_twinuiLoopProbeNeedRearmGuard, 0, 1) == 1) {
                    if (pageBase != 0 && g_twinuiLoopProbeLogs < 8) {
                        DWORD oldProt = 0;
                        if (VirtualProtect(reinterpret_cast<LPVOID>(pageBase), 0x1000, PAGE_EXECUTE_READ | PAGE_GUARD, &oldProt)) {
                            InterlockedIncrement(&g_twinuiGuardTripwireRearms);
                        }
                    }
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            } else if (code == STATUS_GUARD_PAGE_VIOLATION && pageBase != 0) {
                const uintptr_t rip = static_cast<uintptr_t>(info->ContextRecord->Rip);
                if (Wrp81TwinuiLoopProbeIsGuardTripwireHit(code, static_cast<unsigned long long>(rip),
                        static_cast<unsigned long long>(pageBase), 0x1000ull) == TRUE) {
                    InterlockedIncrement(&g_twinuiGuardTripwireTotalHits);
                    const uintptr_t base = target - 0x3BBCCu;
                    const unsigned int off = (rip >= base) ? static_cast<unsigned int>(rip - base) : 0xFFFFFFFFu;
                    const BOOL inRange = Wrp81TwinuiLoopProbeOffsetInRange(off);
                    if (inRange != TRUE) {
                        InterlockedIncrement(&g_twinuiGuardTripwireOutOfRangeHits);
                    }
                    const LONG inRangeLogs = g_twinuiLoopProbeLogs;
                    const LONG outSampleLogs = g_twinuiGuardTripwireSampleLogs;
                    if (Wrp81TwinuiLoopProbeShouldLogGuardTripwire(inRange ? 1 : 0, inRangeLogs, 8, outSampleLogs, 4) == TRUE) {
                        const LONG logIndex = inRange ? InterlockedIncrement(&g_twinuiLoopProbeLogs) - 1
                                                      : InterlockedIncrement(&g_twinuiGuardTripwireSampleLogs) - 1;
                        const unsigned long long rcxReg = static_cast<unsigned long long>(info->ContextRecord->Rcx);
                        unsigned long long vptr = 0;
                        int readable = 0;
                        if (rcxReg != 0) {
                            SIZE_T got = 0;
                            if (ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(rcxReg)),
                                    &vptr, sizeof(vptr), &got) && got == sizeof(vptr)) {
                                readable = 1;
                            }
                        }
                        char line[480] = {};
                        const int m = Wrp81FormatTwinuiGuardTripwireHit(
                            static_cast<unsigned long long>(rip), off, inRange ? 1 : 0, static_cast<long>(logIndex),
                            rcxReg, static_cast<unsigned long long>(info->ContextRecord->Rax),
                            vptr, readable,
                            static_cast<unsigned long long>(info->ContextRecord->Rsi),
                            static_cast<unsigned long long>(info->ContextRecord->R12),
                            static_cast<unsigned long long>(info->ContextRecord->R13),
                            static_cast<unsigned int>(info->ContextRecord->R14),
                            line, static_cast<unsigned int>(sizeof(line)));
                        if (m > 0) {
                            char outLine[520] = {};
                            std::snprintf(outLine, sizeof(outLine), "%s\r\n", line);
                            Wrp81LogMessage(outLine);
                        }
                        if (g_twinuiLoopProbeSummaryLogs < 12) {
                            InterlockedIncrement(&g_twinuiLoopProbeSummaryLogs);
                            const unsigned long long r13 = static_cast<unsigned long long>(info->ContextRecord->R13);
                            unsigned long long beginPtr = 0;
                            unsigned long long endPtr = 0;
                            int beginReadable = 0;
                            int endReadable = 0;
                            SIZE_T got = 0;
                            if (r13 != 0 && ReadProcessMemory(GetCurrentProcess(),
                                    reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(r13 + 0x120ull)),
                                    &beginPtr, sizeof(beginPtr), &got) && got == sizeof(beginPtr)) {
                                beginReadable = 1;
                            }
                            got = 0;
                            if (r13 != 0 && ReadProcessMemory(GetCurrentProcess(),
                                    reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(r13 + 0x128ull)),
                                    &endPtr, sizeof(endPtr), &got) && got == sizeof(endPtr)) {
                                endReadable = 1;
                            }
                            char sline[420] = {};
                            const int sn = Wrp81FormatTwinuiLoopProbeSummary(
                                static_cast<long>(g_twinuiGuardTripwireTotalHits),
                                static_cast<long>(g_twinuiGuardTripwireOutOfRangeHits),
                                static_cast<long>(g_twinuiGuardTripwireRearms),
                                static_cast<long>(g_twinuiLoopProbeLogs),
                                r13, beginPtr, endPtr, beginReadable, endReadable,
                                sline, static_cast<unsigned int>(sizeof(sline)));
                            if (sn > 0) {
                                char sout[460] = {};
                                std::snprintf(sout, sizeof(sout), "%s\r\n", sline);
                                Wrp81LogMessage(sout);
                            }
                            Wrp81LogTwinuiLoopArraySampleIfPopulated(r13, beginPtr, endPtr, beginReadable, endReadable);
                            Wrp81LogTwinuiR13CandidateIfNonTrivial(r13, static_cast<unsigned int>(rip - base), 0);
                            Wrp81LogTwinuiLoopContextIfInteresting(r13, static_cast<unsigned int>(rip - base), inRange ? 1 : 0, beginReadable, beginPtr, endReadable, endPtr);
                        }
                    }
                    // Arm DR0 on this (faulting) thread, single-step once, then re-arm guard.
                    // Out-of-range hits still re-arm silently to reach the crash range.
                    info->ContextRecord->Dr0 = static_cast<DWORD64>(target);
                    info->ContextRecord->Dr7 = Wrp81Dr7EnableLocalDr0(info->ContextRecord->Dr7);
                    info->ContextRecord->Dr6 = 0;
                    info->ContextRecord->EFlags |= 0x100u; // TF: one-step then rearm guard
                    // Also arm DR0 on all other threads to close the guard-clear window/race.
                    Wrp81ArmTwinuiLoopProbeAllThreads(target);
                    InterlockedExchange(&g_twinuiLoopProbeNeedRearmGuard, 1);
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
            }
        }
    }

    Wrp81LogCrashExceptionPointers("veh", info);
    return EXCEPTION_CONTINUE_SEARCH;
}

static LONG WINAPI Wrp81CrashUef(_EXCEPTION_POINTERS* info) noexcept {
    Wrp81LogCrashExceptionPointers("uef", info);
    return EXCEPTION_CONTINUE_SEARCH;
}

static int Wrp81ArmTwinuiLoopProbeAllThreads(uintptr_t target) noexcept {
    const DWORD pid = GetCurrentProcessId();
    const DWORD selfTid = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    int armed = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    THREADENTRY32 te = {};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            if (Wrp81TwinuiLoopProbeShouldArmThreadSnapshot(static_cast<unsigned long>(selfTid),
                    static_cast<unsigned long>(te.th32ThreadID)) != TRUE) continue;
            HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                FALSE, te.th32ThreadID);
            if (th == nullptr) continue;
            if (SuspendThread(th) != (DWORD)-1) {
                CONTEXT ctx = {};
                ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                if (GetThreadContext(th, &ctx)) {
                    ctx.Dr0 = static_cast<DWORD64>(target);
                    ctx.Dr7 = Wrp81Dr7EnableLocalDr0(ctx.Dr7);
                    ctx.Dr6 = 0;
                    if (SetThreadContext(th, &ctx)) {
                        armed++;
                    }
                }
                ResumeThread(th);
            }
            CloseHandle(th);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return armed;
}

extern "C" BOOL WINAPI Wrp81InstallTwinuiLoopProbe(HMODULE module) noexcept {
    static LONG state = 0; // 0 untried, 1 installed, 2 in progress, 3 failed
    const LONG prior = InterlockedCompareExchange(&state, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }
    if (module == nullptr) module = GetModuleHandleW(L"twinui.pcshell.dll");
    if (module == nullptr) { InterlockedExchange(&state, 0); return FALSE; }

    const uintptr_t base = reinterpret_cast<uintptr_t>(module);
    const uintptr_t verifyAt = base + 0x3BBC0u; // cmp/je/mov sequence
    const uintptr_t target = base + 0x3BBCCu;   // mov (%rcx),%rax - rcx already loaded from [rsi]
    const unsigned char* bytes = reinterpret_cast<const unsigned char*>(verifyAt);

    // Verify bytes before arming.
    if (!Wrp81TwinuiLoopProbeExpectedBytes(bytes, 15u)) {
        Wrp81LogMessage("wrp81: twinui-loop-probe NOT installed (byte mismatch)\r\n");
        InterlockedExchange(&state, 3);
        return FALSE;
    }

    g_twinuiLoopProbeTarget = target;
    g_twinuiLoopProbePageBase = target & ~(static_cast<uintptr_t>(0xFFF));

    // Arm DR0 on existing threads (best-effort). Skip current thread (armed below).
    const int armed = Wrp81ArmTwinuiLoopProbeAllThreads(target);

    // Arm current thread.
    bool selfArmed = false;
    CONTEXT self = {};
    self.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (GetThreadContext(GetCurrentThread(), &self)) {
        self.Dr0 = static_cast<DWORD64>(target);
        self.Dr7 = Wrp81Dr7EnableLocalDr0(self.Dr7);
        self.Dr6 = 0;
        if (SetThreadContext(GetCurrentThread(), &self)) {
            selfArmed = true;
        }
    }

    // One-page PAGE_GUARD tripwire for threads not armed at snapshot time.
    // On guard hit VEH sets DR0 in that thread, single-steps once, then re-arms guard.
    MEMORY_BASIC_INFORMATION mbi = {};
    DWORD oldProt = 0;
    BOOL guardOk = FALSE;
    if (VirtualQuery(reinterpret_cast<LPCVOID>(g_twinuiLoopProbePageBase), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        guardOk = VirtualProtect(mbi.BaseAddress, 0x1000, (mbi.Protect & 0xFFu) | PAGE_GUARD, &oldProt);
    }

    char line[260] = {};
    std::snprintf(line, sizeof(line), "wrp81: twinui-loop-probe armed (dr0+guard) threads=%d self=%d guard=%d\r\n",
        armed, selfArmed ? 1 : 0, guardOk ? 1 : 0);
    Wrp81LogMessage(line);
    InterlockedExchange(&g_twinuiLoopProbeArmedState, 1);
    InterlockedExchange(&state, 1);
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81InstallTwinuiCrashVeh() noexcept {
    static LONG state = 0; // 0 untried, 1 installed, 2 in progress, 3 failed
    const LONG prior = InterlockedCompareExchange(&state, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }
    void* handle = AddVectoredExceptionHandler(1, &Wrp81TwinuiCrashVeh);
    if (handle == nullptr) {
        Wrp81LogMessage("wrp81: veh twinui-crash install FAILED\r\n");
        InterlockedExchange(&state, 3);
        return FALSE;
    }
    Wrp81LogMessage("wrp81: veh twinui-crash installed\r\n");
    InterlockedExchange(&state, 1);
    return TRUE;
}

extern "C" BOOL WINAPI Wrp81ThemeLayoutProbeImportOptional(
    const char* dll, const char* name) {
    if (dll == nullptr || name == nullptr) return FALSE;
    // 8.1 explorer.exe imports OpenThemeData but not OpenThemeDataEx by name.
    if (std::strcmp(dll, "uxtheme.dll") == 0 &&
        std::strcmp(name, "OpenThemeDataEx") == 0) {
        return TRUE;
    }
    return FALSE;
}

extern "C" BOOL WINAPI Wrp81InstallThemeLayoutProbe(HMODULE module) noexcept {
    static LONG state = 0;
    // 0 untried, 1 installed, 2 in progress, 3 terminal failure
    const LONG prior = InterlockedCompareExchange(&state, 2, 0);
    if (prior != 0) {
        return prior == 1;
    }
    if (module == nullptr) {
        Wrp81LogMessage(
            "wrp81: theme-layout-probe install FAILED (null module)\r\n");
        InterlockedExchange(&state, 3);
        return FALSE;
    }

    int ok = 0;
    int total = 0;
    void* prev = nullptr;
    if (PatchImport(module, "uxtheme.dll", "OpenThemeData", 0, false,
            reinterpret_cast<void*>(&Hooked_OpenThemeData), &prev) && prev) {
        ++ok; std::memcpy(&g_realOpenThemeData, &prev, sizeof(g_realOpenThemeData));
    }
    ++total;
    prev = nullptr;
    const bool openThemeDataExPatched =
        PatchImport(module, "uxtheme.dll", "OpenThemeDataEx", 0, false,
            reinterpret_cast<void*>(&Hooked_OpenThemeDataEx), &prev) && prev;
    if (openThemeDataExPatched) {
        ++ok; std::memcpy(&g_realOpenThemeDataEx, &prev, sizeof(g_realOpenThemeDataEx));
        ++total;
    } else if (Wrp81ThemeLayoutProbeImportOptional("uxtheme.dll", "OpenThemeDataEx")) {
        Wrp81LogMessage(
            "wrp81: theme-layout-probe optional-missing uxtheme.dll!OpenThemeDataEx\r\n");
        // not counted: 8.1 explorer.exe does not import it by name
    } else {
        ++total;
    }
    prev = nullptr;
    if (PatchImport(module, "uxtheme.dll", "GetThemePartSize", 0, false,
            reinterpret_cast<void*>(&Hooked_GetThemePartSize), &prev) && prev) {
        ++ok; std::memcpy(&g_realGetThemePartSize, &prev, sizeof(g_realGetThemePartSize));
    }
    ++total;
    prev = nullptr;
    if (PatchImport(module, "uxtheme.dll", "GetThemeMargins", 0, false,
            reinterpret_cast<void*>(&Hooked_GetThemeMargins), &prev) && prev) {
        ++ok; std::memcpy(&g_realGetThemeMargins, &prev, sizeof(g_realGetThemeMargins));
    }
    ++total;
    prev = nullptr;
    if (PatchImport(module, "uxtheme.dll", "GetThemeColor", 0, false,
            reinterpret_cast<void*>(&Hooked_GetThemeColor), &prev) && prev) {
        ++ok; std::memcpy(&g_realGetThemeColor, &prev, sizeof(g_realGetThemeColor));
    }
    ++total;
    prev = nullptr;
    if (PatchImport(module, "uxtheme.dll", "DrawThemeText", 0, false,
            reinterpret_cast<void*>(&Hooked_DrawThemeText), &prev) && prev) {
        ++ok; std::memcpy(&g_realDrawThemeText, &prev, sizeof(g_realDrawThemeText));
    }
    ++total;
    prev = nullptr;
    if (PatchImport(module, "uxtheme.dll", "DrawThemeTextEx", 0, false,
            reinterpret_cast<void*>(&Hooked_DrawThemeTextEx), &prev) && prev) {
        ++ok; std::memcpy(&g_realDrawThemeTextEx, &prev, sizeof(g_realDrawThemeTextEx));
    }
    ++total;
    prev = nullptr;
    if (PatchImport(module, "uxtheme.dll", "CloseThemeData", 0, false,
            reinterpret_cast<void*>(&Hooked_CloseThemeData), &prev) && prev) {
        ++ok; std::memcpy(&g_realCloseThemeData, &prev, sizeof(g_realCloseThemeData));
    }
    ++total;
    prev = nullptr;
    if (PatchImport(module, "user32.dll", "SetWindowPos", 0, false,
            reinterpret_cast<void*>(&Hooked_SetWindowPos), &prev) && prev) {
        ++ok; std::memcpy(&g_realSetWindowPos, &prev, sizeof(g_realSetWindowPos));
    }
    ++total;
    prev = nullptr;
    if (PatchImport(module, "user32.dll", "MoveWindow", 0, false,
            reinterpret_cast<void*>(&Hooked_MoveWindow), &prev) && prev) {
        ++ok; std::memcpy(&g_realMoveWindow, &prev, sizeof(g_realMoveWindow));
    }
    ++total;

    char line[200] = {0};
    std::snprintf(line, sizeof(line),
        "wrp81: theme-layout-probe installed %d/%d\r\n", ok, total);
    Wrp81LogMessage(line);
    Wrp81FlushLog();
    const bool allPatched = ok == total;
    InterlockedExchange(&state, allPatched ? 1 : 3);
    return allPatched ? TRUE : FALSE;
}

extern "C" BOOL InstallWrp81Hooks() {
    static BOOL installed = FALSE;
    Wrp81LogSeqMarker("hooks_install", "begin");
    if (installed) {
        Wrp81LogMessage("iat: already installed\r\n");
        Wrp81LogSeqMarker("hooks_install", "already_installed");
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

    Wrp81InstallTwinuiCrashVeh();
    {
        static LONG s_uefState = 0;
        if (InterlockedCompareExchange(&s_uefState, 1, 0) == 0) {
            SetUnhandledExceptionFilter(&Wrp81CrashUef);
            Wrp81LogMessage("wrp81: uef crash-capture installed\r\n");
        }
    }

    // twinui.pcshell.dll is loaded after the wrapped explorer starts. Register
    // loader notification for it and also handle the already-loaded case.
    // twinui.dll is already loaded in the observed wrapped process, so the same
    // narrow installer is invoked here as well as from the notification.
    Wrp81RegisterDllNotification();
    HMODULE existingTwinui = GetModuleHandleW(L"twinui.pcshell.dll");
    if (existingTwinui != nullptr) {
        Wrp81InstallTwinuiCreateWindowInBandShim(existingTwinui);
        Wrp81InstallSiteProbe(existingTwinui);
        Wrp81InstallTwinui9C670SubcallProbe(existingTwinui);
        Wrp81InstallTwinuiLoopProbe(existingTwinui);
        Wrp81ProbeModuleShellHookIat(existingTwinui, "twinui.pcshell.dll", false);
    }
    HMODULE existingSystemTwinui = GetModuleHandleW(L"twinui.dll");
    if (existingSystemTwinui != nullptr) {
        Wrp81InstallTwinuiVtable38Probe(existingSystemTwinui);
        Wrp81ProbeModuleShellHookIat(existingSystemTwinui, "twinui.dll", true);
    }
    // Probe pre-notification/always-loaded shell modules (not covered by future-load notifications).
    {
        static const wchar_t* const kPreloadMods[] = {
            L"shell32.dll",
            L"explorerframe.dll",
            L"windows.immersiveshell.serviceprovider.dll",
        };
        static const char* const kPreloadNames[] = {
            "shell32.dll",
            "explorerframe.dll",
            "windows.immersiveshell.serviceprovider.dll",
        };
        for (size_t i = 0; i < (sizeof(kPreloadMods) / sizeof(kPreloadMods[0])); ++i) {
            HMODULE m = GetModuleHandleW(kPreloadMods[i]);
            char line[192] = {};
            if (Wrp81FormatPreloadedModuleProbeLine(kPreloadNames[i], m != nullptr ? 1 : 0, line, (unsigned)sizeof(line)) > 0) {
                std::strcat(line, "\r\n");
                Wrp81LogMessage(line);
            }
            if (m != nullptr) {
                Wrp81ProbeModuleShellHookIat(m, kPreloadNames[i], true);
            }
        }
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

    // Read-only H1 probe: desktop context slot + shell32 ordinals 200/254/54.
    // Log-and-forward only; installed after the COM shims so the ordinals are
    // already bound to their real shell32 targets.
    Wrp81InstallOrdinalProbes(host);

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
    auto logIatStatus = [](const char* name, BOOL hooked) {
        char line[160] = {};
        if (Wrp81FormatIatHookStatusLine(name, hooked ? 1 : 0, line, (unsigned)sizeof(line)) > 0) {
            std::strcat(line, "\r\n");
            Wrp81LogMessage(line);
        }
    };
    void* realRegisterShellHookWindow = nullptr;
    const BOOL guardRegisterShellHookWindow = PatchImport(host, "user32.dll", "RegisterShellHookWindow",
        0, false, reinterpret_cast<void*>(&Hooked_RegisterShellHookWindow), &realRegisterShellHookWindow);
    if (guardRegisterShellHookWindow) {
        std::memcpy(&g_realRegisterShellHookWindow, &realRegisterShellHookWindow, sizeof(g_realRegisterShellHookWindow));
    }
    logIatStatus("RegisterShellHookWindow", guardRegisterShellHookWindow);
    void* realDeregisterShellHookWindow = nullptr;
    const BOOL guardDeregisterShellHookWindow = PatchImport(host, "user32.dll", "DeregisterShellHookWindow",
        0, false, reinterpret_cast<void*>(&Hooked_DeregisterShellHookWindow), &realDeregisterShellHookWindow);
    if (guardDeregisterShellHookWindow) {
        std::memcpy(&g_realDeregisterShellHookWindow, &realDeregisterShellHookWindow, sizeof(g_realDeregisterShellHookWindow));
    }
    logIatStatus("DeregisterShellHookWindow", guardDeregisterShellHookWindow);
    void* realSetTaskmanWindow = nullptr;
    const BOOL guardSetTaskmanWindow = PatchImport(host, "user32.dll", "SetTaskmanWindow",
        0, false, reinterpret_cast<void*>(&Hooked_SetTaskmanWindow), &realSetTaskmanWindow);
    if (guardSetTaskmanWindow) {
        std::memcpy(&g_realSetTaskmanWindow, &realSetTaskmanWindow, sizeof(g_realSetTaskmanWindow));
    }
    logIatStatus("SetTaskmanWindow", guardSetTaskmanWindow);
    void* realSetShellWindow = nullptr;
    const BOOL guardSetShellWindow = PatchImport(host, "user32.dll", "SetShellWindow",
        0, false, reinterpret_cast<void*>(&Hooked_SetShellWindow), &realSetShellWindow);
    if (guardSetShellWindow) {
        std::memcpy(&g_realSetShellWindow, &realSetShellWindow, sizeof(g_realSetShellWindow));
    }
    logIatStatus("SetShellWindow", guardSetShellWindow);
    void* realGetWindowBand = nullptr;
    const BOOL guardGetWindowBand = PatchImport(host, "user32.dll", "GetWindowBand",
        0, false, reinterpret_cast<void*>(&Hooked_GetWindowBand), &realGetWindowBand);
    if (guardGetWindowBand) {
        std::memcpy(&g_realGetWindowBand, &realGetWindowBand, sizeof(g_realGetWindowBand));
    }
    logIatStatus("GetWindowBand", guardGetWindowBand);
    void* realCwmfEx = nullptr;
    const BOOL guardCwmfEx = PatchImport(host, "user32.dll", "ChangeWindowMessageFilterEx",
        0, false, reinterpret_cast<void*>(&Hooked_ChangeWindowMessageFilterEx), &realCwmfEx);
    if (guardCwmfEx) {
        std::memcpy(&g_realChangeWindowMessageFilterEx, &realCwmfEx, sizeof(g_realChangeWindowMessageFilterEx));
    }
    logIatStatus("ChangeWindowMessageFilterEx", guardCwmfEx);
    void* realCwmf = nullptr;
    const BOOL guardCwmf = PatchImport(host, "user32.dll", "ChangeWindowMessageFilter",
        0, false, reinterpret_cast<void*>(&Hooked_ChangeWindowMessageFilter), &realCwmf);
    if (guardCwmf) {
        std::memcpy(&g_realChangeWindowMessageFilter, &realCwmf, sizeof(g_realChangeWindowMessageFilter));
    }
    logIatStatus("ChangeWindowMessageFilter", guardCwmf);
    // Also patch host GetProcAddress so dynamic shell-hook/taskman lookups are observable.
    void* realHostGetProcAddress = nullptr;
    const BOOL guardHostGetProcAddress = PatchImport(host, nullptr, "GetProcAddress",
        0, false, reinterpret_cast<void*>(&Wrp81CreateWindowInBandProcAddressShim), &realHostGetProcAddress);
    if (guardHostGetProcAddress && realHostGetProcAddress != nullptr &&
        realHostGetProcAddress != reinterpret_cast<void*>(&Wrp81CreateWindowInBandProcAddressShim)) {
        Wrp81StoreRealGetProcAddress(realHostGetProcAddress);
        Wrp81LogMessage("iat: GetProcAddress hooked\r\n");
    } else {
        logIatStatus("GetProcAddress", guardHostGetProcAddress);
    }
    Wrp81SetRealShellGuardApis(realGetShellWindow, realFindWindowW,
        realFindWindowExW, realShowWindow, realCreateWindowExW,
        realOpenEventW, realRegisterWindowMessageW, realRegisterClassExW,
        realRegisterClassW, realDefWindowProcW, realSetWindowLongPtrW,
        realCreateWindowInBand, realDestroyWindow, realPostMessageW,
        realSendMessageW, realSendMessageTimeoutW, realCallWindowProcW,
        realDispatchMessageW);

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
    PatchTaskbandProbes(host);
    PatchTaskbandAddPathProbes(host);
    PatchTrayImmersiveSinkBypass(host);
    PatchTaskbandGateByteCheck(host);
    PatchTaskbandDispatcherValidation(host);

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

    const BOOL themeLayoutPatched = Wrp81InstallThemeLayoutProbe(host);
    char themeLine[160] = {0};
    std::snprintf(themeLine, sizeof(themeLine),
        "iat: theme-layout-probe %s\r\n",
        themeLayoutPatched ? "installed" : "install FAILED");
    Wrp81LogMessage(themeLine);

    if (!coCreatePatched) {
        Wrp81LogMessage("iat: CoCreateInstance slot not found\r\n");
        Wrp81LogSeqMarker("hooks_install", "fail_no_cocreate");
        return FALSE;
    }

    installed = TRUE;
    Wrp81LogMessage("iat: hooks installed\r\n");
    Wrp81LogSeqMarker("hooks_install", "end");
    return TRUE;
}

// A real PE TLS callback. wrp81.def exports Wrp81TlsCallbacks so the PE patcher
// can point IMAGE_TLS_DIRECTORY64.AddressOfCallBacks at it: MinGW emits the TLS
// directory but does not register source-level pointer declarations itself.
static void NTAPI Wrp81TlsCallback(PVOID, DWORD reason, PVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        Wrp81LogSeqMarker("tls_attach", "begin");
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
        Wrp81LogSeqMarker("tls_attach", atom != 0 ? "atom_ok" : "atom_fail");
        InstallWrp81Hooks();
        Wrp81LogSeqMarker("tls_attach", "end");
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

static void Wrp81ArmTwinuiProbeForCurrentThreadIfNeeded() noexcept {
    const uintptr_t target = g_twinuiLoopProbeTarget;
    if (Wrp81TwinuiThreadAttachShouldArmDr0(static_cast<int>(g_twinuiLoopProbeArmedState), static_cast<unsigned long long>(target)) != TRUE) {
        return;
    }
    CONTEXT ctx = {};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &ctx)) {
        InterlockedIncrement(&g_twinuiThreadAttachDr0Failures);
        return;
    }
    ctx.Dr0 = static_cast<DWORD64>(target);
    ctx.Dr7 = Wrp81Dr7EnableLocalDr0(ctx.Dr7);
    ctx.Dr6 = 0;
    if (!SetThreadContext(GetCurrentThread(), &ctx)) {
        InterlockedIncrement(&g_twinuiThreadAttachDr0Failures);
        return;
    }
    const LONG armedCount = InterlockedIncrement(&g_twinuiThreadAttachArmed);
    const LONG logs = g_twinuiThreadAttachLogs;
    if (logs < 8) {
        const LONG nlog = InterlockedIncrement(&g_twinuiThreadAttachLogs) - 1;
        if (nlog < 8) {
            char line[220] = {};
            const int n = Wrp81FormatTwinuiThreadArmSummary(armedCount, g_twinuiThreadAttachDr0Failures, 1, line, static_cast<unsigned int>(sizeof(line)));
            if (n > 0) {
                char outLine[260] = {};
                std::snprintf(outLine, sizeof(outLine), "%s\r\n", line);
                Wrp81LogMessage(outLine);
            }
        } else {
            InterlockedDecrement(&g_twinuiThreadAttachLogs);
        }
    }
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        Wrp81LogSeqMarker("dllmain_attach", "begin");
        Wrp81SetModuleHandle(module);
        // DisableThreadLibraryCalls intentionally omitted so we can arm DR0 on newly
        // created threads after twinui-loop-probe is installed (bounded/cheap path).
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
        Wrp81LogSeqMarker("dllmain_attach", "veh_ready");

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
        Wrp81LogSeqMarker("dllmain_attach", "end");
    } else if (reason == DLL_THREAD_ATTACH) {
        Wrp81ArmTwinuiProbeForCurrentThreadIfNeeded();
    }
    return TRUE;
}
