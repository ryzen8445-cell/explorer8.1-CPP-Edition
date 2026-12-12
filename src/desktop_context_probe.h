#pragma once

#include <cstdarg>
#include <cstdio>

// Read-only H1 probe lines.
//
// These lines answer two questions without touching shell state:
//   1. what is in explorer's desktop-context slot [explorer+0x171130], and
//   2. what is passed to / returned by the shell32 ordinal-only imports 200,
//      254 and 54 that the 8.1 desktop getter and view path call.
// The live probe (src/dllmain.cpp) only reads memory (VirtualQuery +
// dereference, guarded by page protection) and logs; it never writes styles,
// items, control flow, or registry state. Logging is bounded per ordinal.
namespace wrp81 {

enum {
    kDesktopContextUnknown = 0,  // image base missing or slot unreadable
    kDesktopContextNull = 1,     // [0x171130] == 0
    kDesktopContextSet = 2,      // [0x171130] != 0
};

enum {
    kOrdinalPhaseEnter = 0,
    kOrdinalPhaseExit = 1,
};

struct DesktopContextState {
    unsigned long long hostBase;
    unsigned long long slotVa;
    int state;                   // kDesktopContext*
    unsigned long long value;
};

struct OrdinalCallState {
    int phase;                   // kOrdinalPhase*
    unsigned int ordinal;        // 54, 200 or 254
    long callIndex;              // 1-based, bounded by the caller
    unsigned long long callerRva;
    unsigned long long arg0;     // rcx as seen at the slot
    int arg0Read;                // 1 when arg0First was readable
    unsigned long long arg0First;
    char arg0Module[24];
    unsigned long long arg0Rva;
    unsigned long long result;
    int resultRead;              // 1 when resultFirst was readable
    unsigned long long resultFirst;
    char resultModule[24];
    unsigned long long resultRva;
    int contextState;            // kDesktopContext*, exit lines only
};

struct OrdinalInstallState {
    unsigned int ordinal;
    unsigned long long iatSlotVa;
    unsigned long long realTarget;
    char realModule[24];
    unsigned long long realRva;
    int ok;
};

inline const char* DesktopContextStateName(int state) {
    if (state == kDesktopContextNull) {
        return "null";
    }
    if (state == kDesktopContextSet) {
        return "set";
    }
    return "unknown";
}

inline int FormatDesktopContextLine(char* out, unsigned int cap, const char* tag,
    const DesktopContextState& state) {
    if (out == nullptr || cap == 0) {
        return -1;
    }
    const int n = std::snprintf(out, cap,
        "wrp81: desktop-context tag=%s base=0x%016llX slot=0x%016llX state=%s "
        "value=0x%016llX\r\n",
        tag != nullptr ? tag : "?", state.hostBase, state.slotVa,
        DesktopContextStateName(state.state), state.value);
    if (n <= 0 || static_cast<unsigned int>(n) >= cap) {
        out[cap - 1] = '\0';
        return -1;
    }
    return n;
}

inline int FormatOrdinalInstallLine(char* out, unsigned int cap,
    const OrdinalInstallState& state) {
    if (out == nullptr || cap == 0) {
        return -1;
    }
    const int n = std::snprintf(out, cap,
        "wrp81: ordinal-probe install shell32.dll#%u iat=0x%016llX "
        "real=0x%016llX real_mod=%s real_rva=0x%llX ok=%d\r\n",
        state.ordinal, state.iatSlotVa, state.realTarget, state.realModule,
        state.realRva, state.ok ? 1 : 0);
    if (n <= 0 || static_cast<unsigned int>(n) >= cap) {
        out[cap - 1] = '\0';
        return -1;
    }
    return n;
}

inline int FormatOrdinalCallLine(char* out, unsigned int cap,
    const OrdinalCallState& state) {
    if (out == nullptr || cap == 0) {
        return -1;
    }
    int n = 0;
    if (state.phase == kOrdinalPhaseExit) {
        n = std::snprintf(out, cap,
            "wrp81: ordinal-probe phase=exit shell32.dll#%u #%ld "
            "ret=0x%016llX ret_read=%d ret_first=0x%016llX ret_mod=%s "
            "ret_rva=0x%llX ctx=%s\r\n",
            state.ordinal, state.callIndex, state.result, state.resultRead ? 1 : 0,
            state.resultFirst, state.resultModule, state.resultRva,
            DesktopContextStateName(state.contextState));
    } else {
        n = std::snprintf(out, cap,
            "wrp81: ordinal-probe phase=enter shell32.dll#%u #%ld "
            "caller_rva=0x%llX arg0=0x%016llX arg0_read=%d "
            "arg0_first=0x%016llX arg0_mod=%s arg0_rva=0x%llX\r\n",
            state.ordinal, state.callIndex, state.callerRva, state.arg0,
            state.arg0Read ? 1 : 0, state.arg0First, state.arg0Module,
            state.arg0Rva);
    }
    if (n <= 0 || static_cast<unsigned int>(n) >= cap) {
        out[cap - 1] = '\0';
        return -1;
    }
    return n;
}

}  // namespace wrp81
