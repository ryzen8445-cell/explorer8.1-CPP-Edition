#pragma once

#include <windows.h>

#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>

// Shared pure helpers for TrayClockWClass visibility probe and live-clock
// rendering. Kept in a header (without linking gdi32) so
// tools/test_clock_probe.cpp can exercise env gating, formatting,
// minute-rollover coalescing, rect-fit layout, and DC/clip restoration rules
// standalone.
namespace wrp81 {

struct ClockProbeBudget {
    unsigned int seen;
    unsigned int emitted;
};

// Deterministic bounded throttle: emit the first `first` events, then every
// `stride`th event after that, and never more than `max` lines. A zero stride
// disables the periodic tail; zero max disables the category entirely.
inline bool ClockProbeBudgetShouldEmit(ClockProbeBudget& budget,
    unsigned int first, unsigned int stride, unsigned int max) noexcept {
    if (max == 0) {
        return false;
    }
    const unsigned int index = budget.seen;
    if (budget.seen != 0xFFFFFFFFu) {
        ++budget.seen;
    }
    if (budget.emitted >= max) {
        return false;
    }
    const bool due = index < first ||
        (stride != 0 && index >= first &&
            ((index - first + 1) % stride) == 0);
    if (!due) {
        return false;
    }
    ++budget.emitted;
    return true;
}

inline bool ClockProbeRectNonEmpty(const RECT& rect) noexcept {
    return rect.right > rect.left && rect.bottom > rect.top;
}

inline bool ClockProbeRectsOverlap(const RECT& a, const RECT& b) noexcept {
    if (!ClockProbeRectNonEmpty(a) || !ClockProbeRectNonEmpty(b)) {
        return false;
    }
    return a.left < b.right && b.left < a.right &&
        a.top < b.bottom && b.top < a.bottom;
}

inline bool ClockProbeEnvValueEnabled(const wchar_t* value) noexcept {
    if (value == nullptr) {
        return false;
    }
    while (*value == L' ' || *value == L'\t' ||
           *value == L'\r' || *value == L'\n') {
        ++value;
    }
    const wchar_t* end = value;
    while (*end != L'\0') {
        ++end;
    }
    while (end > value &&
           (end[-1] == L' ' || end[-1] == L'\t' ||
            end[-1] == L'\r' || end[-1] == L'\n')) {
        --end;
    }
    const unsigned int length = static_cast<unsigned int>(end - value);
    auto matches = [&](const wchar_t* token) -> bool {
        unsigned int i = 0;
        for (; token[i] != L'\0'; ++i) {
            if (i >= length) {
                return false;
            }
            wchar_t c = value[i];
            if (c >= L'A' && c <= L'Z') {
                c = static_cast<wchar_t>(c - L'A' + L'a');
            }
            if (c != token[i]) {
                return false;
            }
        }
        return i == length;
    };
    return matches(L"1") || matches(L"on") ||
        matches(L"true") || matches(L"yes");
}

inline int FormatClockProbeStateLine(char* out, unsigned int cap,
    const char* site, const char* className, unsigned long long hwnd,
    const RECT& windowRect, const RECT& clientRect, unsigned long style,
    int visible, const RECT& clipBox, int clipResult,
    unsigned long error) noexcept {
    if (out == nullptr || cap == 0) {
        return -1;
    }
    const int n = std::snprintf(out, cap,
        "wrp81: clockprobe state site=%s hwnd=0x%016llX class=%s "
        "win=(%ld,%ld)-(%ld,%ld) client=(%ld,%ld)-(%ld,%ld) "
        "style=0x%08lX ws_visible=%d visible=%d "
        "clip=(%ld,%ld)-(%ld,%ld) clipret=%d err=%lu\r\n",
        site != nullptr ? site : "?",
        hwnd,
        className != nullptr ? className : "?",
        static_cast<long>(windowRect.left),
        static_cast<long>(windowRect.top),
        static_cast<long>(windowRect.right),
        static_cast<long>(windowRect.bottom),
        static_cast<long>(clientRect.left),
        static_cast<long>(clientRect.top),
        static_cast<long>(clientRect.right),
        static_cast<long>(clientRect.bottom),
        style,
        (style & WS_VISIBLE) != 0 ? 1 : 0,
        visible != 0 ? 1 : 0,
        static_cast<long>(clipBox.left),
        static_cast<long>(clipBox.top),
        static_cast<long>(clipBox.right),
        static_cast<long>(clipBox.bottom),
        clipResult,
        error);
    if (n <= 0 || static_cast<unsigned int>(n) >= cap) {
        out[cap - 1] = '\0';
        return -1;
    }
    return n;
}

// Live-clock rendering is gated behind EXPLORER81_CLOCK_LIVE_DRAW=1 (default
// off). Legacy magenta/DEFAULT_GUI_FONT probe draw stays disabled unless
// EXPLORER81_CLOCK_FALLBACK_DRAW is explicitly enabled while live draw is off.
struct ClockDrawMode {
    bool liveDraw;
    bool legacyFallback;
};

inline ClockDrawMode ResolveClockDrawMode(
    const wchar_t* liveDrawEnv,
    const wchar_t* legacyFallbackEnv) noexcept {
    const bool live = ClockProbeEnvValueEnabled(liveDrawEnv);
    const bool legacy = !live && ClockProbeEnvValueEnabled(legacyFallbackEnv);
    return {live, legacy};
}

// Opt-in 32bpp premultiplied-alpha DIB compositing path
// (EXPLORER81_CLOCK_ALPHA_DRAW=1). Defaults off and requires live draw.
inline bool ResolveClockAlphaDrawEnabled(
    const wchar_t* liveDrawEnv,
    const wchar_t* alphaDrawEnv) noexcept {
    return ClockProbeEnvValueEnabled(liveDrawEnv) &&
        ClockProbeEnvValueEnabled(alphaDrawEnv);
}

inline unsigned char ClockDibPixelCoverage(unsigned long bgra) noexcept {
    const unsigned char b = static_cast<unsigned char>(bgra & 0xFFu);
    const unsigned char g = static_cast<unsigned char>((bgra >> 8) & 0xFFu);
    const unsigned char r = static_cast<unsigned char>((bgra >> 16) & 0xFFu);
    unsigned char m = r >= g ? r : g;
    if (b > m) {
        m = b;
    }
    return m;
}

inline bool ClockIsPremultipliedValid(unsigned long bgra) noexcept {
    const unsigned char b = static_cast<unsigned char>(bgra & 0xFFu);
    const unsigned char g = static_cast<unsigned char>((bgra >> 8) & 0xFFu);
    const unsigned char r = static_cast<unsigned char>((bgra >> 16) & 0xFFu);
    const unsigned char a = static_cast<unsigned char>((bgra >> 24) & 0xFFu);
    return r <= a && g <= a && b <= a;
}

// Converts white-on-black grayscale glyph pixels in a top-down 32bpp DIB into
// premultiplied BGRA pixels suitable for AlphaBlend(AC_SRC_ALPHA).
inline unsigned int ClockPremultiplyGlyphAlpha(unsigned long* pixels,
    int width, int height, COLORREF fgColor) noexcept {
    if (pixels == nullptr || width <= 0 || height <= 0) {
        return 0u;
    }
    const unsigned int fgR = GetRValue(fgColor);
    const unsigned int fgG = GetGValue(fgColor);
    const unsigned int fgB = GetBValue(fgColor);
    const unsigned long long total =
        static_cast<unsigned long long>(width) *
        static_cast<unsigned long long>(height);
    unsigned int lit = 0u;
    for (unsigned long long i = 0; i < total; ++i) {
        const unsigned int cov = ClockDibPixelCoverage(pixels[i]);
        if (cov == 0u) {
            pixels[i] = 0x00000000u;
            continue;
        }
        const unsigned int outR = (fgR * cov + 127u) / 255u;
        const unsigned int outG = (fgG * cov + 127u) / 255u;
        const unsigned int outB = (fgB * cov + 127u) / 255u;
        pixels[i] = (cov << 24) | (outR << 16) | (outG << 8) | outB;
        ++lit;
    }
    return lit;
}

// Composites white-on-black grayscale glyph coverage directly onto an explicit
// opaque background color (alpha=0xFF on every pixel). Prevents DWM from
// bleeding the underlying taskbar tint through partial-alpha edge pixels.
inline unsigned int ClockCompositeGlyphOnOpaqueBg(unsigned long* pixels,
    int width, int height, COLORREF fgColor, COLORREF bgColor) noexcept {
    if (pixels == nullptr || width <= 0 || height <= 0) {
        return 0u;
    }
    const unsigned int fgR = GetRValue(fgColor);
    const unsigned int fgG = GetGValue(fgColor);
    const unsigned int fgB = GetBValue(fgColor);
    const unsigned int bgR = GetRValue(bgColor);
    const unsigned int bgG = GetGValue(bgColor);
    const unsigned int bgB = GetBValue(bgColor);
    const unsigned long long total =
        static_cast<unsigned long long>(width) *
        static_cast<unsigned long long>(height);
    unsigned int lit = 0u;
    for (unsigned long long i = 0; i < total; ++i) {
        const unsigned int cov = ClockDibPixelCoverage(pixels[i]);
        if (cov == 0u) {
            pixels[i] = 0xFF000000u | (bgR << 16) | (bgG << 8) | bgB;
            continue;
        }
        const unsigned int inv = 255u - cov;
        const unsigned int outR = (fgR * cov + bgR * inv + 127u) / 255u;
        const unsigned int outG = (fgG * cov + bgG * inv + 127u) / 255u;
        const unsigned int outB = (fgB * cov + bgB * inv + 127u) / 255u;
        pixels[i] = 0xFF000000u | (outR << 16) | (outG << 8) | outB;
        ++lit;
    }
    return lit;
}

inline void ClockStripBidiMarks(wchar_t* text) noexcept {
    if (text == nullptr) {
        return;
    }
    wchar_t* dst = text;
    for (const wchar_t* src = text; *src != L'\0'; ++src) {
        if (*src == L'\u200E' || *src == L'\u200F' ||
            *src == L'\u202A' || *src == L'\u202B' || *src == L'\u202C') {
            continue;
        }
        *dst++ = *src;
    }
    *dst = L'\0';
}

using ClockTimeFormatFn = int (WINAPI *)(LPCWSTR, DWORD, const SYSTEMTIME*,
    LPCWSTR, LPWSTR, int);
using ClockDateFormatFn = int (WINAPI *)(LPCWSTR, DWORD, const SYSTEMTIME*,
    LPCWSTR, LPWSTR, int, LPCWSTR);

struct ClockDisplayText {
    wchar_t time[64];
    wchar_t date[64];
    bool hasTime;
    bool hasDate;
};

inline bool FormatClockDisplayText(const SYSTEMTIME& st,
    ClockTimeFormatFn timeFmt, ClockDateFormatFn dateFmt,
    ClockDisplayText& out) noexcept {
    std::memset(&out, 0, sizeof(out));
    if (timeFmt == nullptr) {
        return false;
    }
    const int timeChars = timeFmt(nullptr, TIME_NOSECONDS, &st, nullptr,
        out.time, static_cast<int>(sizeof(out.time) / sizeof(out.time[0])));
    if (timeChars <= 0) {
        out.time[0] = L'\0';
        return false;
    }
    out.time[(sizeof(out.time) / sizeof(out.time[0])) - 1] = L'\0';
    ClockStripBidiMarks(out.time);
    out.hasTime = out.time[0] != L'\0';
    if (!out.hasTime) {
        return false;
    }
    if (dateFmt != nullptr) {
        const int dateChars = dateFmt(nullptr, DATE_SHORTDATE, &st, nullptr,
            out.date, static_cast<int>(sizeof(out.date) / sizeof(out.date[0])),
            nullptr);
        if (dateChars > 0) {
            out.date[(sizeof(out.date) / sizeof(out.date[0])) - 1] = L'\0';
            ClockStripBidiMarks(out.date);
            out.hasDate = out.date[0] != L'\0';
        } else {
            out.date[0] = L'\0';
        }
    }
    return true;
}

struct ClockMinuteKey {
    unsigned short year;
    unsigned short month;
    unsigned short day;
    unsigned short hour;
    unsigned short minute;
    bool valid;
};

inline ClockMinuteKey MakeClockMinuteKey(const SYSTEMTIME& st) noexcept {
    return {st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, true};
}

inline bool ClockMinuteKeyEquals(const ClockMinuteKey& a,
    const ClockMinuteKey& b) noexcept {
    return a.valid && b.valid &&
        a.year == b.year && a.month == b.month && a.day == b.day &&
        a.hour == b.hour && a.minute == b.minute;
}

inline bool ClockShouldRedraw(const ClockMinuteKey& lastDrawn,
    const SYSTEMTIME& now, bool force) noexcept {
    if (force || !lastDrawn.valid) {
        return true;
    }
    return !ClockMinuteKeyEquals(lastDrawn, MakeClockMinuteKey(now));
}

inline unsigned int ClockMsUntilNextMinute(const SYSTEMTIME& now,
    unsigned int slackMs = 150u,
    unsigned int maxWaitMs = 60500u) noexcept {
    const unsigned int sec = now.wSecond < 60u ? now.wSecond : 59u;
    const unsigned int ms = now.wMilliseconds < 1000u ? now.wMilliseconds : 999u;
    unsigned int remaining = (60u - sec) * 1000u - ms + slackMs;
    if (remaining < 1000u) {
        remaining = 1000u;
    }
    if (maxWaitMs >= 1000u && remaining > maxWaitMs) {
        remaining = maxWaitMs;
    }
    return remaining;
}

inline bool ClockRectInside(const RECT& inner, const RECT& outer) noexcept {
    return ClockProbeRectNonEmpty(inner) && ClockProbeRectNonEmpty(outer) &&
        inner.left >= outer.left && inner.top >= outer.top &&
        inner.right <= outer.right && inner.bottom <= outer.bottom;
}

inline bool ClockBlitFitsClient(const RECT& clientRect,
    int destX, int destY, int width, int height) noexcept {
    if (!ClockProbeRectNonEmpty(clientRect) || width <= 0 || height <= 0) {
        return false;
    }
    if (destX < clientRect.left || destY < clientRect.top) {
        return false;
    }
    const long long right = static_cast<long long>(destX) + width;
    const long long bottom = static_cast<long long>(destY) + height;
    return right <= clientRect.right && bottom <= clientRect.bottom;
}

inline bool ClockAlphaBlendConfigValid(const RECT& clientRect,
    int width, int height) noexcept {
    return ClockBlitFitsClient(clientRect,
        clientRect.left, clientRect.top, width, height);
}

inline unsigned int ClockColorLuminance(COLORREF color) noexcept {
    const unsigned int r = GetRValue(color);
    const unsigned int g = GetGValue(color);
    const unsigned int b = GetBValue(color);
    return (299u * r + 587u * g + 114u * b) / 1000u;
}

inline COLORREF ClockEnsureReadableTextColor(COLORREF themeFg,
    COLORREF bgColor) noexcept {
    const int fgLum = static_cast<int>(ClockColorLuminance(themeFg));
    const int bgLum = static_cast<int>(ClockColorLuminance(bgColor));
    const int diff = fgLum >= bgLum ? (fgLum - bgLum) : (bgLum - fgLum);
    if (diff >= 110) {
        return themeFg;
    }
    return bgLum >= 140 ? RGB(0, 0, 0) : RGB(255, 255, 255);
}

// Prefers TrayNotifyWnd's sampled background so the 70x38 TrayClockWClass
// surface matches its parent without a #F0F0F0 or High Contrast island seam.
inline COLORREF ClockChooseSeamBgColor(COLORREF notifyBg, COLORREF clockBg,
    COLORREF fallbackBg) noexcept {
    if (notifyBg != CLR_INVALID) {
        return notifyBg;
    }
    if (clockBg != CLR_INVALID) {
        return clockBg;
    }
    return fallbackBg;
}

// Extended seam color resolver: prefers live composited screen backdrop pixel
// just outside TrayClockWClass, then TrayNotifyWnd DC, then clock DC, then fallback.
inline COLORREF ClockChooseSeamBgColorEx(COLORREF screenBg, COLORREF notifyBg,
    COLORREF clockBg, COLORREF fallbackBg) noexcept {
    if (screenBg != CLR_INVALID) {
        return screenBg;
    }
    return ClockChooseSeamBgColor(notifyBg, clockBg, fallbackBg);
}

// Builds the expected slot-local MUI companion path for a resolved .msstyles
// path (e.g. <dir>\aerolite.msstyles -> <dir>\en-US\aerolite.msstyles.mui).
inline bool BuildSlotThemeMuiPath(const wchar_t* msstylesPath,
    const wchar_t* locale, wchar_t* out, size_t outChars) noexcept {
    if (msstylesPath == nullptr || msstylesPath[0] == L'\0' ||
        locale == nullptr || locale[0] == L'\0' ||
        out == nullptr || outChars == 0) {
        return false;
    }
    out[0] = L'\0';
    const wchar_t* lastSlash = nullptr;
    for (const wchar_t* p = msstylesPath; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') {
            lastSlash = p;
        }
    }
    const size_t dirLen = lastSlash != nullptr
        ? static_cast<size_t>(lastSlash - msstylesPath + 1) : 0u;
    const wchar_t* fileName = lastSlash != nullptr ? (lastSlash + 1) : msstylesPath;
    const size_t localeLen = std::wcslen(locale);
    const size_t fileLen = std::wcslen(fileName);
    const size_t total = dirLen + localeLen + 1u + fileLen + 4u;  // "\" + ".mui"
    if (fileLen == 0u || total + 1u > outChars) {
        return false;
    }
    size_t pos = 0u;
    if (dirLen > 0u) {
        std::wmemcpy(out, msstylesPath, dirLen);
        pos += dirLen;
    }
    std::wmemcpy(out + pos, locale, localeLen);
    pos += localeLen;
    out[pos++] = L'\\';
    std::wmemcpy(out + pos, fileName, fileLen);
    pos += fileLen;
    std::wmemcpy(out + pos, L".mui", 4u);
    pos += 4u;
    out[pos] = L'\0';
    return true;
}

// Explorer7-style slot-scoped theme override helper. Trims whitespace from
// EXPLORER81_THEME_PATH and falls back to fallbackPath when unset/blank.
inline bool ResolveSlotThemeOverridePath(const wchar_t* envPath,
    const wchar_t* fallbackPath, wchar_t* out, size_t outChars) noexcept {
    if (out == nullptr || outChars == 0) {
        return false;
    }
    out[0] = L'\0';
    const wchar_t* chosen = nullptr;
    size_t chosenLen = 0;
    if (envPath != nullptr) {
        const wchar_t* start = envPath;
        while (*start == L' ' || *start == L'\t' ||
               *start == L'\r' || *start == L'\n') {
            ++start;
        }
        const wchar_t* end = start;
        while (*end != L'\0') {
            ++end;
        }
        while (end > start &&
               (end[-1] == L' ' || end[-1] == L'\t' ||
                end[-1] == L'\r' || end[-1] == L'\n')) {
            --end;
        }
        if (end > start) {
            chosen = start;
            chosenLen = static_cast<size_t>(end - start);
        }
    }
    if (chosen == nullptr) {
        if (fallbackPath == nullptr || fallbackPath[0] == L'\0') {
            return false;
        }
        chosen = fallbackPath;
        chosenLen = std::wcslen(fallbackPath);
    }
    if (chosenLen + 1 > outChars) {
        return false;
    }
    std::wmemcpy(out, chosen, chosenLen);
    out[chosenLen] = L'\0';
    return true;
}

struct ClockTextLayout {
    RECT clipRect;
    RECT timeRect;
    RECT dateRect;
    bool drawTime;
    bool drawDate;
    bool twoLine;
};

inline ClockTextLayout ComputeClockTextLayout(const RECT& clientRect,
    SIZE timeSize, SIZE dateSize, int padX = 2, int padY = 1,
    int lineGap = 1) noexcept {
    ClockTextLayout layout = {};
    if (!ClockProbeRectNonEmpty(clientRect)) {
        return layout;
    }
    const int cw = clientRect.right - clientRect.left;
    const int ch = clientRect.bottom - clientRect.top;
    const int availW = cw - 2 * padX;
    const int availH = ch - 2 * padY;
    if (availW <= 0 || availH <= 0 || timeSize.cy <= 0) {
        return layout;
    }
    layout.clipRect = clientRect;
    const int innerLeft = clientRect.left + padX;
    const int innerRight = clientRect.right - padX;
    const bool fitTwo = dateSize.cy > 0 &&
        (timeSize.cy + lineGap + dateSize.cy) <= availH;
    if (fitTwo) {
        const int totalH = timeSize.cy + lineGap + dateSize.cy;
        const int topY = clientRect.top + (ch - totalH) / 2;
        layout.timeRect = {innerLeft, topY, innerRight, topY + timeSize.cy};
        const int dateTop = layout.timeRect.bottom + lineGap;
        layout.dateRect = {innerLeft, dateTop, innerRight, dateTop + dateSize.cy};
        layout.drawTime = ClockRectInside(layout.timeRect, clientRect);
        layout.drawDate = ClockRectInside(layout.dateRect, clientRect);
        layout.twoLine = layout.drawTime && layout.drawDate;
        return layout;
    }
    const int singleH = timeSize.cy <= ch ? timeSize.cy : ch;
    const int topY = clientRect.top + (ch - singleH) / 2;
    layout.timeRect = {innerLeft, topY, innerRight, topY + singleH};
    layout.drawTime = ClockRectInside(layout.timeRect, clientRect);
    layout.drawDate = false;
    layout.twoLine = false;
    return layout;
}

struct ClockGdiRestoreOps {
    int (*saveDc)(HDC);
    BOOL (*restoreDc)(HDC, int);
    int (*intersectClipRect)(HDC, int, int, int, int);
    HGDIOBJ (*selectObject)(HDC, HGDIOBJ);
    int (*setBkMode)(HDC, int);
    COLORREF (*setTextColor)(HDC, COLORREF);
    COLORREF (*setBkColor)(HDC, COLORREF);
};

// Scoped clip + GDI state restoration guard. Every mutation goes through the
// ops table so both unit tests and live GDI rendering enforce exact rollback
// of clip region, font, brush, pen, bkMode, textColor, and bkColor.
class ClockDcGuard {
public:
    ClockDcGuard(HDC hdc, const RECT& clientRect,
        const ClockGdiRestoreOps& ops) noexcept
        : hdc_(hdc), ops_(ops) {
        if (hdc_ == nullptr || !ClockProbeRectNonEmpty(clientRect) ||
            ops_.saveDc == nullptr || ops_.restoreDc == nullptr ||
            ops_.intersectClipRect == nullptr) {
            return;
        }
        savedDc_ = ops_.saveDc(hdc_);
        if (savedDc_ == 0) {
            return;
        }
        const int clipRet = ops_.intersectClipRect(hdc_,
            clientRect.left, clientRect.top,
            clientRect.right, clientRect.bottom);
        if (clipRet == ERROR || clipRet == NULLREGION) {
            ops_.restoreDc(hdc_, savedDc_);
            savedDc_ = 0;
            return;
        }
        active_ = true;
    }

    ClockDcGuard(const ClockDcGuard&) = delete;
    ClockDcGuard& operator=(const ClockDcGuard&) = delete;

    ~ClockDcGuard() noexcept {
        Restore();
    }

    bool Active() const noexcept {
        return active_;
    }

    void SelectFont(HGDIOBJ font) noexcept {
        if (!active_ || font == nullptr || ops_.selectObject == nullptr) {
            return;
        }
        const HGDIOBJ prev = ops_.selectObject(hdc_, font);
        if (!hasFont_ && prev != nullptr && prev != HGDI_ERROR) {
            origFont_ = prev;
            hasFont_ = true;
        }
    }

    void SelectBrush(HGDIOBJ brush) noexcept {
        if (!active_ || brush == nullptr || ops_.selectObject == nullptr) {
            return;
        }
        const HGDIOBJ prev = ops_.selectObject(hdc_, brush);
        if (!hasBrush_ && prev != nullptr && prev != HGDI_ERROR) {
            origBrush_ = prev;
            hasBrush_ = true;
        }
    }

    void SelectPen(HGDIOBJ pen) noexcept {
        if (!active_ || pen == nullptr || ops_.selectObject == nullptr) {
            return;
        }
        const HGDIOBJ prev = ops_.selectObject(hdc_, pen);
        if (!hasPen_ && prev != nullptr && prev != HGDI_ERROR) {
            origPen_ = prev;
            hasPen_ = true;
        }
    }

    void SetBkMode(int mode) noexcept {
        if (!active_ || ops_.setBkMode == nullptr) {
            return;
        }
        const int prev = ops_.setBkMode(hdc_, mode);
        if (!hasBkMode_ && prev != 0) {
            origBkMode_ = prev;
            hasBkMode_ = true;
        }
    }

    void SetTextColor(COLORREF color) noexcept {
        if (!active_ || ops_.setTextColor == nullptr) {
            return;
        }
        const COLORREF prev = ops_.setTextColor(hdc_, color);
        if (!hasTextColor_ && prev != CLR_INVALID) {
            origTextColor_ = prev;
            hasTextColor_ = true;
        }
    }

    void SetBkColor(COLORREF color) noexcept {
        if (!active_ || ops_.setBkColor == nullptr) {
            return;
        }
        const COLORREF prev = ops_.setBkColor(hdc_, color);
        if (!hasBkColor_ && prev != CLR_INVALID) {
            origBkColor_ = prev;
            hasBkColor_ = true;
        }
    }

    void Restore() noexcept {
        if (savedDc_ == 0) {
            return;
        }
        if (ops_.selectObject != nullptr) {
            if (hasFont_) {
                ops_.selectObject(hdc_, origFont_);
            }
            if (hasBrush_) {
                ops_.selectObject(hdc_, origBrush_);
            }
            if (hasPen_) {
                ops_.selectObject(hdc_, origPen_);
            }
        }
        if (hasBkMode_ && ops_.setBkMode != nullptr) {
            ops_.setBkMode(hdc_, origBkMode_);
        }
        if (hasTextColor_ && ops_.setTextColor != nullptr) {
            ops_.setTextColor(hdc_, origTextColor_);
        }
        if (hasBkColor_ && ops_.setBkColor != nullptr) {
            ops_.setBkColor(hdc_, origBkColor_);
        }
        ops_.restoreDc(hdc_, savedDc_);
        savedDc_ = 0;
        active_ = false;
    }

private:
    HDC hdc_ = nullptr;
    ClockGdiRestoreOps ops_ = {};
    int savedDc_ = 0;
    bool active_ = false;
    HGDIOBJ origFont_ = nullptr;
    bool hasFont_ = false;
    HGDIOBJ origBrush_ = nullptr;
    bool hasBrush_ = false;
    HGDIOBJ origPen_ = nullptr;
    bool hasPen_ = false;
    int origBkMode_ = 0;
    bool hasBkMode_ = false;
    COLORREF origTextColor_ = CLR_INVALID;
    bool hasTextColor_ = false;
    COLORREF origBkColor_ = CLR_INVALID;
    bool hasBkColor_ = false;
};

// Preserves Win32 LastError across any hook body (zero-alloc RAII).
class LastErrorGuard {
public:
    LastErrorGuard() noexcept : saved_(GetLastError()) {}
    ~LastErrorGuard() noexcept { SetLastError(saved_); }
    LastErrorGuard(const LastErrorGuard&) = delete;
    LastErrorGuard& operator=(const LastErrorGuard&) = delete;
private:
    DWORD saved_;
};

// Zero-alloc, lock-free HWND cache for TrayClockWClass and TrayNotifyWnd.
// Hot path is two relaxed/acquire atomic pointer compares (no GetClassName/wcsstr).
class TrayThemeScopeFilter {
public:
    void RegisterClock(HWND hwnd) noexcept {
        clockHwnd_.store(hwnd, std::memory_order_release);
    }
    void RegisterNotify(HWND hwnd) noexcept {
        notifyHwnd_.store(hwnd, std::memory_order_release);
    }
    void ClearIfDestroyed(HWND hwnd) noexcept {
        HWND expected = hwnd;
        clockHwnd_.compare_exchange_strong(expected, nullptr,
            std::memory_order_acq_rel, std::memory_order_relaxed);
        expected = hwnd;
        notifyHwnd_.compare_exchange_strong(expected, nullptr,
            std::memory_order_acq_rel, std::memory_order_relaxed);
    }

    bool MatchesHwndFast(HWND hwnd) const noexcept {
        if (hwnd == nullptr) {
            return false;
        }
        return hwnd == clockHwnd_.load(std::memory_order_acquire) ||
               hwnd == notifyHwnd_.load(std::memory_order_acquire);
    }

    static bool IsTargetClassNameW(const wchar_t* cls) noexcept {
        if (cls == nullptr) {
            return false;
        }
        return std::wcscmp(cls, L"TrayClockWClass") == 0 ||
               std::wcscmp(cls, L"TrayNotifyWnd") == 0;
    }

    static bool IsTargetClassNameA(const char* cls) noexcept {
        if (cls == nullptr) {
            return false;
        }
        return std::strcmp(cls, "TrayClockWClass") == 0 ||
               std::strcmp(cls, "TrayNotifyWnd") == 0;
    }

    static bool IsExcludedClassNameW(const wchar_t* cls) noexcept {
        if (cls == nullptr) {
            return false;
        }
        return std::wcscmp(cls, L"TrayShowDesktopButtonWClass") == 0 ||
               std::wcscmp(cls, L"MSTaskListWClass") == 0 ||
               std::wcscmp(cls, L"ReBarWindow32") == 0 ||
               std::wcscmp(cls, L"MSTaskSwWClass") == 0;
    }

    static bool IsExcludedClassNameA(const char* cls) noexcept {
        if (cls == nullptr) {
            return false;
        }
        return std::strcmp(cls, "TrayShowDesktopButtonWClass") == 0 ||
               std::strcmp(cls, "MSTaskListWClass") == 0 ||
               std::strcmp(cls, "ReBarWindow32") == 0 ||
               std::strcmp(cls, "MSTaskSwWClass") == 0;
    }

    // Hot-path DC check: returns true only when WindowFromDC(hdc) is one of
    // the two scoped tray windows. Explicitly excludes Show Desktop sliver.
    // Falls back to a fixed stack buffer only on cache miss.
    bool MatchesDc(HDC hdc) noexcept {
        if (hdc == nullptr) {
            return false;
        }
        HWND hwnd = WindowFromDC(hdc);
        if (hwnd == nullptr) {
            return false;
        }
        if (MatchesHwndFast(hwnd)) {
            return true;
        }
        char cls[40] = {};
        if (GetClassNameA(hwnd, cls, static_cast<int>(sizeof(cls))) <= 0) {
            return false;
        }
        if (IsExcludedClassNameA(cls)) {
            return false;
        }
        if (std::strcmp(cls, "TrayClockWClass") == 0) {
            RegisterClock(hwnd);
            return true;
        }
        if (std::strcmp(cls, "TrayNotifyWnd") == 0) {
            RegisterNotify(hwnd);
            return true;
        }
        return false;
    }

private:
    std::atomic<HWND> clockHwnd_{nullptr};
    std::atomic<HWND> notifyHwnd_{nullptr};
};

// RAII depth guard for scoped uxtheme re-entrancy tracking on the calling thread.
class ThreadScopeGuard {
public:
    explicit ThreadScopeGuard(bool& flag) noexcept
        : flag_(flag), prev_(flag) {
        flag_ = true;
    }
    ~ThreadScopeGuard() noexcept { flag_ = prev_; }
    ThreadScopeGuard(const ThreadScopeGuard&) = delete;
    ThreadScopeGuard& operator=(const ThreadScopeGuard&) = delete;
    bool WasNested() const noexcept { return prev_; }
private:
    bool& flag_;
    bool prev_;
};

// ---- Scoped Start button (class "Start") pure helpers ---------------------
enum class StartButtonState {
    Normal = 0,
    Hover = 1,
    Pressed = 2,
};

struct StartButtonColors {
    COLORREF bg;
    COLORREF fg;
};

inline bool ResolveStartButtonEnabled(const wchar_t* envValue) noexcept {
    return ClockProbeEnvValueEnabled(envValue);
}

inline StartButtonState ResolveStartButtonState(bool pressed,
    bool hovered) noexcept {
    if (pressed) {
        return StartButtonState::Pressed;
    }
    if (hovered) {
        return StartButtonState::Hover;
    }
    return StartButtonState::Normal;
}

inline bool IsStartButtonClassNameA(const char* cls) noexcept {
    return cls != nullptr && std::strcmp(cls, "Start") == 0;
}

inline bool IsStartButtonClassNameW(const wchar_t* cls) noexcept {
    return cls != nullptr && std::wcscmp(cls, L"Start") == 0;
}

inline COLORREF AdjustColorLuminance(COLORREF base, int delta) noexcept {
    auto clamp = [](int v) -> unsigned char {
        if (v < 0) return 0u;
        if (v > 255) return 255u;
        return static_cast<unsigned char>(v);
    };
    return RGB(
        clamp(static_cast<int>(GetRValue(base)) + delta),
        clamp(static_cast<int>(GetGValue(base)) + delta),
        clamp(static_cast<int>(GetBValue(base)) + delta));
}

// Normal state matches baseBg exactly (no white/gray seam box). Hover/Pressed
// apply subtle luminance shifts appropriate for light or dark taskbars.
inline StartButtonColors ComputeStartButtonColors(StartButtonState state,
    COLORREF baseBg) noexcept {
    const bool lightBg = ClockColorLuminance(baseBg) >= 140u;
    const COLORREF fg = lightBg ? RGB(0, 0, 0) : RGB(255, 255, 255);
    COLORREF bg = baseBg;
    if (state == StartButtonState::Hover) {
        bg = lightBg ? AdjustColorLuminance(baseBg, -22)
                     : AdjustColorLuminance(baseBg, +26);
    } else if (state == StartButtonState::Pressed) {
        bg = lightBg ? AdjustColorLuminance(baseBg, -44)
                     : AdjustColorLuminance(baseBg, -24);
    }
    return {bg, fg};
}

// Renders a 4x4 supersampled Windows 8.1/10 perspective 4-pane logo onto an
// opaque 32bpp top-down BGRA buffer (alpha=0xFF on every pixel, zero bleed).
inline unsigned int RenderStartButtonFlagOpaque(unsigned long* pixels,
    int width, int height, const StartButtonColors& colors) noexcept {
    if (pixels == nullptr || width <= 0 || height <= 0) {
        return 0u;
    }
    const unsigned int bgR = GetRValue(colors.bg);
    const unsigned int bgG = GetGValue(colors.bg);
    const unsigned int bgB = GetBValue(colors.bg);
    const unsigned int fgR = GetRValue(colors.fg);
    const unsigned int fgG = GetGValue(colors.fg);
    const unsigned int fgB = GetBValue(colors.fg);

    // Logo fits cleanly inside 48x40 or 54x40 (18x18 normalized box centered).
    const double logoSize = static_cast<double>(
        height < width ? height : width) * 0.45;
    const double left = (static_cast<double>(width) - logoSize) * 0.5;
    const double top = (static_cast<double>(height) - logoSize) * 0.5;

    auto insideFlag = [&](double sx, double sy) -> bool {
        const double u = (sx - left) / logoSize;
        const double v = (sy - top) / logoSize;
        if (u < 0.0 || u > 1.0) {
            return false;
        }
        // Perspective trapezoid: left edge narrowed [0.14..0.86], right [0.0..1.0].
        const double yTop = 0.14 * (1.0 - u);
        const double yBot = 1.0 - 0.14 * (1.0 - u);
        if (v < yTop || v > yBot) {
            return false;
        }
        // Crisp cross-gap separating the 4 panes.
        if (u > 0.415 && u < 0.485) {
            return false;
        }
        const double vMid = 0.5;
        if (v > vMid - 0.035 && v < vMid + 0.035) {
            return false;
        }
        return true;
    };

    unsigned int lit = 0u;
    for (int y = 0; y < height; ++y) {
        for (int x = 0; x < width; ++x) {
            unsigned int hits = 0u;
            for (int sy = 0; sy < 4; ++sy) {
                for (int sx = 0; sx < 4; ++sx) {
                    if (insideFlag(x + (sx + 0.5) * 0.25,
                                   y + (sy + 0.5) * 0.25)) {
                        ++hits;
                    }
                }
            }
            if (hits == 0u) {
                pixels[y * width + x] =
                    0xFF000000u | (bgR << 16) | (bgG << 8) | bgB;
            } else {
                const unsigned int cov = (hits * 255u + 8u) / 16u;
                const unsigned int inv = 255u - cov;
                const unsigned int r = (fgR * cov + bgR * inv + 127u) / 255u;
                const unsigned int g = (fgG * cov + bgG * inv + 127u) / 255u;
                const unsigned int b = (fgB * cov + bgB * inv + 127u) / 255u;
                pixels[y * width + x] =
                    0xFF000000u | (r << 16) | (g << 8) | b;
                ++lit;
            }
        }
    }
    return lit;
}

inline const wchar_t* StartButtonBitmapFileName(StartButtonState state) noexcept {
    switch (state) {
    case StartButtonState::Hover:
        return L"start_hover.bmp";
    case StartButtonState::Pressed:
        return L"start_pressed.bmp";
    case StartButtonState::Normal:
    default:
        return L"start_normal.bmp";
    }
}

// Builds slot-local path <slotBaseDir>\start81\start_{normal|hover|pressed}.bmp.
// Never falls back to System32.
inline bool BuildSlotStartBitmapPath(const wchar_t* slotBaseDir,
    StartButtonState state, wchar_t* out, size_t outChars) noexcept {
    if (slotBaseDir == nullptr || slotBaseDir[0] == L'\0' ||
        out == nullptr || outChars == 0) {
        return false;
    }
    out[0] = L'\0';
    const wchar_t* fileName = StartButtonBitmapFileName(state);
    const wchar_t* subDir = L"start81\\";
    const size_t baseLen = std::wcslen(slotBaseDir);
    const bool hasSep = slotBaseDir[baseLen - 1] == L'\\' ||
        slotBaseDir[baseLen - 1] == L'/';
    const size_t sepLen = hasSep ? 0u : 1u;
    const size_t subLen = std::wcslen(subDir);
    const size_t fileLen = std::wcslen(fileName);
    const size_t total = baseLen + sepLen + subLen + fileLen;
    if (total + 1u > outChars) {
        return false;
    }
    size_t pos = 0u;
    std::wmemcpy(out, slotBaseDir, baseLen);
    pos += baseLen;
    if (!hasSep) {
        out[pos++] = L'\\';
    }
    std::wmemcpy(out + pos, subDir, subLen);
    pos += subLen;
    std::wmemcpy(out + pos, fileName, fileLen);
    pos += fileLen;
    out[pos] = L'\0';
    return true;
}

// Pure parser for uncompressed 32bpp BI_RGB BMP files (no GDI/LoadImageW).
inline bool ParseStartBmp32Info(const unsigned char* bytes, size_t size,
    int& widthOut, int& heightOut, bool& topDownOut,
    size_t& pixelOffsetOut) noexcept {
    widthOut = 0;
    heightOut = 0;
    topDownOut = false;
    pixelOffsetOut = 0;
    if (bytes == nullptr || size < 54u) {
        return false;
    }
    if (bytes[0] != 'B' || bytes[1] != 'M') {
        return false;
    }
    auto readU32 = [&](size_t off) -> unsigned int {
        return static_cast<unsigned int>(bytes[off]) |
               (static_cast<unsigned int>(bytes[off + 1]) << 8) |
               (static_cast<unsigned int>(bytes[off + 2]) << 16) |
               (static_cast<unsigned int>(bytes[off + 3]) << 24);
    };
    auto readU16 = [&](size_t off) -> unsigned int {
        return static_cast<unsigned int>(bytes[off]) |
               (static_cast<unsigned int>(bytes[off + 1]) << 8);
    };
    const unsigned int pixelOffset = readU32(10);
    const unsigned int dibSize = readU32(14);
    if (dibSize < 40u || pixelOffset < 54u || pixelOffset >= size) {
        return false;
    }
    const int w = static_cast<int>(readU32(18));
    const int hRaw = static_cast<int>(readU32(22));
    const unsigned int planes = readU16(26);
    const unsigned int bpp = readU16(28);
    const unsigned int comp = readU32(30);
    if (w <= 0 || w > 256 || hRaw == 0 || planes != 1u || bpp != 32u || comp != 0u) {
        return false;
    }
    const bool topDown = hRaw < 0;
    const int h = topDown ? -hRaw : hRaw;
    if (h <= 0 || h > 256) {
        return false;
    }
    const size_t pixelBytes = static_cast<size_t>(w) * static_cast<size_t>(h) * 4u;
    if (size - pixelOffset < pixelBytes) {
        return false;
    }
    widthOut = w;
    heightOut = h;
    topDownOut = topDown;
    pixelOffsetOut = pixelOffset;
    return true;
}

inline bool VerifyStartBmpPremultiplied(const unsigned long* pixels,
    int width, int height) noexcept {
    if (pixels == nullptr || width <= 0 || height <= 0) {
        return false;
    }
    const size_t total = static_cast<size_t>(width) * static_cast<size_t>(height);
    for (size_t i = 0; i < total; ++i) {
        if (!ClockIsPremultipliedValid(pixels[i])) {
            return false;
        }
    }
    return true;
}

// Fixed-capacity, zero-alloc negative cache for missing COM CLSIDs
// (0x80040154 / REGDB_E_CLASSNOTREG) so UI threads skip repeated registry
// probes and log spam. Caller synchronizes concurrent writes (or uses TLS).
class ClsidNegativeCache {
public:
    static constexpr size_t kCapacity = 64u;

    bool Contains(const GUID& clsid) const noexcept {
        for (size_t i = 0; i < count_; ++i) {
            if (std::memcmp(&entries_[i], &clsid, sizeof(GUID)) == 0) {
                return true;
            }
        }
        return false;
    }

    bool Record(const GUID& clsid) noexcept {
        if (Contains(clsid)) {
            return true;
        }
        if (count_ >= kCapacity) {
            return false;
        }
        entries_[count_++] = clsid;
        return true;
    }

    size_t Count() const noexcept {
        return count_;
    }

    void Clear() noexcept {
        count_ = 0u;
    }

private:
    GUID entries_[kCapacity] = {};
    size_t count_ = 0u;
};

}  // namespace wrp81
