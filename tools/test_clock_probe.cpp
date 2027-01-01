// TDD test for the bounded TrayClockWClass probe helpers.
// These helpers decide whether a clock diagnostic line may be emitted and
// whether a GDI rectangle overlaps the clock client area. They perform no
// Win32 calls, so the probe budget/format contract can be tested standalone.
#include "../src/clock_probe.h"

#include <cstdio>
#include <cstring>
#include <cwchar>

namespace {

int g_failures = 0;

void Check(const char* name, bool condition) {
    if (condition) {
        std::printf("PASS %s\n", name);
        return;
    }
    std::printf("FAIL %s\n", name);
    ++g_failures;
}

int WINAPI FakeTimeFormatEx(LPCWSTR, DWORD flags, const SYSTEMTIME* st,
    LPCWSTR, LPWSTR out, int outChars) {
    if (st == nullptr || out == nullptr || outChars <= 0 || flags != TIME_NOSECONDS) {
        return 0;
    }
    const unsigned hour12 = (st->wHour % 12) == 0 ? 12u : (st->wHour % 12u);
    const wchar_t* ampm = st->wHour < 12 ? L"AM" : L"PM";
    const int n = std::swprintf(out, static_cast<size_t>(outChars),
        L"%u:%02u %ls", hour12, static_cast<unsigned>(st->wMinute), ampm);
    return n > 0 ? n + 1 : 0;
}

int WINAPI FakeDateFormatEx(LPCWSTR, DWORD flags, const SYSTEMTIME* st,
    LPCWSTR, LPWSTR out, int outChars, LPCWSTR) {
    if (st == nullptr || out == nullptr || outChars <= 0 || flags != DATE_SHORTDATE) {
        return 0;
    }
    // Include Unicode LRM marks matching Windows GetDateFormatEx output.
    const int n = std::swprintf(out, static_cast<size_t>(outChars),
        L"\u200E%u/\u200E%u/\u200E%04u",
        static_cast<unsigned>(st->wMonth),
        static_cast<unsigned>(st->wDay),
        static_cast<unsigned>(st->wYear));
    return n > 0 ? n + 1 : 0;
}

int WINAPI FailingTimeFormatEx(LPCWSTR, DWORD, const SYSTEMTIME*,
    LPCWSTR, LPWSTR, int) {
    return 0;
}

struct FakeDcState {
    int saveCalls;
    int restoreCalls;
    int clipCalls;
    int selectCalls;
    int bkModeCalls;
    int textColorCalls;
    int bkColorCalls;
    int savedDepth;
    int lastSavedId;
    int lastRestoredId;
    RECT lastClip;
    int clipReturn;
    HGDIOBJ curFont;
    HGDIOBJ curBrush;
    HGDIOBJ curPen;
    int curBkMode;
    COLORREF curTextColor;
    COLORREF curBkColor;
};

FakeDcState g_fakeDc = {};

int FakeSaveDc(HDC) {
    ++g_fakeDc.saveCalls;
    ++g_fakeDc.savedDepth;
    g_fakeDc.lastSavedId = g_fakeDc.savedDepth;
    return g_fakeDc.savedDepth;
}

BOOL FakeRestoreDc(HDC, int savedId) {
    ++g_fakeDc.restoreCalls;
    g_fakeDc.lastRestoredId = savedId;
    if (savedId == g_fakeDc.savedDepth && g_fakeDc.savedDepth > 0) {
        --g_fakeDc.savedDepth;
        return TRUE;
    }
    return FALSE;
}

int FakeIntersectClipRect(HDC, int l, int t, int r, int b) {
    ++g_fakeDc.clipCalls;
    g_fakeDc.lastClip = {l, t, r, b};
    return g_fakeDc.clipReturn;
}

HGDIOBJ FakeSelectObject(HDC, HGDIOBJ obj) {
    ++g_fakeDc.selectCalls;
    const uintptr_t tag = reinterpret_cast<uintptr_t>(obj);
    if (tag >= 0x100 && tag < 0x200) {
        HGDIOBJ prev = g_fakeDc.curFont;
        g_fakeDc.curFont = obj;
        return prev;
    }
    if (tag >= 0x200 && tag < 0x300) {
        HGDIOBJ prev = g_fakeDc.curBrush;
        g_fakeDc.curBrush = obj;
        return prev;
    }
    HGDIOBJ prev = g_fakeDc.curPen;
    g_fakeDc.curPen = obj;
    return prev;
}

int FakeSetBkMode(HDC, int mode) {
    ++g_fakeDc.bkModeCalls;
    const int prev = g_fakeDc.curBkMode;
    g_fakeDc.curBkMode = mode;
    return prev;
}

COLORREF FakeSetTextColor(HDC, COLORREF c) {
    ++g_fakeDc.textColorCalls;
    const COLORREF prev = g_fakeDc.curTextColor;
    g_fakeDc.curTextColor = c;
    return prev;
}

COLORREF FakeSetBkColor(HDC, COLORREF c) {
    ++g_fakeDc.bkColorCalls;
    const COLORREF prev = g_fakeDc.curBkColor;
    g_fakeDc.curBkColor = c;
    return prev;
}

}  // namespace

int main() {
    using namespace wrp81;

    {
        ClockProbeBudget budget = {0, 0};
        const bool expected[] = {
            true, true, false, false, false, false, true, false,
            false, false, false, true, false, false, false, false,
        };
        bool allMatch = true;
        for (bool want : expected) {
            const bool got = ClockProbeBudgetShouldEmit(budget, 2, 5, 4);
            if (got != want) {
                allMatch = false;
            }
        }
        Check("budget first-then-stride emits exactly expected indices", allMatch);
        Check("budget seen count tracks every call", budget.seen == 16);
        Check("budget emitted count stops at max", budget.emitted == 4);
    }

    {
        ClockProbeBudget budget = {0, 0};
        Check("budget max zero rejects first call",
            !ClockProbeBudgetShouldEmit(budget, 4, 0, 0));
        Check("budget max zero does not emit", budget.emitted == 0);
        Check("budget stride zero emits only first window",
            ClockProbeBudgetShouldEmit(budget, 2, 0, 4) &&
            ClockProbeBudgetShouldEmit(budget, 2, 0, 4) &&
            !ClockProbeBudgetShouldEmit(budget, 2, 0, 4));
    }

    {
        const RECT clock = {100, 50, 170, 87};
        Check("overlap inside", ClockProbeRectsOverlap(clock, RECT{120, 60, 130, 70}));
        Check("overlap partial left", ClockProbeRectsOverlap(clock, RECT{90, 0, 110, 100}));
        Check("overlap contains clock", ClockProbeRectsOverlap(clock, RECT{0, 0, 300, 300}));
        Check("overlap touching left edge rejected",
            !ClockProbeRectsOverlap(clock, RECT{70, 50, 100, 87}));
        Check("overlap touching right edge rejected",
            !ClockProbeRectsOverlap(clock, RECT{170, 50, 190, 87}));
        Check("overlap disjoint rejected",
            !ClockProbeRectsOverlap(clock, RECT{0, 0, 20, 20}));
        Check("overlap empty candidate rejected",
            !ClockProbeRectsOverlap(clock, RECT{110, 60, 110, 70}));
        Check("overlap empty clock rejected",
            !ClockProbeRectsOverlap(RECT{0, 0, 0, 0}, clock));
    }

    {
        Check("env null disabled", !ClockProbeEnvValueEnabled(nullptr));
        Check("env empty disabled", !ClockProbeEnvValueEnabled(L""));
        Check("env zero disabled", !ClockProbeEnvValueEnabled(L"0"));
        Check("env off disabled", !ClockProbeEnvValueEnabled(L"off"));
        Check("env 1 enabled", ClockProbeEnvValueEnabled(L"1"));
        Check("env yes enabled", ClockProbeEnvValueEnabled(L"yes"));
        Check("env true mixed-case enabled", ClockProbeEnvValueEnabled(L"TrUe"));
        Check("env on with spaces enabled", ClockProbeEnvValueEnabled(L"  on\t"));
        Check("env garbage disabled", !ClockProbeEnvValueEnabled(L"enabled"));
    }

    {
        const RECT window = {1850, 1000, 1920, 1040};
        const RECT client = {0, 0, 70, 40};
        const RECT clip = {0, 0, 70, 37};
        char line[512] = {0};
        const int n = FormatClockProbeStateLine(line, sizeof(line), "beginpaint",
            "TrayClockWClass", 0x470BA0ull, window, client, 0x96000000UL,
            1, clip, 2, 0UL);
        const char* expected =
            "wrp81: clockprobe state site=beginpaint hwnd=0x0000000000470BA0 "
            "class=TrayClockWClass win=(1850,1000)-(1920,1040) "
            "client=(0,0)-(70,40) style=0x96000000 ws_visible=1 visible=1 "
            "clip=(0,0)-(70,37) clipret=2 err=0\r\n";
        Check("state formatter exact content", n > 0 && std::strcmp(line, expected) == 0);
        Check("state formatter returns length", n == static_cast<int>(std::strlen(line)));
        Check("state formatter null buffer rejected",
            FormatClockProbeStateLine(nullptr, 0, "x", "x", 0, window,
                client, 0, 0, clip, 0, 0) == -1);

        char tiny[24] = {0};
        Check("state formatter truncation rejected",
            FormatClockProbeStateLine(tiny, sizeof(tiny), "beginpaint",
                "TrayClockWClass", 0x470BA0ull, window, client, 0x96000000UL,
                1, clip, 2, 0UL) == -1);
    }

    // Env flag resolution: EXPLORER81_CLOCK_LIVE_DRAW defaults off; legacy
    // fallback stays off unless explicitly requested and live draw is off.
    {
        const ClockDrawMode defMode = ResolveClockDrawMode(nullptr, nullptr);
        Check("drawmode default off", !defMode.liveDraw && !defMode.legacyFallback);

        const ClockDrawMode zeroMode = ResolveClockDrawMode(L"0", L"0");
        Check("drawmode zeros off", !zeroMode.liveDraw && !zeroMode.legacyFallback);

        const ClockDrawMode liveOnly = ResolveClockDrawMode(L"1", nullptr);
        Check("drawmode live enabled disables legacy",
            liveOnly.liveDraw && !liveOnly.legacyFallback);

        const ClockDrawMode liveWins = ResolveClockDrawMode(L"true", L"1");
        Check("drawmode live overrides legacy fallback",
            liveWins.liveDraw && !liveWins.legacyFallback);

        const ClockDrawMode legacyOnly = ResolveClockDrawMode(L"0", L"1");
        Check("drawmode legacy only when explicitly requested",
            !legacyOnly.liveDraw && legacyOnly.legacyFallback);

        const ClockDrawMode legacyNullLive = ResolveClockDrawMode(nullptr, L" yes ");
        Check("drawmode legacy enabled with null live",
            !legacyNullLive.liveDraw && legacyNullLive.legacyFallback);
    }

    // Pure time/date formatting and LRM/RLM stripping.
    {
        SYSTEMTIME st = {};
        st.wYear = 2026;
        st.wMonth = 12;
        st.wDay = 27;
        st.wHour = 10;
        st.wMinute = 42;
        st.wSecond = 15;
        st.wMilliseconds = 250;

        ClockDisplayText formatted = {};
        Check("format succeeds with both callbacks",
            FormatClockDisplayText(st, &FakeTimeFormatEx, &FakeDateFormatEx, formatted));
        Check("format time exact",
            formatted.hasTime && std::wcscmp(formatted.time, L"10:42 AM") == 0);
        Check("format date strips bidi marks",
            formatted.hasDate && std::wcscmp(formatted.date, L"12/27/2026") == 0);

        ClockDisplayText noTime = {};
        Check("format fails when time callback fails",
            !FormatClockDisplayText(st, &FailingTimeFormatEx, &FakeDateFormatEx, noTime) &&
            !noTime.hasTime);

        ClockDisplayText nullDate = {};
        Check("format time-only when date callback null",
            FormatClockDisplayText(st, &FakeTimeFormatEx, nullptr, nullDate) &&
            nullDate.hasTime && !nullDate.hasDate);
    }

    // Minute rollover coalescing and bounded timer delay.
    {
        SYSTEMTIME t0 = {};
        t0.wYear = 2026; t0.wMonth = 12; t0.wDay = 27;
        t0.wHour = 10; t0.wMinute = 42; t0.wSecond = 10; t0.wMilliseconds = 200;

        ClockMinuteKey last = {};
        Check("coalesce initial invalid key redraws",
            ClockShouldRedraw(last, t0, false));

        last = MakeClockMinuteKey(t0);
        SYSTEMTIME sameMin = t0;
        sameMin.wSecond = 55;
        Check("coalesce same minute skips redraw",
            !ClockShouldRedraw(last, sameMin, false));
        Check("coalesce same minute forced redraws",
            ClockShouldRedraw(last, sameMin, true));

        SYSTEMTIME nextMin = t0;
        nextMin.wMinute = 43;
        nextMin.wSecond = 0;
        Check("coalesce minute rollover redraws",
            ClockShouldRedraw(last, nextMin, false));

        SYSTEMTIME midnight = t0;
        midnight.wDay = 28; midnight.wHour = 0; midnight.wMinute = 0;
        Check("coalesce date rollover redraws",
            ClockShouldRedraw(last, midnight, false));

        const unsigned int wait10 = ClockMsUntilNextMinute(t0, 150u, 60500u);
        Check("next minute delay exact at 10.200s", wait10 == 49950u);

        SYSTEMTIME endMin = t0;
        endMin.wSecond = 59; endMin.wMilliseconds = 900;
        const unsigned int waitClampMin = ClockMsUntilNextMinute(endMin, 150u, 60500u);
        Check("next minute delay clamped at min 1000ms", waitClampMin == 1000u);

        SYSTEMTIME startMin = t0;
        startMin.wSecond = 0; startMin.wMilliseconds = 0;
        const unsigned int waitClampMax = ClockMsUntilNextMinute(startMin, 150u, 15000u);
        Check("next minute delay clamped at max bound", waitClampMax == 15000u);
    }

    // Rect-fit check for 70x38 TrayClockWClass and edge cases.
    {
        const RECT clock70x38 = {0, 0, 70, 38};
        const ClockTextLayout twoLine = ComputeClockTextLayout(
            clock70x38, SIZE{48, 15}, SIZE{56, 15});
        Check("layout 70x38 selects two lines",
            twoLine.drawTime && twoLine.drawDate && twoLine.twoLine);
        Check("layout 70x38 time strictly inside client",
            ClockRectInside(twoLine.timeRect, clock70x38));
        Check("layout 70x38 date strictly inside client",
            ClockRectInside(twoLine.dateRect, clock70x38));
        Check("layout 70x38 lines do not overlap",
            twoLine.timeRect.bottom <= twoLine.dateRect.top);

        const RECT shortClock = {0, 0, 70, 22};
        const ClockTextLayout singleLine = ComputeClockTextLayout(
            shortClock, SIZE{48, 15}, SIZE{56, 15});
        Check("layout 70x22 falls back to time-only",
            singleLine.drawTime && !singleLine.drawDate && !singleLine.twoLine);
        Check("layout 70x22 time strictly inside client",
            ClockRectInside(singleLine.timeRect, shortClock));

        const ClockTextLayout empty = ComputeClockTextLayout(
            RECT{0, 0, 0, 0}, SIZE{48, 15}, SIZE{56, 15});
        Check("layout empty rect draws nothing",
            !empty.drawTime && !empty.drawDate);

        Check("blit fits exact client rect",
            ClockBlitFitsClient(clock70x38, 0, 0, 70, 38));
        Check("blit rejects overflowing width",
            !ClockBlitFitsClient(clock70x38, 0, 0, 71, 38));
        Check("blit rejects negative origin",
            !ClockBlitFitsClient(clock70x38, -1, 0, 70, 38));
        Check("blit rejects empty extent",
            !ClockBlitFitsClient(clock70x38, 0, 0, 0, 38));
    }

    // Clip and DC/font/brush/pen restoration invariants.
    {
        const ClockGdiRestoreOps ops = {
            &FakeSaveDc,
            &FakeRestoreDc,
            &FakeIntersectClipRect,
            &FakeSelectObject,
            &FakeSetBkMode,
            &FakeSetTextColor,
            &FakeSetBkColor,
        };
        const HGDIOBJ origFont = reinterpret_cast<HGDIOBJ>(static_cast<uintptr_t>(0x101));
        const HGDIOBJ newFont = reinterpret_cast<HGDIOBJ>(static_cast<uintptr_t>(0x102));
        const HGDIOBJ origBrush = reinterpret_cast<HGDIOBJ>(static_cast<uintptr_t>(0x201));
        const HGDIOBJ newBrush = reinterpret_cast<HGDIOBJ>(static_cast<uintptr_t>(0x202));
        const HGDIOBJ origPen = reinterpret_cast<HGDIOBJ>(static_cast<uintptr_t>(0x301));
        const HGDIOBJ newPen = reinterpret_cast<HGDIOBJ>(static_cast<uintptr_t>(0x302));

        g_fakeDc = {};
        g_fakeDc.clipReturn = SIMPLEREGION;
        g_fakeDc.curFont = origFont;
        g_fakeDc.curBrush = origBrush;
        g_fakeDc.curPen = origPen;
        g_fakeDc.curBkMode = OPAQUE;
        g_fakeDc.curTextColor = RGB(1, 2, 3);
        g_fakeDc.curBkColor = RGB(4, 5, 6);

        const HDC fakeHdc = reinterpret_cast<HDC>(static_cast<uintptr_t>(0xDEAD));
        const RECT clip = {0, 0, 70, 38};
        {
            ClockDcGuard guard(fakeHdc, clip, ops);
            Check("dc guard active on valid clip", guard.Active());
            Check("dc guard clipped to exact client rect",
                g_fakeDc.lastClip.left == 0 && g_fakeDc.lastClip.top == 0 &&
                g_fakeDc.lastClip.right == 70 && g_fakeDc.lastClip.bottom == 38);
            guard.SelectFont(newFont);
            guard.SelectBrush(newBrush);
            guard.SelectPen(newPen);
            guard.SetBkMode(TRANSPARENT);
            guard.SetTextColor(RGB(255, 255, 255));
            guard.SetBkColor(RGB(0, 0, 0));
        }
        Check("dc guard restored saved depth to zero",
            g_fakeDc.saveCalls == 1 && g_fakeDc.restoreCalls == 1 &&
            g_fakeDc.savedDepth == 0 &&
            g_fakeDc.lastRestoredId == g_fakeDc.lastSavedId);
        Check("dc guard restored font/brush/pen",
            g_fakeDc.curFont == origFont &&
            g_fakeDc.curBrush == origBrush &&
            g_fakeDc.curPen == origPen);
        Check("dc guard restored bkMode/textColor/bkColor",
            g_fakeDc.curBkMode == OPAQUE &&
            g_fakeDc.curTextColor == RGB(1, 2, 3) &&
            g_fakeDc.curBkColor == RGB(4, 5, 6));

        // NULLREGION clip must reject drawing and immediately restore DC.
        g_fakeDc = {};
        g_fakeDc.clipReturn = NULLREGION;
        {
            ClockDcGuard guard(fakeHdc, clip, ops);
            Check("dc guard inactive on NULLREGION clip", !guard.Active());
        }
        Check("dc guard balanced save/restore on NULLREGION",
            g_fakeDc.saveCalls == 1 && g_fakeDc.restoreCalls == 1 &&
            g_fakeDc.savedDepth == 0);

        // Empty client rect must not even call SaveDC.
        g_fakeDc = {};
        g_fakeDc.clipReturn = SIMPLEREGION;
        {
            ClockDcGuard guard(fakeHdc, RECT{0, 0, 0, 0}, ops);
            Check("dc guard inactive on empty rect", !guard.Active());
        }
        Check("dc guard skips SaveDC on empty rect",
            g_fakeDc.saveCalls == 0 && g_fakeDc.restoreCalls == 0);
    }

    // Readable foreground contrast against actual tray/clock background.
    {
        Check("contrast white on white flips to black",
            ClockEnsureReadableTextColor(RGB(255, 255, 255), RGB(255, 255, 255)) == RGB(0, 0, 0));
        Check("contrast white on dark blue stays white",
            ClockEnsureReadableTextColor(RGB(255, 255, 255), RGB(24, 131, 215)) == RGB(255, 255, 255));
        Check("contrast black on dark blue flips to white",
            ClockEnsureReadableTextColor(RGB(0, 0, 0), RGB(20, 40, 80)) == RGB(255, 255, 255));
        Check("contrast black on white stays black",
            ClockEnsureReadableTextColor(RGB(0, 0, 0), RGB(255, 255, 255)) == RGB(0, 0, 0));
        Check("luminance bounds",
            ClockColorLuminance(RGB(0, 0, 0)) == 0 &&
            ClockColorLuminance(RGB(255, 255, 255)) == 255);
    }

    // Opt-in alpha-composited DIB draw gating and premultiplied AC_SRC_ALPHA invariants.
    {
        Check("alpha draw default off",
            !ResolveClockAlphaDrawEnabled(nullptr, nullptr));
        Check("alpha draw off when live draw off",
            !ResolveClockAlphaDrawEnabled(nullptr, L"1") &&
            !ResolveClockAlphaDrawEnabled(L"0", L"1"));
        Check("alpha draw off when live on but alpha unset",
            !ResolveClockAlphaDrawEnabled(L"1", nullptr) &&
            !ResolveClockAlphaDrawEnabled(L"1", L"0"));
        Check("alpha draw on when both live and alpha enabled",
            ResolveClockAlphaDrawEnabled(L"1", L"1") &&
            ResolveClockAlphaDrawEnabled(L"true", L" on "));

        // 2x2 top-down 32bpp DIB: background (0), mid-gray edge (128),
        // full white glyph (255), uneven ClearType-like pixel (10,200,50).
        unsigned long pixelsBlack[4] = {
            0x00000000u,
            0x00808080u,
            0x00FFFFFFu,
            0x000AC832u,
        };
        const unsigned int litBlack =
            ClockPremultiplyGlyphAlpha(pixelsBlack, 2, 2, RGB(0, 0, 0));
        Check("premultiply black counts non-zero glyph pixels", litBlack == 3u);
        Check("premultiply black keeps background transparent",
            pixelsBlack[0] == 0x00000000u);
        Check("premultiply black edge keeps cov alpha and zero RGB",
            pixelsBlack[1] == 0x80000000u);
        Check("premultiply black full stroke opaque 0xFF000000",
            pixelsBlack[2] == 0xFF000000u);
        Check("premultiply black uses max channel coverage",
            pixelsBlack[3] == 0xC8000000u);

        unsigned long pixelsColor[3] = {
            0x00000000u,
            0x00808080u,
            0x00FFFFFFu,
        };
        const unsigned int litColor =
            ClockPremultiplyGlyphAlpha(pixelsColor, 3, 1, RGB(200, 100, 50));
        Check("premultiply color counts non-zero glyph pixels", litColor == 2u);
        Check("premultiply color full pixel exact",
            pixelsColor[2] == 0xFFC86432u);
        bool allPremulValid = true;
        for (unsigned long px : pixelsColor) {
            if (!ClockIsPremultipliedValid(px)) {
                allPremulValid = false;
            }
        }
        Check("premultiply satisfies AC_SRC_ALPHA R/G/B <= A invariant",
            allPremulValid && !ClockIsPremultipliedValid(0x80FF0000u));
        Check("premultiply rejects null or empty buffer",
            ClockPremultiplyGlyphAlpha(nullptr, 2, 2, RGB(0, 0, 0)) == 0u &&
            ClockPremultiplyGlyphAlpha(pixelsColor, 0, 1, RGB(0, 0, 0)) == 0u &&
            ClockPremultiplyGlyphAlpha(pixelsColor, 1, -1, RGB(0, 0, 0)) == 0u);

        const RECT client70x38 = {0, 0, 70, 38};
        Check("alphablend config fits exact clock client rect",
            ClockAlphaBlendConfigValid(client70x38, 70, 38));
        Check("alphablend config rejects oversized DIB",
            !ClockAlphaBlendConfigValid(client70x38, 71, 38));
        Check("alphablend config rejects empty DIB",
            !ClockAlphaBlendConfigValid(client70x38, 0, 38));
    }

    // Opaque-background glyph compositing eliminates partial-alpha blueBleed halo.
    {
        unsigned long pixels[4] = {
            0x00000000u,  // pure background (cov=0)
            0x00808080u,  // antialiased edge (cov=128)
            0x00FFFFFFu,  // full stroke (cov=255)
            0x000AC832u,  // uneven channel coverage (cov=200)
        };
        const unsigned int lit = ClockCompositeGlyphOnOpaqueBg(
            pixels, 2, 2, RGB(0, 0, 0), RGB(255, 255, 255));
        Check("opaque composite counts non-zero glyph pixels", lit == 3u);
        bool allOpaque = true;
        bool allPremul = true;
        bool allNeutral = true;
        for (unsigned long px : pixels) {
            if (((px >> 24) & 0xFFu) != 0xFFu) {
                allOpaque = false;
            }
            if (!ClockIsPremultipliedValid(px)) {
                allPremul = false;
            }
            const int r = static_cast<int>((px >> 16) & 0xFFu);
            const int g = static_cast<int>((px >> 8) & 0xFFu);
            const int b = static_cast<int>(px & 0xFFu);
            if (r != g || g != b) {
                allNeutral = false;
            }
        }
        Check("opaque composite sets alpha=0xFF on every pixel", allOpaque);
        Check("opaque composite satisfies AC_SRC_ALPHA invariant", allPremul);
        Check("opaque composite black-on-white keeps all edge pixels neutral gray", allNeutral);
        Check("opaque composite bg pixel exact 0xFFFFFFFF", pixels[0] == 0xFFFFFFFFu);
        Check("opaque composite stroke pixel exact 0xFF000000", pixels[2] == 0xFF000000u);
        Check("opaque composite rejects null or empty buffer",
            ClockCompositeGlyphOnOpaqueBg(nullptr, 2, 2, RGB(0, 0, 0), RGB(255, 255, 255)) == 0u &&
            ClockCompositeGlyphOnOpaqueBg(pixels, 0, 2, RGB(0, 0, 0), RGB(255, 255, 255)) == 0u);
    }

    // Zero-alloc scoped uxtheme filter and RAII thread-scope guard.
    {
        TrayThemeScopeFilter filter;
        const HWND clockHwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x1001));
        const HWND notifyHwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x2002));
        const HWND otherHwnd = reinterpret_cast<HWND>(static_cast<uintptr_t>(0x3003));
        Check("scope filter empty rejects all",
            !filter.MatchesHwndFast(nullptr) &&
            !filter.MatchesHwndFast(clockHwnd) &&
            !filter.MatchesHwndFast(notifyHwnd));
        filter.RegisterClock(clockHwnd);
        filter.RegisterNotify(notifyHwnd);
        Check("scope filter matches registered clock and notify",
            filter.MatchesHwndFast(clockHwnd) &&
            filter.MatchesHwndFast(notifyHwnd) &&
            !filter.MatchesHwndFast(otherHwnd));
        filter.ClearIfDestroyed(clockHwnd);
        Check("scope filter clears only destroyed hwnd",
            !filter.MatchesHwndFast(clockHwnd) &&
            filter.MatchesHwndFast(notifyHwnd));
        filter.ClearIfDestroyed(notifyHwnd);
        Check("scope filter clears notify hwnd",
            !filter.MatchesHwndFast(notifyHwnd));
        Check("scope filter exact class name matching",
            TrayThemeScopeFilter::IsTargetClassNameA("TrayClockWClass") &&
            TrayThemeScopeFilter::IsTargetClassNameA("TrayNotifyWnd") &&
            !TrayThemeScopeFilter::IsTargetClassNameA("TaskBand2Composited::TaskBar") &&
            TrayThemeScopeFilter::IsTargetClassNameW(L"TrayClockWClass") &&
            TrayThemeScopeFilter::IsTargetClassNameW(L"TrayNotifyWnd") &&
            !TrayThemeScopeFilter::IsTargetClassNameW(L"ToolbarWindow32"));

        bool scoped = false;
        {
            ThreadScopeGuard g1(scoped);
            Check("thread scope guard sets flag and outer not nested",
                scoped && !g1.WasNested());
            {
                ThreadScopeGuard g2(scoped);
                Check("thread scope guard reports nested re-entrancy",
                    scoped && g2.WasNested());
            }
            Check("thread scope guard keeps outer flag after inner exit", scoped);
        }
        Check("thread scope guard restores flag on scope exit", !scoped);
    }

    // Slot-scoped theme override, TrayNotifyWnd seam color choice, and ShowDesktop exclusion.
    {
        wchar_t out[MAX_PATH] = {};
        Check("theme override prefers explicit env path",
            ResolveSlotThemeOverridePath(L"C:\\slot\\themes\\custom.msstyles",
                L"C:\\slot\\themes\\aerolite.msstyles", out, ARRAYSIZE(out)) &&
            std::wcscmp(out, L"C:\\slot\\themes\\custom.msstyles") == 0);
        Check("theme override trims whitespace",
            ResolveSlotThemeOverridePath(L"  C:\\slot\\a.msstyles \t",
                L"C:\\slot\\b.msstyles", out, ARRAYSIZE(out)) &&
            std::wcscmp(out, L"C:\\slot\\a.msstyles") == 0);
        Check("theme override falls back when env null or empty",
            ResolveSlotThemeOverridePath(nullptr,
                L"C:\\slot\\b.msstyles", out, ARRAYSIZE(out)) &&
            std::wcscmp(out, L"C:\\slot\\b.msstyles") == 0 &&
            ResolveSlotThemeOverridePath(L"   ",
                L"C:\\slot\\b.msstyles", out, ARRAYSIZE(out)) &&
            std::wcscmp(out, L"C:\\slot\\b.msstyles") == 0);
        wchar_t tinyTheme[8] = {};
        Check("theme override rejects buffer overflow",
            !ResolveSlotThemeOverridePath(L"C:\\slot\\custom.msstyles",
                L"C:\\slot\\b.msstyles", tinyTheme, ARRAYSIZE(tinyTheme)));

        Check("seam bg prefers TrayNotifyWnd pixel",
            ClockChooseSeamBgColor(RGB(255, 255, 255), RGB(240, 240, 240), RGB(10, 20, 30)) ==
                RGB(255, 255, 255));
        Check("seam bg falls back to clock pixel when notify invalid",
            ClockChooseSeamBgColor(CLR_INVALID, RGB(0, 0, 0), RGB(240, 240, 240)) ==
                RGB(0, 0, 0));
        Check("seam bg falls back to default when both invalid",
            ClockChooseSeamBgColor(CLR_INVALID, CLR_INVALID, RGB(240, 240, 240)) ==
                RGB(240, 240, 240));
        Check("seam bg ex prefers screen backdrop pixel",
            ClockChooseSeamBgColorEx(RGB(24, 131, 215), RGB(255, 255, 255),
                RGB(0, 0, 0), RGB(240, 240, 240)) == RGB(24, 131, 215));
        Check("seam bg ex falls back to notify then clock",
            ClockChooseSeamBgColorEx(CLR_INVALID, RGB(255, 255, 255),
                RGB(0, 0, 0), RGB(240, 240, 240)) == RGB(255, 255, 255) &&
            ClockChooseSeamBgColorEx(CLR_INVALID, CLR_INVALID,
                RGB(0, 0, 0), RGB(240, 240, 240)) == RGB(0, 0, 0));

        wchar_t muiOut[MAX_PATH] = {};
        Check("slot theme mui path exact",
            BuildSlotThemeMuiPath(L"C:\\slot\\themes\\win81\\aerolite.msstyles",
                L"en-US", muiOut, ARRAYSIZE(muiOut)) &&
            std::wcscmp(muiOut,
                L"C:\\slot\\themes\\win81\\en-US\\aerolite.msstyles.mui") == 0);
        wchar_t tinyMui[12] = {};
        Check("slot theme mui path rejects overflow",
            !BuildSlotThemeMuiPath(L"C:\\slot\\themes\\win81\\aerolite.msstyles",
                L"en-US", tinyMui, ARRAYSIZE(tinyMui)));

        Check("show desktop button and tasklist classes explicitly excluded (A/W)",
            TrayThemeScopeFilter::IsExcludedClassNameA("TrayShowDesktopButtonWClass") &&
            TrayThemeScopeFilter::IsExcludedClassNameA("MSTaskListWClass") &&
            TrayThemeScopeFilter::IsExcludedClassNameA("ReBarWindow32") &&
            TrayThemeScopeFilter::IsExcludedClassNameA("MSTaskSwWClass") &&
            !TrayThemeScopeFilter::IsExcludedClassNameA("TrayClockWClass") &&
            !TrayThemeScopeFilter::IsExcludedClassNameA("TrayNotifyWnd") &&
            TrayThemeScopeFilter::IsExcludedClassNameW(L"TrayShowDesktopButtonWClass") &&
            TrayThemeScopeFilter::IsExcludedClassNameW(L"MSTaskListWClass") &&
            TrayThemeScopeFilter::IsExcludedClassNameW(L"ReBarWindow32") &&
            TrayThemeScopeFilter::IsExcludedClassNameW(L"MSTaskSwWClass") &&
            !TrayThemeScopeFilter::IsExcludedClassNameW(L"TrayClockWClass") &&
            !TrayThemeScopeFilter::IsExcludedClassNameW(L"TrayNotifyWnd"));
    }

    // Scoped Start button helpers (normal/hover/pressed, seamless bg, 4-pane flag).
    {
        Check("start button env default off",
            !ResolveStartButtonEnabled(nullptr) &&
            !ResolveStartButtonEnabled(L"") &&
            !ResolveStartButtonEnabled(L"0"));
        Check("start button env enabled",
            ResolveStartButtonEnabled(L"1") &&
            ResolveStartButtonEnabled(L" true "));

        Check("start button state resolution",
            ResolveStartButtonState(false, false) == StartButtonState::Normal &&
            ResolveStartButtonState(false, true) == StartButtonState::Hover &&
            ResolveStartButtonState(true, false) == StartButtonState::Pressed &&
            ResolveStartButtonState(true, true) == StartButtonState::Pressed);

        Check("start button exact class matcher (A/W)",
            IsStartButtonClassNameA("Start") &&
            !IsStartButtonClassNameA("MSTaskListWClass") &&
            !IsStartButtonClassNameA("ReBarWindow32") &&
            !IsStartButtonClassNameA("MSTaskSwWClass") &&
            !IsStartButtonClassNameA("TrayShowDesktopButtonWClass") &&
            !IsStartButtonClassNameA("TrayClockWClass") &&
            IsStartButtonClassNameW(L"Start") &&
            !IsStartButtonClassNameW(L"TrayNotifyWnd"));

        const COLORREF baseBlue = RGB(24, 131, 215);
        const StartButtonColors normal =
            ComputeStartButtonColors(StartButtonState::Normal, baseBlue);
        const StartButtonColors hover =
            ComputeStartButtonColors(StartButtonState::Hover, baseBlue);
        const StartButtonColors pressed =
            ComputeStartButtonColors(StartButtonState::Pressed, baseBlue);
        Check("start button normal matches base bg seamlessly",
            normal.bg == baseBlue && normal.fg == RGB(255, 255, 255));
        Check("start button hover differs from normal and pressed",
            hover.bg != normal.bg && pressed.bg != normal.bg &&
            hover.bg != pressed.bg);
        Check("start button hover brighter than normal on blue",
            ClockColorLuminance(hover.bg) > ClockColorLuminance(normal.bg));
        Check("start button pressed darker than normal on blue",
            ClockColorLuminance(pressed.bg) < ClockColorLuminance(normal.bg));

        unsigned long pixels[54 * 40] = {};
        const unsigned int lit = RenderStartButtonFlagOpaque(
            pixels, 54, 40, normal);
        Check("start button flag renders non-zero logo pixels", lit > 50u);
        bool allOpaque = true;
        bool hasFg = false;
        bool hasBg = false;
        const unsigned long wantFg = 0xFF000000u |
            (static_cast<unsigned long>(GetRValue(normal.fg)) << 16) |
            (static_cast<unsigned long>(GetGValue(normal.fg)) << 8) |
            static_cast<unsigned long>(GetBValue(normal.fg));
        const unsigned long wantBg = 0xFF000000u |
            (static_cast<unsigned long>(GetRValue(normal.bg)) << 16) |
            (static_cast<unsigned long>(GetGValue(normal.bg)) << 8) |
            static_cast<unsigned long>(GetBValue(normal.bg));
        for (unsigned long px : pixels) {
            if (((px >> 24) & 0xFFu) != 0xFFu) {
                allOpaque = false;
            }
            if (px == wantFg) hasFg = true;
            if (px == wantBg) hasBg = true;
        }
        Check("start button flag all pixels alpha=0xFF with fg and bg",
            allOpaque && hasFg && hasBg);
        Check("start button flag rejects null/empty",
            RenderStartButtonFlagOpaque(nullptr, 54, 40, normal) == 0u &&
            RenderStartButtonFlagOpaque(pixels, 0, 40, normal) == 0u);

        wchar_t bmpPath[MAX_PATH] = {};
        Check("slot start bitmap paths exact for all 3 states",
            BuildSlotStartBitmapPath(L"C:\\slot\\cache", StartButtonState::Normal,
                bmpPath, ARRAYSIZE(bmpPath)) &&
            std::wcscmp(bmpPath, L"C:\\slot\\cache\\start81\\start_normal.bmp") == 0 &&
            BuildSlotStartBitmapPath(L"C:\\slot\\cache\\", StartButtonState::Hover,
                bmpPath, ARRAYSIZE(bmpPath)) &&
            std::wcscmp(bmpPath, L"C:\\slot\\cache\\start81\\start_hover.bmp") == 0 &&
            BuildSlotStartBitmapPath(L"C:\\slot\\cache", StartButtonState::Pressed,
                bmpPath, ARRAYSIZE(bmpPath)) &&
            std::wcscmp(bmpPath, L"C:\\slot\\cache\\start81\\start_pressed.bmp") == 0);
        wchar_t tinyBmp[12] = {};
        Check("slot start bitmap path rejects null/overflow",
            !BuildSlotStartBitmapPath(nullptr, StartButtonState::Normal,
                bmpPath, ARRAYSIZE(bmpPath)) &&
            !BuildSlotStartBitmapPath(L"C:\\slot\\cache", StartButtonState::Normal,
                tinyBmp, ARRAYSIZE(tinyBmp)));

        // Minimal valid 2x1 top-down 32bpp BI_RGB BMP header + 2 premultiplied pixels.
        unsigned char fakeBmp[54 + 8] = {};
        fakeBmp[0] = 'B'; fakeBmp[1] = 'M';
        fakeBmp[10] = 54;  // bfOffBits
        fakeBmp[14] = 40;  // biSize
        fakeBmp[18] = 2;   // width = 2
        // height = -1 (0xFFFFFFFF)
        fakeBmp[22] = 0xFF; fakeBmp[23] = 0xFF; fakeBmp[24] = 0xFF; fakeBmp[25] = 0xFF;
        fakeBmp[26] = 1;   // planes
        fakeBmp[28] = 32;  // bpp
        // pixel 0: transparent (0x00000000), pixel 1: opaque white (0xFFFFFFFF)
        fakeBmp[58] = 0xFF; fakeBmp[59] = 0xFF; fakeBmp[60] = 0xFF; fakeBmp[61] = 0xFF;
        int bw = 0, bh = 0;
        bool topDown = false;
        size_t pxOff = 0;
        Check("parse start bmp32 accepts valid top-down 2x1",
            ParseStartBmp32Info(fakeBmp, sizeof(fakeBmp), bw, bh, topDown, pxOff) &&
            bw == 2 && bh == 1 && topDown && pxOff == 54u);
        Check("parse start bmp32 rejects truncated buffer",
            !ParseStartBmp32Info(fakeBmp, sizeof(fakeBmp) - 1, bw, bh, topDown, pxOff));
        fakeBmp[0] = 'X';
        Check("parse start bmp32 rejects bad signature",
            !ParseStartBmp32Info(fakeBmp, sizeof(fakeBmp), bw, bh, topDown, pxOff));

        const unsigned long okPx[2] = {0x00000000u, 0xFFFFFFFFu};
        const unsigned long badPx[2] = {0x00000000u, 0x80FF0000u};
        Check("verify start bmp premultiplied invariant",
            VerifyStartBmpPremultiplied(okPx, 2, 1) &&
            !VerifyStartBmpPremultiplied(badPx, 2, 1));
    }

    // Negative cache for CoCreateInstance 0x80040154 (REGDB_E_CLASSNOTREG).
    {
        ClsidNegativeCache cache;
        const GUID a = {0x11111111u, 0x2222u, 0x3333u, {1, 2, 3, 4, 5, 6, 7, 8}};
        const GUID b = {0xAAAAAAAu, 0xBBBBu, 0xCCCCu, {9, 8, 7, 6, 5, 4, 3, 2}};
        Check("negcache empty misses", !cache.Contains(a) && cache.Count() == 0u);
        Check("negcache records and hits",
            cache.Record(a) && cache.Contains(a) && !cache.Contains(b) &&
            cache.Count() == 1u);
        Check("negcache deduplicates repeat CLSID",
            cache.Record(a) && cache.Count() == 1u);
        for (unsigned int i = 0; i < ClsidNegativeCache::kCapacity + 4u; ++i) {
            const GUID g = {0x50000000u + i, 0u, 0u, {0, 0, 0, 0, 0, 0, 0, 0}};
            cache.Record(g);
        }
        Check("negcache stays bounded at kCapacity",
            cache.Count() == ClsidNegativeCache::kCapacity);
        cache.Clear();
        Check("negcache clear resets count",
            cache.Count() == 0u && !cache.Contains(a));
    }

    std::printf("RESULT failures=%d\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
