// TDD test for the diagnostic-only twinui.pcshell.dll CoCreateInstance filter.
//
// RED condition: wrp81.dll has no Wrp81IsPcshellDiagnosticTarget or
// Wrp81FormatPcshellCoCreateDiagnostic export. GREEN requires the exact
// predicate membership and formatter line shape pinned below.
//
// This test never calls the real hook; it calls only the two pure exports.
// It verifies that logging is selected for the fixed IID at 0x180558dd8 and
// for all 11 CLSIDs in the FUN_180016ba0 table at 0x180646f80, for both
// success and failure HRESULTs. It does not, and cannot, mutate any object.
#include <windows.h>

#include <cstddef>
#include <cstdio>
#include <cstring>

namespace {

// IID requested by FUN_180016ba0: 0x180558dd8.
const GUID kIidPcshellCoCreate = {0x5FEFBB8E, 0x82C3, 0x4EC4,
    {0x93, 0xA0, 0x05, 0xC4, 0xB9, 0xFC, 0xD4, 0xCD}};

// 11-entry CLSID table at twinui.pcshell.dll+0x180646f80.
const GUID kTable[11] = {
    {0xFA61E9F8, 0x580E, 0x4575, {0xAB, 0x01, 0x4A, 0x62, 0xC3, 0x1F, 0xCF, 0x43}},
    {0x3B64E510, 0x8192, 0x4224, {0xA7, 0xAD, 0x67, 0xE9, 0xA8, 0x6E, 0xC4, 0x79}},
    {0xDD767E9D, 0xCC0F, 0x47B1, {0x8F, 0x27, 0xBB, 0x89, 0x04, 0x91, 0x33, 0x9D}},
    {0x95B63696, 0x18B6, 0x4D3E, {0x8E, 0xC2, 0xCD, 0xB4, 0x35, 0x23, 0x18, 0xEB}},
    {0xEBB236B1, 0xF57F, 0x480D, {0x9D, 0xE9, 0xB1, 0x5A, 0x87, 0x29, 0x8E, 0xEC}},
    {0x19227DC0, 0xFC88, 0x4AAA, {0x8C, 0x2D, 0xA0, 0xDB, 0x91, 0x3A, 0xA2, 0xFF}},
    {0x0946D37F, 0xCE20, 0x485F, {0x93, 0x14, 0x41, 0x29, 0xB8, 0x03, 0xAA, 0x35}},
    {0x10493933, 0x661B, 0x4083, {0x9C, 0xE0, 0xEF, 0xE4, 0x8A, 0xDD, 0x07, 0x70}},
    {0x0CD069CF, 0xAC9B, 0x41F4, {0x95, 0x71, 0x3A, 0x95, 0xA6, 0x2C, 0x36, 0xA1}},
    {0x7D0E1FD9, 0xE110, 0x45A9, {0x9C, 0x24, 0x95, 0xE7, 0x68, 0x0D, 0x9C, 0xB8}},
    {0x949CAC9A, 0x8ED9, 0x42B5, {0x9B, 0xB8, 0x63, 0x7D, 0x43, 0x12, 0x7E, 0x5D}},
};

// The logged Immersive Shell CLSID / IID_IServiceProvider pair. Must NOT be
// classified as a pcshell diagnostic target.
const GUID kUnrelatedClsid = {0xC2F03A33, 0x21F5, 0x47FA,
    {0xB4, 0xBB, 0x15, 0x63, 0x62, 0xA2, 0xF2, 0x39}};
const GUID kUnrelatedIid = {0x6D5140C1, 0x7436, 0x11CE,
    {0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA}};

int Fail(const char* what)
{
    std::printf("FAIL: %s\n", what);
    std::printf("PCSHELL_COCREATE_DIAGNOSTIC_TEST_EXIT=1\n");
    return 1;
}

bool Contains(const char* haystack, const char* needle)
{
    return std::strstr(haystack, needle) != nullptr;
}

} // namespace

int main()
{
    HMODULE hooks = LoadLibraryA(".\\wrp81.dll");
    if (hooks == nullptr) {
        return Fail("load wrp81.dll");
    }

    // Missing exports are the RED failure.
    FARPROC predicateProc = GetProcAddress(hooks,
        "Wrp81IsPcshellDiagnosticTarget");
    if (predicateProc == nullptr) {
        return Fail("missing Wrp81IsPcshellDiagnosticTarget export");
    }
    FARPROC formatterProc = GetProcAddress(hooks,
        "Wrp81FormatPcshellCoCreateDiagnostic");
    if (formatterProc == nullptr) {
        return Fail("missing Wrp81FormatPcshellCoCreateDiagnostic export");
    }
    std::printf("PREDICATE_EXPORT=%p FORMATTER_EXPORT=%p\n",
        reinterpret_cast<void*>(predicateProc),
        reinterpret_cast<void*>(formatterProc));

    using PredicateFn = BOOL (WINAPI *)(const GUID*, const GUID*);
    PredicateFn predicate = nullptr;
    std::memcpy(&predicate, &predicateProc, sizeof(predicate));

    using FormatterFn = size_t (WINAPI *)(const GUID*, const GUID*, HRESULT,
        const char*, char*, size_t);
    FormatterFn formatter = nullptr;
    std::memcpy(&formatter, &formatterProc, sizeof(formatter));

    // Fixed IID selects logging regardless of CLSID.
    if (predicate(&kUnrelatedClsid, &kIidPcshellCoCreate) != TRUE) {
        return Fail("predicate fixed IID");
    }
    // Each of the 11 table CLSIDs selects logging regardless of IID.
    for (int i = 0; i < 11; ++i) {
        if (predicate(&kTable[i], &kUnrelatedIid) != TRUE) {
            std::printf("TABLE_INDEX=%d\n", i);
            return Fail("predicate table CLSID");
        }
    }
    // An unrelated pair is not logged by the new filter.
    if (predicate(&kUnrelatedClsid, &kUnrelatedIid) != FALSE) {
        return Fail("predicate unrelated pair");
    }
    // Null handling: IID alone is sufficient; CLSID alone is not.
    if (predicate(nullptr, &kIidPcshellCoCreate) != TRUE) {
        return Fail("predicate null clsid");
    }
    if (predicate(&kUnrelatedClsid, nullptr) != FALSE) {
        return Fail("predicate null iid");
    }

    char line[768] = {0};
    size_t used = formatter(&kTable[8], &kIidPcshellCoCreate, 0x80040154L,
        "real-CoCreateInstance", line, sizeof(line));
    std::printf("FAILURE_FORMATTER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter failure length");
    }
    if (!Contains(line, "CLSID={0CD069CF-AC9B-41F4-9571-3A95A62C36A1}")) {
        return Fail("formatter clsid");
    }
    if (!Contains(line, "IID={5FEFBB8E-82C3-4EC4-93A0-05C4B9FCD4CD}")) {
        return Fail("formatter iid");
    }
    if (!Contains(line, "hr=0x80040154")) {
        return Fail("formatter failure hr");
    }
    if (!Contains(line, "ctx=real-CoCreateInstance")) {
        return Fail("formatter ctx");
    }

    // Success HRESULT must also format, proving "both success and failure".
    std::memset(line, 0, sizeof(line));
    used = formatter(&kTable[7], &kUnrelatedIid, 0x00000000L,
        "real-CoCreateInstance", line, sizeof(line));
    std::printf("SUCCESS_FORMATTER_USED=%zu LINE=%s\n", used, line);
    if (used == 0 || used >= sizeof(line)) {
        return Fail("formatter success length");
    }
    if (!Contains(line, "hr=0x00000000")) {
        return Fail("formatter success hr");
    }

    std::printf("PCSHELL_COCREATE_DIAGNOSTIC_TEST_EXIT=0\n");
    return 0;
}
