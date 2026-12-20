#include "sha256.h"

#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <wincrypt.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <vector>

namespace wrp81 {

namespace {

std::wstring bytesToHex(const std::array<uint8_t, 32>& bytes)
{
    static const wchar_t digits[] = L"0123456789abcdef";
    std::wstring result;
    result.resize(bytes.size() * 2);
    for (size_t i = 0; i < bytes.size(); ++i) {
        result[i * 2] = digits[bytes[i] >> 4];
        result[i * 2 + 1] = digits[bytes[i] & 0x0F];
    }
    return result;
}

void closeCryptoHandle(uintptr_t& handle, bool isHash)
{
    if (handle == 0) {
        return;
    }
    if (isHash) {
        CryptDestroyHash(reinterpret_cast<HCRYPTHASH>(handle));
    } else {
        CryptReleaseContext(reinterpret_cast<HCRYPTPROV>(handle), 0);
    }
    handle = 0;
}

} // namespace

Sha256::~Sha256()
{
    release();
}

void Sha256::release()
{
    closeCryptoHandle(hash_, true);
    closeCryptoHandle(provider_, false);
}

bool Sha256::init(std::wstring& error)
{
    release();
    HCRYPTPROV provider = 0;
    if (!CryptAcquireContextW(&provider, nullptr, nullptr, PROV_RSA_AES,
                              CRYPT_VERIFYCONTEXT)) {
        error = L"CryptAcquireContextW failed: " +
                win32ErrorText(GetLastError());
        return false;
    }
    HCRYPTHASH hash = 0;
    if (!CryptCreateHash(provider, CALG_SHA_256, 0, 0, &hash)) {
        error = L"CryptCreateHash(SHA-256) failed: " +
                win32ErrorText(GetLastError());
        CryptReleaseContext(provider, 0);
        return false;
    }
    provider_ = reinterpret_cast<uintptr_t>(provider);
    hash_ = reinterpret_cast<uintptr_t>(hash);
    return true;
}

bool Sha256::update(const void* data, size_t length, std::wstring& error)
{
    if (hash_ == 0) {
        error = L"SHA-256 context is not initialized";
        return false;
    }
    const uint8_t* bytes = static_cast<const uint8_t*>(data);
    size_t offset = 0;
    while (offset < length) {
        const DWORD chunk = static_cast<DWORD>(
            std::min<size_t>(length - offset, static_cast<size_t>(0x100000)));
        if (!CryptHashData(reinterpret_cast<HCRYPTHASH>(hash_), bytes + offset,
                           chunk, 0)) {
            error = L"CryptHashData failed: " + win32ErrorText(GetLastError());
            return false;
        }
        offset += chunk;
    }
    return true;
}

bool Sha256::finalHex(std::wstring& hex, std::wstring& error)
{
    if (hash_ == 0) {
        error = L"SHA-256 context is not initialized";
        return false;
    }
    std::array<uint8_t, 32> digest = {};
    DWORD digestSize = static_cast<DWORD>(digest.size());
    if (!CryptGetHashParam(reinterpret_cast<HCRYPTHASH>(hash_), HP_HASHVAL,
                           digest.data(), &digestSize, 0)) {
        error = L"CryptGetHashParam failed: " + win32ErrorText(GetLastError());
        return false;
    }
    if (digestSize != digest.size()) {
        error = L"Unexpected SHA-256 digest length";
        return false;
    }
    hex = bytesToHex(digest);
    return true;
}

bool sha256BytesHex(const void* data, size_t length, std::wstring& hex,
                    std::wstring& error)
{
    Sha256 hasher;
    if (!hasher.init(error)) {
        return false;
    }
    if (length > 0 && !hasher.update(data, length, error)) {
        return false;
    }
    return hasher.finalHex(hex, error);
}

bool constantTimeHexEqual(const std::wstring& a, const std::wstring& b)
{
    if (a.size() != b.size()) {
        return false;
    }
    const std::wstring left = toLowerAscii(a);
    const std::wstring right = toLowerAscii(b);
    unsigned diff = 0;
    for (size_t i = 0; i < left.size(); ++i) {
        diff |= static_cast<unsigned>(left[i] ^ right[i]);
    }
    return diff == 0;
}

FileVerifyResult verifyFileExact(const std::wstring& path, uint64_t expectedSize,
                                 const std::wstring& expectedSha256)
{
    FileVerifyResult result;
    DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        result.status = FileVerifyStatus::Missing;
        result.detail = L"missing";
        return result;
    }
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        result.status = FileVerifyStatus::NotRegular;
        result.detail = L"not a regular file";
        return result;
    }

    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        result.status = FileVerifyStatus::OpenFailed;
        result.detail = L"open failed: " + win32ErrorText(GetLastError());
        return result;
    }

    LARGE_INTEGER size = {};
    if (!GetFileSizeEx(file, &size)) {
        result.status = FileVerifyStatus::OpenFailed;
        result.detail = L"GetFileSizeEx failed: " +
                        win32ErrorText(GetLastError());
        CloseHandle(file);
        return result;
    }
    result.actualSize = static_cast<uint64_t>(size.QuadPart);
    if (result.actualSize != expectedSize) {
        result.status = FileVerifyStatus::SizeMismatch;
        result.detail = L"size " + std::to_wstring(result.actualSize) +
                        L" bytes (expected " + std::to_wstring(expectedSize) +
                        L")";
        CloseHandle(file);
        return result;
    }

    Sha256 hasher;
    std::wstring error;
    if (!hasher.init(error)) {
        result.status = FileVerifyStatus::ReadFailed;
        result.detail = error;
        CloseHandle(file);
        return result;
    }

    std::vector<uint8_t> buffer(64 * 1024);
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()),
                      &read, nullptr)) {
            result.status = FileVerifyStatus::ReadFailed;
            result.detail = L"ReadFile failed: " +
                            win32ErrorText(GetLastError());
            CloseHandle(file);
            return result;
        }
        if (read == 0) {
            break;
        }
        if (!hasher.update(buffer.data(), read, error)) {
            result.status = FileVerifyStatus::ReadFailed;
            result.detail = error;
            CloseHandle(file);
            return result;
        }
    }
    CloseHandle(file);

    if (!hasher.finalHex(result.actualSha256, error)) {
        result.status = FileVerifyStatus::ReadFailed;
        result.detail = error;
        return result;
    }
    if (!constantTimeHexEqual(result.actualSha256, expectedSha256)) {
        result.status = FileVerifyStatus::HashMismatch;
        result.detail = L"SHA-256 " + result.actualSha256 + L" (expected " +
                        toLowerAscii(expectedSha256) + L")";
        return result;
    }

    result.status = FileVerifyStatus::Ok;
    result.detail = L"verified";
    return result;
}

} // namespace wrp81
