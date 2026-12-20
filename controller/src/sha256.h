#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace wrp81 {

class Sha256 {
public:
    Sha256() = default;
    ~Sha256();

    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    bool init(std::wstring& error);
    bool update(const void* data, size_t length, std::wstring& error);
    bool finalHex(std::wstring& hex, std::wstring& error);

private:
    void release();
    uintptr_t provider_ = 0;
    uintptr_t hash_ = 0;
};

bool sha256BytesHex(const void* data, size_t length, std::wstring& hex,
                    std::wstring& error);

bool constantTimeHexEqual(const std::wstring& a, const std::wstring& b);

enum class FileVerifyStatus {
    Ok,
    Missing,
    NotRegular,
    OpenFailed,
    ReadFailed,
    SizeMismatch,
    HashMismatch,
};

struct FileVerifyResult {
    FileVerifyStatus status = FileVerifyStatus::OpenFailed;
    uint64_t actualSize = 0;
    std::wstring actualSha256;
    std::wstring detail;
};

FileVerifyResult verifyFileExact(const std::wstring& path, uint64_t expectedSize,
                                 const std::wstring& expectedSha256);

} // namespace wrp81
