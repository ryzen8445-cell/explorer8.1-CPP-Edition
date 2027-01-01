#include "cache_installer.h"
#include "crash_logger.h"
#include "log.h"
#include "manifest.h"
#include "sha256.h"
#include "shell_monitor.h"
#include "shell_switch.h"
#include "winutil.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shellapi.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace wrp81;

namespace {

int g_failures = 0;

void check(bool condition, const std::string& label)
{
    if (condition) {
        std::cout << "PASS: " << label << "\n";
    } else {
        ++g_failures;
        std::cout << "FAIL: " << label << "\n";
    }
}

std::string narrow(const std::wstring& text)
{
    return utf8FromWide(text);
}

std::string readFileBytes(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    std::ostringstream buffer;
    buffer << input.rdbuf();
    return buffer.str();
}

void writeFileBytes(const std::filesystem::path& path, const std::string& bytes)
{
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

bool containsText(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

bool waitForFileText(const std::filesystem::path& path,
                     const std::wstring& needle, int timeoutMs = 3000)
{
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeoutMs);
    const std::string narrowNeedle = narrow(needle);
    for (;;) {
        if (containsText(readFileBytes(path), narrowNeedle)) {
            return true;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
}

std::string narrow(const std::wstring& text);

bool containsText(const std::string& haystack, const std::wstring& needle)
{
    return containsText(haystack, narrow(needle));
}

std::vector<std::filesystem::path> findTempArtifacts(
    const std::filesystem::path& root)
{
    std::vector<std::filesystem::path> found;
    std::error_code ec;
    if (!std::filesystem::exists(root, ec)) {
        return found;
    }
    for (const auto& entry :
         std::filesystem::recursive_directory_iterator(root, ec)) {
        if (ec) {
            break;
        }
        const std::wstring name = entry.path().filename().wstring();
        if (name.find(L".wrp81-tmp-") != std::wstring::npos ||
            entry.path().extension() == L".part") {
            found.push_back(entry.path());
        }
    }
    return found;
}

void removeTree(const std::filesystem::path& path)
{
    std::error_code ec;
    std::filesystem::remove_all(path, ec);
}

const wchar_t* kEmptySha =
    L"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const wchar_t* kAbcSha =
    L"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const wchar_t* kHelloSha =
    L"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

class TestDirectory {
public:
    TestDirectory()
    {
        const auto tick = std::chrono::steady_clock::now()
                              .time_since_epoch()
                              .count();
        path_ = std::filesystem::temp_directory_path() /
                (L"wrp81_controller_tests_" +
                 std::to_wstring(GetCurrentProcessId()) + L"_" +
                 std::to_wstring(tick));
        std::error_code ec;
        std::filesystem::create_directories(path_, ec);
    }
    ~TestDirectory() { removeTree(path_); }

    const std::filesystem::path& path() const { return path_; }

private:
    std::filesystem::path path_;
};

struct FakeResponse {
    std::string body;
    int failAfter = -1;
    std::wstring failMessage = L"simulated transport failure";
};

class FakeTransport final : public DownloadTransport {
public:
    std::map<std::wstring, FakeResponse> responses;
    int calls = 0;

    bool download(const std::wstring& url, DownloadSink& sink,
                  const std::atomic<bool>& cancel,
                  std::wstring& error) override
    {
        ++calls;
        const auto it = responses.find(url);
        if (it == responses.end()) {
            error = L"FakeTransport has no response for " + url;
            return false;
        }
        const FakeResponse& response = it->second;
        const size_t limit = response.failAfter >= 0
                                 ? std::min<size_t>(
                                       response.body.size(),
                                       static_cast<size_t>(response.failAfter))
                                 : response.body.size();
        size_t offset = 0;
        while (offset < limit) {
            if (cancel.load()) {
                error = L"Download canceled";
                return false;
            }
            const size_t chunk = std::min<size_t>(7, limit - offset);
            std::wstring sinkError;
            if (!sink.write(
                    reinterpret_cast<const uint8_t*>(response.body.data()) +
                        offset,
                    chunk, sinkError)) {
                error = sinkError;
                return false;
            }
            offset += chunk;
        }
        if (response.failAfter >= 0) {
            error = response.failMessage;
            return false;
        }
        return true;
    }
};

void testSha256AndFileValidation()
{
    std::wstring hex;
    std::wstring error;
    check(sha256BytesHex(nullptr, 0, hex, error) && hex == kEmptySha,
          "SHA-256 empty vector matches known digest");
    const std::string abc = "abc";
    check(sha256BytesHex(abc.data(), abc.size(), hex, error) && hex == kAbcSha,
          "SHA-256 'abc' vector matches known digest");
    const std::string hello = "hello";
    check(sha256BytesHex(hello.data(), hello.size(), hex, error) &&
              hex == kHelloSha,
          "SHA-256 'hello' vector matches known digest");
    check(!constantTimeHexEqual(kHelloSha, kAbcSha),
          "constant-time digest comparison rejects different hashes");

    TestDirectory temp;
    const auto file = temp.path() / L"sample.bin";
    writeFileBytes(file, hello);
    FileVerifyResult ok = verifyFileExact(file.wstring(), 5, kHelloSha);
    check(ok.status == FileVerifyStatus::Ok && ok.actualSha256 == kHelloSha,
          "verifyFileExact accepts exact size and SHA-256");
    FileVerifyResult badSize = verifyFileExact(file.wstring(), 4, kHelloSha);
    check(badSize.status == FileVerifyStatus::SizeMismatch,
          "verifyFileExact rejects wrong byte size");
    FileVerifyResult badHash = verifyFileExact(file.wstring(), 5, kAbcSha);
    check(badHash.status == FileVerifyStatus::HashMismatch,
          "verifyFileExact rejects wrong SHA-256");
    FileVerifyResult missing =
        verifyFileExact((temp.path() / L"missing.bin").wstring(), 5,
                        kHelloSha);
    check(missing.status == FileVerifyStatus::Missing,
          "verifyFileExact reports missing file");
}

void testManifestParsing()
{
    TestDirectory temp;
    const auto manifestPath = temp.path() / L"manifest.txt";
    writeFileBytes(
        manifestPath,
        "# comment\r\n"
        "5 " + std::string(narrow(kHelloSha)) +
            " https://example.com/hello.bin nested/hello.bin  \r\n"
            "0 " +
            std::string(narrow(kEmptySha)) +
            " https://example.com/empty.bin en-US/empty bin? no\r\n");
    // The second test line above is intentionally malformed (extra token).
    Manifest rejectedExtra;
    std::wstring error;
    check(!loadManifest(manifestPath, rejectedExtra, error),
          "manifest parser rejects extra tokens");

    writeFileBytes(
        manifestPath,
        "# pinned sample\n"
        "5 " + std::string(narrow(kHelloSha)) +
            " https://example.com/hello.bin nested/hello.bin\n"
            "0 " +
            std::string(narrow(kEmptySha)) +
            " https://example.com/empty.bin en-US/empty.bin\n");
    Manifest parsed;
    check(loadManifest(manifestPath, parsed, error) && parsed.items.size() == 2,
          "manifest parser loads valid pinned items");
    check(parsed.items.size() == 2 &&
              parsed.items[0].relativePath == L"nested\\hello.bin" &&
              parsed.items[1].size == 0 && parsed.items[1].sha256 == kEmptySha,
          "manifest parser normalizes relative path and preserves metadata");

    writeFileBytes(manifestPath,
                   "5 " + std::string(narrow(kHelloSha)) +
                       " http://example.com/hello.bin hello.bin\n");
    Manifest rejectedHttp;
    check(!loadManifest(manifestPath, rejectedHttp, error) &&
              containsText(narrow(error), L"https://"),
          "manifest parser rejects plain HTTP URLs");

    writeFileBytes(manifestPath,
                   "5 " + std::string(narrow(kHelloSha)) +
                       " https://example.com/hello.bin ../escape.bin\n");
    Manifest rejectedTraversal;
    check(!loadManifest(manifestPath, rejectedTraversal, error),
          "manifest parser rejects parent-directory traversal");

    writeFileBytes(manifestPath,
                   "5 " + std::string(narrow(kHelloSha)) +
                       " https://example.com/hello.bin C:\\escape.bin\n");
    Manifest rejectedDrive;
    check(!loadManifest(manifestPath, rejectedDrive, error),
          "manifest parser rejects drive-qualified paths");

    writeFileBytes(manifestPath,
                   "5 " + std::string(narrow(kAbcSha)) +
                       " https://example.com/hello.bin same.bin\n"
                       "5 " +
                       std::string(narrow(kHelloSha)) +
                       " https://example.com/hello2.bin SAME.BIN\n");
    Manifest rejectedDuplicate;
    check(!loadManifest(manifestPath, rejectedDuplicate, error),
          "manifest parser rejects duplicate target paths");

    writeFileBytes(manifestPath,
                   "5 deadbeef https://example.com/hello.bin hello.bin\n");
    Manifest rejectedHash;
    check(!loadManifest(manifestPath, rejectedHash, error),
          "manifest parser rejects non-64-hex SHA-256");
}

void testCachePrepareAndRollback()
{
    TestDirectory temp;
    const auto cacheRoot = temp.path() / L"cache";
    const auto logPath = temp.path() / L"controller.log";
    Logger logger(logPath);
    const auto manifestPath = temp.path() / L"manifest.txt";
    const auto helloUrl = std::wstring(L"https://example.com/hello.bin");
    const auto emptyUrl = std::wstring(L"https://example.com/empty.bin");
    const auto badHashUrl = std::wstring(L"https://example.com/bad.bin");
    const auto abortUrl = std::wstring(L"https://example.com/abort.bin");

    Manifest manifest;
    ManifestItem helloItem;
    helloItem.size = 5;
    helloItem.sha256 = kHelloSha;
    helloItem.url = helloUrl;
    helloItem.relativePath = L"nested\\hello.bin";
    ManifestItem emptyItem;
    emptyItem.size = 0;
    emptyItem.sha256 = kEmptySha;
    emptyItem.url = emptyUrl;
    emptyItem.relativePath = L"empty.bin";
    manifest.items = {helloItem, emptyItem};

    FakeTransport transport;
    transport.responses[helloUrl] = FakeResponse{"hello", -1, L""};
    transport.responses[emptyUrl] = FakeResponse{"", -1, L""};
    std::atomic<bool> cancel{false};
    CacheInstaller installer(logger);
    std::wstring error;
    const bool prepared = installer.prepare(
        manifest, cacheRoot, transport, cancel, {}, {}, error);
    check(prepared, "prepare installs all verified downloads");
    check(readFileBytes(cacheRoot / L"nested" / L"hello.bin") == "hello" &&
              readFileBytes(cacheRoot / L"empty.bin").empty(),
          "prepared artifacts contain exact bytes");
    std::wstring report;
    check(installer.verifyCache(manifest, cacheRoot, report) &&
              containsText(narrow(report), L"2/2"),
          "verifyCache passes after prepare");
    check(findTempArtifacts(temp.path()).empty(),
          "no temporary .part files remain after successful prepare");

    // A second pass must verify and skip already-valid items without downloading.
    FakeTransport noNetwork;
    const bool preparedAgain = installer.prepare(
        manifest, cacheRoot, noNetwork, cancel, {}, {}, error);
    check(preparedAgain && noNetwork.calls == 0,
          "prepare skips downloads when cache items already verify");

    // Bad SHA-256: a pre-existing target must not be overwritten and temp deleted.
    const auto rollbackRoot = temp.path() / L"rollback";
    const auto rollbackTarget = rollbackRoot / L"bad.bin";
    writeFileBytes(rollbackTarget, "OLD");
    Manifest badManifest;
    ManifestItem badItem;
    badItem.size = 5;
    badItem.sha256 = kAbcSha; // served body "hello" has a different digest
    badItem.url = badHashUrl;
    badItem.relativePath = L"bad.bin";
    badManifest.items = {badItem};
    FakeTransport badTransport;
    badTransport.responses[badHashUrl] = FakeResponse{"hello", -1, L""};
    std::wstring badError;
    const bool badPrepared = installer.prepare(
        badManifest, rollbackRoot, badTransport, cancel, {}, {}, badError);
    check(!badPrepared && containsText(narrow(badError), L"SHA-256 mismatch"),
          "prepare rejects bad SHA-256 with explicit mismatch");
    check(readFileBytes(rollbackTarget) == "OLD",
          "bad SHA-256 leaves existing cache target untouched (atomic rollback)");
    check(findTempArtifacts(temp.path()).empty(),
          "bad SHA-256 deletes partial temp file");
    std::wstring rollbackReport;
    check(!installer.verifyCache(badManifest, rollbackRoot, rollbackReport) &&
              containsText(narrow(rollbackReport), L"bad.bin"),
          "cache verification remains failed after bad SHA-256");

    // Aborted transport: partial body written to temp, then connection fails.
    const auto abortRoot = temp.path() / L"abort";
    Manifest abortManifest;
    ManifestItem abortItem;
    abortItem.size = 5;
    abortItem.sha256 = kHelloSha;
    abortItem.url = abortUrl;
    abortItem.relativePath = L"abort.bin";
    abortManifest.items = {abortItem};
    FakeTransport abortTransport;
    abortTransport.responses[abortUrl] =
        FakeResponse{"hello", 3, L"simulated connection reset"};
    std::wstring abortError;
    const bool abortPrepared = installer.prepare(
        abortManifest, abortRoot, abortTransport, cancel, {}, {}, abortError);
    check(!abortPrepared &&
              containsText(narrow(abortError), L"simulated connection reset"),
          "aborted download reports transport failure");
    check(!std::filesystem::exists(abortRoot / L"abort.bin"),
          "aborted download never installs target");
    check(findTempArtifacts(temp.path()).empty(),
          "aborted download deletes partial temp file");

    // Oversized body: rejected during streaming before final verification.
    const auto sizeRoot = temp.path() / L"size";
    FakeTransport sizeTransport;
    sizeTransport.responses[badHashUrl] = FakeResponse{"hello!", -1, L""};
    Manifest sizeManifest;
    ManifestItem sizeItem = badItem;
    sizeItem.sha256 = kHelloSha;
    sizeManifest.items = {sizeItem};
    std::wstring sizeError;
    const bool sizePrepared = installer.prepare(
        sizeManifest, sizeRoot, sizeTransport, cancel, {}, {}, sizeError);
    check(!sizePrepared &&
              containsText(narrow(sizeError), L"exceeds pinned byte size"),
          "oversized download is rejected during streaming");
    check(!std::filesystem::exists(sizeRoot / L"bad.bin") &&
              findTempArtifacts(temp.path()).empty(),
          "oversized download leaves no target or temp file");
}

struct FakeProcess {
    std::wstring image;
    bool alive = true;
};

class FakeShellSystem final : public ShellSystem {
public:
    std::map<uint32_t, FakeProcess> processes;
    uint32_t shellPid = 0;
    uint32_t nextPid = 1000;
    bool gracefulExitWorks = false;
    std::set<std::wstring> existingPaths;
    std::set<std::wstring> ownershipSuccessPaths;

    std::vector<uint32_t> gracefulRequested;
    std::vector<uint32_t> exitWaitTimeouts;
    std::vector<uint32_t> terminated;
    std::vector<std::wstring> launchedImages;
    std::vector<uint32_t> ownershipWaitPids;
    std::vector<uint32_t> ownershipWaitTimeouts;
    std::function<void(FakeShellSystem&, uint32_t, const std::wstring&)>
        onOwnershipWait;
    ShellReadiness readiness;

    bool pathExists(const std::wstring& path) const
    {
        const std::wstring key = normalizePathForCompare(path);
        return existingPaths.count(key) != 0;
    }

    void addExisting(const std::wstring& path)
    {
        existingPaths.insert(normalizePathForCompare(path));
    }

    bool ownershipAllowed(const std::wstring& path) const
    {
        for (const auto& allowed : ownershipSuccessPaths) {
            if (samePath(allowed, path)) {
                return true;
            }
        }
        return false;
    }

    uint32_t addProcess(uint32_t pid, const std::wstring& image)
    {
        processes[pid] = FakeProcess{image, true};
        return pid;
    }

    bool resolveCurrentShell(ShellProcessInfo& shell,
                             std::wstring& error) override
    {
        if (shellPid == 0) {
            error = L"fake: no shell";
            return false;
        }
        const auto it = processes.find(shellPid);
        if (it == processes.end() || !it->second.alive) {
            error = L"fake: shell process not alive";
            return false;
        }
        shell.pid = it->first;
        shell.imagePath = it->second.image;
        return true;
    }

    bool requestGracefulExit(const ShellProcessInfo& shell,
                             std::wstring& error) override
    {
        ShellProcessInfo current;
        if (!resolveCurrentShell(current, error) || current.pid != shell.pid ||
            !samePath(current.imagePath, shell.imagePath)) {
            error = L"fake: shell changed";
            return false;
        }
        gracefulRequested.push_back(shell.pid);
        if (gracefulExitWorks) {
            processes[shell.pid].alive = false;
            if (shellPid == shell.pid) {
                shellPid = 0;
            }
        }
        return true;
    }

    bool waitForExit(uint32_t pid, uint32_t timeoutMs) override
    {
        exitWaitTimeouts.push_back(timeoutMs);
        const auto it = processes.find(pid);
        return it == processes.end() || !it->second.alive;
    }

    bool terminateVerifiedProcess(uint32_t pid,
                                  const std::wstring& expectedImagePath,
                                  std::wstring& error) override
    {
        auto it = processes.find(pid);
        if (it == processes.end() || !it->second.alive) {
            return true;
        }
        if (!samePath(it->second.image, expectedImagePath)) {
            error = L"fake: image mismatch";
            return false;
        }
        it->second.alive = false;
        terminated.push_back(pid);
        if (shellPid == pid) {
            shellPid = 0;
        }
        return true;
    }

    bool launchProcess(const std::wstring& imagePath,
                       const std::wstring&, uint32_t& pid,
                       std::wstring& error) override
    {
        if (!pathExists(imagePath)) {
            error = L"fake: executable missing";
            return false;
        }
        pid = nextPid++;
        processes[pid] = FakeProcess{imagePath, true};
        launchedImages.push_back(imagePath);
        return true;
    }

    bool waitForShellOwnership(uint32_t pid, const std::wstring& expectedImagePath,
                               uint32_t timeoutMs, std::wstring& error) override
    {
        ownershipWaitPids.push_back(pid);
        ownershipWaitTimeouts.push_back(timeoutMs);
        if (onOwnershipWait) {
            onOwnershipWait(*this, pid, expectedImagePath);
        }
        const auto it = processes.find(pid);
        if (it != processes.end() && it->second.alive &&
            samePath(it->second.image, expectedImagePath) &&
            ownershipAllowed(expectedImagePath)) {
            shellPid = pid;
            return true;
        }
        error = L"fake: ownership timeout";
        return false;
    }

    bool isProcessAliveWithImage(uint32_t pid,
                                 const std::wstring& expectedImagePath) override
    {
        const auto it = processes.find(pid);
        return it != processes.end() && it->second.alive &&
               samePath(it->second.image, expectedImagePath);
    }

    bool fileExists(const std::wstring& path) override
    {
        return pathExists(path);
    }

    ShellReadiness probeReadiness() override
    {
        return readiness;
    }
};

bool shellImageIs(FakeShellSystem& system, const std::wstring& path)
{
    ShellProcessInfo info;
    std::wstring error;
    return system.resolveCurrentShell(info, error) &&
           samePath(info.imagePath, path);
}

void testShellSwitchSuccessAndUnknownAbort()
{
    TestDirectory temp;
    Logger logger(temp.path() / L"shell.log");
    const std::wstring nativePath = L"C:\\Windows\\explorer.exe";
    const std::wstring experimentalPath =
        L"C:\\Users\\Test\\AppData\\Local\\Explorer8.1\\cache\\explorer.exe";

    {
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addExisting(experimentalPath);
        system.addProcess(100, nativePath);
        system.shellPid = 100;
        system.gracefulExitWorks = true;
        system.ownershipSuccessPaths.insert(experimentalPath);
        ShellSwitcher switcher(system, logger, nativePath, experimentalPath);
        const bool ok = switcher.switchToExperimental();
        check(ok && shellImageIs(system, experimentalPath),
              "SwitchShell success: verified private Explorer owns shell");
        check(system.gracefulRequested.size() == 1 &&
                  system.gracefulRequested[0] == 100 &&
                  system.terminated.empty(),
              "SwitchShell success: graceful exit used without forced stop");
        check(system.launchedImages.size() == 1 &&
                  samePath(system.launchedImages[0], experimentalPath),
              "SwitchShell success launches only private explorer.exe");
        check(system.exitWaitTimeouts.size() == 1 &&
                  system.exitWaitTimeouts[0] == 2500 &&
                  system.ownershipWaitTimeouts.size() == 1 &&
                  system.ownershipWaitTimeouts[0] == 10000,
              "SwitchShell uses 2500 ms graceful wait and 10000 ms ownership wait");
    }

    {
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addExisting(experimentalPath);
        const std::wstring unknown = L"C:\\Temp\\mystery-shell.exe";
        system.addProcess(200, unknown);
        system.shellPid = 200;
        system.ownershipSuccessPaths.insert(experimentalPath);
        ShellSwitcher switcher(system, logger, nativePath, experimentalPath);
        const bool switched = switcher.switchToExperimental();
        check(!switched && system.launchedImages.empty() &&
                  system.terminated.empty(),
              "foreign current shell still causes SwitchShell abort");

        system.ownershipSuccessPaths.insert(nativePath);
        const bool restored = switcher.restoreNative();
        check(restored && shellImageIs(system, nativePath),
              "Restore from foreign shell does not abort and launches native Explorer");
        check(system.gracefulRequested.empty() && system.terminated.empty(),
              "Restore from foreign shell does not stop the foreign process");
        check(system.launchedImages.size() == 1 &&
                  samePath(system.launchedImages[0], nativePath),
              "Restore from foreign shell launches C:\\Windows\\explorer.exe");
        check(system.launchedImages.size() == 1 &&
                  system.ownershipWaitTimeouts.size() == 1 &&
                  system.ownershipWaitTimeouts[0] == 10000,
              "Restore from foreign shell waits up to 10000 ms for native ownership");

        const std::string logText = readFileBytes(temp.path() / L"shell.log");
        check(containsText(logText, "Restore pre-owner: pid=200") &&
                  containsText(logText, "classification=foreign") &&
                  containsText(logText, "Restore post-owner: pid="),
              "Restore logs pre-owner foreign state and post-owner PID");
    }

    {
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addExisting(experimentalPath);
        system.shellPid = 0; // GetShellWindow() NULL / no verified owner
        system.ownershipSuccessPaths.insert(nativePath);
        ShellSwitcher switcher(system, logger, nativePath, experimentalPath);
        uint32_t restoredPid = 0;
        const bool restored = switcher.restoreNative(&restoredPid);
        check(restored && restoredPid == 1000 && shellImageIs(system, nativePath),
              "Restore with NULL shell window launches native Explorer");
        check(system.terminated.empty() && system.launchedImages.size() == 1 &&
                  samePath(system.launchedImages[0], nativePath),
              "Restore with NULL shell window stops nothing and launches native");
        const std::string logText = readFileBytes(temp.path() / L"shell.log");
        check(containsText(logText, "Restore pre-owner: unknown/absent shell"),
              "Restore with NULL shell window logs the unknown pre-owner state");
    }

    {
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addExisting(experimentalPath);
        system.addProcess(500, experimentalPath);
        system.processes[500].alive = false;
        system.shellPid = 500; // shell owner PID is dead
        system.ownershipSuccessPaths.insert(nativePath);
        ShellSwitcher switcher(system, logger, nativePath, experimentalPath);
        const bool restored = switcher.restoreNative();
        check(restored && shellImageIs(system, nativePath) &&
                  system.terminated.empty() &&
                  system.launchedImages.size() == 1 &&
                  samePath(system.launchedImages[0], nativePath),
              "Restore with dead shell owner launches native without aborting");
    }
}

void testShellFallbackAndRollback()
{
    TestDirectory temp;
    Logger logger(temp.path() / L"shell_fallback.log");
    const std::wstring nativePath = L"C:\\Windows\\explorer.exe";
    const std::wstring experimentalPath =
        L"C:\\Users\\Test\\AppData\\Local\\Explorer8.1\\cache\\explorer.exe";

    {
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addExisting(experimentalPath);
        system.addProcess(100, nativePath);
        system.shellPid = 100;
        system.gracefulExitWorks = false;
        system.ownershipSuccessPaths.insert(nativePath); // private launch times out
        ShellSwitcher switcher(system, logger, nativePath, experimentalPath);
        const bool switched = switcher.switchToExperimental();
        check(!switched && shellImageIs(system, nativePath),
              "SwitchShell failure falls back to native Explorer");
        check(system.exitWaitTimeouts.size() == 1 &&
                  system.exitWaitTimeouts[0] == 2500,
              "fallback path waits full 2500 ms before stopping verified current shell");
        check(system.terminated.size() == 2 && system.terminated[0] == 100 &&
                  system.terminated[1] == 1000,
              "fallback stops verified current PID then verified launched experiment PID");
        check(system.launchedImages.size() == 2 &&
                  samePath(system.launchedImages[0], experimentalPath) &&
                  samePath(system.launchedImages[1], nativePath),
              "fallback relaunches native explorer.exe after experimental timeout");
        check(system.ownershipWaitTimeouts.size() == 2 &&
                  system.ownershipWaitTimeouts[0] == 10000 &&
                  system.ownershipWaitTimeouts[1] == 10000,
              "experimental and fallback native launches both wait up to 10000 ms");
        check(system.shellPid == 1001,
              "native fallback process owns the shell after recovery");
    }

    {
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addExisting(experimentalPath);
        system.addProcess(100, nativePath);
        system.shellPid = 100;
        system.gracefulExitWorks = true;
        system.ownershipSuccessPaths.insert(nativePath);
        system.onOwnershipWait =
            [&](FakeShellSystem& fake, uint32_t pid,
                const std::wstring& expected) {
                if (samePath(expected, experimentalPath) &&
                    samePath(fake.processes[pid].image, experimentalPath)) {
                    // Simulate the launched PID being reused by an unrelated image.
                    fake.processes[pid].image = L"C:\\Temp\\reused-by-other.exe";
                }
            };
        ShellSwitcher switcher(system, logger, nativePath, experimentalPath);
        const bool switched = switcher.switchToExperimental();
        check(!switched && shellImageIs(system, nativePath),
              "fallback still restores native when launched PID no longer matches");
        check(system.terminated.empty(),
              "fallback refuses to stop PID whose image no longer matches target");
        check(system.launchedImages.size() == 2 &&
                  samePath(system.launchedImages[1], nativePath),
              "image-mismatch safety still relaunches native Explorer");
    }

    {
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addExisting(experimentalPath);
        system.addProcess(300, experimentalPath);
        system.shellPid = 300;
        system.gracefulExitWorks = false;
        system.ownershipSuccessPaths.insert(nativePath);
        ShellSwitcher switcher(system, logger, nativePath, experimentalPath);
        const bool restored = switcher.restoreNative();
        check(restored && shellImageIs(system, nativePath),
              "Restore Native switches from experimental to native Explorer");
        check(system.terminated.size() == 1 && system.terminated[0] == 300 &&
                  system.launchedImages.size() == 1 &&
                  samePath(system.launchedImages[0], nativePath),
              "Restore stops only verified experimental PID and launches native");
        check(system.exitWaitTimeouts.size() == 1 &&
                  system.exitWaitTimeouts[0] == 2500 &&
                  system.ownershipWaitTimeouts.size() == 1 &&
                  system.ownershipWaitTimeouts[0] == 10000,
              "Restore honors 2500 ms graceful and 10000 ms ownership timeouts");
    }

    {
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addExisting(experimentalPath);
        system.addProcess(400, nativePath);
        system.shellPid = 400;
        ShellSwitcher switcher(system, logger, nativePath, experimentalPath);
        const bool restored = switcher.restoreNative();
        check(restored && system.terminated.empty() &&
                  system.launchedImages.empty() && system.shellPid == 400,
              "Restore is a no-op when native Explorer already owns shell");
    }
}

void testRetryBackedLogger()
{
    TestDirectory temp;
    const auto logPath = temp.path() / L"retry" / L"controller.log";
    Logger logger(logPath);
    std::vector<std::wstring> sinkLines;
    logger.setSink([&](const std::wstring& line) { sinkLines.push_back(line); });

    HANDLE lock = CreateFileW(logPath.wstring().c_str(),
                              GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    check(lock != INVALID_HANDLE_VALUE, "logger test lock opened");
    if (lock != INVALID_HANDLE_VALUE) {
        std::thread releaser([lock]() {
            std::this_thread::sleep_for(std::chrono::milliseconds(350));
            CloseHandle(lock);
        });
        logger.info(L"retry-backed complete line 1234567890");
        releaser.join();
    }

    const std::string bytes = readFileBytes(logPath);
    check(containsText(bytes, "] [INFO] retry-backed complete line 1234567890\r\n"),
          "logger retries sharing violation and writes whole untruncated line");
    check(sinkLines.size() == 1 &&
              containsText(narrow(sinkLines[0]), L"retry-backed complete line"),
          "logger delivers the same complete line to UI sink");
}

class FakeProcessWatcher final : public ProcessWatcher {
public:
    int openCalls = 0;
    int waitCalls = 0;
    int closeCalls = 0;
    int exitAfterWait = 0; // 0 means never exit
    uint32_t exitCodeValue = 0;
    bool failWait = false;
    std::function<void()> onExit;

    bool open(uint32_t, std::wstring&) override
    {
        ++openCalls;
        return true;
    }

    bool wait(uint32_t, bool& exited, std::wstring& error) override
    {
        ++waitCalls;
        if (failWait) {
            error = L"fake watcher wait failure";
            return false;
        }
        if (exitAfterWait > 0 && waitCalls >= exitAfterWait) {
            if (onExit) {
                onExit();
            }
            exited = true;
            return true;
        }
        exited = false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        return true;
    }

    bool exitCode(uint32_t& code, std::wstring&) override
    {
        code = exitCodeValue;
        return true;
    }

    void close() override
    {
        ++closeCalls;
    }
};

void testShellMonitor()
{
    TestDirectory temp;

    {
        Logger logger(temp.path() / L"monitor_partial.log");
        FakeShellSystem system;
        system.readiness.startButton = false;
        system.readiness.trayClock = false;
        system.readiness.desktopIcons = true;
        system.readiness.taskbarPresent = true;
        system.readiness.taskbarWindowCount = 0;
        FakeProcessWatcher watcher;
        std::atomic<bool> sawPartialStatus{false};
        ShellMonitor monitor(
            system, watcher, logger, [&](const std::wstring& status) {
                if (status.find(L"SHELL_PARTIAL_INIT") != std::wstring::npos) {
                    sawPartialStatus.store(true);
                }
            });
        std::wstring error;
        const auto startedAt = std::chrono::steady_clock::now();
        const bool started = monitor.start(
            1234, L"C:\\Users\\Test\\AppData\\Local\\Explorer8.1\\cache\\explorer.exe",
            0, &error);
        const auto elapsedMs =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - startedAt)
                .count();
        check(started && elapsedMs < 500 &&
                  monitor.running() && monitor.pid() == 1234,
              "ShellMonitor start is non-blocking and tracks launched PID");
        const auto logPath = temp.path() / L"monitor_partial.log";
        check(waitForFileText(logPath, L"SHELL_PARTIAL_INIT pid=1234"),
              "ShellMonitor logs SHELL_PARTIAL_INIT readiness failure");
        for (int i = 0; i < 50 && !sawPartialStatus.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        check(sawPartialStatus.load(),
              "SHELL_PARTIAL_INIT posts recovery status without blocking");
        const std::string partialLog = readFileBytes(logPath);
        check(containsText(partialLog, "start=0") &&
                  containsText(partialLog, "tray_clock=0") &&
                  containsText(partialLog, "desktop_icons=1") &&
                  containsText(partialLog, "taskbar=1") &&
                  containsText(partialLog, "taskbar_windows=0"),
              "SHELL_PARTIAL_INIT logs start, clock, icons and taskbar windows");
        monitor.stop();
        check(!monitor.running() && watcher.openCalls == 1 &&
                  watcher.closeCalls >= 1,
              "ShellMonitor stop joins thread and closes process watcher");
        check(containsText(readFileBytes(logPath),
                           "SHELL_MONITOR_STOP pid=1234"),
              "ShellMonitor logs explicit stop before restore/switch");
    }

    {
        Logger logger(temp.path() / L"monitor_ready.log");
        FakeShellSystem system;
        system.readiness = ShellReadiness{true, true, true, true, 3};
        FakeProcessWatcher watcher;
        ShellMonitor monitor(system, watcher, logger);
        std::wstring error;
        const bool started = monitor.start(4321, L"C:\\cache\\explorer.exe", 0,
                                           &error);
        const auto logPath = temp.path() / L"monitor_ready.log";
        check(started &&
                  waitForFileText(logPath, L"SHELL_READY pid=4321 start=1 "
                                             L"tray_clock=1 desktop_icons=1 "
                                             L"taskbar=1 taskbar_windows=3"),
              "ShellMonitor logs SHELL_READY with full readiness telemetry");
        monitor.stop();
    }

    {
        Logger logger(temp.path() / L"monitor_exit.log");
        FakeShellSystem system;
        system.readiness = ShellReadiness{true, true, true, true, 1};
        FakeProcessWatcher watcher;
        watcher.exitAfterWait = 2;
        watcher.exitCodeValue = 0xC0000005u;
        ShellMonitor monitor(system, watcher, logger);
        std::wstring error;
        const bool started = monitor.start(777, L"C:\\cache\\explorer.exe",
                                           60000, &error);
        const auto logPath = temp.path() / L"monitor_exit.log";
        check(started && waitForFileText(logPath, L"SHELL_CHILD_EXIT pid=777"),
              "ShellMonitor logs child exit after launch instead of forgetting PID");
        const std::string exitLog = readFileBytes(logPath);
        check(containsText(exitLog,
                           "exit_code=3221225477 (0xC0000005)") &&
                  containsText(exitLog, "shell_owner="),
              "SHELL_CHILD_EXIT records exit code and current shell owner");
        monitor.stop();
        check(watcher.closeCalls >= 1,
              "ShellMonitor closes hProcess watcher after child exit");
    }

    const std::wstring nativePath = L"C:\\Windows\\explorer.exe";
    const std::wstring experimentalPath =
        L"C:\\Users\\Test\\AppData\\Local\\Explorer8.1\\cache\\explorer.exe";

    {
        Logger logger(temp.path() / L"monitor_crash_recover.log");
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addProcess(777, experimentalPath);
        system.shellPid = 777;
        system.readiness = ShellReadiness{true, true, true, true, 1};
        system.ownershipSuccessPaths.insert(nativePath);
        FakeProcessWatcher watcher;
        watcher.exitAfterWait = 2;
        watcher.exitCodeValue = 0xC0000005u;
        watcher.onExit = [&system]() {
            system.processes[777].alive = false;
            system.shellPid = 0; // GetShellWindow() now returns NULL
        };
        std::vector<ShellMonitorState> states;
        std::vector<uint32_t> statePids;
        std::vector<std::wstring> statuses;
        ShellMonitor monitor(
            system, watcher, logger,
            [&](const std::wstring& status) { statuses.push_back(status); },
            [&](ShellMonitorState state, uint32_t pid) {
                states.push_back(state);
                statePids.push_back(pid);
            });
        std::wstring error;
        const bool started = monitor.start(777, experimentalPath, 0, &error,
                                           nativePath);
        const auto logPath = temp.path() / L"monitor_crash_recover.log";
        check(started &&
                  waitForFileText(logPath, L"SHELL_CRASHED pid=777"),
              "SHELL_CHILD_EXIT after SHELL_READY logs SHELL_CRASHED");
        for (int i = 0; i < 200 && monitor.running(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        const std::string crashLog = readFileBytes(logPath);
        check(containsText(crashLog,
                           "SHELL_CHILD_EXIT pid=777 exit_code=3221225477 "
                           "(0xC0000005)") &&
                  containsText(crashLog, "shell_owner=unknown"),
              "SHELL_CRASHED re-checks shell ownership and records unknown");
        check(containsText(crashLog, "SHELL_RECOVERY") &&
                  containsText(crashLog, "native_pid=1000"),
              "SHELL_CRASHED auto-recovery logs native Explorer launch");
        check(system.launchedImages.size() == 1 &&
                  samePath(system.launchedImages[0], nativePath) &&
                  shellImageIs(system, nativePath),
              "SHELL_CRASHED with unknown owner auto-launches native Explorer");
        check(system.ownershipWaitTimeouts.size() == 1 &&
                  system.ownershipWaitTimeouts[0] == 10000,
              "auto-recovery waits up to 10000 ms for native ownership");
        check(!states.empty() &&
                  states.back() == ShellMonitorState::CrashedAfterReady &&
                  statePids.back() == 777,
              "StateCallback reports CrashedAfterReady for the exited PID");
        bool sawCrashStatus = false;
        for (const auto& status : statuses) {
            if (status.find(L"SHELL_CRASHED") != std::wstring::npos) {
                sawCrashStatus = true;
            }
        }
        check(sawCrashStatus,
              "StatusCallback transitions UI text to SHELL_CRASHED");
        monitor.stop();
    }

    {
        Logger logger(temp.path() / L"monitor_crash_owner.log");
        FakeShellSystem system;
        system.addExisting(nativePath);
        system.addProcess(500, nativePath);
        system.shellPid = 500; // shell already owned by another process
        system.readiness = ShellReadiness{true, true, true, true, 1};
        system.ownershipSuccessPaths.insert(nativePath);
        FakeProcessWatcher watcher;
        watcher.exitAfterWait = 2;
        watcher.exitCodeValue = 0xC000041Du;
        std::vector<ShellMonitorState> states;
        ShellMonitor monitor(system, watcher, logger, {},
                             [&](ShellMonitorState state, uint32_t) {
                                 states.push_back(state);
                             });
        std::wstring error;
        const bool started = monitor.start(778, experimentalPath, 0, &error,
                                           nativePath);
        const auto logPath = temp.path() / L"monitor_crash_owner.log";
        check(started &&
                  waitForFileText(logPath, L"SHELL_CRASHED pid=778"),
              "SHELL_CHILD_EXIT with known owner still logs SHELL_CRASHED");
        for (int i = 0; i < 200 && monitor.running(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        const std::string logText = readFileBytes(logPath);
        check(containsText(logText, "exit_code=3221226525 (0xC000041D)") &&
                  containsText(logText, "shell_owner=pid=500"),
              "SHELL_CRASHED distinguishes callback AV and records owner PID");
        check(system.launchedImages.empty(),
              "SHELL_CRASHED does not auto-launch when owner is not unknown");
        check(!states.empty() &&
                  states.back() == ShellMonitorState::CrashedAfterReady,
              "CrashedAfterReady state reported when owner is present");
        monitor.stop();
    }

    {
        Logger logger(temp.path() / L"monitor_exit_before_ready.log");
        FakeShellSystem system;
        system.addProcess(779, experimentalPath);
        system.shellPid = 779;
        FakeProcessWatcher watcher;
        watcher.exitAfterWait = 2;
        watcher.exitCodeValue = 0xC0000005u;
        watcher.onExit = [&system]() {
            system.processes[779].alive = false;
            system.shellPid = 0;
        };
        std::vector<ShellMonitorState> states;
        ShellMonitor monitor(system, watcher, logger, {},
                             [&](ShellMonitorState state, uint32_t) {
                                 states.push_back(state);
                             });
        std::wstring error;
        const bool started = monitor.start(779, experimentalPath, 60000, &error);
        const auto logPath = temp.path() / L"monitor_exit_before_ready.log";
        check(started &&
                  waitForFileText(
                      logPath,
                      L"SHELL_PARTIAL_INIT pid=779 exited_before_ready=1"),
              "exit before SHELL_READY logs SHELL_PARTIAL_INIT not SHELL_CRASHED");
        for (int i = 0; i < 200 && monitor.running(); ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        const std::string logText = readFileBytes(logPath);
        check(!containsText(logText, "SHELL_CRASHED"),
              "pre-ready child exit never reports SHELL_CRASHED");
        check(!states.empty() &&
                  states.back() == ShellMonitorState::ExitedBeforeReady,
              "ExitedBeforeReady state reported for pre-ready child exit");
        monitor.stop();
    }
}

void testShellTextInputDiagnostics()
{
    TestDirectory temp;

    ShellTextInputWindowDiagnostic diag;
    diag.pid = 5555;
    diag.imagePath = L"C:\\Windows\\System32\\TextInputHost.exe";
    diag.className = L"Windows.UI.Core.CoreWindow";
    diag.title = L"Microsoft Text Input Application";
    diag.visible = true;
    diag.toolWindow = true;
    diag.cloaked = true;
    diag.cloakedKnown = true;
    check(diag.isTextInputHost() && diag.isCoreWindow(),
          "TextInput diagnostic helpers classify TextInputHost CoreWindow");
    const std::wstring described = diag.describe();
    check(described.find(L"TextInputHost.exe") != std::wstring::npos &&
              described.find(L"Windows.UI.Core.CoreWindow") !=
                  std::wstring::npos &&
              described.find(L"toolwindow=1") != std::wstring::npos &&
              described.find(L"cloaked=1") != std::wstring::npos,
          "TextInput diagnostic description includes process, class, "
          "toolwindow and cloaked state");

    Logger logger(temp.path() / L"monitor_textinput.log");
    FakeShellSystem system;
    system.readiness = ShellReadiness{true, true, true, true, 1};
    system.readiness.textInputDiagnostics.push_back(diag);
    FakeProcessWatcher watcher;
    ShellMonitor monitor(system, watcher, logger);
    std::wstring error;
    const bool started = monitor.start(4322, L"C:\\cache\\explorer.exe", 0,
                                       &error);
    const auto logPath = temp.path() / L"monitor_textinput.log";
    check(started &&
              waitForFileText(logPath, L"SHELL_TEXTINPUT_WINDOW pid=5555"),
          "ShellMonitor logs SHELL_TEXTINPUT_WINDOW diagnostics");
    const std::string logText = readFileBytes(logPath);
    check(containsText(logText, "image='C:\\Windows\\System32\\TextInputHost.exe'") &&
              containsText(logText, "class='Windows.UI.Core.CoreWindow'") &&
              containsText(logText, "title='Microsoft Text Input Application'") &&
              containsText(logText, "visible=1 toolwindow=1") &&
              containsText(logText, "cloaked=1") &&
              containsText(logText, "textinput_windows=1"),
          "SHELL_TEXTINPUT_WINDOW records process, class, visibility, "
          "toolwindow and cloaked state");
    monitor.stop();
}

void testCrashLoggerInstall()
{
    TestDirectory temp;
    const auto logPath = temp.path() / L"crash" / L"controller.log";
    std::wstring error;
    check(installCrashLogger(logPath, error) &&
              fileExistsRegular(logPath.wstring()),
          "crash logger installs and pre-opens log handle");
    check(installCrashLogger(logPath, error),
          "crash logger install is idempotent");
    uninstallCrashLogger();
    check(fileExistsRegular(logPath.wstring()),
          "crash log file remains after uninstall");
}

void testCrashLoggerCrashCapture()
{
    TestDirectory temp;
    const auto logPath = temp.path() / L"crash_capture" / L"crash.log";
    wchar_t exePath[MAX_PATH] = {};
    const DWORD length = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) {
        check(false, "crash probe executable path resolved");
        return;
    }
    std::wstring commandLine = L"\"" + std::wstring(exePath, length) +
                               L"\" --crash-probe \"" + logPath.wstring() +
                               L"\"";
    STARTUPINFOW startup = {};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process = {};
    const BOOL created = CreateProcessW(
        nullptr, commandLine.data(), nullptr, nullptr, FALSE, 0, nullptr,
        nullptr, &startup, &process);
    check(created != FALSE, "crash probe child process created");
    if (created == FALSE) {
        return;
    }
    WaitForSingleObject(process.hProcess, 10000);
    DWORD exitCode = 0;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);

    const std::string bytes = readFileBytes(logPath);
    check(exitCode != 0 && exitCode != STILL_ACTIVE && exitCode != 4,
          "crash probe terminates from unhandled access violation");
    check(containsText(bytes, "] [CRASH] event=VEH pid=") &&
              containsText(bytes, "code=0xC0000005") &&
              containsText(bytes, "params=2") &&
              containsText(bytes, "p1=0x0000000000001234"),
          "VEH writes crash record with fixed buffer, module, offset and params");
}

} // namespace

int main()
{
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv != nullptr && wargc == 3 &&
        std::wcscmp(wargv[1], L"--crash-probe") == 0) {
        const std::wstring logPath = wargv[2];
        LocalFree(wargv);
        std::wstring error;
        if (!installCrashLogger(logPath, error)) {
            return 3;
        }
        ULONG_PTR args[2] = {0, 0x1234};
        RaiseException(0xC0000005u, 0, 2, args);
        Sleep(1000);
        return 4;
    }
    if (wargv != nullptr) {
        LocalFree(wargv);
    }

    testSha256AndFileValidation();
    testManifestParsing();
    testCachePrepareAndRollback();
    testShellSwitchSuccessAndUnknownAbort();
    testShellFallbackAndRollback();
    testRetryBackedLogger();
    testShellMonitor();
    testShellTextInputDiagnostics();
    testCrashLoggerInstall();
    testCrashLoggerCrashCapture();

    if (g_failures == 0) {
        std::cout << "ALL_CORE_TESTS_PASS\n";
        return 0;
    }
    std::cout << "CORE_TEST_FAILURES=" << g_failures << "\n";
    return 1;
}
