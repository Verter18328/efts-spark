#pragma once

#include "sftp/known_hosts.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

struct ssh_session_struct;
struct sftp_session_struct;

namespace efts::sftp {

struct Result {
    bool ok = false;
    std::string message;
};

struct RemoteEntry {
    std::string name;
    bool directory = false;
};

struct HostInspection {
    HostTrust trust = HostTrust::Unknown;
    std::string fingerprint;
    std::string message;
};

std::string join_remote_path(const std::string& directory, const std::string& name);

class SftpSession {
public:
    SftpSession();
    SftpSession(const SftpSession&) = delete;
    SftpSession& operator=(const SftpSession&) = delete;
    ~SftpSession();

    Result connect(const std::string& host, int port, const std::string& user);
    HostInspection inspect_host(const std::filesystem::path& known_hosts);
    Result remember(const std::filesystem::path& known_hosts);
    Result authenticate(const std::string& password);
    Result home(std::string& path);
    Result list(const std::string& path, std::vector<RemoteEntry>& entries);
    Result make_directory(const std::string& path);
    Result upload(const std::filesystem::path& local,
                  const std::string& remote,
                  const std::atomic<bool>* cancel,
                  const std::function<void(std::uint64_t, std::uint64_t)>& progress);
    Result download(const std::string& remote,
                    const std::filesystem::path& local,
                    const std::atomic<bool>* cancel,
                    const std::function<void(std::uint64_t, std::uint64_t)>& progress);
    void disconnect();

    std::string host() const { return host_; }
    int port() const { return port_; }
    std::string fingerprint() const { return fingerprint_; }

private:
    Result fail(const std::string& message) const;

    ssh_session_struct* session_ = nullptr;
    sftp_session_struct* sftp_ = nullptr;
    std::string host_;
    int port_ = 22;
    std::string fingerprint_;
};

}  // namespace efts::sftp
