#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>

namespace efts::sftp {

enum class HostTrust {
    Trusted,
    Unknown,
    Mismatch,
};

std::string base64_unpadded(const std::uint8_t* data, std::size_t size);

HostTrust check_host(const std::filesystem::path& file, const std::string& host, int port, const std::string& fingerprint);

// Zastępuje wcześniejszy wpis dla tej pary host i port.
bool remember_host(const std::filesystem::path& file, const std::string& host, int port, const std::string& fingerprint);

}  // namespace efts::sftp
