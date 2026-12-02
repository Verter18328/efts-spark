#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <string>
#include <string_view>

namespace efts::crypto {

inline constexpr std::uint32_t kDefaultKdfIterations = 600000;
inline constexpr std::uint32_t kMaxKdfIterations = 2000000;
inline constexpr std::size_t kChunkSize = 64 * 1024;

enum class ContainerError {
    Ok,
    Io,
    NotContainer,
    Integrity,
    BadName,
    BadIterations,
    Overwrite,
    Cancelled,
};

const char* container_error_message(ContainerError error);

using ProgressCallback = std::function<void(std::uint64_t done, std::uint64_t total)>;

struct Material {
    std::uint8_t salt[16]{};
    std::uint8_t iv[16]{};
};

// salt_iv == nullptr oznacza losową sól i IV.
ContainerError encrypt_file(const std::filesystem::path& input,
                            const std::filesystem::path& output,
                            std::string_view password,
                            std::uint32_t iterations = kDefaultKdfIterations,
                            const Material* salt_iv = nullptr,
                            const std::atomic<bool>* cancel = nullptr,
                            const ProgressCallback* progress = nullptr);

// Wynik dostaje nazwę z nagłówka i ląduje obok kontenera.
// output_path, jeśli niepuste, dostaje ścieżkę zapisanego pliku.
ContainerError decrypt_file(const std::filesystem::path& container,
                            std::string_view password,
                            std::filesystem::path* output_path = nullptr,
                            const std::atomic<bool>* cancel = nullptr,
                            const ProgressCallback* progress = nullptr);

bool valid_stored_name(std::string_view name);

}  // namespace efts::crypto
