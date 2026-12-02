#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <span>

namespace efts::crypto {

// Zwraca false, gdy cancel zostanie ustawione między iteracjami.
bool pbkdf2_hmac_sha256(std::span<const std::uint8_t> password,
                        std::span<const std::uint8_t> salt,
                        std::uint32_t iterations,
                        std::span<std::uint8_t> derived,
                        const std::atomic<bool>* cancel = nullptr);

}  // namespace efts::crypto
