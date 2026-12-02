#pragma once

#include "crypto/sha256.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace efts::crypto {

class HmacSha256 {
public:
    explicit HmacSha256(std::span<const std::uint8_t> key);
    ~HmacSha256();

    void update(const std::uint8_t* data, std::size_t size);
    void update(std::span<const std::uint8_t> data);
    std::array<std::uint8_t, 32> digest();

private:
    Sha256 inner_;
    std::uint8_t opad_[64]{};
};

std::array<std::uint8_t, 32> hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data);

}  // namespace efts::crypto
