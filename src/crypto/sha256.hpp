#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace efts::crypto {

class Sha256 {
public:
    Sha256();
    void update(const std::uint8_t* data, std::size_t size);
    void update(std::span<const std::uint8_t> data);
    std::array<std::uint8_t, 32> digest();

private:
    void compress(const std::uint8_t block[64]);

    std::uint32_t state_[8]{};
    std::uint64_t bits_ = 0;
    std::uint8_t buffer_[64]{};
    std::size_t buffer_size_ = 0;
};

std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data);

}  // namespace efts::crypto
