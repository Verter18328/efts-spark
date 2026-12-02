#pragma once

#include <cstddef>
#include <cstdint>

namespace efts::crypto {

inline void secure_wipe(void* data, std::size_t size) {
    auto* bytes = static_cast<volatile std::uint8_t*>(data);
    for (std::size_t i = 0; i < size; ++i) {
        bytes[i] = 0;
    }
}

inline bool constant_time_equal(const std::uint8_t* left, const std::uint8_t* right, std::size_t size) {
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < size; ++i) {
        diff = static_cast<std::uint8_t>(diff | (left[i] ^ right[i]));
    }
    return diff == 0;
}

}  // namespace efts::crypto
