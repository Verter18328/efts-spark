#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace efts::crypto {

// BCryptGenRandom na Windowsie, getrandom na Linuxie.
void fill_random(std::span<std::uint8_t> destination);

}  // namespace efts::crypto
