#include "crypto/random.hpp"

#include <stdexcept>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#else
#include <sys/random.h>
#endif

namespace efts::crypto {

void fill_random(std::span<std::uint8_t> destination) {
    std::size_t filled = 0;
    while (filled < destination.size()) {
#if defined(_WIN32)
        const NTSTATUS status = BCryptGenRandom(nullptr,
                                                 destination.data() + filled,
                                                 static_cast<ULONG>(destination.size() - filled),
                                                 BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status != 0) {
            throw std::runtime_error("BCryptGenRandom nie powiódł się");
        }
        filled = destination.size();
#else
        const ssize_t read = getrandom(destination.data() + filled, destination.size() - filled, 0);
        if (read < 0) {
            throw std::runtime_error("getrandom nie powiódł się");
        }
        filled += static_cast<std::size_t>(read);
#endif
    }
}

}  // namespace efts::crypto
