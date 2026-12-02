#include "crypto/pbkdf2.hpp"

#include "crypto/hmac_sha256.hpp"
#include "crypto/secure.hpp"

namespace efts::crypto {

bool pbkdf2_hmac_sha256(std::span<const std::uint8_t> password,
                        std::span<const std::uint8_t> salt,
                        std::uint32_t iterations,
                        std::span<std::uint8_t> derived,
                        const std::atomic<bool>* cancel) {
    std::uint32_t block_index = 1;
    std::size_t offset = 0;
    while (offset < derived.size()) {
        std::uint8_t counter[4] = {
            static_cast<std::uint8_t>(block_index >> 24),
            static_cast<std::uint8_t>(block_index >> 16),
            static_cast<std::uint8_t>(block_index >> 8),
            static_cast<std::uint8_t>(block_index),
        };

        HmacSha256 first(password);
        first.update(salt);
        first.update(counter, 4);
        auto block = first.digest();
        std::uint8_t mixed[32];
        for (int i = 0; i < 32; ++i) {
            mixed[i] = block[i];
        }

        for (std::uint32_t iteration = 1; iteration < iterations; ++iteration) {
            if (cancel != nullptr && cancel->load() && (iteration % 128) == 0) {
                secure_wipe(mixed, sizeof(mixed));
                secure_wipe(block.data(), block.size());
                return false;
            }
            const auto next = hmac_sha256(password, block);
            for (int i = 0; i < 32; ++i) {
                mixed[i] = static_cast<std::uint8_t>(mixed[i] ^ next[i]);
                block[i] = next[i];
            }
        }

        const std::size_t take = derived.size() - offset < 32 ? derived.size() - offset : 32;
        for (std::size_t i = 0; i < take; ++i) {
            derived[offset + i] = mixed[i];
        }
        secure_wipe(mixed, sizeof(mixed));
        secure_wipe(block.data(), block.size());
        ++block_index;
        offset += take;
    }
    return cancel == nullptr || !cancel->load();
}

}  // namespace efts::crypto
