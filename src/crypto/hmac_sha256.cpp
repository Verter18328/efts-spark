#include "crypto/hmac_sha256.hpp"

#include "crypto/secure.hpp"

namespace efts::crypto {

HmacSha256::HmacSha256(std::span<const std::uint8_t> key) {
    std::uint8_t padded[64]{};
    if (key.size() > 64) {
        const auto digested = sha256(key);
        for (std::size_t i = 0; i < digested.size(); ++i) {
            padded[i] = digested[i];
        }
    } else {
        for (std::size_t i = 0; i < key.size(); ++i) {
            padded[i] = key[i];
        }
    }

    std::uint8_t ipad[64];
    for (int i = 0; i < 64; ++i) {
        ipad[i] = static_cast<std::uint8_t>(padded[i] ^ 0x36);
        opad_[i] = static_cast<std::uint8_t>(padded[i] ^ 0x5c);
    }
    inner_.update(ipad, 64);
    secure_wipe(padded, sizeof(padded));
    secure_wipe(ipad, sizeof(ipad));
}

HmacSha256::~HmacSha256() {
    secure_wipe(opad_, sizeof(opad_));
}

void HmacSha256::update(std::span<const std::uint8_t> data) {
    update(data.data(), data.size());
}

void HmacSha256::update(const std::uint8_t* data, std::size_t size) {
    inner_.update(data, size);
}

std::array<std::uint8_t, 32> HmacSha256::digest() {
    const auto inner_digest = inner_.digest();
    Sha256 outer;
    outer.update(opad_, 64);
    outer.update(inner_digest.data(), inner_digest.size());
    return outer.digest();
}

std::array<std::uint8_t, 32> hmac_sha256(std::span<const std::uint8_t> key, std::span<const std::uint8_t> data) {
    HmacSha256 hmac(key);
    hmac.update(data);
    return hmac.digest();
}

}  // namespace efts::crypto
