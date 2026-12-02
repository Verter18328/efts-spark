#include "crypto/aes256.hpp"

#include "crypto/secure.hpp"

#include <array>

namespace efts::crypto {
namespace {

constexpr std::uint8_t gmul(std::uint8_t left, std::uint8_t right) {
    std::uint8_t product = 0;
    for (int bit = 0; bit < 8; ++bit) {
        if ((right & 1U) != 0) {
            product = static_cast<std::uint8_t>(product ^ left);
        }
        const bool high = (left & 0x80U) != 0;
        left = static_cast<std::uint8_t>(left << 1);
        if (high) {
            left = static_cast<std::uint8_t>(left ^ 0x1b);
        }
        right = static_cast<std::uint8_t>(right >> 1);
    }
    return product;
}

constexpr std::uint8_t gf_inverse(std::uint8_t value) {
    if (value == 0) {
        return 0;
    }
    // a^254 = a^{-1} w GF(2^8), bo a^255 = 1.
    std::uint8_t result = 1;
    std::uint8_t base = value;
    unsigned exponent = 254;
    while (exponent > 0) {
        if ((exponent & 1U) != 0) {
            result = gmul(result, base);
        }
        base = gmul(base, base);
        exponent >>= 1U;
    }
    return result;
}

constexpr std::uint8_t affine(std::uint8_t value) {
    std::uint8_t out = 0;
    for (int i = 0; i < 8; ++i) {
        const int bit = ((value >> i) & 1) ^ ((value >> ((i + 4) % 8)) & 1) ^ ((value >> ((i + 5) % 8)) & 1) ^
                        ((value >> ((i + 6) % 8)) & 1) ^ ((value >> ((i + 7) % 8)) & 1) ^ ((0x63 >> i) & 1);
        out = static_cast<std::uint8_t>(out | (bit << i));
    }
    return out;
}

constexpr std::array<std::uint8_t, 256> make_sbox() {
    std::array<std::uint8_t, 256> box{};
    for (int i = 0; i < 256; ++i) {
        box[static_cast<std::size_t>(i)] = affine(gf_inverse(static_cast<std::uint8_t>(i)));
    }
    return box;
}

constexpr std::array<std::uint8_t, 256> make_inv_sbox(const std::array<std::uint8_t, 256>& box) {
    std::array<std::uint8_t, 256> inverse{};
    for (int i = 0; i < 256; ++i) {
        inverse[box[static_cast<std::size_t>(i)]] = static_cast<std::uint8_t>(i);
    }
    return inverse;
}

constexpr auto kSbox = make_sbox();
constexpr auto kInvSbox = make_inv_sbox(kSbox);

static_assert(kSbox[0x00] == 0x63);
static_assert(kSbox[0x01] == 0x7c);

constexpr std::uint8_t kRcon[11] = {0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36};

void expand_key(const std::uint8_t key[32], std::uint8_t round_keys[15][16]) {
    std::uint8_t words[60][4];
    for (int i = 0; i < 8; ++i) {
        for (int byte = 0; byte < 4; ++byte) {
            words[i][byte] = key[i * 4 + byte];
        }
    }
    for (int i = 8; i < 60; ++i) {
        std::uint8_t temp[4] = {words[i - 1][0], words[i - 1][1], words[i - 1][2], words[i - 1][3]};
        if (i % 8 == 0) {
            const std::uint8_t rotated = temp[0];
            temp[0] = kSbox[temp[1]];
            temp[1] = kSbox[temp[2]];
            temp[2] = kSbox[temp[3]];
            temp[3] = kSbox[rotated];
            temp[0] = static_cast<std::uint8_t>(temp[0] ^ kRcon[i / 8]);
        } else if (i % 8 == 4) {
            for (int byte = 0; byte < 4; ++byte) {
                temp[byte] = kSbox[temp[byte]];
            }
        }
        for (int byte = 0; byte < 4; ++byte) {
            words[i][byte] = static_cast<std::uint8_t>(words[i - 8][byte] ^ temp[byte]);
        }
    }
    for (int round = 0; round < 15; ++round) {
        for (int col = 0; col < 4; ++col) {
            for (int row = 0; row < 4; ++row) {
                round_keys[round][col * 4 + row] = words[round * 4 + col][row];
            }
        }
    }
}

void add_round_key(std::uint8_t state[16], const std::uint8_t round_key[16]) {
    for (int i = 0; i < 16; ++i) {
        state[i] = static_cast<std::uint8_t>(state[i] ^ round_key[i]);
    }
}

void sub_bytes(std::uint8_t state[16]) {
    for (int i = 0; i < 16; ++i) {
        state[i] = kSbox[state[i]];
    }
}

void inv_sub_bytes(std::uint8_t state[16]) {
    for (int i = 0; i < 16; ++i) {
        state[i] = kInvSbox[state[i]];
    }
}

void shift_rows(std::uint8_t state[16]) {
    std::uint8_t next[16];
    for (int row = 0; row < 4; ++row) {
        for (int col = 0; col < 4; ++col) {
            next[col * 4 + row] = state[((col + row) % 4) * 4 + row];
        }
    }
    for (int i = 0; i < 16; ++i) {
        state[i] = next[i];
    }
}

void inv_shift_rows(std::uint8_t state[16]) {
    std::uint8_t next[16];
    for (int row = 0; row < 4; ++row) {
        for (int col = 0; col < 4; ++col) {
            next[col * 4 + row] = state[((col - row + 4) % 4) * 4 + row];
        }
    }
    for (int i = 0; i < 16; ++i) {
        state[i] = next[i];
    }
}

void mix_columns(std::uint8_t state[16]) {
    for (int col = 0; col < 4; ++col) {
        const std::uint8_t* column = state + col * 4;
        const std::uint8_t a0 = column[0];
        const std::uint8_t a1 = column[1];
        const std::uint8_t a2 = column[2];
        const std::uint8_t a3 = column[3];
        state[col * 4 + 0] = static_cast<std::uint8_t>(gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3);
        state[col * 4 + 1] = static_cast<std::uint8_t>(a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3);
        state[col * 4 + 2] = static_cast<std::uint8_t>(a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3));
        state[col * 4 + 3] = static_cast<std::uint8_t>(gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2));
    }
}

void inv_mix_columns(std::uint8_t state[16]) {
    for (int col = 0; col < 4; ++col) {
        const std::uint8_t a0 = state[col * 4 + 0];
        const std::uint8_t a1 = state[col * 4 + 1];
        const std::uint8_t a2 = state[col * 4 + 2];
        const std::uint8_t a3 = state[col * 4 + 3];
        state[col * 4 + 0] = static_cast<std::uint8_t>(gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9));
        state[col * 4 + 1] = static_cast<std::uint8_t>(gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13));
        state[col * 4 + 2] = static_cast<std::uint8_t>(gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11));
        state[col * 4 + 3] = static_cast<std::uint8_t>(gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14));
    }
}

void encrypt_with_schedule(const std::uint8_t round_keys[15][16], const std::uint8_t in[16], std::uint8_t out[16]) {
    std::uint8_t state[16];
    for (int i = 0; i < 16; ++i) {
        state[i] = in[i];
    }
    add_round_key(state, round_keys[0]);
    for (int round = 1; round < 14; ++round) {
        sub_bytes(state);
        shift_rows(state);
        mix_columns(state);
        add_round_key(state, round_keys[round]);
    }
    sub_bytes(state);
    shift_rows(state);
    add_round_key(state, round_keys[14]);
    for (int i = 0; i < 16; ++i) {
        out[i] = state[i];
    }
}

void increment_counter(std::uint8_t counter[16]) {
    for (int i = 15; i >= 0; --i) {
        counter[i] = static_cast<std::uint8_t>(counter[i] + 1);
        if (counter[i] != 0) {
            break;
        }
    }
}

}  // namespace

void aes256_encrypt_block(const std::uint8_t key[32], const std::uint8_t in[16], std::uint8_t out[16]) {
    std::uint8_t round_keys[15][16];
    expand_key(key, round_keys);
    encrypt_with_schedule(round_keys, in, out);
    secure_wipe(round_keys, sizeof(round_keys));
}

void aes256_decrypt_block(const std::uint8_t key[32], const std::uint8_t in[16], std::uint8_t out[16]) {
    std::uint8_t round_keys[15][16];
    expand_key(key, round_keys);
    std::uint8_t state[16];
    for (int i = 0; i < 16; ++i) {
        state[i] = in[i];
    }
    add_round_key(state, round_keys[14]);
    for (int round = 13; round >= 1; --round) {
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, round_keys[round]);
        inv_mix_columns(state);
    }
    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(state, round_keys[0]);
    for (int i = 0; i < 16; ++i) {
        out[i] = state[i];
    }
    secure_wipe(round_keys, sizeof(round_keys));
}

Aes256Ctr::Aes256Ctr(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv) {
    for (std::size_t i = 0; i < 32; ++i) {
        key_[i] = key[i];
    }
    for (std::size_t i = 0; i < 16; ++i) {
        counter_[i] = iv[i];
    }
}

Aes256Ctr::~Aes256Ctr() {
    secure_wipe(key_, sizeof(key_));
    secure_wipe(counter_, sizeof(counter_));
    secure_wipe(keystream_, sizeof(keystream_));
}

void Aes256Ctr::process(std::uint8_t* data, std::size_t size) {
    for (std::size_t i = 0; i < size; ++i) {
        if (keystream_offset_ == 16) {
            aes256_encrypt_block(key_, counter_, keystream_);
            increment_counter(counter_);
            keystream_offset_ = 0;
        }
        data[i] = static_cast<std::uint8_t>(data[i] ^ keystream_[keystream_offset_]);
        ++keystream_offset_;
    }
}

}  // namespace efts::crypto
