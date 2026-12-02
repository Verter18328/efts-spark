#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace efts::crypto {

void aes256_encrypt_block(const std::uint8_t key[32], const std::uint8_t in[16], std::uint8_t out[16]);
void aes256_decrypt_block(const std::uint8_t key[32], const std::uint8_t in[16], std::uint8_t out[16]);

// AES-256-CTR. Licznik startuje od IV i rośnie jako 128-bitowa liczba big-endian.
class Aes256Ctr {
public:
    Aes256Ctr(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv);
    Aes256Ctr(const Aes256Ctr&) = delete;
    Aes256Ctr& operator=(const Aes256Ctr&) = delete;
    ~Aes256Ctr();

    void process(std::uint8_t* data, std::size_t size);

private:
    std::uint8_t key_[32]{};
    std::uint8_t counter_[16]{};
    std::uint8_t keystream_[16]{};
    std::size_t keystream_offset_ = 16;
};

}  // namespace efts::crypto
