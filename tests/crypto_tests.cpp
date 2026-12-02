#include "crypto/aes256.hpp"
#include "crypto/container.hpp"
#include "crypto/hmac_sha256.hpp"
#include "crypto/pbkdf2.hpp"
#include "crypto/sha256.hpp"

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <span>
#include <string>
#include <vector>

namespace {

int g_failed = 0;

void expect(bool condition, const char* name) {
    if (!condition) {
        std::cerr << "FAIL " << name << '\n';
        ++g_failed;
        return;
    }
    std::cout << "ok   " << name << '\n';
}

int hex_value(char digit) {
    if (digit >= '0' && digit <= '9') {
        return digit - '0';
    }
    if (digit >= 'a' && digit <= 'f') {
        return digit - 'a' + 10;
    }
    if (digit >= 'A' && digit <= 'F') {
        return digit - 'A' + 10;
    }
    return -1;
}

std::vector<std::uint8_t> hex(std::string_view text) {
    std::vector<std::uint8_t> out;
    int high = -1;
    for (char digit : text) {
        if (digit == ' ' || digit == '\n') {
            continue;
        }
        const int value = hex_value(digit);
        if (value < 0) {
            continue;
        }
        if (high < 0) {
            high = value;
        } else {
            out.push_back(static_cast<std::uint8_t>((high << 4) | value));
            high = -1;
        }
    }
    return out;
}

bool equal_bytes(std::span<const std::uint8_t> left, std::span<const std::uint8_t> right) {
    return left.size() == right.size() && std::memcmp(left.data(), right.data(), left.size()) == 0;
}

void test_sha256() {
    const auto empty = efts::crypto::sha256({});
    expect(equal_bytes(empty, hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")), "sha256 empty");

    const std::string abc = "abc";
    const auto abc_digest = efts::crypto::sha256(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(abc.data()), abc.size()));
    expect(equal_bytes(abc_digest, hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")), "sha256 abc");

    const std::string long_message = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    efts::crypto::Sha256 hasher;
    hasher.update(reinterpret_cast<const std::uint8_t*>(long_message.data()), 16);
    hasher.update(reinterpret_cast<const std::uint8_t*>(long_message.data()) + 16, long_message.size() - 16);
    const auto long_digest = hasher.digest();
    expect(equal_bytes(long_digest, hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")),
           "sha256 two updates");
}

void test_aes256() {
    const auto key = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const auto plain = hex("00112233445566778899aabbccddeeff");
    const auto expected = hex("8ea2b7ca516745bfeafc49904b496089");
    std::uint8_t cipher[16];
    efts::crypto::aes256_encrypt_block(key.data(), plain.data(), cipher);
    expect(equal_bytes(cipher, expected), "aes256 fips-197 c.3");

    std::uint8_t back[16];
    efts::crypto::aes256_decrypt_block(key.data(), cipher, back);
    expect(equal_bytes(back, plain), "aes256 decrypt roundtrip");
}

void test_ctr() {
    const auto key = hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4");
    const auto iv = hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    auto plain = hex("6bc1bee22e409f96e93d7e117393172a");
    const auto expected = hex("601ec313775789a5b7a7f504bbf3d228");
    efts::crypto::Aes256Ctr ctr(std::span<const std::uint8_t, 32>(key.data(), 32),
                                std::span<const std::uint8_t, 16>(iv.data(), 16));
    ctr.process(plain.data(), plain.size());
    expect(equal_bytes(plain, expected), "aes256-ctr nist sp800-38a f.5.5");
}

void test_hmac(const char* name, std::string_view key_hex, std::string_view data_hex, std::string_view mac_hex) {
    const auto key = hex(key_hex);
    const auto data = hex(data_hex);
    const auto mac = efts::crypto::hmac_sha256(key, data);
    expect(equal_bytes(mac, hex(mac_hex)), name);
}

void test_pbkdf2() {
    const std::string password = "passwd";
    const std::string salt = "salt";
    std::uint8_t derived[64];
    const bool ok = efts::crypto::pbkdf2_hmac_sha256(
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(password.data()), password.size()),
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(salt.data()), salt.size()),
        1,
        derived);
    expect(ok, "pbkdf2 c=1 finished");
    expect(equal_bytes(derived, hex("55ac046e56e3089fec1691c22544b605"
                                    "f94185216dde0465e68b9d57c20dacbc"
                                    "49ca9cccf179b645991664b39d77ef31"
                                    "7c71b845b1e30bd509112041d3a19783")),
           "pbkdf2 rfc7914 c=1");
}

void write_file(const std::filesystem::path& path, const std::vector<std::uint8_t>& bytes) {
    std::ofstream output(path, std::ios::binary);
    output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
}

std::vector<std::uint8_t> read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    return std::vector<std::uint8_t>(std::istreambuf_iterator<char>(input), {});
}

void test_container() {
    const auto directory = std::filesystem::temp_directory_path() / "efts-crypto-tests";
    std::filesystem::remove_all(directory);
    std::filesystem::create_directories(directory);
    const auto plain_path = directory / "notatka.txt";
    std::vector<std::uint8_t> plain(70 * 1024);
    for (std::size_t i = 0; i < plain.size(); ++i) {
        plain[i] = static_cast<std::uint8_t>(i * 17 + 3);
    }
    write_file(plain_path, plain);

    efts::crypto::Material material{};
    for (int i = 0; i < 16; ++i) {
        material.salt[i] = static_cast<std::uint8_t>(i + 1);
        material.iv[i] = static_cast<std::uint8_t>(0xa0 + i);
    }
    const auto container = directory / "notatka.txt.efts";
    const auto encrypted = efts::crypto::encrypt_file(plain_path, container, "haslo-testowe", 1000, &material);
    expect(encrypted == efts::crypto::ContainerError::Ok, "container encrypt");

    const auto again = efts::crypto::encrypt_file(plain_path, container, "haslo-testowe", 1000, &material);
    expect(again == efts::crypto::ContainerError::Overwrite, "container no overwrite");

    const auto blocked = efts::crypto::decrypt_file(container, "haslo-testowe");
    expect(blocked == efts::crypto::ContainerError::Overwrite, "container decrypt refuses existing name");
    std::filesystem::remove(plain_path);

    std::filesystem::path restored;
    const auto decrypted = efts::crypto::decrypt_file(container, "haslo-testowe", &restored);
    expect(decrypted == efts::crypto::ContainerError::Ok, "container decrypt");
    expect(restored.filename() == "notatka.txt", "container stored name");
    expect(read_file(restored) == plain, "container bytes match");

    std::filesystem::remove(restored);
    const auto wrong = efts::crypto::decrypt_file(container, "inne-haslo");
    expect(wrong == efts::crypto::ContainerError::Integrity, "container wrong password");

    auto damaged = read_file(container);
    damaged[80] = static_cast<std::uint8_t>(damaged[80] ^ 0x01);
    write_file(container, damaged);
    const auto flipped = efts::crypto::decrypt_file(container, "haslo-testowe");
    expect(flipped == efts::crypto::ContainerError::Integrity, "container flipped byte");

    damaged[0] = 'X';
    write_file(container, damaged);
    const auto magic = efts::crypto::decrypt_file(container, "haslo-testowe");
    expect(magic == efts::crypto::ContainerError::NotContainer, "container bad magic");

    std::filesystem::remove_all(directory);
}

}  // namespace

int main() {
    test_sha256();
    test_aes256();
    test_ctr();
    test_hmac("hmac rfc4231 case1",
              "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
              "4869205468657265",
              "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    test_hmac("hmac rfc4231 case2",
              "4a656665",
              "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    test_hmac("hmac rfc4231 case3",
              "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
              "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
    test_hmac("hmac rfc4231 case6",
              std::string(131 * 2, 'a'),
              "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a65204b6579202d2048617368204b6579204669727374",
              "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    test_pbkdf2();
    test_container();
    if (g_failed != 0) {
        std::cerr << g_failed << " testów nie przeszło\n";
        return 1;
    }
    std::cout << "wszystkie testy kryptograficzne przeszły\n";
    return 0;
}
