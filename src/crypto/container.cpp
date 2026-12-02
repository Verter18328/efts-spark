#include "crypto/container.hpp"

#include "crypto/aes256.hpp"
#include "crypto/hmac_sha256.hpp"
#include "crypto/pbkdf2.hpp"
#include "crypto/random.hpp"
#include "crypto/secure.hpp"

#include <algorithm>
#include <array>
#include <fstream>
#include <vector>

namespace efts::crypto {
namespace {

constexpr std::uint8_t kMagic[4] = {'E', 'F', 'T', 'S'};
constexpr std::uint8_t kVersion = 1;
constexpr std::size_t kFixedHeader = 43;

struct Header {
    std::uint32_t iterations = 0;
    std::uint8_t salt[16]{};
    std::uint8_t iv[16]{};
    std::string name;
    std::vector<std::uint8_t> bytes;
};

void append_be16(std::vector<std::uint8_t>& out, std::uint16_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value));
}

void append_be32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    out.push_back(static_cast<std::uint8_t>(value >> 24));
    out.push_back(static_cast<std::uint8_t>(value >> 16));
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value));
}

bool load_exact(std::istream& input, std::uint8_t* data, std::size_t size) {
    input.read(reinterpret_cast<char*>(data), static_cast<std::streamsize>(size));
    return input.good() && static_cast<std::size_t>(input.gcount()) == size;
}

ContainerError read_header(std::istream& input, Header& header) {
    std::uint8_t fixed[kFixedHeader];
    if (!load_exact(input, fixed, kFixedHeader)) {
        return ContainerError::NotContainer;
    }
    if (fixed[0] != kMagic[0] || fixed[1] != kMagic[1] || fixed[2] != kMagic[2] || fixed[3] != kMagic[3] ||
        fixed[4] != kVersion) {
        return ContainerError::NotContainer;
    }
    header.iterations = (std::uint32_t{fixed[5]} << 24) | (std::uint32_t{fixed[6]} << 16) |
                        (std::uint32_t{fixed[7]} << 8) | std::uint32_t{fixed[8]};
    for (int i = 0; i < 16; ++i) {
        header.salt[i] = fixed[9 + i];
        header.iv[i] = fixed[25 + i];
    }
    const std::uint16_t name_len = static_cast<std::uint16_t>((std::uint16_t{fixed[41]} << 8) | fixed[42]);
    if (name_len == 0 || name_len > 255) {
        return ContainerError::NotContainer;
    }
    header.name.resize(name_len);
    if (!load_exact(input, reinterpret_cast<std::uint8_t*>(header.name.data()), name_len)) {
        return ContainerError::NotContainer;
    }
    header.bytes.assign(fixed, fixed + kFixedHeader);
    header.bytes.insert(header.bytes.end(), header.name.begin(), header.name.end());
    return ContainerError::Ok;
}

bool iterations_allowed(std::uint32_t iterations) {
    return iterations > 0 && iterations <= kMaxKdfIterations;
}

bool derive(std::string_view password,
            const std::uint8_t salt[16],
            std::uint32_t iterations,
            std::array<std::uint8_t, 32>& aes_key,
            std::array<std::uint8_t, 32>& mac_key,
            const std::atomic<bool>* cancel) {
    std::uint8_t derived[64];
    const auto password_bytes = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(password.data()),
                                                              password.size());
    const bool ok = pbkdf2_hmac_sha256(password_bytes, std::span<const std::uint8_t>(salt, 16), iterations, derived, cancel);
    if (!ok) {
        secure_wipe(derived, sizeof(derived));
        return false;
    }
    for (int i = 0; i < 32; ++i) {
        aes_key[static_cast<std::size_t>(i)] = derived[i];
        mac_key[static_cast<std::size_t>(i)] = derived[32 + i];
    }
    secure_wipe(derived, sizeof(derived));
    return true;
}

bool cancelled(const std::atomic<bool>* cancel) {
    return cancel != nullptr && cancel->load();
}

void report(const ProgressCallback* progress, std::uint64_t done, std::uint64_t total) {
    if (progress != nullptr && *progress) {
        (*progress)(done, total);
    }
}

}  // namespace

const char* container_error_message(ContainerError error) {
    switch (error) {
        case ContainerError::Ok:
            return "";
        case ContainerError::Io:
            return "Nie udało się odczytać albo zapisać pliku.";
        case ContainerError::NotContainer:
            return "To nie jest kontener EFTS.";
        case ContainerError::Integrity:
            return "Weryfikacja nie powiodła się: złe hasło albo plik uszkodzony.";
        case ContainerError::BadName:
            return "Nazwa pliku w kontenerze jest niedozwolona.";
        case ContainerError::BadIterations:
            return "Liczba iteracji PBKDF2 jest spoza dozwolonego zakresu.";
        case ContainerError::Overwrite:
            return "Plik wynikowy już istnieje.";
        case ContainerError::Cancelled:
            return "Operacja została anulowana.";
    }
    return "Nieznany błąd kontenera.";
}

bool valid_stored_name(std::string_view name) {
    if (name.empty() || name.size() > 255 || name == "." || name == "..") {
        return false;
    }
    for (unsigned char byte : name) {
        if (byte < 0x20 || byte == '/' || byte == '\\' || byte == ':' || byte == '*' || byte == '?' || byte == '"' ||
            byte == '<' || byte == '>' || byte == '|') {
            return false;
        }
    }
    return true;
}

ContainerError encrypt_file(const std::filesystem::path& input,
                            const std::filesystem::path& output,
                            std::string_view password,
                            std::uint32_t iterations,
                            const Material* salt_iv,
                            const std::atomic<bool>* cancel,
                            const ProgressCallback* progress) {
    if (password.empty() || !iterations_allowed(iterations)) {
        return password.empty() ? ContainerError::Integrity : ContainerError::BadIterations;
    }
    const auto stored_u8 = input.filename().u8string();
    const std::string stored_name(stored_u8.begin(), stored_u8.end());
    if (!valid_stored_name(stored_name)) {
        return ContainerError::BadName;
    }
    std::error_code exists_error;
    if (std::filesystem::exists(output, exists_error)) {
        return ContainerError::Overwrite;
    }
    if (cancelled(cancel)) {
        return ContainerError::Cancelled;
    }

    Material material{};
    if (salt_iv != nullptr) {
        material = *salt_iv;
    } else {
        fill_random(std::span<std::uint8_t>(material.salt, 16));
        fill_random(std::span<std::uint8_t>(material.iv, 16));
    }

    std::array<std::uint8_t, 32> aes_key{};
    std::array<std::uint8_t, 32> mac_key{};
    if (!derive(password, material.salt, iterations, aes_key, mac_key, cancel)) {
        return ContainerError::Cancelled;
    }

    std::ifstream source(input, std::ios::binary);
    if (!source) {
        return ContainerError::Io;
    }
    source.seekg(0, std::ios::end);
    const auto plain_size = source.tellg();
    source.seekg(0, std::ios::beg);
    if (plain_size < 0) {
        return ContainerError::Io;
    }
    const auto total = static_cast<std::uint64_t>(plain_size);

    Header header;
    header.bytes.insert(header.bytes.end(), kMagic, kMagic + 4);
    header.bytes.push_back(kVersion);
    append_be32(header.bytes, iterations);
    header.bytes.insert(header.bytes.end(), material.salt, material.salt + 16);
    header.bytes.insert(header.bytes.end(), material.iv, material.iv + 16);
    append_be16(header.bytes, static_cast<std::uint16_t>(stored_name.size()));
    header.bytes.insert(header.bytes.end(), stored_name.begin(), stored_name.end());

    std::ofstream sink(output, std::ios::binary | std::ios::trunc);
    if (!sink) {
        return ContainerError::Io;
    }
    auto fail = [&](ContainerError error) {
        sink.close();
        std::error_code remove_error;
        std::filesystem::remove(output, remove_error);
        secure_wipe(aes_key.data(), aes_key.size());
        secure_wipe(mac_key.data(), mac_key.size());
        return error;
    };

    sink.write(reinterpret_cast<const char*>(header.bytes.data()), static_cast<std::streamsize>(header.bytes.size()));
    if (!sink) {
        return fail(ContainerError::Io);
    }

    HmacSha256 hmac(mac_key);
    hmac.update(header.bytes);
    Aes256Ctr ctr(aes_key, std::span<const std::uint8_t, 16>(material.iv, 16));
    std::vector<std::uint8_t> chunk(kChunkSize);
    std::uint64_t done = 0;
    while (done < total) {
        if (cancelled(cancel)) {
            return fail(ContainerError::Cancelled);
        }
        const std::size_t ask = static_cast<std::size_t>(std::min<std::uint64_t>(kChunkSize, total - done));
        source.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(ask));
        if (static_cast<std::size_t>(source.gcount()) != ask) {
            return fail(ContainerError::Io);
        }
        ctr.process(chunk.data(), ask);
        hmac.update(chunk.data(), ask);
        sink.write(reinterpret_cast<const char*>(chunk.data()), static_cast<std::streamsize>(ask));
        if (!sink) {
            return fail(ContainerError::Io);
        }
        done += ask;
        report(progress, done, total);
    }

    const auto tag = hmac.digest();
    sink.write(reinterpret_cast<const char*>(tag.data()), static_cast<std::streamsize>(tag.size()));
    if (!sink) {
        return fail(ContainerError::Io);
    }
    secure_wipe(aes_key.data(), aes_key.size());
    secure_wipe(mac_key.data(), mac_key.size());
    return ContainerError::Ok;
}

ContainerError decrypt_file(const std::filesystem::path& container,
                            std::string_view password,
                            std::filesystem::path* output_path,
                            const std::atomic<bool>* cancel,
                            const ProgressCallback* progress) {
    if (password.empty()) {
        return ContainerError::Integrity;
    }
    if (cancelled(cancel)) {
        return ContainerError::Cancelled;
    }

    std::ifstream source(container, std::ios::binary);
    if (!source) {
        return ContainerError::Io;
    }
    Header header;
    const ContainerError header_error = read_header(source, header);
    if (header_error != ContainerError::Ok) {
        return header_error;
    }
    if (!iterations_allowed(header.iterations)) {
        return ContainerError::BadIterations;
    }

    const auto file_size = std::filesystem::file_size(container);
    if (file_size < header.bytes.size() + 32) {
        return ContainerError::NotContainer;
    }
    const std::uint64_t cipher_size = file_size - header.bytes.size() - 32;

    std::array<std::uint8_t, 32> aes_key{};
    std::array<std::uint8_t, 32> mac_key{};
    if (!derive(password, header.salt, header.iterations, aes_key, mac_key, cancel)) {
        return ContainerError::Cancelled;
    }

    HmacSha256 hmac(mac_key);
    hmac.update(header.bytes);
    std::vector<std::uint8_t> chunk(kChunkSize);
    std::uint64_t hashed = 0;
    while (hashed < cipher_size) {
        if (cancelled(cancel)) {
            secure_wipe(aes_key.data(), aes_key.size());
            secure_wipe(mac_key.data(), mac_key.size());
            return ContainerError::Cancelled;
        }
        const std::size_t ask = static_cast<std::size_t>(std::min<std::uint64_t>(kChunkSize, cipher_size - hashed));
        if (!load_exact(source, chunk.data(), ask)) {
            return ContainerError::Io;
        }
        hmac.update(chunk.data(), ask);
        hashed += ask;
    }
    std::uint8_t tag[32];
    if (!load_exact(source, tag, 32)) {
        return ContainerError::Io;
    }
    const auto actual = hmac.digest();
    if (!constant_time_equal(actual.data(), tag, 32)) {
        secure_wipe(aes_key.data(), aes_key.size());
        secure_wipe(mac_key.data(), mac_key.size());
        return ContainerError::Integrity;
    }
    if (!valid_stored_name(header.name)) {
        secure_wipe(aes_key.data(), aes_key.size());
        secure_wipe(mac_key.data(), mac_key.size());
        return ContainerError::BadName;
    }

    const std::u8string stored_u8(reinterpret_cast<const char8_t*>(header.name.data()), header.name.size());
    const std::filesystem::path destination = container.parent_path() / std::filesystem::path(stored_u8);
    std::error_code exists_error;
    if (std::filesystem::exists(destination, exists_error)) {
        secure_wipe(aes_key.data(), aes_key.size());
        secure_wipe(mac_key.data(), mac_key.size());
        return ContainerError::Overwrite;
    }

    source.clear();
    source.seekg(static_cast<std::streamoff>(header.bytes.size()), std::ios::beg);
    std::ofstream sink(destination, std::ios::binary | std::ios::trunc);
    if (!source || !sink) {
        return ContainerError::Io;
    }
    auto fail = [&](ContainerError error) {
        sink.close();
        std::error_code remove_error;
        std::filesystem::remove(destination, remove_error);
        secure_wipe(aes_key.data(), aes_key.size());
        secure_wipe(mac_key.data(), mac_key.size());
        return error;
    };

    Aes256Ctr ctr(aes_key, std::span<const std::uint8_t, 16>(header.iv, 16));
    std::uint64_t done = 0;
    while (done < cipher_size) {
        if (cancelled(cancel)) {
            return fail(ContainerError::Cancelled);
        }
        const std::size_t ask = static_cast<std::size_t>(std::min<std::uint64_t>(kChunkSize, cipher_size - done));
        if (!load_exact(source, chunk.data(), ask)) {
            return fail(ContainerError::Io);
        }
        ctr.process(chunk.data(), ask);
        sink.write(reinterpret_cast<const char*>(chunk.data()), static_cast<std::streamsize>(ask));
        if (!sink) {
            return fail(ContainerError::Io);
        }
        done += ask;
        report(progress, done, cipher_size);
    }

    secure_wipe(aes_key.data(), aes_key.size());
    secure_wipe(mac_key.data(), mac_key.size());
    if (output_path != nullptr) {
        *output_path = destination;
    }
    return ContainerError::Ok;
}

}  // namespace efts::crypto
