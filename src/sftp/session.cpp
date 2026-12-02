#include "sftp/session.hpp"

#include <libssh/libssh.h>
#include <libssh/sftp.h>

#include <fcntl.h>
#include <sys/stat.h>

#include <algorithm>
#include <array>
#include <fstream>
#include <vector>

namespace efts::sftp {
namespace {

constexpr std::size_t kChunkSize = 64 * 1024;

std::string join_remote(const std::string& directory, const std::string& name) {
    if (directory.empty() || directory == "/") {
        return "/" + name;
    }
    if (directory.back() == '/') {
        return directory + name;
    }
    return directory + "/" + name;
}

bool cancelled(const std::atomic<bool>* cancel) {
    return cancel != nullptr && cancel->load();
}

}  // namespace

SftpSession::SftpSession() = default;

SftpSession::~SftpSession() {
    disconnect();
}

Result SftpSession::fail(const std::string& message) const {
    const char* detail = session_ != nullptr ? ssh_get_error(session_) : nullptr;
    if (detail != nullptr && detail[0] != '\0') {
        return Result{false, message + " " + detail};
    }
    return Result{false, message};
}

Result SftpSession::connect(const std::string& host, int port, const std::string& user) {
    disconnect();
    if (host.empty() || user.empty() || port < 1 || port > 65535) {
        return Result{false, "Host, port albo użytkownik jest niepoprawny."};
    }

    session_ = ssh_new();
    if (session_ == nullptr) {
        return Result{false, "Nie udało się utworzyć sesji SSH."};
    }

    const int no = 0;
    const long timeout_seconds = 15;
    ssh_options_set(session_, SSH_OPTIONS_HOST, host.c_str());
    ssh_options_set(session_, SSH_OPTIONS_PORT, &port);
    ssh_options_set(session_, SSH_OPTIONS_USER, user.c_str());
    ssh_options_set(session_, SSH_OPTIONS_TIMEOUT, &timeout_seconds);
    ssh_options_set(session_, SSH_OPTIONS_STRICTHOSTKEYCHECK, &no);
    ssh_options_set(session_, SSH_OPTIONS_PROCESS_CONFIG, &no);

    if (ssh_connect(session_) != SSH_OK) {
        auto result = fail("Nie udało się połączyć.");
        disconnect();
        return result;
    }

    ssh_key key = nullptr;
    if (ssh_get_server_publickey(session_, &key) != SSH_OK) {
        auto result = fail("Nie udało się odczytać klucza hosta.");
        disconnect();
        return result;
    }
    unsigned char* hash = nullptr;
    std::size_t hash_length = 0;
    const int hash_rc = ssh_get_publickey_hash(key, SSH_PUBLICKEY_HASH_SHA256, &hash, &hash_length);
    ssh_key_free(key);
    if (hash_rc != SSH_OK || hash == nullptr) {
        disconnect();
        return Result{false, "Nie udało się policzyć fingerprintu SHA-256."};
    }
    fingerprint_ = "SHA256:" + base64_unpadded(hash, hash_length);
    ssh_clean_pubkey_hash(&hash);
    host_ = host;
    port_ = port;
    return Result{true, {}};
}

HostInspection SftpSession::inspect_host(const std::filesystem::path& known_hosts) {
    HostInspection inspection;
    inspection.fingerprint = fingerprint_;
    inspection.trust = check_host(known_hosts, host_, port_, fingerprint_);
    return inspection;
}

Result SftpSession::remember(const std::filesystem::path& known_hosts) {
    if (fingerprint_.empty()) {
        return Result{false, "Brak fingerprintu hosta."};
    }
    if (!remember_host(known_hosts, host_, port_, fingerprint_)) {
        return Result{false, "Nie udało się zapisać zaufanego hosta."};
    }
    return Result{true, {}};
}

Result SftpSession::authenticate(const std::string& password) {
    if (session_ == nullptr) {
        return Result{false, "Brak sesji SSH."};
    }
    const int auth = ssh_userauth_password(session_, nullptr, password.c_str());
    if (auth != SSH_AUTH_SUCCESS) {
        return fail("Logowanie hasłem nie powiodło się.");
    }

    sftp_ = sftp_new(session_);
    if (sftp_ == nullptr || sftp_init(sftp_) != SSH_OK) {
        auto result = fail("Nie udało się otworzyć sesji SFTP.");
        disconnect();
        return result;
    }
    return Result{true, {}};
}

Result SftpSession::home(std::string& path) {
    if (sftp_ == nullptr) {
        return Result{false, "Brak sesji SFTP."};
    }
    char* resolved = sftp_canonicalize_path(sftp_, ".");
    if (resolved == nullptr) {
        return fail("Nie udało się ustalić katalogu domowego.");
    }
    path = resolved;
    ssh_string_free_char(resolved);
    return Result{true, {}};
}

Result SftpSession::list(const std::string& path, std::vector<RemoteEntry>& entries) {
    entries.clear();
    if (sftp_ == nullptr) {
        return Result{false, "Brak sesji SFTP."};
    }
    sftp_dir directory = sftp_opendir(sftp_, path.c_str());
    if (directory == nullptr) {
        return fail("Nie udało się otworzyć katalogu zdalnego.");
    }
    while (sftp_attributes attributes = sftp_readdir(sftp_, directory)) {
        RemoteEntry entry;
        entry.name = attributes->name != nullptr ? attributes->name : "";
        entry.directory = attributes->type == SSH_FILEXFER_TYPE_DIRECTORY;
        if (entry.name != "." && entry.name != "..") {
            entries.push_back(std::move(entry));
        }
        sftp_attributes_free(attributes);
    }
    sftp_closedir(directory);
    std::sort(entries.begin(), entries.end(), [](const RemoteEntry& left, const RemoteEntry& right) {
        if (left.directory != right.directory) {
            return left.directory && !right.directory;
        }
        return left.name < right.name;
    });
    return Result{true, {}};
}

Result SftpSession::make_directory(const std::string& path) {
    if (sftp_ == nullptr) {
        return Result{false, "Brak sesji SFTP."};
    }
    if (sftp_mkdir(sftp_, path.c_str(), 0755) != SSH_OK) {
        return fail("Nie udało się utworzyć katalogu zdalnego.");
    }
    return Result{true, {}};
}

Result SftpSession::upload(const std::filesystem::path& local,
                           const std::string& remote,
                           const std::atomic<bool>* cancel,
                           const std::function<void(std::uint64_t, std::uint64_t)>& progress) {
    if (sftp_ == nullptr) {
        return Result{false, "Brak sesji SFTP."};
    }
    std::error_code error;
    const auto file_size = std::filesystem::file_size(local, error);
    if (error) {
        return Result{false, "Nie udało się odczytać pliku lokalnego."};
    }
    std::ifstream source(local, std::ios::binary);
    if (!source) {
        return Result{false, "Nie udało się odczytać pliku lokalnego."};
    }
    sftp_file destination = sftp_open(sftp_, remote.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (destination == nullptr) {
        return fail("Plik zdalny już istnieje albo nie można go utworzyć.");
    }

    std::vector<char> chunk(kChunkSize);
    std::uint64_t done = 0;
    while (done < file_size) {
        if (cancelled(cancel)) {
            sftp_close(destination);
            return Result{false, "Operacja została anulowana."};
        }
        const auto ask = static_cast<std::streamsize>(std::min<std::uint64_t>(kChunkSize, file_size - done));
        source.read(chunk.data(), ask);
        if (source.gcount() != ask) {
            sftp_close(destination);
            return Result{false, "Nie udało się odczytać pliku lokalnego."};
        }
        std::streamsize written = 0;
        while (written < ask) {
            const ssize_t step = sftp_write(destination, chunk.data() + written, static_cast<size_t>(ask - written));
            if (step < 0) {
                sftp_close(destination);
                return fail("Wysyłanie przerwane.");
            }
            written += step;
        }
        done += static_cast<std::uint64_t>(ask);
        if (progress) {
            progress(done, file_size);
        }
    }
    if (sftp_close(destination) != SSH_OK) {
        return fail("Nie udało się zamknąć pliku zdalnego.");
    }
    return Result{true, {}};
}

Result SftpSession::download(const std::string& remote,
                             const std::filesystem::path& local,
                             const std::atomic<bool>* cancel,
                             const std::function<void(std::uint64_t, std::uint64_t)>& progress) {
    if (sftp_ == nullptr) {
        return Result{false, "Brak sesji SFTP."};
    }
    std::error_code error;
    if (std::filesystem::exists(local, error)) {
        return Result{false, "Plik lokalny już istnieje."};
    }
    sftp_attributes attributes = sftp_stat(sftp_, remote.c_str());
    if (attributes == nullptr) {
        return fail("Nie udało się odczytać pliku zdalnego.");
    }
    const std::uint64_t file_size = attributes->size;
    const bool directory = attributes->type == SSH_FILEXFER_TYPE_DIRECTORY;
    sftp_attributes_free(attributes);
    if (directory) {
        return Result{false, "Pobieranie dotyczy jednego pliku."};
    }

    sftp_file source = sftp_open(sftp_, remote.c_str(), O_RDONLY, 0);
    if (source == nullptr) {
        return fail("Nie udało się otworzyć pliku zdalnego.");
    }
    std::ofstream sink(local, std::ios::binary | std::ios::trunc);
    if (!sink) {
        sftp_close(source);
        return Result{false, "Nie udało się zapisać pliku lokalnego."};
    }

    std::vector<char> chunk(kChunkSize);
    std::uint64_t done = 0;
    while (done < file_size) {
        if (cancelled(cancel)) {
            sftp_close(source);
            sink.close();
            std::filesystem::remove(local, error);
            return Result{false, "Operacja została anulowana."};
        }
        const auto ask = static_cast<size_t>(std::min<std::uint64_t>(kChunkSize, file_size - done));
        const ssize_t got = sftp_read(source, chunk.data(), ask);
        if (got < 0) {
            sftp_close(source);
            sink.close();
            std::filesystem::remove(local, error);
            return fail("Pobieranie przerwane.");
        }
        if (got == 0) {
            break;
        }
        sink.write(chunk.data(), got);
        if (!sink) {
            sftp_close(source);
            sink.close();
            std::filesystem::remove(local, error);
            return Result{false, "Nie udało się zapisać pliku lokalnego."};
        }
        done += static_cast<std::uint64_t>(got);
        if (progress) {
            progress(done, file_size);
        }
    }
    sftp_close(source);
    return Result{true, {}};
}

void SftpSession::disconnect() {
    if (sftp_ != nullptr) {
        sftp_free(sftp_);
        sftp_ = nullptr;
    }
    if (session_ != nullptr) {
        ssh_disconnect(session_);
        ssh_free(session_);
        session_ = nullptr;
    }
    fingerprint_.clear();
}

std::string join_remote_path(const std::string& directory, const std::string& name) {
    return join_remote(directory, name);
}

}  // namespace efts::sftp
