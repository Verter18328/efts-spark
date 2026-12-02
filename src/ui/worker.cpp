#include "ui/worker.hpp"

#include "crypto/container.hpp"
#include "crypto/secure.hpp"

#include <QStringList>

#include <algorithm>
#include <utility>

namespace efts::ui {
namespace {

QString fromStd(const std::string& text) {
    return QString::fromStdString(text);
}

std::string wiped(QString value) {
    QByteArray utf8 = value.toUtf8();
    value.fill(QChar('\0'));
    std::string copy(utf8.constData(), static_cast<std::size_t>(utf8.size()));
    crypto::secure_wipe(utf8.data(), static_cast<std::size_t>(utf8.size()));
    return copy;
}

std::string filename_utf8(const std::filesystem::path& path) {
    const auto name = path.filename().u8string();
    return std::string(name.begin(), name.end());
}

}  // namespace

Worker::Worker(std::filesystem::path known_hosts, QObject* parent)
    : QObject(parent), known_hosts_(std::move(known_hosts)) {}

void Worker::clearCancel() {
    cancel_.store(false);
}

std::atomic<bool>& Worker::cancelFlag() {
    return cancel_;
}

std::filesystem::path Worker::toPath(const QString& text) const {
#if defined(_WIN32)
    return std::filesystem::path(text.toStdWString());
#else
    return std::filesystem::path(text.toStdString());
#endif
}

void Worker::publishList() {
    std::vector<sftp::RemoteEntry> entries;
    const sftp::Result listed = session_.list(remote_path_, entries);
    if (!listed.ok) {
        emit logMessage(fromStd(listed.message));
        emit jobFinished(fromStd(listed.message));
        return;
    }
    QStringList directories;
    QStringList files;
    for (const auto& entry : entries) {
        if (entry.directory) {
            directories.push_back(fromStd(entry.name));
        } else {
            files.push_back(fromStd(entry.name));
        }
    }
    emit remoteListed(fromStd(remote_path_), directories, files);
}

void Worker::finish(const sftp::Result& result, const QString& success) {
    if (!result.ok) {
        emit logMessage(fromStd(result.message));
        emit jobFinished(fromStd(result.message));
        return;
    }
    emit logMessage(success);
    emit progress(1, 1);
    emit jobFinished(QString());
}

void Worker::connectToHost(const QString& host, int port, const QString& user, const QString& password) {
    const std::string host_text = host.trimmed().toStdString();
    const std::string user_text = user.trimmed().toStdString();
    std::string secret = wiped(password);
    const sftp::Result opened = session_.connect(host_text, port, user_text);
    if (!opened.ok) {
        std::fill(secret.begin(), secret.end(), '\0');
        emit logMessage(fromStd(opened.message));
        emit failed(fromStd(opened.message));
        return;
    }

    const sftp::HostInspection inspection = session_.inspect_host(known_hosts_);
    if (inspection.trust != sftp::HostTrust::Trusted) {
        bool accepted = false;
        emit trustRequired(fromStd(inspection.fingerprint), inspection.trust == sftp::HostTrust::Mismatch, &accepted);
        if (!accepted) {
            session_.disconnect();
            std::fill(secret.begin(), secret.end(), '\0');
            emit logMessage("Odrzucono fingerprint " + fromStd(inspection.fingerprint));
            emit failed("Odrzucono klucz hosta.");
            return;
        }
        const sftp::Result stored = session_.remember(known_hosts_);
        if (!stored.ok) {
            session_.disconnect();
            std::fill(secret.begin(), secret.end(), '\0');
            emit failed(fromStd(stored.message));
            return;
        }
        emit logMessage("Zaufano fingerprintowi " + fromStd(inspection.fingerprint));
    }

    const sftp::Result authenticated = session_.authenticate(secret);
    std::fill(secret.begin(), secret.end(), '\0');
    if (!authenticated.ok) {
        emit logMessage(fromStd(authenticated.message));
        emit failed(fromStd(authenticated.message));
        return;
    }
    if (session_.home(remote_path_).ok == false) {
        remote_path_ = ".";
    }
    emit logMessage("Połączono z " + host.trimmed() + ":" + QString::number(port));
    emit connected(fromStd(remote_path_));
    publishList();
}

void Worker::disconnectHost() {
    session_.disconnect();
    remote_path_.clear();
    emit logMessage("Rozłączono.");
    emit disconnected();
}

void Worker::enterRemote(const QString& name) {
    remote_path_ = sftp::join_remote_path(remote_path_, name.toStdString());
    publishList();
}

void Worker::upRemote() {
    if (remote_path_.empty() || remote_path_ == "/") {
        publishList();
        return;
    }
    const auto slash = remote_path_.find_last_of('/');
    if (slash == std::string::npos) {
        remote_path_ = "/";
    } else if (slash == 0) {
        remote_path_ = "/";
    } else {
        remote_path_.resize(slash);
    }
    publishList();
}

void Worker::makeRemoteDirectory(const QString& name) {
    const std::string directory = sftp::join_remote_path(remote_path_, name.toStdString());
    const sftp::Result created = session_.make_directory(directory);
    finish(created, "Utworzono katalog zdalny " + name);
    if (created.ok) {
        publishList();
    }
}

void Worker::uploadFile(const QString& localPath) {
    const auto local = toPath(localPath);
    const std::string remote = sftp::join_remote_path(remote_path_, filename_utf8(local));
    auto progress_callback = [this](std::uint64_t done, std::uint64_t total) {
        emit progress(done, total);
    };
    const sftp::Result sent = session_.upload(local, remote, &cancel_, progress_callback);
    finish(sent, "Wysłano " + localPath);
}

void Worker::downloadFile(const QString& remoteName, const QString& localDirectory) {
    const QByteArray remote_utf8 = remoteName.toUtf8();
    const std::u8string remote_u8(reinterpret_cast<const char8_t*>(remote_utf8.constData()),
                                  static_cast<std::size_t>(remote_utf8.size()));
    const auto local = toPath(localDirectory) / std::filesystem::path(remote_u8);
    const std::string remote = sftp::join_remote_path(remote_path_, remoteName.toStdString());
    auto progress_callback = [this](std::uint64_t done, std::uint64_t total) {
        emit progress(done, total);
    };
    const sftp::Result got = session_.download(remote, local, &cancel_, progress_callback);
    finish(got, "Pobrano " + remoteName);
}

void Worker::uploadContainer(const QString& localPath, const QString& containerPassword) {
    std::string secret = wiped(containerPassword);
    const auto local = toPath(localPath);
    const auto temp = std::filesystem::temp_directory_path() / (filename_utf8(local) + ".efts-upload");
    std::error_code remove_error;
    std::filesystem::remove(temp, remove_error);
    const crypto::ProgressCallback progress_callback = [this](std::uint64_t done, std::uint64_t total) {
        emit progress(done, total);
    };
    const crypto::ContainerError encrypted = crypto::encrypt_file(local, temp, secret, crypto::kDefaultKdfIterations, nullptr,
                                                                  &cancel_, &progress_callback);
    if (encrypted != crypto::ContainerError::Ok) {
        std::fill(secret.begin(), secret.end(), '\0');
        std::filesystem::remove(temp, remove_error);
        const QString message = crypto::container_error_message(encrypted);
        emit logMessage(message);
        emit jobFinished(message);
        return;
    }
    const std::string remote_name = filename_utf8(local) + ".efts";
    const std::string remote = sftp::join_remote_path(remote_path_, remote_name);
    const sftp::Result sent = session_.upload(temp, remote, &cancel_, progress_callback);
    std::filesystem::remove(temp, remove_error);
    std::fill(secret.begin(), secret.end(), '\0');
    finish(sent, "Wysłano kontener " + QString::fromStdString(remote_name));
}

void Worker::encryptLocal(const QString& localPath, const QString& containerPassword) {
    std::string secret = wiped(containerPassword);
    const auto local = toPath(localPath);
    const std::string output_name = filename_utf8(local) + ".efts";
    const std::u8string output_u8(reinterpret_cast<const char8_t*>(output_name.data()), output_name.size());
    const auto output = local.parent_path() / std::filesystem::path(output_u8);
    const crypto::ProgressCallback progress_callback = [this](std::uint64_t done, std::uint64_t total) {
        emit progress(done, total);
    };
    const crypto::ContainerError encrypted = crypto::encrypt_file(local, output, secret, crypto::kDefaultKdfIterations, nullptr,
                                                                  &cancel_, &progress_callback);
    std::fill(secret.begin(), secret.end(), '\0');
    if (encrypted != crypto::ContainerError::Ok) {
        const QString message = crypto::container_error_message(encrypted);
        emit logMessage(message);
        emit jobFinished(message);
        return;
    }
    emit logMessage("Zaszyfrowano do " + QString::fromUtf8(output_name.c_str()));
    emit jobFinished(QString());
}

void Worker::decryptLocal(const QString& containerPath, const QString& containerPassword) {
    std::string secret = wiped(containerPassword);
    std::filesystem::path output;
    const crypto::ProgressCallback progress_callback = [this](std::uint64_t done, std::uint64_t total) {
        emit progress(done, total);
    };
    const crypto::ContainerError decrypted = crypto::decrypt_file(toPath(containerPath), secret, &output, &cancel_, &progress_callback);
    std::fill(secret.begin(), secret.end(), '\0');
    if (decrypted != crypto::ContainerError::Ok) {
        const QString message = crypto::container_error_message(decrypted);
        emit logMessage(message);
        emit jobFinished(message);
        return;
    }
    emit logMessage("Odszyfrowano do " + QString::fromStdString(output.filename().string()));
    emit jobFinished(QString());
}

}  // namespace efts::ui
