#pragma once

#include "sftp/session.hpp"

#include <QObject>
#include <QString>

#include <atomic>
#include <filesystem>

namespace efts::ui {

class Worker : public QObject {
    Q_OBJECT

public:
    explicit Worker(std::filesystem::path known_hosts, QObject* parent = nullptr);

    void clearCancel();
    std::atomic<bool>& cancelFlag();

public slots:
    void connectToHost(const QString& host, int port, const QString& user, const QString& password);
    void disconnectHost();
    void enterRemote(const QString& name);
    void upRemote();
    void makeRemoteDirectory(const QString& name);
    void uploadFile(const QString& localPath);
    void downloadFile(const QString& remoteName, const QString& localDirectory);
    void uploadContainer(const QString& localPath, const QString& containerPassword);
    void encryptLocal(const QString& localPath, const QString& containerPassword);
    void decryptLocal(const QString& containerPath, const QString& containerPassword);

signals:
    void logMessage(const QString& message);
    void connected(const QString& remotePath);
    void disconnected();
    void failed(const QString& message);
    void trustRequired(const QString& fingerprint, bool mismatch, bool* accepted);
    void remoteListed(const QString& path, const QStringList& directories, const QStringList& files);
    void progress(quint64 done, quint64 total);
    void jobFinished(const QString& message);

private:
    void publishList();
    void finish(const sftp::Result& result, const QString& success);
    std::filesystem::path toPath(const QString& text) const;

    sftp::SftpSession session_;
    std::filesystem::path known_hosts_;
    std::string remote_path_;
    std::atomic<bool> cancel_{false};
};

}  // namespace efts::ui
