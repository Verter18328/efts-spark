#pragma once

#include "ui/worker.hpp"

#include <QMainWindow>
#include <QString>

class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QThread;

namespace efts::ui {

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

private slots:
    void onTrust(const QString& fingerprint, bool mismatch, bool* accepted);

private:
    void buildUi();
    void wireWorker();
    void refreshLocal();
    void setBusy(bool busy);
    void appendLog(const QString& message);
    void showRemote(const QString& path, const QStringList& directories, const QStringList& files);
    QString selectedLocalFile() const;
    QString selectedRemoteName(bool* directory) const;
    QString askSecret(const QString& title);
    void startRemoteJob();

    QLineEdit* host_ = nullptr;
    QSpinBox* port_ = nullptr;
    QLineEdit* user_ = nullptr;
    QLineEdit* ssh_password_ = nullptr;
    QLabel* local_path_ = nullptr;
    QLabel* remote_path_ = nullptr;
    QListWidget* local_list_ = nullptr;
    QListWidget* remote_list_ = nullptr;
    QPlainTextEdit* log_ = nullptr;
    QProgressBar* progress_ = nullptr;
    QPushButton* connect_button_ = nullptr;
    QPushButton* disconnect_button_ = nullptr;
    QPushButton* upload_button_ = nullptr;
    QPushButton* download_button_ = nullptr;
    QPushButton* container_button_ = nullptr;
    QPushButton* encrypt_button_ = nullptr;
    QPushButton* decrypt_button_ = nullptr;
    QPushButton* mkdir_button_ = nullptr;
    QPushButton* cancel_button_ = nullptr;
    QString local_directory_;
    QString data_directory_;
    QString log_path_;
    QThread* thread_ = nullptr;
    Worker* worker_ = nullptr;
    bool connected_ = false;
    bool busy_ = false;
};

}  // namespace efts::ui
