#include "ui/MainWindow.hpp"

#include "crypto/container.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QStandardPaths>
#include <QThread>
#include <QVBoxLayout>

#include <filesystem>

namespace efts::ui {
namespace {

QString pathToText(const std::filesystem::path& path) {
#if defined(_WIN32)
    return QString::fromStdWString(path.wstring());
#else
    return QString::fromStdString(path.string());
#endif
}

std::filesystem::path toPath(const QString& text) {
#if defined(_WIN32)
    return std::filesystem::path(text.toStdWString());
#else
    return std::filesystem::path(text.toStdString());
#endif
}

}  // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    const QString roaming = QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    data_directory_ = QDir(roaming).filePath("EFTS");
    QDir().mkpath(data_directory_);
    log_path_ = QDir(data_directory_).filePath("efts.log");
    local_directory_ = pathToText(std::filesystem::current_path());
    buildUi();
    wireWorker();
    refreshLocal();
    appendLog("EFTS gotowy. Hasło kontenera jest niezależne od hasła SSH.");
}

MainWindow::~MainWindow() {
    if (thread_ != nullptr) {
        thread_->quit();
        thread_->wait();
    }
}

void MainWindow::buildUi() {
    setWindowTitle("EFTS — szyfrowany transfer plików");
    resize(1100, 720);
    setStyleSheet(
        "QMainWindow, QWidget { background: #f3efe6; color: #1d1a16; }"
        "QLineEdit, QSpinBox, QListWidget, QPlainTextEdit { background: #fffdf8; border: 1px solid #d9d2c5; padding: 4px; }"
        "QPushButton { background: #1f4b3a; color: white; padding: 7px 12px; border: none; }"
        "QPushButton:disabled { background: #b7b1a4; color: #f7f4ee; }"
        "QLabel#path { font-weight: 600; }");

    auto* host = new QLineEdit("127.0.0.1");
    auto* port = new QSpinBox;
    port->setRange(1, 65535);
    port->setValue(22);
    auto* user = new QLineEdit;
    auto* password = new QLineEdit;
    password->setEchoMode(QLineEdit::Password);
    host_ = host;
    port_ = port;
    user_ = user;
    ssh_password_ = password;

    connect_button_ = new QPushButton("Połącz");
    disconnect_button_ = new QPushButton("Rozłącz");
    auto* connection = new QHBoxLayout;
    auto* form = new QFormLayout;
    form->addRow("Host", host);
    form->addRow("Port", port);
    form->addRow("Użytkownik", user);
    form->addRow("Hasło SSH", password);
    connection->addLayout(form, 1);
    auto* connection_buttons = new QVBoxLayout;
    connection_buttons->addWidget(connect_button_);
    connection_buttons->addWidget(disconnect_button_);
    connection_buttons->addStretch();
    connection->addLayout(connection_buttons);

    local_path_ = new QLabel;
    local_path_->setObjectName("path");
    remote_path_ = new QLabel("brak sesji");
    remote_path_->setObjectName("path");
    local_list_ = new QListWidget;
    remote_list_ = new QListWidget;
    auto* local_up = new QPushButton("Katalog w górę");
    auto* remote_up = new QPushButton("Katalog w górę");
    mkdir_button_ = new QPushButton("Nowy katalog zdalny");

    auto make_pane = [](const QString& title, QLabel* path, QListWidget* list, QPushButton* up, QPushButton* extra) {
        auto* pane = new QWidget;
        auto* layout = new QVBoxLayout(pane);
        auto* heading = new QLabel(title);
        heading->setStyleSheet("font-size: 16px; font-weight: 700;");
        layout->addWidget(heading);
        layout->addWidget(path);
        layout->addWidget(up);
        if (extra != nullptr) {
            layout->addWidget(extra);
        }
        layout->addWidget(list, 1);
        return pane;
    };
    auto* splitter = new QSplitter;
    splitter->addWidget(make_pane("Lokalnie", local_path_, local_list_, local_up, nullptr));
    splitter->addWidget(make_pane("Zdalnie", remote_path_, remote_list_, remote_up, mkdir_button_));

    upload_button_ = new QPushButton("Wyślij");
    download_button_ = new QPushButton("Pobierz");
    container_button_ = new QPushButton("Wyślij jako kontener");
    encrypt_button_ = new QPushButton("Zaszyfruj");
    decrypt_button_ = new QPushButton("Odszyfruj");
    cancel_button_ = new QPushButton("Anuluj");
    auto* actions = new QHBoxLayout;
    for (auto* button : {upload_button_, download_button_, container_button_, encrypt_button_, decrypt_button_, cancel_button_}) {
        actions->addWidget(button);
    }
    actions->addStretch();

    progress_ = new QProgressBar;
    progress_->setRange(0, 1000);
    progress_->setValue(0);
    progress_->setFormat("%p%");
    log_ = new QPlainTextEdit;
    log_->setReadOnly(true);
    log_->setMaximumBlockCount(500);

    auto* root = new QWidget;
    auto* layout = new QVBoxLayout(root);
    layout->addLayout(connection);
    layout->addWidget(splitter, 1);
    layout->addLayout(actions);
    layout->addWidget(progress_);
    layout->addWidget(log_, 1);
    setCentralWidget(root);

    connect(connect_button_, &QPushButton::clicked, this, [this] {
        setBusy(true);
        worker_->clearCancel();
        QMetaObject::invokeMethod(worker_, "connectToHost", Qt::QueuedConnection,
                                  Q_ARG(QString, host_->text()),
                                  Q_ARG(int, port_->value()),
                                  Q_ARG(QString, user_->text()),
                                  Q_ARG(QString, ssh_password_->text()));
        ssh_password_->clear();
    });
    connect(disconnect_button_, &QPushButton::clicked, this, [this] {
        QMetaObject::invokeMethod(worker_, "disconnectHost", Qt::QueuedConnection);
    });
    connect(local_up, &QPushButton::clicked, this, [this] {
        const auto parent = std::filesystem::path(toPath(local_directory_)).parent_path();
        if (!parent.empty()) {
            local_directory_ = pathToText(parent);
            refreshLocal();
        }
    });
    connect(local_list_, &QListWidget::itemActivated, this, [this](QListWidgetItem* item) {
        if (item->data(Qt::UserRole).toBool()) {
            local_directory_ = item->data(Qt::UserRole + 1).toString();
            refreshLocal();
        }
    });
    connect(remote_up, &QPushButton::clicked, this, [this] {
        if (!connected_ || busy_) {
            return;
        }
        setBusy(true);
        QMetaObject::invokeMethod(worker_, "upRemote", Qt::QueuedConnection);
    });
    connect(remote_list_, &QListWidget::itemActivated, this, [this](QListWidgetItem* item) {
        if (!connected_ || busy_ || !item->data(Qt::UserRole).toBool()) {
            return;
        }
        setBusy(true);
        QMetaObject::invokeMethod(worker_, "enterRemote", Qt::QueuedConnection, Q_ARG(QString, item->text()));
    });
    connect(mkdir_button_, &QPushButton::clicked, this, [this] {
        if (!connected_ || busy_) {
            return;
        }
        bool ok = false;
        const QString name = QInputDialog::getText(this, "Nowy katalog", "Nazwa katalogu", QLineEdit::Normal, {}, &ok);
        if (!ok || !crypto::valid_stored_name(name.toStdString())) {
            if (ok) {
                QMessageBox::warning(this, "EFTS", "Nazwa katalogu jest niedozwolona.");
            }
            return;
        }
        setBusy(true);
        worker_->clearCancel();
        QMetaObject::invokeMethod(worker_, "makeRemoteDirectory", Qt::QueuedConnection, Q_ARG(QString, name));
    });
    connect(upload_button_, &QPushButton::clicked, this, [this] {
        const QString file = selectedLocalFile();
        if (file.isEmpty() || !connected_) {
            return;
        }
        startRemoteJob();
        QMetaObject::invokeMethod(worker_, "uploadFile", Qt::QueuedConnection, Q_ARG(QString, file));
    });
    connect(download_button_, &QPushButton::clicked, this, [this] {
        bool directory = false;
        const QString name = selectedRemoteName(&directory);
        if (name.isEmpty() || directory || !connected_) {
            return;
        }
        startRemoteJob();
        QMetaObject::invokeMethod(worker_, "downloadFile", Qt::QueuedConnection, Q_ARG(QString, name), Q_ARG(QString, local_directory_));
    });
    connect(container_button_, &QPushButton::clicked, this, [this] {
        const QString file = selectedLocalFile();
        if (file.isEmpty() || !connected_) {
            return;
        }
        const QString secret = askSecret("Hasło kontenera");
        if (secret.isEmpty()) {
            return;
        }
        startRemoteJob();
        QMetaObject::invokeMethod(worker_, "uploadContainer", Qt::QueuedConnection, Q_ARG(QString, file), Q_ARG(QString, secret));
    });
    connect(encrypt_button_, &QPushButton::clicked, this, [this] {
        const QString file = selectedLocalFile();
        if (file.isEmpty()) {
            return;
        }
        const QString secret = askSecret("Hasło kontenera");
        if (secret.isEmpty()) {
            return;
        }
        startRemoteJob();
        QMetaObject::invokeMethod(worker_, "encryptLocal", Qt::QueuedConnection, Q_ARG(QString, file), Q_ARG(QString, secret));
    });
    connect(decrypt_button_, &QPushButton::clicked, this, [this] {
        const QString file = selectedLocalFile();
        if (file.isEmpty()) {
            return;
        }
        const QString secret = askSecret("Hasło kontenera");
        if (secret.isEmpty()) {
            return;
        }
        startRemoteJob();
        QMetaObject::invokeMethod(worker_, "decryptLocal", Qt::QueuedConnection, Q_ARG(QString, file), Q_ARG(QString, secret));
    });
    connect(cancel_button_, &QPushButton::clicked, this, [this] {
        worker_->cancelFlag().store(true);
        appendLog("Anulowanie zostało zgłoszone.");
    });
    setBusy(false);
}

void MainWindow::wireWorker() {
    thread_ = new QThread(this);
    worker_ = new Worker(toPath(data_directory_) / "known_hosts");
    worker_->moveToThread(thread_);
    connect(thread_, &QThread::finished, worker_, &QObject::deleteLater);
    connect(worker_, &Worker::logMessage, this, &MainWindow::appendLog);
    connect(worker_, &Worker::trustRequired, this, &MainWindow::onTrust, Qt::BlockingQueuedConnection);
    connect(worker_, &Worker::connected, this, [this](const QString& path) {
        connected_ = true;
        remote_path_->setText(path);
        setBusy(false);
    });
    connect(worker_, &Worker::disconnected, this, [this] {
        connected_ = false;
        remote_list_->clear();
        remote_path_->setText("brak sesji");
        setBusy(false);
    });
    connect(worker_, &Worker::failed, this, [this](const QString& message) {
        connected_ = false;
        QMessageBox::warning(this, "EFTS", message);
        setBusy(false);
    });
    connect(worker_, &Worker::remoteListed, this, &MainWindow::showRemote);
    connect(worker_, &Worker::progress, this, [this](quint64 done, quint64 total) {
        if (total == 0) {
            progress_->setValue(0);
            return;
        }
        progress_->setValue(static_cast<int>((done * 1000) / total));
    });
    connect(worker_, &Worker::jobFinished, this, [this](const QString& message) {
        if (!message.isEmpty()) {
            QMessageBox::warning(this, "EFTS", message);
        }
        refreshLocal();
        setBusy(false);
    });
    thread_->start();
}

void MainWindow::onTrust(const QString& fingerprint, bool mismatch, bool* accepted) {
    const QString text = mismatch
                             ? "Fingerprint hosta się zmienił.\n\n" + fingerprint +
                                   "\n\nPołączenie dojdzie do skutku tylko po świadomym zaufaniu nowemu kluczowi."
                             : "Ten host nie jest jeszcze zapisany.\n\nFingerprint SHA-256:\n" + fingerprint +
                                   "\n\nZaufać temu hostowi?";
    const auto answer = QMessageBox::question(this, "Klucz hosta", text, QMessageBox::Yes | QMessageBox::No);
    *accepted = answer == QMessageBox::Yes;
}

void MainWindow::refreshLocal() {
    local_list_->clear();
    local_path_->setText(local_directory_);
    std::error_code error;
    const auto directory = toPath(local_directory_);
    for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
        const bool is_directory = entry.is_directory();
        const QString name = pathToText(entry.path().filename());
        auto* item = new QListWidgetItem(is_directory ? name + "/" : name);
        item->setData(Qt::UserRole, is_directory);
        item->setData(Qt::UserRole + 1, pathToText(entry.path()));
        local_list_->addItem(item);
    }
    local_list_->sortItems();
}

void MainWindow::setBusy(bool busy) {
    busy_ = busy;
    connect_button_->setEnabled(!busy && !connected_);
    disconnect_button_->setEnabled(!busy && connected_);
    upload_button_->setEnabled(!busy && connected_);
    download_button_->setEnabled(!busy && connected_);
    container_button_->setEnabled(!busy && connected_);
    mkdir_button_->setEnabled(!busy && connected_);
    encrypt_button_->setEnabled(!busy);
    decrypt_button_->setEnabled(!busy);
    cancel_button_->setEnabled(busy);
    host_->setEnabled(!busy && !connected_);
    port_->setEnabled(!busy && !connected_);
    user_->setEnabled(!busy && !connected_);
    ssh_password_->setEnabled(!busy && !connected_);
    if (!busy) {
        progress_->setValue(0);
    }
}

void MainWindow::appendLog(const QString& message) {
    const QString line = QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss ") + message;
    log_->appendPlainText(line);
    QFile file(log_path_);
    if (file.open(QIODevice::WriteOnly | QIODevice::Append | QIODevice::Text)) {
        file.write(line.toUtf8());
        file.write("\n");
    }
}

void MainWindow::showRemote(const QString& path, const QStringList& directories, const QStringList& files) {
    remote_list_->clear();
    remote_path_->setText(path);
    connected_ = true;
    for (const QString& name : directories) {
        auto* item = new QListWidgetItem(name + "/");
        item->setData(Qt::UserRole, true);
        remote_list_->addItem(item);
    }
    for (const QString& name : files) {
        auto* item = new QListWidgetItem(name);
        item->setData(Qt::UserRole, false);
        remote_list_->addItem(item);
    }
    setBusy(false);
}

QString MainWindow::selectedLocalFile() const {
    auto* item = local_list_->currentItem();
    if (item == nullptr || item->data(Qt::UserRole).toBool()) {
        QMessageBox::information(const_cast<MainWindow*>(this), "EFTS", "Wybierz plik w panelu lokalnym.");
        return {};
    }
    return item->data(Qt::UserRole + 1).toString();
}

QString MainWindow::selectedRemoteName(bool* directory) const {
    auto* item = remote_list_->currentItem();
    if (item == nullptr) {
        QMessageBox::information(const_cast<MainWindow*>(this), "EFTS", "Wybierz plik w panelu zdalnym.");
        if (directory != nullptr) {
            *directory = false;
        }
        return {};
    }
    const bool is_directory = item->data(Qt::UserRole).toBool();
    if (directory != nullptr) {
        *directory = is_directory;
    }
    QString name = item->text();
    if (name.endsWith('/')) {
        name.chop(1);
    }
    return name;
}

QString MainWindow::askSecret(const QString& title) {
    bool ok = false;
    const QString secret = QInputDialog::getText(this, title, "Hasło chroniące treść pliku", QLineEdit::Password, {}, &ok);
    if (!ok) {
        return {};
    }
    return secret;
}

void MainWindow::startRemoteJob() {
    progress_->setValue(0);
    worker_->clearCancel();
    setBusy(true);
}

}  // namespace efts::ui
