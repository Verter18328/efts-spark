#include "ui/MainWindow.hpp"

#include <QApplication>

int main(int argc, char* argv[]) {
    QApplication application(argc, argv);
    QApplication::setApplicationName("EFTS");
    efts::ui::MainWindow window;
    window.show();
    return application.exec();
}
