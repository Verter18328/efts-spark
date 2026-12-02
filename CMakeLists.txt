cmake_minimum_required(VERSION 3.20)
project(efts LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(efts_crypto
    src/crypto/aes256.cpp
    src/crypto/sha256.cpp
    src/crypto/hmac_sha256.cpp
    src/crypto/pbkdf2.cpp
    src/crypto/random.cpp
    src/crypto/container.cpp
)
target_include_directories(efts_crypto PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_options(efts_crypto PRIVATE -Wall -Wextra -Wpedantic)
if(WIN32)
    target_link_libraries(efts_crypto PUBLIC bcrypt)
endif()

add_library(efts_known_hosts src/sftp/known_hosts.cpp)
target_include_directories(efts_known_hosts PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_options(efts_known_hosts PRIVATE -Wall -Wextra -Wpedantic)

add_library(efts_sftp src/sftp/session.cpp)
target_compile_options(efts_sftp PRIVATE -Wall -Wextra -Wpedantic)
if(WIN32)
    find_path(LIBSSH_INCLUDE_DIR libssh/libssh.h REQUIRED)
    find_library(LIBSSH_LIBRARY NAMES ssh REQUIRED)
    target_include_directories(efts_sftp PUBLIC ${LIBSSH_INCLUDE_DIR})
    target_link_libraries(efts_sftp PUBLIC efts_known_hosts ${LIBSSH_LIBRARY} ws2_32)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBSSH REQUIRED IMPORTED_TARGET libssh)
    target_link_libraries(efts_sftp PUBLIC efts_known_hosts PkgConfig::LIBSSH)
endif()

find_package(Qt6 REQUIRED COMPONENTS Widgets)
qt_standard_project_setup()

add_executable(efts
    src/ui/main.cpp
    src/ui/MainWindow.cpp
    src/ui/worker.cpp
)
target_link_libraries(efts PRIVATE efts_crypto efts_sftp Qt6::Widgets)
target_compile_options(efts PRIVATE -Wall -Wextra -Wpedantic)
if(WIN32)
    set_target_properties(efts PROPERTIES WIN32_EXECUTABLE TRUE)
endif()

enable_testing()
add_executable(efts_crypto_tests tests/crypto_tests.cpp)
target_link_libraries(efts_crypto_tests PRIVATE efts_crypto)
target_compile_options(efts_crypto_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME crypto COMMAND efts_crypto_tests)

add_executable(efts_known_hosts_tests tests/known_hosts_tests.cpp)
target_link_libraries(efts_known_hosts_tests PRIVATE efts_known_hosts)
target_compile_options(efts_known_hosts_tests PRIVATE -Wall -Wextra -Wpedantic)
add_test(NAME known_hosts COMMAND efts_known_hosts_tests)
