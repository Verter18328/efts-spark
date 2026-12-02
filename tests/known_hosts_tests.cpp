#include "sftp/known_hosts.hpp"

#include <filesystem>
#include <iostream>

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

}  // namespace

int main() {
    const auto file = std::filesystem::temp_directory_path() / "efts-known-hosts-test" / "known_hosts";
    std::filesystem::remove_all(file.parent_path());
    expect(efts::sftp::check_host(file, "host", 22, "SHA256:abc") == efts::sftp::HostTrust::Unknown, "unknown host");
    expect(efts::sftp::remember_host(file, "host", 22, "SHA256:abc"), "remember host");
    expect(efts::sftp::check_host(file, "host", 22, "SHA256:abc") == efts::sftp::HostTrust::Trusted, "trusted host");
    expect(efts::sftp::check_host(file, "host", 22, "SHA256:xyz") == efts::sftp::HostTrust::Mismatch, "mismatched host");
    expect(efts::sftp::remember_host(file, "host", 22, "SHA256:xyz"), "replace host");
    expect(efts::sftp::check_host(file, "host", 22, "SHA256:xyz") == efts::sftp::HostTrust::Trusted, "replaced host");
    expect(efts::sftp::check_host(file, "host", 2222, "SHA256:xyz") == efts::sftp::HostTrust::Unknown, "different port");
    const std::uint8_t hello[] = {'h', 'e', 'l', 'l', 'o'};
    expect(efts::sftp::base64_unpadded(hello, 5) == "aGVsbG8", "base64 hello");
    std::filesystem::remove_all(file.parent_path());
    if (g_failed != 0) {
        std::cerr << g_failed << " testów known_hosts nie przeszło\n";
        return 1;
    }
    std::cout << "testy known_hosts przeszły\n";
    return 0;
}
