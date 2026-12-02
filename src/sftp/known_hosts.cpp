#include "sftp/known_hosts.hpp"

#include <fstream>
#include <sstream>
#include <vector>

namespace efts::sftp {
namespace {

struct Record {
    std::string host;
    int port = 0;
    std::string fingerprint;
};

std::vector<Record> load_records(const std::filesystem::path& file) {
    std::vector<Record> records;
    std::ifstream input(file);
    std::string line;
    while (std::getline(input, line)) {
        if (line.empty()) {
            continue;
        }
        std::istringstream stream(line);
        Record record;
        if (!(stream >> record.host >> record.port >> record.fingerprint)) {
            continue;
        }
        records.push_back(std::move(record));
    }
    return records;
}

}  // namespace

std::string base64_unpadded(const std::uint8_t* data, std::size_t size) {
    static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t i = 0; i < size; i += 3) {
        const unsigned int first = data[i];
        const unsigned int second = i + 1 < size ? data[i + 1] : 0;
        const unsigned int third = i + 2 < size ? data[i + 2] : 0;
        const unsigned int packed = (first << 16) | (second << 8) | third;
        out.push_back(kAlphabet[(packed >> 18) & 63]);
        out.push_back(kAlphabet[(packed >> 12) & 63]);
        if (i + 1 < size) {
            out.push_back(kAlphabet[(packed >> 6) & 63]);
        }
        if (i + 2 < size) {
            out.push_back(kAlphabet[packed & 63]);
        }
    }
    return out;
}

HostTrust check_host(const std::filesystem::path& file, const std::string& host, int port, const std::string& fingerprint) {
    for (const auto& record : load_records(file)) {
        if (record.host == host && record.port == port) {
            return record.fingerprint == fingerprint ? HostTrust::Trusted : HostTrust::Mismatch;
        }
    }
    return HostTrust::Unknown;
}

bool remember_host(const std::filesystem::path& file, const std::string& host, int port, const std::string& fingerprint) {
    auto records = load_records(file);
    bool replaced = false;
    for (auto& record : records) {
        if (record.host == host && record.port == port) {
            record.fingerprint = fingerprint;
            replaced = true;
        }
    }
    if (!replaced) {
        records.push_back(Record{host, port, fingerprint});
    }

    if (!file.parent_path().empty()) {
        std::error_code error;
        std::filesystem::create_directories(file.parent_path(), error);
        if (error) {
            return false;
        }
    }

    std::ofstream output(file, std::ios::trunc);
    if (!output) {
        return false;
    }
    for (const auto& record : records) {
        output << record.host << ' ' << record.port << ' ' << record.fingerprint << '\n';
    }
    return static_cast<bool>(output);
}

}  // namespace efts::sftp
