#pragma once
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <string_view>

namespace pfe {
class Logger {
public:
    explicit Logger(const std::filesystem::path& path);
    void chunk(std::string_view operation, std::uint64_t id, double milliseconds);
    void error(std::string_view message);
private:
    void line(std::string_view level, std::string_view message);
    std::ofstream out_; std::mutex mutex_;
};
}
