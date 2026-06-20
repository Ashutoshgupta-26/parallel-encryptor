#pragma once
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <string>

namespace pfe {
class Progress {
public:
    Progress(std::uint64_t total_chunks, std::uint64_t total_bytes, bool enabled);
    void add(std::uint64_t bytes);
    void finish();
    std::uint64_t bytes() const noexcept { return bytes_.load(); }
private:
    void render(bool final);
    std::uint64_t total_chunks_, total_bytes_; bool enabled_;
    std::atomic<std::uint64_t> chunks_{0}, bytes_{0}; std::chrono::steady_clock::time_point start_, last_;
    std::mutex mutex_;
};
}
