#pragma once
#include "CipherEngine.hpp"
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <functional>

namespace pfe {
struct Options {
    std::size_t threads=1;
    std::uint32_t chunk_size=4*1024*1024;
    std::uint32_t pbkdf2_iterations=600000;
    bool progress=true;
    bool gui_mode=false;
    std::filesystem::path log_path="logs/encryption.log";
    AlgorithmType algorithm = AlgorithmType::AES_256_GCM;
    CompressionType compression = CompressionType::NONE;
    std::function<void(std::uint64_t, std::uint64_t)> progress_callback = nullptr;
};
struct Metrics {
    double seconds=0, throughput_mib_s=0;
    std::uint64_t bytes=0;
    std::size_t threads=0;
    std::uint64_t compressed_bytes=0;
};
class ParallelEncryptor {
public:
    static Metrics encrypt_file(const std::filesystem::path& input,const std::filesystem::path& output,const std::string& password,const Options& options);
    static Metrics decrypt_file(const std::filesystem::path& input,const std::filesystem::path& output,const std::string& password,const Options& options);
};
}
