#pragma once
#include "CipherEngine.hpp"
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <vector>
#include <span>
#include <array>

namespace pfe {

constexpr std::uint64_t HEADER_SIZE = 128;
constexpr std::uint64_t TAG_SIZE = 16;
constexpr std::size_t HEADER_AUTH_DATA_SIZE = 112;

struct FileHeader {
    std::uint32_t version = 3;
    std::uint32_t chunk_size = 0;
    std::uint32_t pbkdf2_iterations = 0;
    std::uint64_t original_size = 0;
    std::uint64_t chunk_count = 0;
    
    std::array<unsigned char, 16> salt{};
    std::array<unsigned char, 12> base_nonce{};
    std::array<unsigned char, 32> original_hash{};
    
    AlgorithmType algorithm = AlgorithmType::AES_256_GCM;
    CompressionType compression = CompressionType::NONE;
    std::uint64_t compressed_size = 0;
    
    std::array<unsigned char, 16> header_tag{};
};

class FileManager {
private:
    std::fstream file_;
    std::mutex mutex_;

public:
    FileManager(const std::filesystem::path& path, std::ios::openmode mode);
    ~FileManager() = default;

    void read_at(std::uint64_t offset, std::span<unsigned char> out);
    void write_at(std::uint64_t offset, std::span<const unsigned char> data);

    static std::uint64_t file_size(const std::filesystem::path& path);
    static void create_output(const std::filesystem::path& path, std::uint64_t size);
    static void write_header(const std::filesystem::path& path, const FileHeader& header);
    static FileHeader read_header(const std::filesystem::path& path);
    static std::array<unsigned char, HEADER_AUTH_DATA_SIZE> header_auth_data(const FileHeader& header);
};

}
