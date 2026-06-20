#pragma once
#include "CipherEngine.hpp"
#include <vector>
#include <span>
#include <string>
#include <filesystem>

namespace pfe {

class CompressionEngine {
public:
    static std::vector<unsigned char> compress(std::span<const unsigned char> data, CompressionType type);
    static std::vector<unsigned char> decompress(std::span<const unsigned char> compressed_data, CompressionType type, std::size_t original_size);
    
    static bool is_compressible(const std::filesystem::path& path);
    static std::string get_name(CompressionType type);
    static CompressionType parse_name(const std::string& name);
};

}
