#include "CompressionEngine.hpp"
#include <zlib.h>
#include <lz4.h>
#include <stdexcept>
#include <algorithm>
#include <array>

namespace pfe {

std::vector<unsigned char> CompressionEngine::compress(std::span<const unsigned char> data, CompressionType type) {
    if (type == CompressionType::NONE || data.empty()) {
        return std::vector<unsigned char>(data.begin(), data.end());
    }

    if (type == CompressionType::ZLIB) {
        uLongf dest_len = compressBound(static_cast<uLong>(data.size()));
        std::vector<unsigned char> dest(dest_len);
        
        int res = ::compress(
            dest.data(), &dest_len,
            data.data(), static_cast<uLong>(data.size())
        );
        
        if (res != Z_OK) {
            throw std::runtime_error("zlib compression failed with code: " + std::to_string(res));
        }
        
        dest.resize(dest_len);
        return dest;
    } 
    else if (type == CompressionType::LZ4) {
        int max_dst_size = LZ4_compressBound(static_cast<int>(data.size()));
        std::vector<unsigned char> dest(max_dst_size);
        
        int compressed_size = LZ4_compress_default(
            reinterpret_cast<const char*>(data.data()),
            reinterpret_cast<char*>(dest.data()),
            static_cast<int>(data.size()),
            max_dst_size
        );
        
        if (compressed_size <= 0) {
            throw std::runtime_error("lz4 compression failed");
        }
        
        dest.resize(compressed_size);
        return dest;
    }

    throw std::runtime_error("unknown compression type");
}

std::vector<unsigned char> CompressionEngine::decompress(std::span<const unsigned char> compressed_data, CompressionType type, std::size_t original_size) {
    if (type == CompressionType::NONE || compressed_data.empty()) {
        return std::vector<unsigned char>(compressed_data.begin(), compressed_data.end());
    }

    std::vector<unsigned char> dest(original_size);

    if (type == CompressionType::ZLIB) {
        uLongf dest_len = static_cast<uLongf>(original_size);
        
        int res = ::uncompress(
            dest.data(), &dest_len,
            compressed_data.data(), static_cast<uLong>(compressed_data.size())
        );
        
        if (res != Z_OK) {
            throw std::runtime_error("zlib decompression failed with code: " + std::to_string(res));
        }
        
        dest.resize(dest_len);
        return dest;
    } 
    else if (type == CompressionType::LZ4) {
        int decompressed_size = LZ4_decompress_safe(
            reinterpret_cast<const char*>(compressed_data.data()),
            reinterpret_cast<char*>(dest.data()),
            static_cast<int>(compressed_data.size()),
            static_cast<int>(original_size)
        );
        
        if (decompressed_size < 0) {
            throw std::runtime_error("lz4 decompression failed");
        }
        
        dest.resize(decompressed_size);
        return dest;
    }

    throw std::runtime_error("unknown compression type");
}

bool CompressionEngine::is_compressible(const std::filesystem::path& path) {
    if (!path.has_extension()) return true;
    
    std::string ext = path.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
    
    static const std::array<std::string, 22> non_compressible_extensions = {
        ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".zst",
        ".mp4", ".mkv", ".avi", ".mov", ".flv", ".webm",
        ".mp3", ".wav", ".flac", ".ogg",
        ".png", ".jpg", ".jpeg"
    };

    auto it = std::find(non_compressible_extensions.begin(), non_compressible_extensions.end(), ext);
    return it == non_compressible_extensions.end();
}

std::string CompressionEngine::get_name(CompressionType type) {
    switch (type) {
        case CompressionType::NONE: return "None";
        case CompressionType::ZLIB: return "Zlib";
        case CompressionType::LZ4: return "LZ4";
    }
    return "Unknown";
}

CompressionType CompressionEngine::parse_name(const std::string& name) {
    std::string lower = name;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    if (lower == "none" || lower == "no") return CompressionType::NONE;
    if (lower == "zlib" || lower == "deflate") return CompressionType::ZLIB;
    if (lower == "lz4") return CompressionType::LZ4;
    throw std::runtime_error("unsupported compression name: " + name);
}

}
