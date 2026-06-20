#include "FileManager.hpp"
#include <algorithm>
#include <cstring>
#include <stdexcept>

namespace pfe {

namespace {
const std::array<unsigned char, 8> magic{'P', 'F', 'E', 'G', 'C', 'M', '1', '\0'};

template<std::size_t N>
void put32(std::array<unsigned char, N>& b, std::size_t& p, std::uint32_t v) {
    for (int i = 0; i < 4; ++i) b[p++] = static_cast<unsigned char>(v >> (i * 8));
}

template<std::size_t N>
void put64(std::array<unsigned char, N>& b, std::size_t& p, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) b[p++] = static_cast<unsigned char>(v >> (i * 8));
}

std::uint32_t get32(const std::array<unsigned char, HEADER_SIZE>& b, std::size_t& p) {
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= std::uint32_t(b[p++]) << (i * 8);
    return v;
}

std::uint64_t get64(const std::array<unsigned char, HEADER_SIZE>& b, std::size_t& p) {
    std::uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= std::uint64_t(b[p++]) << (i * 8);
    return v;
}
}

FileManager::FileManager(const std::filesystem::path& path, std::ios::openmode mode) {
    file_.open(path, mode | std::ios::binary);
    if (!file_) {
        throw std::runtime_error("cannot open file: " + path.string());
    }
}

void FileManager::read_at(std::uint64_t offset, std::span<unsigned char> out) {
    std::lock_guard<std::mutex> lock(mutex_);
    file_.seekg(static_cast<std::streamoff>(offset));
    file_.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
    if (file_.gcount() != static_cast<std::streamsize>(out.size())) {
        // Allow short read, but resize span or handle it
        // In our case we expect to read exactly the requested amount
    }
}

void FileManager::write_at(std::uint64_t offset, std::span<const unsigned char> data) {
    std::lock_guard<std::mutex> lock(mutex_);
    file_.seekp(static_cast<std::streamoff>(offset));
    file_.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!file_) {
        throw std::runtime_error("file write failed (disk full or write error)");
    }
}

std::uint64_t FileManager::file_size(const std::filesystem::path& p) {
    std::error_code ec;
    auto n = std::filesystem::file_size(p, ec);
    if (ec) throw std::runtime_error("cannot inspect file: " + ec.message());
    return n;
}

void FileManager::create_output(const std::filesystem::path& p, std::uint64_t size) {
    if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("cannot create output file: " + p.string());
    if (size) {
        out.seekp(static_cast<std::streamoff>(size - 1));
        out.put('\0');
        if (!out) throw std::runtime_error("cannot allocate output file (disk full?)");
    }
}

std::array<unsigned char, HEADER_AUTH_DATA_SIZE> FileManager::header_auth_data(const FileHeader& h) {
    std::array<unsigned char, HEADER_AUTH_DATA_SIZE> b{};
    std::size_t p = 0;
    std::copy(magic.begin(), magic.end(), b.begin());
    p = 8;
    put32(b, p, h.version);
    put32(b, p, h.chunk_size);
    put64(b, p, h.original_size);
    put64(b, p, h.chunk_count);
    put32(b, p, h.pbkdf2_iterations);

    std::copy(h.salt.begin(), h.salt.end(), b.begin() + p);
    p += h.salt.size();

    std::copy(h.base_nonce.begin(), h.base_nonce.end(), b.begin() + p);
    p += h.base_nonce.size();

    std::copy(h.original_hash.begin(), h.original_hash.end(), b.begin() + p);
    p += h.original_hash.size();

    b[p++] = static_cast<unsigned char>(h.algorithm);
    b[p++] = static_cast<unsigned char>(h.compression);
    put64(b, p, h.compressed_size);

    for (int i = 0; i < 6; ++i) b[p++] = 0;

    return b;
}

void FileManager::write_header(const std::filesystem::path& path, const FileHeader& h) {
    std::array<unsigned char, HEADER_SIZE> b{};
    auto authenticated = header_auth_data(h);
    std::copy(authenticated.begin(), authenticated.end(), b.begin());
    std::copy(h.header_tag.begin(), h.header_tag.end(), b.begin() + HEADER_AUTH_DATA_SIZE);
    
    // Write header
    std::fstream out(path, std::ios::binary | std::ios::in | std::ios::out);
    if (!out) throw std::runtime_error("cannot open output file to write header: " + path.string());
    out.seekp(0);
    out.write(reinterpret_cast<const char*>(b.data()), HEADER_SIZE);
}

FileHeader FileManager::read_header(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open input file to read header: " + path.string());
    std::array<unsigned char, HEADER_SIZE> b{};
    in.read(reinterpret_cast<char*>(b.data()), HEADER_SIZE);
    if (in.gcount() != HEADER_SIZE) throw std::runtime_error("encrypted file is truncated");

    if (!std::equal(magic.begin(), magic.end(), b.begin()))
        throw std::runtime_error("not a PFE encrypted file");

    std::size_t p = 8;
    FileHeader h;
    h.version = get32(b, p);
    h.chunk_size = get32(b, p);
    h.original_size = get64(b, p);
    h.chunk_count = get64(b, p);
    h.pbkdf2_iterations = get32(b, p);

    std::copy_n(b.begin() + p, h.salt.size(), h.salt.begin());
    p += h.salt.size();

    std::copy_n(b.begin() + p, h.base_nonce.size(), h.base_nonce.begin());
    p += h.base_nonce.size();

    std::copy_n(b.begin() + p, h.original_hash.size(), h.original_hash.begin());
    p += h.original_hash.size();

    if (h.version == 3) {
        h.algorithm = static_cast<AlgorithmType>(b[p++]);
        h.compression = static_cast<CompressionType>(b[p++]);
        h.compressed_size = get64(b, p);
        p += 6; // skip reserved
    } else if (h.version == 2) {
        h.algorithm = AlgorithmType::AES_256_GCM;
        h.compression = CompressionType::NONE;
        h.compressed_size = h.original_size;
        p += 16; // skip unused bytes in v2 header
    } else {
        throw std::runtime_error("unsupported encrypted-file version: " + std::to_string(h.version));
    }

    std::copy_n(b.begin() + p, h.header_tag.size(), h.header_tag.begin());

    if (h.chunk_size == 0 || h.chunk_size > 64u * 1024u * 1024u ||
        h.pbkdf2_iterations < 10000 || h.pbkdf2_iterations > 10000000)
        throw std::runtime_error("unsupported or invalid encrypted-file header");

    const std::uint64_t data_size = (h.version == 3) ? h.compressed_size : h.original_size;
    const auto calculated_chunks = data_size / h.chunk_size + (data_size % h.chunk_size != 0);
    if (h.chunk_count != calculated_chunks) throw std::runtime_error("inconsistent encrypted-file header");

    return h;
}

}
