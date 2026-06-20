#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace pfe {
using Key = std::array<unsigned char, 32>;
using Salt = std::array<unsigned char, 16>;
using Nonce = std::array<unsigned char, 12>;
using Tag = std::array<unsigned char, 16>;
using Digest = std::array<unsigned char, 32>;
struct CipherChunk { std::vector<unsigned char> data; Tag tag{}; };

class EncryptionEngine {
public:
    static Salt random_salt();
    static Nonce random_nonce();
    static Key derive_key(const std::string& password, const Salt& salt, std::uint32_t iterations);
    static Nonce chunk_nonce(Nonce base, std::uint64_t chunk_id);
    static CipherChunk encrypt(std::span<const unsigned char> plaintext, const Key& key,
                               const Nonce& nonce, std::uint64_t chunk_id);
    static std::vector<unsigned char> decrypt(std::span<const unsigned char> ciphertext, const Tag& tag,
                                              const Key& key, const Nonce& nonce, std::uint64_t chunk_id);
    static Tag authenticate(std::span<const unsigned char> associated_data,
                            const Key& key, const Nonce& nonce);
    static bool verify_authentication(std::span<const unsigned char> associated_data,
                                      const Tag& tag, const Key& key, const Nonce& nonce);
    static Digest sha256_file(const std::filesystem::path& path);
    static std::string hex(const Digest& digest);
};
}
