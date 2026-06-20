#include "EncryptionEngine.hpp"
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <fstream>
#include <memory>
#include <limits>
#include <stdexcept>

namespace pfe {
namespace {
using Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
void check(int ok, const char* message) { if (ok != 1) throw std::runtime_error(message); }
std::array<unsigned char, 8> aad(std::uint64_t id) {
    std::array<unsigned char, 8> value{};
    for (int i = 0; i < 8; ++i) value[i] = static_cast<unsigned char>(id >> (i * 8));
    return value;
}
}
Salt EncryptionEngine::random_salt() { Salt v{}; check(RAND_bytes(v.data(), v.size()), "secure salt generation failed"); return v; }
Nonce EncryptionEngine::random_nonce() { Nonce v{}; check(RAND_bytes(v.data(), v.size()), "secure nonce generation failed"); return v; }
Key EncryptionEngine::derive_key(const std::string& password, const Salt& salt, std::uint32_t iterations) {
    if (password.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
        throw std::invalid_argument("password is too long");
    Key key{};
    check(PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()), salt.data(),
                            static_cast<int>(salt.size()), static_cast<int>(iterations), EVP_sha256(),
                            static_cast<int>(key.size()), key.data()), "PBKDF2 failed");
    return key;
}
Nonce EncryptionEngine::chunk_nonce(Nonce base, std::uint64_t id) {
    for (int i = 0; i < 8; ++i) base[base.size() - 1 - i] ^= static_cast<unsigned char>(id >> (i * 8));
    return base;
}
CipherChunk EncryptionEngine::encrypt(std::span<const unsigned char> input, const Key& key, const Nonce& nonce, std::uint64_t id) {
    Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free); if (!ctx) throw std::runtime_error("cipher allocation failed");
    if (input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) throw std::runtime_error("chunk exceeds maximum size");
    check(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "GCM init failed");
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr), "GCM nonce setup failed");
    check(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()), "GCM key setup failed");
    auto associated = aad(id); int n = 0;
    check(EVP_EncryptUpdate(ctx.get(), nullptr, &n, associated.data(), associated.size()), "GCM AAD failed");
    CipherChunk out; out.data.resize(input.size());
    check(EVP_EncryptUpdate(ctx.get(), out.data.data(), &n, input.data(), static_cast<int>(input.size())), "encryption failed");
    int total = n; check(EVP_EncryptFinal_ex(ctx.get(), out.data.data() + total, &n), "encryption finalization failed");
    out.data.resize(total + n);
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(out.tag.size()), out.tag.data()), "GCM tag failed");
    return out;
}
std::vector<unsigned char> EncryptionEngine::decrypt(std::span<const unsigned char> input, const Tag& tag, const Key& key, const Nonce& nonce, std::uint64_t id) {
    Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free); if (!ctx) throw std::runtime_error("cipher allocation failed");
    if (input.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) throw std::runtime_error("chunk exceeds maximum size");
    check(EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "GCM init failed");
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr), "GCM nonce setup failed");
    check(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()), "GCM key setup failed");
    auto associated = aad(id); int n = 0;
    check(EVP_DecryptUpdate(ctx.get(), nullptr, &n, associated.data(), associated.size()), "GCM AAD failed");
    std::vector<unsigned char> out(input.size());
    check(EVP_DecryptUpdate(ctx.get(), out.data(), &n, input.data(), static_cast<int>(input.size())), "decryption failed");
    int total = n; Tag mutable_tag = tag; check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(mutable_tag.size()), mutable_tag.data()), "GCM tag setup failed");
    if (EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &n) != 1) throw std::runtime_error("authentication failed: wrong password or corrupted file");
    out.resize(total + n); return out;
}
Tag EncryptionEngine::authenticate(std::span<const unsigned char> data, const Key& key, const Nonce& nonce) {
    Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx) throw std::runtime_error("cipher allocation failed");
    check(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr), "GCM init failed");
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr), "GCM nonce setup failed");
    check(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()), "GCM key setup failed");
    int n = 0;
    check(EVP_EncryptUpdate(ctx.get(), nullptr, &n, data.data(), static_cast<int>(data.size())), "GCM metadata authentication failed");
    std::array<unsigned char, 1> unused{};
    check(EVP_EncryptFinal_ex(ctx.get(), unused.data(), &n), "GCM metadata finalization failed");
    Tag tag{};
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()), tag.data()), "GCM metadata tag failed");
    return tag;
}
bool EncryptionEngine::verify_authentication(std::span<const unsigned char> data, const Tag& tag,
                                               const Key& key, const Nonce& nonce) {
    const auto expected = authenticate(data, key, nonce);
    return CRYPTO_memcmp(expected.data(), tag.data(), tag.size()) == 0;
}
Digest EncryptionEngine::sha256_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary); if (!in) throw std::runtime_error("cannot open file for hashing: " + path.string());
    auto md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!md) throw std::runtime_error("hash allocation failed");
    check(EVP_DigestInit_ex(md.get(), EVP_sha256(), nullptr), "SHA-256 init failed");
    std::vector<char> buffer(1024 * 1024);
    while (in) { in.read(buffer.data(), static_cast<std::streamsize>(buffer.size())); auto n = in.gcount(); if (n) check(EVP_DigestUpdate(md.get(), buffer.data(), static_cast<std::size_t>(n)), "SHA-256 update failed"); }
    if (!in.eof()) throw std::runtime_error("error while reading file for hashing: " + path.string());
    Digest digest{}; unsigned int size = 0; check(EVP_DigestFinal_ex(md.get(), digest.data(), &size), "SHA-256 finalization failed"); return digest;
}
std::string EncryptionEngine::hex(const Digest& d) { static constexpr char h[]="0123456789abcdef"; std::string s; s.reserve(64); for (auto b:d) { s += h[b>>4]; s += h[b&15]; } return s; }
}
