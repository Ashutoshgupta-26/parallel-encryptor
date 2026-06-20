#include "AlgorithmFactory.hpp"
#include <openssl/evp.h>
#include <stdexcept>
#include <limits>
#include <cstring>
#include <algorithm>

namespace pfe {

class OpenSSLAEADEngine : public CipherEngine {
private:
    const EVP_CIPHER* cipher_;
    std::size_t key_len_;
    std::size_t nonce_len_;
    std::size_t tag_len_;

    void check(int status, const std::string& msg) {
        if (status <= 0) throw std::runtime_error(msg);
    }

public:
    OpenSSLAEADEngine(const EVP_CIPHER* cipher, std::size_t key_len, std::size_t nonce_len, std::size_t tag_len)
        : cipher_(cipher), key_len_(key_len), nonce_len_(nonce_len), tag_len_(tag_len) {}

    std::size_t key_size() const override { return key_len_; }
    std::size_t nonce_size() const override { return nonce_len_; }
    std::size_t tag_size() const override { return tag_len_; }

    AEADChunk encrypt(std::span<const unsigned char> plaintext,
                      std::span<const unsigned char> key,
                      std::span<const unsigned char> nonce,
                      std::span<const unsigned char> aad) override {
        if (key.size() != key_len_ || nonce.size() != nonce_len_) {
            throw std::runtime_error("invalid key or nonce size");
        }

        using Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
        Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        if (!ctx) throw std::runtime_error("cipher allocation failed");

        check(EVP_EncryptInit_ex(ctx.get(), cipher_, nullptr, nullptr, nullptr), "AEAD init failed");
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce_len_), nullptr), "AEAD nonce setup failed");
        check(EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()), "AEAD key setup failed");

        int n = 0;
        if (!aad.empty()) {
            check(EVP_EncryptUpdate(ctx.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())), "AEAD AAD failed");
        }

        AEADChunk out;
        out.data.resize(plaintext.size());
        out.tag.resize(tag_len_);

        check(EVP_EncryptUpdate(ctx.get(), out.data.data(), &n, plaintext.data(), static_cast<int>(plaintext.size())), "encryption failed");
        int total = n;
        check(EVP_EncryptFinal_ex(ctx.get(), out.data.data() + total, &n), "encryption finalization failed");
        out.data.resize(total + n);

        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_GET_TAG, static_cast<int>(tag_len_), out.tag.data()), "AEAD tag failed");
        return out;
    }

    std::vector<unsigned char> decrypt(std::span<const unsigned char> ciphertext,
                                       std::span<const unsigned char> tag,
                                       std::span<const unsigned char> key,
                                       std::span<const unsigned char> nonce,
                                       std::span<const unsigned char> aad) override {
        if (key.size() != key_len_ || nonce.size() != nonce_len_ || tag.size() != tag_len_) {
            throw std::runtime_error("invalid key, nonce, or tag size");
        }

        using Ctx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
        Ctx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        if (!ctx) throw std::runtime_error("cipher allocation failed");

        check(EVP_DecryptInit_ex(ctx.get(), cipher_, nullptr, nullptr, nullptr), "AEAD init failed");
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_IVLEN, static_cast<int>(nonce_len_), nullptr), "AEAD nonce setup failed");
        check(EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key.data(), nonce.data()), "AEAD key setup failed");

        int n = 0;
        if (!aad.empty()) {
            check(EVP_DecryptUpdate(ctx.get(), nullptr, &n, aad.data(), static_cast<int>(aad.size())), "AEAD AAD failed");
        }

        std::vector<unsigned char> out(ciphertext.size());
        check(EVP_DecryptUpdate(ctx.get(), out.data(), &n, ciphertext.data(), static_cast<int>(ciphertext.size())), "decryption failed");
        int total = n;

        std::vector<unsigned char> mutable_tag(tag.begin(), tag.end());
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_AEAD_SET_TAG, static_cast<int>(tag_len_), mutable_tag.data()), "AEAD tag setup failed");

        if (EVP_DecryptFinal_ex(ctx.get(), out.data() + total, &n) != 1) {
            throw std::runtime_error("authentication failed: wrong password or corrupted file");
        }
        out.resize(total + n);
        return out;
    }
};

std::unique_ptr<CipherEngine> AlgorithmFactory::create(AlgorithmType type) {
    switch (type) {
        case AlgorithmType::AES_256_GCM:
            return std::make_unique<OpenSSLAEADEngine>(EVP_aes_256_gcm(), 32, 12, 16);
        case AlgorithmType::AES_128_GCM:
            return std::make_unique<OpenSSLAEADEngine>(EVP_aes_128_gcm(), 16, 12, 16);
        case AlgorithmType::CHACHA20_POLY1305:
            return std::make_unique<OpenSSLAEADEngine>(EVP_chacha20_poly1305(), 32, 12, 16);
    }
    throw std::runtime_error("unknown algorithm type");
}

std::size_t AlgorithmFactory::get_key_size(AlgorithmType type) {
    switch (type) {
        case AlgorithmType::AES_256_GCM: return 32;
        case AlgorithmType::AES_128_GCM: return 16;
        case AlgorithmType::CHACHA20_POLY1305: return 32;
    }
    return 32;
}

std::size_t AlgorithmFactory::get_nonce_size(AlgorithmType type) {
    return 12;
}

std::size_t AlgorithmFactory::get_tag_size(AlgorithmType type) {
    return 16;
}

std::string AlgorithmFactory::get_name(AlgorithmType type) {
    switch (type) {
        case AlgorithmType::AES_256_GCM: return "AES-256-GCM";
        case AlgorithmType::AES_128_GCM: return "AES-128-GCM";
        case AlgorithmType::CHACHA20_POLY1305: return "ChaCha20-Poly1305";
    }
    return "Unknown";
}

AlgorithmType AlgorithmFactory::parse_name(const std::string& name) {
    std::string lower = name;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    if (lower == "aes-256" || lower == "aes-256-gcm" || lower == "aes256") return AlgorithmType::AES_256_GCM;
    if (lower == "aes-128" || lower == "aes-128-gcm" || lower == "aes128") return AlgorithmType::AES_128_GCM;
    if (lower == "chacha20" || lower == "chacha20-poly1305") return AlgorithmType::CHACHA20_POLY1305;
    throw std::runtime_error("unsupported algorithm name: " + name);
}

}
