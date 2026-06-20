#pragma once
#include <vector>
#include <span>
#include <cstdint>
#include <memory>
#include <string>

namespace pfe {

enum class AlgorithmType : std::uint8_t {
    AES_256_GCM = 0,
    AES_128_GCM = 1,
    CHACHA20_POLY1305 = 2
};

enum class CompressionType : std::uint8_t {
    NONE = 0,
    ZLIB = 1,
    LZ4 = 2
};

struct AEADChunk {
    std::vector<unsigned char> data;
    std::vector<unsigned char> tag;
};

class CipherEngine {
public:
    virtual ~CipherEngine() = default;
    
    virtual std::size_t key_size() const = 0;
    virtual std::size_t nonce_size() const = 0;
    virtual std::size_t tag_size() const = 0;

    virtual AEADChunk encrypt(std::span<const unsigned char> plaintext,
                               std::span<const unsigned char> key,
                               std::span<const unsigned char> nonce,
                               std::span<const unsigned char> aad) = 0;

    virtual std::vector<unsigned char> decrypt(std::span<const unsigned char> ciphertext,
                                              std::span<const unsigned char> tag,
                                              std::span<const unsigned char> key,
                                              std::span<const unsigned char> nonce,
                                              std::span<const unsigned char> aad) = 0;
};

}
