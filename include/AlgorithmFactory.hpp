#pragma once
#include "CipherEngine.hpp"
#include <memory>

namespace pfe {

class AlgorithmFactory {
public:
    static std::unique_ptr<CipherEngine> create(AlgorithmType type);
    static std::size_t get_key_size(AlgorithmType type);
    static std::size_t get_nonce_size(AlgorithmType type);
    static std::size_t get_tag_size(AlgorithmType type);
    static std::string get_name(AlgorithmType type);
    static AlgorithmType parse_name(const std::string& name);
};

}
