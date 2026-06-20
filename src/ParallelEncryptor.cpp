#include "ParallelEncryptor.hpp"
#include "EncryptionEngine.hpp"
#include "FileManager.hpp"
#include "Logger.hpp"
#include "Progress.hpp"
#include "ThreadPool.hpp"
#include "AlgorithmFactory.hpp"
#include "CompressionEngine.hpp"
#include <openssl/crypto.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <future>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <vector>

namespace pfe {
namespace {
std::atomic_bool cancelled{false};
void signal_handler(int) { cancelled = true; }

std::size_t chunk_bytes(std::uint64_t id, std::uint64_t total, std::uint32_t chunk) {
    auto off = id * std::uint64_t(chunk);
    return static_cast<std::size_t>(std::min<std::uint64_t>(chunk, total - off));
}

Metrics metrics(std::chrono::steady_clock::time_point start, std::uint64_t bytes, std::size_t threads) {
    double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    return {s, double(bytes) / (1024.0 * 1024.0) / std::max(s, 1e-9), bytes, threads, bytes};
}

void validate_paths(const std::filesystem::path& in, const std::filesystem::path& out) {
    if (in.empty() || out.empty()) throw std::invalid_argument("input and output paths are required");
    std::error_code ec;
    auto a = std::filesystem::weakly_canonical(in, ec);
    ec.clear();
    auto b = std::filesystem::weakly_canonical(out, ec);
    if (a == b) throw std::invalid_argument("input and output must be different files");
}

void validate_options(const Options& o) {
    if (o.threads == 0 || o.threads > 1024) throw std::invalid_argument("thread count must be 1..1024");
    if (o.chunk_size < 4096 || o.chunk_size > 64u * 1024u * 1024u)
        throw std::invalid_argument("chunk size must be 4 KiB..64 MiB");
    if (o.pbkdf2_iterations < 10000 || o.pbkdf2_iterations > 10000000)
        throw std::invalid_argument("PBKDF2 iterations must be 10,000..10,000,000");
}

class OutputGuard {
public:
    explicit OutputGuard(std::filesystem::path path) : path_(std::move(path)) {}
    ~OutputGuard() { if (active_) { std::error_code ec; std::filesystem::remove(path_, ec); } }
    void release() noexcept { active_ = false; }
private:
    std::filesystem::path path_;
    bool active_ = true;
};
}

Metrics ParallelEncryptor::encrypt_file(const std::filesystem::path& in, const std::filesystem::path& out, const std::string& password, const Options& o) {
    validate_paths(in, out);
    validate_options(o);
    if (password.empty()) throw std::invalid_argument("password cannot be empty");

    cancelled = false;
    std::signal(SIGINT, signal_handler);
    Logger log(o.log_path);
    auto start = std::chrono::steady_clock::now();

    auto size = FileManager::file_size(in);
    
    std::size_t key_len = AlgorithmFactory::get_key_size(o.algorithm);
    std::size_t nonce_len = AlgorithmFactory::get_nonce_size(o.algorithm);

    FileHeader h;
    h.version = 3;
    h.chunk_size = o.chunk_size;
    h.original_size = size;
    h.pbkdf2_iterations = o.pbkdf2_iterations;
    
    auto salt_arr = EncryptionEngine::random_salt();
    std::copy(salt_arr.begin(), salt_arr.end(), h.salt.begin());
    
    auto nonce_arr = EncryptionEngine::random_nonce();
    std::copy(nonce_arr.begin(), nonce_arr.end(), h.base_nonce.begin());

    h.original_hash = EncryptionEngine::sha256_file(in);
    h.algorithm = o.algorithm;
    h.compression = o.compression;

    auto derived_key = EncryptionEngine::derive_key(password, salt_arr, h.pbkdf2_iterations);
    std::vector<unsigned char> key(derived_key.begin(), derived_key.begin() + key_len);
    OPENSSL_cleanse(derived_key.data(), derived_key.size());

    auto cipher = AlgorithmFactory::create(o.algorithm);

    h.chunk_count = size / o.chunk_size + (size % o.chunk_size != 0);

    OutputGuard output_guard(out);
    FileManager::create_output(out, 128); // allocate header space initially

    ThreadPool pool(o.threads);
    Progress progress(h.chunk_count, size, o.progress && !o.gui_mode && (o.progress_callback == nullptr));

    struct EncryptedChunkTask {
        std::uint64_t id;
        std::vector<unsigned char> data;
        std::vector<unsigned char> tag;
        std::uint32_t compressed_size;
    };

    std::vector<std::future<EncryptedChunkTask>> futures;
    futures.reserve(static_cast<std::size_t>(h.chunk_count));

    std::uint64_t total_compressed_size = 0;

    try {
        {
            FileManager out_mgr(out, std::ios::in | std::ios::out);
            FileManager in_mgr(in, std::ios::in);

            for (std::uint64_t id = 0; id < h.chunk_count; ++id) {
                if (cancelled) throw std::runtime_error("operation cancelled");
                auto n = chunk_bytes(id, size, h.chunk_size);
                
                std::vector<unsigned char> plain(n);
                in_mgr.read_at(id * std::uint64_t(h.chunk_size), plain);

                futures.push_back(pool.submit([&, id, plain = std::move(plain), n, nonce_len]() -> EncryptedChunkTask {
                    auto t = std::chrono::steady_clock::now();
                    
                    auto comp_data = CompressionEngine::compress(plain, o.compression);
                    std::uint32_t comp_size = static_cast<std::uint32_t>(comp_data.size());

                    Nonce base_arr;
                    std::copy(h.base_nonce.begin(), h.base_nonce.end(), base_arr.begin());
                    auto ch_nonce_arr = EncryptionEngine::chunk_nonce(base_arr, id);
                    std::vector<unsigned char> ch_nonce(ch_nonce_arr.begin(), ch_nonce_arr.begin() + nonce_len);

                    std::vector<unsigned char> aad_buf(8);
                    for (int i = 0; i < 8; ++i) aad_buf[i] = static_cast<unsigned char>(id >> (i * 8));

                    AEADChunk cc = cipher->encrypt(comp_data, key, ch_nonce, aad_buf);

                    log.chunk("encrypt", id, std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t).count());

                    if (o.progress || o.gui_mode) {
                        std::string msg = "[Chunk] ID: " + std::to_string(id) + 
                                          ", Worker: " + std::to_string(thread_index) + 
                                          ", Event: complete\n";
                        std::cerr << msg << std::flush;
                    }

                    return EncryptedChunkTask{
                        id,
                        std::move(cc.data),
                        std::move(cc.tag),
                        comp_size
                    };
                }));
            }

            std::uint64_t current_offset = HEADER_SIZE;
            for (std::uint64_t id = 0; id < h.chunk_count; ++id) {
                auto task_res = futures[id].get();
                
                std::array<unsigned char, 4> size_buf{};
                for (int i = 0; i < 4; ++i) size_buf[i] = static_cast<unsigned char>(task_res.compressed_size >> (i * 8));
                out_mgr.write_at(current_offset, size_buf);
                current_offset += 4;

                out_mgr.write_at(current_offset, task_res.tag);
                current_offset += task_res.tag.size();

                out_mgr.write_at(current_offset, task_res.data);
                current_offset += task_res.data.size();

                total_compressed_size += task_res.compressed_size;
                
                auto n = chunk_bytes(id, size, h.chunk_size);
                progress.add(n);
                if (o.progress_callback) {
                    o.progress_callback(progress.bytes(), size);
                }
            }
        } // out_mgr and in_mgr are flushed and closed here

        if (cancelled) throw std::runtime_error("operation cancelled");
        progress.finish();

        h.compressed_size = total_compressed_size;

        auto header_auth = FileManager::header_auth_data(h);
        
        Nonce base_arr;
        std::copy(h.base_nonce.begin(), h.base_nonce.end(), base_arr.begin());
        auto header_nonce_arr = EncryptionEngine::chunk_nonce(base_arr, std::numeric_limits<std::uint64_t>::max());
        std::vector<unsigned char> header_nonce(header_nonce_arr.begin(), header_nonce_arr.begin() + nonce_len);

        auto tag_res = cipher->encrypt(std::vector<unsigned char>{}, key, header_nonce, header_auth);
        std::copy(tag_res.tag.begin(), tag_res.tag.end(), h.header_tag.begin());

        FileManager::write_header(out, h);

        OPENSSL_cleanse(key.data(), key.size());
        output_guard.release();
        
        Metrics m = metrics(start, size, o.threads);
        m.compressed_bytes = total_compressed_size;
        return m;
    }
    catch (const std::exception& e) {
        log.error(e.what());
        for (auto& f : futures) {
            if (f.valid()) {
                try { f.get(); } catch (...) {}
            }
        }
        OPENSSL_cleanse(key.data(), key.size());
        throw;
    }
}

Metrics ParallelEncryptor::decrypt_file(const std::filesystem::path& in, const std::filesystem::path& out, const std::string& password, const Options& o) {
    validate_paths(in, out);
    validate_options(o);
    if (password.empty()) throw std::invalid_argument("password cannot be empty");

    cancelled = false;
    std::signal(SIGINT, signal_handler);
    Logger log(o.log_path);
    auto start = std::chrono::steady_clock::now();

    auto h = FileManager::read_header(in);

    std::size_t key_len = AlgorithmFactory::get_key_size(h.algorithm);
    std::size_t nonce_len = AlgorithmFactory::get_nonce_size(h.algorithm);
    std::size_t tag_len = AlgorithmFactory::get_tag_size(h.algorithm);

    std::array<unsigned char, 16> salt_arr;
    std::copy(h.salt.begin(), h.salt.end(), salt_arr.begin());
    auto derived_key = EncryptionEngine::derive_key(password, salt_arr, h.pbkdf2_iterations);
    std::vector<unsigned char> key(derived_key.begin(), derived_key.begin() + key_len);
    OPENSSL_cleanse(derived_key.data(), derived_key.size());

    auto cipher = AlgorithmFactory::create(h.algorithm);

    auto header_auth = FileManager::header_auth_data(h);
    Nonce base_arr;
    std::copy(h.base_nonce.begin(), h.base_nonce.end(), base_arr.begin());
    auto header_nonce_arr = EncryptionEngine::chunk_nonce(base_arr, std::numeric_limits<std::uint64_t>::max());
    std::vector<unsigned char> header_nonce(header_nonce_arr.begin(), header_nonce_arr.begin() + nonce_len);

    std::vector<unsigned char> expected_tag(h.header_tag.begin(), h.header_tag.end());
    try {
        cipher->decrypt(std::vector<unsigned char>{}, expected_tag, key, header_nonce, header_auth);
    } catch (...) {
        OPENSSL_cleanse(key.data(), key.size());
        throw std::runtime_error("header authentication failed: wrong password or corrupted file");
    }

    OutputGuard output_guard(out);
    FileManager::create_output(out, h.original_size);

    ThreadPool pool(o.threads);
    Progress progress(h.chunk_count, h.original_size, o.progress && !o.gui_mode && (o.progress_callback == nullptr));

    std::vector<std::future<void>> futures;
    futures.reserve(static_cast<std::size_t>(h.chunk_count));

    try {
        {
            FileManager out_mgr(out, std::ios::in | std::ios::out);
            FileManager in_mgr(in, std::ios::in);

            std::uint64_t current_offset = HEADER_SIZE;
            
            for (std::uint64_t id = 0; id < h.chunk_count; ++id) {
                if (cancelled) throw std::runtime_error("operation cancelled");
                
                std::array<unsigned char, 4> size_buf{};
                in_mgr.read_at(current_offset, size_buf);
                current_offset += 4;

                std::uint32_t comp_size = 0;
                for (int i = 0; i < 4; ++i) comp_size |= std::uint32_t(size_buf[i]) << (i * 8);

                std::vector<unsigned char> tag(tag_len);
                in_mgr.read_at(current_offset, tag);
                current_offset += tag_len;

                std::vector<unsigned char> cipher_data(comp_size);
                in_mgr.read_at(current_offset, cipher_data);
                current_offset += comp_size;

                auto n = chunk_bytes(id, h.original_size, h.chunk_size);
                futures.push_back(pool.submit([&, id, tag = std::move(tag), cipher_data = std::move(cipher_data), n, comp_size, nonce_len]() {
                    auto t = std::chrono::steady_clock::now();

                    Nonce base_arr;
                    std::copy(h.base_nonce.begin(), h.base_nonce.end(), base_arr.begin());
                    auto ch_nonce_arr = EncryptionEngine::chunk_nonce(base_arr, id);
                    std::vector<unsigned char> ch_nonce(ch_nonce_arr.begin(), ch_nonce_arr.begin() + nonce_len);

                    std::vector<unsigned char> aad_buf(8);
                    for (int i = 0; i < 8; ++i) aad_buf[i] = static_cast<unsigned char>(id >> (i * 8));

                    std::vector<unsigned char> decrypted = cipher->decrypt(cipher_data, tag, key, ch_nonce, aad_buf);

                    auto plain = CompressionEngine::decompress(decrypted, h.compression, n);

                    out_mgr.write_at(id * std::uint64_t(h.chunk_size), plain);

                    progress.add(n);
                    if (o.progress_callback) {
                        o.progress_callback(progress.bytes(), h.original_size);
                    }
                    log.chunk("decrypt", id, std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t).count());

                    if (o.progress || o.gui_mode) {
                        std::string msg = "[Chunk] ID: " + std::to_string(id) + 
                                          ", Worker: " + std::to_string(thread_index) + 
                                          ", Event: complete\n";
                        std::cerr << msg << std::flush;
                    }
                }));
            }

            for (auto& f : futures) f.get();
        } // out_mgr and in_mgr are flushed and closed here

        if (cancelled) throw std::runtime_error("operation cancelled");

        auto actual = EncryptionEngine::sha256_file(out);
        if (actual != h.original_hash) {
            throw std::runtime_error("integrity verification failed. Size: " + std::to_string(h.original_size) +
                                     ", actual hash: " + EncryptionEngine::hex(actual) +
                                     ", expected hash: " + EncryptionEngine::hex(h.original_hash));
        }

        progress.finish();
        OPENSSL_cleanse(key.data(), key.size());
        output_guard.release();

        Metrics m = metrics(start, h.original_size, o.threads);
        m.compressed_bytes = h.compressed_size;
        return m;
    }
    catch (const std::exception& e) {
        log.error(e.what());
        for (auto& f : futures) {
            if (f.valid()) {
                try { f.get(); } catch (...) {}
            }
        }
        OPENSSL_cleanse(key.data(), key.size());
        throw;
    }
}

}
