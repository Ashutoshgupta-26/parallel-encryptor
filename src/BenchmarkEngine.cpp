#include "BenchmarkEngine.hpp"
#include "AlgorithmFactory.hpp"
#include "FileManager.hpp"
#include <chrono>
#include <stdexcept>

namespace pfe {

BenchmarkEngine::BenchmarkEngine(const std::filesystem::path& db_path) : db_(db_path) {
    db_.init_table();
}

std::vector<BenchmarkRun> BenchmarkEngine::run_comparison(const std::filesystem::path& test_file,
                                                         const std::string& password,
                                                         const Options& base_options) {
    std::vector<BenchmarkRun> runs;
    if (!std::filesystem::exists(test_file)) {
        throw std::runtime_error("benchmark test file does not exist: " + test_file.string());
    }

    std::uint64_t f_size = FileManager::file_size(test_file);
    std::vector<AlgorithmType> algs = {
        AlgorithmType::AES_256_GCM,
        AlgorithmType::AES_128_GCM,
        AlgorithmType::CHACHA20_POLY1305
    };

    for (auto alg : algs) {
        std::string alg_name = AlgorithmFactory::get_name(alg);
        std::filesystem::path temp_out = test_file.string() + "." + alg_name + ".tmp.pfe";
        std::filesystem::path temp_dec = test_file.string() + "." + alg_name + ".tmp.dec";

        Options opt = base_options;
        opt.algorithm = alg;
        opt.progress = false;

        try {
            // Measure Encryption
            auto start_enc = std::chrono::high_resolution_clock::now();
            Metrics m_enc = ParallelEncryptor::encrypt_file(test_file, temp_out, password, opt);
            auto end_enc = std::chrono::high_resolution_clock::now();
            double enc_time = std::chrono::duration<double>(end_enc - start_enc).count();

            // Measure Decryption
            auto start_dec = std::chrono::high_resolution_clock::now();
            Metrics m_dec = ParallelEncryptor::decrypt_file(temp_out, temp_dec, password, opt);
            auto end_dec = std::chrono::high_resolution_clock::now();
            double dec_time = std::chrono::duration<double>(end_dec - start_dec).count();

            // Clean up temporary files
            std::error_code ec;
            std::filesystem::remove(temp_out, ec);
            std::filesystem::remove(temp_dec, ec);

            // Compute metrics
            double throughput = static_cast<double>(f_size) / (1024.0 * 1024.0) / enc_time; // MiB/s
            std::uint64_t memory_est = 3ULL * opt.threads * opt.chunk_size; // Estimated memory usage based on buffer allocation

            BenchmarkRun run;
            run.algorithm = alg_name;
            run.file_size = f_size;
            run.thread_count = opt.threads;
            run.encryption_time = enc_time;
            run.decryption_time = dec_time;
            run.throughput = throughput;
            run.memory_usage = memory_est;

            db_.save_run(run);
            runs.push_back(run);
        } catch (...) {
            std::error_code ec;
            std::filesystem::remove(temp_out, ec);
            std::filesystem::remove(temp_dec, ec);
            throw;
        }
    }

    return runs;
}

}
