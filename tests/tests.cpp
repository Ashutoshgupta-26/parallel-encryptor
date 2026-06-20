#include "EncryptionEngine.hpp"
#include "ParallelEncryptor.hpp"
#include "ThreadPool.hpp"
#include "CompressionEngine.hpp"
#include "FolderScanner.hpp"
#include "SQLiteManager.hpp"
#include "JobScheduler.hpp"
#include <thread>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <random>
#include <stdexcept>
#include <vector>

namespace {
void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

void create_file(const std::filesystem::path& path, std::size_t size) {
    std::mt19937_64 random(42 + size);
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) throw std::runtime_error("could not create test file");
    constexpr std::size_t buf_size = 4096;
    char buffer[buf_size];
    for (std::size_t i = 0; i < size;) {
        const auto n = size - i < buf_size ? size - i : buf_size;
        for (std::size_t j = 0; j < n; ++j) buffer[j] = static_cast<char>(random());
        output.write(buffer, static_cast<std::streamsize>(n));
        i += n;
    }
}

void flip_byte(const std::filesystem::path& path, std::uint64_t offset) {
    std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
    file.seekg(static_cast<std::streamoff>(offset));
    char byte = 0;
    file.read(&byte, 1);
    require(file.gcount() == 1, "could not read byte to corrupt");
    byte ^= 1;
    file.seekp(static_cast<std::streamoff>(offset));
    file.write(&byte, 1);
    require(static_cast<bool>(file), "could not corrupt test file");
}

template<class Function>
void expect_failure(Function&& function, const char* message) {
    bool failed = false;
    try { function(); } catch (...) { failed = true; }
    require(failed, message);
}
}

int main() {
    const auto root = std::filesystem::temp_directory_path() / "pfe-tests";
    try {
        std::filesystem::remove_all(root);
        std::filesystem::create_directories(root);
        pfe::Options options;
        options.threads = 4;
        options.chunk_size = 64 * 1024;
        options.pbkdf2_iterations = 10000;
        options.progress = false;
        options.log_path = root / "test.log";
        const std::string password = "correct horse battery staple";

        const std::vector<std::size_t> sizes{0, 1, 65535, 65536, 65537, 2 * 1024 * 1024 + 137};
        for (const auto size : sizes) {
            const auto suffix = std::to_string(size);
            const auto input = root / ("input-" + suffix + ".bin");
            const auto encrypted = root / ("encrypted-" + suffix + ".pfe");
            const auto restored = root / ("restored-" + suffix + ".bin");
            create_file(input, size);
            pfe::ParallelEncryptor::encrypt_file(input, encrypted, password, options);
            pfe::ParallelEncryptor::decrypt_file(encrypted, restored, password, options);
            require(pfe::EncryptionEngine::sha256_file(input) == pfe::EncryptionEngine::sha256_file(restored),
                    "round-trip digest mismatch");
            require(std::filesystem::file_size(restored) == size, "round-trip size mismatch");
        }

        const auto empty_encrypted = root / "encrypted-0.pfe";
        const auto wrong_output = root / "wrong-empty.bin";
        expect_failure([&] { pfe::ParallelEncryptor::decrypt_file(empty_encrypted, wrong_output, "wrong", options); },
                       "wrong password accepted for empty file");
        require(!std::filesystem::exists(wrong_output), "wrong-password output was not cleaned up");

        const auto source = root / "input-2097289.bin";
        const auto clean_encrypted = root / "encrypted-2097289.pfe";
        const auto header_corrupt = root / "header-corrupt.pfe";
        const auto data_corrupt = root / "data-corrupt.pfe";
        std::filesystem::copy_file(clean_encrypted, header_corrupt);
        std::filesystem::copy_file(clean_encrypted, data_corrupt);
        flip_byte(header_corrupt, 80);
        flip_byte(data_corrupt, 128);
        expect_failure([&] { pfe::ParallelEncryptor::decrypt_file(header_corrupt, root / "bad-header.bin", password, options); },
                       "authenticated header corruption accepted");
        expect_failure([&] { pfe::ParallelEncryptor::decrypt_file(data_corrupt, root / "bad-data.bin", password, options); },
                       "ciphertext corruption accepted");
        require(!std::filesystem::exists(root / "bad-header.bin"), "header-corruption output was not cleaned up");
        require(!std::filesystem::exists(root / "bad-data.bin"), "data-corruption output was not cleaned up");

        const auto source_digest = pfe::EncryptionEngine::sha256_file(source);
        expect_failure([&] { pfe::ParallelEncryptor::encrypt_file(source, source, password, options); },
                       "same input/output path accepted");
        require(pfe::EncryptionEngine::sha256_file(source) == source_digest, "same-path rejection modified input");

        auto invalid_options = options;
        invalid_options.threads = 0;
        const auto invalid_output = root / "invalid-options.pfe";
        expect_failure([&] { pfe::ParallelEncryptor::encrypt_file(source, invalid_output, password, invalid_options); },
                       "zero worker count accepted");
        require(!std::filesystem::exists(invalid_output), "invalid options created an output file");

        pfe::ThreadPool pool(4, 4);
        std::vector<std::future<int>> futures;
        for (int i = 0; i < 1000; ++i) futures.push_back(pool.submit([i] { return i * i; }));
        for (int i = 0; i < 1000; ++i) require(futures[static_cast<std::size_t>(i)].get() == i * i,
                                                "thread-pool result mismatch");

        // 1. Test CompressionEngine
        const std::vector<unsigned char> test_data = {1, 2, 3, 4, 5, 5, 5, 5, 5, 5, 6, 7, 8, 9, 10};
        
        auto zlib_comp = pfe::CompressionEngine::compress(test_data, pfe::CompressionType::ZLIB);
        auto zlib_dec = pfe::CompressionEngine::decompress(zlib_comp, pfe::CompressionType::ZLIB, test_data.size());
        require(zlib_dec == test_data, "zlib compression round-trip failed");
        
        auto lz4_comp = pfe::CompressionEngine::compress(test_data, pfe::CompressionType::LZ4);
        auto lz4_dec = pfe::CompressionEngine::decompress(lz4_comp, pfe::CompressionType::LZ4, test_data.size());
        require(lz4_dec == test_data, "lz4 compression round-trip failed");

        // 2. Test FolderScanner
        const auto test_dir = root / "dir";
        std::filesystem::create_directories(test_dir / "subdir");
        create_file(test_dir / "file1.txt", 100);
        create_file(test_dir / "subdir/file2.txt", 200);
        
        std::vector<std::filesystem::path> files;
        std::vector<std::filesystem::path> dirs;
        pfe::FolderScanner::scan(test_dir, files, dirs);
        require(files.size() == 2, "FolderScanner scan files count mismatch");
        require(dirs.size() == 1, "FolderScanner scan dirs count mismatch");
        
        const auto meta_path = root / "metadata.txt";
        pfe::FolderScanner::write_metadata(meta_path, test_dir, files, dirs);
        
        std::vector<std::string> read_files;
        std::vector<std::string> read_dirs;
        pfe::FolderScanner::read_metadata(meta_path, read_files, read_dirs);
        require(read_files.size() == 2, "FolderScanner metadata read files mismatch");
        require(read_dirs.size() == 1, "FolderScanner metadata read dirs mismatch");

        // 3. Test SQLiteManager
        {
            const auto db_file = root / "test_bench.db";
            pfe::SQLiteManager db(db_file);
            db.init_table();
            
            pfe::BenchmarkRun run;
            run.algorithm = "AES-256-GCM";
            run.file_size = 1024;
            run.thread_count = 4;
            run.encryption_time = 0.05;
            run.decryption_time = 0.04;
            run.throughput = 20.0;
            run.memory_usage = 100000;
            
            require(db.save_run(run), "SQLiteManager save_run failed");
            auto history = db.get_history();
            require(history.size() == 1, "SQLiteManager get_history size mismatch");
            require(history[0].algorithm == "AES-256-GCM", "SQLiteManager history data mismatch");
        }

        // 4. Test JobScheduler (Batch)
        const auto batch_in = root / "batch_in.dat";
        const auto batch_out = root / "batch_out.pfe";
        create_file(batch_in, 1000);
        
        pfe::EncryptionJob job;
        job.job_id = "job-1";
        job.input_path = batch_in;
        job.output_path = batch_out;
        job.file_size = 1000;
        job.algorithm = pfe::AlgorithmType::AES_256_GCM;
        job.compression = pfe::CompressionType::NONE;
        job.is_decrypt = false;
        
        std::vector<pfe::EncryptionJob> jobs = {job};
        pfe::JobScheduler scheduler;
        scheduler.start(jobs, password, options);
        while (!scheduler.is_finished()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
        scheduler.stop();
        require(std::filesystem::exists(batch_out), "JobScheduler output file was not created");

        std::filesystem::remove_all(root);
        std::cout << "all tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "test failure: " << error.what() << '\n';
        std::filesystem::remove_all(root);
        return 1;
    }
}
