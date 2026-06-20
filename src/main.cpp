#include "ParallelEncryptor.hpp"
#include "AlgorithmFactory.hpp"
#include "CompressionEngine.hpp"
#include "FolderScanner.hpp"
#include "JobScheduler.hpp"
#include "BenchmarkEngine.hpp"
#include "FileManager.hpp"
#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace {
void usage() {
    std::cout << "Parallel File Encryptor (Version 3 - Advanced System Suite)\n\n"
              << "Usage:\n"
              << "  encryptor encrypt <in> <out> [options]\n"
              << "  encryptor decrypt <in> <out> [options]\n"
              << "  encryptor folder encrypt <in-dir> <out-dir> [options]\n"
              << "  encryptor folder decrypt <in-dir> <out-dir> [options]\n"
              << "  encryptor batch encrypt <in-list> <out-list> [options]\n"
              << "  encryptor batch decrypt <in-list> <out-list> [options]\n"
              << "  encryptor compare <in-file> [options]\n"
              << "  encryptor history [options]\n\n"
              << "Options:\n"
              << "  --threads N           Number of worker threads (default: hardware cores)\n"
              << "  --chunk-size MiB      Chunk size 1..64 MiB (default: 4 MiB)\n"
              << "  --password VALUE      Key derivation password\n"
              << "  --algorithm TYPE      aes-256 (default) | aes-128 | chacha20\n"
              << "  --compression TYPE    none (default) | zlib | lz4\n"
              << "  --db PATH             SQLite benchmark database path (default: benchmarks.db)\n"
              << "  --no-progress         Disable progress bar output\n"
              << "  --log PATH            Log file destination\n";
}

std::string prompt_password() {
    std::cerr << "Password: ";
    std::string p;
#ifdef _WIN32
    for (int c; (c = _getch()) != '\r';) {
        if (c == '\b') {
            if (!p.empty()) p.pop_back();
        } else if (c >= 32) {
            p.push_back(static_cast<char>(c));
        }
    }
#else
    termios old{}, off{};
    tcgetattr(STDIN_FILENO, &old);
    off = old;
    off.c_lflag &= ~ECHO;
    tcsetattr(STDIN_FILENO, TCSANOW, &off);
    std::getline(std::cin, p);
    tcsetattr(STDIN_FILENO, TCSANOW, &old);
#endif
    std::cerr << '\n';
    return p;
}

std::string password_from(std::string cli) {
    if (!cli.empty()) return cli;
    if (const char* e = std::getenv("PFE_PASSWORD")) return e;
    return prompt_password();
}

std::size_t parse_threads(const std::string& text) {
    const auto value = std::stoull(text);
    if (value == 0 || value > 1024) throw std::invalid_argument("thread count must be 1..1024");
    return static_cast<std::size_t>(value);
}

std::vector<std::string> split_comma(const std::string& s) {
    std::vector<std::string> res;
    std::size_t pos = 0;
    while (pos < s.size()) {
        auto end = s.find(',', pos);
        res.push_back(s.substr(pos, end - pos));
        if (end == std::string::npos) break;
        pos = end + 1;
    }
    return res;
}
}

int main(int argc, char** argv) {
    try {
        if (argc < 2 || std::string(argv[1]) == "--help" || std::string(argv[1]) == "-h") {
            usage();
            return argc < 2 ? 1 : 0;
        }

        std::string command = argv[1];
        std::string sub_command = "";
        int file_args_start = 2;
        
        if (command == "folder" || command == "batch") {
            if (argc < 3) throw std::invalid_argument("subcommand (encrypt/decrypt) required");
            sub_command = argv[2];
            file_args_start = 3;
        }

        if (command != "history" && argc < file_args_start + 1) throw std::invalid_argument("missing input/output file arguments");

        std::string input_arg = (command == "history") ? "" : argv[file_args_start];
        std::string output_arg = (command == "history" || (argc > file_args_start + 1 && argv[file_args_start + 1][0] == '-')) ? "" : (argc > file_args_start + 1 ? argv[file_args_start + 1] : "");
        
        int options_start = file_args_start + (output_arg.empty() ? 1 : 2);
        if (command == "compare") {
            options_start = file_args_start + 1;
        } else if (command == "history") {
            options_start = 2;
        }

        std::string password;
        std::string db_path = "benchmarks.db";
        pfe::Options options;
        options.threads = std::max(1u, std::thread::hardware_concurrency());

        for (int i = options_start; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--threads" && i + 1 < argc) {
                options.threads = parse_threads(argv[++i]);
            } else if (arg == "--chunk-size" && i + 1 < argc) {
                const auto mib = std::stoull(argv[++i]);
                if (mib == 0 || mib > 64) throw std::invalid_argument("chunk size must be 1..64 MiB");
                options.chunk_size = static_cast<std::uint32_t>(mib * 1024ULL * 1024ULL);
            } else if (arg == "--password" && i + 1 < argc) {
                password = argv[++i];
            } else if (arg == "--algorithm" && i + 1 < argc) {
                options.algorithm = pfe::AlgorithmFactory::parse_name(argv[++i]);
            } else if (arg == "--compression" && i + 1 < argc) {
                options.compression = pfe::CompressionEngine::parse_name(argv[++i]);
            } else if (arg == "--db" && i + 1 < argc) {
                db_path = argv[++i];
            } else if (arg == "--no-progress") {
                options.progress = false;
            } else if (arg == "--gui") {
                options.gui_mode = true;
            } else if (arg == "--log" && i + 1 < argc) {
                options.log_path = argv[++i];
            } else {
                throw std::invalid_argument("unknown or incomplete option: " + arg);
            }
        }

        if (command != "history") {
            password = password_from(password);
        }

        if (command == "encrypt" || command == "decrypt") {
            if (output_arg.empty()) throw std::invalid_argument("output file path is required");
            const auto result = (command == "encrypt")
                ? pfe::ParallelEncryptor::encrypt_file(input_arg, output_arg, password, options)
                : pfe::ParallelEncryptor::decrypt_file(input_arg, output_arg, password, options);

            std::cout << command << " complete: " << std::fixed << std::setprecision(3)
                      << result.seconds << " s, " << std::defaultfloat << std::setprecision(6)
                      << result.throughput_mib_s << " MiB/s, "
                      << "Ratio: " << (static_cast<double>(result.compressed_bytes) / std::max(static_cast<double>(result.bytes), 1.0)) * 100.0 << "%\n";
            return 0;
        }

        if (command == "folder") {
            if (output_arg.empty()) throw std::invalid_argument("output folder path is required");
            if (sub_command == "encrypt") {
                std::vector<std::filesystem::path> files;
                std::vector<std::filesystem::path> dirs;
                pfe::FolderScanner::scan(input_arg, files, dirs);

                // Write metadata file
                std::filesystem::path temp_meta = std::filesystem::temp_directory_path() / "folder_metadata.txt";
                pfe::FolderScanner::write_metadata(temp_meta, input_arg, files, dirs);

                std::filesystem::create_directories(output_arg);
                std::filesystem::path encrypted_meta = std::filesystem::path(output_arg) / ".folder_metadata";

                pfe::Options meta_opt = options;
                meta_opt.threads = 1;
                pfe::ParallelEncryptor::encrypt_file(temp_meta, encrypted_meta, password, meta_opt);
                std::filesystem::remove(temp_meta);

                std::vector<pfe::EncryptionJob> jobs;
                for (std::size_t i = 0; i < files.size(); ++i) {
                    auto rel = std::filesystem::relative(files[i], input_arg);
                    auto out_file = std::filesystem::path(output_arg) / rel;
                    out_file.replace_extension(out_file.extension().string() + ".pfe");

                    pfe::EncryptionJob job;
                    job.job_id = std::to_string(i);
                    job.input_path = files[i];
                    job.output_path = out_file;
                    job.file_size = pfe::FileManager::file_size(files[i]);
                    
                    // Smart compression bypass: skip if not compressible
                    job.compression = pfe::CompressionEngine::is_compressible(files[i]) ? options.compression : pfe::CompressionType::NONE;
                    job.algorithm = options.algorithm;
                    job.is_decrypt = false;
                    jobs.push_back(job);
                }

                pfe::JobScheduler scheduler;
                scheduler.start(jobs, password, options);

                while (!scheduler.is_finished()) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                scheduler.stop();
                std::cout << "folder encryption complete\n";
                return 0;
            } 
            else if (sub_command == "decrypt") {
                std::filesystem::path encrypted_meta = std::filesystem::path(input_arg) / ".folder_metadata";
                if (!std::filesystem::exists(encrypted_meta)) {
                    throw std::runtime_error("folder metadata file missing; cannot decrypt directory");
                }

                std::filesystem::path decrypted_meta = std::filesystem::temp_directory_path() / "folder_metadata_dec.txt";
                pfe::Options meta_opt = options;
                meta_opt.threads = 1;
                pfe::ParallelEncryptor::decrypt_file(encrypted_meta, decrypted_meta, password, meta_opt);

                std::vector<std::string> rel_files;
                std::vector<std::string> rel_dirs;
                pfe::FolderScanner::read_metadata(decrypted_meta, rel_files, rel_dirs);
                std::filesystem::remove(decrypted_meta);

                std::filesystem::create_directories(output_arg);
                for (const auto& rel_dir : rel_dirs) {
                    std::filesystem::create_directories(std::filesystem::path(output_arg) / rel_dir);
                }

                std::vector<pfe::EncryptionJob> jobs;
                for (std::size_t i = 0; i < rel_files.size(); ++i) {
                    auto in_file = std::filesystem::path(input_arg) / rel_files[i];
                    in_file.replace_extension(in_file.extension().string() + ".pfe");
                    auto out_file = std::filesystem::path(output_arg) / rel_files[i];

                    pfe::EncryptionJob job;
                    job.job_id = std::to_string(i);
                    job.input_path = in_file;
                    job.output_path = out_file;
                    job.file_size = pfe::FileManager::file_size(in_file);
                    job.is_decrypt = true;
                    jobs.push_back(job);
                }

                pfe::JobScheduler scheduler;
                scheduler.start(jobs, password, options);

                while (!scheduler.is_finished()) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                scheduler.stop();
                std::cout << "folder decryption complete\n";
                return 0;
            }
        }

        if (command == "batch") {
            if (output_arg.empty()) throw std::invalid_argument("output file list is required");
            auto inputs = split_comma(input_arg);
            auto outputs = split_comma(output_arg);
            if (inputs.size() != outputs.size()) {
                throw std::invalid_argument("batch input and output file list sizes must match");
            }

            std::vector<pfe::EncryptionJob> jobs;
            for (std::size_t i = 0; i < inputs.size(); ++i) {
                pfe::EncryptionJob job;
                job.job_id = std::to_string(i);
                job.input_path = inputs[i];
                job.output_path = outputs[i];
                job.file_size = pfe::FileManager::file_size(inputs[i]);
                
                job.compression = pfe::CompressionEngine::is_compressible(inputs[i]) ? options.compression : pfe::CompressionType::NONE;
                job.algorithm = options.algorithm;
                job.is_decrypt = (sub_command == "decrypt");
                jobs.push_back(job);
            }

            pfe::JobScheduler scheduler;
            scheduler.start(jobs, password, options);

            while (!scheduler.is_finished()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            scheduler.stop();
            std::cout << "batch complete\n";
            return 0;
        }

        if (command == "compare") {
            pfe::BenchmarkEngine engine(db_path);
            auto runs = engine.run_comparison(input_arg, password, options);
            
            std::cout << "algorithm,time_enc_s,time_dec_s,throughput_mib_s,memory_est_bytes\n";
            for (const auto& run : runs) {
                std::cout << run.algorithm << ',' << run.encryption_time << ',' << run.decryption_time
                          << ',' << run.throughput << ',' << run.memory_usage << '\n';
            }
            return 0;
        }

        if (command == "history") {
            pfe::BenchmarkEngine engine(db_path);
            auto history = engine.get_history();
            std::cout << "algorithm,file_size,thread_count,encryption_time,decryption_time,throughput,memory_usage,timestamp\n";
            for (const auto& run : history) {
                std::cout << run.algorithm << ',' << run.file_size << ',' << run.thread_count << ','
                          << run.encryption_time << ',' << run.decryption_time << ','
                          << run.throughput << ',' << run.memory_usage << ',' << run.timestamp << '\n';
            }
            return 0;
        }

        throw std::invalid_argument("unknown command: " + command);
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 2;
    }
}
