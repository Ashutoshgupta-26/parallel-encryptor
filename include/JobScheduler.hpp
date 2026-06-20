#pragma once
#include "CipherEngine.hpp"
#include "ParallelEncryptor.hpp"
#include <string>
#include <vector>
#include <mutex>
#include <atomic>
#include <filesystem>
#include <thread>
#include <condition_variable>
#include <queue>
#include <map>

namespace pfe {

struct EncryptionJob {
    std::string job_id;
    std::filesystem::path input_path;
    std::filesystem::path output_path;
    std::uint64_t file_size = 0;
    std::string status = "waiting"; // "waiting", "processing", "completed", "failed", "cancelled"
    int progress = 0; // 0 to 100
    double start_time = 0.0;
    double end_time = 0.0;
    AlgorithmType algorithm = AlgorithmType::AES_256_GCM;
    CompressionType compression = CompressionType::NONE;
    std::string error_message = "";
    bool is_decrypt = false;
};

class JobScheduler {
private:
    std::vector<EncryptionJob> jobs_;
    std::queue<std::size_t> pending_indices_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<std::thread> workers_;
    std::atomic<bool> stopped_{false};
    std::atomic<std::size_t> active_workers_{0};
    std::atomic<std::size_t> completed_count_{0};
    
    std::string password_;
    Options options_;

    void worker_thread();

public:
    JobScheduler() = default;
    ~JobScheduler();

    void start(const std::vector<EncryptionJob>& jobs, const std::string& password, const Options& options);
    void stop();
    
    std::vector<EncryptionJob> get_jobs_status();
    std::size_t get_active_workers() const { return active_workers_.load(); }
    std::size_t get_completed_count() const { return completed_count_.load(); }
    std::size_t get_total_count();
    bool is_finished();
};

}
