#include "JobScheduler.hpp"
#include <chrono>

namespace pfe {

void JobScheduler::start(const std::vector<EncryptionJob>& jobs, const std::string& password, const Options& options) {
    stop(); // Ensure any previous session is cleaned up

    std::lock_guard<std::mutex> lock(mutex_);
    jobs_ = jobs;
    password_ = password;
    options_ = options;
    stopped_ = false;
    completed_count_ = 0;
    active_workers_ = 0;

    while (!pending_indices_.empty()) pending_indices_.pop();
    for (std::size_t i = 0; i < jobs_.size(); ++i) {
        pending_indices_.push(i);
    }

    std::size_t num_workers = std::max(std::size_t(1), options_.threads);
    num_workers = std::min(num_workers, jobs_.size());

    for (std::size_t i = 0; i < num_workers; ++i) {
        workers_.emplace_back(&JobScheduler::worker_thread, this);
    }
}

void JobScheduler::stop() {
    stopped_ = true;
    cv_.notify_all();
    for (auto& t : workers_) {
        if (t.joinable()) t.join();
    }
    workers_.clear();

    std::lock_guard<std::mutex> lock(mutex_);
    while (!pending_indices_.empty()) {
        auto idx = pending_indices_.front();
        pending_indices_.pop();
        jobs_[idx].status = "cancelled";
    }
    for (auto& job : jobs_) {
        if (job.status == "processing" || job.status == "waiting") {
            job.status = "cancelled";
        }
    }
}

void JobScheduler::worker_thread() {
    active_workers_++;
    while (!stopped_) {
        std::size_t job_idx = 0;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            cv_.wait(lock, [this] { return !pending_indices_.empty() || stopped_; });
            if (stopped_) break;

            job_idx = pending_indices_.front();
            pending_indices_.pop();
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            jobs_[job_idx].status = "processing";
            jobs_[job_idx].start_time = static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count()) / 1000.0;
        }

        try {
            Options opt = options_;
            opt.threads = 1; // Single-threaded chunk processing per file for clean parallel batch scheduling
            opt.progress = false;
            opt.progress_callback = [this, job_idx](std::uint64_t bytes_done, std::uint64_t total_bytes) {
                std::lock_guard<std::mutex> lock(mutex_);
                if (total_bytes > 0) {
                    jobs_[job_idx].progress = static_cast<int>((bytes_done * 100) / total_bytes);
                }
            };

            Metrics m;
            if (jobs_[job_idx].is_decrypt) {
                m = ParallelEncryptor::decrypt_file(jobs_[job_idx].input_path, jobs_[job_idx].output_path, password_, opt);
            } else {
                opt.algorithm = jobs_[job_idx].algorithm;
                opt.compression = jobs_[job_idx].compression;
                m = ParallelEncryptor::encrypt_file(jobs_[job_idx].input_path, jobs_[job_idx].output_path, password_, opt);
            }

            {
                std::lock_guard<std::mutex> lock(mutex_);
                jobs_[job_idx].status = "completed";
                jobs_[job_idx].progress = 100;
                jobs_[job_idx].end_time = static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count()) / 1000.0;
            }
            completed_count_++;
        } catch (const std::exception& e) {
            std::lock_guard<std::mutex> lock(mutex_);
            jobs_[job_idx].status = "failed";
            jobs_[job_idx].error_message = e.what();
            jobs_[job_idx].end_time = static_cast<double>(std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count()) / 1000.0;
            completed_count_++;
        }
    }
    active_workers_--;
}

std::vector<EncryptionJob> JobScheduler::get_jobs_status() {
    std::lock_guard<std::mutex> lock(mutex_);
    return jobs_;
}

std::size_t JobScheduler::get_total_count() {
    std::lock_guard<std::mutex> lock(mutex_);
    return jobs_.size();
}

bool JobScheduler::is_finished() {
    std::lock_guard<std::mutex> lock(mutex_);
    return completed_count_ == jobs_.size() || stopped_;
}

JobScheduler::~JobScheduler() {
    stop();
}

}
