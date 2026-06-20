#pragma once
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <mutex>
#include <queue>

namespace pfe {
class TaskQueue {
public:
    explicit TaskQueue(std::size_t capacity) : capacity_(capacity) {}
    bool push(std::function<void()> task) {
        std::unique_lock lock(mutex_);
        not_full_.wait(lock, [&] { return stopped_ || queue_.size() < capacity_; });
        if (stopped_) return false;
        queue_.push(std::move(task));
        not_empty_.notify_one();
        return true;
    }
    bool pop(std::function<void()>& task) {
        std::unique_lock lock(mutex_);
        not_empty_.wait(lock, [&] { return stopped_ || !queue_.empty(); });
        if (queue_.empty()) return false;
        task = std::move(queue_.front()); queue_.pop();
        not_full_.notify_one();
        return true;
    }
    void stop() {
        std::lock_guard lock(mutex_); stopped_ = true;
        not_empty_.notify_all(); not_full_.notify_all();
    }
private:
    std::mutex mutex_;
    std::condition_variable not_empty_, not_full_;
    std::queue<std::function<void()>> queue_;
    std::size_t capacity_;
    bool stopped_ = false;
};
}
