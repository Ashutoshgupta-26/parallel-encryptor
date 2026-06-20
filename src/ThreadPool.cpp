#include "ThreadPool.hpp"
#include <algorithm>

namespace pfe {
thread_local std::size_t thread_index = 0;

ThreadPool::ThreadPool(std::size_t workers, std::size_t queue_capacity)
    : queue_(queue_capacity ? queue_capacity : std::max<std::size_t>(2, workers * 2)) {
    if (workers == 0) throw std::invalid_argument("thread count must be positive");
    workers_.reserve(workers);
    for (std::size_t i = 0; i < workers; ++i)
        workers_.emplace_back([this, i] {
            thread_index = i + 1;
            std::function<void()> task;
            while (queue_.pop(task)) task();
        });
}
ThreadPool::~ThreadPool() { queue_.stop(); for (auto& worker : workers_) if (worker.joinable()) worker.join(); }
}
