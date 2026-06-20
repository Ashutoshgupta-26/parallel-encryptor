#pragma once
#include "TaskQueue.hpp"
#include <future>
#include <stdexcept>
#include <thread>
#include <type_traits>
#include <vector>

namespace pfe {
extern thread_local std::size_t thread_index;

class ThreadPool {
public:
    explicit ThreadPool(std::size_t workers, std::size_t queue_capacity = 0);
    ~ThreadPool();
    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    template<class F>
    auto submit(F&& fn) -> std::future<std::invoke_result_t<F>> {
        using R = std::invoke_result_t<F>;
        auto task = std::make_shared<std::packaged_task<R()>>(std::forward<F>(fn));
        auto future = task->get_future();
        if (!queue_.push([task] { (*task)(); })) throw std::runtime_error("thread pool stopped");
        return future;
    }
    std::size_t size() const noexcept { return workers_.size(); }
private:
    TaskQueue queue_;
    std::vector<std::thread> workers_;
};
}
