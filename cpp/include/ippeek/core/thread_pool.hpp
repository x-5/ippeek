#pragma once

#include <condition_variable>
#include <cstddef>
#include <deque>
#include <functional>
#include <mutex>
#include <stop_token>
#include <thread>
#include <vector>

namespace ippeek::core {

// Bounded worker pool with cooperative cancellation via std::stop_token.
// Destructor cleanly stops and joins all worker threads (never detaches).
class ThreadPool {
public:
    explicit ThreadPool(std::size_t num_threads = 4, std::size_t max_queue = 512);
    ~ThreadPool();

    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    // Enqueues a task. Returns false if shutting down or queue is full.
    [[nodiscard]] bool try_post(std::function<void(std::stop_token)> task);

    // Signals stop and joins all worker threads. Idempotent.
    void shutdown();

    [[nodiscard]] std::stop_token stop_token() const noexcept { return stop_source_.get_token(); }
    [[nodiscard]] std::size_t thread_count() const noexcept { return workers_.size(); }

private:
    void worker_loop(std::stop_token st);

    std::stop_source stop_source_;
    std::size_t max_queue_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<std::function<void(std::stop_token)>> queue_;
    bool stopping_{false};
    std::vector<std::thread> workers_;
};

}  // namespace ippeek::core
