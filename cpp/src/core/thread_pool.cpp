#include "ippeek/core/thread_pool.hpp"

#include <utility>

namespace ippeek::core {

ThreadPool::ThreadPool(std::size_t num_threads, std::size_t max_queue)
    : max_queue_(max_queue) {
    const std::size_t count = (num_threads == 0) ? 1u : num_threads;
    workers_.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        workers_.emplace_back(&ThreadPool::worker_loop, this, stop_source_.get_token());
    }
}

ThreadPool::~ThreadPool() {
    shutdown();
}

bool ThreadPool::try_post(std::function<void(std::stop_token)> task) {
    if (!task) {
        return false;
    }
    {
        std::scoped_lock lock(mu_);
        if (stopping_ || queue_.size() >= max_queue_) {
            return false;
        }
        queue_.push_back(std::move(task));
    }
    cv_.notify_one();
    return true;
}

void ThreadPool::shutdown() {
    stop_source_.request_stop();
    std::vector<std::thread> to_join;
    std::deque<std::function<void(std::stop_token)>> dropped;
    {
        std::scoped_lock lock(mu_);
        stopping_ = true;
        dropped.swap(queue_);
        to_join.swap(workers_);
    }
    cv_.notify_all();
    dropped.clear();
    for (auto& t : to_join) {
        if (t.joinable()) {
            t.join();
        }
    }
}

void ThreadPool::worker_loop(std::stop_token st) {
    for (;;) {
        std::function<void(std::stop_token)> task;
        {
            std::unique_lock lock(mu_);
            cv_.wait(lock, [this]() { return stopping_ || !queue_.empty(); });
            if (stopping_) {
                break;
            }
            task = std::move(queue_.front());
            queue_.pop_front();
        }
        if (task) {
            try {
                task(st);
            } catch (...) {
                // Swallow unexpected task exceptions to keep worker thread healthy.
            }
        }
    }
}

}  // namespace ippeek::core
