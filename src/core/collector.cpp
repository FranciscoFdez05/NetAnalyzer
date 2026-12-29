#include "core/collector.h"

#include <chrono>

CollectorThread::CollectorThread(std::function<void()> onData)
    : collector_(Collector::create()), onData_(std::move(onData)) {
    thread_ = std::thread([this] { run(); });
}

CollectorThread::~CollectorThread() {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
}

void CollectorThread::setInterval(double seconds) {
    interval_ = seconds < 0.1 ? 0.1 : seconds;
    refreshNow();
}

void CollectorThread::setPaused(bool paused) {
    paused_ = paused;
    refreshNow();
}

void CollectorThread::refreshNow() {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        wake_ = true;
    }
    cv_.notify_all();
}

bool CollectorThread::take(Snapshot& out) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (pending_.empty()) return false;
    out = std::move(pending_.front());
    pending_.pop_front();
    return true;
}

bool CollectorThread::hasPending() {
    std::lock_guard<std::mutex> lk(mutex_);
    return !pending_.empty();
}

void CollectorThread::run() {
    using clock = std::chrono::steady_clock;
    size_t lastCount = 0;
    for (;;) {
        const auto started = clock::now();
        if (!paused_) {
            Snapshot snap;
            snap.conns.reserve(lastCount + 32);
            if (!collector_->collect(snap.conns, snap.error)) snap.conns.clear();
            lastCount = snap.conns.size();
            snap.ts = nowSeconds();
            snap.ms = std::chrono::duration<double, std::milli>(clock::now() - started).count();
            {
                std::lock_guard<std::mutex> lk(mutex_);
                pending_.push_back(std::move(snap));
                if (pending_.size() > kMaxPending) pending_.pop_front();
            }
            if (onData_) onData_();
        }
        std::unique_lock<std::mutex> lk(mutex_);
        const auto deadline = started + std::chrono::duration_cast<clock::duration>(
                                            std::chrono::duration<double>(interval_.load()));
        cv_.wait_until(lk, deadline, [this] { return stop_ || wake_; });
        wake_ = false;
        if (stop_) return;
    }
}
