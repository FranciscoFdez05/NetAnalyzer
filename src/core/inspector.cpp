#include "core/inspector.h"

#include <chrono>

std::shared_ptr<const Analysis> analyzeFlow(std::shared_ptr<const Flow> f, const KeyLog& keys) {
    auto a = std::make_shared<Analysis>();
    a->flow = f;
    a->tls = decryptTls(*f, keys);
    if (f->proto == Proto::TCP && (!a->tls.present || a->tls.decrypted)) {
        // Tras un hueco el HTTP ya no se puede separar; el texto sí se muestra entero.
        const auto cut = [&](int d) { return a->tls.decrypted ? a->tls.plain[d] : f->data[d].substr(0, f->gapAt[d]); };
        const std::string data[2] = {cut(0), cut(1)};
        a->http = parseHttp(data, a->chunks());
    }
    const std::string app = a->http.empty() ? "" : a->http.front().req.line.find("HTTP/2") != std::string::npos ? "HTTP/2" : "HTTP";
    if (a->tls.present) a->label = (app.empty() ? "" : app + " sobre ") + (a->tls.version.empty() ? "TLS" : a->tls.version);
    else a->label = app.empty() ? f->kind : app;
    return a;
}

Inspector::Inspector() : thread_([this] { loop(); }) {}

Inspector::~Inspector() {
    {
        std::lock_guard<std::mutex> lk(mutex_);
        stop_ = true;
    }
    cv_.notify_all();
    thread_.join();
}

void Inspector::select(uint64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (id == selected_) return;
    selected_ = id;
    flows.keep(id);
    wake_ = true;
    cv_.notify_all();
}

void Inspector::keysChanged() {
    std::lock_guard<std::mutex> lk(mutex_);
    tried_.clear();
    result_.reset();
    wake_ = true;
    cv_.notify_all();
}

std::shared_ptr<const Analysis> Inspector::result() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return result_;
}

// Pone en la lista qué se pidió por cada conexión cifrada de la que hay clave.
void Inspector::labelDecrypted() {
    for (const FlowInfo& i : flows.list(&keys)) {
        if (i.kind != "TLS" || !i.hasKey) continue;
        const uint64_t size = i.bytes[0] + i.bytes[1];
        {
            std::lock_guard<std::mutex> lk(mutex_);
            if (stop_ || wake_) return;
            uint64_t& tried = tried_[i.id];
            if (tried && size < tried * 2) continue;  // se reintenta al crecer, sin repetir el trabajo cada vez
            tried = size;
        }
        const auto f = flows.get(i.id);
        if (!f) continue;
        const auto a = analyzeFlow(f, keys);
        if (a->http.empty() || a->http.front().method.empty()) continue;
        const HttpExchange& x = a->http.front();
        flows.setTitle(i.id, a->label, x.method + " " + x.url);
    }
}

void Inspector::loop() {
    uint64_t seenGen = 0;
    std::unique_lock<std::mutex> lk(mutex_);
    while (!stop_) {
        cv_.wait_for(lk, std::chrono::milliseconds(700), [this] { return stop_ || wake_; });
        if (stop_) return;
        const bool forced = wake_;
        wake_ = false;
        const uint64_t id = selected_;
        const auto prev = result_;
        lk.unlock();
        const bool newKeys = keys.poll();
        const uint64_t gen = flows.generation();
        std::shared_ptr<const Analysis> next = prev;
        if (forced || newKeys || gen != seenGen) {
            const auto f = id ? flows.get(id) : nullptr;
            const bool same = f && prev && prev->flow->id == id && prev->flow->packets[0] == f->packets[0] &&
                              prev->flow->packets[1] == f->packets[1] && prev->flow->pid == f->pid;
            if (!f) next.reset();
            else if (!same || newKeys) next = analyzeFlow(f, keys);
        }
        lk.lock();
        if (newKeys) tried_.clear();
        if (next != prev && result_ == prev && selected_ == id) {
            result_ = next;
            ++generation_;
        }
        if (gen != seenGen || newKeys) {
            seenGen = gen;
            if (keys.sessions()) {
                lk.unlock();
                labelDecrypted();
                lk.lock();
            }
        }
    }
}
