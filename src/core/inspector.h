// Analiza en segundo plano las conversaciones capturadas: descifra TLS si hay claves y separa el HTTP.
#pragma once

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "core/flow.h"
#include "core/httpview.h"
#include "core/tls.h"

struct Analysis {
    std::shared_ptr<const Flow> flow;
    TlsInfo tls;
    std::vector<HttpExchange> http;
    std::string label;  // "HTTP/2 sobre TLS 1.3"

    // Lo que hay que enseñar: el contenido descifrado o, si no se ha podido, lo que viajó por la red.
    const std::string& data(int dir) const { return tls.decrypted ? tls.plain[dir] : flow->data[dir]; }
    const std::vector<Chunk>& chunks() const { return tls.decrypted ? tls.chunks : flow->chunks; }
};
std::shared_ptr<const Analysis> analyzeFlow(std::shared_ptr<const Flow> f, const KeyLog& keys);

class Inspector {
public:
    Inspector();
    ~Inspector();
    Inspector(const Inspector&) = delete;
    Inspector& operator=(const Inspector&) = delete;

    FlowStore flows;
    KeyLog keys;

    void select(uint64_t id);  // 0: ninguna
    void keysChanged();        // hay que volver a intentarlo con las claves nuevas
    std::shared_ptr<const Analysis> result() const;  // puede ser aún el de la selección anterior
    uint64_t generation() const { return generation_; }

private:
    void loop();
    void labelDecrypted();

    mutable std::mutex mutex_;
    std::condition_variable cv_;
    bool stop_ = false, wake_ = false;
    uint64_t selected_ = 0;
    std::shared_ptr<const Analysis> result_;
    std::unordered_map<uint64_t, uint64_t> tried_;  // conversación -> bytes que tenía al intentar titularla
    std::atomic<uint64_t> generation_{1};
    std::thread thread_;
};
