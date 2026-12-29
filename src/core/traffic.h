// Bytes enviados y recibidos por cada socket. Solo en Windows y con administrador: los da el propio núcleo
// a través de ETW (Event Tracing for Windows), sin instalar controladores ni ver el contenido.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/common.h"

// Un envío o recepción. El sistema no garantiza cuál de los dos extremos es el local (al recibir, el origen
// puede ser el remoto), así que quien lo use debe probar ambos.
struct TrafficDelta {
    Proto proto = Proto::TCP;
    int pid = -1;
    IpAddr a, b;
    uint16_t aport = 0, bport = 0;
    uint64_t in = 0, out = 0;
};

// Interpreta un evento de Microsoft-Windows-Kernel-Network. false si no es de datos o está incompleto.
bool parseTrafficEvent(unsigned id, const uint8_t* data, size_t size, TrafficDelta& out);

class TrafficMonitor {
public:
    TrafficMonitor();
    ~TrafficMonitor();
    TrafficMonitor(const TrafficMonitor&) = delete;
    TrafficMonitor& operator=(const TrafficMonitor&) = delete;

    static bool supported();
    bool start(std::string& err);
    void stop();
    bool running() const { return running_; }
    void add(const TrafficDelta& d);       // desde el hilo de eventos
    std::vector<TrafficDelta> take();      // lo acumulado desde la última llamada, sumado por socket

private:
    static constexpr size_t kMaxPending = 100000;  // si nadie lo recoge (pausa larga) no crece sin fin
    struct Session;
    std::unique_ptr<Session> session_;
    std::atomic<bool> running_{false};
    std::mutex mutex_;
    std::unordered_map<ConnKey, TrafficDelta, ConnKeyHash> pending_;
};
