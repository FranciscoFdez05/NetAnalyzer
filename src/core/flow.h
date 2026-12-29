// Contenido de las conexiones: interpreta los paquetes capturados y recompone lo que envió cada extremo.
// Todo queda en memoria, con límites; nunca se escribe en disco por su cuenta.
#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "core/common.h"

// Un paquete TCP o UDP. `data` apunta dentro del búfer original.
struct Packet {
    enum Flag : uint8_t { Fin = 1, Syn = 2, Rst = 4, Ack = 16 };
    double ts = 0;
    int dev = 0;  // interfaz por la que se vio
    Proto proto = Proto::TCP;
    IpAddr src, dst;
    uint16_t sport = 0, dport = 0;
    uint32_t seq = 0, ack = 0;
    uint8_t flags = 0;
    const uint8_t* data = nullptr;
    size_t len = 0;
};

// `link`: tipo de enlace de libpcap (DLT_*). false si no es TCP/UDP o está incompleto.
bool parsePacket(int link, const uint8_t* p, size_t n, Packet& out);

// Trozo de una conversación: [off, off+len) dentro de los datos del sentido `dir` (0 = cliente, 1 = servidor).
struct Chunk {
    double ts = 0;
    uint8_t dir = 0;
    size_t off = 0, len = 0;
};

struct Flow {
    static constexpr size_t kNoGap = size_t(-1);

    uint64_t id = 0;
    Proto proto = Proto::TCP;
    IpAddr addr[2];  // 0 = cliente, 1 = servidor
    uint16_t port[2] = {0, 0};
    double first = 0, last = 0;
    uint64_t packets[2] = {0, 0}, bytes[2] = {0, 0};  // bytes: contenido visto, aunque ya no se guarde
    uint64_t retransmitted = 0;
    double rtt = -1;          // ida y vuelta medida en la apertura (SYN -> SYN+ACK)
    bool midstream = false;   // la captura empezó con la conexión ya abierta
    bool closed = false, reset = false;
    bool truncated = false;   // se alcanzó el límite: el resto no se guarda
    size_t gapAt[2] = {kNoGap, kNoGap};  // posición del primer hueco: faltan paquetes

    std::string data[2];
    std::vector<Chunk> chunks;

    // Lo que se deduce del principio de la conversación.
    std::string kind;    // "HTTP", "TLS", "DNS"...
    std::string title;   // "GET example.com/ruta", nombre pedido por TLS o DNS...
    std::string random;  // TLS: client random, con el que se busca la clave

    int pid = -1;  // lo rellena la interfaz a partir de las conexiones del sistema
    std::string pname;
};

// Lo mismo sin el contenido, para la lista.
struct FlowInfo {
    uint64_t id = 0;
    Proto proto = Proto::TCP;
    IpAddr addr[2];
    uint16_t port[2] = {0, 0};
    double first = 0, last = 0;
    uint64_t bytes[2] = {0, 0};
    bool midstream = false, closed = false, hasKey = false;
    std::string kind, title;
    int pid = -1;
    std::string pname;
};

class KeyLog;

class FlowStore {
public:
    static constexpr size_t kMaxFlows = 5000;
    static constexpr size_t kMaxPerSide = 4 << 20;   // contenido guardado por sentido
    static constexpr size_t kMaxQuicSide = 64 << 10;  // cifrado y sin descifrar aquí: basta una muestra
    static constexpr size_t kMaxTotal = 256 << 20;   // al superarlo se olvidan las conversaciones más antiguas

    void add(const Packet& p);
    std::vector<FlowInfo> list(const KeyLog* keys = nullptr) const;
    std::shared_ptr<const Flow> get(uint64_t id) const;  // copia
    uint64_t find(const Conn& c) const;  // conversación más reciente de esa conexión, o 0
    void setOwner(uint64_t id, int pid, const std::string& name);
    // Intercambia cliente y servidor: sin ver la apertura se adivinan por el puerto y puede no acertarse.
    void flip(uint64_t id);
    void setTitle(uint64_t id, const std::string& kind, const std::string& title);
    void keep(uint64_t id) { keep_ = id; }  // la que se está viendo no se olvida
    void clear();
    size_t totalBytes() const;
    uint64_t generation() const { return generation_; }

private:
    struct State {
        Flow f;
        bool synced[2] = {false, false};
        uint32_t next[2] = {0, 0}, isn[2] = {0, 0};
        bool syn[2] = {false, false};
        double synTs = 0;
        std::map<uint32_t, std::string> ooo[2];  // llegados antes de tiempo, por número de secuencia
        size_t oooBytes[2] = {0, 0};
        int dev[2] = {-1, -1};
        bool classified = false;
        size_t classifiedAt = 0;
    };
    void tcp(State& s, int dir, const Packet& p);
    void store(State& s, int dir, const uint8_t* data, size_t len, double ts, bool merge);
    void drain(State& s, int dir, double ts);
    void skipGap(State& s, int dir, double ts);
    void evict();

    mutable std::mutex mutex_;
    std::unordered_map<ConnKey, uint64_t, ConnKeyHash> index_;  // par de extremos -> conversación actual
    std::map<uint64_t, std::unique_ptr<State>> flows_;
    uint64_t nextId_ = 1;
    size_t total_ = 0;
    std::atomic<uint64_t> keep_{0};
    std::atomic<uint64_t> generation_{1};
};

// Deduce protocolo y título a partir de los primeros datos. false si aún faltan datos para decidir.
bool classifyFlow(Flow& f);
// Nombre preguntado en un mensaje DNS, con su tipo ("example.com A"), o "".
std::string dnsQuestion(const std::string& msg);
