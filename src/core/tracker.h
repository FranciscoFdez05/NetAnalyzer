// Convierte instantáneas sucesivas de sockets en eventos (apertura/cierre) y estadísticas.
// El "tiempo entre peticiones" de un host es el tiempo entre aperturas de conexiones
// nuevas hacia él; su resolución es el intervalo de muestreo.
#pragma once

#include <deque>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "core/beacon.h"
#include "core/common.h"
#include "core/traffic.h"

// Bytes acumulados y velocidad suavizada, si se está midiendo el tráfico.
struct Bytes {
    uint64_t in = 0, out = 0;
    double rateIn = 0, rateOut = 0;  // bytes por segundo
    uint64_t newIn = 0, newOut = 0;  // desde el último applyTraffic()

    uint64_t total() const { return in + out; }
    void add(const TrafficDelta& d) {
        newIn += d.in;
        newOut += d.out;
    }
    void settle(double dt);
};

struct LiveConn {
    enum class St : uint8_t { New, Active, Closed };
    Conn c;
    double firstSeen = 0, lastSeen = 0, closedAt = 0;
    St st = St::Active;
    bool baseline = false;  // ya existía cuando empezó la monitorización
    uint64_t seenTick = 0;  // último muestreo en el que apareció
    bool logged = false;    // ya contada en el historial
    Bytes bytes;
    uint64_t loggedIn = 0, loggedOut = 0;  // bytes ya anotados en el historial

    double age(double now) const {
        const double end = st == St::Closed ? closedAt : now;
        return end > firstSeen ? end - firstSeen : 0.0;
    }
};

struct ConnEvent {
    uint64_t id = 0;
    double ts = 0;
    bool open = true;
    Conn c;
    double duration = 0;    // cierres
    double interval = -1;   // aperturas: tiempo desde la apertura anterior al mismo host
    bool burst = false;     // abierta en el mismo muestreo que la anterior al mismo host
    bool baseline = false;
};

struct HostStats {
    IpAddr ip;
    std::string ipStr;
    Scope scope = Scope::None;
    int total = 0, active = 0, activeTcp = 0, activeUdp = 0;
    double firstSeen = 0, lastSeen = 0;
    std::set<std::string> procs;
    std::set<std::pair<int, int>> ports;  // (proto, puerto remoto)
    std::string procsStr, portsStr;
    std::deque<double> opens;      // instantes de apertura (máx. kMaxHistory)
    std::deque<double> intervals;  // intervalos entre aperturas (máx. kMaxHistory)
    double sumIntervals = 0, minInterval = -1, maxInterval = -1;
    std::deque<ConnEvent> events;  // últimos eventos de este host
    Beacon beacon;                 // regularidad de las aperturas
    Bytes bytes;

    double avgInterval() const { return intervals.empty() ? -1 : sumIntervals / double(intervals.size()); }
    double lastInterval() const { return intervals.empty() ? -1 : intervals.back(); }
    int ratePerMin(double now) const;
};

struct ProcStats {
    int pid = -1;
    std::string name;
    int activeTcp = 0, activeUdp = 0, listening = 0, total = 0;
    std::unordered_set<IpAddr, IpAddrHash> hosts;
    double lastSeen = 0;
    Bytes bytes;
};

struct Sample {
    double ts;
    int newTcp, newUdp;
    double rateTcp, rateUdp;
    int activeTcp, activeUdp;
};

// Tramo de la línea de tiempo listo para dibujar.
struct Series {
    std::vector<double> ts, rateTcp, rateUdp, activeTcp, activeUdp;
    double maxRate = 0, maxActive = 0;
};
// Muestras desde `from` (más la anterior, para que la línea llegue al borde). Si hay más de `maxPoints`
// se agrupan en tramos fijos de tiempo conservando el máximo de cada uno, así no se pierden los picos.
Series buildSeries(const std::deque<Sample>& timeline, double from, double to, size_t maxPoints);

class Tracker {
public:
    static constexpr size_t kMaxHistory = 2000;
    static constexpr size_t kMaxHostEvents = 400;
    static constexpr size_t kMaxEvents = 5000;
    static constexpr double kTimelineSpan = 3600;  // la ventana más larga de las gráficas (1 hora)
    static constexpr size_t kMaxSamples = 40000;   // tope de seguridad (1 h al muestreo mínimo de 0,1 s)
    // Al superarlos se olvidan los inactivos más antiguos: la memoria no crece sin fin en sesiones largas.
    static constexpr size_t kMaxHosts = 5000;
    static constexpr size_t kMaxProcs = 2000;

    std::unordered_map<ConnKey, LiveConn, ConnKeyHash> live;
    std::unordered_map<IpAddr, HostStats, IpAddrHash> hosts;
    std::unordered_map<int, ProcStats> procs;
    std::deque<ConnEvent> events;
    std::deque<Sample> timeline;
    uint64_t totalOpens = 0;
    int activeTcp = 0, activeUdp = 0, activeHosts = 0, activeProcs = 0;  // totales del último muestreo
    double linger = 4.0;     // segundos que una conexión cerrada sigue visible (en rojo)
    double highlight = 3.0;  // segundos que una conexión nueva se resalta (en verde)

    // Procesa una instantánea; devuelve el número de eventos generados.
    int update(std::vector<Conn>& conns, double now);
    void reset();
    // Reparte los bytes medidos entre conexiones, procesos y hosts. `now`: instante del último muestreo.
    void applyTraffic(const std::vector<TrafficDelta>& deltas, double now);
    Bytes bytes;  // todo el equipo, sin contar localhost
    // Intervalo de muestreo en uso: limita qué periodos se pueden distinguir al buscar conexiones periódicas.
    void setSampling(double seconds, double now);

private:
    ProcStats& proc(const Conn& c);
    bool open(const Conn& c, double now, bool baseline);
    void close(const LiveConn& lc, double now);
    void pushEvent(ConnEvent&& ev, HostStats* h);
    void recount(double now);
    void prune();

    uint64_t nextId_ = 1;
    uint64_t tick_ = 0;
    double lastTs_ = 0;
    bool baselineDone_ = false;
    double sampling_ = 1.0;
    double lastTraffic_ = 0;
    double beaconFrom_ = 0;  // lo anterior se midió con un muestreo más lento y no sirve
};
