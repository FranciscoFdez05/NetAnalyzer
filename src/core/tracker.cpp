#include "core/tracker.h"

#include <algorithm>
#include <cmath>

int HostStats::ratePerMin(double now) const {
    // `opens` está en orden cronológico: búsqueda binaria (se llama al ordenar y en cada fila visible).
    return int(opens.end() - std::lower_bound(opens.begin(), opens.end(), now - 60.0));
}

void Tracker::reset() {
    const double sampling = sampling_;
    *this = Tracker();
    sampling_ = sampling;
}

void Tracker::setSampling(double seconds, double now) {
    if (seconds < sampling_) beaconFrom_ = now;
    sampling_ = seconds;
}

int Tracker::update(std::vector<Conn>& conns, double now) {
    const bool baseline = !baselineDone_;
    ++tick_;
    int newTcp = 0, newUdp = 0, nEvents = 0;

    for (Conn& c : conns) {
        ConnKey k = keyOf(c);
        auto [it, inserted] = live.try_emplace(k);
        if (!inserted && it->second.seenTick == tick_) continue;  // duplicados (p. ej. sockets compartidos)
        if (inserted || it->second.st == LiveConn::St::Closed) {
            if (c.lstr.empty()) c.finalize();  // el texto de las IPs solo se genera para sockets nuevos
            LiveConn& lc = it->second;
            lc = LiveConn{};
            lc.c = c;
            lc.firstSeen = lc.lastSeen = now;
            lc.st = baseline ? LiveConn::St::Active : LiveConn::St::New;
            lc.baseline = baseline;
            lc.seenTick = tick_;
            if (open(c, now, baseline)) {
                ++nEvents;
                (c.proto == Proto::TCP ? newTcp : newUdp)++;
            }
        } else {
            LiveConn& lc = it->second;
            lc.seenTick = tick_;
            lc.c.status = c.status;
            if (c.pid > 0 || lc.c.pid <= 0) {  // conserva el dueño original si pasa a PID 0 (TIME_WAIT)
                lc.c.pid = c.pid;
                if (!c.pname.empty() && lc.c.pname != c.pname) lc.c.pname = c.pname;
            }
            lc.lastSeen = now;
            if (lc.st == LiveConn::St::New && now - lc.firstSeen >= highlight) lc.st = LiveConn::St::Active;
        }
    }

    for (auto it = live.begin(); it != live.end();) {
        LiveConn& lc = it->second;
        if (lc.seenTick == tick_) {
            ++it;
        } else if (lc.st != LiveConn::St::Closed) {
            lc.st = LiveConn::St::Closed;
            lc.closedAt = now;
            close(lc, now);
            ++nEvents;
            ++it;
        } else if (now - lc.closedAt >= linger) {
            it = live.erase(it);
        } else {
            ++it;
        }
    }

    recount(now);
    prune();

    const double dt = lastTs_ > 0 ? now - lastTs_ : 0;
    Sample s{now, newTcp, newUdp, dt > 0 ? newTcp / dt : 0, dt > 0 ? newUdp / dt : 0, activeTcp, activeUdp};
    timeline.push_back(s);
    // Por tiempo y no por número de muestras: con muestreo rápido la ventana de 1 hora también se llena.
    while (timeline.size() > kMaxSamples || (timeline.size() > 2 && timeline[1].ts < now - kTimelineSpan))
        timeline.pop_front();
    lastTs_ = now;
    baselineDone_ = true;
    return nEvents;
}

void Bytes::settle(double dt) {
    in += newIn;
    out += newOut;
    if (dt > 0) {
        // Media exponencial de unos 2 s: los eventos llegan a golpes y sin suavizar la cifra bailaría.
        const double k = 1 - std::exp(-dt / 2);
        rateIn += (double(newIn) / dt - rateIn) * k;
        rateOut += (double(newOut) / dt - rateOut) * k;
        if (rateIn < 1) rateIn = 0;
        if (rateOut < 1) rateOut = 0;
    }
    newIn = newOut = 0;
}

void Tracker::applyTraffic(const std::vector<TrafficDelta>& deltas, double now) {
    const double dt = lastTraffic_ > 0 ? now - lastTraffic_ : 0;
    lastTraffic_ = now;
    // Los sockets UDP de Windows no tienen destino: se reconocen por proceso, puerto local y familia.
    std::unordered_map<uint64_t, LiveConn*> udp;
    auto udpKey = [](int pid, uint16_t port, uint8_t family) {
        return uint64_t(uint32_t(pid)) << 32 | uint64_t(port) << 8 | family;
    };
    if (!deltas.empty())
        for (auto& [k, lc] : live)
            if (lc.c.proto == Proto::UDP && !lc.c.hasRemote()) udp.emplace(udpKey(lc.c.pid, lc.c.lport, lc.c.laddr.family), &lc);

    for (const TrafficDelta& d : deltas) {
        LiveConn* conn = nullptr;
        const IpAddr* remote = nullptr;
        for (const bool swap : {false, true}) {
            const IpAddr &l = swap ? d.b : d.a, &r = swap ? d.a : d.b;
            const uint16_t lp = swap ? d.bport : d.aport, rp = swap ? d.aport : d.bport;
            LiveConn* found = nullptr;
            if (const auto it = live.find({d.proto, l, r, lp, rp, d.proto == Proto::UDP ? d.pid : 0}); it != live.end())
                found = &it->second;
            else if (d.proto == Proto::UDP)
                if (const auto u = udp.find(udpKey(d.pid, lp, l.family)); u != udp.end()) found = u->second;
            if (!found) continue;
            // En localhost los dos extremos son sockets de este equipo: decide el PID.
            if (conn && found->c.pid != d.pid) continue;
            const bool sure = found->c.pid == d.pid;
            conn = found;
            remote = &r;
            if (sure) break;
        }
        if (conn) conn->bytes.add(d);
        const int pid = d.pid > 0 || !conn ? d.pid : conn->c.pid;
        if (const auto p = procs.find(pid); p != procs.end()) p->second.bytes.add(d);
        // Conexión ya olvidada: el remoto es el extremo que figure como host.
        auto h = remote ? hosts.find(*remote) : hosts.find(d.b);
        if (!remote && h == hosts.end()) h = hosts.find(d.a);
        if (h != hosts.end()) h->second.bytes.add(d);
        if (ipScope(d.a) != Scope::Loopback && ipScope(d.b) != Scope::Loopback) bytes.add(d);
    }
    for (auto& [k, lc] : live) lc.bytes.settle(dt);
    for (auto& [ip, h] : hosts) h.bytes.settle(dt);
    for (auto& [pid, p] : procs) p.bytes.settle(dt);
    bytes.settle(dt);
}

ProcStats& Tracker::proc(const Conn& c) {
    ProcStats& p = procs[c.pid];
    p.pid = c.pid;
    if (!c.pname.empty() && p.name != c.pname) p.name = c.pname;
    return p;
}

static std::string joinProcs(const std::set<std::string>& s) {
    std::string out;
    for (const auto& x : s) {
        if (!out.empty()) out += ", ";
        out += x;
    }
    return out;
}

static std::string joinPorts(const std::set<std::pair<int, int>>& s) {
    std::string out;
    int shown = 0;
    for (const auto& [proto, port] : s) {
        if (shown++ == 8) {
            out += ", ...";
            break;
        }
        if (!out.empty()) out += ", ";
        out += protoName(Proto(proto));
        out += ' ';
        out += std::to_string(port);
    }
    return out;
}

bool Tracker::open(const Conn& c, double now, bool baseline) {
    ProcStats& p = proc(c);
    ++p.total;
    p.lastSeen = now;
    ++totalOpens;
    HostStats* h = nullptr;
    ConnEvent ev;
    if (c.hasRemote()) {
        auto [it, inserted] = hosts.try_emplace(c.raddr);
        h = &it->second;
        if (inserted) {
            h->ip = c.raddr;
            h->ipStr = c.rstr;
            h->scope = ipScope(c.raddr);
            h->firstSeen = now;
        }
        ++h->total;
        h->lastSeen = now;
        // PID 0 en Windows = sockets en TIME_WAIT sin dueño: no es un proceso real.
        if (c.pid != 0 &&
            h->procs.insert(c.pname.empty() ? (c.pid > 0 ? std::to_string(c.pid) : "?") : c.pname).second)
            h->procsStr = joinProcs(h->procs);
        if (h->ports.insert({int(c.proto), c.rport}).second) h->portsStr = joinPorts(h->ports);
        p.hosts.insert(c.raddr);
        if (!baseline) {
            if (!h->opens.empty()) {
                const double gap = now - h->opens.back();
                if (gap > 0) {
                    ev.interval = gap;
                    h->intervals.push_back(gap);
                    h->sumIntervals += gap;
                    if (h->intervals.size() > kMaxHistory) {
                        h->sumIntervals -= h->intervals.front();
                        h->intervals.pop_front();
                    }
                    h->minInterval = h->minInterval < 0 ? gap : std::min(h->minInterval, gap);
                    h->maxInterval = std::max(h->maxInterval, gap);
                } else {
                    ev.burst = true;
                }
            }
            h->opens.push_back(now);
            if (h->opens.size() > kMaxHistory) h->opens.pop_front();
            if (h->scope != Scope::Loopback)
                h->beacon = detectBeacon(h->opens, beaconFrom_, std::max(5.0, sampling_ * 5));
        }
    }
    if (baseline) return false;  // lo que ya existía al arrancar no es un evento
    ev.id = nextId_++;
    ev.ts = now;
    ev.open = true;
    ev.c = c;
    pushEvent(std::move(ev), h);
    return true;
}

void Tracker::close(const LiveConn& lc, double now) {
    ConnEvent ev;
    ev.id = nextId_++;
    ev.ts = now;
    ev.open = false;
    ev.c = lc.c;
    ev.duration = lc.age(now);
    ev.baseline = lc.baseline;
    HostStats* h = nullptr;
    if (lc.c.hasRemote()) {
        auto it = hosts.find(lc.c.raddr);
        if (it != hosts.end()) {
            h = &it->second;
            h->lastSeen = now;
        }
    }
    pushEvent(std::move(ev), h);
}

void Tracker::pushEvent(ConnEvent&& ev, HostStats* h) {
    if (h) {
        h->events.push_back(ev);
        if (h->events.size() > kMaxHostEvents) h->events.pop_front();
    }
    events.push_back(std::move(ev));
    if (events.size() > kMaxEvents) events.pop_front();
}

void Tracker::recount(double now) {
    for (auto& [ip, h] : hosts) h.active = h.activeTcp = h.activeUdp = 0;
    for (auto& [pid, p] : procs) p.activeTcp = p.activeUdp = p.listening = 0;
    for (auto& [k, lc] : live) {
        if (lc.st == LiveConn::St::Closed) continue;
        const Conn& c = lc.c;
        ProcStats& p = proc(c);
        p.lastSeen = now;
        (c.proto == Proto::TCP ? p.activeTcp : p.activeUdp)++;
        if (!c.hasRemote()) {
            ++p.listening;
            continue;
        }
        auto it = hosts.find(c.raddr);
        if (it == hosts.end()) continue;
        ++it->second.active;
        (c.proto == Proto::TCP ? it->second.activeTcp : it->second.activeUdp)++;
    }
    activeTcp = activeUdp = activeHosts = activeProcs = 0;
    for (const auto& [ip, h] : hosts) activeHosts += h.active > 0;
    for (const auto& [pid, p] : procs) {
        activeTcp += p.activeTcp;
        activeUdp += p.activeUdp;
        activeProcs += p.activeTcp + p.activeUdp > 0;
    }
}

// Si el mapa supera `max`, elimina los inactivos más antiguos hasta dejarlo al 90 %.
template <typename Map, typename Active>
static void pruneOldest(Map& map, size_t max, Active active) {
    if (map.size() <= max) return;
    std::vector<std::pair<double, typename Map::key_type>> idle;
    for (const auto& [key, v] : map)
        if (!active(v)) idle.push_back({v.lastSeen, key});
    const size_t n = std::min(idle.size(), map.size() - max * 9 / 10);
    std::partial_sort(idle.begin(), idle.begin() + std::ptrdiff_t(n), idle.end());
    for (size_t i = 0; i < n; ++i) map.erase(idle[i].second);
}

void Tracker::prune() {
    pruneOldest(hosts, kMaxHosts, [](const HostStats& h) { return h.active > 0; });
    pruneOldest(procs, kMaxProcs, [](const ProcStats& p) { return p.activeTcp + p.activeUdp > 0; });
}

Series buildSeries(const std::deque<Sample>& timeline, double from, double to, size_t maxPoints) {
    Series out;
    auto it = std::lower_bound(timeline.begin(), timeline.end(), from,
                               [](const Sample& s, double t) { return s.ts < t; });
    if (it != timeline.begin()) --it;
    const size_t n = size_t(timeline.end() - it);
    const double width = n > maxPoints && to > from ? (to - from) / double(maxPoints) : 0;
    double bucket = 0;
    for (; it != timeline.end(); ++it) {
        const Sample& s = *it;
        const double b = width > 0 ? std::floor(s.ts / width) : 0;  // tramos fijos: la gráfica no "tiembla"
        if (width <= 0 || out.ts.empty() || b != bucket) {
            bucket = b;
            out.ts.push_back(s.ts);
            out.rateTcp.push_back(s.rateTcp);
            out.rateUdp.push_back(s.rateUdp);
            out.activeTcp.push_back(s.activeTcp);
            out.activeUdp.push_back(s.activeUdp);
        } else {
            out.ts.back() = s.ts;
            out.rateTcp.back() = std::max(out.rateTcp.back(), s.rateTcp);
            out.rateUdp.back() = std::max(out.rateUdp.back(), s.rateUdp);
            out.activeTcp.back() = std::max(out.activeTcp.back(), double(s.activeTcp));
            out.activeUdp.back() = std::max(out.activeUdp.back(), double(s.activeUdp));
        }
        if (s.ts >= from) {
            out.maxRate = std::max({out.maxRate, s.rateTcp, s.rateUdp});
            out.maxActive = std::max({out.maxActive, double(s.activeTcp), double(s.activeUdp)});
        }
    }
    return out;
}
