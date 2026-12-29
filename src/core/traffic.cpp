#include "core/traffic.h"

#include <cstring>

bool parseTrafficEvent(unsigned id, const uint8_t* data, size_t size, TrafficDelta& out) {
    bool v6 = false, send = false;
    switch (id) {
        case 10: send = true; break;                             // TCPv4 enviado
        case 11: break;                                          // TCPv4 recibido
        case 26: send = v6 = true; break;                        // TCPv6
        case 27: v6 = true; break;
        case 42: send = true; out.proto = Proto::UDP; break;     // UDPv4
        case 43: out.proto = Proto::UDP; break;
        case 58: send = v6 = true; out.proto = Proto::UDP; break;  // UDPv6
        case 59: v6 = true; out.proto = Proto::UDP; break;
        default: return false;
    }
    if (id < 42) out.proto = Proto::TCP;
    // PID u32, tamaño u32, destino, origen, puerto destino, puerto origen (direcciones y puertos en orden de red).
    const size_t addr = v6 ? 16 : 4;
    if (size < 8 + addr * 2 + 4) return false;
    uint32_t pid, bytes;
    std::memcpy(&pid, data, 4);
    std::memcpy(&bytes, data + 4, 4);
    const uint8_t *dst = data + 8, *src = dst + addr, *ports = src + addr;
    out.pid = int(pid);
    out.a = v6 ? IpAddr::fromV6(src) : IpAddr::fromV4(src);
    out.b = v6 ? IpAddr::fromV6(dst) : IpAddr::fromV4(dst);
    out.bport = uint16_t(ports[0] << 8 | ports[1]);
    out.aport = uint16_t(ports[2] << 8 | ports[3]);
    out.in = send ? 0 : bytes;
    out.out = send ? bytes : 0;
    return true;
}

void TrafficMonitor::add(const TrafficDelta& d) {
    const ConnKey key{d.proto, d.a, d.b, d.aport, d.bport, d.pid};
    std::lock_guard<std::mutex> lk(mutex_);
    auto it = pending_.find(key);
    if (it == pending_.end()) {
        if (pending_.size() < kMaxPending) pending_.emplace(key, d);
        return;
    }
    it->second.in += d.in;
    it->second.out += d.out;
}

std::vector<TrafficDelta> TrafficMonitor::take() {
    std::unordered_map<ConnKey, TrafficDelta, ConnKeyHash> all;
    {
        std::lock_guard<std::mutex> lk(mutex_);
        all.swap(pending_);
    }
    std::vector<TrafficDelta> out;
    out.reserve(all.size());
    for (auto& [k, d] : all) out.push_back(d);
    return out;
}
