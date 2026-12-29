#include "core/flow.h"

#include <algorithm>

#include "core/tls.h"

namespace {

uint16_t be16(const uint8_t* p) { return uint16_t(p[0] << 8 | p[1]); }
uint32_t be32(const uint8_t* p) { return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3]; }

// Los números de secuencia dan la vuelta a los 4 GB: se comparan por diferencia.
int32_t seqDiff(uint32_t a, uint32_t b) { return int32_t(a - b); }

ConnKey pairKey(Proto proto, const IpAddr& a, uint16_t ap, const IpAddr& b, uint16_t bp) {
    const bool swap = b < a || (a == b && bp < ap);
    return swap ? ConnKey{proto, b, a, bp, ap, 0} : ConnKey{proto, a, b, ap, bp, 0};
}

IpAddr unmapped(const IpAddr& a) { return a.isV4Mapped() ? IpAddr::fromV4(a.b.data() + 12) : a; }

bool parseIp(const uint8_t* p, size_t n, Packet& out) {
    if (n < 20) return false;
    int proto;
    if (p[0] >> 4 == 4) {
        const size_t head = size_t(p[0] & 15) * 4;
        size_t total = be16(p + 2);
        if (total == 0) total = n;  // la tarjeta trocea el envío: la longitud aún no está puesta
        if (head < 20 || total < head || n < head) return false;
        if (be16(p + 6) & 0x3fff) return false;  // fragmentos: no se recomponen
        proto = p[9];
        out.src = IpAddr::fromV4(p + 12);
        out.dst = IpAddr::fromV4(p + 16);
        n = std::min(n, total) - head;
        p += head;
    } else if (p[0] >> 4 == 6) {
        if (n < 40) return false;
        const size_t len = be16(p + 4);
        proto = p[6];
        out.src = IpAddr::fromV6(p + 8);
        out.dst = IpAddr::fromV6(p + 24);
        n -= 40;
        if (len) n = std::min(n, len);
        p += 40;
        while (proto == 0 || proto == 43 || proto == 60) {  // cabeceras de extensión
            if (n < 8) return false;
            const size_t ext = (size_t(p[1]) + 1) * 8;
            if (n < ext) return false;
            proto = p[0];
            p += ext;
            n -= ext;
        }
    } else {
        return false;
    }
    if (proto == 17) {
        if (n < 8) return false;
        out.proto = Proto::UDP;
        out.data = p + 8;
        out.len = n - 8;
        if (const size_t len = be16(p + 4); len >= 8) out.len = std::min(out.len, len - 8);
    } else if (proto == 6) {
        if (n < 20) return false;
        const size_t head = size_t(p[12] >> 4) * 4;
        if (head < 20 || head > n) return false;
        out.proto = Proto::TCP;
        out.seq = be32(p + 4);
        out.ack = be32(p + 8);
        out.flags = p[13];
        out.data = p + head;
        out.len = n - head;
    } else {
        return false;
    }
    out.sport = be16(p);
    out.dport = be16(p + 2);
    return true;
}

bool isHttpStart(const std::string& d) {
    static const char* kMethods[] = {"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "PROPFIND ", "M-SEARCH ", "NOTIFY "};
    for (const char* m : kMethods)
        if (d.compare(0, std::strlen(m), m) == 0) return true;
    return false;
}

std::string httpTitle(const std::string& d) {
    const size_t sp = d.find(' '), end = d.find(' ', sp + 1), eol = d.find("\r\n");
    if (end == std::string::npos || eol == std::string::npos || end > eol) return {};
    const std::string target = d.substr(sp + 1, end - sp - 1);
    std::string host;
    if (target[0] == '/') {
        const std::string head = toLower(d.substr(0, std::min(d.find("\r\n\r\n"), size_t(16384))));
        if (const size_t h = head.find("\r\nhost:"); h != std::string::npos) {
            const size_t from = head.find_first_not_of(' ', h + 7), to = head.find("\r\n", h + 7);
            if (from != std::string::npos) host = head.substr(from, to == std::string::npos ? to : to - from);
        }
    }
    return d.substr(0, sp + 1) + host + target;
}

bool printable(const std::string& s) {
    return std::all_of(s.begin(), s.end(), [](char c) { return (c >= 32 && c != 127) || c == '\r' || c == '\n' || c == '\t'; });
}

}  // namespace

bool parsePacket(int link, const uint8_t* p, size_t n, Packet& out) {
    size_t skip = 0;
    switch (link) {
        case 0: case 108: skip = 4; break;             // loopback (NULL / LOOP)
        case 12: case 14: case 101: case 228: case 229: break;  // IP sin cabecera de enlace
        case 113: skip = 16; break;                    // Linux "cooked"
        case 276: skip = 20; break;
        case 1: {                                      // Ethernet, con etiquetas VLAN
            skip = 14;
            if (n < skip) return false;
            uint16_t type = be16(p + 12);
            while ((type == 0x8100 || type == 0x88a8) && n >= skip + 4) {
                type = be16(p + skip + 2);
                skip += 4;
            }
            if (type != 0x0800 && type != 0x86dd) return false;
            break;
        }
        default: return false;
    }
    return n > skip && parseIp(p + skip, n - skip, out);
}

std::string dnsQuestion(const std::string& m) {
    if (m.size() < 17 || uint8_t(m[4]) != 0 || uint8_t(m[5]) == 0) return {};
    std::string name;
    size_t i = 12;
    while (i < m.size() && m[i]) {
        const size_t len = uint8_t(m[i]);
        if (len > 63 || i + 1 + len >= m.size()) return {};
        if (!name.empty()) name += '.';
        name.append(m, i + 1, len);
        i += len + 1;
    }
    if (i + 2 >= m.size() || name.empty() || !printable(name)) return {};
    const int type = uint8_t(m[i + 1]) << 8 | uint8_t(m[i + 2]);
    const char* t = type == 1 ? "A" : type == 28 ? "AAAA" : type == 5 ? "CNAME" : type == 15 ? "MX" : type == 16 ? "TXT"
                    : type == 12 ? "PTR" : type == 33 ? "SRV" : type == 65 ? "HTTPS" : type == 2 ? "NS" : "";
    return name + (*t ? std::string(" ") + t : "");
}

bool classifyFlow(Flow& f) {
    const std::string &c = f.data[0], &s = f.data[1];
    if (f.proto == Proto::UDP) {
        const uint16_t port = f.port[1];
        if (port == 53 || port == 5353 || port == 5355) {
            f.kind = port == 53 ? "DNS" : port == 5353 ? "mDNS" : "LLMNR";
            f.title = dnsQuestion(c.empty() ? s : c);
        } else if (isHttpStart(c)) {
            f.kind = "SSDP";
        } else if ((port == 443 || port == 80) && !c.empty()) {
            f.kind = "QUIC";
        }
        return true;
    }
    if (c.empty() && s.size() < 16) return false;
    if (isHttpStart(c)) {
        f.kind = "HTTP";
        f.title = httpTitle(c);
        return !f.title.empty() || c.size() > 16384;
    }
    if (c.compare(0, 14, "PRI * HTTP/2.0") == 0) {
        f.kind = "HTTP/2";
        return true;
    }
    if (looksLikeTls(c) || looksLikeTls(s)) {
        f.kind = "TLS";
        ClientHello h;
        if (parseClientHello(c, h)) {
            f.title = h.sni;
            f.random = h.random;
            return true;
        }
        return f.midstream || c.size() > 32768;
    }
    if (s.compare(0, 4, "SSH-") == 0 || c.compare(0, 4, "SSH-") == 0) {
        f.kind = "SSH";
        return true;
    }
    return c.size() + s.size() > 256;
}

// ------------------------------------------------------------------ almacén

void FlowStore::add(const Packet& pk) {
    std::lock_guard<std::mutex> lk(mutex_);
    const ConnKey key = pairKey(pk.proto, pk.src, pk.sport, pk.dst, pk.dport);
    const bool syn = pk.proto == Proto::TCP && (pk.flags & Packet::Syn);
    const bool opening = syn && !(pk.flags & Packet::Ack);
    State* s = nullptr;
    if (const auto it = index_.find(key); it != index_.end())
        if (const auto f = flows_.find(it->second); f != flows_.end()) s = f->second.get();
    // El mismo par de puertos vuelve a usarse: es otra conversación.
    if (s && opening && (!s->syn[0] || s->isn[0] != pk.seq || s->f.addr[0] != pk.src || s->f.port[0] != pk.sport)) s = nullptr;
    if (!s) {
        // Un byte suelto en una conexión ya abierta es un "¿sigues ahí?" (keep-alive), no contenido.
        if (pk.proto == Proto::TCP && !syn && pk.len <= 1) return;
        auto st = std::make_unique<State>();
        Flow& f = st->f;
        f.id = nextId_++;
        f.proto = pk.proto;
        f.first = pk.ts;
        // Cliente: quien abre. Si no se vio la apertura, el servidor suele tener el puerto más bajo.
        const bool srcIsClient = opening || (!syn && pk.sport >= pk.dport);
        const int src = srcIsClient ? 0 : 1;
        f.addr[src] = pk.src;
        f.port[src] = pk.sport;
        f.addr[1 - src] = pk.dst;
        f.port[1 - src] = pk.dport;
        f.midstream = pk.proto == Proto::TCP && !opening;
        s = st.get();
        index_[key] = f.id;
        flows_[f.id] = std::move(st);
    }
    Flow& f = s->f;
    const int dir = pk.src == f.addr[0] && pk.sport == f.port[0] ? 0 : 1;
    // El mismo paquete puede verse en dos interfaces (puentes, máquinas virtuales): vale la primera.
    if (s->dev[dir] < 0) s->dev[dir] = pk.dev;
    if (s->dev[dir] != pk.dev) return;
    f.last = pk.ts;
    ++f.packets[dir];
    if (pk.proto == Proto::TCP) {
        tcp(*s, dir, pk);
    } else if (pk.len) {
        f.bytes[dir] += pk.len;
        store(*s, dir, pk.data, pk.len, pk.ts, false);
    }
    if (!s->classified && f.data[0].size() + f.data[1].size() > s->classifiedAt) {
        s->classifiedAt = f.data[0].size() + f.data[1].size();
        s->classified = classifyFlow(f);
    }
    if (flows_.size() > kMaxFlows || total_ > kMaxTotal) evict();
    ++generation_;
}

void FlowStore::tcp(State& s, int dir, const Packet& p) {
    Flow& f = s.f;
    uint32_t seq = p.seq;
    if (p.flags & Packet::Syn) {
        if (dir == 0) s.synTs = p.ts;
        else if (s.synTs > 0 && f.rtt < 0) f.rtt = p.ts - s.synTs;
        s.syn[dir] = s.synced[dir] = true;
        s.isn[dir] = seq;
        if (f.data[dir].empty()) s.next[dir] = seq + 1;
        ++seq;
    }
    if (!s.synced[dir]) {
        s.synced[dir] = true;
        s.next[dir] = p.len == 1 ? seq + 1 : seq;  // un keep-alive repite el último byte
    }
    if (p.len) {
        const uint8_t* data = p.data;
        size_t len = p.len;
        int32_t d = seqDiff(seq, s.next[dir]);
        if (d < 0) {  // repetido, entero o en parte
            const size_t old = size_t(-int64_t(d));
            const bool keepAlive = len == 1 && old == 1;
            if (!keepAlive) ++f.retransmitted;
            if (old >= len) len = 0;
            else {
                data += old;
                len -= old;
                d = 0;
            }
        }
        if (len && d == 0) {
            f.bytes[dir] += len;
            s.next[dir] += uint32_t(len);
            store(s, dir, data, len, p.ts, true);
            drain(s, dir, p.ts);
        } else if (len) {
            std::string& slot = s.ooo[dir][seq];
            if (slot.size() < len) {
                s.oooBytes[dir] += len - slot.size();
                slot.assign(reinterpret_cast<const char*>(data), len);
            }
            if (s.oooBytes[dir] > (1 << 20) || s.ooo[dir].size() > 1000) skipGap(s, dir, p.ts);
        }
    }
    // El otro extremo confirma datos que aquí no se vieron: ya no van a llegar, la captura los perdió.
    if ((p.flags & Packet::Ack) && s.synced[1 - dir] && !s.ooo[1 - dir].empty() &&
        seqDiff(p.ack, s.ooo[1 - dir].begin()->first) > 0)
        skipGap(s, 1 - dir, p.ts);
    if (p.flags & Packet::Rst) f.closed = f.reset = true;
    if (p.flags & Packet::Fin) f.closed = true;
}

// Incorpora lo que llegó adelantado y ya encaja.
void FlowStore::drain(State& s, int dir, double ts) {
    auto& q = s.ooo[dir];
    for (;;) {
        // El mapa ordena sin signo; con pocos elementos en espera basta buscar el que encaja.
        auto it = std::find_if(q.begin(), q.end(), [&](const auto& e) { return seqDiff(e.first, s.next[dir]) <= 0; });
        if (it == q.end()) return;
        const std::string seg = std::move(it->second);
        const size_t old = size_t(-int64_t(seqDiff(it->first, s.next[dir])));
        q.erase(it);
        s.oooBytes[dir] -= seg.size();
        if (old >= seg.size()) continue;
        const size_t len = seg.size() - old;
        s.f.bytes[dir] += len;
        s.next[dir] += uint32_t(len);
        store(s, dir, reinterpret_cast<const uint8_t*>(seg.data()) + old, len, ts, true);
    }
}

void FlowStore::skipGap(State& s, int dir, double ts) {
    auto& q = s.ooo[dir];
    if (q.empty()) return;
    const auto it = std::min_element(q.begin(), q.end(), [&](const auto& a, const auto& b) {
        return seqDiff(a.first, s.next[dir]) < seqDiff(b.first, s.next[dir]);
    });
    s.f.gapAt[dir] = std::min(s.f.gapAt[dir], s.f.data[dir].size());
    s.next[dir] = it->first;
    drain(s, dir, ts);
}

void FlowStore::store(State& s, int dir, const uint8_t* data, size_t len, double ts, bool merge) {
    Flow& f = s.f;
    std::string& d = f.data[dir];
    const size_t cap = f.proto == Proto::UDP && f.port[1] == 443 ? kMaxQuicSide : kMaxPerSide;
    const size_t room = d.size() < cap ? cap - d.size() : 0;
    if (len > room) {
        f.truncated = true;
        len = room;
    }
    if (!len) return;
    if (merge && !f.chunks.empty() && f.chunks.back().dir == dir && ts - f.chunks.back().ts < 1) f.chunks.back().len += len;
    else f.chunks.push_back({ts, uint8_t(dir), d.size(), len});
    d.append(reinterpret_cast<const char*>(data), len);
    total_ += len;
}

void FlowStore::evict() {
    std::vector<std::pair<double, uint64_t>> byAge;
    for (const auto& [id, s] : flows_)
        if (id != keep_) byAge.push_back({s->f.last, id});
    std::sort(byAge.begin(), byAge.end());
    // De una vez hasta el 90 %, para no repetirlo con cada paquete.
    for (const auto& [ts, id] : byAge) {
        if (flows_.size() <= kMaxFlows * 9 / 10 && total_ <= kMaxTotal / 10 * 9) break;
        const auto it = flows_.find(id);
        const Flow& f = it->second->f;
        total_ -= f.data[0].size() + f.data[1].size();
        const auto ix = index_.find(pairKey(f.proto, f.addr[0], f.port[0], f.addr[1], f.port[1]));
        if (ix != index_.end() && ix->second == id) index_.erase(ix);
        flows_.erase(it);
    }
}

std::vector<FlowInfo> FlowStore::list(const KeyLog* keys) const {
    std::vector<FlowInfo> out;
    std::lock_guard<std::mutex> lk(mutex_);
    out.reserve(flows_.size());
    for (const auto& [id, s] : flows_) {
        const Flow& f = s->f;
        FlowInfo i;
        i.id = id;
        i.proto = f.proto;
        for (int d = 0; d < 2; ++d) {
            i.addr[d] = f.addr[d];
            i.port[d] = f.port[d];
            i.bytes[d] = f.bytes[d];
        }
        i.first = f.first;
        i.last = f.last;
        i.midstream = f.midstream;
        i.closed = f.closed;
        i.hasKey = keys && !f.random.empty() && keys->has(f.random);
        i.kind = f.kind;
        i.title = f.title;
        i.pid = f.pid;
        i.pname = f.pname;
        out.push_back(std::move(i));
    }
    return out;
}

std::shared_ptr<const Flow> FlowStore::get(uint64_t id) const {
    std::lock_guard<std::mutex> lk(mutex_);
    const auto it = flows_.find(id);
    return it == flows_.end() ? nullptr : std::make_shared<const Flow>(it->second->f);
}

uint64_t FlowStore::find(const Conn& c) const {
    if (!c.hasRemote()) return 0;
    std::lock_guard<std::mutex> lk(mutex_);
    const auto it = index_.find(pairKey(c.proto, unmapped(c.laddr), c.lport, unmapped(c.raddr), c.rport));
    return it == index_.end() ? 0 : it->second;
}

void FlowStore::setOwner(uint64_t id, int pid, const std::string& name) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (const auto it = flows_.find(id); it != flows_.end()) {
        it->second->f.pid = pid;
        it->second->f.pname = name;
    }
}

void FlowStore::flip(uint64_t id) {
    std::lock_guard<std::mutex> lk(mutex_);
    const auto it = flows_.find(id);
    if (it == flows_.end() || !it->second->f.midstream) return;
    State& s = *it->second;
    Flow& f = s.f;
    std::swap(f.addr[0], f.addr[1]);
    std::swap(f.port[0], f.port[1]);
    std::swap(f.packets[0], f.packets[1]);
    std::swap(f.bytes[0], f.bytes[1]);
    std::swap(f.gapAt[0], f.gapAt[1]);
    std::swap(f.data[0], f.data[1]);
    for (Chunk& c : f.chunks) c.dir ^= 1;
    std::swap(s.synced[0], s.synced[1]);
    std::swap(s.next[0], s.next[1]);
    std::swap(s.isn[0], s.isn[1]);
    std::swap(s.syn[0], s.syn[1]);
    std::swap(s.ooo[0], s.ooo[1]);
    std::swap(s.oooBytes[0], s.oooBytes[1]);
    std::swap(s.dev[0], s.dev[1]);
    ++generation_;
}

void FlowStore::setTitle(uint64_t id, const std::string& kind, const std::string& title) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (const auto it = flows_.find(id); it != flows_.end()) {
        it->second->f.kind = kind;
        it->second->f.title = title;
        ++generation_;
    }
}

void FlowStore::clear() {
    std::lock_guard<std::mutex> lk(mutex_);
    index_.clear();
    flows_.clear();
    total_ = 0;
    ++generation_;
}

size_t FlowStore::totalBytes() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return total_;
}
