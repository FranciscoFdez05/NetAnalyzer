#include "core/httpview.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <map>

#include "core/common.h"
#include "core/flow.h"
#include "core/inflate.h"

namespace {

constexpr size_t kMaxInflated = 16 << 20;   // por mensaje: un cuerpo pequeño puede descomprimirse en gigas
constexpr size_t kMaxInflatedAll = 64 << 20;  // por conexión

// Instante en el que llegó el byte `pos` de un sentido.
class Clock {
public:
    explicit Clock(const std::vector<Chunk>& chunks) {
        for (const Chunk& c : chunks) byDir_[c.dir & 1].push_back(&c);
    }
    double at(int dir, size_t pos) const {
        const auto& v = byDir_[dir];
        const auto it = std::upper_bound(v.begin(), v.end(), pos, [](size_t p, const Chunk* c) { return p < c->off + c->len; });
        return v.empty() ? 0 : it == v.end() ? v.back()->ts : (*it)->ts;
    }

private:
    std::vector<const Chunk*> byDir_[2];
};

std::string trim(const std::string& s) {
    const size_t a = s.find_first_not_of(" \t"), b = s.find_last_not_of(" \t");
    return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}

void decodeBody(HttpMessage& m, size_t& budget) {
    m.wireBody = m.wireBody ? m.wireBody : m.body.size();
    const std::string enc = toLower(trim(m.header("content-encoding")));
    if (enc.empty() || enc == "identity" || m.body.empty()) return;
    if (enc != "gzip" && enc != "x-gzip" && enc != "deflate") {
        m.note = "comprimido con " + enc + ": no se puede mostrar en claro";
        return;
    }
    std::string plain;
    const size_t limit = std::min(kMaxInflated, budget);
    const bool ok = inflateAny(m.body, plain, limit);
    if (!ok && plain.empty()) {
        m.note = enc + ": no se pudo descomprimir";
        return;
    }
    budget -= std::min(budget, plain.size());
    m.note = enc + (ok ? " descomprimido" : plain.size() >= limit ? " descomprimido en parte (demasiado grande)" : " descomprimido en parte");
    m.body = std::move(plain);
}

// ---- HTTP/1.x

// Lee líneas iniciales y cabeceras. false si faltan datos o no es HTTP.
bool readHead(const std::string& d, size_t& at, HttpMessage& m) {
    while (d.compare(at, 2, "\r\n") == 0) at += 2;
    const size_t end = d.find("\r\n\r\n", at);
    if (end == std::string::npos || end - at > (1 << 20)) return false;
    size_t eol = d.find("\r\n", at);
    m.line = d.substr(at, eol - at);
    while (eol < end) {
        const size_t from = eol + 2;
        eol = std::min(d.find("\r\n", from), end);
        const size_t colon = d.find(':', from);
        if (colon == std::string::npos || colon >= eol) continue;
        m.headers.push_back({d.substr(from, colon - from), trim(d.substr(colon + 1, eol - colon - 1))});
    }
    m.present = true;
    at = end + 4;
    return true;
}

// Lee el cuerpo desde `at`. `untilClose`: si no se indica el tamaño, llega hasta el final de la conexión.
void readBody(const std::string& d, size_t& at, HttpMessage& m, bool none, bool untilClose) {
    if (none) {
        m.complete = true;
        return;
    }
    const size_t from = at;
    if (toLower(m.header("transfer-encoding")).find("chunked") != std::string::npos) {
        for (;;) {
            const size_t eol = d.find("\r\n", at);
            if (eol == std::string::npos) break;
            char* stop = nullptr;
            const std::string num = d.substr(at, std::min<size_t>(eol - at, 16));
            const unsigned long long n = std::strtoull(num.c_str(), &stop, 16);
            if (stop == num.c_str()) break;
            const size_t data = eol + 2;
            if (n == 0) {  // puede haber cabeceras finales antes de la línea vacía
                if (d.compare(data, 2, "\r\n") == 0) at = data + 2;
                else if (const size_t end = d.find("\r\n\r\n", data); end != std::string::npos) at = end + 4;
                else break;
                m.complete = true;
                m.wireBody = at - from;
                return;
            }
            if (n > d.size() - data) {
                m.body.append(d, data, std::string::npos);
                break;
            }
            m.body.append(d, data, size_t(n));
            at = data + size_t(n);
            if (at + 2 > d.size()) break;
            at += 2;
        }
        m.wireBody = d.size() - from;
        at = d.size();
        return;
    }
    const std::string length = m.header("content-length");
    if (length.empty()) {
        if (untilClose) {
            m.body = d.substr(at);
            at = d.size();
        }
        m.complete = true;
        return;
    }
    const unsigned long long n = std::strtoull(length.c_str(), nullptr, 10);
    m.complete = n <= d.size() - at;
    const size_t take = m.complete ? size_t(n) : d.size() - at;
    m.body = d.substr(at, take);
    at += take;
}

bool isRequestLine(const std::string& s) {
    const size_t sp = s.find(' ');
    return sp != std::string::npos && sp > 0 && sp < 20 && s.find(" HTTP/1.") != std::string::npos &&
           std::all_of(s.begin(), s.begin() + long(sp), [](char c) { return (c >= 'A' && c <= 'Z') || c == '-'; });
}

std::vector<HttpExchange> parseHttp1(const std::string (&data)[2], const Clock& clock, size_t& budget) {
    std::vector<HttpExchange> out;
    size_t at = 0;
    while (at < data[0].size()) {
        const size_t from = at;
        HttpExchange x;
        if (!readHead(data[0], at, x.req) || !isRequestLine(x.req.line)) break;
        x.ts = clock.at(0, from);
        const size_t sp = x.req.line.find(' '), sp2 = x.req.line.rfind(' ');
        x.method = x.req.line.substr(0, sp);
        const std::string target = sp2 > sp ? x.req.line.substr(sp + 1, sp2 - sp - 1) : "";
        x.url = target.compare(0, 1, "/") == 0 ? x.req.header("host") + target : target;
        readBody(data[0], at, x.req, false, false);
        decodeBody(x.req, budget);
        const bool tunnel = x.method == "CONNECT" || !x.req.header("upgrade").empty();
        out.push_back(std::move(x));
        if (tunnel) break;  // lo que siga puede no ser HTTP; en "Texto" se ve todo
    }
    at = 0;
    for (size_t i = 0; at < data[1].size();) {
        const size_t from = at;
        HttpMessage m;
        if (!readHead(data[1], at, m) || m.line.compare(0, 7, "HTTP/1.") != 0) break;
        const int status = std::atoi(m.line.c_str() + std::min<size_t>(9, m.line.size()));
        if (status >= 100 && status < 200 && status != 101) continue;  // provisional: la definitiva viene después
        if (i == out.size()) {  // respuesta sin petición: se perdió o la captura empezó tarde
            out.push_back({});
            out.back().ts = clock.at(1, from);
        }
        HttpExchange& x = out[i++];
        const bool none = x.method == "HEAD" || status == 204 || status == 304 || status == 101 || (x.method == "CONNECT" && status / 100 == 2);
        readBody(data[1], at, m, none, true);
        decodeBody(m, budget);
        x.resp = std::move(m);
        x.status = status;
        x.tsEnd = clock.at(1, at ? at - 1 : 0);
        if (status == 101 || (x.method == "CONNECT" && status / 100 == 2)) break;
    }
    return out;
}

// ---- HPACK

const uint8_t kHuffLen[257] = {
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28,
    28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8,
    15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13,
    14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22,
    23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22,
    23, 23, 20, 22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25,
    24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30};

// El código de RFC 7541 es canónico: basta con las longitudes para reconstruirlo.
struct HuffTable {
    uint32_t first[31] = {0};   // primer código de cada longitud
    uint32_t count[31] = {0};
    uint32_t offset[31] = {0};
    uint16_t symbols[257] = {0};
    HuffTable() {
        for (const uint8_t l : kHuffLen) ++count[l];
        uint32_t code = 0, off = 0;
        for (int l = 1; l <= 30; ++l) {
            code <<= 1;
            first[l] = code;
            offset[l] = off;
            code += count[l];
            off += count[l];
        }
        uint32_t next[31];
        std::copy(std::begin(offset), std::end(offset), next);
        for (int s = 0; s < 257; ++s) symbols[next[kHuffLen[s]]++] = uint16_t(s);
    }
};

bool huffDecode(const std::string& in, std::string& out) {
    static const HuffTable t;
    uint32_t code = 0;
    int len = 0;
    for (const char ch : in) {
        for (int bit = 7; bit >= 0; --bit) {
            code = code << 1 | (uint32_t(uint8_t(ch)) >> bit & 1);
            if (++len > 30) return false;
            if (code >= t.first[len] && code - t.first[len] < t.count[len]) {
                const uint16_t s = t.symbols[t.offset[len] + code - t.first[len]];
                if (s == 256) return false;
                out += char(s);
                code = 0;
                len = 0;
            }
        }
    }
    return len < 8 && code == (1u << len) - 1;  // relleno: el principio del código de fin, todo unos
}

const std::pair<const char*, const char*> kStatic[] = {
    {":authority", ""}, {":method", "GET"}, {":method", "POST"}, {":path", "/"}, {":path", "/index.html"},
    {":scheme", "http"}, {":scheme", "https"}, {":status", "200"}, {":status", "204"}, {":status", "206"},
    {":status", "304"}, {":status", "400"}, {":status", "404"}, {":status", "500"}, {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"}, {"accept-language", ""}, {"accept-ranges", ""}, {"accept", ""},
    {"access-control-allow-origin", ""}, {"age", ""}, {"allow", ""}, {"authorization", ""},
    {"cache-control", ""}, {"content-disposition", ""}, {"content-encoding", ""}, {"content-language", ""},
    {"content-length", ""}, {"content-location", ""}, {"content-range", ""}, {"content-type", ""},
    {"cookie", ""}, {"date", ""}, {"etag", ""}, {"expect", ""}, {"expires", ""}, {"from", ""}, {"host", ""},
    {"if-match", ""}, {"if-modified-since", ""}, {"if-none-match", ""}, {"if-range", ""},
    {"if-unmodified-since", ""}, {"last-modified", ""}, {"link", ""}, {"location", ""}, {"max-forwards", ""},
    {"proxy-authenticate", ""}, {"proxy-authorization", ""}, {"range", ""}, {"referer", ""}, {"refresh", ""},
    {"retry-after", ""}, {"server", ""}, {"set-cookie", ""}, {"strict-transport-security", ""},
    {"transfer-encoding", ""}, {"user-agent", ""}, {"vary", ""}, {"via", ""}, {"www-authenticate", ""}};
constexpr size_t kStaticCount = sizeof kStatic / sizeof *kStatic;

bool readInt(const std::string& b, size_t& at, int prefix, size_t& out) {
    if (at >= b.size()) return false;
    const size_t mask = (size_t(1) << prefix) - 1;
    out = uint8_t(b[at++]) & mask;
    if (out < mask) return true;
    for (int shift = 0; shift < 28; shift += 7) {
        if (at >= b.size()) return false;
        const uint8_t c = uint8_t(b[at++]);
        out += size_t(c & 127) << shift;
        if (!(c & 128)) return true;
    }
    return false;
}

bool readString(const std::string& b, size_t& at, std::string& out) {
    const bool huff = at < b.size() && (b[at] & 0x80);
    size_t len;
    if (!readInt(b, at, 7, len) || len > b.size() - at) return false;
    const std::string raw = b.substr(at, len);
    at += len;
    out.clear();
    if (!huff) out = raw;
    return !huff || huffDecode(raw, out);
}

// ---- HTTP/2

const char kPreface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

std::string pseudo(HttpHeaders& h, const std::string& name) {
    for (const auto& [k, v] : h)
        if (k == name) return v;
    return {};
}

std::vector<HttpExchange> parseHttp2(const std::string (&data)[2], const Clock& clock, size_t& budget) {
    std::map<uint32_t, HttpExchange> streams;
    for (int d = 0; d < 2; ++d) {
        const std::string& s = data[d];
        size_t at = d == 0 ? sizeof kPreface - 1 : 0;
        Hpack hpack;
        std::string block;
        uint32_t blockStream = 0;
        bool blockEnds = false, blockPromise = false;
        auto u = [&s](size_t i) { return uint32_t(uint8_t(s[i])); };
        auto endOf = [&](HttpExchange& x) {
            (d == 0 ? x.req : x.resp).complete = true;
            if (d == 1) x.tsEnd = clock.at(1, at - 1);
        };
        while (at + 9 <= s.size()) {
            const size_t len = u(at) << 16 | u(at + 1) << 8 | u(at + 2);
            const uint32_t type = u(at + 3), flags = u(at + 4);
            const uint32_t id = (u(at + 5) << 24 | u(at + 6) << 16 | u(at + 7) << 8 | u(at + 8)) & 0x7fffffff;
            const size_t from = at;
            if (len > s.size() - at - 9) break;
            std::string body = s.substr(at + 9, len);
            at += 9 + len;
            if ((type <= 1 || type == 5) && (flags & 8)) {  // relleno
                const size_t pad = body.empty() ? 0 : uint8_t(body[0]) + size_t(1);
                if (body.size() < pad) break;
                body = body.substr(1, body.size() - pad);
            }
            if (type == 0) {
                HttpExchange& x = streams[id];
                HttpMessage& m = d == 0 ? x.req : x.resp;
                m.body += body;
                m.wireBody += body.size();
                if (flags & 1) endOf(x);
                continue;
            }
            if (type == 1 || type == 5) {
                const size_t skip = type == 5 ? 4 : flags & 0x20 ? 5 : 0;
                if (body.size() < skip) break;
                block = body.substr(skip);
                blockStream = id;
                blockEnds = type == 1 && (flags & 1);
                blockPromise = type == 5;
            } else if (type == 9 && id == blockStream) {
                block += body;
            } else {
                continue;  // ajustes, control de flujo, prioridades...
            }
            if (!(flags & 4)) continue;
            HttpHeaders h;
            if (!hpack.decode(block, h)) break;  // sin la tabla correcta no se puede seguir
            if (blockPromise) continue;
            HttpExchange& x = streams[id];
            x.stream = int(id);
            HttpMessage& m = d == 0 ? x.req : x.resp;
            const std::string status = pseudo(h, ":status");
            if (d == 1 && status.size() == 3 && status[0] == '1') continue;  // provisional
            if (!m.present) {
                m.present = true;
                if (d == 0) {
                    x.ts = clock.at(0, from);
                    x.method = pseudo(h, ":method");
                    x.url = pseudo(h, ":authority") + pseudo(h, ":path");
                    m.line = x.method + " " + pseudo(h, ":path") + " HTTP/2";
                } else {
                    x.status = std::atoi(status.c_str());
                    m.line = "HTTP/2 " + status;
                    if (x.ts == 0) x.ts = clock.at(1, from);
                }
            }
            m.headers.insert(m.headers.end(), h.begin(), h.end());  // las que van tras el cuerpo, al final
            if (blockEnds) endOf(x);
        }
    }
    std::vector<HttpExchange> out;
    for (auto& [id, x] : streams) {
        if (!x.req.present && !x.resp.present) continue;
        decodeBody(x.req, budget);
        decodeBody(x.resp, budget);
        out.push_back(std::move(x));
    }
    return out;
}

}  // namespace

std::string HttpMessage::header(const std::string& name) const {
    for (const auto& [k, v] : headers)
        if (toLower(k) == name) return v;
    return {};
}

bool Hpack::entry(size_t i, std::pair<std::string, std::string>& out) const {
    if (i == 0) return false;
    if (i <= kStaticCount) out = kStatic[i - 1];
    else if (i - kStaticCount <= table_.size()) out = table_[i - kStaticCount - 1];
    else return false;
    return true;
}

void Hpack::shrink() {
    while (size_ > max_ && !table_.empty()) {
        size_ -= table_.back().first.size() + table_.back().second.size() + 32;
        table_.pop_back();
    }
}

void Hpack::insert(const std::string& name, const std::string& value) {
    table_.insert(table_.begin(), {name, value});
    size_ += name.size() + value.size() + 32;
    shrink();
}

bool Hpack::decode(const std::string& b, HttpHeaders& out) {
    for (size_t at = 0; at < b.size();) {
        const uint8_t c = uint8_t(b[at]);
        size_t i;
        std::pair<std::string, std::string> e;
        if (c & 0x80) {  // ya conocida
            if (!readInt(b, at, 7, i) || !entry(i, e)) return false;
        } else if ((c & 0xe0) == 0x20) {  // cambio de tamaño de la tabla
            if (!readInt(b, at, 5, i) || i > (1 << 20)) return false;
            max_ = i;
            shrink();
            continue;
        } else {
            const bool store = (c & 0xc0) == 0x40;
            if (!readInt(b, at, store ? 6 : 4, i)) return false;
            if (i ? !entry(i, e) : !readString(b, at, e.first)) return false;
            if (!readString(b, at, e.second)) return false;
            if (store) insert(e.first, e.second);
        }
        out.push_back(std::move(e));
    }
    return true;
}

std::vector<HttpExchange> parseHttp(const std::string (&data)[2], const std::vector<Chunk>& chunks) {
    const Clock clock(chunks);
    size_t budget = kMaxInflatedAll;
    if (data[0].compare(0, sizeof kPreface - 1, kPreface) == 0) return parseHttp2(data, clock, budget);
    return parseHttp1(data, clock, budget);
}
