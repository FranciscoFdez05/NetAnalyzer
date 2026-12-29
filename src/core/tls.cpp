#include "core/tls.h"

#include <algorithm>
#include <filesystem>
#include <fstream>

#include "core/crypto.h"
#include "core/flow.h"

namespace {

size_t u8(const std::string& s, size_t i) { return i < s.size() ? uint8_t(s[i]) : 0; }
size_t u16(const std::string& s, size_t i) { return u8(s, i) << 8 | u8(s, i + 1); }
size_t u24(const std::string& s, size_t i) { return u8(s, i) << 16 | u16(s, i + 1); }

enum class Mode : uint8_t { Gcm, ChaCha, Cbc };
struct Suite {
    uint16_t id;
    const char* name;
    Mode mode;
    uint8_t key;    // bytes de clave
    HashAlg hash;   // el del PRF / HKDF
    HashAlg mac;    // solo CBC
};
constexpr HashAlg S1 = HashAlg::Sha1, S256 = HashAlg::Sha256, S384 = HashAlg::Sha384;
const Suite kSuites[] = {
    {0x1301, "TLS_AES_128_GCM_SHA256", Mode::Gcm, 16, S256, S256},
    {0x1302, "TLS_AES_256_GCM_SHA384", Mode::Gcm, 32, S384, S384},
    {0x1303, "TLS_CHACHA20_POLY1305_SHA256", Mode::ChaCha, 32, S256, S256},
    {0xc02b, "ECDHE_ECDSA_AES_128_GCM_SHA256", Mode::Gcm, 16, S256, S256},
    {0xc02c, "ECDHE_ECDSA_AES_256_GCM_SHA384", Mode::Gcm, 32, S384, S384},
    {0xc02f, "ECDHE_RSA_AES_128_GCM_SHA256", Mode::Gcm, 16, S256, S256},
    {0xc030, "ECDHE_RSA_AES_256_GCM_SHA384", Mode::Gcm, 32, S384, S384},
    {0x009c, "RSA_AES_128_GCM_SHA256", Mode::Gcm, 16, S256, S256},
    {0x009d, "RSA_AES_256_GCM_SHA384", Mode::Gcm, 32, S384, S384},
    {0x009e, "DHE_RSA_AES_128_GCM_SHA256", Mode::Gcm, 16, S256, S256},
    {0x009f, "DHE_RSA_AES_256_GCM_SHA384", Mode::Gcm, 32, S384, S384},
    {0xcca8, "ECDHE_RSA_CHACHA20_POLY1305_SHA256", Mode::ChaCha, 32, S256, S256},
    {0xcca9, "ECDHE_ECDSA_CHACHA20_POLY1305_SHA256", Mode::ChaCha, 32, S256, S256},
    {0xccaa, "DHE_RSA_CHACHA20_POLY1305_SHA256", Mode::ChaCha, 32, S256, S256},
    {0xc009, "ECDHE_ECDSA_AES_128_CBC_SHA", Mode::Cbc, 16, S256, S1},
    {0xc00a, "ECDHE_ECDSA_AES_256_CBC_SHA", Mode::Cbc, 32, S256, S1},
    {0xc013, "ECDHE_RSA_AES_128_CBC_SHA", Mode::Cbc, 16, S256, S1},
    {0xc014, "ECDHE_RSA_AES_256_CBC_SHA", Mode::Cbc, 32, S256, S1},
    {0x002f, "RSA_AES_128_CBC_SHA", Mode::Cbc, 16, S256, S1},
    {0x0035, "RSA_AES_256_CBC_SHA", Mode::Cbc, 32, S256, S1},
    {0x0033, "DHE_RSA_AES_128_CBC_SHA", Mode::Cbc, 16, S256, S1},
    {0x0039, "DHE_RSA_AES_256_CBC_SHA", Mode::Cbc, 32, S256, S1},
    {0xc023, "ECDHE_ECDSA_AES_128_CBC_SHA256", Mode::Cbc, 16, S256, S256},
    {0xc024, "ECDHE_ECDSA_AES_256_CBC_SHA384", Mode::Cbc, 32, S384, S384},
    {0xc027, "ECDHE_RSA_AES_128_CBC_SHA256", Mode::Cbc, 16, S256, S256},
    {0xc028, "ECDHE_RSA_AES_256_CBC_SHA384", Mode::Cbc, 32, S384, S384},
    {0x003c, "RSA_AES_128_CBC_SHA256", Mode::Cbc, 16, S256, S256},
    {0x003d, "RSA_AES_256_CBC_SHA256", Mode::Cbc, 32, S256, S256},
    {0x0067, "DHE_RSA_AES_128_CBC_SHA256", Mode::Cbc, 16, S256, S256},
    {0x006b, "DHE_RSA_AES_256_CBC_SHA256", Mode::Cbc, 32, S256, S256},
};

enum : size_t { kCcs = 20, kAlert = 21, kHandshake = 22, kAppData = 23 };

struct Record {
    size_t type = 0, pos = 0, len = 0;  // pos: inicio del cuerpo
    std::string body(const std::string& d) const { return d.substr(pos, len); }
};

// Siguiente registro completo a partir de `at`. `bad`: lo que hay no es TLS.
bool nextRecord(const std::string& d, size_t& at, Record& r, bool& bad) {
    bad = false;
    if (at + 5 > d.size()) return false;
    r.type = u8(d, at);
    r.len = u16(d, at + 3);
    if (r.type < kCcs || r.type > 24 || u8(d, at + 1) != 3 || r.len > 16384 + 2048) {
        bad = true;
        return false;
    }
    if (at + 5 + r.len > d.size()) return false;
    r.pos = at + 5;
    at = r.pos + r.len;
    return true;
}

// Extrae de `buf` el siguiente mensaje de negociación completo (tipo + cuerpo).
bool nextMessage(std::string& buf, size_t& type, std::string& body) {
    if (buf.size() < 4) return false;
    const size_t len = u24(buf, 1);
    if (buf.size() < 4 + len) return false;
    type = u8(buf, 0);
    body = buf.substr(4, len);
    buf.erase(0, 4 + len);
    return true;
}

template <typename F>
void eachExtension(const std::string& m, size_t at, F fn) {
    const size_t end = std::min(m.size(), at + 2 + u16(m, at));
    for (at += 2; at + 4 <= end;) {
        const size_t len = u16(m, at + 2);
        if (at + 4 + len > end) return;
        fn(u16(m, at), m.substr(at + 4, len));
        at += 4 + len;
    }
}

struct ServerHello {
    std::string random, alpn;
    size_t version = 0, cipher = 0;
    bool retry = false, encryptThenMac = false;
};

bool parseServerHello(const std::string& m, ServerHello& h) {
    if (m.size() < 38) return false;
    h.version = u16(m, 0);
    h.random = m.substr(2, 32);
    // Un "reintenta con otros parámetros" es un ServerHello con este random fijo (RFC 8446, 4.1.3).
    h.retry = toHex(h.random) == "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
    size_t at = 34;
    at += 1 + u8(m, at);
    h.cipher = u16(m, at);
    at += 3;
    if (at < m.size())
        eachExtension(m, at, [&h](size_t type, const std::string& e) {
            if (type == 43) h.version = u16(e, 0);
            else if (type == 22) h.encryptThenMac = true;
            else if (type == 16) h.alpn = e.substr(std::min<size_t>(3, e.size()), u8(e, 2));
        });
    return true;
}

bool helloBody(const std::string& m, ClientHello& out) {
    if (m.size() < 38) return false;
    out.random = m.substr(2, 32);
    size_t at = 34;
    at += 1 + u8(m, at);
    at += 2 + u16(m, at);
    at += 1 + u8(m, at);
    if (at < m.size())
        eachExtension(m, at, [&out](size_t type, const std::string& e) {
            if (type == 0 && e.size() > 5) {
                out.sni = e.substr(5, u16(e, 3));
                for (char& c : out.sni)
                    if (c < 33 || c == 127) c = '?';
            } else if (type == 16) {
                for (size_t i = 2; i < e.size(); i += 1 + u8(e, i)) out.alpn.push_back(e.substr(i + 1, u8(e, i)));
            }
        });
    return true;
}

std::string seqBytes(uint64_t seq) {
    std::string s(8, '\0');
    for (int i = 7; i >= 0; --i, seq >>= 8) s[size_t(i)] = char(seq);
    return s;
}
std::string len2(size_t n) { return {char(n >> 8), char(n)}; }

std::string xorNonce(std::string iv, uint64_t seq) {
    const std::string s = seqBytes(seq);
    for (size_t i = 0; i < 8; ++i) iv[iv.size() - 8 + i] = char(iv[iv.size() - 8 + i] ^ s[i]);
    return iv;
}

// Cifrado de un sentido de la conexión.
struct Cipher {
    const Suite* suite = nullptr;
    bool tls13 = false, encryptThenMac = false;
    std::string secret, key, iv, mac;
    uint64_t seq = 0;

    void setSecret(const std::string& s) {  // TLS 1.3
        secret = s;
        key = hkdfExpandLabel(suite->hash, s, "key", suite->key);
        iv = hkdfExpandLabel(suite->hash, s, "iv", 12);
        seq = 0;
    }

    bool open(size_t& type, const std::string& head, const std::string& body, std::string& out) {
        auto aead = suite->mode == Mode::ChaCha ? chachaPolyOpen : aesGcmOpen;
        bool ok;
        if (tls13) {
            ok = aead(key, xorNonce(iv, seq), head, body, out);
            if (ok) {
                const size_t end = out.find_last_not_of('\0');  // relleno; el último byte es el tipo real
                if (end == std::string::npos) return false;
                type = uint8_t(out[end]);
                out.resize(end);
            }
        } else if (suite->mode == Mode::Cbc) {
            ok = openCbc(head, body, out);
        } else {
            const bool gcm = suite->mode == Mode::Gcm;
            const size_t extra = gcm ? 24 : 16;
            if (body.size() < extra) return false;
            const std::string aad = seqBytes(seq) + head.substr(0, 3) + len2(body.size() - extra);
            ok = gcm ? aead(key, iv + body.substr(0, 8), aad, body.substr(8), out) : aead(key, xorNonce(iv, seq), aad, body, out);
        }
        if (ok) ++seq;
        return ok;
    }

    bool openCbc(const std::string& head, std::string body, std::string& out) const {
        const size_t macLen = hashSize(suite->mac);
        const std::string pre = seqBytes(seq) + head.substr(0, 3);
        if (encryptThenMac) {
            if (body.size() < macLen + 32) return false;
            const std::string tag = body.substr(body.size() - macLen);
            body.resize(body.size() - macLen);
            if (hmacOf(suite->mac, mac, pre + len2(body.size()) + body) != tag) return false;
        }
        if (body.size() < 32 || !aesCbcDecrypt(key, body.substr(0, 16), body.substr(16), out)) return false;
        const size_t pad = uint8_t(out.back()) + size_t(1);
        if (pad > out.size()) return false;
        out.resize(out.size() - pad);
        if (encryptThenMac) return true;
        if (out.size() < macLen) return false;
        const std::string tag = out.substr(out.size() - macLen);
        out.resize(out.size() - macLen);
        return hmacOf(suite->mac, mac, pre + len2(out.size()) + out) == tag;
    }
};

// Sitúa en el tiempo cada fragmento descifrado: el trozo capturado en el que terminaba su registro.
class Timeline {
public:
    explicit Timeline(const Flow& f) : f_(f) {
        for (size_t i = 0; i < f.chunks.size(); ++i) byDir_[f.chunks[i].dir].push_back(i);
    }
    size_t at(int dir, size_t end) const {
        const auto& v = byDir_[dir];
        const auto it = std::lower_bound(v.begin(), v.end(), end, [this](size_t i, size_t e) { return f_.chunks[i].off + f_.chunks[i].len < e; });
        return it == v.end() ? f_.chunks.size() - 1 : *it;
    }

private:
    const Flow& f_;
    std::vector<size_t> byDir_[2];
};

// Con un proxy, TLS empieza detrás del "CONNECT servidor" y de su respuesta.
size_t tlsStart(const Flow& f, int dir) {
    if (f.data[0].compare(0, 8, "CONNECT ") != 0) return 0;
    const size_t end = f.data[dir].find("\r\n\r\n");
    return end == std::string::npos ? f.data[dir].size() : end + 4;
}

}  // namespace

bool looksLikeTls(const std::string& d) {
    if (d.size() < 6 || u8(d, 1) != 3 || u8(d, 2) > 4 || u16(d, 3) == 0 || u16(d, 3) > 16384 + 2048) return false;
    const size_t type = u8(d, 0);
    return type == kHandshake ? u8(d, 5) <= 24 : type == kAppData || type == kCcs || type == kAlert;
}

bool parseClientHello(const std::string& data, ClientHello& out) {
    size_t at = 0, type = 0;
    Record r;
    bool bad;
    std::string buf, msg;
    while (nextRecord(data, at, r, bad) && r.type == kHandshake) {
        buf += r.body(data);
        if (u8(buf, 0) != 1) return false;
        if (nextMessage(buf, type, msg)) return helloBody(msg, out);
    }
    return false;
}

// ------------------------------------------------------------------ claves

size_t KeyLog::addLines(const std::string& text) {
    size_t added = 0;
    for (size_t at = 0; at < text.size();) {
        size_t end = text.find('\n', at);
        if (end == std::string::npos) end = text.size();
        std::vector<std::string> w;
        for (size_t i = at; i < end;) {
            while (i < end && uint8_t(text[i]) <= ' ') ++i;
            const size_t from = i;
            while (i < end && uint8_t(text[i]) > ' ') ++i;
            if (i > from) w.push_back(text.substr(from, i - from));
        }
        at = end + 1;
        if (w.size() != 3 || w[0][0] == '#') continue;
        const std::string random = fromHex(w[1]), secret = fromHex(w[2]);
        if (random.size() != 32 || secret.size() < 32 || secret.size() > 64) continue;
        if (keys_.size() >= kMaxSessions) keys_.clear();
        keys_[random][w[0]] = secret;
        ++added;
    }
    return added;
}

size_t KeyLog::addText(const std::string& text) {
    std::lock_guard<std::mutex> lk(mutex_);
    return addLines(text);
}

void KeyLog::setFile(const std::string& path) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (path == path_) return;
    path_ = path;
    partial_.clear();
    error_.clear();
    offset_ = 0;
}

bool KeyLog::poll() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (path_.empty()) return false;
    const auto p = std::filesystem::u8path(path_);
    std::error_code ec;
    const uint64_t size = std::filesystem::file_size(p, ec);
    if (ec) {
        error_ = "el archivo de claves no existe todavía";
        return false;
    }
    error_.clear();
    if (size < offset_) {  // se ha vaciado o es otro
        offset_ = 0;
        partial_.clear();
    }
    if (size == offset_) return false;
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        error_ = "no se puede leer el archivo de claves";
        return false;
    }
    in.seekg(std::streamoff(offset_));
    std::string text(size_t(std::min<uint64_t>(size - offset_, 16 << 20)), '\0');
    in.read(text.data(), std::streamsize(text.size()));
    text.resize(size_t(in.gcount()));
    offset_ += text.size();
    text = partial_ + text;
    // La última línea puede estar a medio escribir.
    const size_t nl = text.rfind('\n');
    partial_ = nl == std::string::npos ? text : text.substr(nl + 1);
    if (partial_.size() > 4096) partial_.clear();
    return nl != std::string::npos && addLines(text.substr(0, nl)) > 0;
}

void KeyLog::clear() {
    std::lock_guard<std::mutex> lk(mutex_);
    keys_.clear();
}

bool KeyLog::has(const std::string& random) const {
    std::lock_guard<std::mutex> lk(mutex_);
    return keys_.count(random) > 0;
}

std::string KeyLog::find(const std::string& label, const std::string& random) const {
    std::lock_guard<std::mutex> lk(mutex_);
    const auto it = keys_.find(random);
    if (it == keys_.end()) return {};
    const auto s = it->second.find(label);
    return s == it->second.end() ? std::string() : s->second;
}

size_t KeyLog::sessions() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return keys_.size();
}

std::string KeyLog::file() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return path_;
}

std::string KeyLog::error() const {
    std::lock_guard<std::mutex> lk(mutex_);
    return error_;
}

// ------------------------------------------------------------------ descifrado

TlsInfo decryptTls(const Flow& f, const KeyLog& keys) {
    TlsInfo out;
    if (f.proto != Proto::TCP) return out;
    std::string data[2];
    size_t start[2];
    for (int d = 0; d < 2; ++d) {
        start[d] = tlsStart(f, d);
        // A partir de un hueco los registros ya no encajan.
        data[d] = f.data[d].substr(start[d], f.gapAt[d] == Flow::kNoGap ? std::string::npos
                                                                        : f.gapAt[d] - std::min(f.gapAt[d], start[d]));
    }
    if (!looksLikeTls(data[0]) && !looksLikeTls(data[1])) return out;
    out.present = true;

    ClientHello hello;
    if (!parseClientHello(data[0], hello)) {
        out.problem = f.midstream ? "La captura empezó con la conexión ya abierta: falta la negociación inicial, sin la que no se "
                                    "puede descifrar. Vuelve a conectar con la captura activa."
                                  : "Falta el principio de la negociación TLS.";
        return out;
    }
    out.sni = hello.sni;
    out.clientRandom = hello.random;

    ServerHello server;
    bool haveServer = false;
    {
        size_t at = 0, type = 0;
        Record r;
        bool bad;
        std::string buf, msg;
        while (!haveServer && nextRecord(data[1], at, r, bad) && (r.type == kHandshake || r.type == kCcs)) {
            if (r.type == kCcs) continue;
            buf += r.body(data[1]);
            while (!haveServer && nextMessage(buf, type, msg)) {
                ServerHello h;
                if (type == 2 && parseServerHello(msg, h) && !h.retry) {
                    server = h;
                    haveServer = true;
                }
            }
        }
    }
    if (!haveServer) {
        out.problem = "El servidor no llegó a completar la negociación TLS.";
        return out;
    }
    const bool tls13 = server.version == 0x0304;
    out.version = tls13 ? "TLS 1.3" : server.version == 0x0303 ? "TLS 1.2" : server.version == 0x0302 ? "TLS 1.1" : server.version == 0x0301 ? "TLS 1.0" : "SSL 3.0";
    out.alpn = server.alpn;
    const Suite* suite = nullptr;
    for (const Suite& s : kSuites)
        if (s.id == server.cipher) suite = &s;
    out.cipher = suite ? suite->name : "0x" + toHex(len2(server.cipher));
    if (server.version < 0x0303) {
        out.problem = out.version + " no se puede descifrar aquí: solo TLS 1.2 y 1.3.";
        return out;
    }
    if (!suite || (tls13 != (server.cipher >> 8 == 0x13))) {
        out.problem = "Este cifrado no está soportado.";
        return out;
    }
    if (!keys.has(hello.random)) {
        out.problem = "No hay clave para esta conexión.";
        return out;
    }

    Cipher cipher[2];
    std::string appSecret[2];
    for (Cipher& c : cipher) {
        c.suite = suite;
        c.tls13 = tls13;
        c.encryptThenMac = server.encryptThenMac;
    }
    if (tls13) {
        static const char* kHs[] = {"CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET"};
        static const char* kApp[] = {"CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"};
        for (int d = 0; d < 2; ++d) {
            const std::string hs = keys.find(kHs[d], hello.random);
            appSecret[d] = keys.find(kApp[d], hello.random);
            if (hs.empty() || appSecret[d].empty()) {
                out.problem = "El registro de claves no tiene todos los secretos de esta conexión.";
                return out;
            }
            cipher[d].setSecret(hs);
        }
    } else {
        const std::string master = keys.find("CLIENT_RANDOM", hello.random);
        if (master.size() != 48) {
            out.problem = "El registro de claves no tiene el secreto maestro de esta conexión.";
            return out;
        }
        const size_t macLen = suite->mode == Mode::Cbc ? hashSize(suite->mac) : 0;
        const size_t ivLen = suite->mode == Mode::Gcm ? 4 : suite->mode == Mode::ChaCha ? 12 : 0;
        const std::string kb = tls12Prf(suite->hash, master, "key expansion", server.random + hello.random, 2 * (macLen + suite->key + ivLen));
        for (size_t d = 0; d < 2; ++d) {
            cipher[d].mac = kb.substr(d * macLen, macLen);
            cipher[d].key = kb.substr(2 * macLen + d * suite->key, suite->key);
            cipher[d].iv = kb.substr(2 * (macLen + suite->key) + d * ivLen, ivLen);
        }
    }

    // Cada sentido se descifra por separado; al final se ordena todo según se capturó.
    struct Piece { size_t order; Chunk c; };
    std::vector<Piece> pieces;
    const Timeline timeline(f);
    for (int d = 0; d < 2; ++d) {
        Cipher& c = cipher[d];
        Cipher early = c;  // datos enviados por el cliente antes de acabar la negociación (0-RTT)
        const std::string earlySecret = tls13 && d == 0 ? keys.find("CLIENT_EARLY_TRAFFIC_SECRET", hello.random) : "";
        if (!earlySecret.empty()) early.setSecret(earlySecret);
        bool encrypted = false, app = !tls13, bad = false;
        size_t at = 0;
        Record r;
        std::string hs, msg, clear;
        while (nextRecord(data[d], at, r, bad)) {
            size_t type = r.type;
            if (tls13 ? type != kAppData : !encrypted) {
                encrypted |= type == kCcs;
                continue;
            }
            const std::string head = data[d].substr(r.pos - 5, 5), body = r.body(data[d]);
            bool isEarly = false;
            if (!c.open(type, head, body, clear)) {
                isEarly = !app && !earlySecret.empty() && early.open(type, head, body, clear);
                if (!isEarly) {
                    if (!app && !earlySecret.empty()) continue;  // 0-RTT que el servidor rechazó
                    out.problem = "Parte del contenido no se pudo descifrar: la clave no corresponde o faltan datos.";
                    break;
                }
            }
            out.decrypted = true;
            if (type == kAppData && !clear.empty()) {
                const size_t order = timeline.at(d, start[d] + at);
                pieces.push_back({order, {f.chunks[order].ts, uint8_t(d), out.plain[d].size(), clear.size()}});
                out.plain[d] += clear;
            } else if (type == kHandshake && tls13 && !isEarly) {
                hs += clear;
                while (nextMessage(hs, type, msg)) {
                    if (type == 20 && !app) {  // Finished: empiezan las claves definitivas
                        app = true;
                        c.setSecret(appSecret[d]);
                    } else if (type == 24 && app) {  // KeyUpdate
                        c.setSecret(hkdfExpandLabel(suite->hash, c.secret, "traffic upd", hashSize(suite->hash)));
                    } else if (type == 8 && d == 1) {  // EncryptedExtensions
                        eachExtension(msg, 0, [&out](size_t ext, const std::string& e) {
                            if (ext == 16) out.alpn = e.substr(std::min<size_t>(3, e.size()), u8(e, 2));
                        });
                    }
                }
            }
        }
        if (bad && out.problem.empty()) out.problem = "A partir de cierto punto los datos no son TLS válido.";
        if (f.gapAt[d] != Flow::kNoGap && out.problem.empty())
            out.problem = "Faltan paquetes en la captura: el contenido está descifrado solo hasta el primer hueco.";
    }
    std::stable_sort(pieces.begin(), pieces.end(), [](const Piece& a, const Piece& b) { return a.order < b.order; });
    for (const Piece& p : pieces) {
        if (!out.chunks.empty() && out.chunks.back().dir == p.c.dir && out.chunks.back().off + out.chunks.back().len == p.c.off) out.chunks.back().len += p.c.len;
        else out.chunks.push_back(p.c);
    }
    return out;
}
