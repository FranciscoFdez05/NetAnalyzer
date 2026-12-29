#include "core/crypto.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace {

using Block = std::array<uint8_t, 16>;

const uint8_t* bytes(const std::string& s) { return reinterpret_cast<const uint8_t*>(s.data()); }
uint32_t be32(const uint8_t* p) { return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3]; }
uint64_t be64(const uint8_t* p) { return uint64_t(be32(p)) << 32 | be32(p + 4); }
uint32_t le32(const uint8_t* p) { return uint32_t(p[3]) << 24 | uint32_t(p[2]) << 16 | uint32_t(p[1]) << 8 | p[0]; }
template <typename T>
void putBe(uint8_t* p, T v) {
    for (size_t i = sizeof(T); i-- > 0; v = T(v >> 8)) p[i] = uint8_t(v);
}
template <typename T>
T rotr(T x, int n) { return T(x >> n) | T(x << (sizeof(T) * 8 - size_t(n))); }
uint32_t rotl(uint32_t x, int n) { return x << n | x >> (32 - n); }

// Las constantes de SHA-256 son los 32 bits altos de las de SHA-512.
const uint64_t K[80] = {
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538, 0x59f111f1b605d019,
    0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65, 0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b, 0xa2bfe8a14cf10364, 0xa81a664bbc423001,
    0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c, 0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec, 0x6c44198c4a475817};

// Añade el relleno común de la familia SHA y devuelve el mensaje listo para procesar por bloques.
std::string padded(const std::string& data, size_t block) {
    const size_t lenBytes = block / 8;
    std::string m = data;
    m += '\x80';
    while (m.size() % block != block - lenBytes) m += '\0';
    m.resize(m.size() + lenBytes - 8);
    uint8_t len[8];
    putBe(len, uint64_t(data.size()) * 8);
    return m.append(reinterpret_cast<char*>(len), 8);
}

template <typename W>
void sha2Round(const W* w, int rounds, W* h, int a1, int a2, int a3, int e1, int e2, int e3) {
    W v[8];
    std::memcpy(v, h, sizeof v);
    for (int i = 0; i < rounds; ++i) {
        const W k = sizeof(W) == 8 ? W(K[i]) : W(K[i] >> 32);
        const W t1 = W(v[7] + (rotr(v[4], e1) ^ rotr(v[4], e2) ^ rotr(v[4], e3)) + ((v[4] & v[5]) ^ (~v[4] & v[6])) + k + w[i]);
        const W t2 = W((rotr(v[0], a1) ^ rotr(v[0], a2) ^ rotr(v[0], a3)) + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2])));
        for (int j = 7; j > 0; --j) v[j] = v[j - 1];
        v[4] = W(v[4] + t1);
        v[0] = W(t1 + t2);
    }
    for (int i = 0; i < 8; ++i) h[i] = W(h[i] + v[i]);
}

std::string sha256(const std::string& data) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    const std::string m = padded(data, 64);
    for (size_t off = 0; off < m.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; ++i) w[i] = be32(bytes(m) + off + size_t(i) * 4);
        for (int i = 16; i < 64; ++i)
            w[i] = w[i - 16] + (rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 7] +
                   (rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10));
        sha2Round(w, 64, h, 2, 13, 22, 6, 11, 25);
    }
    uint8_t out[32];
    for (size_t i = 0; i < 8; ++i) putBe(out + i * 4, h[i]);
    return std::string(reinterpret_cast<char*>(out), 32);
}

std::string sha384(const std::string& data) {
    uint64_t h[8] = {0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
                     0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4};
    const std::string m = padded(data, 128);
    for (size_t off = 0; off < m.size(); off += 128) {
        uint64_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = be64(bytes(m) + off + size_t(i) * 8);
        for (int i = 16; i < 80; ++i)
            w[i] = w[i - 16] + (rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7)) + w[i - 7] +
                   (rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6));
        sha2Round(w, 80, h, 28, 34, 39, 14, 18, 41);
    }
    uint8_t out[64];
    for (size_t i = 0; i < 8; ++i) putBe(out + i * 8, h[i]);
    return std::string(reinterpret_cast<char*>(out), 48);
}

std::string sha1(const std::string& data) {
    uint32_t h[5] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0};
    const std::string m = padded(data, 64);
    for (size_t off = 0; off < m.size(); off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) w[i] = be32(bytes(m) + off + size_t(i) * 4);
        for (int i = 16; i < 80; ++i) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            const uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
            const uint32_t k = i < 20 ? 0x5a827999 : i < 40 ? 0x6ed9eba1 : i < 60 ? 0x8f1bbcdc : 0xca62c1d6;
            const uint32_t t = rotl(a, 5) + f + e + k + w[i];
            e = d;
            d = c;
            c = rotl(b, 30);
            b = a;
            a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    uint8_t out[20];
    for (size_t i = 0; i < 5; ++i) putBe(out + i * 4, h[i]);
    return std::string(reinterpret_cast<char*>(out), 20);
}

// ---- AES
uint8_t xtime(uint8_t x) { return uint8_t(x << 1 ^ (x & 0x80 ? 0x1b : 0)); }
uint8_t gmul(uint8_t a, uint8_t b) {
    uint8_t r = 0;
    for (; b; b >>= 1, a = xtime(a))
        if (b & 1) r ^= a;
    return r;
}

struct AesTables {
    uint8_t sbox[256], inv[256];
    uint32_t te[256], td[256];  // SubBytes + MixColumns de la primera columna; las demás son rotaciones
    AesTables() {
        uint8_t p = 1, q = 1;  // q = inverso de p en GF(2^8)
        do {
            p = uint8_t(p ^ xtime(p));
            q = uint8_t(q ^ q << 1);
            q = uint8_t(q ^ q << 2);
            q = uint8_t(q ^ q << 4);
            if (q & 0x80) q ^= 0x09;
            auto rl = [](uint8_t x, int n) { return uint8_t(x << n | x >> (8 - n)); };
            sbox[p] = uint8_t(q ^ rl(q, 1) ^ rl(q, 2) ^ rl(q, 3) ^ rl(q, 4) ^ 0x63);
        } while (p != 1);
        sbox[0] = 0x63;
        for (int i = 0; i < 256; ++i) inv[sbox[i]] = uint8_t(i);
        for (int i = 0; i < 256; ++i) {
            const uint8_t s = sbox[i], v = inv[i];
            te[i] = uint32_t(gmul(s, 2)) << 24 | uint32_t(s) << 16 | uint32_t(s) << 8 | gmul(s, 3);
            td[i] = uint32_t(gmul(v, 14)) << 24 | uint32_t(gmul(v, 9)) << 16 | uint32_t(gmul(v, 13)) << 8 | gmul(v, 11);
        }
    }
};
const AesTables& aesTables() {
    static const AesTables t;
    return t;
}

class Aes {
public:
    explicit Aes(const std::string& key) : t_(aesTables()) {
        const int nk = int(key.size() / 4);
        rounds_ = nk + 6;
        for (int i = 0; i < nk; ++i) rk_[i] = be32(bytes(key) + i * 4);
        uint8_t rcon = 1;
        for (int i = nk; i < 4 * (rounds_ + 1); ++i) {
            uint32_t x = rk_[i - 1];
            if (i % nk == 0) {
                x = sub(rotl(x, 8)) ^ uint32_t(rcon) << 24;
                rcon = xtime(rcon);
            } else if (nk > 6 && i % nk == 4) {
                x = sub(x);
            }
            rk_[i] = rk_[i - nk] ^ x;
        }
    }

    void encrypt(const uint8_t* in, uint8_t* out) const {
        uint32_t s[4], n[4];
        for (int i = 0; i < 4; ++i) s[i] = be32(in + i * 4) ^ rk_[i];
        for (int r = 1; r < rounds_; ++r) {
            for (int i = 0; i < 4; ++i)
                n[i] = t_.te[s[i] >> 24] ^ rotr(t_.te[s[(i + 1) & 3] >> 16 & 255], 8) ^ rotr(t_.te[s[(i + 2) & 3] >> 8 & 255], 16) ^
                       rotr(t_.te[s[(i + 3) & 3] & 255], 24) ^ rk_[r * 4 + i];
            std::memcpy(s, n, sizeof s);
        }
        for (int i = 0; i < 4; ++i)
            putBe(out + i * 4, (uint32_t(t_.sbox[s[i] >> 24]) << 24 | uint32_t(t_.sbox[s[(i + 1) & 3] >> 16 & 255]) << 16 |
                                uint32_t(t_.sbox[s[(i + 2) & 3] >> 8 & 255]) << 8 | t_.sbox[s[(i + 3) & 3] & 255]) ^ rk_[rounds_ * 4 + i]);
    }

    void decrypt(const uint8_t* in, uint8_t* out) const {
        uint32_t s[4], n[4];
        for (int i = 0; i < 4; ++i) s[i] = be32(in + i * 4) ^ rk_[rounds_ * 4 + i];
        for (int r = rounds_ - 1; r > 0; --r) {
            for (int i = 0; i < 4; ++i)
                n[i] = t_.td[s[i] >> 24] ^ rotr(t_.td[s[(i + 3) & 3] >> 16 & 255], 8) ^ rotr(t_.td[s[(i + 2) & 3] >> 8 & 255], 16) ^
                       rotr(t_.td[s[(i + 1) & 3] & 255], 24) ^ unmix(rk_[r * 4 + i]);
            std::memcpy(s, n, sizeof s);
        }
        for (int i = 0; i < 4; ++i)
            putBe(out + i * 4, (uint32_t(t_.inv[s[i] >> 24]) << 24 | uint32_t(t_.inv[s[(i + 3) & 3] >> 16 & 255]) << 16 |
                                uint32_t(t_.inv[s[(i + 2) & 3] >> 8 & 255]) << 8 | t_.inv[s[(i + 1) & 3] & 255]) ^ rk_[i]);
    }

private:
    uint32_t sub(uint32_t x) const {
        return uint32_t(t_.sbox[x >> 24]) << 24 | uint32_t(t_.sbox[x >> 16 & 255]) << 16 | uint32_t(t_.sbox[x >> 8 & 255]) << 8 |
               t_.sbox[x & 255];
    }
    uint32_t unmix(uint32_t x) const {
        return t_.td[t_.sbox[x >> 24]] ^ rotr(t_.td[t_.sbox[x >> 16 & 255]], 8) ^ rotr(t_.td[t_.sbox[x >> 8 & 255]], 16) ^
               rotr(t_.td[t_.sbox[x & 255]], 24);
    }
    const AesTables& t_;
    uint32_t rk_[60];
    int rounds_ = 0;
};

// GHASH con tabla de 4 bits (NIST SP 800-38D).
class Ghash {
public:
    explicit Ghash(const uint8_t* h) {
        uint64_t hi = be64(h), lo = be64(h + 8);
        hi_[0] = lo_[0] = 0;
        for (int i = 8; i > 0; i >>= 1) {
            hi_[i] = hi;
            lo_[i] = lo;
            const uint64_t carry = lo & 1 ? 0xe100000000000000ull : 0;
            lo = lo >> 1 | hi << 63;
            hi = hi >> 1 ^ carry;
        }
        for (int i = 2; i < 16; i <<= 1)
            for (int j = 1; j < i; ++j) {
                hi_[i + j] = hi_[i] ^ hi_[j];
                lo_[i + j] = lo_[i] ^ lo_[j];
            }
    }
    void update(const uint8_t* p, size_t n) {
        for (; n > 0;) {
            uint8_t b[16] = {0};
            const size_t take = std::min<size_t>(n, 16);
            std::memcpy(b, p, take);
            block(b);
            p += take;
            n -= take;
        }
    }
    void block(const uint8_t* p) {
        static const uint16_t kRem[16] = {0x0000, 0x1c20, 0x3840, 0x2460, 0x7080, 0x6ca0, 0x48c0, 0x54e0,
                                          0xe100, 0xfd20, 0xd940, 0xc560, 0x9180, 0x8da0, 0xa9c0, 0xb5e0};
        for (int i = 0; i < 16; ++i) y_[size_t(i)] ^= p[i];
        uint64_t zh = 0, zl = 0;
        for (int i = 31; i >= 0; --i) {
            const uint8_t byte = y_[size_t(i / 2)];
            const int nib = i & 1 ? byte & 15 : byte >> 4;
            if (i != 31) {
                const int rem = int(zl & 15);
                zl = zl >> 4 | zh << 60;
                zh = zh >> 4 ^ uint64_t(kRem[rem]) << 48;
            }
            zh ^= hi_[nib];
            zl ^= lo_[nib];
        }
        putBe(y_.data(), zh);
        putBe(y_.data() + 8, zl);
    }
    const Block& value() const { return y_; }

private:
    uint64_t hi_[16], lo_[16];
    Block y_{};
};

// ---- ChaCha20-Poly1305 (RFC 8439)
void chachaBlock(const uint8_t* key, uint32_t counter, const uint8_t* nonce, uint8_t* out) {
    uint32_t s[16] = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574};
    for (int i = 0; i < 8; ++i) s[4 + i] = le32(key + i * 4);
    s[12] = counter;
    for (int i = 0; i < 3; ++i) s[13 + i] = le32(nonce + i * 4);
    uint32_t x[16];
    std::memcpy(x, s, sizeof x);
    auto qr = [&x](int a, int b, int c, int d) {
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
        x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
        x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
    };
    for (int i = 0; i < 10; ++i) {
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    for (int i = 0; i < 16; ++i) {
        const uint32_t v = x[i] + s[i];
        for (int j = 0; j < 4; ++j) out[i * 4 + j] = uint8_t(v >> (8 * j));
    }
}

Block poly1305(const uint8_t* key, const std::string& msg) {
    const uint32_t r0 = le32(key) & 0x3ffffff, r1 = le32(key + 3) >> 2 & 0x3ffff03, r2 = le32(key + 6) >> 4 & 0x3ffc0ff,
                   r3 = le32(key + 9) >> 6 & 0x3f03fff, r4 = le32(key + 12) >> 8 & 0x00fffff;
    uint32_t h[5] = {0};
    for (size_t off = 0; off < msg.size(); off += 16) {
        uint8_t b[17] = {0};
        const size_t n = std::min<size_t>(16, msg.size() - off);
        std::memcpy(b, msg.data() + off, n);
        b[n] = 1;
        h[0] += le32(b) & 0x3ffffff;
        h[1] += le32(b + 3) >> 2 & 0x3ffffff;
        h[2] += le32(b + 6) >> 4 & 0x3ffffff;
        h[3] += le32(b + 9) >> 6;
        h[4] += le32(b + 12) >> 8 | uint32_t(b[16]) << 24;
        const uint64_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
        const uint64_t a = h[0], c = h[1], d = h[2], e = h[3], f = h[4];
        uint64_t t[5] = {a * r0 + c * s4 + d * s3 + e * s2 + f * s1, a * r1 + c * r0 + d * s4 + e * s3 + f * s2,
                         a * r2 + c * r1 + d * r0 + e * s4 + f * s3, a * r3 + c * r2 + d * r1 + e * r0 + f * s4,
                         a * r4 + c * r3 + d * r2 + e * r1 + f * r0};
        uint64_t carry = 0;
        for (int i = 0; i < 5; ++i) {
            t[i] += carry;
            carry = t[i] >> 26;
            h[i] = uint32_t(t[i]) & 0x3ffffff;
        }
        h[0] += uint32_t(carry * 5);
        h[1] += h[0] >> 26;
        h[0] &= 0x3ffffff;
    }
    uint32_t c = 0;
    for (int pass = 0; pass < 2; ++pass) {
        for (int i = 0; i < 5; ++i) {
            h[i] += c;
            c = h[i] >> 26;
            h[i] &= 0x3ffffff;
        }
        c *= 5;
    }
    h[0] += c;
    // Resta p = 2^130 - 5 si hace falta.
    uint32_t g[5];
    c = 5;
    for (int i = 0; i < 5; ++i) {
        g[i] = h[i] + c;
        c = g[i] >> 26;
        g[i] &= 0x3ffffff;
    }
    if (c) std::memcpy(h, g, sizeof h);
    const uint32_t w[4] = {h[0] | h[1] << 26, h[1] >> 6 | h[2] << 20, h[2] >> 12 | h[3] << 14, h[3] >> 18 | h[4] << 8};
    Block out;
    uint64_t acc = 0;
    for (int i = 0; i < 4; ++i) {
        acc += uint64_t(w[i]) + le32(key + 16 + i * 4);
        for (int j = 0; j < 4; ++j) out[size_t(i * 4 + j)] = uint8_t(acc >> (8 * j));
        acc >>= 32;
    }
    return out;
}

}  // namespace

size_t hashSize(HashAlg a) { return a == HashAlg::Sha1 ? 20 : a == HashAlg::Sha256 ? 32 : 48; }

std::string hashOf(HashAlg a, const std::string& data) {
    return a == HashAlg::Sha1 ? sha1(data) : a == HashAlg::Sha256 ? sha256(data) : sha384(data);
}

std::string hmacOf(HashAlg a, const std::string& key, const std::string& data) {
    const size_t block = a == HashAlg::Sha384 ? 128 : 64;
    std::string k = key.size() > block ? hashOf(a, key) : key;
    k.resize(block, '\0');
    std::string inner = k, outer = k;
    for (char& c : inner) c = char(c ^ 0x36);
    for (char& c : outer) c = char(c ^ 0x5c);
    return hashOf(a, outer + hashOf(a, inner + data));
}

std::string tls12Prf(HashAlg a, const std::string& secret, const std::string& label, const std::string& seed, size_t len) {
    const std::string s = label + seed;
    std::string out, ai = s;
    while (out.size() < len) {
        ai = hmacOf(a, secret, ai);
        out += hmacOf(a, secret, ai + s);
    }
    out.resize(len);
    return out;
}

std::string hkdfExpandLabel(HashAlg a, const std::string& secret, const std::string& label, size_t len) {
    const std::string full = "tls13 " + label;
    std::string info;
    info += char(len >> 8);
    info += char(len);
    info += char(full.size());
    info += full;
    info += '\0';  // contexto vacío
    std::string out, t;
    for (char i = 1; out.size() < len; ++i) {
        t = hmacOf(a, secret, t + info + i);
        out += t;
    }
    out.resize(len);
    return out;
}

bool aesGcmOpen(const std::string& key, const std::string& nonce, const std::string& aad, const std::string& data,
                std::string& out) {
    if ((key.size() != 16 && key.size() != 32) || nonce.size() != 12 || data.size() < 16) return false;
    const Aes aes(key);
    const size_t n = data.size() - 16;
    uint8_t ctr[16] = {0}, ks[16];
    aes.encrypt(ctr, ks);  // H
    Ghash gh(ks);
    gh.update(bytes(aad), aad.size());
    gh.update(bytes(data), n);
    uint8_t lens[16];
    putBe(lens, uint64_t(aad.size()) * 8);
    putBe(lens + 8, uint64_t(n) * 8);
    gh.block(lens);
    std::memcpy(ctr, nonce.data(), 12);
    putBe(ctr + 12, uint32_t(1));
    aes.encrypt(ctr, ks);
    for (size_t i = 0; i < 16; ++i)
        if ((gh.value()[i] ^ ks[i]) != bytes(data)[n + i]) return false;
    out.resize(n);
    uint32_t c = 2;
    for (size_t off = 0; off < n; off += 16) {
        putBe(ctr + 12, c++);
        aes.encrypt(ctr, ks);
        for (size_t i = 0; i < 16 && off + i < n; ++i) out[off + i] = char(data[off + i] ^ char(ks[i]));
    }
    return true;
}

bool chachaPolyOpen(const std::string& key, const std::string& nonce, const std::string& aad, const std::string& data,
                    std::string& out) {
    if (key.size() != 32 || nonce.size() != 12 || data.size() < 16) return false;
    const size_t n = data.size() - 16;
    uint8_t ks[64];
    chachaBlock(bytes(key), 0, bytes(nonce), ks);
    std::string mac = aad;
    mac.resize((mac.size() + 15) / 16 * 16);
    mac.append(data, 0, n);
    mac.resize((mac.size() + 15) / 16 * 16);
    for (const uint64_t len : {uint64_t(aad.size()), uint64_t(n)})
        for (int i = 0; i < 8; ++i) mac += char(len >> (8 * i));
    const Block tag = poly1305(ks, mac);
    if (std::memcmp(tag.data(), data.data() + n, 16) != 0) return false;
    out.resize(n);
    uint32_t c = 1;
    for (size_t off = 0; off < n; off += 64) {
        chachaBlock(bytes(key), c++, bytes(nonce), ks);
        for (size_t i = 0; i < 64 && off + i < n; ++i) out[off + i] = char(data[off + i] ^ char(ks[i]));
    }
    return true;
}

bool aesCbcDecrypt(const std::string& key, const std::string& iv, const std::string& data, std::string& out) {
    if ((key.size() != 16 && key.size() != 32) || iv.size() != 16 || data.empty() || data.size() % 16) return false;
    const Aes aes(key);
    out.resize(data.size());
    const uint8_t* prev = bytes(iv);
    for (size_t off = 0; off < data.size(); off += 16) {
        uint8_t b[16];
        aes.decrypt(bytes(data) + off, b);
        for (size_t i = 0; i < 16; ++i) out[off + i] = char(b[i] ^ prev[i]);
        prev = bytes(data) + off;
    }
    return true;
}

std::string fromHex(const std::string& hex) {
    auto nib = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    if (hex.size() % 2) return {};
    std::string out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int a = nib(hex[i]), b = nib(hex[i + 1]);
        if (a < 0 || b < 0) return {};
        out += char(a << 4 | b);
    }
    return out;
}

std::string toHex(const std::string& data) {
    static const char* d = "0123456789abcdef";
    std::string out;
    for (const char c : data) {
        out += d[uint8_t(c) >> 4];
        out += d[uint8_t(c) & 15];
    }
    return out;
}
