#include "core/inflate.h"

#include <cstdint>
#include <vector>

namespace {

struct Bits {
    const std::string& in;
    size_t pos;
    uint32_t buf = 0;
    int count = 0;
    bool eof = false;
    int get(int n) {
        while (count < n) {
            if (pos >= in.size()) {
                eof = true;
                return 0;
            }
            buf |= uint32_t(uint8_t(in[pos++])) << count;
            count += 8;
        }
        const int v = int(buf & ((1u << n) - 1));
        buf >>= n;
        count -= n;
        return v;
    }
};

// Códigos de Huffman canónicos, descifrados bit a bit.
struct Huff {
    int count[16] = {0};
    std::vector<int> symbols;
    bool build(const std::vector<int>& lens) {
        for (int l : lens) ++count[l];
        count[0] = 0;
        int left = 1, offs[16] = {0};
        for (int i = 1; i < 16; ++i) {
            left = left * 2 - count[i];
            if (left < 0) return false;
            if (i < 15) offs[i + 1] = offs[i] + count[i];
        }
        symbols.assign(lens.size(), 0);
        for (size_t s = 0; s < lens.size(); ++s)
            if (lens[s]) symbols[size_t(offs[lens[s]]++)] = int(s);
        return true;
    }
    int decode(Bits& b) const {
        int code = 0, first = 0, index = 0;
        for (int len = 1; len < 16; ++len) {
            code |= b.get(1);
            if (b.eof) return -1;
            if (code - count[len] < first) return symbols[size_t(index + code - first)];
            index += count[len];
            first = (first + count[len]) << 1;
            code <<= 1;
        }
        return -1;
    }
};

bool inflateRaw(const std::string& in, size_t pos, std::string& out, size_t maxOut) {
    static const int kLen[] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    static const int kLenX[] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    static const int kDist[] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    static const int kDistX[] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    Bits b{in, pos};
    for (;;) {
        const int last = b.get(1), type = b.get(2);
        if (b.eof || type == 3) return false;
        if (type == 0) {
            b.buf = 0;  // hasta el siguiente byte
            b.count = 0;
            const int len = b.get(16), inv = b.get(16);
            if (b.eof || (len ^ inv) != 0xffff) return false;
            for (int i = 0; i < len; ++i) {
                if (b.pos >= in.size() || out.size() >= maxOut) return false;
                out += in[b.pos++];
            }
        } else {
            Huff lit, dist;
            std::vector<int> lens;
            if (type == 1) {
                lens.assign(288, 8);
                for (size_t i = 144; i < 256; ++i) lens[i] = 9;
                for (size_t i = 256; i < 280; ++i) lens[i] = 7;
                lit.build(lens);
                dist.build(std::vector<int>(30, 5));
            } else {
                static const int kOrder[] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
                const size_t nlit = size_t(b.get(5)) + 257, ndist = size_t(b.get(5)) + 1, ncode = size_t(b.get(4)) + 4;
                if (nlit > 286 || ndist > 30) return false;
                lens.assign(19, 0);
                for (size_t i = 0; i < ncode; ++i) lens[size_t(kOrder[i])] = b.get(3);
                Huff codes;
                if (b.eof || !codes.build(lens)) return false;
                lens.clear();
                while (lens.size() < nlit + ndist) {
                    const int s = codes.decode(b);
                    if (s < 0) return false;
                    if (s < 16) {
                        lens.push_back(s);
                        continue;
                    }
                    if (s == 16 && lens.empty()) return false;
                    const int v = s == 16 ? lens.back() : 0;
                    const int rep = s == 16 ? 3 + b.get(2) : s == 17 ? 3 + b.get(3) : 11 + b.get(7);
                    lens.insert(lens.end(), size_t(rep), v);
                }
                if (b.eof || lens.size() != nlit + ndist) return false;
                if (!lit.build({lens.begin(), lens.begin() + long(nlit)}) || !dist.build({lens.begin() + long(nlit), lens.end()}))
                    return false;
            }
            for (;;) {
                int s = lit.decode(b);
                if (s < 0) return false;
                if (s == 256) break;
                if (out.size() >= maxOut) return false;
                if (s < 256) {
                    out += char(s);
                    continue;
                }
                s -= 257;
                if (s >= 29) return false;
                const int len = kLen[s] + b.get(kLenX[s]);
                const int d = dist.decode(b);
                if (d < 0 || d >= 30) return false;
                const size_t back = size_t(kDist[d] + b.get(kDistX[d]));
                if (b.eof || back > out.size()) return false;
                for (int i = 0; i < len && out.size() < maxOut; ++i) out += out[out.size() - back];
            }
        }
        if (last) return true;
    }
}

}  // namespace

bool inflateAny(const std::string& in, std::string& out, size_t maxOut) {
    out.clear();
    auto at = [&in](size_t i) { return i < in.size() ? int(uint8_t(in[i])) : 0; };
    if (at(0) == 0x1f && at(1) == 0x8b) {
        const int flags = at(3);
        size_t p = 10;
        if (flags & 4) p += 2 + size_t(at(p) | at(p + 1) << 8);
        for (const int f : {8, 16})  // nombre y comentario, terminados en cero
            if (flags & f) {
                while (p < in.size() && in[p]) ++p;
                ++p;
            }
        if (flags & 2) p += 2;
        return p < in.size() && inflateRaw(in, p, out, maxOut);
    }
    if ((at(0) & 15) == 8 && (at(0) << 8 | at(1)) % 31 == 0 && inflateRaw(in, 2, out, maxOut)) return true;
    out.clear();
    return inflateRaw(in, 0, out, maxOut);
}
