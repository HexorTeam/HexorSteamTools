// HexorTeam Linux Port — Original pure-C++ SHA-256 implementation by HexorTeam (zero OpenSSL dependency for SteamRT).
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/Hash.h"

#include <array>
#include <cstring>
#include <fstream>
#include <vector>

namespace OSTPlatform::Hash {

namespace {

struct Sha256 {
    uint32_t state[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };
    uint64_t totalBits = 0;
    uint8_t block[64]{};
    size_t blockLen = 0;

    static constexpr uint32_t kK[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
    };

    static inline uint32_t Rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

    void Transform(const uint8_t blk[64]) {
        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (uint32_t(blk[i * 4]) << 24) | (uint32_t(blk[i * 4 + 1]) << 16) |
                   (uint32_t(blk[i * 4 + 2]) << 8) | uint32_t(blk[i * 4 + 3]);
        }
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = Rotr(w[i - 15], 7) ^ Rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = Rotr(w[i - 2], 17) ^ Rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
        uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = Rotr(e, 6) ^ Rotr(e, 11) ^ Rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + kK[i] + w[i];
            uint32_t S0 = Rotr(a, 2) ^ Rotr(a, 13) ^ Rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        state[0] += a; state[1] += b; state[2] += c; state[3] += d;
        state[4] += e; state[5] += f; state[6] += g; state[7] += h;
    }

    void Update(const void* data, size_t len) {
        const auto* p = static_cast<const uint8_t*>(data);
        totalBits += uint64_t(len) * 8ULL;
        if (blockLen > 0) {
            size_t take = std::min(len, 64 - blockLen);
            std::memcpy(block + blockLen, p, take);
            blockLen += take;
            p += take;
            len -= take;
            if (blockLen == 64) {
                Transform(block);
                blockLen = 0;
            }
        }
        while (len >= 64) {
            Transform(p);
            p += 64;
            len -= 64;
        }
        if (len > 0) {
            std::memcpy(block, p, len);
            blockLen = len;
        }
    }

    std::string FinalHex() {
        block[blockLen++] = 0x80;
        if (blockLen > 56) {
            std::memset(block + blockLen, 0, 64 - blockLen);
            Transform(block);
            blockLen = 0;
        }
        std::memset(block + blockLen, 0, 56 - blockLen);
        for (int i = 0; i < 8; ++i) {
            block[56 + i] = static_cast<uint8_t>((totalBits >> ((7 - i) * 8)) & 0xffu);
        }
        Transform(block);

        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.resize(64);
        for (int i = 0; i < 8; ++i) {
            for (int b = 0; b < 4; ++b) {
                uint8_t byte = static_cast<uint8_t>((state[i] >> ((3 - b) * 8)) & 0xffu);
                out[(i * 4 + b) * 2]     = kHex[(byte >> 4) & 0xf];
                out[(i * 4 + b) * 2 + 1] = kHex[byte & 0xf];
            }
        }
        return out;
    }
};

} // namespace

std::string Sha256OfBuffer(const void* data, size_t size) {
    if (!data && size > 0) {
        return {};
    }
    Sha256 h;
    if (size > 0) {
        h.Update(data, size);
    }
    return h.FinalHex();
}

std::string Sha256OfFile(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return {};
    }
    Sha256 h;
    std::vector<char> buf(64 * 1024);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const std::streamsize got = in.gcount();
        if (got > 0) {
            h.Update(buf.data(), static_cast<size_t>(got));
        }
    }
    return h.FinalHex();
}

} // namespace OSTPlatform::Hash
