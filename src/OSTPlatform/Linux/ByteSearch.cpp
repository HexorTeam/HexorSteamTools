// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/ByteSearch.h"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <vector>

namespace OSTPlatform::ByteSearch {

std::optional<size_t> Find(std::span<const uint8_t> bytes, std::span<const uint8_t> pattern) {
    if (pattern.empty() || bytes.size() < pattern.size()) {
        return std::nullopt;
    }
    auto it = std::search(bytes.begin(), bytes.end(), pattern.begin(), pattern.end());
    if (it == bytes.end()) {
        return std::nullopt;
    }
    return static_cast<size_t>(it - bytes.begin());
}

std::optional<uint64_t> FindInFile(
    const std::filesystem::path& path,
    std::span<const uint8_t> pattern,
    size_t chunkBytes) {
    std::error_code ec;
    const uint64_t sz = std::filesystem::file_size(path, ec);
    if (ec || sz == 0) {
        return std::nullopt;
    }
    return FindInFileRange(path, 0, sz, pattern, chunkBytes);
}

std::optional<uint64_t> FindInFileRange(
    const std::filesystem::path& path,
    uint64_t offset,
    uint64_t size,
    std::span<const uint8_t> pattern,
    size_t chunkBytes) {
    if (pattern.empty() || size < pattern.size() || chunkBytes < pattern.size()) {
        return std::nullopt;
    }

    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    in.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
    if (!in) {
        return std::nullopt;
    }

    const size_t overlap = pattern.size() - 1;
    std::vector<uint8_t> buf(chunkBytes + overlap);
    size_t carry = 0;
    uint64_t remaining = size;
    uint64_t curOffset = offset;

    while (remaining > 0) {
        const size_t toRead = static_cast<size_t>(std::min<uint64_t>(remaining, chunkBytes));
        in.read(reinterpret_cast<char*>(buf.data() + carry), static_cast<std::streamsize>(toRead));
        const size_t got = static_cast<size_t>(in.gcount());
        if (got == 0) {
            break;
        }
        const size_t total = carry + got;
        auto span = std::span<const uint8_t>(buf.data(), total);
        if (auto pos = Find(span, pattern)) {
            return curOffset - carry + *pos;
        }
        curOffset += got;
        remaining -= got;
        if (total >= overlap) {
            std::memmove(buf.data(), buf.data() + total - overlap, overlap);
            carry = overlap;
        } else {
            carry = total;
        }
    }

    return std::nullopt;
}

} // namespace OSTPlatform::ByteSearch
