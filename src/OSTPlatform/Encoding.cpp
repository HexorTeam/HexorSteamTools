#include "include/Encoding.h"

#include "include/Log.h"

#ifdef _WIN32
#include <windows.h>
#endif

#include <limits>

namespace OSTPlatform::Encoding {
#ifdef _WIN32
namespace {

bool FitsWindowsInt(size_t size, const char* operation) {
    if (size <= static_cast<size_t>((std::numeric_limits<int>::max)())) return true;
    OSTP_LOG_DEBUG("{}: input is too large ({} bytes/chars)", operation, size);
    return false;
}

} // namespace

std::string WideToUtf8(std::wstring_view value) {
    if (value.empty()) return {};
    if (!FitsWindowsInt(value.size(), "WideToUtf8")) return {};

    const int size = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
                                         nullptr, 0, nullptr, nullptr);
    if (size <= 0) {
        OSTP_LOG_DEBUG("WideCharToMultiByte(size query) failed (error={})", GetLastError());
        return {};
    }

    std::string result(static_cast<size_t>(size), '\0');
    const int written = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
                                            result.data(), size, nullptr, nullptr);
    if (written != size) {
        OSTP_LOG_DEBUG("WideCharToMultiByte(convert) failed (written={}, expected={}, error={})",
                       written, size, GetLastError());
        return {};
    }
    return result;
}

std::wstring Utf8ToWide(std::string_view value) {
    if (value.empty()) return {};
    if (!FitsWindowsInt(value.size(), "Utf8ToWide")) return {};

    const int size = MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (size <= 0) {
        OSTP_LOG_DEBUG("MultiByteToWideChar(size query) failed (error={})", GetLastError());
        return {};
    }

    std::wstring result(static_cast<size_t>(size), L'\0');
    const int written = MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), result.data(), size);
    if (written != size) {
        OSTP_LOG_DEBUG("MultiByteToWideChar(convert) failed (written={}, expected={}, error={})",
                       written, size, GetLastError());
        return {};
    }
    return result;
}

#else
// HexorTeam Linux Port — Original UTF-8 <-> UTF-32 (wchar_t) conversion by HexorTeam.
std::string WideToUtf8(std::wstring_view value) {
    std::string out;
    out.reserve(value.size());
    for (wchar_t wc : value) {
        uint32_t cp = static_cast<uint32_t>(wc);
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

std::wstring Utf8ToWide(std::string_view value) {
    std::wstring out;
    out.reserve(value.size());
    size_t i = 0;
    while (i < value.size()) {
        uint32_t cp = 0xFFFD;
        uint8_t b = static_cast<uint8_t>(value[i]);
        if (b < 0x80) {
            cp = b;
            ++i;
        } else if ((b & 0xE0) == 0xC0 && i + 1 < value.size()) {
            cp = ((b & 0x1F) << 6) | (static_cast<uint8_t>(value[i + 1]) & 0x3F);
            i += 2;
        } else if ((b & 0xF0) == 0xE0 && i + 2 < value.size()) {
            cp = ((b & 0x0F) << 12) |
                 ((static_cast<uint8_t>(value[i + 1]) & 0x3F) << 6) |
                 (static_cast<uint8_t>(value[i + 2]) & 0x3F);
            i += 3;
        } else if ((b & 0xF8) == 0xF0 && i + 3 < value.size()) {
            cp = ((b & 0x07) << 18) |
                 ((static_cast<uint8_t>(value[i + 1]) & 0x3F) << 12) |
                 ((static_cast<uint8_t>(value[i + 2]) & 0x3F) << 6) |
                 (static_cast<uint8_t>(value[i + 3]) & 0x3F);
            i += 4;
        } else {
            ++i;
        }
        out.push_back(static_cast<wchar_t>(cp));
    }
    return out;
}
#endif

} // namespace OSTPlatform::Encoding
