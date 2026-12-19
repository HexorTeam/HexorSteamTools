// HexorTeam Linux Port — Runtime dlopen(libcurl) HTTP client (zero link-time libcurl dep for SteamRT).
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/Http.h"

#include <algorithm>
#include <cstddef>
#include <dlfcn.h>
#include <sstream>
#include <string>

namespace OSTPlatform::Http {

namespace {

using CURL = void;
struct curl_slist;
using FnEasyInit    = CURL* (*)();
using FnEasyCleanup = void (*)(CURL*);
using FnEasyPerform = int (*)(CURL*);
using FnEasySetopt  = int (*)(CURL*, int, ...);
using FnEasyGetinfo = int (*)(CURL*, int, ...);
using FnSlistAppend = curl_slist* (*)(curl_slist*, const char*);
using FnSlistFree   = void (*)(curl_slist*);

constexpr int kCurlOptUrl             = 10002;
constexpr int kCurlOptPostfields      = 10015;
constexpr int kCurlOptWriteFunction   = 20011;
constexpr int kCurlOptWriteData       = 10001;
constexpr int kCurlOptHttpHeader      = 10023;
constexpr int kCurlOptCustomRequest   = 10036;
constexpr int kCurlOptPostfieldsSize  = 60;
constexpr int kCurlOptFollowLocation  = 52;
constexpr int kCurlOptNoSignal        = 99;
constexpr int kCurlOptTimeoutMs       = 155;
constexpr int kCurlOptConnectTimeoutMs = 156;
constexpr int kCurlInfoResponseCode   = 0x200002;
constexpr int kCurlEWriteError        = 23;

struct CurlApi {
    FnEasyInit    easy_init    = nullptr;
    FnEasyCleanup easy_cleanup = nullptr;
    FnEasyPerform easy_perform = nullptr;
    FnEasySetopt  easy_setopt  = nullptr;
    FnEasyGetinfo easy_getinfo = nullptr;
    FnSlistAppend slist_append = nullptr;
    FnSlistFree   slist_free   = nullptr;
    bool loaded = false;
};

const CurlApi& GetCurl() {
    static CurlApi api = []() {
        CurlApi a;
        void* h = dlopen("libcurl.so.4", RTLD_LAZY);
        if (!h) h = dlopen("libcurl-gnutls.so.4", RTLD_LAZY);
        if (!h) h = dlopen("libcurl.so", RTLD_LAZY);
        if (!h) return a;
        a.easy_init    = reinterpret_cast<FnEasyInit>(dlsym(h, "curl_easy_init"));
        a.easy_cleanup = reinterpret_cast<FnEasyCleanup>(dlsym(h, "curl_easy_cleanup"));
        a.easy_perform = reinterpret_cast<FnEasyPerform>(dlsym(h, "curl_easy_perform"));
        a.easy_setopt  = reinterpret_cast<FnEasySetopt>(dlsym(h, "curl_easy_setopt"));
        a.easy_getinfo = reinterpret_cast<FnEasyGetinfo>(dlsym(h, "curl_easy_getinfo"));
        a.slist_append = reinterpret_cast<FnSlistAppend>(dlsym(h, "curl_slist_append"));
        a.slist_free   = reinterpret_cast<FnSlistFree>(dlsym(h, "curl_slist_free_all"));
        a.loaded = a.easy_init && a.easy_cleanup && a.easy_perform && a.easy_setopt && a.easy_getinfo;
        return a;
    }();
    return api;
}

std::string WideToUtf8(const wchar_t* ws) {
    if (!ws) return {};
    std::string out;
    for (const wchar_t* p = ws; *p; ++p) {
        uint32_t cp = static_cast<uint32_t>(*p);
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

struct WriteCtx {
    std::string* body = nullptr;
    uint32_t maxBytes = 0;
};

size_t WriteCb(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* ctx = static_cast<WriteCtx*>(userdata);
    const size_t total = size * nmemb;
    if (!ctx || !ctx->body || ctx->body->size() >= ctx->maxBytes) return 0;
    const size_t take = std::min(total, ctx->maxBytes - ctx->body->size());
    ctx->body->append(ptr, take);
    return (take == total) ? total : 0;
}

} // namespace

Result Execute(const wchar_t* method,
               const char* url,
               const void* reqBody,
               uint32_t reqBodyLen,
               const wchar_t* headers,
               uint32_t timeoutResolve,
               uint32_t timeoutConnect,
               uint32_t timeoutSend,
               uint32_t timeoutRecv,
               uint32_t maxBodyBytes) {
    Result res{};
    if (!url || !url[0]) return res;

    const auto& api = GetCurl();
    if (!api.loaded) return res;

    CURL* curl = api.easy_init();
    if (!curl) return res;

    const std::string methodUtf8 = WideToUtf8(method);
    if (!methodUtf8.empty() && methodUtf8 != "GET") {
        api.easy_setopt(curl, kCurlOptCustomRequest, methodUtf8.c_str());
    }

    api.easy_setopt(curl, kCurlOptUrl, url);
    api.easy_setopt(curl, kCurlOptFollowLocation, 1L);
    api.easy_setopt(curl, kCurlOptConnectTimeoutMs, static_cast<long>(timeoutConnect + timeoutResolve));
    api.easy_setopt(curl, kCurlOptTimeoutMs, static_cast<long>(timeoutConnect + timeoutSend + timeoutRecv));
    api.easy_setopt(curl, kCurlOptNoSignal, 1L);

    if (reqBody && reqBodyLen > 0) {
        api.easy_setopt(curl, kCurlOptPostfields, reqBody);
        api.easy_setopt(curl, kCurlOptPostfieldsSize, static_cast<long>(reqBodyLen));
    }

    curl_slist* hdrList = nullptr;
    if (headers && api.slist_append) {
        std::istringstream ss(WideToUtf8(headers));
        std::string line;
        while (std::getline(ss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) hdrList = api.slist_append(hdrList, line.c_str());
        }
        if (hdrList) api.easy_setopt(curl, kCurlOptHttpHeader, hdrList);
    }

    WriteCtx ctx{&res.body, maxBodyBytes};
    api.easy_setopt(curl, kCurlOptWriteFunction, +WriteCb);
    api.easy_setopt(curl, kCurlOptWriteData, &ctx);

    const int rc = api.easy_perform(curl);
    long httpCode = 0;
    api.easy_getinfo(curl, kCurlInfoResponseCode, &httpCode);
    res.status = static_cast<uint32_t>(httpCode);
    res.ok = (rc == 0 || rc == kCurlEWriteError) && httpCode > 0;

    if (hdrList && api.slist_free) api.slist_free(hdrList);
    api.easy_cleanup(curl);
    return res;
}

} // namespace OSTPlatform::Http
