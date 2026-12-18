#include "PatternLoader.h"
#include "OSTPlatform/include/Memory.h"
#include "OSTPlatform/include/Numbers.h"
#include "Utils/Logging/Log.h"
#include "Utils/SteamMetadata/RemoteToml.h"
#include "Utils/SteamMetadata/SteamDiagnostics.h"
#include "Utils/Support/FnvHash.h"

#include <filesystem>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <toml++/toml.hpp>

#ifndef _WIN32
// HexorTeam Linux Port — Dynamic ELF anchor resolver for Linux Steam .so binaries.
#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

// ---- compile-time sanity checks for FNV-1a table keys ----
// If the steam-monitor bot uses the same algorithm these must hold.
static_assert(Fnv1aHash("BBuildAndAsyncSendFrame") == 0x82428E37u,
              "FNV-1a mismatch for BBuildAndAsyncSendFrame");
static_assert(Fnv1aHash("BuildDepotDependency") == 0xC37F2D8Eu,
              "FNV-1a mismatch for BuildDepotDependency");

namespace {

// ---- per-function pattern record ----
struct PatternEntry {
    std::string name;
    uintptr_t   rva = 0;   // 0 = not present in file
    std::string sig;        // empty = not present in file
};

// key = Fnv1aHash(funcName)
using PatternMap = std::unordered_map<uint32_t, PatternEntry>;

// module → its pattern map
static std::unordered_map<OSTPlatform::DynamicLibrary::ModuleHandle, PatternMap> g_moduleMaps;

// Modules whose Load() call failed (popup already shown). FindPattern
// silently returns nullptr for these — without re-logging or adding the
// function to g_missingFunctions — so we don't follow one "TOML missing"
// popup with a second popup listing every dependent hook.
static std::unordered_set<OSTPlatform::DynamicLibrary::ModuleHandle> g_failedModules;

// functions whose names were not found during FindPattern
static std::vector<std::string> g_missingFunctions;

// ---- byte-pattern scanner ----

static bool ParseSig(const std::string& str,
                     std::vector<uint8_t>& bytes,
                     std::vector<uint8_t>& mask)
{
    bytes.clear();
    mask.clear();
    for (const char* p = str.c_str(); *p; ) {
        if (*p == ' ' || *p == '\t' || *p == ',') { ++p; continue; }
        if (p[0] == '?' && p[1] == '?') {
            bytes.push_back(0); mask.push_back(0); p += 2; continue;
        }
        char hi = p[0], lo = p[1];
        if (!hi || !lo) return false;
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int h = nib(hi), l = nib(lo);
        if (h < 0 || l < 0) return false;
        bytes.push_back(static_cast<uint8_t>((h << 4) | l));
        mask.push_back(1);
        p += 2;
    }
    return !bytes.empty();
}

static void* ScanModule(OSTPlatform::DynamicLibrary::ModuleHandle module,
                        const std::vector<uint8_t>& bytes,
                        const std::vector<uint8_t>& mask)
{
    const auto image = OSTPlatform::Memory::GetModuleImage(module);
    if (!image) return nullptr;

    auto* base = image->base;
    size_t size = image->size;
    size_t patLen = bytes.size();
    if (size < patLen) return nullptr;

    for (size_t i = 0; i <= size - patLen; ++i) {
        bool found = true;
        for (size_t j = 0; j < patLen; ++j) {
            if (mask[j] && base[i + j] != bytes[j]) { found = false; break; }
        }
        if (found) return base + i;
    }
    return nullptr;
}

// ---- TOML pattern parser ----

// Section keys are hex literals like "0x82428E37"; each section is a table
// with optional `name`, `rva` (hex string), and `sig` (IDA-style bytes).
static PatternMap TableToPatternMap(const toml::table& tbl)
{
    PatternMap map;
    map.reserve(tbl.size());
    for (auto& [rawKey, val] : tbl) {
        if (!val.is_table()) continue;
        auto& sub = *val.as_table();

        const auto parsedKey = OSTPlatform::Numbers::ParseHexUInt32(std::string(rawKey));
        if (!parsedKey) continue;
        const uint32_t hashKey = *parsedKey;

        PatternEntry entry;
        if (auto v = sub["name"].value<std::string>()) entry.name = *v;
        if (auto v = sub["rva"].value<std::string>()) {
            if (const auto rva = OSTPlatform::Numbers::ParseHexUInt64(*v)) {
                entry.rva = static_cast<uintptr_t>(*rva);
            }
        }
        if (auto v = sub["sig"].value<std::string>()) entry.sig = *v;

        map[hashKey] = std::move(entry);
    }
    return map;
}

static PatternMap ParsePatternString(std::string_view body,
                                     std::string* outError = nullptr)
{
    try {
        return TableToPatternMap(toml::parse(body));
    } catch (const toml::parse_error& e) {
        if (outError) *outError = e.description();
        return {};
    }
}

// ---- popup helpers (detached threads so we never block Steam) ----

// Surface a missing pattern file to the user, with enough detail to either
// (a) drop a file in manually, (b) check the upstream repo, or (c) file
// an actionable bug report.  We deliberately only disable hooks for the
// failing module — the rest of OpenSteamTool keeps working.
static void ShowDownloadFailedPopup(const std::string& dllName,
                                    const std::string& sha256,
                                    const std::string& component)
{
    SteamDiagnostics::ShowWarning(
        "OpenSteamTool - Unsupported Steam Version",
        "OpenSteamTool: signature file not found for " + dllName + ".\n\n"
        "Hooks that depend on " + dllName + " are disabled for this session; "
        "other modules are unaffected.\n\n"
        "You can:\n"
        "  1. Wait for the next signature update, then restart Steam.\n"
        "  2. Drop a matching TOML at:\n"
        "       <Steam>\\opensteamtool\\pattern\\" + component + "\\" + sha256 + ".toml\n"
        "  3. Check upstream:\n"
        "       https://github.com/madoiscool/steam-monitor/tree/pattern/" + component + "\n"
        "  4. Report the diagnostics below:\n"
        "       https://github.com/madoiscool/BetterSteamTools/issues");
}

} // namespace

// ---- public API ----

namespace PatternLoader {

    constexpr const char* kPatternChannel = "pattern";

bool Load(OSTPlatform::DynamicLibrary::ModuleHandle module, const std::string& dllPath, const std::string& component)
{
    namespace fs = std::filesystem;

#ifdef _WIN32
    // Delegate fetch + cache + mirror fallback to RemoteToml.
    RemoteToml::Result r = RemoteToml::Fetch({
        kPatternChannel,
        component,
        dllPath,
    });

    if (r.ok) {
        std::string parseErr;
        PatternMap map = ParsePatternString(r.body, &parseErr);
        if (!map.empty()) {
            LOG_INFO("PatternLoader: loaded {} patterns for {} ({})",
                     map.size(), component, r.fromCache ? "cache fallback" : "remote");
            g_moduleMaps[module] = std::move(map);
            return true;
        }
        LOG_WARN("PatternLoader: TOML for {} parsed empty ({})",
                 component, parseErr.empty() ? "no entries" : parseErr);
    }

    // Total failure — popup + disable module's hooks.
    std::string dllName = fs::path(dllPath).filename().string();
    std::string sha     = r.sha256.empty() ? "(hash failed)" : r.sha256;
    ShowDownloadFailedPopup(dllName, sha, component);
    g_failedModules.insert(module);
    return false;
#else
    // HexorTeam Linux Port — Original Linux implementation by HexorTeam.
    // On Linux Steam (steamrt64), resolve key hook targets dynamically from the
    // on-disk ELF immediately (avoiding 404 RemoteToml waits during early boot).
    if (component == "steamclient" || component == "steamui") {
        PatternMap linuxMap;
        int fd = open(dllPath.c_str(), O_RDONLY);
        if (fd >= 0) {
            struct stat st{};
            if (fstat(fd, &st) == 0 && st.st_size > static_cast<off_t>(sizeof(Elf64_Ehdr))) {
                const size_t fileSize = static_cast<size_t>(st.st_size);
                void* map = mmap(nullptr, fileSize, PROT_READ, MAP_PRIVATE, fd, 0);
                if (map != MAP_FAILED) {
                    const auto* base = static_cast<const uint8_t*>(map);
                    const auto* ehdr = reinterpret_cast<const Elf64_Ehdr*>(base);
                    if (std::memcmp(ehdr->e_ident, ELFMAG, SELFMAG) == 0 &&
                        ehdr->e_shoff > 0 && ehdr->e_shnum > 0 &&
                        ehdr->e_shoff + static_cast<uint64_t>(ehdr->e_shnum) * ehdr->e_shentsize <= fileSize) {
                        const auto* shdrs = reinterpret_cast<const Elf64_Shdr*>(base + ehdr->e_shoff);
                        const char* shstrs = reinterpret_cast<const char*>(base + shdrs[ehdr->e_shstrndx].sh_offset);
                        const Elf64_Shdr* textSec = nullptr;
                        const Elf64_Shdr* relaDynSec = nullptr;
                        for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
                            const char* sname = shstrs + shdrs[i].sh_name;
                            if (std::strcmp(sname, ".text") == 0) textSec = &shdrs[i];
                            else if (std::strcmp(sname, ".rela.dyn") == 0) relaDynSec = &shdrs[i];
                        }
                        auto offToVaddr = [&](size_t foff) -> uintptr_t {
                            for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
                                if (shdrs[i].sh_addr != 0 &&
                                    foff >= shdrs[i].sh_offset &&
                                    foff < shdrs[i].sh_offset + shdrs[i].sh_size) {
                                    return static_cast<uintptr_t>(shdrs[i].sh_addr + (foff - shdrs[i].sh_offset));
                                }
                            }
                            return 0;
                        };
                        auto vaddrToOff = [&](uintptr_t va) -> size_t {
                            for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
                                if (shdrs[i].sh_addr != 0 && shdrs[i].sh_type != SHT_NOBITS &&
                                    va >= shdrs[i].sh_addr &&
                                    va < shdrs[i].sh_addr + shdrs[i].sh_size) {
                                    return static_cast<size_t>(shdrs[i].sh_offset + (va - shdrs[i].sh_addr));
                                }
                            }
                            return 0;
                        };
                        auto findStringVa = [&](const char* str) -> uintptr_t {
                            const void* found = memmem(base, fileSize, str, std::strlen(str) + 1);
                            if (!found) return 0;
                            return offToVaddr(static_cast<const uint8_t*>(found) - base);
                        };
                        auto findFuncByStringXref = [&](const char* str, size_t minOffset = 0) -> uintptr_t {
                            if (!textSec) return 0;
                            const uintptr_t strVa = findStringVa(str);
                            if (!strVa) return 0;
                            const uintptr_t tOff  = textSec->sh_offset;
                            const uintptr_t tAddr = textSec->sh_addr;
                            const size_t    tSize = textSec->sh_size;
                            const uintptr_t bias  = tAddr - tOff;
                            for (size_t i = 0; i + 7 < tSize; ++i) {
                                const uint8_t b0 = base[tOff + i];
                                const uint8_t b1 = base[tOff + i + 1];
                                const uint8_t modrm = base[tOff + i + 2];
                                if ((b0 == 0x48 || b0 == 0x4c) && b1 == 0x8d && (modrm & 0xc7) == 0x05) {
                                    int32_t disp = 0;
                                    std::memcpy(&disp, base + tOff + i + 3, 4);
                                    if (static_cast<uintptr_t>(static_cast<intptr_t>(tAddr + i + 7) + disp) == strVa) {
                                        for (size_t p = tOff + i; p > tOff && (tOff + i) - p < 0x4000; --p) {
                                            if (base[p - 1] == 0xcc && ((p + bias) % 16) == 0) {
                                                const uintptr_t fnVa = p + bias;
                                                if ((tAddr + i) - fnVa >= minOffset) {
                                                    return fnVa;
                                                }
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            return 0;
                        };
                        auto findVtableByRtti = [&](const char* rttiName) -> uintptr_t {
                            if (!relaDynSec) return 0;
                            const uintptr_t rttiVa = findStringVa(rttiName);
                            if (!rttiVa) return 0;
                            const auto* relas = reinterpret_cast<const Elf64_Rela*>(base + relaDynSec->sh_offset);
                            const size_t count = relaDynSec->sh_size / sizeof(Elf64_Rela);
                            uintptr_t typeinfoVa = 0;
                            for (size_t i = 0; i < count; ++i) {
                                if (ELF64_R_TYPE(relas[i].r_info) == R_X86_64_RELATIVE &&
                                    static_cast<uintptr_t>(relas[i].r_addend) == rttiVa) {
                                    typeinfoVa = static_cast<uintptr_t>(relas[i].r_offset - 8);
                                    break;
                                }
                            }
                            if (!typeinfoVa) return 0;
                            for (size_t i = 0; i < count; ++i) {
                                if (ELF64_R_TYPE(relas[i].r_info) == R_X86_64_RELATIVE &&
                                    static_cast<uintptr_t>(relas[i].r_addend) == typeinfoVa) {
                                    return static_cast<uintptr_t>(relas[i].r_offset + 8);
                                }
                            }
                            return 0;
                        };
                        auto isTextVa = [&](uintptr_t va) -> bool {
                            return textSec && va >= textSec->sh_addr && va < textSec->sh_addr + textSec->sh_size;
                        };

                        if (component == "steamclient" && textSec) {
                            const uintptr_t tOff  = textSec->sh_offset;
                            const uintptr_t tAddr = textSec->sh_addr;
                            const size_t    tSize = textSec->sh_size;
                            const uintptr_t bias  = tAddr - tOff;

                            const uintptr_t checkRva = findFuncByStringXref("CheckAppOwnership");
                            if (checkRva != 0) {
                                linuxMap[Fnv1aHash("CheckAppOwnership")] = {"CheckAppOwnership", checkRva, {}};
                                const size_t fnOff = checkRva - bias;
                                for (size_t k = 0; k + 9 < 0x600 && fnOff + k + 9 < tOff + tSize; ++k) {
                                    if (base[fnOff + k] == 0xe8 &&
                                        base[fnOff + k + 5] == 0x83 &&
                                        base[fnOff + k + 6] == 0x78 &&
                                        base[fnOff + k + 7] == 0x18 &&
                                        base[fnOff + k + 8] == 0x03) {
                                        int32_t disp = 0;
                                        std::memcpy(&disp, base + fnOff + k + 1, 4);
                                        uintptr_t pkgRva = static_cast<uintptr_t>(static_cast<intptr_t>(checkRva + k + 5) + disp);
                                        linuxMap[Fnv1aHash("GetPackageInfo")] = {"GetPackageInfo", pkgRva, {}};
                                        break;
                                    }
                                }
                            }

                            if (const uintptr_t rva = findFuncByStringXref("BuildDepotDependency")) {
                                linuxMap[Fnv1aHash("BuildDepotDependency")] = {"BuildDepotDependency", rva, {}};
                            }
                            if (const uintptr_t rva = findFuncByStringXref("%s/depotcache/%d_%llu.manifest", 0x80)) {
                                linuxMap[Fnv1aHash("YldLoadDepotManifest")] = {"YldLoadDepotManifest", rva, {}};
                            }
                            if (const uintptr_t rva = findFuncByStringXref("CWebSocketConnection::BBuildAndAsyncSendFrame")) {
                                linuxMap[Fnv1aHash("BBuildAndAsyncSendFrame")] = {"BBuildAndAsyncSendFrame", rva, {}};
                            }
                            if (const uintptr_t rva = findFuncByStringXref("CCMInterface::RecvPkt")) {
                                linuxMap[Fnv1aHash("RecvPkt")] = {"RecvPkt", rva, {}};
                            }
                            if (const uintptr_t runLicRva = findFuncByStringXref("CUser::RunPendingLicensesCheck")) {
                                const size_t fnOff = runLicRva - bias;
                                for (size_t k = 0; k + 10 < 0x100 && fnOff + k + 5 < tOff + tSize; ++k) {
                                    if (base[fnOff + k] == 0xc6 && base[fnOff + k + 1] == 0x83 &&
                                        base[fnOff + k + 6] == 0x00) {
                                        // Find the `call` (e8 rel32) right after clearing pending flag.
                                        for (size_t c = k + 7; c < k + 24 && fnOff + c + 5 < tOff + tSize; ++c) {
                                            if (base[fnOff + c] == 0xe8) {
                                                int32_t disp = 0;
                                                std::memcpy(&disp, base + fnOff + c + 1, 4);
                                                uintptr_t procRva = static_cast<uintptr_t>(static_cast<intptr_t>(runLicRva + c + 5) + disp);
                                                if (isTextVa(procRva)) {
                                                    linuxMap[Fnv1aHash("ProcessPendingLicenseUpdates")] = {
                                                        "ProcessPendingLicenseUpdates", procRva, {}};
                                                }
                                                break;
                                            }
                                        }
                                        break;
                                    }
                                }
                            }

                            const uintptr_t cfgVtVa = findVtableByRtti("12CConfigStore");
                            const uintptr_t setBinVa = findFuncByStringXref("CConfigStore::SetBinary");
                            if (cfgVtVa && setBinVa) {
                                const size_t vtOff = vaddrToOff(cfgVtVa);
                                if (vtOff) {
                                    for (size_t idx = 8; idx < 28 && vtOff + idx * 8 <= fileSize; ++idx) {
                                        uint64_t slot = 0;
                                        std::memcpy(&slot, base + vtOff + idx * 8, 8);
                                        if (static_cast<uintptr_t>(slot) == setBinVa) {
                                            uint64_t getBinSlot = 0;
                                            std::memcpy(&getBinSlot, base + vtOff + (idx - 8) * 8, 8);
                                            if (isTextVa(static_cast<uintptr_t>(getBinSlot))) {
                                                linuxMap[Fnv1aHash("ConfigStoreGetBinary")] = {
                                                    "ConfigStoreGetBinary", static_cast<uintptr_t>(getBinSlot), {}};
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        } else if (component == "steamui" && textSec) {
                            if (const uintptr_t rva = findFuncByStringXref("CSteamUIAppController::FillInAppOverview")) {
                                linuxMap[Fnv1aHash("FillInAppOverview")] = {"FillInAppOverview", rva, {}};
                            }
                            if (const uintptr_t rva = findFuncByStringXref("CSteamUIAppController::BuildCompleteAppOverviewChange - app")) {
                                linuxMap[Fnv1aHash("BuildCompleteAppOverviewChange")] = {"BuildCompleteAppOverviewChange", rva, {}};
                            }
                            if (const uintptr_t rva = findFuncByStringXref("CUpdateManager::MarkAppChange")) {
                                linuxMap[Fnv1aHash("MarkAppChange")] = {"MarkAppChange", rva, {}};
                            }
                            if (const uintptr_t rva = findFuncByStringXref("CSteamUIAppController::GetAppByID")) {
                                linuxMap[Fnv1aHash("GetAppByID")] = {"GetAppByID", rva, {}};
                            }
                            if (const uintptr_t uiVtVa = findVtableByRtti("21CSteamUIAppController")) {
                                const size_t vtOff = vaddrToOff(uiVtVa);
                                if (vtOff && vtOff + 4 * 8 <= fileSize) {
                                    uint64_t runFrameSlot = 0;
                                    std::memcpy(&runFrameSlot, base + vtOff + 3 * 8, 8);
                                    if (isTextVa(static_cast<uintptr_t>(runFrameSlot))) {
                                        linuxMap[Fnv1aHash("CSteamUIAppControllerRunFrame")] = {
                                            "CSteamUIAppControllerRunFrame", static_cast<uintptr_t>(runFrameSlot), {}};
                                    }
                                }
                            }
                        }
                    }
                    munmap(map, fileSize);
                }
            }
            close(fd);
        }
        if (!linuxMap.empty()) {
            LOG_INFO("PatternLoader: Linux dynamic ELF resolved {} patterns for {}", linuxMap.size(), component);
            g_moduleMaps[module] = std::move(linuxMap);
            return true;
        }
    }
    LOG_WARN("PatternLoader: no Linux patterns for {} (continuing without popup)", component);
    g_moduleMaps[module] = PatternMap{};
    return false;
#endif
}

void* FindPattern(OSTPlatform::DynamicLibrary::ModuleHandle module, const char* funcName)
{
    // If the whole module's pattern file failed to load, stay quiet — the
    // user already saw one popup and the main.log already has the warning.
    // No point amplifying that into one log line per hook plus a second
    // "missing functions" popup later.
    if (g_failedModules.count(module)) {
        return nullptr;
    }

    uint32_t key = Fnv1aHash(funcName);

    auto mapIt = g_moduleMaps.find(module);
    if (mapIt == g_moduleMaps.end()) {
        // Load() was never called for this module.
        LOG_WARN("PatternLoader: FindPattern called for module that was never loaded "
                 "('{}')", funcName);
        g_missingFunctions.emplace_back(funcName);
        return nullptr;
    }

    auto& map = mapIt->second;
    auto entryIt = map.find(key);
    if (entryIt == map.end()) {
        LOG_WARN("PatternLoader: no entry for '{}' (key=0x{:08X})", funcName, key);
        g_missingFunctions.emplace_back(funcName);
        return nullptr;
    }

    const PatternEntry& entry = entryIt->second;

    // Priority 1: RVA direct offset
    if (entry.rva != 0) {
#ifdef _WIN32
        void* addr = reinterpret_cast<void*>(
            reinterpret_cast<uintptr_t>(module) + entry.rva);
#else
        auto img = OSTPlatform::Memory::GetModuleImage(module);
        if (!img) {
            return nullptr;
        }
        void* addr = reinterpret_cast<void*>(img->base + entry.rva);
#endif
        LOG_DEBUG("PatternLoader: {} resolved via RVA 0x{:X}", funcName, entry.rva);
        return addr;
    }

    // Priority 2: byte-signature scan
    if (!entry.sig.empty()) {
        std::vector<uint8_t> bytes, mask;
        if (ParseSig(entry.sig, bytes, mask)) {
            void* addr = ScanModule(module, bytes, mask);
            if (addr) {
                uintptr_t rva = reinterpret_cast<uintptr_t>(addr) -
                                reinterpret_cast<uintptr_t>(module);
                LOG_DEBUG("PatternLoader: {} resolved via sig @ RVA 0x{:X}",
                          funcName, rva);
                return addr;
            }
            LOG_WARN("PatternLoader: sig scan miss for '{}' (pattern parsed OK, "
                     "no match in module image)", funcName);
        } else {
            LOG_WARN("PatternLoader: malformed sig for '{}': '{}'",
                     funcName, entry.sig);
        }
    } else {
        LOG_WARN("PatternLoader: entry for '{}' has neither rva nor sig", funcName);
    }

    g_missingFunctions.emplace_back(funcName);
    return nullptr;
}

void ReportMissingFunctions()
{
    if (g_missingFunctions.empty()) return;

    // Build the list
    std::string list;
    for (const auto& name : g_missingFunctions)
        list += "  - " + name + "\n";
    g_missingFunctions.clear();

#ifdef _WIN32
    SteamDiagnostics::ShowWarning(
        "OpenSteamTool - Missing Signatures",
        "OpenSteamTool: some functions could not be located.\n\n"
        "The following functions were not found in the signature file:\n" +
        list +
        "\nHooks for these functions are disabled for this session.\n\n"
        "Please report this at:\n"
        "https://github.com/madoiscool/BetterSteamTools/issues");
#else
    LOG_WARN("PatternLoader: missing functions on Linux:\n{}", list);
#endif
}

} // namespace PatternLoader
