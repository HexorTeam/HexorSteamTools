// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/DynamicLibrary.h"

#include <cerrno>
#include <cstring>
#include <dlfcn.h>
#include <link.h>
#include <unistd.h>

namespace OSTPlatform::DynamicLibrary {

ModuleHandle Load(const std::filesystem::path& path) {
    return dlopen(path.c_str(), RTLD_NOW | RTLD_GLOBAL);
}

ModuleHandle GetLoaded(std::string_view moduleName) {
    struct Search {
        std::string_view target;
        std::string matchedPath;
    } ctx{moduleName, {}};

    dl_iterate_phdr(
        [](struct dl_phdr_info* info, size_t, void* data) -> int {
            if (!info->dlpi_name || !info->dlpi_name[0]) {
                return 0;
            }
            auto* s = static_cast<Search*>(data);
            std::string_view name(info->dlpi_name);
            const size_t slash = name.find_last_of('/');
            const std::string_view base = (slash == std::string_view::npos) ? name : name.substr(slash + 1);
            if (base == s->target || name.find(s->target) != std::string_view::npos) {
                s->matchedPath = std::string(name);
                return 1;
            }
            return 0;
        },
        &ctx);

    if (ctx.matchedPath.empty()) {
        return nullptr;
    }
    return dlopen(ctx.matchedPath.c_str(), RTLD_NOLOAD | RTLD_NOW);
}

void* GetSymbol(ModuleHandle module, const char* symbolName) {
    if (!module || !symbolName) {
        return nullptr;
    }
    return dlsym(module, symbolName);
}

void* GetSymbol(ModuleHandle, uint16_t) {
    // ELF shared objects do not resolve exports by ordinal.
    return nullptr;
}

uint32_t GetLastErrorCode() {
    return static_cast<uint32_t>(errno);
}

std::string GetCurrentDirectoryPath() {
    char buf[4096]{};
    if (getcwd(buf, sizeof(buf))) {
        return std::string(buf);
    }
    return {};
}

std::string GetSystemDirectoryPath() {
    return "/usr/lib";
}

std::filesystem::path GetModuleDirectory(ModuleHandle module) {
    if (!module) {
        return {};
    }
    struct link_map* lm = nullptr;
    if (dlinfo(module, RTLD_DI_LINKMAP, &lm) == 0 && lm && lm->l_name && lm->l_name[0]) {
        return std::filesystem::path(lm->l_name).parent_path();
    }
    return {};
}

std::filesystem::path GetMainExecutablePath() {
    char buf[4096]{};
    const ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n > 0) {
        return std::filesystem::path(std::string(buf, static_cast<size_t>(n)));
    }
    return {};
}

} // namespace OSTPlatform::DynamicLibrary
