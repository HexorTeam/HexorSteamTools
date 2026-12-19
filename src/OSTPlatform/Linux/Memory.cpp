// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/Memory.h"

#include <algorithm>
#include <cstdio>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <unistd.h>

namespace OSTPlatform::Memory {

std::optional<ModuleImage> GetModuleImage(DynamicLibrary::ModuleHandle module) {
    if (!module) {
        return std::nullopt;
    }

    struct link_map* lm = nullptr;
    if (dlinfo(module, RTLD_DI_LINKMAP, &lm) != 0 || !lm) {
        return std::nullopt;
    }

    const uintptr_t loadBias = static_cast<uintptr_t>(lm->l_addr);
    struct Query {
        uintptr_t targetBias;
        std::optional<ModuleImage> out;
    } q{loadBias, std::nullopt};

    dl_iterate_phdr(
        [](struct dl_phdr_info* info, size_t, void* data) -> int {
            auto* qp = static_cast<Query*>(data);
            if (static_cast<uintptr_t>(info->dlpi_addr) != qp->targetBias) {
                return 0;
            }
            uintptr_t minVaddr = UINTPTR_MAX;
            uintptr_t maxVaddr = 0;
            for (ElfW(Half) i = 0; i < info->dlpi_phnum; ++i) {
                if (info->dlpi_phdr[i].p_type != PT_LOAD) {
                    continue;
                }
                const uintptr_t lo = info->dlpi_addr + info->dlpi_phdr[i].p_vaddr;
                const uintptr_t hi = lo + info->dlpi_phdr[i].p_memsz;
                minVaddr = std::min(minVaddr, lo);
                maxVaddr = std::max(maxVaddr, hi);
            }
            if (minVaddr < maxVaddr) {
                qp->out = ModuleImage{
                    reinterpret_cast<uint8_t*>(minVaddr),
                    static_cast<size_t>(maxVaddr - minVaddr),
                };
            }
            return 1;
        },
        &q);

    return q.out;
}

bool WriteExecutableByte(void* target, uint8_t value) {
    if (!target) {
        return false;
    }
    const long pageSize = sysconf(_SC_PAGESIZE);
    const uintptr_t addr = reinterpret_cast<uintptr_t>(target);
    const uintptr_t page = addr & ~(static_cast<uintptr_t>(pageSize) - 1);
    if (mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(pageSize),
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return false;
    }
    *static_cast<uint8_t*>(target) = value;
    mprotect(reinterpret_cast<void*>(page), static_cast<size_t>(pageSize),
             PROT_READ | PROT_EXEC);
    return true;
}

bool IsReadable(const void* addr, size_t bytes) {
    if (!addr || bytes == 0) {
        return false;
    }
    const uintptr_t start = reinterpret_cast<uintptr_t>(addr);
    const uintptr_t end = start + bytes;
    if (end < start) {
        return false;
    }

    FILE* f = std::fopen("/proc/self/maps", "r");
    if (!f) {
        return false;
    }

    uintptr_t covered = start;
    char line[512];
    while (covered < end && std::fgets(line, sizeof(line), f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8]{};
        if (std::sscanf(line, "%llx-%llx %4s", &lo, &hi, perms) != 3) {
            continue;
        }
        if (hi <= covered || lo > covered) {
            if (lo > covered) {
                break;
            }
            continue;
        }
        if (perms[0] != 'r') {
            break;
        }
        covered = static_cast<uintptr_t>(hi);
    }

    std::fclose(f);
    return covered >= end;
}

} // namespace OSTPlatform::Memory
