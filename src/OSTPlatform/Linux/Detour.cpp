// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/Detour.h"

#include <cstdint>
#include <cstring>
#include <mutex>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

namespace OSTPlatform::Detour {

namespace {

struct PendingOp {
    bool attach = true;
    void** target = nullptr;
    void* detour = nullptr;
};

struct InstalledHook {
    void** targetSlot = nullptr;
    void* originalAddr = nullptr;
    void* detourAddr = nullptr;
    void* trampoline = nullptr;
    size_t stolenLen = 0;
    uint8_t savedBytes[32]{};
};

std::mutex g_detourMutex;
bool g_inTransaction = false;
std::vector<PendingOp> g_pending;
std::vector<InstalledHook> g_installed;

// Decodes whole x86_64 instructions at `p` until at least 14 bytes are covered.
// Handles common Steamworks prologues (push, mov, lea, sub/add rsp, xor, test, endbr64).
size_t MeasureStealLen(const uint8_t* p) {
    size_t off = 0;
    while (off < 14) {
        if (off >= 24) {
            return 0;
        }
        size_t len = 0;
        uint8_t b0 = p[off];

        // endbr64 (f3 0f 1e fa)
        if (b0 == 0xf3 && p[off + 1] == 0x0f && p[off + 2] == 0x1e && p[off + 3] == 0xfa) {
            off += 4;
            continue;
        }
        // nop (90) / multi-byte nop (0f 1f ...)
        if (b0 == 0x90) {
            off += 1;
            continue;
        }

        bool hasRex = (b0 >= 0x40 && b0 <= 0x4f);
        size_t cur = off + (hasRex ? 1 : 0);
        uint8_t op = p[cur];

        if (op >= 0x50 && op <= 0x57) {
            len = (cur - off) + 1; // push r64
        } else if (op == 0x89 || op == 0x8b || op == 0x8d || op == 0x31 || op == 0x33 || op == 0x85) {
            // mov / lea / xor / test with ModRM
            uint8_t modrm = p[cur + 1];
            uint8_t mod = (modrm >> 6) & 3;
            uint8_t rm = modrm & 7;
            // Reject RIP-relative (mod==0 && rm==5) so we don't relocate disp32 without fixup.
            if (mod == 0 && rm == 5) {
                return 0;
            }
            size_t extra = 2;
            if (mod != 3 && rm == 4) {
                extra += 1; // SIB
                if (mod == 0 && (p[cur + 2] & 7) == 5) {
                    extra += 4;
                }
            }
            if (mod == 1) extra += 1;
            if (mod == 2) extra += 4;
            len = (cur - off) + extra;
        } else if (op == 0x83) {
            uint8_t modrm = p[cur + 1];
            uint8_t mod = (modrm >> 6) & 3;
            uint8_t rm = modrm & 7;
            if (mod == 0 && rm == 5) return 0;
            size_t extra = 2 + (mod != 3 && rm == 4 ? 1 : 0) + (mod == 1 ? 1 : (mod == 2 ? 4 : 0)) + 1;
            len = (cur - off) + extra;
        } else if (op == 0x81) {
            uint8_t modrm = p[cur + 1];
            uint8_t mod = (modrm >> 6) & 3;
            uint8_t rm = modrm & 7;
            if (mod == 0 && rm == 5) return 0;
            size_t extra = 2 + (mod != 3 && rm == 4 ? 1 : 0) + (mod == 1 ? 1 : (mod == 2 ? 4 : 0)) + 4;
            len = (cur - off) + extra;
        } else if (op == 0x64 && (p[cur + 1] == 0x48 || p[cur + 1] == 0x4c) && p[cur + 2] == 0x8b) {
            // mov %fs:0x28, %reg (64 48 8b 04 25 28 00 00 00)
            len = (cur - off) + 9;
        } else {
            return 0;
        }

        off += len;
    }
    return off;
}

void WriteAbsJmp(void* dst, const void* target) {
    auto* p = static_cast<uint8_t*>(dst);
    p[0] = 0xFF;
    p[1] = 0x25;
    p[2] = 0x00;
    p[3] = 0x00;
    p[4] = 0x00;
    p[5] = 0x00;
    uint64_t addr = reinterpret_cast<uintptr_t>(target);
    std::memcpy(p + 6, &addr, 8);
}

bool SetPageRWX(uintptr_t start, size_t len, int prot) {
    const long pageSize = sysconf(_SC_PAGESIZE);
    const uintptr_t pageStart = start & ~(static_cast<uintptr_t>(pageSize) - 1);
    const size_t pageSpan =
        ((start + len - pageStart) + static_cast<size_t>(pageSize) - 1) &
        ~(static_cast<size_t>(pageSize) - 1);
    return mprotect(reinterpret_cast<void*>(pageStart), pageSpan, prot) == 0;
}

bool ApplyAttach(void** target, void* detour) {
    if (!target || !*target || !detour) {
        return false;
    }
    const uintptr_t targetAddr = reinterpret_cast<uintptr_t>(*target);
    const size_t stealLen = MeasureStealLen(reinterpret_cast<const uint8_t*>(targetAddr));
    if (stealLen < 14 || stealLen > sizeof(InstalledHook::savedBytes)) {
        return false;
    }

    void* tramp = mmap(nullptr, stealLen + 14, PROT_READ | PROT_WRITE | PROT_EXEC,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tramp == MAP_FAILED) {
        return false;
    }

    InstalledHook hook{};
    hook.targetSlot = target;
    hook.originalAddr = *target;
    hook.detourAddr = detour;
    hook.trampoline = tramp;
    hook.stolenLen = stealLen;
    std::memcpy(hook.savedBytes, reinterpret_cast<const void*>(targetAddr), stealLen);

    std::memcpy(tramp, hook.savedBytes, stealLen);
    WriteAbsJmp(static_cast<uint8_t*>(tramp) + stealLen,
                reinterpret_cast<const void*>(targetAddr + stealLen));

    if (!SetPageRWX(targetAddr, stealLen, PROT_READ | PROT_WRITE | PROT_EXEC)) {
        munmap(tramp, stealLen + 14);
        return false;
    }

    WriteAbsJmp(reinterpret_cast<void*>(targetAddr), detour);
    for (size_t i = 14; i < stealLen; ++i) {
        reinterpret_cast<uint8_t*>(targetAddr)[i] = 0x90;
    }
    SetPageRWX(targetAddr, stealLen, PROT_READ | PROT_EXEC);

    *target = tramp;
    g_installed.push_back(hook);
    return true;
}

bool ApplyDetach(void** target, void* detour) {
    if (!target) {
        return false;
    }
    for (size_t i = 0; i < g_installed.size(); ++i) {
        const auto& h = g_installed[i];
        if (h.targetSlot == target && h.detourAddr == detour) {
            const uintptr_t addr = reinterpret_cast<uintptr_t>(h.originalAddr);
            if (SetPageRWX(addr, h.stolenLen, PROT_READ | PROT_WRITE | PROT_EXEC)) {
                std::memcpy(reinterpret_cast<void*>(addr), h.savedBytes, h.stolenLen);
                SetPageRWX(addr, h.stolenLen, PROT_READ | PROT_EXEC);
            }
            *target = h.originalAddr;
            munmap(h.trampoline, h.stolenLen + 14);
            g_installed.erase(g_installed.begin() + static_cast<ptrdiff_t>(i));
            return true;
        }
    }
    return false;
}

} // namespace

bool BeginTransaction() {
    std::lock_guard<std::mutex> lk(g_detourMutex);
    g_pending.clear();
    g_inTransaction = true;
    return true;
}

bool CommitTransaction() {
    std::lock_guard<std::mutex> lk(g_detourMutex);
    bool allOk = true;
    for (const auto& op : g_pending) {
        if (op.attach) {
            if (!ApplyAttach(op.target, op.detour)) {
                allOk = false;
            }
        } else {
            if (!ApplyDetach(op.target, op.detour)) {
                allOk = false;
            }
        }
    }
    g_pending.clear();
    g_inTransaction = false;
    return allOk;
}

bool Attach(void** target, void* detour) {
    std::lock_guard<std::mutex> lk(g_detourMutex);
    if (!target || !*target || !detour) {
        return false;
    }
    if (g_inTransaction) {
        g_pending.push_back({true, target, detour});
        return true;
    }
    return ApplyAttach(target, detour);
}

bool Detach(void** target, void* detour) {
    std::lock_guard<std::mutex> lk(g_detourMutex);
    if (!target || !detour) {
        return false;
    }
    if (g_inTransaction) {
        g_pending.push_back({false, target, detour});
        return true;
    }
    return ApplyDetach(target, detour);
}

} // namespace OSTPlatform::Detour
