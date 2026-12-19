// HexorTeam Linux Port — Original Linux SIGTRAP handler (with int3 RIP rewind & TRAP_TRACE single-step) by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "include/Trap.h"

#include <mutex>
#include <signal.h>
#include <ucontext.h>

namespace OSTPlatform::Trap {

namespace {

struct RegisteredHandler {
    Handler fn = nullptr;
    struct sigaction prevTrap{};
    bool active = false;
};

std::mutex g_trapMutex;
RegisteredHandler* g_active = nullptr;

void SignalHandler(int sig, siginfo_t* info, void* uctxVoid) {
    auto* reg = g_active;
    if (!reg || !reg->fn || !uctxVoid) {
        return;
    }

    auto* uc = static_cast<ucontext_t*>(uctxVoid);
    ExceptionKind kind = ExceptionKind::Other;

    if (sig == SIGTRAP && info) {
        if (info->si_code == TRAP_TRACE) {
            kind = ExceptionKind::SingleStep;
        } else if (info->si_code == TRAP_BRKPT || info->si_code == SI_KERNEL) {
            kind = ExceptionKind::Breakpoint;
#if defined(__x86_64__)
            // Linux advances RIP past 0xCC on int3; rewind so InstructionPointer() and
            // resumed execution both land on the patched byte (matching Windows VEH).
            auto& rip = uc->uc_mcontext.gregs[REG_RIP];
            if (rip > 0 && *reinterpret_cast<const uint8_t*>(rip - 1) == 0xCC) {
                rip -= 1;
            }
#endif
        }
    }

    Context ctx(uctxVoid);
    if (reg->fn(kind, ctx)) {
        return;
    }
    if (reg->prevTrap.sa_sigaction && (reg->prevTrap.sa_flags & SA_SIGINFO)) {
        reg->prevTrap.sa_sigaction(sig, info, uctxVoid);
    }
}

} // namespace

uint64_t Context::InstructionPointer() const {
#if defined(__x86_64__)
    if (!nativeContext_) return 0;
    const auto* uc = static_cast<const ucontext_t*>(nativeContext_);
    return static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RIP]);
#else
    return 0;
#endif
}

uint64_t Context::Argument(int index) const {
#if defined(__x86_64__)
    if (!nativeContext_ || index <= 0) return 0;
    const auto* uc = static_cast<const ucontext_t*>(nativeContext_);
    switch (index) {
    case 1: return static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDI]);
    case 2: return static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSI]);
    case 3: return static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RDX]);
    case 4: return static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RCX]);
    case 5: return static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R8]);
    case 6: return static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_R9]);
    default: {
        const uint64_t rsp = static_cast<uint64_t>(uc->uc_mcontext.gregs[REG_RSP]);
        const auto* slot = reinterpret_cast<const uint64_t*>(rsp + static_cast<uint64_t>(index - 6) * 8);
        return *slot;
            }
    }
#else
    (void)index;
    return 0;
#endif
}

void Context::EnableSingleStep() {
#if defined(__x86_64__)
    if (!nativeContext_) return;
    auto* uc = static_cast<ucontext_t*>(nativeContext_);
    uc->uc_mcontext.gregs[REG_EFL] |= 0x100; // TF
#endif
}

HandlerHandle AddVectoredHandler(Handler handler) {
    if (!handler) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lk(g_trapMutex);
    auto* reg = new RegisteredHandler{};
    reg->fn = handler;
    struct sigaction sa{};
    sa.sa_sigaction = SignalHandler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    if (sigaction(SIGTRAP, &sa, &reg->prevTrap) == 0) {
        reg->active = true;
        g_active = reg;
        return reg;
    }
    delete reg;
    return nullptr;
}

void RemoveVectoredHandler(HandlerHandle handle) {
    if (!handle) {
        return;
    }
    std::lock_guard<std::mutex> lk(g_trapMutex);
    auto* reg = static_cast<RegisteredHandler*>(handle);
    if (reg->active) {
        sigaction(SIGTRAP, &reg->prevTrap, nullptr);
        if (g_active == reg) {
            g_active = nullptr;
        }
    }
    delete reg;
}

} // namespace OSTPlatform::Trap
