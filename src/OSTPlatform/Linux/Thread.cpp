// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/Thread.h"

#include <memory>
#include <pthread.h>

namespace OSTPlatform::Thread {

NativeThreadHandle CurrentNativeThreadHandle() {
    return reinterpret_cast<NativeThreadHandle>(pthread_self());
}

bool StartDetached(std::function<uint32_t()> entry) {
    auto fn = std::make_unique<std::function<uint32_t()>>(std::move(entry));
    pthread_t tid{};
    auto trampoline = +[](void* arg) -> void* {
        std::unique_ptr<std::function<uint32_t()>> f(
            static_cast<std::function<uint32_t()>*>(arg));
        if (f && *f) {
            (*f)();
        }
        return nullptr;
    };
    if (pthread_create(&tid, nullptr, trampoline, fn.get()) != 0) {
        return false;
    }
    fn.release();
    pthread_detach(tid);
    return true;
}

} // namespace OSTPlatform::Thread
