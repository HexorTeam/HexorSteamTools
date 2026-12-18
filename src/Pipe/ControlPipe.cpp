#include "Pipe/ControlPipe.h"

#include "dllmain.h"
#include "Hook/Hooks_Misc.h"
#include "Hook/Hooks_Package.h"
#include "Hook/Hooks_SteamUI.h"
#include "Utils/CloudRedirect/CloudRedirectHost.h"
#include "Utils/Config/Config.h"
#include "Utils/Config/LuaConfig.h"
#include "Utils/Logging/Log.h"
#include "Utils/Update/AppUpdater.h"

#ifdef _WIN32
#include <Windows.h>
#include <atomic>
#include <charconv>
#include <string>
#include <string_view>
#include <thread>

namespace ControlPipe {
namespace {

    constexpr const char* kPipeName = R"(\\.\pipe\HexorSteamToolsCtrl)";

    std::atomic<bool> g_running{false};
    std::thread g_thread;

    std::string Trim(std::string_view sv) {
        while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n'))
            sv.remove_prefix(1);
        while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n'))
            sv.remove_suffix(1);
        return std::string(sv);
    }

    std::string HandleCommand(std::string_view raw) {
        const std::string line = Trim(raw);
        if (line.empty()) return R"({"ok":false,"error":"empty_command"})";

        const size_t sp = line.find(' ');
        const std::string cmd = sp == std::string::npos ? line : line.substr(0, sp);
        const std::string arg = sp == std::string::npos ? std::string() : Trim(line.substr(sp + 1));

        if (cmd == "ping") {
            return R"({"ok":true,"pong":true})";
        }
        if (cmd == "status") {
            return std::string(R"({"ok":true,"onlinefix":)") +
                   (Hooks_Misc::IsOnlineFixActive() ? "true" : "false") +
                   R"(,"real_appid":)" + std::to_string(Hooks_Misc::ResolveAppId()) +
                   R"(,"cloud_redirect":)" + (CloudRedirectHost::IsActive() ? "true" : "false") +
                   R"(,"active_downloads":)" + std::to_string(Hooks_SteamUI::ActiveDownloadCount()) +
                   "}";
        }
        if (cmd == "reload_config") {
            const std::string cfgPath = std::string(SteamInstallPath) + "\\opensteamtool.toml";
            const auto res = Config::Load(cfgPath);
            return std::string(R"({"ok":true,"action":"reload_config","applied":)") +
                   (res.applied ? "true" : "false") + "}";
        }
        if (cmd == "reload_lua") {
            const std::string luaDir = std::string(SteamInstallPath) + "\\config\\stplug-in";
            const auto dirs = LuaConfig::MergeWatchDirs(Config::GetLuaPaths(), luaDir);
            LuaConfig::ReloadDirectories(dirs);
            Hooks_Package::NotifyLicenseChanged();
            CloudRedirectHost::SyncAppSet();
            return R"({"ok":true,"action":"reload_lua"})";
        }
        if (cmd == "refresh_app") {
            uint32_t appId = 0;
            if (arg.empty() ||
                std::from_chars(arg.data(), arg.data() + arg.size(), appId).ec != std::errc{} ||
                appId == 0) {
                return R"({"ok":false,"error":"invalid_appid"})";
            }
            if (LuaConfig::IsOwned(appId)) {
                Hooks_SteamUI::QueueAddition(appId);
            } else {
                Hooks_SteamUI::QueueReeval(appId);
            }
            return std::string(R"({"ok":true,"action":"refresh_app","appid":)") +
                   std::to_string(appId) + "}";
        }
        if (cmd == "restart_steam") {
            AppUpdater::RestartSteam();
            return R"({"ok":true,"action":"restart_steam"})";
        }

        return R"({"ok":false,"error":"unknown_command"})";
    }

    void ServerLoop() {
        while (g_running.load(std::memory_order_acquire)) {
            HANDLE pipe = CreateNamedPipeA(
                kPipeName,
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                4096,
                4096,
                0,
                nullptr);
            if (pipe == INVALID_HANDLE_VALUE) {
                Sleep(250);
                continue;
            }

            const BOOL connected = ConnectNamedPipe(pipe, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED;
            if (connected && g_running.load(std::memory_order_acquire)) {
                char buf[2048];
                DWORD read = 0;
                if (ReadFile(pipe, buf, sizeof(buf) - 1, &read, nullptr) && read > 0) {
                    buf[read] = '\0';
                    std::string reply = HandleCommand(std::string_view(buf, read));
                    reply.push_back('\n');
                    DWORD written = 0;
                    WriteFile(pipe, reply.data(), static_cast<DWORD>(reply.size()), &written, nullptr);
                    FlushFileBuffers(pipe);
                }
            }
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
        }
    }

} // namespace

    void Start() {
        if (g_running.exchange(true)) return;
        g_thread = std::thread(ServerLoop);
        LOG_INFO("ControlPipe listening on {}", kPipeName);
    }

    void Stop() {
        if (!g_running.exchange(false)) return;
        // Wake ConnectNamedPipe if it is waiting for a client.
        HANDLE wake = CreateFileA(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (wake != INVALID_HANDLE_VALUE) {
            CloseHandle(wake);
        }
        if (g_thread.joinable()) {
            g_thread.join();
        }
    }

} // namespace ControlPipe
#else
// HexorTeam Linux Port — ControlPipe Windows named pipe stub on Linux.
namespace ControlPipe {
    void Start() {}
    void Stop() {}
} // namespace ControlPipe
#endif
