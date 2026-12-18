// HexorTeam Linux Port — Original Linux LD_PRELOAD entrypoint by HexorTeam.
#include "dllmain.h"
#include "Hook/HookManager.h"
#include "OSTPlatform/include/DynamicLibrary.h"
#include "OSTPlatform/include/Thread.h"
#include "Utils/Config/Config.h"
#include "Utils/Config/ConfigFileWatcher.h"
#include "Utils/Config/LuaFileWatcher.h"
#include "Utils/SteamMetadata/IPCLoader.h"
#include "Utils/SteamMetadata/ManifestDonor.h"
#include "Utils/SteamMetadata/PatternLoader.h"
#include "Utils/SteamMetadata/SteamDiagnostics.h"

#include <cstdio>
#include <dlfcn.h>
#include <filesystem>
#include <link.h>
#include <string>
#include <unistd.h>
#include <vector>

namespace {

bool IsMainSteamClient() {
    auto exe = OSTPlatform::DynamicLibrary::GetMainExecutablePath();
    return exe.filename() == "steam";
}

std::string FindLoadedModulePath(const char* filename) {
    struct Search {
        const char* target;
        std::string found;
    } ctx{filename, {}};

    dl_iterate_phdr(
        [](struct dl_phdr_info* info, size_t, void* data) -> int {
            if (!info->dlpi_name || !info->dlpi_name[0]) {
                return 0;
            }
            auto* s = static_cast<Search*>(data);
            std::filesystem::path p(info->dlpi_name);
            if (p.filename() == s->target) {
                s->found = info->dlpi_name;
                return 1;
            }
            return 0;
        },
        &ctx);
    return ctx.found;
}

std::filesystem::path ResolveSteamRootFromModule(const std::filesystem::path& modPath) {
    std::error_code ec;
    auto dir = modPath.parent_path();
    if (std::filesystem::is_directory(dir / "config", ec)) {
        return dir;
    }
    if (std::filesystem::is_directory(dir.parent_path() / "config", ec)) {
        return dir.parent_path();
    }
    return dir;
}

uint32_t InitThread() {
    // Wait for steamrt64/steam to dlopen steamclient.so and steamui.so.
    std::string clientPath;
    std::string uiPath;
    for (int i = 0; i < 60; ++i) {
        if (clientPath.empty()) clientPath = FindLoadedModulePath("steamclient.so");
        if (uiPath.empty())     uiPath     = FindLoadedModulePath("steamui.so");
        if (!clientPath.empty() && !uiPath.empty()) break;
        usleep(500 * 1000);
    }

    if (clientPath.empty()) {
        return 1;
    }

    client_hModule = OSTPlatform::DynamicLibrary::GetLoaded("steamclient.so");
    ui_hModule     = OSTPlatform::DynamicLibrary::GetLoaded("steamui.so");
    if (!client_hModule) {
        return 1;
    }

    const std::filesystem::path steamRoot = ResolveSteamRootFromModule(clientPath);
    std::snprintf(SteamInstallPath, kRuntimePathCapacity, "%s", steamRoot.c_str());
    std::snprintf(SteamclientPath,  kRuntimePathCapacity, "%s", clientPath.c_str());
    std::snprintf(SteamUIPath,      kRuntimePathCapacity, "%s", uiPath.c_str());
    std::snprintf(LuaDir,           kRuntimePathCapacity, "%s/config/stplug-in", SteamInstallPath);
    std::snprintf(ConfigPath,       kRuntimePathCapacity, "%s/opensteamtool.toml", SteamInstallPath);

    auto selfHandle = OSTPlatform::DynamicLibrary::GetLoaded("HexorSteamTool.so");
    Log::Init(selfHandle ? selfHandle : client_hModule);
    LOG_INFO("HexorSteamTool Linux init started (steamRoot={})", SteamInstallPath);

    Config::Load(ConfigPath);
    Log::InitModules();
    Log::InstallPlatformLogSink();
    SteamDiagnostics::Initialize(SteamclientPath, SteamUIPath);

    if (ui_hModule && !uiPath.empty()) {
        PatternLoader::Load(ui_hModule, SteamUIPath, "steamui");
    }
    PatternLoader::Load(client_hModule, SteamclientPath, "steamclient");
    // HexorTeam Linux Port — skip IPCLoader RemoteToml 404 wait during early boot until Linux IPC TOMLs exist.

    std::vector<std::string> watchDirs =
        LuaConfig::MergeWatchDirs(Config::GetLuaPaths(), std::string(LuaDir));
    for (const auto& dir : watchDirs) {
        LuaConfig::ParseDirectory(dir);
    }

    LuaFileWatcher::Start(watchDirs);
    ConfigFileWatcher::Start(ConfigPath, LuaDir);

    if (ui_hModule) {
        SteamUI::CoreHook();
    }
    SteamClient::CoreHook();

    ManifestDonor::Start();
    LOG_INFO("HexorSteamTool Linux hooks initialized");
    return 0;
}

__attribute__((constructor)) void OnHexorSteamToolLoad() {
    if (!IsMainSteamClient()) {
        return;
    }
    OSTPlatform::Thread::StartDetached(InitThread);
}

__attribute__((destructor)) void OnHexorSteamToolUnload() {
    if (!IsMainSteamClient()) {
        return;
    }
    ManifestDonor::Stop();
    ConfigFileWatcher::Stop();
    LuaFileWatcher::Stop();
    SteamClient::CoreUnhook();
    if (ui_hModule) {
        SteamUI::CoreUnhook();
    }
}

} // namespace
