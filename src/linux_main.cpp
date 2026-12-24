// HexorTeam Linux Port — Original Linux LD_PRELOAD entrypoint by HexorTeam.
#include "dllmain.h"
#include "Hook/HookManager.h"
#include "OSTPlatform/include/DynamicLibrary.h"
#include "OSTPlatform/include/Thread.h"
#include "Utils/Config/Config.h"
#include "Utils/Config/ConfigFileWatcher.h"
#include "Utils/Config/LuaFileWatcher.h"
#include "Utils/CloudRedirect/CloudRedirectHost.h"
#include "Utils/SteamMetadata/IPCLoader.h"
#include "Utils/SteamMetadata/ManifestDonor.h"
#include "Utils/SteamMetadata/PatternLoader.h"
#include "Utils/SteamMetadata/SteamDiagnostics.h"
#include "Utils/Update/AppUpdater.h"

#include <cstdio>
#include <cstdlib>
#include <dlfcn.h>
#include <filesystem>
#include <link.h>
#include <sstream>
#include <string>
#include <atomic>
#include <unistd.h>
#include <vector>

namespace {

uint32_t InitThread();

// Keep audit inherited by Steam's wrapper chain, but avoid injecting it into
// Chromium/Steam runtime subprocesses that inherit Steam's environment.
bool IsAuditLoaded() {
    static const bool loaded = [] {
        return std::getenv("LD_AUDIT") != nullptr && std::getenv("LD_AUDIT")[0] != '\0';
    }();
    return loaded;
}

bool IsMainSteamClient() {
    auto exe = OSTPlatform::DynamicLibrary::GetMainExecutablePath();
    if (exe.filename() == "steam") {
        return true;
    }
    // SLSsteam uses LD_AUDIT and can load into the native Steam client name.
    return exe.filename() == "steamclient" || exe.filename() == "SLSsteamclient";
}

bool RunningUnderAudit() {
    return IsAuditLoaded();
}

bool IsAuditTargetProcess() {
    auto exe = OSTPlatform::DynamicLibrary::GetMainExecutablePath();
    const std::string name = exe.filename().string();
    return name == "steam" || name == "steamclient" || name == "SLSsteamclient";
}

void RemoveAuditFromChildEnvironment() {
    // SLSsteam strips its own LD_AUDIT entries inside steamwebhelper so that
    // the Chromium/Steam helper tree does not repeatedly load the audit hook.
    const char* raw = std::getenv("LD_AUDIT");
    if (!raw || !*raw) {
        return;
    }
    const std::string env = raw;
    std::string filtered;
    std::string entry;
    std::istringstream stream(env);
    while (std::getline(stream, entry, ':')) {
        if (entry.empty() || entry.find("HexorSteamTool") != std::string::npos ||
            entry.find("SLSsteam") != std::string::npos) {
            continue;
        }
        if (!filtered.empty()) filtered.push_back(':');
        filtered += entry;
    }
    if (filtered.empty()) {
        unsetenv("LD_AUDIT");
    } else {
        setenv("LD_AUDIT", filtered.c_str(), 1);
    }
}

void ActivateFromAudit() {
    if (!IsAuditTargetProcess()) {
        return;
    }
    if (OSTPlatform::DynamicLibrary::GetMainExecutablePath().filename() == "steamwebhelper") {
        RemoveAuditFromChildEnvironment();
        return;
    }
    static std::atomic<bool> started{false};
    if (!started.exchange(true)) {
        OSTPlatform::Thread::StartDetached([]() -> uint32_t {
            return InitThread();
        });
    }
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
    // Primary: <Steam>/hexorsteamtool.toml. Legacy fallback: <Steam>/opensteamtool.toml.
    const std::string configPath = Config::ResolveConfigPath(SteamInstallPath);
    std::snprintf(ConfigPath, kRuntimePathCapacity, "%s", configPath.c_str());

    auto selfHandle = OSTPlatform::DynamicLibrary::GetLoaded("HexorSteamTool.so");
    Log::Init(selfHandle ? selfHandle : client_hModule);

    LOG_INFO("HexorSteamTool Linux init started (steamRoot={})", SteamInstallPath);

    Config::Load(ConfigPath);
    Log::InitModules();
    // Self-update: drop a ".old" left by a previous staged update, then stage a new
    // build (applies on the next Steam start).
    if (const std::filesystem::path selfPath = FindLoadedModulePath("HexorSteamTool.so");
        !selfPath.empty()) {
        AppUpdater::CleanupStagedBackup(selfPath.string());
        if (Config::GetUpdateEnabled()) {
            const AppUpdater::CheckResult upd = AppUpdater::Check();
            if (upd.updateAvailable && AppUpdater::DownloadAndStage(upd, selfPath.string()))
                LOG_INFO("HexorSteamTool update staged; applies on next Steam start");
        }
    }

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

    CloudRedirectHost::Initialize(SteamInstallPath);

    ManifestDonor::Start();
    LOG_INFO("HexorSteamTool Linux hooks initialized");
    return 0;
}

__attribute__((constructor)) void OnHexorSteamToolLoad() {
    if (!IsMainSteamClient()) {
        return;
    }
    if (RunningUnderAudit()) {
        ActivateFromAudit();
        return;
    }
    OSTPlatform::Thread::StartDetached(InitThread);
}

__attribute__((destructor)) void OnHexorSteamToolUnload() {
    if (!IsMainSteamClient()) {
        return;
    }
    ManifestDonor::Stop();
    CloudRedirectHost::Shutdown();
    ConfigFileWatcher::Stop();
    LuaFileWatcher::Stop();
    SteamClient::CoreUnhook();
    if (ui_hModule) {
        SteamUI::CoreUnhook();
    }
}

} // namespace
