// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/Process.h"

#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace OSTPlatform::Process {

std::optional<uint64_t> GetCreationTime(uint32_t pid) {
    struct stat st{};
    const std::string procDir = "/proc/" + std::to_string(pid);
    if (stat(procDir.c_str(), &st) != 0) {
        return std::nullopt;
    }
    return static_cast<uint64_t>(st.st_mtime);
}

std::string FormatCreationTime(uint64_t unixTime) {
    return std::to_string(unixTime);
}

std::optional<std::string> GetImagePath(uint32_t pid) {
    char buf[4096]{};
    const std::string link = "/proc/" + std::to_string(pid) + "/exe";
    const ssize_t n = readlink(link.c_str(), buf, sizeof(buf) - 1);
    if (n <= 0) {
        return std::nullopt;
    }
    return std::string(buf, static_cast<size_t>(n));
}

std::optional<std::string> GetEnvironmentVariableValue(uint32_t pid, std::wstring_view name) {
    std::string key;
    for (wchar_t ch : name) {
        key.push_back(static_cast<char>(ch));
    }
    const std::string path = "/proc/" + std::to_string(pid) + "/environ";
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        return std::nullopt;
    }
    std::string raw;
    char buf[4096];
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) {
        raw.append(buf, n);
    }
    std::fclose(f);

    size_t pos = 0;
    while (pos < raw.size()) {
        size_t end = raw.find('\0', pos);
        if (end == std::string::npos) end = raw.size();
        std::string_view entry(raw.data() + pos, end - pos);
        if (entry.size() > key.size() &&
            entry.substr(0, key.size()) == key &&
            entry[key.size()] == '=') {
            return std::string(entry.substr(key.size() + 1));
        }
        pos = end + 1;
    }
    return std::nullopt;
}

std::optional<std::string> GetProcessCommandLine(uint32_t pid) {
    const std::string path = "/proc/" + std::to_string(pid) + "/cmdline";
    FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        return std::nullopt;
    }
    std::string out;
    char buf[4096];
    size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) {
        out.append(buf, n);
    }
    std::fclose(f);
    for (char& c : out) {
        if (c == '\0') c = ' ';
    }
    while (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    return out.empty() ? std::nullopt : std::optional<std::string>(std::move(out));
}

std::vector<ModuleInfo> EnumerateModules(uint32_t pid) {
    std::vector<ModuleInfo> out;
    const std::string path = "/proc/" + std::to_string(pid) + "/maps";
    FILE* f = std::fopen(path.c_str(), "r");
    if (!f) {
        return out;
    }
    char line[1024];
    while (std::fgets(line, sizeof(line), f)) {
        unsigned long long lo = 0, hi = 0;
        char perms[8]{};
        char modPath[512]{};
        if (std::sscanf(line, "%llx-%llx %4s %*s %*s %*s %511[^\n]", &lo, &hi, perms, modPath) == 4) {
            if (modPath[0] == '/') {
                ModuleInfo mi{};
                mi.path = modPath;
                mi.nativePath = modPath;
                mi.size = static_cast<uint32_t>(hi - lo);
                mi.executable = (std::strchr(perms, 'x') != nullptr);
                out.push_back(std::move(mi));
            }
        }
    }
    std::fclose(f);
    return out;
}

bool IsSystemModulePath(const std::string& path) {
    return path.rfind("/lib/", 0) == 0 ||
           path.rfind("/lib64/", 0) == 0 ||
           path.rfind("/usr/lib/", 0) == 0;
}

bool LaunchDetachedHidden(const std::string& commandLine) {
    pid_t pid = fork();
    if (pid < 0) {
        return false;
    }
    if (pid == 0) {
        setsid();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        execl("/bin/sh", "sh", "-c", commandLine.c_str(), nullptr);
        _exit(127);
    }
    return true;
}

} // namespace OSTPlatform::Process
