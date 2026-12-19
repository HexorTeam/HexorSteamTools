// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/Dialog.h"

#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>
#include <unistd.h>

namespace OSTPlatform::Dialog {

namespace {

bool HasGuiDisplay() {
    return std::getenv("DISPLAY") != nullptr || std::getenv("WAYLAND_DISPLAY") != nullptr;
}

int RunZenity(const char* flag, const std::string& title, const std::string& message) {
    if (!HasGuiDisplay()) {
        return -1;
    }
    pid_t pid = fork();
    if (pid == 0) {
        const char* argv[] = {
            "zenity",
            flag,
            "--title",
            title.c_str(),
            "--text",
            message.c_str(),
            nullptr,
        };
        execvp("zenity", const_cast<char* const*>(argv));
        _exit(127);
    }
    if (pid < 0) {
        return -1;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) {
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

} // namespace

void ShowWarning(std::string title, std::string message) {
    std::fprintf(stderr, "[HexorSteamTool WARN] %s: %s\n", title.c_str(), message.c_str());
    RunZenity("--warning", title, message);
}

void ShowInfo(std::string title, std::string message) {
    std::fprintf(stderr, "[HexorSteamTool INFO] %s: %s\n", title.c_str(), message.c_str());
    RunZenity("--info", title, message);
}

bool ShowConfirm(std::string title, std::string message) {
    std::fprintf(stderr, "[HexorSteamTool CONFIRM] %s: %s\n", title.c_str(), message.c_str());
    return RunZenity("--question", title, message) == 0;
}

} // namespace OSTPlatform::Dialog
