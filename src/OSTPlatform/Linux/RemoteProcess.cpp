// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/RemoteProcess.h"

#include <elf.h>
#include <fstream>
#include <string>

namespace OSTPlatform::RemoteProcess {

const char* ToString(Architecture architecture) {
    switch (architecture) {
    case Architecture::X86: return "x86";
    case Architecture::X64: return "x64";
    default:                return "unknown";
    }
}

const char* ToString(InjectStatus status) {
    switch (status) {
    case InjectStatus::Ok:                        return "Ok";
    case InjectStatus::OpenProcessFailed:         return "OpenProcessFailed";
    case InjectStatus::UnknownArchitecture:       return "UnknownArchitecture";
    case InjectStatus::AllocFailed:               return "AllocFailed";
    case InjectStatus::WriteFailed:               return "WriteFailed";
    case InjectStatus::ResolveLoadLibraryFailed:  return "ResolveLoadLibraryFailed";
    case InjectStatus::CreateThreadFailed:        return "CreateThreadFailed";
    case InjectStatus::WaitFailed:                return "WaitFailed";
    case InjectStatus::RemoteLoadFailed:          return "RemoteLoadFailed";
    default:                                      return "Unknown";
    }
}

Architecture GetArchitecture(uint32_t pid) {
    const std::string exe = "/proc/" + std::to_string(pid) + "/exe";
    std::ifstream in(exe, std::ios::binary);
    if (!in) {
        return Architecture::Unknown;
    }
    unsigned char ident[EI_NIDENT]{};
    in.read(reinterpret_cast<char*>(ident), sizeof(ident));
    if (!in || ident[EI_MAG0] != ELFMAG0 || ident[EI_MAG1] != ELFMAG1 ||
        ident[EI_MAG2] != ELFMAG2 || ident[EI_MAG3] != ELFMAG3) {
        return Architecture::Unknown;
    }
    if (ident[EI_CLASS] == ELFCLASS64) return Architecture::X64;
    if (ident[EI_CLASS] == ELFCLASS32) return Architecture::X86;
    return Architecture::Unknown;
}

InjectStatus InjectLibrary(uint32_t, const std::filesystem::path&) {
    // On Linux, game-process injection uses LD_PRELOAD inheritance rather than CreateRemoteThread.
    return InjectStatus::RemoteLoadFailed;
}

} // namespace OSTPlatform::RemoteProcess
