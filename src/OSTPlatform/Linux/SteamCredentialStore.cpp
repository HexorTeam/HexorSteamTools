// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/SteamCredentialStore.h"

namespace OSTPlatform::SteamCredentialStore {

const char* ToString(Status status) {
    switch (status) {
    case Status::Ok:          return "Ok";
    case Status::NotFound:    return "NotFound";
    case Status::Unsupported: return "Unsupported";
    case Status::Failed:      return "Failed";
    default:                  return "Unknown";
    }
}

Status GetAppTicket(uint32_t, std::vector<uint8_t>&) {
    return Status::Unsupported;
}

Status WriteAppTicket(uint32_t, const std::vector<uint8_t>&) {
    return Status::Unsupported;
}

Status GetETicket(uint32_t, std::vector<uint8_t>&) {
    return Status::Unsupported;
}

Status WriteETicket(uint32_t, const std::vector<uint8_t>&) {
    return Status::Unsupported;
}

Status GetSteamId(uint32_t, uint64_t&) {
    return Status::Unsupported;
}

Status WriteSteamId(uint32_t, uint64_t) {
    return Status::Unsupported;
}

Status GetActiveUser(uint32_t&, std::wstring&) {
    return Status::Unsupported;
}

} // namespace OSTPlatform::SteamCredentialStore
