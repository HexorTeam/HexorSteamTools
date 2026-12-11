#pragma once

namespace ControlPipe {

    // Starts the local Windows named-pipe control server (\\.\pipe\HexorSteamToolsCtrl).
    void Start();

    // Signals the control pipe thread to stop and unblocks any pending accept.
    void Stop();

} // namespace ControlPipe
