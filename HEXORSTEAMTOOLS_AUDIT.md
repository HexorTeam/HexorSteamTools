# HexorSteamTools Windows/Linux Audit

Date: 2026-12-18

## Scope

- Windows DLL build and runtime paths.
- Linux `HexorSteamTool.so` build, preload entrypoint, platform backends, detours.
- Hook lifecycle, package ownership, manifest resolution, config reload, release packaging.
- Static source review. Linux Release rebuild. Debian preload smoke test.

## Verification

### Linux build

Latest audited build passed on Debian:

- Artifact: `HexorSteamTool.so`
- Format: ELF 64-bit x86-64
- Size: `5,277,400` bytes
- SHA-256: `900c84fda533fe48289b5d2d3a57924c03e4ac4dc215977cb7b646e24e7677a5`
- Runtime dependencies: `libm`, `libc`, system dynamic loader
- `git diff --check`: passed during review

### Linux preload smoke test

The Debian Steam test exited with `255`, and Steam left no running process. The available log proves that the earlier installed artifact loaded and initialized:

- Steam UI dynamic patterns resolved: 5
- Steam client dynamic patterns resolved: 8
- Linux hooks initialized
- Config watcher started

The exit code does not prove a `.so` loading failure. It is consistent with Steam session/display startup failure in the VM. A full interactive Steam/game test remains unverified.

## Fixed findings

### Critical/high correctness fixes

1. **Linux ownership misclassification**
   - File: `src/Hook/Hooks_Package.cpp`
   - Removed the Linux block that forced every configured app with `ExistInPackageNums <= 1` to owned.
   - Legitimate single-package ownership now follows Steam's result.
   - `AppOwnership*` is null-checked before mutation.

2. **Unsafe Linux `CUtlVector` allocation**
   - File: `src/Hook/Hooks_Package.cpp`
   - Removed the Linux fallback that replaced Steam-owned storage with `malloc` memory.
   - Growth now requires Steam's resolved `CUtlMemoryGrow` function.

3. **Fake-license vector length**
   - File: `src/Hook/Hooks_Package.cpp`
   - `CUtlVector::m_Size` now increases after fake-license additions.
   - Runtime-added IDs also update `m_Size`.

4. **Watcher-thread Steam refresh**
   - File: `src/Hook/Hooks_Package.cpp`
   - Linux config changes queue license refreshes.
   - Refresh execution remains on `CheckAppOwnership`, not the file-watcher thread.
   - Pending state uses `std::atomic<bool>`.

5. **Partial owned-depot scan**
   - File: `src/Hook/Hooks_Package.cpp`
   - Confirmed package depots are retained and usable even when another package cannot resolve.
   - Unresolved packages are omitted and logged; the scan no longer claims those packages were resolved.
   - The donor does not disclose unresolved package depots.

6. **Config header compile regression**
   - File: `src/Utils/Config/Config.h`
   - Restored the `Config::GetLogLevel()` declaration used by `src/Utils/Logging/Log.cpp`.

7. **Manifest provider regression**
   - File: `src/Utils/Config/Config.cpp`
   - Restored `opensteamtool` as the default provider.
   - Unknown providers also fall back to `opensteamtool`.

8. **Plain manifest response parsing**
   - File: `src/Utils/SteamMetadata/ManifestClient.cpp`
   - Numeric responses now accept normal trailing spaces, tabs, CR, and LF.
   - Non-numeric trailing content remains rejected.

9. **Config naming and fallback**
   - Files: `src/dllmain.cpp`, `src/linux_main.cpp`, `src/Utils/Config/Config.cpp`, `src/Utils/Config/ConfigFileWatcher.cpp`, `src/Pipe/ControlPipe.cpp`
   - Primary config: `hexorsteamtool.toml`.
   - Legacy fallback: `opensteamtool.toml`.
   - Control-pipe reload uses the same resolver.
   - The watcher tracks the active file and detects later creation of the primary file.

10. **Windows release DLL name mismatch**
    - File: `.github/workflows/main.yml`
    - Workflow now references `HexorSteamTool.dll`, matching the CMake target and Windows proxy loaders.

## Remaining critical/high risks

### 1. Linux detour engine is not production-safe

File: `src/OSTPlatform/Linux/Detour.cpp`

Findings:

- Instruction decoder supports only a small x86-64 subset.
- Decoder reads instruction bytes without validating mapped/readable ranges.
- Accepted instruction forms can be misdecoded when prefixes, SIB addressing, or operand-size changes occur.
- RIP-relative relocation is rejected, but relocation safety is not systematic.
- The intended FS stack-canary form is not recognized by the current decoder path.
- Live 14-byte patches are written while other threads may execute the target.
- Absolute jump writes are not atomic.
- No thread suspension or safe-point coordination exists during patching.
- Page protections are changed to RWX and restored blindly to RX.
- Original page permissions are not preserved.
- `mprotect` restoration failures are ignored.
- Detach can report success after failed restoration.
- Detach can restore stale bytes over another patch.
- Duplicate attaches are not rejected.
- Transactions are not atomic and have no rollback.
- Nested/cross-thread transactions corrupt global pending state.
- `g_installed.push_back` occurs after live patching, so allocation failure can leave an untracked hook.
- Trampoline publication has no explicit instruction-cache synchronization.

Impact: Steam updates or an unsupported function prologue can crash Steam or corrupt executable code. The Linux port should not be called production-safe until detour installation is redesigned or replaced with a proven instruction decoder and thread-safe patch mechanism.

### 2. Detached-thread unload races

Files:

- `src/dllmain.cpp`
- `src/linux_main.cpp`
- `src/OSTPlatform/Linux/Thread.cpp`
- `src/OSTPlatform/Windows/Thread.cpp`
- `src/Utils/SteamMetadata/ManifestDonor.cpp`
- `src/Utils/SteamMetadata/RemoteToml.cpp`
- `src/Utils/SteamMetadata/SteamDiagnostics.cpp`

Workers remain detached while teardown unhooks and the DLL can unload. Potential callers include donor, updater, remote metadata, diagnostics, watcher, and hook workers.

Impact: use-after-unload and process crashes.

Required direction: explicit shutdown state, worker ownership, joins before unhook/unload. Avoid complex teardown from `DllMain`; use an explicit shutdown path while the process remains live.

### 3. Windows teardown runs complex work under loader lock

Files:

- `src/dllmain.cpp`
- `src/Utils/Config/ConfigFileWatcher.cpp`
- `src/Utils/Config/LuaFileWatcher.cpp`
- `src/Pipe/ControlPipe.cpp`
- `src/Utils/CloudRedirect/CloudRedirectHost.cpp`

`DLL_PROCESS_DETACH` stops and joins workers, unhooks detours, removes VEH state, and calls third-party shutdown code.

Impact: loader-lock deadlock or shutdown-time crash, especially when `pvReserved != nullptr` during process termination.

Required direction: signal only from `DllMain`; perform normal shutdown through an explicit command or controlled lifecycle function. Skip nonessential teardown during process termination.

### 4. Windows Lua/config state races

Files:

- `src/Utils/Config/LuaConfig.cpp`
- `src/Utils/Config/LuaFileWatcher.cpp`
- `src/Pipe/Features/Injection/Injection.cpp`
- `src/Hook/Hooks_NetPacket.cpp`

Watcher threads mutate Lua state and global maps while Steam hooks read them. Lua state is not safe for concurrent `lua_pcall`; unordered-map reads during mutation are undefined behavior.

Impact: intermittent crashes, stale configuration, corrupted Lua state, iterator invalidation.

Required direction: serialize all Lua access or publish immutable snapshots consumed by hooks.

### 5. Windows network hook state races

File: `src/Hook/Hooks_NetPacket.cpp`

Replacement buffers, flags, sizes, and ring indexes are process-global. Concurrent send/receive calls can overwrite each other's state.

Impact: mismatched packet bodies, corruption, incorrect forwarding, crashes.

Required direction: use per-call/per-thread state or serialize hook paths.

### 6. Windows directory watcher validation

File: `src/OSTPlatform/Windows/DirectoryWatch.cpp`

`Drain()` trusts `FILE_NOTIFY_INFORMATION` offsets and lengths. It does not validate each record against `bytesReturned` and the allocated buffer. `Close()` cancels I/O and closes the handle without waiting for cancellation completion.

Impact: malformed/truncated notifications can read out of bounds; overlapped I/O can target cleared storage.

Required direction: validate record bounds, use `CancelIoEx`, wait for completion before clearing state.

### 7. Windows response-size cap bypass

File: `src/OSTPlatform/Windows/Http.cpp`

The code resizes by the full WinHTTP `avail` chunk before enforcing `maxBodyBytes`.

Impact: response memory can exceed the documented cap by one available chunk.

Required direction: read at most the remaining cap and mark truncation as failure or an explicit result state.

### 8. Fixed Windows path capacity

Files:

- `src/dllmain.h`
- `src/dllmain.cpp`

Runtime paths use a fixed 260-byte buffer. Formatting failures are not checked.

Impact: long Steam installation paths can clear or truncate paths, causing incorrect loads and watcher paths.

Required direction: use `std::filesystem::path`/`std::string` for runtime paths and validate every operation.

## Additional confirmed medium/low findings

### Linux platform backends

Files under `src/OSTPlatform/Linux/`:

- `Http.cpp`: UTF-8 conversion emits only up to three-byte sequences; code points above `U+FFFF` are encoded incorrectly.
- `Process.cpp`: module enumeration returns one record per `/proc/<pid>/maps` segment instead of coalescing modules.
- `Process.cpp`: system-module detection misses paths such as `/usr/lib64` and `/usr/local/lib`.
- `DirectoryWatch.cpp`: cancelled watches retain the old directory string.
- `DirectoryWatch.cpp`: invalid watch lists and oversized timeouts are not handled robustly.
- `DynamicLibrary.cpp`: substring module matching can select unrelated libraries.
- `DynamicLibrary.cpp`: `GetLastErrorCode()` returns `errno`, but `dlerror()` carries loader errors.
- `Memory.cpp`: executable-byte writes restore RX blindly and do not preserve original page permissions.
- `Thread.cpp`: empty callbacks are accepted; detach failure is ignored.

### Windows platform backends

- `PE.cpp`: file-size and PE range arithmetic need checked bounds and overflow handling.
- `Http.cpp`: URL parsing mishandles IPv6 literals and byte-widens non-ASCII URLs.
- `Process.cpp`: empty command lines are not rejected before process creation.
- `AppUpdater.cpp`: PowerShell restart command construction remains shell/quoting-sensitive.
- `RemoteProcess.cpp`: architecture detection is incomplete for ARM64/WOW64 combinations.
- `RemoteProcess.cpp`: remote export RVAs are not fully validated against remote image bounds.
- `SteamCredentialStore.cpp`: registry data sizes are narrowed to `DWORD` without upper-bound checks.
- `SteamCredentialStore.cpp`: registry string lengths and terminators are not fully validated.
- `Config.cpp`: negative timeout values can cast to huge unsigned values.
- `Config.cpp` and subsystem consumers: hot reload does not atomically apply every changed section, especially injection and CloudRedirect state.

## Linux loader limitations

File: `src/linux_main.cpp`

- `LD_AUDIT` support is incomplete. No `la_version`/`la_objopen` callbacks are defined.
- Audit activation checks exclude `steamwebhelper`, making the cleanup branch unreachable.
- Audit initialization marks itself started before checking detached-thread creation and has no retry.
- Detached initialization can race destructor teardown.

The supported tested path is `LD_PRELOAD`. `LD_AUDIT` should not be advertised as working until implemented and tested independently.

## Release/workflow status

- Linux Release job builds `HexorSteamTool.so` on Ubuntu 24.04.
- Linux job waits for the Windows job before attaching the release asset.
- Windows workflow now uses `HexorSteamTool.dll` for update publishing and installation instructions.
- A real GitHub Actions run using the latest local workflow was not performed during this audit.
- Release asset attachment still requires a future workflow dispatch and API verification.

## Recommended priority order

1. Replace or redesign the Linux detour engine.
2. Implement explicit worker shutdown and remove complex teardown from `DllMain`.
3. Serialize Lua/config access or publish immutable snapshots.
4. Fix Windows directory watcher cancellation and record bounds.
5. Fix Windows HTTP response cap enforcement.
6. Replace fixed Windows path buffers.
7. Add platform smoke tests for config primary/fallback and hook initialization.
8. Dispatch GitHub Actions and verify Windows plus Linux release assets.

## Final status

The Linux `.so` compiles and initialized hooks in the Debian preload smoke test. The code is not yet production-safe because the Linux detour engine and cross-thread unload lifecycle retain critical risks. Windows functionality has several lifecycle and concurrency risks that should be addressed before claiming the port is fully verified.
