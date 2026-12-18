# HexorSteamTools (`OpenSteamTool`) — Linux Support Plan

Planning document for porting `HexorSteamTools` (`OpenSteamTool`) to native Linux (`.so` via `LD_PRELOAD`) and integrating it into `hexor-cli`.

## Why the Codebase Is Ready
`src/OSTPlatform/` already isolates OS-specific code behind OS-agnostic headers in `src/OSTPlatform/include/`, with Windows backends separated under `src/OSTPlatform/Windows/`. Once `src/OSTPlatform/Linux/` is implemented, `Hook/`, `Utils/`, and `Pipe/` remain largely shared.

---

## Verified Findings (`TestSteamTools` Proof-of-Concept)
- **Architecture & Injection:** Modern Linux Steam (`steamrt64/steam`) is **64-bit `x86_64`** and loads `steamrt64/steamclient.so` and `steamrt64/steamui.so`. `LD_PRELOAD` works cleanly when filtered to the main `.../steam` process (skipping sandboxed `steamwebhelper` and helpers).
- **Struct Parity:** `PackageInfo` (`+0x18` Status, `+0x40` `AppIdVec`, `+0x60` `DepotIdVec`) and `AppOwnership` (`0x38` bytes, `+0x28` `bOwnsLicense`, `+0x2c` `bFreeLicense`) match Windows `Structs.h` on Linux `x86_64`.
- **Pattern/Symbol Resolution:** `madoiscool/steam-monitor` returns 404 for Linux `.so` SHA-256 hashes, and `steamclient.so` / `steamui.so` are stripped of `.symtab`. Dynamic ELF string/xref + byte-pattern resolution (proven in `TestSteamTools` for `CheckAppOwnership` and `GetPackageInfo`, surviving a live Steam auto-update) replaces `steam-monitor` TOML lookups on Linux.

---

## Phase 1 — CMake & Linux Entrypoint (`libOpenSteamTool.so`)
- **Update `src/CMakeLists.txt`:**
  - Replace the early exit `if(NOT WIN32) return()` with a guard that allows `UNIX AND NOT APPLE` (Linux).
  - Build `OpenSteamTool` as `SHARED` (`libOpenSteamTool.so`) on Linux.
  - Skip `dwmapi` and `xinput1_4` targets on Linux (Windows DLL-hijack proxies only; Linux uses `LD_PRELOAD`).
  - Verify target Steam binary architecture (`ubuntu12_32/steam` 32-bit vs `ubuntu12_64` 64-bit) and configure matching `-m32` / `x86_64` CMake presets.
- **Add `src/linux_main.cpp` (replacing `src/dllmain.cpp` on Linux):**
  - Use `__attribute__((constructor))` / `__attribute__((destructor))` to start and clean up the hook initialization thread when loaded via `LD_PRELOAD`.

---

## Phase 2 — Implement `src/OSTPlatform/Linux/` Backends
Update `src/OSTPlatform/CMakeLists.txt` to compile `Linux/*.cpp` on Linux and link `dl`, `pthread`, `curl`, `crypto` (OpenSSL), and the Linux detour library.

| `OSTPlatform/include/` | Windows (`Win32`) | Linux Implementation |
|---|---|---|
| `DynamicLibrary.h` | `LoadLibrary` / `GetModuleHandle` | `dlopen` / `dlsym` / `dl_iterate_phdr` (locate `steamclient.so`, `steamui.so`) |
| `Memory.h`, `ByteSearch.h` | `VirtualProtect` / `VirtualQuery` | `mprotect` + `/proc/self/maps` parsing for module bounds |
| `PE.h` | PE32/PE64 headers | ELF32/ELF64 section/symbol/GOT-PLT lookup (behind an image abstraction) |
| `Detour.h`, `Trap.h` | Microsoft Detours + VEH | `safetyhook` / `funchook` / `Dobby` + POSIX `sigaction` (`SIGSEGV` / `SIGTRAP`) |
| `Thread.h`, `Process.h` | `CreateThread` / Win32 process APIs | `pthread` / `std::thread`, `/proc/self/exe`, `kill` / `waitpid` |
| `DirectoryWatch.h` | `ReadDirectoryChangesW` | `inotify` (`inotify_init1`) watching `config/stplug-in/` & config files |
| `Http.h`, `Hash.h` | `WinHttp` / `BCrypt` | `libcurl` + OpenSSL `EVP` (SHA-256, HMAC, AES) |
| `Dialog.h`, `SteamCredentialStore.h` | `MessageBoxW` / Windows Registry | `zenity` / `kdialog` / log fallback; VDF/file-based Steam paths (no registry) |
| `RemoteProcess.h` | `OpenProcess` / `CreateRemoteThread` | `LD_PRELOAD` env inheritance for child game processes (or `ptrace` if needed) |

---

## Phase 3 — Linux Steam Hooks, ABI & IPC
- **Calling conventions & symbols (`src/Hook/Hooks_*.cpp`):**
  - Guard Windows `__thiscall` / `__fastcall` hook signatures with `#ifdef _WIN32` and use System V AMD64 (or x86 `cdecl`/`thiscall` for 32-bit) on Linux.
  - Update `PatternLoader` / byte patterns for `steamclient.so` and `steamui.so` (many Linux Steam `.so` symbols are exported and can be resolved via `dlsym` / ELF symbol tables).
- **IPC (`src/Pipe/ControlPipe.cpp`, `src/Pipe/PipeManager.cpp`):**
  - Replace Win32 Named Pipes (`\\.\pipe\...`) with Unix Domain Sockets (`$XDG_RUNTIME_DIR/opensteamtool.sock` or `/tmp/opensteamtool-<uid>.sock`).

---

## Phase 4 — Release Packaging & `hexor-cli` Integration
- **Release artifact:** Ship `OpenSteamTool-{tag}-Linux-x64.tar.gz` (and `-x86` if targeting 32-bit `ubuntu12_32/steam`) containing `libOpenSteamTool.so`.
- **Update `hexor-cli/src/utils/bst.util.rs`:**
  - Download/extract `libOpenSteamTool.so` on Linux into `~/.local/share/Steam/` (or `~/.local/share/hexor/`).
  - Configure Steam launch (`LD_PRELOAD=.../libOpenSteamTool.so steam` wrapper or `~/.local/share/applications/steam.desktop` override).
- **Re-enable Linux install/prompts in `hexor-cli`:**
  - Remove the `cfg!(target_os = "windows")` guard in `dashboard.page.rs` and `setting.menu.rs` once the Linux `.so` release asset is live.
