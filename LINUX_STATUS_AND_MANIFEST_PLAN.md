# HexorSteamTools Linux Port — Status, Problems & Manifest Hosting Plan

> Last updated: 2026-12-17  
> Binary: `HexorSteamTool.so` (loaded via `LD_PRELOAD` into `steamrt64/steam`)

---

## 1. What Currently Works on Linux (`steamrt64`)

All core ELF hooks are resolved dynamically at runtime in [PatternLoader.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/Utils/SteamMetadata/PatternLoader.cpp) (without depending on `madoiscool/steam-monitor`, which returns HTTP 404 for Linux `.so` hashes):

| Component | Module | Resolved / Status |
| :--- | :--- | :--- |
| Ownership & Package 0 injection | `steamclient.so` | `CheckAppOwnership`, `GetPackageInfo` — **Working** (adds Lua apps to Package 0) |
| Decryption key injection | `steamclient.so` | `ConfigStoreGetBinary` (`12CConfigStore` vtable slot `6` / `0x30`) + `/`→`\` normalization in [Hooks_Decryption.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/Hook/Hooks_Decryption.cpp) — **Working** (tested providing keys for `431731`, `431735`, `605233`, `605230`) |
| Depot manifest patching & pre-seed | `steamclient.so` | `BuildDepotDependency`, `YldLoadDepotManifest` — **Working** |
| WebSocket / CM packet interception | `steamclient.so` | `CWebSocketConnection::BBuildAndAsyncSendFrame`, `CCMInterface::RecvPkt` — **Working** (intercepts `ContentServerDirectory.GetManifestRequestCode#1`) |
| Live `.lua` file watcher | `HexorSteamTool.so` | `inotify` in [DirectoryWatch.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/OSTPlatform/Linux/DirectoryWatch.cpp) + `/` separator fix in [LuaFileWatcher.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/Utils/Config/LuaFileWatcher.cpp) — **Working** |
| SteamUI live add/remove refresh | `steamui.so` | `FillInAppOverview`, `BuildCompleteAppOverviewChange`, `MarkAppChange`, `GetAppByID`, `CSteamUIAppControllerRunFrame` — **Working** (after Steam restart, realtime add & remove work) |

---

## 2. Remaining Problems & Root Causes

### Problem A: Download fails with `NO INTERNET CONNECTION` (`Failed to get manifest request code, 'Access Denied'`)
- **What happened:**
  1. `ConfigStoreGetBinary` provided the depot decryption key.
  2. `Hooks_NetPacket` intercepted `ContentServerDirectory.GetManifestRequestCode#1` and called `ManifestClient::FetchActive(...)`.
  3. `ManifestClient` requested `https://manifest.opensteamtool.com/{app}/{depot}/{gid}` via `libcurl` ([OSTPlatform/Linux/Http.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/OSTPlatform/Linux/Http.cpp)).
  4. **Cloudflare WAF on `manifest.opensteamtool.com` returned HTTP 403** (`Attention Required! | Cloudflare — Sorry, you have been blocked`) to Linux `libcurl`/OpenSSL (even with a browser `User-Agent`, `--http1.1`, and `--tlsv1.2`).
  5. Fallback providers also failed (`gmrc.wudrm.com` timed out `000`, `manifest.steam.run` returned `500 Failed to fetch upstream`).
- **Result:** `Hooks_NetPacket` got `HTTP 0 / 403`, Steam received `Access Denied` for `BYldRequestDepotManifest`, and the download aborted with `NO INTERNET CONNECTION`.

### Problem B: Crash on live remove (`GCoroutineMgr().IsValidCoroutine(hCoroutine)`)
- **What happened:**
  - `ProcessPendingLicenseUpdates` (`0x1a36d80`, called by `CUser::RunPendingLicensesCheck`) was invoked directly from the `LuaFileWatcher` background thread (`NotifyLicenseChanged`).
  - When a license/coroutine state is active during removal, calling `0x1a36d80` off Steam's main/coroutine thread can trigger `../vstdlib/coroutine.cpp (868) : GCoroutineMgr().IsValidCoroutine(hCoroutine)` and crash `steamclient.so`.
- **Fix plan:**
  - Instead of calling `ProcessPendingLicenseUpdates` (`0x1a36d80`) directly from the `LuaFileWatcher` thread, either:
    1. Set `CUser`'s pending-license flag (`0x24b8` / `MarkLicenseAsChanged`) so Steam's own main-thread `CUser::RunPendingLicensesCheck` runs it safely, **or**
    2. Hook `CUser::RunPendingLicensesCheck` (or dispatch through `SteamUI`/main thread) and only trigger the update on Steam's main thread.

### Problem C: `RepeatedFieldUint32_Add` & `Hooks_IPC` / `Hooks_Misc` not yet resolved on Linux
- `RepeatedFieldUint32_Add` in `steamui.so` is unresolved, so `BuildCompleteAppOverviewChange` skips appending `g_removedAppIds` during full snapshots (live delta removal via `MarkAppChange` still works).
- `Hooks_IPC` (`GetPipeClient`, `IPCProcessMessage`), `Hooks_CallBack` (`SendCallbackToPipe`), and `Hooks_Misc` (`SpawnProcess`, `BuildSpawnEnvBlock`, `OptedInMask`, etc.) are not yet resolved on Linux (`IPCLoader` was skipped on Linux because `steam-monitor` has no Linux IPC TOMLs).

---

## 3. What is a "Manifest Request Code" & How It Works

### What it is
- When Steam downloads a depot, it must download the depot's `.manifest` file from Valve's CDN (`lancache` / `steamcontent.com`):
  ```
  GET /depot/{depot_id}/manifest/{manifest_gid}/5/{manifest_request_code}
  ```
- The **`manifest_request_code`** is a **64-bit unsigned integer** (e.g. `1234567890123456789`) minted by Steam's CM (`ContentServerDirectory.GetManifestRequestCode#1`).
- **Important (2026-09-09 change noted in [ManifestClient.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/Utils/SteamMetadata/ManifestClient.cpp#L55-L68)):**
  - Valve made `manifest_request_code` **depot-bound**: it is derived from `(depot_id, manifest_id, time_bucket, secret)` (a `app_id` of `0` is fine, or the real `app_id`, as long as `depot_id` and `manifest_gid` match).
  - If the request code doesn't match the `(depot_id, manifest_gid)` or is expired, the CDN returns `401` and Steam reports `Failed downloading N manifests`.
- Note: Even if the `.manifest` file is already pre-seeded in `depotcache/{depot}_{gid}.manifest` (via `YldLoadDepotManifest`), when Steam's `CDepotDownloadMgr` starts a download for an unowned app, it still sends `ContentServerDirectory.GetManifestRequestCode#1` to the CM unless bypassed/satisfied.

### How `HexorSteamTools` uses it
1. Steam sends `ContentServerDirectory.GetManifestRequestCode#1` (protobuf: `CContentServerDirectory_GetManifestRequestCode_Request` with `app_id`, `depot_id`, `manifest_id`) via `BBuildAndAsyncSendFrame`.
2. `Hooks_NetPacket.cpp` records the `jobid` and spawns a request to `ManifestClient::FetchManifestRequestCode(manifestGid, &code, appId, depotId)`.
3. `ManifestClient` expects a plain integer text response (HTTP `200`, body = digits of the `uint64_t` code).
4. `Hooks_NetPacket.cpp` injects that `manifest_request_code` into the `RecvPkt` response for `jobid` (`CContentServerDirectory_GetManifestRequestCode_Response`), and Steam proceeds to download the manifest & game chunks from Valve's CDN.

---

## 4. Plan for Hosting Our Own Manifest Request Code Service

Since `manifest.opensteamtool.com` blocks Linux `libcurl` at Cloudflare (HTTP 403), we can host our own endpoint on `hexor-api` (or a dedicated server) and point `HexorSteamTools` to it via `opensteamtool.toml` (`[manifest] url = "..."`) or a built-in `hexor` provider in `ManifestClient.cpp`.

### Option 1: Proxy / Relay through `hexor-api` (Fastest to deploy)
- **Endpoint:** `GET /v1/manifest-code?app_id={app}&depot_id={depot}&gid={gid}` (or `/{app}/{depot}/{gid}`) returning plain text `uint64_t` (`200 OK`).
- **Backend:**
  - Queries upstream (`https://manifest.opensteamtool.com/{app}/{depot}/{gid}`) from a server/runtime whose TLS/IP is not blocked by Cloudflare (or using a browser-impersonating client such as `curl-impersonate` / `got-scraping` / Node `undici` / Windows/Cloudflare-clean egress), and caches `(depot_id, gid) -> code` briefly in memory/Redis (since request codes are time-bucketed).
- **Client side (`HexorSteamTools`):**
  - Add `"hexor"` to `kProviders[]` in [ManifestClient.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/Utils/SteamMetadata/ManifestClient.cpp) or configure `[remote] url_templates` in `opensteamtool.toml`.

### Option 2: Self-minted Request Codes via Steam Anonymous/Bot CM Session (Zero upstream dependency)
- **How it works:**
  - A Steam CM client (e.g. `SteamKit2` / `steam-user` / `steamcmd` on a backend worker) logs into Steam (even an anonymous or owned-depot bot pool) and calls `ContentServerDirectory.GetManifestRequestCode#1` for `(app_id, depot_id, manifest_gid)`.
  - **Limitation:** Valve only issues a `manifest_request_code` to an account that owns (or has access to) the requested `depot_id` (free depots like `731`/`571`/`441` work on any account; paid depots require an account/token owning that depot, which is how community manifest-code servers maintain a pool of accounts).
- **Recommendation:** Start with **Option 1** (relay/cache on `hexor-api` using a Cloudflare-compatible HTTP client) so all depots work immediately on Linux, and optionally layer **Option 2** for depots your bot pool owns.

---

## 5. Next Implementation Steps

1. **Fix the `GCoroutineMgr` crash on Linux:**
   - Replace the off-thread direct call to `ProcessPendingLicenseUpdates` (`0x1a36d80`) in [Hooks_Package.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/Hook/Hooks_Package.cpp) with a main-thread-safe trigger (setting `CUser`'s pending flag so `CUser::RunPendingLicensesCheck` runs on Steam's main thread).
2. **Add `hexor` manifest-code endpoint:**
   - Expose `/{app}/{depot}/{gid}` on `hexor-api` (or configure `opensteamtool.toml`) and wire it into [ManifestClient.cpp](file:///G:/Code/HexorCLI/hexor-tools/HexorSteamTools/src/Utils/SteamMetadata/ManifestClient.cpp).
3. **Verify end-to-end download + switch build back to Release:**
   - Test downloading a game end-to-end on the Debian VM, then rebuild `/tmp/hst-build` in `Release` mode (smaller `.so`, no verbose debug logs).
