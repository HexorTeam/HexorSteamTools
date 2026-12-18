# SteamTools on Linux — Verified Architecture, Injection & Update-Resilient Resolution

Verified end-to-end on Debian 13 (`x86_64`) against `steamrt64/steam` (`TestSteamTools` injecting AppID `3489700` / Stellar Blade into an empty Steam Library).

---

## 1. How Injection Works on Linux (`LD_PRELOAD`)

Unlike Windows (`dwmapi.dll` / `xinput1_4.dll` directory-local DLL hijacking), Linux `ld-linux` never loads `.dll` or `.so` files from the Steam folder automatically. Instead, injection uses `LD_PRELOAD`:

```bash
LD_PRELOAD="/path/to/libOpenSteamTool.so" steam
```

### Critical Process-Filtering Rule
`steam.sh` spawns several processes that inherit `LD_PRELOAD`:
- `bash`, `dash`, `dirname`, `readlink`, `lspci` (shell/system helpers)
- `srt-client-container`, `pressure-vessel` (Steam Linux Runtime helpers)
- `steamwebhelper` (CEF browser running inside a sandboxed subprocess)
- `steamrt64/steam` (the **main 64-bit Steam client**, which loads `steamrt64/steamclient.so` and `steamrt64/steamui.so`)

Spawning threads or opening log files inside `steamwebhelper` causes CEF sandbox crashes and infinite respawn loops. Therefore, the `__attribute__((constructor))` entrypoint **must** inspect `/proc/self/exe` and activate **only** when the executable basename is `steam`:

```cpp
bool IsMainSteamClient(const std::string& exe) {
    const size_t slash = exe.find_last_of('/');
    const std::string base = (slash == std::string::npos) ? exe : exe.substr(slash + 1);
    return base == "steam";
}
```

> **Note:** `steam.sh` also runs a 32-bit helper or two that print `LD_PRELOAD cannot be preloaded (wrong ELF class: ELFCLASS64): ignored.` — `ld.so` ignores this safely and `steamrt64/steam` proceeds normally.

---

## 2. How Library/AppID Injection Works Inside `steamclient.so`

Once `steamrt64/steam` loads `steamclient.so` (detected via `dl_iterate_phdr`), the hook flow is identical in logic to Windows `Hooks_Package.cpp`, adapted for **System V AMD64 ABI** (`rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`):

1. **Hook `CPackageInfoCache::GetPackageInfo(void* pThis, uint32_t packageId, uint64_t accessToken)`**
   - Captures `CPackageInfoCache*` (`rdi`) on Steam's first call.
   - Calls the original `GetPackageInfo` via a 14-byte `FF 25 00 00 00 00 <addr64>` `mmap(RWX)` trampoline.
2. **Hook `CUser::CheckAppOwnership(void* pObj, uint32_t appId, AppOwnership* pOwn)`**
   - Captures `CUser*` (`rdi`) on first call.
   - Calls the original `CheckAppOwnership` first.
   - **One-time Package `0` injection (`TryInitFakeLicenseOnce`):**
     - Calls `oGetPackageInfo(g_pCPackageInfo, 0, kInjectedPkgAccessToken)`.
     - Checks `pPkg->Status == 0` (`EPackageStatus::Available = 0`; `3` is `Invalid`).
     - Appends the target `AppID`(s) into `pPkg->AppIdVec` (`+0x40` in `PackageInfo`).
   - **Ownership override:**
     - When `appId` is in our injected set:
       ```cpp
       pOwn->PackageId    = 0;
       pOwn->ReleaseState = 4; // EAppReleaseState::Released
       pOwn->bOwnsLicense = 1; // +0x28
       pOwn->bFreeLicense = 0; // +0x2c (keep visible in Library UI)
       return true;
       ```

### Verified Linux `x86_64` Struct Parity
Disassembly of `steamrt64/steamclient.so` confirmed that `PackageInfo` and `AppOwnership` match `src/Steam/Structs.h` on Windows 64-bit:
- `PackageInfo`:
  - `+0x18`: `Status` (`0 = Available`, `3 = Invalid`)
  - `+0x40`: `CUtlVector<AppId_t> AppIdVec` (`m_pMemory`, `m_nAllocationCount`, `m_nGrowSize`, `m_Size`, `m_pElements`)
  - `+0x60`: `CUtlVector<AppId_t> DepotIdVec`
- `AppOwnership` (`0x37` bytes zero-initialized, `0x38` padded):
  - `+0x00`: `PackageId`
  - `+0x04`: `ReleaseState` (`4 = Released`)
  - `+0x14`: `ExistInPackageNums`
  - `+0x28`: `bOwnsLicense`
  - `+0x2c`: `bFreeLicense`

---

## 3. Surviving Steam Updates (Dynamic ELF Anchor Resolution)

`madoiscool/steam-monitor` returns `404` for Linux `.so` SHA-256 hashes, and Valve strips `.symtab` from `steamrt64/steamclient.so` and `steamrt64/steamui.so`. Hardcoding RVAs breaks on every Steam client update (verified during testing when Steam auto-updated mid-session).

Instead of hardcoded RVAs, `TestSteamTools` uses **3-layer dynamic resolution** at startup from the on-disk ELF:

1. **String Anchor → `.text` Xref → Function Prologue**
   - `mmap` the loaded `.so` (`steamclient.so` / `steamui.so`) read-only and parse ELF64 section headers (`.text`, `.rodata`).
   - Locate a stable string literal (e.g. `"CheckAppOwnership\0"`).
   - Convert its file offset to ELF virtual address (`sh_addr + (foff - sh_offset)`).
   - Scan `.text` for RIP-relative `lea reg, [rip + disp32]` (`48 8d` / `4c 8d`, `(modrm & 0xc7) == 0x05`) targeting that string vaddr.
   - Walk backward to the nearest `0xcc 0xcc` padding on a 16-byte boundary to recover the exact function start RVA.
2. **Callee Extraction from Known Function**
   - Once `CheckAppOwnership` is found, scan its first `0x600` bytes for `e8 <rel32> 83 78 18 03` (`call GetPackageInfo; cmpl $3, 0x18(%rax)`).
   - Decode the relative `e8` target to get `CPackageInfoCache::GetPackageInfo` without needing a separate string in `GetPackageInfo`.
3. **Whole-Instruction Prologue Sizing (`MeasurePrologueLen`)**
   - Before writing the 14-byte `jmp [rip+0]` detour, decode standard `push` / `mov reg, reg` / `sub $imm, %rsp` instructions to steal `>= 14` bytes cleanly on instruction boundaries without splitting instructions or hardcoding byte counts.

### Extending This for Full `HexorSteamTools` on Linux
Every remaining hook in `HexorSteamTools` can survive Steam updates using the same layered strategy (in priority order):
1. **String Xref Anchors** (fastest, survives compiler register/reordering changes):
   - `"CheckAppOwnership"` → `CUser::CheckAppOwnership` → `GetPackageInfo`
   - `"LicensesUpdated_t"` → `CUser::ProcessPendingLicenseUpdates`
   - `"Incomplete user license data for DLC AppID %u"` → DLC/depot license builder
   - `"CApplicationManager::OnDepotManifestReceived"` → manifest hooks
2. **Masked Byte Signatures** (for functions without string refs, e.g. decryption / netpacket helpers), stored in a local/remote `linux-patterns.toml` keyed by signature rather than only SHA-256.
3. **Optional `steam-monitor` / Override TOML** (fast path when a known SHA-256 cache exists, falling back to string-xref + byte-sig scan automatically on unknown Steam updates).
