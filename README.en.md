# AdobeHostsManager

[简体中文](README.md) | **English**

---

**AdobeHostsManager (v1.1)** is a single-binary **GUI + CLI** Windows utility for automating **Adobe genuine-verification and telemetry blocking**. Double-click to launch the native Windows GUI (starts maximized with automatic system DPI scaling), or pass CLI flags for silent automation and Task Scheduler integration.

* **Author**: `@空影メイオウ SORAKAGEMEIOU`
* **Upstream Rule List**: [ignaciocastro/a-dove-is-dumb](https://github.com/ignaciocastro/a-dove-is-dumb)

## Key Features

1. **Multi-Source Failover, Update Check & Strict Validation**
   * Built-in primary source plus multiple CDN mirrors (Fastly, Gcore, jsDelivr, GitHub Raw) with automatic failover.
   * Supports checking remote rule revisions against the installed `hosts` block before applying.
   * Validates payload size (≤ 5 MB), domain syntax, and minimum rule count (≥ 3,000 entries).
2. **Custom Blocklist, Whitelist & Rule Browser**
   * Automatically merges and deduplicates 10 commonly missed Adobe licensing/telemetry domains (`genuine.adobe.com`, `prod.adobegenuine.com`, `uds.licenses.adobe.com`, `ic.adobe.io`, etc.).
   * Supports custom extra domains (`AdobeHosts_Extra.txt`), a **Whitelist** (`AdobeHosts_Whitelist.txt`) to exempt domains you still need, and extra firewall targets (`AdobeFirewall_Extra.txt`).
   * Built-in virtualized **Rule Browser** with instant keyword search and one-click bundle export.
3. **Safe & Lossless `hosts` Management**
   * Automatic UAC elevation check, one-time original backup (`hosts.didixk-backup`) with one-click restore, encoding/attribute preservation, atomic replacement, and DNS cache flushing.
4. **Windows Firewall Sync & Adobe Service / Process Guard**
   * Scans Registry firewall rules (`Auto` / `Force` / `Skip`) and discovers Adobe executables across `Program Files`, `Common Files\Adobe`, `ProgramData\Adobe`, and `LocalAppData\Adobe`.
   * Inspects `AGSService`, `AGMService`, `AdobeUpdateService`, and `AdobeARMservice`, with one-click stop/disable & restore controls, running popup-process killer, and direct add-to-firewall actions.
5. **Proxy Client Integration (Clash / Mihomo / V2Ray / Sing-box)**
   * Auto-detects **Clash Verge Rev, Mihomo Party, Clash Nyanpasu, FlClash, v2rayN, and Xray**, deploys providers/overrides/routing rules, and exports `AdobeBlock_SingBox_RuleSet.json`.
6. **Settings Persistence, Scheduled Tasks & Diagnostics**
   * Persists preferences in `%APPDATA%\AdobeHostsManager\settings.json`, reads system WinINET HTTP proxy, and manages a Windows Scheduled Task (`AdobeHostsManager_AutoUpdate`) for silent updates.
   * Built-in **DNS Block Verification** and **Mirror Latency Probe**.
7. **Native Windows UI with High-DPI & Manual Zoom**
   * Built with standard native Windows Forms controls and visual styles (zero external dependencies beyond .NET Framework 4.x), maximized launch by default, Per-Monitor V2 DPI awareness, and live UI zoom (`Auto` / `90%`–`175%` or `Ctrl` + `+`/`-`/`0`).

## Quick Start

* **GUI Mode**: Double-click `AdobeHostsManager.exe`.
* **CLI Mode**:
  ```cmd
  AdobeHostsManager.exe -Action Status
  AdobeHostsManager.exe -Action Apply -FirewallMode Force -ProxyMode Auto -NoPause
  AdobeHostsManager.exe -Action Remove
  AdobeHostsManager.exe -Action Restore
  ```

## CLI Options

| Option | Values | Default | Description |
| :--- | :--- | :--- | :--- |
| `-Action` | `Apply` \| `Remove` \| `Restore` \| `Status` | `Apply` | Apply rules, remove managed rules, restore backup, or print status |
| `-FirewallMode` | `Auto` \| `Force` \| `Skip` | `Auto` | Windows Firewall sync strategy |
| `-ProxyMode` | `Auto` \| `None` \| `Clash` \| `V2Ray` \| `All` | `Auto` | Proxy rule generation & client injection mode |
| `-ProxyConfigPath` | `<file_path>` | Empty | Target V2Ray/Xray JSON config file for direct rule injection/removal |
| `-Proxy` | `<proxy_url>` | Empty | HTTP proxy used to fetch online lists (e.g. `"http://127.0.0.1:7890"`) |
| `-SourceUrl` | `<url1,url2...>` | Built-in | Comma-separated custom rule source URLs |
| `-OfflineOnly` | Switch | Off | Use local cached offline rule list only |
| `-DisableAgs` | Switch | Off | Stop and disable `AGSService` / `AGMService` during apply |
| `-NoPause` | Switch | Off | Silent non-interactive execution for scheduled tasks |
| `-Gui` | Switch | Off | Force GUI launch |
| `-Help` / `-h` | Switch | Off | Print CLI help |

## Build from Source

Run `build.bat` on Windows 10/11 (uses built-in .NET Framework 4.x `csc.exe`) to compile `AdobeHostsManager.exe`.

## Data & Backup Locations

* **AppData Workspace**: `%APPDATA%\AdobeHostsManager\` (`settings.json`, `AdobeHosts_Offline.txt`, `AdobeHosts_Extra.txt`, `AdobeHosts_Whitelist.txt`, `AdobeFirewall_Extra.txt`, `ProxyRules\`)
* **Original `hosts` Backup**: `C:\Windows\System32\drivers\etc\hosts.didixk-backup`
