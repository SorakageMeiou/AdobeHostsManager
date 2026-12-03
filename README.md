# AdobeHostsManager

**简体中文** | [English](README.en.md)

---

**AdobeHostsManager (v1.1)** 是一款专为 Windows 平台设计的 **GUI + CLI 双模式** 自动化工具，用于一站式管理 **Adobe 正版校验与遥测屏蔽规则**。双击直接打开 Windows 原生图形界面（默认最大化并自动适配系统 DPI 缩放），带参数运行则自动切换至静默命令行模式。

* **作者**：`@空影メイオウ SORAKAGEMEIOU`
* **上游规则源**：[ignaciocastro/a-dove-is-dumb](https://github.com/ignaciocastro/a-dove-is-dumb)

## 核心特性

1. **多源容灾拉取、版本比对与安全校验**
   * 内置官方源及多路 CDN 镜像（Fastly / Gcore / jsDelivr / GitHub Raw），主源不可达时自动故障转移。
   * 支持「检查规则更新」，无需修改 `hosts` 即可先对比远程最新版本与当前已装版本。
   * 严格校验规则文件大小（≤ 5 MB）、域名格式及最小条目数（≥ 3000 条），防止污染或异常内容写入系统。
2. **自定义屏蔽、白名单放行与规则浏览器**
   * 自动合并常见易漏的 Adobe 正版校验与遥测域名（如 `genuine.adobe.com`、`prod.adobegenuine.com`、`uds.licenses.adobe.com`、`ic.adobe.io` 等）并去重。
   * 支持 **`AdobeHosts_Extra.txt`** 追加额外屏蔽域名、**`AdobeHosts_Whitelist.txt`** 配置白名单放行域名，以及 **`AdobeFirewall_Extra.txt`** 添加额外 `.exe` 或 IP/CIDR 拦截目标。
   * 内置虚拟化**规则浏览器**，支持对数千条拦截域名进行实时搜索并一键导出全套规则包。
3. **安全无损的 `hosts` 管理与备份还原**
   * 自动检测管理员权限并通过 UAC 提权；首次修改前自动备份原始文件为 `hosts.didixk-backup`，支持一键还原初始备份。
   * 完整保留原 `hosts` 文件编码（UTF-8 BOM / 无 BOM、UTF-16 LE / BE、ANSI）及只读/隐藏/系统文件属性，采用临时文件原子替换并刷新 DNS 缓存。
4. **Windows 防火墙智能扫描与 Adobe 服务/进程管控**
   * **智能识别（`Auto`）**：扫描注册表防火墙规则，存在受管或同类 Adobe 出站规则时自动同步更新；**强制模式（`Force`）** 自动深度扫描 `Program Files`、`Common Files\Adobe`、`ProgramData\Adobe` 及 `LocalAppData\Adobe` 下的核心组件并写入出站拦截规则。
   * **服务与进程管控**：实时监测 `AGSService`、`AGMService`、`AdobeUpdateService`、`AdobeARMservice` 状态，支持一键停止并禁用正版验证服务（可随时恢复）、清理运行中的弹窗验证进程，并将选中进程一键加入防火墙规则。
5. **代理客户端全自动联动（Clash / Mihomo / V2Ray / Sing-box）**
   * 自动检测 **Clash Verge Rev / Mihomo Party / Clash Nyanpasu / FlClash / v2rayN / Xray**，自动部署规则集并注入全局脚本/覆写或路由规则。
   * 支持一键导出 `AdobeBlock_Clash_Provider.yaml`、`AdobeBlock_Mihomo_Override.yaml`、`AdobeBlock_V2Ray_Routing.json`、`AdobeBlock_v2rayN_Domains.txt` 及 `AdobeBlock_SingBox_RuleSet.json`。
6. **策略持久化、计划任务与诊断自检**
   * 配置自动保存至 `%APPDATA%\AdobeHostsManager\settings.json`，支持一键读取系统 HTTP 代理与创建 **Windows 计划任务**（每日/每周/开机登录最高权限静默更新）。
   * 内置 **DNS 拦截验证**（实测核心域名是否真正解析阻断）与 **全镜像源延迟测速**。
7. **Windows 原生界面与全场景 DPI / 用户缩放适配**
   * 采用标准 Windows 原生 WinForms 控件与视觉样式（零第三方运行库依赖），默认启动最大化。
   * 支持 Per-Monitor V2 DPI 感知，顶部栏提供缩放切换（`自动` / `90%` / `100%` / `115%` / `125%` / `150%` / `175%`）及快捷键 `Ctrl + (+)` / `Ctrl + (-)` / `Ctrl + 0`。

## 快速开始

* **图形界面模式**：直接双击运行 `AdobeHostsManager.exe`（无管理员权限时将以只读模式打开，可点击右上角「管理员重启」提权）。
* **命令行模式**：
  ```cmd
  AdobeHostsManager.exe -Action Status
  AdobeHostsManager.exe -Action Apply -FirewallMode Force -ProxyMode Auto -NoPause
  AdobeHostsManager.exe -Action Remove
  AdobeHostsManager.exe -Action Restore
  ```

## 命令行参数说明

| 参数 | 可选值 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `-Action` | `Apply` \| `Remove` \| `Restore` \| `Status` | `Apply` | 应用规则、移除受管规则、还原初始 `hosts` 备份、查看状态 |
| `-FirewallMode` | `Auto` \| `Force` \| `Skip` | `Auto` | 防火墙策略：智能扫描 / 强制开启并写入 / 跳过 |
| `-ProxyMode` | `Auto` \| `None` \| `Clash` \| `V2Ray` \| `All` | `Auto` | 代理规则生成与客户端自动注入模式 |
| `-ProxyConfigPath` | `<文件路径>` | 空 | 指定 V2Ray/Xray JSON 配置文件路径直接注入/移除规则 |
| `-Proxy` | `<代理地址>` | 空 | 拉取在线规则时使用的 HTTP 代理（如 `"http://127.0.0.1:7890"`） |
| `-SourceUrl` | `<URL1,URL2...>` | 内置多源 | 自定义在线规则源（多个地址以英文逗号分隔） |
| `-OfflineOnly` | 开关参数 | 关闭 | 跳过在线源，仅使用本地离线规则缓存 |
| `-DisableAgs` | 开关参数 | 关闭 | 应用规则时顺带停止并禁用 `AGSService` / `AGMService` |
| `-NoPause` | 开关参数 | 关闭 | 静默运行，适合 Windows 计划任务调用 |
| `-Gui` | 开关参数 | 关闭 | 强制启动图形界面 |
| `-Help` / `-h` | 开关参数 | 关闭 | 显示命令行帮助 |

## 本地编译

在安装有 .NET Framework 4.x（Windows 10/11 自带）的环境下直接运行 `build.bat` 即可生成单文件 `AdobeHostsManager.exe`。

## 数据与备份路径

* **配置、缓存与代理规则目录**：`%APPDATA%\AdobeHostsManager\`（含 `settings.json`、`AdobeHosts_Offline.txt`、`AdobeHosts_Extra.txt`、`AdobeHosts_Whitelist.txt`、`AdobeFirewall_Extra.txt`、`ProxyRules\` 等）
* **原始 `hosts` 备份**：`C:\Windows\System32\drivers\etc\hosts.didixk-backup`
