using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: AssemblyTitle("AdobeHostsManager")]
[assembly: AssemblyDescription("AdobeHostsManager - Adobe Hosts, Firewall & Proxy Shield")]
[assembly: AssemblyCompany("@空影メイオウ SORAKAGEMEIOU")]
[assembly: AssemblyProduct("AdobeHostsManager")]
[assembly: AssemblyVersion("1.1.0.0")]
[assembly: AssemblyFileVersion("1.1.0.0")]

namespace AdobeHostsManager
{
    internal enum LogLevel
    {
        Info,
        Success,
        Warning,
        Error,
        Detail
    }

    internal class RuleList
    {
        public string Revision { get; set; }
        public string[] Rules { get; set; }
        public string[] Domains { get; set; }
        public int Count { get; set; }
        public string RawText { get; set; }
    }

    internal class ResolvedRules
    {
        public RuleList List { get; set; }
        public bool FromOnline { get; set; }
        public string SourceLabel { get; set; }
    }

    internal class HostsData
    {
        public string Text { get; set; }
        public Encoding Encoding { get; set; }
        public byte[] Bytes { get; set; }
    }

    internal class RemoveBlocksResult
    {
        public string[] Lines { get; set; }
        public int Removed { get; set; }
    }

    internal class HostsSummaryInfo
    {
        public bool Enabled { get; set; }
        public int BlockCount { get; set; }
        public int ActiveRuleCount { get; set; }
        public string InstalledRevision { get; set; }
        public bool HasBackup { get; set; }
        public bool IsWritable { get; set; }
    }

    internal class ProxyPresence
    {
        public bool HasClash { get; set; }
        public bool HasV2Ray { get; set; }
        public string[] ClashDirs { get; set; }
        public string[] V2RayNDirs { get; set; }
        public List<string> DetectedClientNames = new List<string>();
        public int InjectedCount { get; set; }
    }

    internal class ExternalFirewallRuleInfo
    {
        public string Name { get; set; }
        public bool IsActive { get; set; }
        public string ExpandedAppPath { get; set; }
        public string RemoteAddresses { get; set; }
    }

    internal class FirewallScanResult
    {
        public List<string> ManagedRuleNames = new List<string>();
        public List<ExternalFirewallRuleInfo> SimilarExternalRules = new List<ExternalFirewallRuleInfo>();

        public bool HasAnyExistingOrSimilar
        {
            get { return ManagedRuleNames.Count > 0 || SimilarExternalRules.Count > 0; }
        }
    }

    internal class FirewallStatusInfo
    {
        public bool ServiceRunning { get; set; }
        public bool DomainEnabled { get; set; }
        public bool PrivateEnabled { get; set; }
        public bool PublicEnabled { get; set; }
        public FirewallScanResult Scan { get; set; }

        public bool IsFullyEnabled
        {
            get { return ServiceRunning && DomainEnabled && PrivateEnabled && PublicEnabled; }
        }
    }

    internal class AdobeServiceInfo
    {
        public string ServiceName { get; set; }
        public string DisplayName { get; set; }
        public bool Installed { get; set; }
        public string StateText { get; set; }
        public string StartMode { get; set; }
        public bool IsRunning { get; set; }
        public bool IsDisabled { get; set; }
        public string BinaryPath { get; set; }
    }

    internal class AdobeProcessInfo
    {
        public int Pid { get; set; }
        public string ProcessName { get; set; }
        public string ExecutablePath { get; set; }
        public double MemoryMb { get; set; }
        public bool IsPopupOrGenuine { get; set; }
    }

    internal class DnsCheckResult
    {
        public string Domain { get; set; }
        public bool InHostsFile { get; set; }
        public string ResolvedIps { get; set; }
        public bool IsBlocked { get; set; }
        public string Verdict { get; set; }
    }

    internal class MirrorProbeResult
    {
        public string Url { get; set; }
        public bool Reachable { get; set; }
        public long LatencyMs { get; set; }
        public string Revision { get; set; }
        public int RuleCount { get; set; }
        public string Message { get; set; }
    }

    internal class ScheduledTaskInfo
    {
        public bool Exists { get; set; }
        public string Status { get; set; }
        public string NextRunTime { get; set; }
        public string ScheduleType { get; set; }
    }

    internal class SystemStatusSnapshot
    {
        public RuleList LocalOffline { get; set; }
        public HostsSummaryInfo Hosts { get; set; }
        public FirewallStatusInfo Firewall { get; set; }
        public ProxyPresence Proxy { get; set; }
        public List<AdobeServiceInfo> Services { get; set; }
        public List<AdobeProcessInfo> Processes { get; set; }
        public ScheduledTaskInfo AutoTask { get; set; }
        public bool IsAdmin { get; set; }
    }

    internal class AppSettings
    {
        public string FirewallMode = "Auto";
        public string ProxyMode = "Auto";
        public string HttpProxy = "";
        public bool OfflineOnly = false;
        public string ProxyConfigPath = "";
        public bool AutoDisableAgs = false;
        public int UiZoomPercent = 0; // 0 = 自动跟随系统缩放
        public int WindowWidth = 1040;
        public int WindowHeight = 720;
        public List<string> CustomSourceUrls = new List<string>();
    }

    internal class CliOptions
    {
        public string Action = "Apply";
        public string ProxyMode = "Auto";
        public string FirewallMode = "Auto"; // Auto | Force | Skip
        public string ProxyConfigPath = "";
        public bool OfflineOnly = false;
        public bool DisableAgs = false;
        public List<string> SourceUrls = new List<string>(CoreEngine.DefaultSourceUrls);
        public string Proxy = "";
        public bool NoPause = false;
        public bool ShowHelp = false;
        public bool ForceGui = false;
    }

    internal static class NativeMethods
    {
        public const int ATTACH_PARENT_PROCESS = -1;
        public const int EM_SETCUEBANNER = 0x1501;
        public const int WM_DPICHANGED = 0x02E0;
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1 = 19;
        public const int DWMWA_USE_IMMERSIVE_DARK_MODE = 20;

        public const uint SC_MANAGER_CONNECT = 0x0001;
        public const uint SERVICE_QUERY_STATUS = 0x0004;
        public const uint SERVICE_QUERY_CONFIG = 0x0001;
        public const int SC_STATUS_PROCESS_INFO = 0;

        [StructLayout(LayoutKind.Sequential)]
        public struct SERVICE_STATUS_PROCESS
        {
            public int dwServiceType;
            public int dwCurrentState;
            public int dwControlsAccepted;
            public int dwWin32ExitCode;
            public int dwServiceSpecificExitCode;
            public int dwCheckPoint;
            public int dwWaitHint;
            public int dwProcessId;
            public int dwServiceFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT
        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        public static extern bool AttachConsole(int dwProcessId);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [DllImport("shcore.dll")]
        public static extern int SetProcessDpiAwareness(int awareness);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDpiAwarenessContext(IntPtr dpiContext);

        [DllImport("user32.dll")]
        public static extern uint GetDpiForWindow(IntPtr hwnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        public static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);

        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr OpenSCManager(string lpMachineName, string lpDatabaseName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern IntPtr OpenService(IntPtr hSCManager, string lpServiceName, uint dwDesiredAccess);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool QueryServiceStatusEx(
            IntPtr hService,
            int infoLevel,
            ref SERVICE_STATUS_PROCESS lpBuffer,
            int cbBufSize,
            out int pcbBytesNeeded);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern bool CloseServiceHandle(IntPtr hSCObject);

        public static void EnableBestDpiAwareness()
        {
            try
            {
                // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
                if (SetProcessDpiAwarenessContext(new IntPtr(-4))) return;
            }
            catch { }

            try
            {
                // PROCESS_PER_MONITOR_DPI_AWARE = 2
                if (SetProcessDpiAwareness(2) == 0) return;
            }
            catch { }

            try { SetProcessDPIAware(); } catch { }
        }

        public static void EnableDarkTitleBar(IntPtr handle)
        {
            if (handle == IntPtr.Zero) return;
            try
            {
                int useDark = 1;
                if (DwmSetWindowAttribute(handle, DWMWA_USE_IMMERSIVE_DARK_MODE, ref useDark, sizeof(int)) != 0)
                {
                    DwmSetWindowAttribute(handle, DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1, ref useDark, sizeof(int));
                }
            }
            catch { }
        }

        public static int GetWindowDpiSafe(IntPtr handle)
        {
            try
            {
                if (handle != IntPtr.Zero)
                {
                    uint dpi = GetDpiForWindow(handle);
                    if (dpi >= 72 && dpi <= 480) return (int)dpi;
                }
            }
            catch { }

            try
            {
                using (Graphics g = Graphics.FromHwnd(handle))
                {
                    return (int)Math.Round(g.DpiX);
                }
            }
            catch
            {
                return 96;
            }
        }
    }

    // ==================== 核心业务引擎（GUI 与 CLI 共用） ====================
    internal static class CoreEngine
    {
        public static readonly string[] DefaultSourceUrls =
        {
            "https://a.dove.isdumb.one/list.txt",
            "https://fastly.jsdelivr.net/gh/ignaciocastro/a-dove-is-dumb@latest/list.txt",
            "https://gcore.jsdelivr.net/gh/ignaciocastro/a-dove-is-dumb@latest/list.txt",
            "https://cdn.jsdelivr.net/gh/ignaciocastro/a-dove-is-dumb@latest/list.txt",
            "https://raw.githubusercontent.com/ignaciocastro/a-dove-is-dumb/main/list.txt"
        };

        public static readonly string ToolFolder = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\', '/');
        public static readonly string AppDataFolder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "AdobeHostsManager"
        );
        public static readonly string SettingsFile = Path.Combine(AppDataFolder, "settings.json");
        public static readonly string OfflineListFile = Path.Combine(AppDataFolder, "AdobeHosts_Offline.txt");
        public static readonly string LegacyToolOfflineFile = Path.Combine(ToolFolder, "AdobeHosts_Offline.txt");
        public static readonly string AppDataExtraHostsFile = Path.Combine(AppDataFolder, "AdobeHosts_Extra.txt");
        public static readonly string LegacyExtraHostsFile = Path.Combine(ToolFolder, "AdobeHosts_Extra.txt");
        public static readonly string AppDataWhitelistFile = Path.Combine(AppDataFolder, "AdobeHosts_Whitelist.txt");
        public static readonly string LegacyWhitelistFile = Path.Combine(ToolFolder, "AdobeHosts_Whitelist.txt");
        public static readonly string AppDataExtraFirewallFile = Path.Combine(AppDataFolder, "AdobeFirewall_Extra.txt");
        public static readonly string LegacyExtraFirewallFile = Path.Combine(ToolFolder, "AdobeFirewall_Extra.txt");
        public static readonly string ManualExportFile = Path.Combine(AppDataFolder, "AdobeHosts_ManualPaste.txt");
        public static readonly string ProxyOutputDir = Path.Combine(AppDataFolder, "ProxyRules");

        public static readonly string HostsDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"drivers\etc");
        public static readonly string HostsFile = Path.Combine(HostsDir, "hosts");
        public static readonly string BackupFile = Path.Combine(HostsDir, "hosts.didixk-backup");

        public const string BlockBegin = "# BEGIN DIDIXK ADOBE HOSTS";
        public const string BlockEnd = "# END DIDIXK ADOBE HOSTS";
        public const string PreviousBegin = "# BEGIN ADOBE_HOSTS_AUTO_UPDATE";
        public const string PreviousEnd = "# END ADOBE_HOSTS_AUTO_UPDATE";
        public const string PreviousDateHeaderPattern = @"^#Hosts_block_Adobe_Last_update_\d{4}-\d{1,2}-\d{1,2}_[0-9:_]+_UTC(?:_By_[A-Za-z0-9.-]+)?\s*$";
        public const string V2RayRuleTag = "didixk-adobe-block";
        public const string FirewallRulePrefix = "Didixk_Adobe_Block_";
        public const string ScheduledTaskName = "AdobeHostsManager_AutoUpdate";

        private const string JsBlockBegin = "// BEGIN DIDIXK ADOBE BLOCK";
        private const string JsBlockEnd = "// END DIDIXK ADOBE BLOCK";
        private const string ClashProviderFileName = "AdobeBlock_Clash_Provider.yaml";
        private const string MihomoOverrideId = "didixk-adobe-block";

        private static readonly string[] BuiltInExtraDomains =
        {
            "genuine.adobe.com",
            "prod.adobegenuine.com",
            "uds.licenses.adobe.com",
            "lcs-cops.adobe.io",
            "lcs-robs.adobe.io",
            "ic.adobe.io",
            "cc-api-data.adobe.io",
            "sstats.adobe.com",
            "geo2.adobe.com",
            "adobedc.demdex.net"
        };

        private static readonly string[] DiagnosticProbeDomains =
        {
            "genuine.adobe.com",
            "prod.adobegenuine.com",
            "uds.licenses.adobe.com",
            "lcs-cops.adobe.io",
            "lcs-robs.adobe.io",
            "ic.adobe.io",
            "cc-api-data.adobe.io",
            "sstats.adobe.com"
        };

        private static readonly HashSet<string> KnownAdobeExeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "adobegcclient.exe",
            "agmservice.exe",
            "agsservice.exe",
            "adobeipcbroker.exe",
            "adobe desktop service.exe",
            "adobe_licensing_wf.exe",
            "adobe_licensing_wf_helper.exe",
            "creative cloud.exe",
            "ccxprocess.exe",
            "coresync.exe",
            "adobenotificationclient.exe",
            "crwindowsclientservice.exe",
            "logtransport2.exe",
            "adobe crash processor.exe",
            "acrocef.exe",
            "adobecollabsync.exe",
            "photoshop.exe",
            "illustrator.exe",
            "premiere pro.exe",
            "afterfx.exe",
            "acrobat.exe",
            "lightroom.exe",
            "indesign.exe",
            "audition.exe",
            "mediaencoder.exe"
        };

        private static readonly HashSet<string> PopupAdobeProcessNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "adobegcclient",
            "agmservice",
            "agsservice",
            "adobe_licensing_wf",
            "adobe_licensing_wf_helper",
            "adobenotificationclient",
            "logtransport2"
        };

        private static readonly string[] MonitoredServiceDefs =
        {
            "AGSService|Adobe Genuine Software Service",
            "AGMService|Adobe Genuine Monitor Service",
            "AdobeUpdateService|Adobe Update Service",
            "AdobeARMservice|Adobe Acrobat Update Service"
        };

        public static bool TestAdministrator()
        {
            using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
            {
                WindowsPrincipal principal = new WindowsPrincipal(identity);
                return principal.IsInRole(WindowsBuiltInRole.Administrator);
            }
        }

        public static bool TryInvokeSelfElevation(string[] rawArgs, out string errorMessage)
        {
            errorMessage = "";
            string exePath = Process.GetCurrentProcess().MainModule.FileName;
            List<string> escapedArgs = new List<string>();
            if (rawArgs != null)
            {
                foreach (string a in rawArgs)
                {
                    if (a.IndexOf(' ') >= 0 || a.IndexOf('"') >= 0)
                    {
                        escapedArgs.Add("\"" + a.Replace("\"", "\\\"") + "\"");
                    }
                    else
                    {
                        escapedArgs.Add(a);
                    }
                }
            }

            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = exePath,
                Arguments = string.Join(" ", escapedArgs.ToArray()),
                WorkingDirectory = ToolFolder,
                Verb = "runas",
                UseShellExecute = true
            };

            try
            {
                Process.Start(psi);
                return true;
            }
            catch (Exception ex)
            {
                errorMessage = ex.Message;
                return false;
            }
        }

        // ==================== 设置持久化 & 系统代理读取 ====================
        public static AppSettings LoadSettings()
        {
            AppSettings settings = new AppSettings();
            try
            {
                if (!File.Exists(SettingsFile)) return settings;
                string raw = File.ReadAllText(SettingsFile, Encoding.UTF8);
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                Dictionary<string, object> dict = serializer.Deserialize<Dictionary<string, object>>(raw);
                if (dict == null) return settings;

                if (dict.ContainsKey("FirewallMode")) settings.FirewallMode = Convert.ToString(dict["FirewallMode"]) ?? "Auto";
                if (dict.ContainsKey("ProxyMode")) settings.ProxyMode = Convert.ToString(dict["ProxyMode"]) ?? "Auto";
                if (dict.ContainsKey("HttpProxy")) settings.HttpProxy = Convert.ToString(dict["HttpProxy"]) ?? "";
                if (dict.ContainsKey("OfflineOnly")) settings.OfflineOnly = ConvertToBool(dict["OfflineOnly"]);
                if (dict.ContainsKey("ProxyConfigPath")) settings.ProxyConfigPath = Convert.ToString(dict["ProxyConfigPath"]) ?? "";
                if (dict.ContainsKey("AutoDisableAgs")) settings.AutoDisableAgs = ConvertToBool(dict["AutoDisableAgs"]);
                if (dict.ContainsKey("UiZoomPercent")) settings.UiZoomPercent = ConvertToInt(dict["UiZoomPercent"], 0);
                if (dict.ContainsKey("WindowWidth")) settings.WindowWidth = Math.Max(780, ConvertToInt(dict["WindowWidth"], 1040));
                if (dict.ContainsKey("WindowHeight")) settings.WindowHeight = Math.Max(540, ConvertToInt(dict["WindowHeight"], 720));

                if (dict.ContainsKey("CustomSourceUrls") && dict["CustomSourceUrls"] is ArrayList)
                {
                    ArrayList arr = (ArrayList)dict["CustomSourceUrls"];
                    foreach (object item in arr)
                    {
                        string u = Convert.ToString(item);
                        if (!string.IsNullOrWhiteSpace(u)) settings.CustomSourceUrls.Add(u.Trim());
                    }
                }
            }
            catch { }
            return settings;
        }

        public static void SaveSettings(AppSettings settings)
        {
            if (settings == null) return;
            try
            {
                Directory.CreateDirectory(AppDataFolder);
                Dictionary<string, object> dict = new Dictionary<string, object>
                {
                    { "FirewallMode", settings.FirewallMode ?? "Auto" },
                    { "ProxyMode", settings.ProxyMode ?? "Auto" },
                    { "HttpProxy", settings.HttpProxy ?? "" },
                    { "OfflineOnly", settings.OfflineOnly },
                    { "ProxyConfigPath", settings.ProxyConfigPath ?? "" },
                    { "AutoDisableAgs", settings.AutoDisableAgs },
                    { "UiZoomPercent", settings.UiZoomPercent },
                    { "WindowWidth", settings.WindowWidth },
                    { "WindowHeight", settings.WindowHeight },
                    { "CustomSourceUrls", settings.CustomSourceUrls ?? new List<string>() }
                };
                JavaScriptSerializer serializer = new JavaScriptSerializer();
                string json = FormatJson(serializer.Serialize(dict));
                File.WriteAllText(SettingsFile, json + "\r\n", new UTF8Encoding(false));
            }
            catch { }
        }

        private static bool ConvertToBool(object obj)
        {
            if (obj == null) return false;
            try { return Convert.ToBoolean(obj); } catch { return false; }
        }

        private static int ConvertToInt(object obj, int fallback)
        {
            if (obj == null) return fallback;
            try { return Convert.ToInt32(obj); } catch { return fallback; }
        }

        public static string DetectSystemHttpProxy()
        {
            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", false))
                {
                    if (key == null) return "";
                    object enabledObj = key.GetValue("ProxyEnable");
                    if (enabledObj == null || Convert.ToInt32(enabledObj) == 0) return "";
                    string server = Convert.ToString(key.GetValue("ProxyServer")) ?? "";
                    server = server.Trim();
                    if (string.IsNullOrEmpty(server)) return "";

                    // 处理如 "http=127.0.0.1:7890;https=127.0.0.1:7890" 的格式
                    if (server.Contains("="))
                    {
                        string[] pairs = server.Split(';');
                        foreach (string pair in pairs)
                        {
                            string p = pair.Trim();
                            if (p.StartsWith("http=", StringComparison.OrdinalIgnoreCase))
                            {
                                server = p.Substring(5).Trim();
                                break;
                            }
                            if (p.StartsWith("https=", StringComparison.OrdinalIgnoreCase))
                            {
                                server = p.Substring(6).Trim();
                            }
                        }
                    }

                    if (!server.StartsWith("http://", StringComparison.OrdinalIgnoreCase) &&
                        !server.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
                    {
                        server = "http://" + server;
                    }
                    return server;
                }
            }
            catch
            {
                return "";
            }
        }

        // ==================== 状态快照采集 ====================
        public static SystemStatusSnapshot CollectStatusSnapshot(string proxyConfigPath)
        {
            RuleList local = null;
            try { local = ReadLocalList(); } catch { }

            HostsSummaryInfo hostsSummary = GetHostsSummary();
            FirewallStatusInfo fw = GetFirewallStatus();
            ProxyPresence proxy = TestProxyClientPresence(proxyConfigPath);
            List<AdobeServiceInfo> services = GetAdobeServicesStatus();
            List<AdobeProcessInfo> processes = GetRunningAdobeProcesses();
            ScheduledTaskInfo taskInfo = GetScheduledTaskStatus();

            return new SystemStatusSnapshot
            {
                LocalOffline = local,
                Hosts = hostsSummary,
                Firewall = fw,
                Proxy = proxy,
                Services = services,
                Processes = processes,
                AutoTask = taskInfo,
                IsAdmin = TestAdministrator()
            };
        }

        public static HostsSummaryInfo GetHostsSummary()
        {
            HostsSummaryInfo info = new HostsSummaryInfo
            {
                Enabled = false,
                BlockCount = 0,
                ActiveRuleCount = 0,
                InstalledRevision = "",
                HasBackup = File.Exists(BackupFile),
                IsWritable = false
            };

            try
            {
                if (File.Exists(HostsFile))
                {
                    FileAttributes attrs = File.GetAttributes(HostsFile);
                    info.IsWritable = TestAdministrator() && (attrs & (FileAttributes.ReadOnly | FileAttributes.System)) == 0;
                }

                HostsData data = GetHostsContent();
                RemoveBlocksResult removed = RemovePriorBlocks(data.Text);
                info.BlockCount = removed.Removed;
                info.Enabled = removed.Removed > 0;

                bool insideBlock = false;
                int count = 0;
                string rev = "";
                Regex revRegex = new Regex(@"^#\s*List update:\s*(.+)$");

                foreach (string raw in data.Text.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None))
                {
                    string trim = raw.Trim();
                    if (trim == BlockBegin || trim == PreviousBegin)
                    {
                        insideBlock = true;
                        continue;
                    }
                    if (trim == BlockEnd || trim == PreviousEnd)
                    {
                        insideBlock = false;
                        continue;
                    }
                    if (insideBlock)
                    {
                        Match m = revRegex.Match(trim);
                        if (m.Success) rev = m.Groups[1].Value.Trim();
                        else if (trim.StartsWith("0.0.0.0 ", StringComparison.Ordinal)) count++;
                    }
                }

                info.ActiveRuleCount = count;
                info.InstalledRevision = rev;
            }
            catch { }

            return info;
        }

        // ==================== 主执行流 ====================
        public static void ExecuteApply(
            CliOptions opts,
            Action<string, LogLevel> log,
            Func<FirewallStatusInfo, bool> promptFirewall,
            out RuleList resolvedListForFallback,
            out string resolvedSourceLabel)
        {
            resolvedListForFallback = null;
            resolvedSourceLabel = "";

            if (!TestAdministrator())
            {
                throw new UnauthorizedAccessException("当前未获得管理员权限，无法修改系统 hosts 或防火墙。请以管理员身份运行。");
            }

            log("正在获取并校验最新 Adobe 拦截规则...", LogLevel.Info);
            ResolvedRules resolved = ResolveTargetRules(opts, log);
            resolvedListForFallback = resolved.List;
            resolvedSourceLabel = resolved.SourceLabel;

            log(string.Format("规则源就绪：{0}（版本：{1}，融合后共 {2} 条）", resolved.SourceLabel, resolved.List.Revision, resolved.List.Count), LogLevel.Detail);

            string hostsResult = UpdateHosts(resolved.List, resolved.SourceLabel, false);
            log(hostsResult, LogLevel.Success);

            if (resolved.FromOnline)
            {
                SaveOfflineCache(resolved.List.RawText);
                log("已更新本地离线缓存：" + OfflineListFile, LogLevel.Detail);
            }

            string fwNote = SyncFirewallRules(opts, false, log, promptFirewall);
            if (!string.IsNullOrEmpty(fwNote))
            {
                log(fwNote, LogLevel.Info);
            }

            string proxyNote = SyncProxyRules(opts, resolved.List, false);
            if (!string.IsNullOrEmpty(proxyNote))
            {
                log(proxyNote, LogLevel.Info);
            }

            if (opts.DisableAgs)
            {
                string agsNote = SetAdobeGenuineServicesDisabled();
                if (!string.IsNullOrEmpty(agsNote))
                {
                    log(agsNote, LogLevel.Info);
                }
            }
        }

        public static void ExecuteRemove(
            CliOptions opts,
            Action<string, LogLevel> log)
        {
            if (!TestAdministrator())
            {
                throw new UnauthorizedAccessException("当前未获得管理员权限，无法移除系统 hosts 或防火墙规则。请以管理员身份运行。");
            }

            log("正在移除受管的 Adobe hosts、防火墙及代理拦截规则...", LogLevel.Info);
            string hostsResult = UpdateHosts(null, "", true);
            log(hostsResult, LogLevel.Success);

            string fwNote = SyncFirewallRules(opts, true, log, null);
            if (!string.IsNullOrEmpty(fwNote))
            {
                log(fwNote, LogLevel.Info);
            }

            string proxyNote = SyncProxyRules(opts, null, true);
            if (!string.IsNullOrEmpty(proxyNote))
            {
                log(proxyNote, LogLevel.Info);
            }
        }

        public static void ExecuteRestoreBackup(Action<string, LogLevel> log)
        {
            if (!TestAdministrator())
            {
                throw new UnauthorizedAccessException("当前未获得管理员权限，无法还原系统 hosts 备份。请以管理员身份运行。");
            }

            if (!File.Exists(BackupFile))
            {
                throw new FileNotFoundException("未找到初始 hosts 备份文件：" + BackupFile);
            }

            byte[] backupBytes = File.ReadAllBytes(BackupFile);
            FileAttributes origAttributes = File.GetAttributes(HostsFile);
            FileAttributes restrictedMask = FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System;
            bool hadRestricted = (origAttributes & restrictedMask) != 0;

            try
            {
                if (hadRestricted)
                {
                    File.SetAttributes(HostsFile, origAttributes & ~restrictedMask);
                }
                File.WriteAllBytes(HostsFile, backupBytes);
            }
            finally
            {
                if (hadRestricted)
                {
                    try { File.SetAttributes(HostsFile, origAttributes); } catch { }
                }
            }

            FlushDns();
            log("完成：已从初始备份还原系统 hosts 文件并刷新 DNS。", LogLevel.Success);
        }

        public static ResolvedRules CheckRemoteUpdate(CliOptions opts, Action<string, LogLevel> log)
        {
            ResolvedRules online = GetOnlineListWithFailover(opts, log);
            SaveOfflineCache(online.List.RawText);
            return online;
        }

        // ==================== 规则校验、白名单过滤、额外域名融合与多源拉取 ====================
        private static HashSet<string> LoadWhitelistDomains(Regex domainRegex)
        {
            HashSet<string> whitelist = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string[] paths = { AppDataWhitelistFile, LegacyWhitelistFile };
            foreach (string path in paths)
            {
                if (!File.Exists(path)) continue;
                try
                {
                    foreach (string raw in File.ReadAllLines(path, Encoding.UTF8))
                    {
                        string line = raw.Trim();
                        if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
                        if (line.StartsWith("0.0.0.0", StringComparison.OrdinalIgnoreCase) ||
                            line.StartsWith("127.0.0.1", StringComparison.OrdinalIgnoreCase))
                        {
                            string[] parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                            if (parts.Length >= 2) line = parts[1].Trim();
                        }
                        string norm = line.ToLowerInvariant();
                        if (norm.Length > 0 && norm.Length <= 253 && domainRegex.IsMatch(norm))
                        {
                            whitelist.Add(norm);
                        }
                    }
                }
                catch { }
            }
            return whitelist;
        }

        public static RuleList TestRules(string content)
        {
            if (string.IsNullOrWhiteSpace(content) || content.Length > 5000000)
            {
                throw new InvalidDataException("规则列表为空或超过 5MB 安全限制。");
            }

            HashSet<string> unique = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> validated = new List<string>();
            List<string> domains = new List<string>();
            string revision = "未标注";

            Regex revRegex = new Regex(@"^#\s*Last update:\s*(.+)$");
            Regex ruleRegex = new Regex(@"^0\.0\.0\.0\s+([A-Za-z0-9.-]+)$");
            Regex domainRegex = new Regex(@"^[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9]+(?:[a-z0-9-]*[a-z0-9])?)+$");

            HashSet<string> whitelist = LoadWhitelistDomains(domainRegex);

            string[] lines = content.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None);
            foreach (string raw in lines)
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;

                Match revMatch = revRegex.Match(line);
                if (revMatch.Success)
                {
                    revision = revMatch.Groups[1].Value.Trim();
                    continue;
                }

                if (line.StartsWith("#", StringComparison.Ordinal)) continue;

                Match ruleMatch = ruleRegex.Match(line);
                if (!ruleMatch.Success)
                {
                    throw new InvalidDataException("规则列表包含非预期内容：" + line.Substring(0, Math.Min(60, line.Length)));
                }

                string domain = ruleMatch.Groups[1].Value.ToLowerInvariant();
                if (domain.Length > 253 || !domainRegex.IsMatch(domain))
                {
                    throw new InvalidDataException("规则列表存在无效域名：" + domain);
                }

                if (whitelist.Contains(domain)) continue;

                if (unique.Add(domain))
                {
                    domains.Add(domain);
                    validated.Add("0.0.0.0 " + domain);
                }
            }

            if (validated.Count + whitelist.Count < 3000)
            {
                throw new InvalidDataException(string.Format("规则数量异常（仅 {0} 条，低于安全阈值 3000 条）。", validated.Count));
            }

            MergeExtraDomains(unique, domains, validated, domainRegex, whitelist);

            return new RuleList
            {
                Revision = revision,
                Rules = validated.ToArray(),
                Domains = domains.ToArray(),
                Count = validated.Count,
                RawText = content
            };
        }

        private static void MergeExtraDomains(
            HashSet<string> unique,
            List<string> domains,
            List<string> validated,
            Regex domainRegex,
            HashSet<string> whitelist)
        {
            foreach (string d in BuiltInExtraDomains)
            {
                string norm = d.Trim().ToLowerInvariant();
                if (norm.Length > 0 && norm.Length <= 253 && domainRegex.IsMatch(norm) &&
                    !whitelist.Contains(norm) && unique.Add(norm))
                {
                    domains.Add(norm);
                    validated.Add("0.0.0.0 " + norm);
                }
            }

            string[] extraPaths = { AppDataExtraHostsFile, LegacyExtraHostsFile };
            foreach (string path in extraPaths)
            {
                if (!File.Exists(path)) continue;
                try
                {
                    string[] extraLines = File.ReadAllLines(path, Encoding.UTF8);
                    foreach (string raw in extraLines)
                    {
                        string line = raw.Trim();
                        if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;

                        if (line.StartsWith("0.0.0.0", StringComparison.OrdinalIgnoreCase) ||
                            line.StartsWith("127.0.0.1", StringComparison.OrdinalIgnoreCase))
                        {
                            string[] parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                            if (parts.Length >= 2) line = parts[1].Trim();
                        }

                        string norm = line.ToLowerInvariant();
                        if (norm.Length > 0 && norm.Length <= 253 && domainRegex.IsMatch(norm) &&
                            !whitelist.Contains(norm) && unique.Add(norm))
                        {
                            domains.Add(norm);
                            validated.Add("0.0.0.0 " + norm);
                        }
                    }
                }
                catch { }
            }
        }

        public static DateTime? ParseRevisionDate(string revision)
        {
            if (string.IsNullOrEmpty(revision)) return null;
            Match m = Regex.Match(revision, @"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2})\s+UTC$");
            if (m.Success)
            {
                DateTime dt;
                if (DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out dt))
                {
                    return dt;
                }
            }
            return null;
        }

        public static RuleList ReadLocalList()
        {
            if (File.Exists(OfflineListFile))
            {
                return TestRules(File.ReadAllText(OfflineListFile, Encoding.UTF8));
            }
            if (File.Exists(LegacyToolOfflineFile))
            {
                return TestRules(File.ReadAllText(LegacyToolOfflineFile, Encoding.UTF8));
            }
            return null;
        }

        public static List<string> ReadActiveHostsDomains()
        {
            List<string> domains = new List<string>();
            try
            {
                HostsData data = GetHostsContent();
                bool inside = false;
                Regex ruleRegex = new Regex(@"^0\.0\.0\.0\s+([A-Za-z0-9.-]+)$");
                foreach (string raw in data.Text.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None))
                {
                    string trim = raw.Trim();
                    if (trim == BlockBegin || trim == PreviousBegin) { inside = true; continue; }
                    if (trim == BlockEnd || trim == PreviousEnd) { inside = false; continue; }
                    if (inside)
                    {
                        Match m = ruleRegex.Match(trim);
                        if (m.Success) domains.Add(m.Groups[1].Value);
                    }
                }
            }
            catch { }
            return domains;
        }

        private static void ConfigureTls()
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;
            }
            catch
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            }
        }

        private static ResolvedRules GetOnlineListWithFailover(CliOptions opts, Action<string, LogLevel> log)
        {
            ConfigureTls();
            string lastError = "";
            foreach (string url in opts.SourceUrls)
            {
                if (string.IsNullOrWhiteSpace(url)) continue;
                try
                {
                    if (log != null) log("尝试连接规则源：" + url, LogLevel.Detail);

                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                    req.Method = "GET";
                    req.Timeout = 12000;
                    req.ReadWriteTimeout = 12000;
                    req.AllowAutoRedirect = true;
                    req.MaximumAutomaticRedirections = 3;
                    req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AdobeHostsManager/1.1";

                    if (!string.IsNullOrWhiteSpace(opts.Proxy))
                    {
                        req.Proxy = new WebProxy(opts.Proxy);
                    }

                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (Stream stream = resp.GetResponseStream())
                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                    {
                        string content = reader.ReadToEnd();
                        RuleList list = TestRules(content);
                        return new ResolvedRules
                        {
                            List = list,
                            FromOnline = true,
                            SourceLabel = url
                        };
                    }
                }
                catch (Exception ex)
                {
                    lastError = url + " -> " + ex.Message;
                    if (log != null) log("源不可达，切换下一个镜像：" + ex.Message, LogLevel.Warning);
                }
            }

            throw new WebException("所有在线源及 CDN 镜像均无法访问（最后错误：" + lastError + "）。");
        }

        public static List<MirrorProbeResult> ProbeAllMirrors(CliOptions opts)
        {
            ConfigureTls();
            List<MirrorProbeResult> results = new List<MirrorProbeResult>();
            foreach (string url in opts.SourceUrls)
            {
                if (string.IsNullOrWhiteSpace(url)) continue;
                MirrorProbeResult r = new MirrorProbeResult { Url = url };
                Stopwatch sw = Stopwatch.StartNew();
                try
                {
                    HttpWebRequest req = (HttpWebRequest)WebRequest.Create(url);
                    req.Method = "GET";
                    req.Timeout = 8000;
                    req.ReadWriteTimeout = 8000;
                    req.AllowAutoRedirect = true;
                    req.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AdobeHostsManager/1.1";
                    if (!string.IsNullOrWhiteSpace(opts.Proxy))
                    {
                        req.Proxy = new WebProxy(opts.Proxy);
                    }

                    using (HttpWebResponse resp = (HttpWebResponse)req.GetResponse())
                    using (Stream stream = resp.GetResponseStream())
                    using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
                    {
                        string content = reader.ReadToEnd();
                        sw.Stop();
                        RuleList parsed = TestRules(content);
                        r.Reachable = true;
                        r.LatencyMs = sw.ElapsedMilliseconds;
                        r.Revision = parsed.Revision;
                        r.RuleCount = parsed.Count;
                        r.Message = "可用 (HTTP " + (int)resp.StatusCode + ")";
                    }
                }
                catch (Exception ex)
                {
                    sw.Stop();
                    r.Reachable = false;
                    r.LatencyMs = sw.ElapsedMilliseconds;
                    r.Revision = "-";
                    r.RuleCount = 0;
                    r.Message = ex.Message;
                }
                results.Add(r);
            }
            return results;
        }

        public static List<DnsCheckResult> RunDnsDiagnostics()
        {
            HashSet<string> activeHostsDomains = new HashSet<string>(ReadActiveHostsDomains(), StringComparer.OrdinalIgnoreCase);
            List<DnsCheckResult> results = new List<DnsCheckResult>();

            foreach (string domain in DiagnosticProbeDomains)
            {
                DnsCheckResult item = new DnsCheckResult
                {
                    Domain = domain,
                    InHostsFile = activeHostsDomains.Contains(domain)
                };

                try
                {
                    IPAddress[] addrs = Dns.GetHostAddresses(domain);
                    List<string> ipList = new List<string>();
                    bool allLoopbackOrZero = addrs.Length > 0;
                    foreach (IPAddress ip in addrs)
                    {
                        string s = ip.ToString();
                        ipList.Add(s);
                        if (s != "0.0.0.0" && s != "127.0.0.1" && s != "::" && s != "::1")
                        {
                            allLoopbackOrZero = false;
                        }
                    }
                    item.ResolvedIps = ipList.Count > 0 ? string.Join(", ", ipList.ToArray()) : "无解析记录";
                    item.IsBlocked = allLoopbackOrZero;
                    if (item.IsBlocked)
                    {
                        item.Verdict = "已拦截 (Hosts 生效)";
                    }
                    else if (item.InHostsFile)
                    {
                        item.Verdict = "警告：Hosts 已写入但解析未拦截（检查代理/DoH/DNS缓存）";
                    }
                    else
                    {
                        item.Verdict = "未拦截 (解析到公网 IP)";
                    }
                }
                catch (SocketException)
                {
                    item.ResolvedIps = "NXDOMAIN / 解析被阻断";
                    item.IsBlocked = item.InHostsFile;
                    item.Verdict = item.InHostsFile ? "已拦截" : "解析失败（可能无网络或被拦截）";
                }
                catch (Exception ex)
                {
                    item.ResolvedIps = "-";
                    item.IsBlocked = false;
                    item.Verdict = "检测异常：" + ex.Message;
                }

                results.Add(item);
            }
            return results;
        }

        private static void SaveOfflineCache(string rawText)
        {
            Directory.CreateDirectory(AppDataFolder);
            string tmp = Path.Combine(AppDataFolder, "AdobeHosts_Offline." + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.WriteAllText(tmp, rawText, new UTF8Encoding(false));
                File.Copy(tmp, OfflineListFile, true);
            }
            catch { }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            }
        }

        private static ResolvedRules ResolveTargetRules(CliOptions opts, Action<string, LogLevel> log)
        {
            RuleList local = null;
            try { local = ReadLocalList(); } catch { }

            if (opts.OfflineOnly)
            {
                if (local == null)
                {
                    throw new FileNotFoundException("已选择仅使用离线列表，但 AppData 缓存或程序目录中缺少有效的 AdobeHosts_Offline.txt。");
                }
                return new ResolvedRules
                {
                    List = local,
                    FromOnline = false,
                    SourceLabel = "本地离线列表"
                };
            }

            try
            {
                ResolvedRules online = GetOnlineListWithFailover(opts, log);
                if (local != null)
                {
                    DateTime? localDate = ParseRevisionDate(local.Revision);
                    DateTime? remoteDate = ParseRevisionDate(online.List.Revision);
                    if (localDate.HasValue && remoteDate.HasValue && remoteDate.Value < localDate.Value)
                    {
                        return new ResolvedRules
                        {
                            List = local,
                            FromOnline = false,
                            SourceLabel = "本地离线列表（较新）"
                        };
                    }
                }
                return online;
            }
            catch (Exception ex)
            {
                if (local != null)
                {
                    if (log != null) log("在线拉取失败，已自动回退至本地离线列表。", LogLevel.Warning);
                    return new ResolvedRules
                    {
                        List = local,
                        FromOnline = false,
                        SourceLabel = "本地离线列表（自动回退）"
                    };
                }
                throw new InvalidOperationException("在线拉取失败且缺少可用的离线列表 AdobeHosts_Offline.txt。" + ex.Message, ex);
            }
        }

        // ==================== Adobe 服务与进程管控 ====================
        private static int QueryServiceStateFast(string serviceName)
        {
            IntPtr scm = IntPtr.Zero;
            IntPtr svc = IntPtr.Zero;
            try
            {
                scm = NativeMethods.OpenSCManager(null, null, NativeMethods.SC_MANAGER_CONNECT);
                if (scm == IntPtr.Zero) return -1;

                svc = NativeMethods.OpenService(scm, serviceName, NativeMethods.SERVICE_QUERY_STATUS);
                if (svc == IntPtr.Zero) return -2; // 未安装

                NativeMethods.SERVICE_STATUS_PROCESS ssp = new NativeMethods.SERVICE_STATUS_PROCESS();
                int bytesNeeded;
                if (NativeMethods.QueryServiceStatusEx(
                    svc,
                    NativeMethods.SC_STATUS_PROCESS_INFO,
                    ref ssp,
                    Marshal.SizeOf(typeof(NativeMethods.SERVICE_STATUS_PROCESS)),
                    out bytesNeeded))
                {
                    return ssp.dwCurrentState; // 1=Stopped, 4=Running
                }
                return -1;
            }
            catch
            {
                return -1;
            }
            finally
            {
                if (svc != IntPtr.Zero) NativeMethods.CloseServiceHandle(svc);
                if (scm != IntPtr.Zero) NativeMethods.CloseServiceHandle(scm);
            }
        }

        private static string GetServiceStartModeFromRegistry(string serviceName, out string imagePath)
        {
            imagePath = "";
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + serviceName, false))
                {
                    if (key == null) return "未安装";
                    imagePath = Convert.ToString(key.GetValue("ImagePath")) ?? "";
                    object startObj = key.GetValue("Start");
                    if (startObj == null) return "未知";
                    int start = Convert.ToInt32(startObj);
                    switch (start)
                    {
                        case 2: return "自动";
                        case 3: return "手动";
                        case 4: return "已禁用";
                        default: return "类型(" + start + ")";
                    }
                }
            }
            catch
            {
                return "未知";
            }
        }

        public static List<AdobeServiceInfo> GetAdobeServicesStatus()
        {
            List<AdobeServiceInfo> list = new List<AdobeServiceInfo>();
            foreach (string def in MonitoredServiceDefs)
            {
                string[] parts = def.Split('|');
                string svcName = parts[0];
                string dispName = parts.Length > 1 ? parts[1] : svcName;

                string binPath;
                string startMode = GetServiceStartModeFromRegistry(svcName, out binPath);
                int state = QueryServiceStateFast(svcName);
                bool installed = (state != -2) && (startMode != "未安装");

                string stateText;
                if (!installed) stateText = "未安装";
                else if (state == 4) stateText = "运行中";
                else if (state == 1) stateText = "已停止";
                else if (state == 2) stateText = "正在启动";
                else if (state == 3) stateText = "正在停止";
                else stateText = "未知";

                list.Add(new AdobeServiceInfo
                {
                    ServiceName = svcName,
                    DisplayName = dispName,
                    Installed = installed,
                    StateText = stateText,
                    StartMode = installed ? startMode : "-",
                    IsRunning = (state == 4),
                    IsDisabled = (startMode == "已禁用"),
                    BinaryPath = binPath
                });
            }
            return list;
        }

        public static string SetAdobeGenuineServicesDisabled()
        {
            if (!TestAdministrator())
            {
                throw new UnauthorizedAccessException("需要管理员权限才能停止或禁用系统服务。");
            }

            string[] targets = { "AGSService", "AGMService" };
            int modified = 0;
            foreach (string svc in targets)
            {
                int state = QueryServiceStateFast(svc);
                if (state == -2) continue;
                RunCommandAndCapture("net.exe", "stop \"" + svc + "\"");
                RunCommandAndCapture("sc.exe", "config \"" + svc + "\" start= disabled");
                modified++;
            }

            // 顺带结束 AdobeGCClient 等弹窗进程
            KillAdobePopupProcessesOnly();

            if (modified == 0)
            {
                return "本机未检测到 AGSService / AGMService 正版验证服务。";
            }
            return string.Format("已停止并禁用 {0} 个 Adobe 正版验证服务（AGSService / AGMService）。", modified);
        }

        public static string RestoreAdobeGenuineServices()
        {
            if (!TestAdministrator())
            {
                throw new UnauthorizedAccessException("需要管理员权限才能恢复系统服务。");
            }

            string[] targets = { "AGSService", "AGMService" };
            int restored = 0;
            foreach (string svc in targets)
            {
                int state = QueryServiceStateFast(svc);
                if (state == -2) continue;
                RunCommandAndCapture("sc.exe", "config \"" + svc + "\" start= demand");
                restored++;
            }

            if (restored == 0)
            {
                return "本机未检测到 AGSService / AGMService 服务。";
            }
            return string.Format("已将 {0} 个 Adobe 服务恢复为手动启动。", restored);
        }

        public static List<AdobeProcessInfo> GetRunningAdobeProcesses()
        {
            List<AdobeProcessInfo> list = new List<AdobeProcessInfo>();
            try
            {
                foreach (Process p in Process.GetProcesses())
                {
                    try
                    {
                        string pname = p.ProcessName;
                        string exeName = pname + ".exe";
                        string fullPath = "";
                        try { fullPath = p.MainModule.FileName; } catch { }

                        bool isAdobe = KnownAdobeExeNames.Contains(exeName) ||
                                       PopupAdobeProcessNames.Contains(pname) ||
                                       (!string.IsNullOrEmpty(fullPath) &&
                                        (fullPath.IndexOf(@"\Adobe\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                         fullPath.IndexOf(@"\AdobeGCClient\", StringComparison.OrdinalIgnoreCase) >= 0));

                        if (isAdobe)
                        {
                            list.Add(new AdobeProcessInfo
                            {
                                Pid = p.Id,
                                ProcessName = pname,
                                ExecutablePath = fullPath,
                                MemoryMb = Math.Round(p.WorkingSet64 / (1024.0 * 1024.0), 1),
                                IsPopupOrGenuine = PopupAdobeProcessNames.Contains(pname)
                            });
                        }
                    }
                    catch { }
                    finally
                    {
                        p.Dispose();
                    }
                }
            }
            catch { }

            list.Sort(delegate(AdobeProcessInfo a, AdobeProcessInfo b)
            {
                int popupCmp = b.IsPopupOrGenuine.CompareTo(a.IsPopupOrGenuine);
                if (popupCmp != 0) return popupCmp;
                return string.Compare(a.ProcessName, b.ProcessName, StringComparison.OrdinalIgnoreCase);
            });
            return list;
        }

        public static int KillAdobePopupProcessesOnly()
        {
            int killed = 0;
            try
            {
                foreach (Process p in Process.GetProcesses())
                {
                    try
                    {
                        if (PopupAdobeProcessNames.Contains(p.ProcessName))
                        {
                            p.Kill();
                            killed++;
                        }
                    }
                    catch { }
                    finally { p.Dispose(); }
                }
            }
            catch { }
            return killed;
        }

        public static int KillAdobeProcessesByPids(IEnumerable<int> pids)
        {
            int killed = 0;
            foreach (int pid in pids)
            {
                try
                {
                    using (Process p = Process.GetProcessById(pid))
                    {
                        p.Kill();
                        killed++;
                    }
                }
                catch { }
            }
            return killed;
        }

        // ==================== Windows 防火墙扫描、状态检测与智能同步 ====================
        private static bool IsRegistryFirewallProfileEnabled(string subKeyPath)
        {
            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(subKeyPath, false))
                {
                    if (key == null) return true;
                    object val = key.GetValue("EnableFirewall");
                    if (val == null) return true;
                    return Convert.ToInt32(val) != 0;
                }
            }
            catch
            {
                return false;
            }
        }

        private static bool IsMpsSvcRunning()
        {
            int fastState = QueryServiceStateFast("MpsSvc");
            if (fastState >= 0) return fastState == 4;

            try
            {
                string output = RunCommandAndCapture("sc.exe", "query MpsSvc");
                return output.IndexOf(": 4", StringComparison.Ordinal) >= 0;
            }
            catch
            {
                return false;
            }
        }

        private static string NormalizeFilePath(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return "";
            try
            {
                string expanded = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
                return Path.GetFullPath(expanded).TrimEnd('\\');
            }
            catch
            {
                return path.Trim().Trim('"');
            }
        }

        public static FirewallScanResult ScanAdobeFirewallRules()
        {
            FirewallScanResult result = new FirewallScanResult();
            HashSet<string> seenManagedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            try
            {
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(
                    @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules", false))
                {
                    if (key == null) return result;

                    foreach (string valueName in key.GetValueNames())
                    {
                        string data = Convert.ToString(key.GetValue(valueName));
                        if (string.IsNullOrEmpty(data)) continue;

                        string action = "";
                        string dir = "";
                        string active = "TRUE";
                        string app = "";
                        string name = "";
                        List<string> remoteAddrs = new List<string>();

                        string[] tokens = data.Split('|');
                        foreach (string token in tokens)
                        {
                            int eqIdx = token.IndexOf('=');
                            if (eqIdx <= 0) continue;

                            string k = token.Substring(0, eqIdx);
                            string v = token.Substring(eqIdx + 1);

                            if (string.Equals(k, "Action", StringComparison.OrdinalIgnoreCase)) action = v;
                            else if (string.Equals(k, "Dir", StringComparison.OrdinalIgnoreCase)) dir = v;
                            else if (string.Equals(k, "Active", StringComparison.OrdinalIgnoreCase)) active = v;
                            else if (string.Equals(k, "App", StringComparison.OrdinalIgnoreCase)) app = v;
                            else if (string.Equals(k, "Name", StringComparison.OrdinalIgnoreCase)) name = v;
                            else if (string.Equals(k, "RA4", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(k, "RA6", StringComparison.OrdinalIgnoreCase))
                            {
                                remoteAddrs.Add(v);
                            }
                        }

                        if (name.StartsWith(FirewallRulePrefix, StringComparison.OrdinalIgnoreCase))
                        {
                            if (seenManagedNames.Add(name))
                            {
                                result.ManagedRuleNames.Add(name);
                            }
                            continue;
                        }

                        if (string.Equals(action, "Block", StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(dir, "Out", StringComparison.OrdinalIgnoreCase))
                        {
                            string normalizedApp = NormalizeFilePath(app);
                            string appFileName = "";
                            if (!string.IsNullOrEmpty(normalizedApp))
                            {
                                try { appFileName = Path.GetFileName(normalizedApp); } catch { }
                            }

                            bool matchesApp =
                                (!string.IsNullOrEmpty(normalizedApp) &&
                                 (normalizedApp.IndexOf(@"\Adobe\", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                  normalizedApp.IndexOf(@"\AdobeGCClient\", StringComparison.OrdinalIgnoreCase) >= 0)) ||
                                (!string.IsNullOrEmpty(appFileName) && KnownAdobeExeNames.Contains(appFileName));

                            bool matchesName =
                                !string.IsNullOrEmpty(name) &&
                                !name.StartsWith("@", StringComparison.Ordinal) &&
                                (name.IndexOf("adobe", StringComparison.OrdinalIgnoreCase) >= 0 ||
                                 name.IndexOf("didixk", StringComparison.OrdinalIgnoreCase) >= 0);

                            if (matchesApp || matchesName)
                            {
                                result.SimilarExternalRules.Add(new ExternalFirewallRuleInfo
                                {
                                    Name = name,
                                    IsActive = string.Equals(active, "TRUE", StringComparison.OrdinalIgnoreCase),
                                    ExpandedAppPath = normalizedApp,
                                    RemoteAddresses = string.Join(",", remoteAddrs.ToArray())
                                });
                            }
                        }
                    }
                }
            }
            catch { }

            return result;
        }

        public static FirewallStatusInfo GetFirewallStatus()
        {
            return new FirewallStatusInfo
            {
                ServiceRunning = IsMpsSvcRunning(),
                DomainEnabled = IsRegistryFirewallProfileEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile"),
                PrivateEnabled = IsRegistryFirewallProfileEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile"),
                PublicEnabled = IsRegistryFirewallProfileEnabled(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile"),
                Scan = ScanAdobeFirewallRules()
            };
        }

        private static void EnableWindowsFirewall()
        {
            RunCommandAndCapture("sc.exe", "config MpsSvc start= auto");
            RunCommandAndCapture("net.exe", "start MpsSvc");
            RunCommandAndCapture("netsh.exe", "advfirewall set allprofiles state on");

            FirewallStatusInfo after = GetFirewallStatus();
            if (!after.IsFullyEnabled)
            {
                throw new InvalidOperationException("尝试开启 Windows 防火墙失败，可能被组策略或第三方安全软件接管锁定。");
            }
        }

        private static void RemoveManagedFirewallRules(List<string> managedRuleNames)
        {
            foreach (string ruleName in managedRuleNames)
            {
                string safeName = ruleName.Replace("\"", "");
                RunCommandAndCapture("netsh.exe", string.Format("advfirewall firewall delete rule name=\"{0}\"", safeName));
            }
        }

        private static List<string> CollectTargetAdobeExecutables()
        {
            HashSet<string> uniquePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> result = new List<string>();

            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string pdata = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string localApp = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            string[] relativeCandidates =
            {
                @"Common Files\Adobe\AdobeGCClient\AdobeGCClient.exe",
                @"Common Files\Adobe\AdobeGCClient\AGMService.exe",
                @"Common Files\Adobe\AdobeGCClient\AGSService.exe",
                @"Common Files\Adobe\OOBE\PDApp\IPC\AdobeIPCBroker.exe",
                @"Common Files\Adobe\Adobe Desktop Common\ADS\Adobe Desktop Service.exe",
                @"Common Files\Adobe\Adobe Desktop Common\NGL\adobe_licensing_wf.exe",
                @"Common Files\Adobe\Adobe Desktop Common\NGL\adobe_licensing_wf_helper.exe",
                @"Common Files\Adobe\Creative Cloud Experience\CCXProcess.exe",
                @"Common Files\Adobe\CoreSyncExtension\CoreSync.exe",
                @"Adobe\Adobe Creative Cloud\ACC\Creative Cloud.exe",
                @"Adobe\Adobe Creative Cloud Experience\CCXProcess.exe",
                @"Adobe\Adobe Sync\CoreSync\CoreSync.exe"
            };

            string[] roots = { pf, pf86 };
            foreach (string root in roots)
            {
                if (string.IsNullOrEmpty(root)) continue;
                foreach (string rel in relativeCandidates)
                {
                    string full = NormalizeFilePath(Path.Combine(root, rel));
                    if (File.Exists(full) && uniquePaths.Add(full))
                    {
                        result.Add(full);
                    }
                }

                string adobeDir = Path.Combine(root, "Adobe");
                ScanAdobeSubtree(adobeDir, 0, 2, uniquePaths, result);

                string commonAdobe = Path.Combine(Path.Combine(root, "Common Files"), "Adobe");
                ScanAdobeSubtree(commonAdobe, 0, 2, uniquePaths, result);
            }

            if (!string.IsNullOrEmpty(pdata))
            {
                ScanAdobeSubtree(Path.Combine(pdata, "Adobe"), 0, 2, uniquePaths, result);
            }
            if (!string.IsNullOrEmpty(localApp))
            {
                ScanAdobeSubtree(Path.Combine(localApp, "Adobe"), 0, 2, uniquePaths, result);
            }

            return result;
        }

        private static void ScanAdobeSubtree(string dir, int depth, int maxDepth, HashSet<string> uniquePaths, List<string> result)
        {
            if (depth > maxDepth || string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return;
            try
            {
                string[] extraNames =
                {
                    "adobe_licensing_wf.exe",
                    "adobe_licensing_wf_helper.exe",
                    "AdobeGCClient.exe",
                    "AGMService.exe",
                    "AGSService.exe",
                    "AdobeNotificationClient.exe",
                    "CCXProcess.exe",
                    "LogTransport2.exe"
                };

                foreach (string exeName in extraNames)
                {
                    string candidate = NormalizeFilePath(Path.Combine(dir, exeName));
                    if (File.Exists(candidate) && uniquePaths.Add(candidate))
                    {
                        result.Add(candidate);
                    }
                }

                if (depth < maxDepth)
                {
                    foreach (string subDir in Directory.GetDirectories(dir))
                    {
                        ScanAdobeSubtree(subDir, depth + 1, maxDepth, uniquePaths, result);
                    }
                }
            }
            catch { }
        }

        private static void LoadExtraFirewallTargets(List<string> exePaths, List<string> ipRanges)
        {
            string[] extraPaths = { AppDataExtraFirewallFile, LegacyExtraFirewallFile };
            HashSet<string> existingExes = new HashSet<string>(exePaths, StringComparer.OrdinalIgnoreCase);
            Regex ipOrCidrRegex = new Regex(@"^(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?$");

            foreach (string path in extraPaths)
            {
                if (!File.Exists(path)) continue;
                try
                {
                    string[] lines = File.ReadAllLines(path, Encoding.UTF8);
                    foreach (string raw in lines)
                    {
                        string line = raw.Trim().Trim('"');
                        if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;

                        if (ipOrCidrRegex.IsMatch(line))
                        {
                            ipRanges.Add(line);
                        }
                        else if (line.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                        {
                            string normalized = NormalizeFilePath(line);
                            if (File.Exists(normalized) && existingExes.Add(normalized))
                            {
                                exePaths.Add(normalized);
                            }
                        }
                    }
                }
                catch { }
            }
        }

        public static void AppendExtraFirewallPath(string exePath)
        {
            if (string.IsNullOrWhiteSpace(exePath)) return;
            Directory.CreateDirectory(AppDataFolder);
            UTF8Encoding utf8NoBom = new UTF8Encoding(false);
            string normalized = NormalizeFilePath(exePath);
            List<string> lines = new List<string>();
            if (File.Exists(AppDataExtraFirewallFile))
            {
                lines.AddRange(File.ReadAllLines(AppDataExtraFirewallFile, Encoding.UTF8));
            }
            else
            {
                lines.Add("# 在下方每行添加一个 .exe 完整路径或 IP/CIDR 段");
            }

            foreach (string l in lines)
            {
                if (string.Equals(l.Trim().Trim('"'), normalized, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }
            lines.Add(normalized);
            File.WriteAllText(AppDataExtraFirewallFile, string.Join("\r\n", lines.ToArray()) + "\r\n", utf8NoBom);
        }

        private static string SyncFirewallRules(
            CliOptions opts,
            bool removeOnly,
            Action<string, LogLevel> log,
            Func<FirewallStatusInfo, bool> promptFirewall)
        {
            if (string.Equals(opts.FirewallMode, "Skip", StringComparison.OrdinalIgnoreCase))
            {
                return "";
            }

            FirewallStatusInfo status = GetFirewallStatus();
            FirewallScanResult scan = status.Scan;

            if (removeOnly)
            {
                if (scan.ManagedRuleNames.Count == 0) return "";
                RemoveManagedFirewallRules(scan.ManagedRuleNames);
                return string.Format("已移除 {0} 条受管 Windows 防火墙拦截规则", scan.ManagedRuleNames.Count);
            }

            bool isForce = string.Equals(opts.FirewallMode, "Force", StringComparison.OrdinalIgnoreCase);

            if (!isForce && !scan.HasAnyExistingOrSimilar)
            {
                return "Windows 防火墙未检测到已有或类似 Adobe 拦截规则，已跳过新增";
            }

            if (!status.IsFullyEnabled)
            {
                bool shouldEnable;
                if (isForce)
                {
                    shouldEnable = true;
                }
                else if (promptFirewall == null || opts.NoPause)
                {
                    return "检测到已有 Adobe 防火墙规则，但防火墙未开启（静默模式已跳过）";
                }
                else
                {
                    shouldEnable = promptFirewall(status);
                }

                if (!shouldEnable)
                {
                    return "已根据选择跳过 Windows 防火墙规则更新";
                }

                EnableWindowsFirewall();
                if (log != null) log("Windows 防火墙已成功开启。", LogLevel.Success);
            }

            HashSet<string> alreadyCoveredActiveApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (ExternalFirewallRuleInfo ext in scan.SimilarExternalRules)
            {
                if (ext.IsActive && !string.IsNullOrEmpty(ext.ExpandedAppPath))
                {
                    alreadyCoveredActiveApps.Add(ext.ExpandedAppPath);
                }
            }

            if (scan.ManagedRuleNames.Count > 0)
            {
                RemoveManagedFirewallRules(scan.ManagedRuleNames);
            }

            List<string> targetExes = CollectTargetAdobeExecutables();
            List<string> targetIps = new List<string>();
            LoadExtraFirewallTargets(targetExes, targetIps);

            int addedCount = 0;
            int keptExternalCount = 0;

            for (int i = 0; i < targetExes.Count; i++)
            {
                string exePath = targetExes[i];
                if (alreadyCoveredActiveApps.Contains(exePath))
                {
                    keptExternalCount++;
                    continue;
                }

                string baseName = Path.GetFileNameWithoutExtension(exePath).Replace(" ", "_");
                string ruleName = string.Format("{0}App_{1}_{2}", FirewallRulePrefix, i + 1, baseName);
                string args = string.Format(
                    "advfirewall firewall add rule name=\"{0}\" dir=out action=block program=\"{1}\" enable=yes profile=any",
                    ruleName,
                    exePath
                );
                RunCommandAndCapture("netsh.exe", args);
                addedCount++;
            }

            if (targetIps.Count > 0)
            {
                string ipList = string.Join(",", targetIps.ToArray());
                string ruleName = FirewallRulePrefix + "Custom_RemoteIPs";
                string args = string.Format(
                    "advfirewall firewall add rule name=\"{0}\" dir=out action=block remoteip={1} enable=yes profile=any",
                    ruleName,
                    ipList
                );
                RunCommandAndCapture("netsh.exe", args);
                addedCount++;
            }

            if (addedCount == 0 && keptExternalCount > 0)
            {
                return string.Format("Windows 防火墙扫描到 {0} 条已有拦截规则且已完整覆盖最新组件，无需额外添加", keptExternalCount);
            }

            if (addedCount == 0)
            {
                return "Windows 防火墙已更新（本机未检测到需要新增拦截的 Adobe 组件）";
            }

            return string.Format(
                "Windows 防火墙已更新至最新规则（写入 {0} 条{1}）",
                addedCount,
                keptExternalCount > 0 ? string.Format("，保留已有有效规则 {0} 条", keptExternalCount) : ""
            );
        }

        private static string RunCommandAndCapture(string fileName, string arguments)
        {
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = arguments,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using (Process p = Process.Start(psi))
            {
                if (p == null) return "";
                string stdout = p.StandardOutput.ReadToEnd();
                p.WaitForExit(10000);
                return stdout ?? "";
            }
        }

        // ==================== Windows 计划任务自动更新 ====================
        public static ScheduledTaskInfo GetScheduledTaskStatus()
        {
            ScheduledTaskInfo info = new ScheduledTaskInfo
            {
                Exists = false,
                Status = "未创建",
                NextRunTime = "-",
                ScheduleType = "-"
            };

            try
            {
                string output = RunCommandAndCapture("schtasks.exe", string.Format("/Query /TN \"{0}\" /FO LIST /V", ScheduledTaskName));
                if (string.IsNullOrWhiteSpace(output) || output.IndexOf(ScheduledTaskName, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    return info;
                }

                info.Exists = true;
                info.Status = "已启用";

                foreach (string raw in output.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
                {
                    int idx = raw.IndexOf(':');
                    if (idx <= 0) continue;
                    string k = raw.Substring(0, idx).Trim();
                    string v = raw.Substring(idx + 1).Trim();

                    if (k.IndexOf("Status", StringComparison.OrdinalIgnoreCase) >= 0 || k.Contains("状态"))
                    {
                        info.Status = v;
                    }
                    else if (k.IndexOf("Next Run Time", StringComparison.OrdinalIgnoreCase) >= 0 || k.Contains("下次运行时间"))
                    {
                        info.NextRunTime = v;
                    }
                    else if (k.IndexOf("Schedule Type", StringComparison.OrdinalIgnoreCase) >= 0 || k.Contains("计划类型"))
                    {
                        info.ScheduleType = v;
                    }
                }
            }
            catch { }

            return info;
        }

        public static void CreateOrUpdateScheduledTask(string frequency, string startTime, CliOptions opts)
        {
            if (!TestAdministrator())
            {
                throw new UnauthorizedAccessException("创建高权限计划任务需要管理员权限。");
            }

            string exePath = Process.GetCurrentProcess().MainModule.FileName;
            StringBuilder trArgs = new StringBuilder();
            trArgs.Append("-Action Apply -NoPause");
            if (!string.IsNullOrEmpty(opts.FirewallMode)) trArgs.Append(" -FirewallMode ").Append(opts.FirewallMode);
            if (!string.IsNullOrEmpty(opts.ProxyMode)) trArgs.Append(" -ProxyMode ").Append(opts.ProxyMode);
            if (!string.IsNullOrWhiteSpace(opts.Proxy)) trArgs.Append(" -Proxy \"").Append(opts.Proxy.Replace("\"", "")).Append("\"");
            if (!string.IsNullOrWhiteSpace(opts.ProxyConfigPath)) trArgs.Append(" -ProxyConfigPath \"").Append(opts.ProxyConfigPath.Replace("\"", "")).Append("\"");
            if (opts.OfflineOnly) trArgs.Append(" -OfflineOnly");
            if (opts.DisableAgs) trArgs.Append(" -DisableAgs");

            string taskRun = string.Format("\\\"{0}\\\" {1}", exePath, trArgs.ToString());
            string schedSwitch;
            if (string.Equals(frequency, "ONLOGON", StringComparison.OrdinalIgnoreCase))
            {
                schedSwitch = "/SC ONLOGON";
            }
            else if (string.Equals(frequency, "WEEKLY", StringComparison.OrdinalIgnoreCase))
            {
                schedSwitch = string.Format("/SC WEEKLY /D SUN /ST {0}", string.IsNullOrEmpty(startTime) ? "03:00" : startTime);
            }
            else
            {
                schedSwitch = string.Format("/SC DAILY /ST {0}", string.IsNullOrEmpty(startTime) ? "03:00" : startTime);
            }

            string cmdArgs = string.Format("/Create /F /TN \"{0}\" {1} /RL HIGHEST /TR \"{2}\"", ScheduledTaskName, schedSwitch, taskRun);
            ProcessStartInfo psi = new ProcessStartInfo
            {
                FileName = "schtasks.exe",
                Arguments = cmdArgs,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using (Process p = Process.Start(psi))
            {
                string stdout = p.StandardOutput.ReadToEnd();
                string stderr = p.StandardError.ReadToEnd();
                p.WaitForExit(10000);
                if (p.ExitCode != 0)
                {
                    throw new InvalidOperationException("创建计划任务失败：" + (string.IsNullOrWhiteSpace(stderr) ? stdout : stderr));
                }
            }
        }

        public static void DeleteScheduledTask()
        {
            if (!TestAdministrator())
            {
                throw new UnauthorizedAccessException("删除计划任务需要管理员权限。");
            }
            RunCommandAndCapture("schtasks.exe", string.Format("/Delete /F /TN \"{0}\"", ScheduledTaskName));
        }

        // ==================== hosts 读写与区块管理 ====================
        public static HostsData GetHostsContent()
        {
            if (!File.Exists(HostsFile))
            {
                throw new FileNotFoundException("找不到系统 hosts 文件：" + HostsFile);
            }

            byte[] bytes = File.ReadAllBytes(HostsFile);
            Encoding encoding;
            string text;

            if (bytes.Length >= 3 && bytes[0] == 239 && bytes[1] == 187 && bytes[2] == 191)
            {
                encoding = new UTF8Encoding(true);
                text = new UTF8Encoding(false).GetString(bytes, 3, bytes.Length - 3);
            }
            else if (bytes.Length >= 2 && bytes[0] == 255 && bytes[1] == 254)
            {
                encoding = Encoding.Unicode;
                text = encoding.GetString(bytes, 2, bytes.Length - 2);
            }
            else if (bytes.Length >= 2 && bytes[0] == 254 && bytes[1] == 255)
            {
                encoding = Encoding.BigEndianUnicode;
                text = encoding.GetString(bytes, 2, bytes.Length - 2);
            }
            else
            {
                try
                {
                    text = new UTF8Encoding(false, true).GetString(bytes);
                    encoding = new UTF8Encoding(false);
                }
                catch
                {
                    encoding = Encoding.Default;
                    text = encoding.GetString(bytes);
                }
            }

            return new HostsData { Text = text, Encoding = encoding, Bytes = bytes };
        }

        public static RemoveBlocksResult RemovePriorBlocks(string text)
        {
            List<string> retained = new List<string>();
            string activeEnd = null;
            bool oldDatedBlock = false;
            int removedCount = 0;

            Regex oldHeaderRegex = new Regex(PreviousDateHeaderPattern);
            Regex oldEntryRegex = new Regex(@"^0\.0\.0\.0\s+[A-Za-z0-9.-]+\s*$");

            string[] lines = text.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None);
            foreach (string line in lines)
            {
                string trim = line.Trim();
                if (activeEnd != null)
                {
                    if (trim == activeEnd) activeEnd = null;
                    continue;
                }
                if (trim == BlockBegin)
                {
                    removedCount++;
                    activeEnd = BlockEnd;
                    oldDatedBlock = false;
                    continue;
                }
                if (trim == PreviousBegin)
                {
                    removedCount++;
                    activeEnd = PreviousEnd;
                    oldDatedBlock = false;
                    continue;
                }
                if (oldHeaderRegex.IsMatch(trim))
                {
                    removedCount++;
                    oldDatedBlock = true;
                    continue;
                }
                if (oldDatedBlock)
                {
                    if (oldEntryRegex.IsMatch(trim) || trim.Length == 0) continue;
                    oldDatedBlock = false;
                }
                retained.Add(line);
            }

            if (activeEnd != null)
            {
                throw new InvalidDataException("检测到 hosts 中存在不完整的旧规则区块（缺少结束标记 " + activeEnd + "），为防止误删其他配置已终止操作。");
            }

            while (retained.Count > 0 && string.IsNullOrWhiteSpace(retained[retained.Count - 1]))
            {
                retained.RemoveAt(retained.Count - 1);
            }

            return new RemoveBlocksResult { Lines = retained.ToArray(), Removed = removedCount };
        }

        private static string[] BuildRuleBlockLines(RuleList list, string sourceLabel)
        {
            List<string> lines = new List<string>(list.Rules.Length + 6);
            lines.Add(BlockBegin);
            lines.Add("# Author: @空影メイオウ SORAKAGEMEIOU");
            lines.Add("# Upstream: https://github.com/ignaciocastro/a-dove-is-dumb | Source: " + sourceLabel);
            lines.Add("# List update: " + list.Revision);
            lines.AddRange(list.Rules);
            lines.Add(BlockEnd);
            return lines.ToArray();
        }

        public static bool ExportManualRuleFile(RuleList list, string sourceLabel)
        {
            if (list == null) return false;
            try
            {
                Directory.CreateDirectory(AppDataFolder);
                string blockText = string.Join("\r\n", BuildRuleBlockLines(list, sourceLabel));
                File.WriteAllText(ManualExportFile, blockText + "\r\n", new UTF8Encoding(false));
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static string ExportAllRuleBundles(RuleList list)
        {
            if (list == null) throw new InvalidOperationException("当前尚无可用的规则缓存，请先在线检查更新或执行一次应用。");
            Directory.CreateDirectory(AppDataFolder);
            Directory.CreateDirectory(ProxyOutputDir);
            UTF8Encoding utf8NoBom = new UTF8Encoding(false);

            ExportManualRuleFile(list, "Exported");
            File.WriteAllText(Path.Combine(ProxyOutputDir, ClashProviderFileName), BuildClashProviderContent(list), utf8NoBom);
            File.WriteAllText(Path.Combine(ProxyOutputDir, "AdobeBlock_Mihomo_Override.yaml"), BuildMihomoPlusOverrideYaml(), utf8NoBom);
            File.WriteAllText(Path.Combine(ProxyOutputDir, "AdobeBlock_SingBox_RuleSet.json"), BuildSingBoxRuleSetJson(list), utf8NoBom);

            string[] fullDomains = new string[list.Domains.Length];
            for (int i = 0; i < list.Domains.Length; i++) fullDomains[i] = "full:" + list.Domains[i];
            File.WriteAllText(Path.Combine(ProxyOutputDir, "AdobeBlock_v2rayN_Domains.txt"), string.Join("\r\n", fullDomains) + "\r\n", utf8NoBom);

            return ProxyOutputDir;
        }

        private static string UpdateHosts(RuleList list, string sourceLabel, bool removeOnly)
        {
            HostsData original = GetHostsContent();
            RemoveBlocksResult prepared = RemovePriorBlocks(original.Text);

            if (removeOnly && prepared.Removed == 0)
            {
                return "完成：未发现受管 hosts 规则，无需修改。";
            }

            List<string> outLines = new List<string>(prepared.Lines);
            if (!removeOnly)
            {
                if (outLines.Count > 0) outLines.Add("");
                outLines.AddRange(BuildRuleBlockLines(list, sourceLabel));
            }

            string newText = string.Join("\r\n", outLines.ToArray()) + "\r\n";
            if (newText == original.Text)
            {
                return string.Format("完成：hosts 已是最新（版本：{0}，共 {1} 条规则）。", list.Revision, list.Count);
            }

            if (!File.Exists(BackupFile))
            {
                File.WriteAllBytes(BackupFile, original.Bytes);
            }

            FileAttributes origAttributes = File.GetAttributes(HostsFile);
            FileAttributes restrictedMask = FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System;
            bool hadRestricted = (origAttributes & restrictedMask) != 0;
            string tempFile = Path.Combine(HostsDir, "hosts.didixk-temp-" + Guid.NewGuid().ToString("N"));

            try
            {
                if (hadRestricted)
                {
                    File.SetAttributes(HostsFile, origAttributes & ~restrictedMask);
                }

                File.WriteAllText(tempFile, newText, original.Encoding);
                try
                {
                    File.Copy(tempFile, HostsFile, true);
                }
                catch
                {
                    try { File.WriteAllBytes(HostsFile, original.Bytes); } catch { }
                    throw;
                }
            }
            finally
            {
                try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
                if (hadRestricted)
                {
                    try { File.SetAttributes(HostsFile, origAttributes); } catch { }
                }
            }

            FlushDns();

            if (removeOnly)
            {
                return "完成：已移除 Adobe hosts 规则并刷新 DNS。";
            }
            return string.Format("完成：已写入 {0} 条 hosts 规则（版本：{1}）并刷新 DNS。", list.Count, list.Revision);
        }

        public static void FlushDns()
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo
                {
                    FileName = "ipconfig.exe",
                    Arguments = "/flushdns",
                    CreateNoWindow = true,
                    UseShellExecute = false
                };
                using (Process p = Process.Start(psi))
                {
                    if (p != null) p.WaitForExit(5000);
                }
            }
            catch { }
        }

        // ==================== 代理客户端（Clash / Mihomo Party / v2rayN / Sing-box）全自动规则注入 ====================
        private static string[] GetDetectedClashDirs()
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

            string[] candidates =
            {
                Path.Combine(appData, "io.github.clash-verge-rev.clash-verge-rev"),
                Path.Combine(appData, "mihomo-party"),
                Path.Combine(appData, "clash-party"),
                Path.Combine(appData, "clash-nyanpasu"),
                Path.Combine(appData, "Clash Nyanpasu"),
                Path.Combine(localAppData, "Clash Nyanpasu", "data"),
                Path.Combine(appData, "flclash"),
                Path.Combine(userProfile, @".config\clash"),
                Path.Combine(userProfile, @".config\mihomo")
            };

            HashSet<string> unique = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> found = new List<string>();
            foreach (string dir in candidates)
            {
                if (Directory.Exists(dir) && unique.Add(dir))
                {
                    found.Add(dir);
                }
            }
            return found.ToArray();
        }

        private static string[] GetDetectedV2RayNDirs()
        {
            HashSet<string> unique = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<string> found = new List<string>();

            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            string[] candidates =
            {
                Path.Combine(appData, "v2rayN"),
                Path.Combine(localAppData, "v2rayN")
            };

            foreach (string dir in candidates)
            {
                if (Directory.Exists(dir) && unique.Add(dir))
                {
                    found.Add(dir);
                }
            }

            try
            {
                foreach (Process p in Process.GetProcesses())
                {
                    try
                    {
                        if (string.Equals(p.ProcessName, "v2rayN", StringComparison.OrdinalIgnoreCase))
                        {
                            string exePath = p.MainModule.FileName;
                            string dir = Path.GetDirectoryName(exePath);
                            if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir) && unique.Add(dir))
                            {
                                found.Add(dir);
                            }
                        }
                    }
                    catch { }
                    finally
                    {
                        p.Dispose();
                    }
                }
            }
            catch { }

            return found.ToArray();
        }

        public static ProxyPresence TestProxyClientPresence(string proxyConfigPath)
        {
            string[] clashDirs = GetDetectedClashDirs();
            string[] v2rayNDirs = GetDetectedV2RayNDirs();
            bool hasClashProc = false;
            bool hasV2RayProc = false;

            try
            {
                foreach (Process p in Process.GetProcesses())
                {
                    try
                    {
                        string name = p.ProcessName.ToLowerInvariant();
                        if (name.Contains("clash") || name.Contains("mihomo") || name.Contains("flclash")) hasClashProc = true;
                        if (name.Contains("v2ray") || name.Contains("xray")) hasV2RayProc = true;
                    }
                    catch { }
                    finally
                    {
                        p.Dispose();
                    }
                }
            }
            catch { }

            ProxyPresence presence = new ProxyPresence
            {
                HasClash = (clashDirs.Length > 0) || hasClashProc,
                HasV2Ray = (v2rayNDirs.Length > 0) || hasV2RayProc || !string.IsNullOrWhiteSpace(proxyConfigPath),
                ClashDirs = clashDirs,
                V2RayNDirs = v2rayNDirs
            };

            int injectedCount = 0;
            HashSet<string> clientLabels = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string dir in clashDirs)
            {
                string low = dir.ToLowerInvariant();
                if (low.Contains("clash-verge-rev")) clientLabels.Add("Clash Verge Rev");
                else if (low.Contains("mihomo-party") || low.Contains("clash-party")) clientLabels.Add("Mihomo Party");
                else if (low.Contains("nyanpasu")) clientLabels.Add("Clash Nyanpasu");
                else if (low.Contains("flclash")) clientLabels.Add("FlClash");
                else clientLabels.Add("Clash/Mihomo");

                if (File.Exists(Path.Combine(Path.Combine(dir, "rules"), ClashProviderFileName)))
                {
                    injectedCount++;
                }
            }
            if (hasClashProc && clientLabels.Count == 0) clientLabels.Add("Clash/Mihomo");
            if (v2rayNDirs.Length > 0) clientLabels.Add("v2rayN");
            else if (hasV2RayProc) clientLabels.Add("V2Ray/Xray");

            foreach (string label in clientLabels)
            {
                presence.DetectedClientNames.Add(label);
            }
            presence.InjectedCount = injectedCount;

            return presence;
        }

        private static string BuildClashProviderContent(RuleList list)
        {
            List<string> providerLines = new List<string>(list.Domains.Length + 4);
            providerLines.Add("# Author: @空影メイオウ SORAKAGEMEIOU");
            providerLines.Add(string.Format("# List update: {0} | Count: {1}", list.Revision, list.Count));
            providerLines.Add("payload:");
            foreach (string d in list.Domains)
            {
                providerLines.Add("  - 'DOMAIN," + d + "'");
            }
            return string.Join("\r\n", providerLines.ToArray()) + "\r\n";
        }

        private static string BuildSingBoxRuleSetJson(RuleList list)
        {
            Dictionary<string, object> rule = new Dictionary<string, object>
            {
                { "domain", list.Domains }
            };
            Dictionary<string, object> root = new Dictionary<string, object>
            {
                { "version", 2 },
                { "rules", new object[] { rule } }
            };
            JavaScriptSerializer serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            return FormatJson(serializer.Serialize(root)) + "\r\n";
        }

        private static string BuildMihomoPlusOverrideYaml()
        {
            return string.Join("\r\n", new[]
            {
                "# Author: @空影メイオウ SORAKAGEMEIOU",
                "# 适用于 Mihomo Party / Clash Party 全局或订阅覆写（使用 +rules 插入规则列表最顶部）",
                "use-system-hosts: true",
                "",
                "rule-providers:",
                "  didixk-adobe-block:",
                "    type: file",
                "    behavior: classical",
                "    path: \"./rules/" + ClashProviderFileName + "\"",
                "",
                "+rules:",
                "  - RULE-SET,didixk-adobe-block,REJECT",
                ""
            });
        }

        private static string BuildClashVergeJsSnippet()
        {
            return string.Join("\r\n", new[]
            {
                "  " + JsBlockBegin,
                "  if (config && typeof config === 'object') {",
                "    config['use-system-hosts'] = true;",
                "    if (!config['rule-providers'] || typeof config['rule-providers'] !== 'object') {",
                "      config['rule-providers'] = {};",
                "    }",
                "    config['rule-providers']['didixk-adobe-block'] = {",
                "      type: 'file',",
                "      behavior: 'classical',",
                "      path: './rules/" + ClashProviderFileName + "'",
                "    };",
                "    if (!Array.isArray(config.rules)) {",
                "      config.rules = [];",
                "    }",
                "    config.rules = config.rules.filter(function (r) {",
                "      return typeof r !== 'string' || r.indexOf('RULE-SET,didixk-adobe-block,') !== 0;",
                "    });",
                "    config.rules.unshift('RULE-SET,didixk-adobe-block,REJECT');",
                "  }",
                "  " + JsBlockEnd
            });
        }

        private static string RemoveJsManagedBlock(string scriptText)
        {
            List<string> lines = new List<string>();
            bool skipping = false;
            foreach (string raw in scriptText.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None))
            {
                string trim = raw.Trim();
                if (trim == JsBlockBegin)
                {
                    skipping = true;
                    continue;
                }
                if (skipping)
                {
                    if (trim == JsBlockEnd) skipping = false;
                    continue;
                }
                lines.Add(raw);
            }
            return string.Join("\r\n", lines.ToArray());
        }

        private static bool InjectClashVergeGlobalScript(string vergeDir, UTF8Encoding utf8NoBom)
        {
            string profilesDir = Path.Combine(vergeDir, "profiles");
            Directory.CreateDirectory(profilesDir);

            string scriptPath = Path.Combine(profilesDir, "Script.js");
            string snippet = BuildClashVergeJsSnippet();

            if (!File.Exists(scriptPath))
            {
                string newScript = string.Join("\r\n", new[]
                {
                    "// Clash Verge Rev 全局扩展脚本 | Author: @空影メイオウ SORAKAGEMEIOU",
                    "function main(config, profileName) {",
                    snippet,
                    "  return config;",
                    "}",
                    ""
                });
                File.WriteAllText(scriptPath, newScript, utf8NoBom);
            }
            else
            {
                string existing = File.ReadAllText(scriptPath, Encoding.UTF8);
                string backup = scriptPath + ".didixk-backup";
                if (!File.Exists(backup))
                {
                    File.WriteAllText(backup, existing, utf8NoBom);
                }

                string cleaned = RemoveJsManagedBlock(existing);
                Match retMatch = Regex.Match(cleaned, @"^[ \t]*return\s+config\s*;?", RegexOptions.Multiline);
                string updated;
                if (retMatch.Success)
                {
                    updated = cleaned.Insert(retMatch.Index, snippet + "\r\n");
                }
                else
                {
                    updated = cleaned.TrimEnd() + "\r\n\r\nfunction main(config, profileName) {\r\n" + snippet + "\r\n  return config;\r\n}\r\n";
                }
                File.WriteAllText(scriptPath, updated, utf8NoBom);
            }

            string profilesYamlPath = Path.Combine(vergeDir, "profiles.yaml");
            if (File.Exists(profilesYamlPath))
            {
                string pYaml = File.ReadAllText(profilesYamlPath, Encoding.UTF8);
                if (pYaml.IndexOf("file: Script.js", StringComparison.OrdinalIgnoreCase) < 0 &&
                    pYaml.IndexOf("items:", StringComparison.Ordinal) >= 0)
                {
                    string backup = profilesYamlPath + ".didixk-backup";
                    if (!File.Exists(backup))
                    {
                        File.WriteAllText(backup, pYaml, utf8NoBom);
                    }

                    long ts = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds;
                    string itemEntry = string.Join("\r\n", new[]
                    {
                        "  - uid: Script",
                        "    type: script",
                        "    name: null",
                        "    file: Script.js",
                        "    updated: " + ts
                    });
                    pYaml = Regex.Replace(pYaml, @"^items:\s*\r?\n", "items:\r\n" + itemEntry + "\r\n", RegexOptions.Multiline);
                    File.WriteAllText(profilesYamlPath, pYaml, utf8NoBom);
                }
            }

            string vergeCfgPath = Path.Combine(vergeDir, "clash-verge.yaml");
            if (File.Exists(vergeCfgPath))
            {
                string vYaml = File.ReadAllText(vergeCfgPath, Encoding.UTF8);
                if (Regex.IsMatch(vYaml, @"^use_script:\s*false\s*$", RegexOptions.Multiline))
                {
                    vYaml = Regex.Replace(vYaml, @"^use_script:\s*false\s*$", "use_script: true", RegexOptions.Multiline);
                    File.WriteAllText(vergeCfgPath, vYaml, utf8NoBom);
                }
            }

            return true;
        }

        private static bool InjectMihomoPartyOverride(string partyDir, string overrideYaml, UTF8Encoding utf8NoBom)
        {
            string overrideDir = Path.Combine(partyDir, "override");
            Directory.CreateDirectory(overrideDir);

            string overrideFilePath = Path.Combine(overrideDir, MihomoOverrideId + ".yaml");
            File.WriteAllText(overrideFilePath, overrideYaml, utf8NoBom);

            long ts = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalMilliseconds;
            string profileYamlPath = Path.Combine(overrideDir, "profile.yaml");
            if (!File.Exists(profileYamlPath))
            {
                string newProfileYaml = string.Join("\r\n", new[]
                {
                    "items:",
                    "  - id: " + MihomoOverrideId,
                    "    name: AdobeHostsManager",
                    "    type: local",
                    "    ext: yaml",
                    "    global: true",
                    "    updated: " + ts,
                    ""
                });
                File.WriteAllText(profileYamlPath, newProfileYaml, utf8NoBom);
            }
            else
            {
                string pYaml = File.ReadAllText(profileYamlPath, Encoding.UTF8);
                if (pYaml.IndexOf("id: " + MihomoOverrideId, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    string entry = string.Join("\r\n", new[]
                    {
                        "  - id: " + MihomoOverrideId,
                        "    name: AdobeHostsManager",
                        "    type: local",
                        "    ext: yaml",
                        "    global: true",
                        "    updated: " + ts
                    });
                    if (Regex.IsMatch(pYaml, @"^items:\s*\[\s*\]\s*$", RegexOptions.Multiline))
                    {
                        pYaml = Regex.Replace(pYaml, @"^items:\s*\[\s*\]\s*$", "items:\r\n" + entry, RegexOptions.Multiline);
                    }
                    else if (Regex.IsMatch(pYaml, @"^items:\s*$", RegexOptions.Multiline))
                    {
                        pYaml = Regex.Replace(pYaml, @"^items:\s*$", "items:\r\n" + entry, RegexOptions.Multiline);
                    }
                    else
                    {
                        pYaml = pYaml.TrimEnd() + "\r\nitems:\r\n" + entry + "\r\n";
                    }
                    File.WriteAllText(profileYamlPath, pYaml, utf8NoBom);
                }
            }

            string configYamlPath = Path.Combine(partyDir, "config.yaml");
            if (File.Exists(configYamlPath))
            {
                string cYaml = File.ReadAllText(configYamlPath, Encoding.UTF8);
                if (cYaml.IndexOf(MihomoOverrideId, StringComparison.OrdinalIgnoreCase) < 0)
                {
                    string backup = configYamlPath + ".didixk-backup";
                    if (!File.Exists(backup))
                    {
                        File.WriteAllText(backup, cYaml, utf8NoBom);
                    }

                    if (Regex.IsMatch(cYaml, @"^override:\s*\[\s*\]\s*$", RegexOptions.Multiline))
                    {
                        cYaml = Regex.Replace(cYaml, @"^override:\s*\[\s*\]\s*$", "override:\r\n  - " + MihomoOverrideId, RegexOptions.Multiline);
                        File.WriteAllText(configYamlPath, cYaml, utf8NoBom);
                    }
                    else if (Regex.IsMatch(cYaml, @"^override:\s*$", RegexOptions.Multiline))
                    {
                        cYaml = Regex.Replace(cYaml, @"^override:\s*$", "override:\r\n  - " + MihomoOverrideId, RegexOptions.Multiline);
                        File.WriteAllText(configYamlPath, cYaml, utf8NoBom);
                    }
                }
            }

            return true;
        }

        private static string WriteClashProxyRules(RuleList list, string[] clashDirs)
        {
            Directory.CreateDirectory(ProxyOutputDir);
            UTF8Encoding utf8NoBom = new UTF8Encoding(false);

            string providerText = BuildClashProviderContent(list);
            string mihomoOverrideYaml = BuildMihomoPlusOverrideYaml();

            File.WriteAllText(Path.Combine(ProxyOutputDir, ClashProviderFileName), providerText, utf8NoBom);
            File.WriteAllText(Path.Combine(ProxyOutputDir, "AdobeBlock_Mihomo_Override.yaml"), mihomoOverrideYaml, utf8NoBom);
            File.WriteAllText(Path.Combine(ProxyOutputDir, "AdobeBlock_SingBox_RuleSet.json"), BuildSingBoxRuleSetJson(list), utf8NoBom);

            int deployedCount = 0;
            List<string> injectedClients = new List<string>();

            foreach (string dir in clashDirs)
            {
                try
                {
                    string rulesDir = Path.Combine(dir, "rules");
                    Directory.CreateDirectory(rulesDir);
                    File.WriteAllText(Path.Combine(rulesDir, ClashProviderFileName), providerText, utf8NoBom);
                    deployedCount++;

                    string lowerDir = dir.ToLowerInvariant();
                    if (lowerDir.Contains("clash-verge-rev"))
                    {
                        if (InjectClashVergeGlobalScript(dir, utf8NoBom))
                        {
                            injectedClients.Add("Clash Verge Rev");
                        }
                    }
                    else if (lowerDir.Contains("mihomo-party") || lowerDir.Contains("clash-party"))
                    {
                        if (InjectMihomoPartyOverride(dir, mihomoOverrideYaml, utf8NoBom))
                        {
                            injectedClients.Add("Mihomo Party");
                        }
                    }
                    else if (lowerDir.Contains("nyanpasu"))
                    {
                        string mergeDir = Path.Combine(dir, "profiles");
                        Directory.CreateDirectory(mergeDir);
                        File.WriteAllText(Path.Combine(mergeDir, "AdobeBlock_Mihomo_Override.yaml"), mihomoOverrideYaml, utf8NoBom);
                    }
                }
                catch { }
            }

            if (injectedClients.Count > 0)
            {
                return string.Format("Clash 规则已自动注入 {0}（重载订阅/配置即生效）", string.Join(" / ", injectedClients.ToArray()));
            }
            if (deployedCount > 0)
            {
                return string.Format("Clash 规则集已部署至 {0} 个客户端目录（配置模板位于 {1}）", deployedCount, ProxyOutputDir);
            }
            return "Clash / Sing-box 规则已生成至 AppData（" + ProxyOutputDir + "）";
        }

        private static void UpdateV2RayJsonConfig(string configPath, RuleList list, bool removeOnly)
        {
            if (!File.Exists(configPath))
            {
                throw new FileNotFoundException("找不到指定的 V2Ray/Xray 配置文件：" + configPath);
            }

            UTF8Encoding utf8NoBom = new UTF8Encoding(false);
            string rawJson = File.ReadAllText(configPath, Encoding.UTF8);
            string backup = configPath + ".didixk-backup";
            if (!File.Exists(backup))
            {
                File.WriteAllText(backup, rawJson, utf8NoBom);
            }

            JavaScriptSerializer serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            Dictionary<string, object> cfg = serializer.Deserialize<Dictionary<string, object>>(rawJson);
            if (cfg == null) cfg = new Dictionary<string, object>();

            Dictionary<string, object> routing;
            if (!cfg.ContainsKey("routing") || !(cfg["routing"] is Dictionary<string, object>))
            {
                routing = new Dictionary<string, object>();
                cfg["routing"] = routing;
            }
            else
            {
                routing = (Dictionary<string, object>)cfg["routing"];
            }

            ArrayList existingRules = null;
            if (routing.ContainsKey("rules") && routing["rules"] is ArrayList)
            {
                existingRules = (ArrayList)routing["rules"];
            }

            List<object> filtered = new List<object>();
            if (existingRules != null)
            {
                foreach (object item in existingRules)
                {
                    Dictionary<string, object> ruleDict = item as Dictionary<string, object>;
                    if (ruleDict != null && ruleDict.ContainsKey("ruleTag") &&
                        string.Equals(Convert.ToString(ruleDict["ruleTag"]), V2RayRuleTag, StringComparison.Ordinal))
                    {
                        continue;
                    }
                    filtered.Add(item);
                }
            }

            if (!removeOnly)
            {
                string[] fullDomains = new string[list.Domains.Length];
                for (int i = 0; i < list.Domains.Length; i++)
                {
                    fullDomains[i] = "full:" + list.Domains[i];
                }

                Dictionary<string, object> blockRule = new Dictionary<string, object>
                {
                    { "type", "field" },
                    { "ruleTag", V2RayRuleTag },
                    { "domain", fullDomains },
                    { "outboundTag", "block" }
                };
                filtered.Insert(0, blockRule);
            }

            routing["rules"] = filtered;
            string prettyJson = FormatJson(serializer.Serialize(cfg));
            File.WriteAllText(configPath, prettyJson + "\r\n", utf8NoBom);
        }

        private static bool InjectV2RayNGuiConfig(string v2rayNDir, RuleList list, bool removeOnly, UTF8Encoding utf8NoBom)
        {
            string guiConfigPath = Path.Combine(Path.Combine(v2rayNDir, "guiConfigs"), "guiNConfig.json");
            if (!File.Exists(guiConfigPath)) return false;

            try
            {
                string rawJson = File.ReadAllText(guiConfigPath, Encoding.UTF8);
                string backup = guiConfigPath + ".didixk-backup";
                if (!File.Exists(backup))
                {
                    File.WriteAllText(backup, rawJson, utf8NoBom);
                }

                JavaScriptSerializer serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
                Dictionary<string, object> cfg = serializer.Deserialize<Dictionary<string, object>>(rawJson);
                if (cfg == null) return false;

                ArrayList routings = cfg.ContainsKey("routings") ? cfg["routings"] as ArrayList : null;
                if (routings == null)
                {
                    routings = new ArrayList();
                    cfg["routings"] = routings;
                }

                bool modified = false;
                for (int i = 0; i < routings.Count; i++)
                {
                    Dictionary<string, object> rItem = routings[i] as Dictionary<string, object>;
                    if (rItem == null) continue;

                    string remarks = rItem.ContainsKey("remarks") ? Convert.ToString(rItem["remarks"]) : "";
                    ArrayList ruleSet = rItem.ContainsKey("ruleSet") ? rItem["ruleSet"] as ArrayList : null;
                    if (ruleSet == null) continue;

                    List<object> cleanedRules = new List<object>();
                    foreach (object rObj in ruleSet)
                    {
                        Dictionary<string, object> rDict = rObj as Dictionary<string, object>;
                        if (rDict != null && rDict.ContainsKey("ruleTag") &&
                            string.Equals(Convert.ToString(rDict["ruleTag"]), V2RayRuleTag, StringComparison.Ordinal))
                        {
                            modified = true;
                            continue;
                        }
                        cleanedRules.Add(rObj);
                    }

                    if (!removeOnly && (i == 0 || remarks.IndexOf("默认", StringComparison.Ordinal) >= 0 ||
                                        remarks.IndexOf("Default", StringComparison.OrdinalIgnoreCase) >= 0))
                    {
                        string[] fullDomains = new string[list.Domains.Length];
                        for (int j = 0; j < list.Domains.Length; j++)
                        {
                            fullDomains[j] = "full:" + list.Domains[j];
                        }

                        Dictionary<string, object> blockRule = new Dictionary<string, object>
                        {
                            { "id", "" },
                            { "type", "field" },
                            { "port", "" },
                            { "inboundTag", new string[0] },
                            { "outboundTag", "block" },
                            { "ip", new string[0] },
                            { "domain", fullDomains },
                            { "protocol", new string[0] },
                            { "enabled", true },
                            { "ruleTag", V2RayRuleTag }
                        };
                        cleanedRules.Insert(0, blockRule);
                        modified = true;
                    }

                    rItem["ruleSet"] = cleanedRules;
                }

                if (modified)
                {
                    string prettyJson = FormatJson(serializer.Serialize(cfg));
                    File.WriteAllText(guiConfigPath, prettyJson + "\r\n", utf8NoBom);
                }
                return modified;
            }
            catch
            {
                return false;
            }
        }

        private static string WriteV2RayProxyRules(CliOptions opts, RuleList list, string[] v2rayNDirs)
        {
            Directory.CreateDirectory(ProxyOutputDir);
            UTF8Encoding utf8NoBom = new UTF8Encoding(false);

            string[] fullDomains = new string[list.Domains.Length];
            for (int i = 0; i < list.Domains.Length; i++)
            {
                fullDomains[i] = "full:" + list.Domains[i];
            }

            Dictionary<string, object> ruleObj = new Dictionary<string, object>
            {
                { "type", "field" },
                { "ruleTag", V2RayRuleTag },
                { "domain", fullDomains },
                { "outboundTag", "block" }
            };

            JavaScriptSerializer serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue };
            string routingJson = FormatJson(serializer.Serialize(ruleObj));
            File.WriteAllText(Path.Combine(ProxyOutputDir, "AdobeBlock_V2Ray_Routing.json"), routingJson + "\r\n", utf8NoBom);
            File.WriteAllText(Path.Combine(ProxyOutputDir, "AdobeBlock_v2rayN_Domains.txt"), string.Join("\r\n", fullDomains) + "\r\n", utf8NoBom);

            List<string> notes = new List<string>();
            if (!string.IsNullOrWhiteSpace(opts.ProxyConfigPath))
            {
                UpdateV2RayJsonConfig(opts.ProxyConfigPath, list, false);
                notes.Add("已自动写入 " + opts.ProxyConfigPath);
            }

            foreach (string vDir in v2rayNDirs)
            {
                if (InjectV2RayNGuiConfig(vDir, list, false, utf8NoBom))
                {
                    notes.Add("已自动注入 v2rayN 路由规则");
                }
                string binConfig = Path.Combine(Path.Combine(vDir, "binConfigs"), "config.json");
                if (File.Exists(binConfig))
                {
                    try { UpdateV2RayJsonConfig(binConfig, list, false); } catch { }
                }
            }

            if (notes.Count > 0)
            {
                return string.Format("V2Ray/v2rayN 规则已生成至 AppData（{0}）", string.Join("，", notes.ToArray()));
            }
            return "V2Ray/v2rayN 规则已生成至 AppData（" + ProxyOutputDir + "）";
        }

        private static void CleanMihomoOverrideProfileYaml(string profileYamlPath, UTF8Encoding utf8NoBom)
        {
            if (!File.Exists(profileYamlPath)) return;
            try
            {
                string raw = File.ReadAllText(profileYamlPath, Encoding.UTF8);
                if (raw.IndexOf(MihomoOverrideId, StringComparison.OrdinalIgnoreCase) < 0) return;

                string[] lines = raw.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
                List<string> kept = new List<string>();
                bool skippingBlock = false;
                foreach (string line in lines)
                {
                    string trim = line.Trim();
                    if (trim.StartsWith("- id:", StringComparison.OrdinalIgnoreCase))
                    {
                        skippingBlock = trim.IndexOf(MihomoOverrideId, StringComparison.OrdinalIgnoreCase) >= 0;
                    }
                    else if (trim.StartsWith("- ", StringComparison.Ordinal))
                    {
                        skippingBlock = false;
                    }
                    if (!skippingBlock) kept.Add(line);
                }
                File.WriteAllText(profileYamlPath, string.Join("\r\n", kept.ToArray()), utf8NoBom);
            }
            catch { }
        }

        private static string SyncProxyRules(CliOptions opts, RuleList list, bool removeOnly)
        {
            if (string.Equals(opts.ProxyMode, "None", StringComparison.OrdinalIgnoreCase) &&
                string.IsNullOrWhiteSpace(opts.ProxyConfigPath))
            {
                return "";
            }

            UTF8Encoding utf8NoBom = new UTF8Encoding(false);

            if (removeOnly)
            {
                List<string> notes = new List<string>();
                foreach (string dir in GetDetectedClashDirs())
                {
                    try
                    {
                        string f = Path.Combine(Path.Combine(dir, "rules"), ClashProviderFileName);
                        if (File.Exists(f)) File.Delete(f);

                        string scriptPath = Path.Combine(Path.Combine(dir, "profiles"), "Script.js");
                        if (File.Exists(scriptPath))
                        {
                            string cleaned = RemoveJsManagedBlock(File.ReadAllText(scriptPath, Encoding.UTF8));
                            File.WriteAllText(scriptPath, cleaned, utf8NoBom);
                        }

                        string mihomoDir = Path.Combine(dir, "override");
                        string mihomoOvr = Path.Combine(mihomoDir, MihomoOverrideId + ".yaml");
                        if (File.Exists(mihomoOvr)) File.Delete(mihomoOvr);
                        CleanMihomoOverrideProfileYaml(Path.Combine(mihomoDir, "profile.yaml"), utf8NoBom);

                        string cfgYamlPath = Path.Combine(dir, "config.yaml");
                        if (File.Exists(cfgYamlPath))
                        {
                            string cYaml = File.ReadAllText(cfgYamlPath, Encoding.UTF8);
                            if (cYaml.IndexOf(MihomoOverrideId, StringComparison.OrdinalIgnoreCase) >= 0)
                            {
                                cYaml = Regex.Replace(cYaml, @"^[ \t]*-[ \t]*" + Regex.Escape(MihomoOverrideId) + @"[ \t]*\r?\n?", "", RegexOptions.Multiline);
                                File.WriteAllText(cfgYamlPath, cYaml, utf8NoBom);
                            }
                        }
                    }
                    catch { }
                }

                foreach (string vDir in GetDetectedV2RayNDirs())
                {
                    InjectV2RayNGuiConfig(vDir, null, true, utf8NoBom);
                    string binConfig = Path.Combine(Path.Combine(vDir, "binConfigs"), "config.json");
                    if (File.Exists(binConfig))
                    {
                        try { UpdateV2RayJsonConfig(binConfig, null, true); } catch { }
                    }
                }

                if (Directory.Exists(ProxyOutputDir))
                {
                    try
                    {
                        Directory.Delete(ProxyOutputDir, true);
                        notes.Add("已清理 AppData 代理规则与注入配置");
                    }
                    catch { }
                }

                if (!string.IsNullOrWhiteSpace(opts.ProxyConfigPath) && File.Exists(opts.ProxyConfigPath))
                {
                    UpdateV2RayJsonConfig(opts.ProxyConfigPath, null, true);
                    notes.Add("已从 " + opts.ProxyConfigPath + " 移除拦截规则");
                }
                return string.Join("；", notes.ToArray());
            }

            ProxyPresence detected = TestProxyClientPresence(opts.ProxyConfigPath);
            bool isAuto = string.Equals(opts.ProxyMode, "Auto", StringComparison.OrdinalIgnoreCase);
            bool isAll = string.Equals(opts.ProxyMode, "All", StringComparison.OrdinalIgnoreCase);

            bool doClash = string.Equals(opts.ProxyMode, "Clash", StringComparison.OrdinalIgnoreCase) || isAll || (isAuto && detected.HasClash);
            bool doV2Ray = string.Equals(opts.ProxyMode, "V2Ray", StringComparison.OrdinalIgnoreCase) || isAll || (isAuto && detected.HasV2Ray) ||
                           !string.IsNullOrWhiteSpace(opts.ProxyConfigPath);

            List<string> summaries = new List<string>();
            if (doClash) summaries.Add(WriteClashProxyRules(list, detected.ClashDirs));
            if (doV2Ray) summaries.Add(WriteV2RayProxyRules(opts, list, detected.V2RayNDirs));

            return string.Join("；", summaries.ToArray());
        }

        private static string FormatJson(string json)
        {
            StringBuilder sb = new StringBuilder(json.Length * 2);
            int indent = 0;
            bool inString = false;
            bool escaped = false;

            for (int i = 0; i < json.Length; i++)
            {
                char ch = json[i];
                if (inString)
                {
                    sb.Append(ch);
                    if (escaped) escaped = false;
                    else if (ch == '\\') escaped = true;
                    else if (ch == '"') inString = false;
                    continue;
                }

                switch (ch)
                {
                    case '"':
                        inString = true;
                        sb.Append(ch);
                        break;
                    case '{':
                    case '[':
                        sb.Append(ch);
                        if (i + 1 < json.Length && (json[i + 1] == '}' || json[i + 1] == ']'))
                        {
                            sb.Append(json[++i]);
                        }
                        else
                        {
                            indent++;
                            sb.Append("\r\n").Append(' ', indent * 2);
                        }
                        break;
                    case '}':
                    case ']':
                        indent = Math.Max(0, indent - 1);
                        sb.Append("\r\n").Append(' ', indent * 2).Append(ch);
                        break;
                    case ',':
                        sb.Append(ch).Append("\r\n").Append(' ', indent * 2);
                        break;
                    case ':':
                        sb.Append(": ");
                        break;
                    default:
                        if (!char.IsWhiteSpace(ch)) sb.Append(ch);
                        break;
                }
            }
            return sb.ToString();
        }
    }

    // ==================== 科技主题色板与 DPI/用户缩放引擎 ====================
    internal static class TechTheme
    {
        public static readonly Color BgObsidian = Color.FromArgb(11, 15, 23);
        public static readonly Color BgHeader = Color.FromArgb(14, 20, 32);
        public static readonly Color BgSidebar = Color.FromArgb(15, 22, 35);
        public static readonly Color BgCard = Color.FromArgb(20, 29, 46);
        public static readonly Color BgCardHover = Color.FromArgb(26, 37, 58);
        public static readonly Color BgInput = Color.FromArgb(13, 19, 30);
        public static readonly Color BgTerminal = Color.FromArgb(8, 12, 18);

        public static readonly Color BorderSubtle = Color.FromArgb(35, 50, 76);
        public static readonly Color BorderBright = Color.FromArgb(56, 82, 122);

        public static readonly Color AccentCyan = Color.FromArgb(6, 182, 212);
        public static readonly Color AccentCyanBright = Color.FromArgb(34, 211, 238);
        public static readonly Color AccentCrimson = Color.FromArgb(225, 29, 72);
        public static readonly Color AccentCrimsonHover = Color.FromArgb(244, 63, 94);
        public static readonly Color AccentEmerald = Color.FromArgb(16, 185, 129);
        public static readonly Color AccentAmber = Color.FromArgb(245, 158, 11);
        public static readonly Color AccentRed = Color.FromArgb(239, 68, 68);
        public static readonly Color AccentViolet = Color.FromArgb(139, 92, 246);

        public static readonly Color TextPrimary = Color.FromArgb(238, 244, 252);
        public static readonly Color TextSecondary = Color.FromArgb(158, 174, 198);
        public static readonly Color TextMuted = Color.FromArgb(100, 116, 142);

        public static GraphicsPath CreateRoundedRectPath(Rectangle rect, int radius)
        {
            GraphicsPath path = new GraphicsPath();
            int r = Math.Max(1, Math.Min(radius, Math.Min(rect.Width, rect.Height) / 2));
            int d = r * 2;
            path.AddArc(rect.X, rect.Y, d, d, 180, 90);
            path.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
            path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
            path.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }
    }

    internal class UiScaler
    {
        public int SystemDpi { get; private set; }
        public int UserZoomPercent { get; private set; }

        public float BaseDpiScale
        {
            get { return SystemDpi / 96.0f; }
        }

        public float UserZoomFactor
        {
            get { return UserZoomPercent > 0 ? UserZoomPercent / 100.0f : 1.0f; }
        }

        public float EffectiveScale
        {
            get { return BaseDpiScale * UserZoomFactor; }
        }

        public UiScaler(int systemDpi, int userZoomPercent)
        {
            SystemDpi = Math.Max(72, systemDpi);
            UserZoomPercent = userZoomPercent;
        }

        public void Update(int systemDpi, int userZoomPercent)
        {
            SystemDpi = Math.Max(72, systemDpi);
            UserZoomPercent = userZoomPercent;
        }

        public int S(float logicalPx)
        {
            return Math.Max(1, (int)Math.Round(logicalPx * EffectiveScale));
        }

        public Font Font(float pt, FontStyle style, bool mono)
        {
            // 以 Pixel 为单位直接按 EffectiveScale 计算高度，确保在所有 Windows 缩放与用户缩放下与容器尺寸 100% 匹配不裁切
            float px = Math.Max(9.0f, pt * (96.0f / 72.0f) * EffectiveScale);
            string family = mono ? "Consolas" : "Microsoft YaHei UI";
            return new Font(family, px, style, GraphicsUnit.Pixel);
        }
    }

    internal enum TechIconKind
    {
        Shield,
        Dashboard,
        Sliders,
        Cpu,
        List,
        Radar,
        Firewall,
        Proxy,
        Service,
        Refresh,
        Zap,
        Trash,
        Undo,
        Check
    }

    internal static class VectorIcons
    {
        public static void DrawIcon(Graphics g, TechIconKind kind, RectangleF bounds, Color color, float strokeWidth)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            float x = bounds.X;
            float y = bounds.Y;
            float w = bounds.Width;
            float h = bounds.Height;

            using (Pen pen = new Pen(color, strokeWidth))
            {
                pen.LineJoin = LineJoin.Round;
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;

                switch (kind)
                {
                    case TechIconKind.Shield:
                        using (GraphicsPath p = new GraphicsPath())
                        {
                            p.AddLine(x + w * 0.50f, y + h * 0.08f, x + w * 0.88f, y + h * 0.22f);
                            p.AddLine(x + w * 0.88f, y + h * 0.22f, x + w * 0.84f, y + h * 0.58f);
                            p.AddCurve(new[]
                            {
                                new PointF(x + w * 0.84f, y + h * 0.58f),
                                new PointF(x + w * 0.70f, y + h * 0.80f),
                                new PointF(x + w * 0.50f, y + h * 0.92f)
                            });
                            p.AddCurve(new[]
                            {
                                new PointF(x + w * 0.50f, y + h * 0.92f),
                                new PointF(x + w * 0.30f, y + h * 0.80f),
                                new PointF(x + w * 0.16f, y + h * 0.58f)
                            });
                            p.AddLine(x + w * 0.16f, y + h * 0.58f, x + w * 0.12f, y + h * 0.22f);
                            p.CloseFigure();
                            g.DrawPath(pen, p);
                        }
                        g.DrawLines(pen, new[]
                        {
                            new PointF(x + w * 0.34f, y + h * 0.50f),
                            new PointF(x + w * 0.46f, y + h * 0.62f),
                            new PointF(x + w * 0.68f, y + h * 0.38f)
                        });
                        break;

                    case TechIconKind.Dashboard:
                        float gGap = w * 0.10f;
                        float box = (w - gGap * 3) / 2f;
                        g.DrawRectangle(pen, x + gGap, y + gGap, box, box);
                        g.DrawRectangle(pen, x + gGap * 2 + box, y + gGap, box, box * 0.72f);
                        g.DrawRectangle(pen, x + gGap, y + gGap * 2 + box, box, box);
                        g.DrawRectangle(pen, x + gGap * 2 + box, y + gGap * 2 + box * 0.72f, box, box * 1.28f);
                        break;

                    case TechIconKind.Sliders:
                        for (int i = 0; i < 3; i++)
                        {
                            float ly = y + h * (0.24f + i * 0.26f);
                            float kx = x + w * (i == 1 ? 0.68f : (i == 0 ? 0.34f : 0.48f));
                            g.DrawLine(pen, x + w * 0.12f, ly, x + w * 0.88f, ly);
                            using (SolidBrush br = new SolidBrush(color))
                            {
                                g.FillEllipse(br, kx - w * 0.08f, ly - h * 0.08f, w * 0.16f, h * 0.16f);
                            }
                        }
                        break;

                    case TechIconKind.Cpu:
                    case TechIconKind.Service:
                        g.DrawRectangle(pen, x + w * 0.24f, y + h * 0.24f, w * 0.52f, h * 0.52f);
                        g.DrawRectangle(pen, x + w * 0.38f, y + h * 0.38f, w * 0.24f, h * 0.24f);
                        g.DrawLine(pen, x + w * 0.38f, y + h * 0.10f, x + w * 0.38f, y + h * 0.24f);
                        g.DrawLine(pen, x + w * 0.62f, y + h * 0.10f, x + w * 0.62f, y + h * 0.24f);
                        g.DrawLine(pen, x + w * 0.38f, y + h * 0.76f, x + w * 0.38f, y + h * 0.90f);
                        g.DrawLine(pen, x + w * 0.62f, y + h * 0.76f, x + w * 0.62f, y + h * 0.90f);
                        g.DrawLine(pen, x + w * 0.10f, y + h * 0.38f, x + w * 0.24f, y + h * 0.38f);
                        g.DrawLine(pen, x + w * 0.10f, y + h * 0.62f, x + w * 0.24f, y + h * 0.62f);
                        g.DrawLine(pen, x + w * 0.76f, y + h * 0.38f, x + w * 0.90f, y + h * 0.38f);
                        g.DrawLine(pen, x + w * 0.76f, y + h * 0.62f, x + w * 0.90f, y + h * 0.62f);
                        break;

                    case TechIconKind.List:
                        for (int i = 0; i < 3; i++)
                        {
                            float ly = y + h * (0.25f + i * 0.25f);
                            g.DrawLine(pen, x + w * 0.14f, ly, x + w * 0.22f, ly);
                            g.DrawLine(pen, x + w * 0.34f, ly, x + w * 0.88f, ly);
                        }
                        break;

                    case TechIconKind.Radar:
                        g.DrawEllipse(pen, x + w * 0.12f, y + h * 0.12f, w * 0.76f, h * 0.76f);
                        g.DrawEllipse(pen, x + w * 0.32f, y + h * 0.32f, w * 0.36f, h * 0.36f);
                        g.DrawLine(pen, x + w * 0.50f, y + h * 0.50f, x + w * 0.80f, y + h * 0.24f);
                        break;

                    case TechIconKind.Firewall:
                        g.DrawRectangle(pen, x + w * 0.14f, y + h * 0.20f, w * 0.72f, h * 0.60f);
                        g.DrawLine(pen, x + w * 0.14f, y + h * 0.40f, x + w * 0.86f, y + h * 0.40f);
                        g.DrawLine(pen, x + w * 0.14f, y + h * 0.60f, x + w * 0.86f, y + h * 0.60f);
                        g.DrawLine(pen, x + w * 0.50f, y + h * 0.20f, x + w * 0.50f, y + h * 0.40f);
                        g.DrawLine(pen, x + w * 0.36f, y + h * 0.40f, x + w * 0.36f, y + h * 0.60f);
                        g.DrawLine(pen, x + w * 0.64f, y + h * 0.40f, x + w * 0.64f, y + h * 0.60f);
                        g.DrawLine(pen, x + w * 0.50f, y + h * 0.60f, x + w * 0.50f, y + h * 0.80f);
                        break;

                    case TechIconKind.Proxy:
                        g.DrawEllipse(pen, x + w * 0.12f, y + h * 0.12f, w * 0.76f, h * 0.76f);
                        g.DrawEllipse(pen, x + w * 0.32f, y + h * 0.12f, w * 0.36f, h * 0.76f);
                        g.DrawLine(pen, x + w * 0.12f, y + h * 0.50f, x + w * 0.88f, y + h * 0.50f);
                        break;

                    case TechIconKind.Refresh:
                        g.DrawArc(pen, x + w * 0.16f, y + h * 0.16f, w * 0.68f, h * 0.68f, 35, 290);
                        g.DrawLines(pen, new[]
                        {
                            new PointF(x + w * 0.68f, y + h * 0.18f),
                            new PointF(x + w * 0.84f, y + h * 0.22f),
                            new PointF(x + w * 0.76f, y + h * 0.38f)
                        });
                        break;

                    case TechIconKind.Zap:
                        g.DrawLines(pen, new[]
                        {
                            new PointF(x + w * 0.56f, y + h * 0.10f),
                            new PointF(x + w * 0.24f, y + h * 0.54f),
                            new PointF(x + w * 0.50f, y + h * 0.54f),
                            new PointF(x + w * 0.44f, y + h * 0.90f),
                            new PointF(x + w * 0.76f, y + h * 0.46f),
                            new PointF(x + w * 0.50f, y + h * 0.46f),
                            new PointF(x + w * 0.56f, y + h * 0.10f)
                        });
                        break;

                    case TechIconKind.Check:
                        g.DrawLines(pen, new[]
                        {
                            new PointF(x + w * 0.18f, y + h * 0.52f),
                            new PointF(x + w * 0.42f, y + h * 0.76f),
                            new PointF(x + w * 0.82f, y + h * 0.26f)
                        });
                        break;
                }
            }
        }
    }

    // ==================== 自定义科技风 WinForms 控件 ====================
    internal enum TechButtonStyle
    {
        PrimaryCrimson,
        AccentCyan,
        Secondary,
        WarningAmber
    }

    internal class TechButton : Control
    {
        private bool _hover = false;
        private bool _pressed = false;
        private TechButtonStyle _style = TechButtonStyle.Secondary;
        private TechIconKind? _iconKind = null;
        private int _cornerRadius = 6;

        public TechButtonStyle ButtonStyle
        {
            get { return _style; }
            set { _style = value; Invalidate(); }
        }

        public TechIconKind? IconKind
        {
            get { return _iconKind; }
            set { _iconKind = value; Invalidate(); }
        }

        public int CornerRadius
        {
            get { return _cornerRadius; }
            set { _cornerRadius = value; Invalidate(); }
        }

        public TechButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            Cursor = Cursors.Hand;
            BackColor = Color.Transparent;
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; _pressed = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { if (e.Button == MouseButtons.Left) { _pressed = true; Invalidate(); } base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { _pressed = false; Invalidate(); base.OnMouseUp(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            Rectangle rect = new Rectangle(1, 1, Math.Max(4, Width - 3), Math.Max(4, Height - 3));
            Color c1, c2, borderColor, textColor;

            if (!Enabled)
            {
                c1 = Color.FromArgb(22, 30, 44);
                c2 = Color.FromArgb(18, 25, 38);
                borderColor = Color.FromArgb(34, 46, 68);
                textColor = TechTheme.TextMuted;
            }
            else if (_style == TechButtonStyle.PrimaryCrimson)
            {
                c1 = _pressed ? Color.FromArgb(170, 20, 52) : (_hover ? TechTheme.AccentCrimsonHover : TechTheme.AccentCrimson);
                c2 = _pressed ? Color.FromArgb(136, 16, 44) : Color.FromArgb(165, 18, 52);
                borderColor = Color.FromArgb(251, 113, 133);
                textColor = Color.White;
            }
            else if (_style == TechButtonStyle.AccentCyan)
            {
                c1 = _pressed ? Color.FromArgb(8, 120, 148) : (_hover ? Color.FromArgb(14, 165, 198) : Color.FromArgb(8, 145, 178));
                c2 = Color.FromArgb(6, 110, 140);
                borderColor = TechTheme.AccentCyanBright;
                textColor = Color.White;
            }
            else if (_style == TechButtonStyle.WarningAmber)
            {
                c1 = _pressed ? Color.FromArgb(160, 95, 8) : (_hover ? Color.FromArgb(234, 145, 15) : Color.FromArgb(202, 118, 10));
                c2 = Color.FromArgb(165, 92, 8);
                borderColor = Color.FromArgb(252, 211, 77);
                textColor = Color.White;
            }
            else
            {
                c1 = _pressed ? Color.FromArgb(22, 32, 48) : (_hover ? TechTheme.BgCardHover : TechTheme.BgCard);
                c2 = _pressed ? Color.FromArgb(18, 26, 40) : Color.FromArgb(16, 24, 38);
                borderColor = _hover ? TechTheme.AccentCyan : TechTheme.BorderBright;
                textColor = _hover ? Color.White : TechTheme.TextPrimary;
            }

            using (GraphicsPath path = TechTheme.CreateRoundedRectPath(rect, _cornerRadius))
            {
                using (LinearGradientBrush lgb = new LinearGradientBrush(rect, c1, c2, 90f))
                {
                    g.FillPath(lgb, path);
                }
                using (Pen pen = new Pen(borderColor, 1f))
                {
                    g.DrawPath(pen, path);
                }
            }

            int iconSize = _iconKind.HasValue ? (int)Math.Round(Height * 0.42f) : 0;
            int gap = _iconKind.HasValue ? Math.Max(4, iconSize / 3) : 0;
            Size textSize = TextRenderer.MeasureText(g, Text, Font, new Size(int.MaxValue, int.MaxValue), TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            int totalW = iconSize + gap + textSize.Width;
            int startX = Math.Max(6, (Width - totalW) / 2);

            if (_iconKind.HasValue)
            {
                float iy = (Height - iconSize) / 2f;
                VectorIcons.DrawIcon(g, _iconKind.Value, new RectangleF(startX, iy, iconSize, iconSize), textColor, Math.Max(1.4f, iconSize / 10f));
                startX += iconSize + gap;
            }

            Rectangle textRect = new Rectangle(startX, 0, Math.Max(10, Width - startX - 4), Height);
            TextRenderer.DrawText(g, Text, Font, textRect, textColor, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    internal class TechToggle : Control
    {
        private bool _checked = false;
        private bool _hover = false;

        public event EventHandler CheckedChanged;

        public bool Checked
        {
            get { return _checked; }
            set
            {
                if (_checked != value)
                {
                    _checked = value;
                    Invalidate();
                    if (CheckedChanged != null) CheckedChanged(this, EventArgs.Empty);
                }
            }
        }

        public TechToggle()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.SupportsTransparentBackColor, true);
            Cursor = Cursors.Hand;
            BackColor = Color.Transparent;
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnClick(EventArgs e)
        {
            if (Enabled) Checked = !Checked;
            base.OnClick(e);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;

            int trackH = Math.Max(16, (int)Math.Round(Height * 0.68f));
            int trackW = (int)Math.Round(trackH * 1.85f);
            int trackY = (Height - trackH) / 2;
            Rectangle trackRect = new Rectangle(1, trackY, trackW, trackH);

            Color trackBg = !Enabled
                ? Color.FromArgb(24, 32, 46)
                : (_checked ? Color.FromArgb(14, 116, 144) : Color.FromArgb(26, 36, 54));
            Color trackBorder = !Enabled
                ? TechTheme.BorderSubtle
                : (_checked ? TechTheme.AccentCyanBright : (_hover ? TechTheme.BorderBright : TechTheme.BorderSubtle));

            using (GraphicsPath path = TechTheme.CreateRoundedRectPath(trackRect, trackH / 2))
            using (SolidBrush bg = new SolidBrush(trackBg))
            using (Pen pen = new Pen(trackBorder, 1f))
            {
                g.FillPath(bg, path);
                g.DrawPath(pen, path);
            }

            int knobPad = Math.Max(2, trackH / 7);
            int knobSize = trackH - knobPad * 2;
            int knobX = _checked ? (trackRect.Right - knobPad - knobSize) : (trackRect.X + knobPad);
            Color knobColor = !Enabled ? TechTheme.TextMuted : (_checked ? TechTheme.AccentCyanBright : TechTheme.TextSecondary);
            using (SolidBrush kb = new SolidBrush(knobColor))
            {
                g.FillEllipse(kb, knobX, trackRect.Y + knobPad, knobSize, knobSize);
            }

            int textX = trackRect.Right + Math.Max(6, trackH / 3);
            Rectangle textRect = new Rectangle(textX, 0, Math.Max(10, Width - textX), Height);
            Color fg = Enabled ? TechTheme.TextPrimary : TechTheme.TextMuted;
            TextRenderer.DrawText(g, Text, Font, textRect, fg, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }
    }

    internal class NavRailButton : Control
    {
        private bool _active = false;
        private bool _hover = false;
        private TechIconKind _icon = TechIconKind.Dashboard;

        public bool IsActive
        {
            get { return _active; }
            set { _active = value; Invalidate(); }
        }

        public TechIconKind IconKind
        {
            get { return _icon; }
            set { _icon = value; Invalidate(); }
        }

        public NavRailButton()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Cursor = Cursors.Hand;
        }

        protected override void OnMouseEnter(EventArgs e) { _hover = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { _hover = false; Invalidate(); base.OnMouseLeave(e); }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.Clear(TechTheme.BgSidebar);

            int padX = Math.Max(6, Width / 22);
            Rectangle cardRect = new Rectangle(padX, 2, Width - padX * 2, Height - 4);

            if (_active || _hover)
            {
                Color bg = _active ? Color.FromArgb(24, 38, 60) : Color.FromArgb(20, 30, 47);
                using (GraphicsPath path = TechTheme.CreateRoundedRectPath(cardRect, 7))
                using (SolidBrush br = new SolidBrush(bg))
                {
                    g.FillPath(br, path);
                    if (_active)
                    {
                        using (Pen p = new Pen(Color.FromArgb(45, 78, 118), 1f))
                        {
                            g.DrawPath(p, path);
                        }
                    }
                }
            }

            if (_active)
            {
                int barW = Math.Max(3, Width / 55);
                Rectangle bar = new Rectangle(padX + 1, cardRect.Y + 6, barW, cardRect.Height - 12);
                using (LinearGradientBrush lgb = new LinearGradientBrush(bar, TechTheme.AccentCyanBright, TechTheme.AccentCrimson, 90f))
                {
                    g.FillRectangle(lgb, bar);
                }
            }

            int iconSize = Math.Max(14, (int)Math.Round(Height * 0.42f));
            int iconX = padX + Math.Max(12, Width / 14);
            float iconY = (Height - iconSize) / 2f;
            Color fg = _active ? TechTheme.AccentCyanBright : (_hover ? TechTheme.TextPrimary : TechTheme.TextSecondary);
            VectorIcons.DrawIcon(g, _icon, new RectangleF(iconX, iconY, iconSize, iconSize), fg, Math.Max(1.4f, iconSize / 10f));

            int textX = iconX + iconSize + Math.Max(8, Width / 16);
            Rectangle textRect = new Rectangle(textX, 0, Math.Max(10, Width - textX - padX - 4), Height);
            TextRenderer.DrawText(g, Text, Font, textRect, _active ? Color.White : fg, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    internal class HudCard : Panel
    {
        public Color AccentColor { get; set; }
        public TechIconKind IconKind { get; set; }
        public string HeadingText { get; set; }
        public string StateText { get; set; }
        public string DetailText { get; set; }
        public Font HeadingFont { get; set; }
        public Font StateFont { get; set; }
        public Font DetailFont { get; set; }
        public Color StateColor { get; set; }

        public HudCard()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            AccentColor = TechTheme.AccentCyan;
            StateColor = TechTheme.TextPrimary;
            HeadingText = "";
            StateText = "检测中...";
            DetailText = "";
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            g.Clear(TechTheme.BgObsidian);

            Rectangle rect = new Rectangle(1, 1, Math.Max(10, Width - 3), Math.Max(10, Height - 3));
            using (GraphicsPath path = TechTheme.CreateRoundedRectPath(rect, 8))
            {
                using (LinearGradientBrush bg = new LinearGradientBrush(rect, TechTheme.BgCard, Color.FromArgb(14, 21, 34), 90f))
                {
                    g.FillPath(bg, path);
                }
                using (Pen borderPen = new Pen(TechTheme.BorderSubtle, 1f))
                {
                    g.DrawPath(borderPen, path);
                }
            }

            // 顶部霓虹状态条
            int stripeH = Math.Max(3, Height / 36);
            Rectangle stripeRect = new Rectangle(rect.X + 10, rect.Y + 1, Math.Max(10, rect.Width - 20), stripeH);
            using (LinearGradientBrush stripeBrush = new LinearGradientBrush(stripeRect, AccentColor, Color.FromArgb(40, AccentColor), 0f))
            {
                g.FillRectangle(stripeBrush, stripeRect);
            }

            int pad = Math.Max(10, Width / 18);
            int iconSize = Math.Max(18, (int)Math.Round(Height * 0.24f));
            Rectangle iconBox = new Rectangle(rect.Right - pad - iconSize, rect.Y + pad, iconSize, iconSize);
            using (SolidBrush ib = new SolidBrush(Color.FromArgb(26, AccentColor)))
            using (Pen ip = new Pen(Color.FromArgb(90, AccentColor), 1f))
            {
                g.FillEllipse(ib, iconBox);
                g.DrawEllipse(ip, iconBox);
            }
            float inset = iconSize * 0.22f;
            VectorIcons.DrawIcon(g, IconKind, new RectangleF(iconBox.X + inset, iconBox.Y + inset, iconSize - inset * 2, iconSize - inset * 2), AccentColor, Math.Max(1.4f, iconSize / 13f));

            Font hFont = HeadingFont ?? Font;
            Font sFont = StateFont ?? Font;
            Font dFont = DetailFont ?? Font;

            int textW = Math.Max(20, rect.Width - pad * 2 - iconSize - 6);
            Rectangle hRect = new Rectangle(rect.X + pad, rect.Y + pad, textW, Math.Max(16, (int)(hFont.Height * 1.25f)));
            TextRenderer.DrawText(g, HeadingText, hFont, hRect, TechTheme.TextSecondary, TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.EndEllipsis);

            int sY = hRect.Bottom + Math.Max(3, Height / 28);
            Rectangle sRect = new Rectangle(rect.X + pad, sY, Math.Max(20, rect.Width - pad * 2), Math.Max(20, (int)(sFont.Height * 1.3f)));
            TextRenderer.DrawText(g, StateText, sFont, sRect, StateColor, TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.EndEllipsis);

            int dY = sRect.Bottom + Math.Max(3, Height / 28);
            Rectangle dRect = new Rectangle(rect.X + pad, dY, Math.Max(20, rect.Width - pad * 2), Math.Max(16, rect.Bottom - dY - pad / 2));
            TextRenderer.DrawText(g, DetailText, dFont, dRect, TechTheme.TextMuted, TextFormatFlags.Left | TextFormatFlags.Top | TextFormatFlags.WordBreak);
        }
    }

    internal class HudBannerPanel : Panel
    {
        public HudBannerPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            Rectangle rect = ClientRectangle;
            if (rect.Width <= 0 || rect.Height <= 0) return;

            using (LinearGradientBrush bg = new LinearGradientBrush(rect, Color.FromArgb(12, 18, 30), Color.FromArgb(17, 25, 40), 0f))
            {
                g.FillRectangle(bg, rect);
            }

            // 微弱科技斜线纹理
            using (Pen gridPen = new Pen(Color.FromArgb(14, 34, 211, 238), 1f))
            {
                int step = Math.Max(16, rect.Height / 3);
                for (int x = -rect.Height; x < rect.Width + rect.Height; x += step)
                {
                    g.DrawLine(gridPen, x, rect.Height, x + rect.Height, 0);
                }
            }

            // 底部发光渐变线
            Rectangle lineRect = new Rectangle(0, rect.Height - 2, rect.Width, 2);
            using (LinearGradientBrush lineBrush = new LinearGradientBrush(lineRect, TechTheme.AccentCrimson, TechTheme.AccentCyan, 0f))
            {
                g.FillRectangle(lineBrush, lineRect);
            }
        }
    }

    internal class TechSectionPanel : Panel
    {
        public Color BorderColor { get; set; }
        public int CornerRadius { get; set; }

        public TechSectionPanel()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BorderColor = TechTheme.BorderSubtle;
            CornerRadius = 8;
            BackColor = TechTheme.BgCard;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent != null ? Parent.BackColor : TechTheme.BgObsidian);
            Rectangle rect = new Rectangle(1, 1, Math.Max(6, Width - 3), Math.Max(6, Height - 3));
            using (GraphicsPath path = TechTheme.CreateRoundedRectPath(rect, CornerRadius))
            using (SolidBrush br = new SolidBrush(BackColor))
            using (Pen pen = new Pen(BorderColor, 1f))
            {
                g.FillPath(br, path);
                g.DrawPath(pen, path);
            }
        }
    }

    internal class TechInputBox : Panel
    {
        public TextBox InnerTextBox { get; private set; }
        private bool _focused = false;

        public TechInputBox()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            BackColor = TechTheme.BgInput;
            Padding = new Padding(8, 5, 8, 5);

            InnerTextBox = new TextBox
            {
                BorderStyle = BorderStyle.None,
                BackColor = TechTheme.BgInput,
                ForeColor = TechTheme.TextPrimary,
                Dock = DockStyle.Fill
            };
            InnerTextBox.GotFocus += delegate { _focused = true; Invalidate(); };
            InnerTextBox.LostFocus += delegate { _focused = false; Invalidate(); };
            Controls.Add(InnerTextBox);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent != null ? Parent.BackColor : TechTheme.BgCard);
            Rectangle rect = new Rectangle(1, 1, Math.Max(6, Width - 3), Math.Max(6, Height - 3));
            using (GraphicsPath path = TechTheme.CreateRoundedRectPath(rect, 5))
            using (SolidBrush br = new SolidBrush(TechTheme.BgInput))
            using (Pen pen = new Pen(_focused ? TechTheme.AccentCyan : TechTheme.BorderSubtle, 1f))
            {
                g.FillPath(br, path);
                g.DrawPath(pen, path);
            }
        }
    }

    internal class TechComboBox : ComboBox
    {
        public TechComboBox()
        {
            DrawMode = DrawMode.OwnerDrawFixed;
            DropDownStyle = ComboBoxStyle.DropDownList;
            FlatStyle = FlatStyle.Flat;
            BackColor = TechTheme.BgInput;
            ForeColor = TechTheme.TextPrimary;
        }

        protected override void OnDrawItem(DrawItemEventArgs e)
        {
            if (e.Index < 0) return;
            bool selected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;
            Color bg = selected ? Color.FromArgb(24, 48, 72) : TechTheme.BgInput;
            Color fg = selected ? TechTheme.AccentCyanBright : TechTheme.TextPrimary;

            using (SolidBrush br = new SolidBrush(bg))
            {
                e.Graphics.FillRectangle(br, e.Bounds);
            }

            string text = Items[e.Index].ToString();
            Rectangle textRect = new Rectangle(e.Bounds.X + 6, e.Bounds.Y, Math.Max(10, e.Bounds.Width - 10), e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, text, Font, textRect, fg, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }
    }

    internal class TechProgressBar : Control
    {
        private System.Windows.Forms.Timer _timer;
        private float _offset = 0f;
        private bool _active = false;

        public bool IsActive
        {
            get { return _active; }
            set
            {
                _active = value;
                if (_active)
                {
                    if (_timer == null)
                    {
                        _timer = new System.Windows.Forms.Timer { Interval = 30 };
                        _timer.Tick += delegate
                        {
                            _offset += 0.035f;
                            if (_offset > 1.3f) _offset = -0.3f;
                            Invalidate();
                        };
                    }
                    _timer.Start();
                }
                else
                {
                    if (_timer != null) _timer.Stop();
                }
                Invalidate();
            }
        }

        public TechProgressBar()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _timer != null)
            {
                _timer.Stop();
                _timer.Dispose();
                _timer = null;
            }
            base.Dispose(disposing);
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Parent != null ? Parent.BackColor : TechTheme.BgObsidian);

            Rectangle rect = new Rectangle(1, 1, Math.Max(8, Width - 3), Math.Max(4, Height - 3));
            using (GraphicsPath path = TechTheme.CreateRoundedRectPath(rect, rect.Height / 2))
            {
                using (SolidBrush bg = new SolidBrush(TechTheme.BgInput))
                {
                    g.FillPath(bg, path);
                }

                if (_active)
                {
                    g.SetClip(path);
                    int segW = Math.Max(28, (int)(rect.Width * 0.34f));
                    int segX = rect.X + (int)(_offset * rect.Width) - segW / 2;
                    Rectangle seg = new Rectangle(segX, rect.Y, segW, rect.Height);
                    using (LinearGradientBrush lgb = new LinearGradientBrush(seg, Color.FromArgb(0, TechTheme.AccentCyan), TechTheme.AccentCyanBright, 0f))
                    {
                        ColorBlend cb = new ColorBlend(3);
                        cb.Positions = new[] { 0f, 0.5f, 1f };
                        cb.Colors = new[]
                        {
                            Color.FromArgb(0, TechTheme.AccentCyan),
                            TechTheme.AccentCyanBright,
                            Color.FromArgb(0, TechTheme.AccentCrimsonHover)
                        };
                        lgb.InterpolationColors = cb;
                        g.FillRectangle(lgb, seg);
                    }
                    g.ResetClip();
                }

                using (Pen borderPen = new Pen(_active ? TechTheme.AccentCyan : TechTheme.BorderSubtle, 1f))
                {
                    g.DrawPath(borderPen, path);
                }
            }
        }
    }

    internal class TechListView : ListView
    {
        public TechListView()
        {
            DoubleBuffered = true;
            OwnerDraw = true;
            View = View.Details;
            FullRowSelect = true;
            HideSelection = false;
            BorderStyle = BorderStyle.None;
            BackColor = TechTheme.BgInput;
            ForeColor = TechTheme.TextPrimary;
        }

        public void AutoFillLastColumn()
        {
            if (Columns.Count < 2 || ClientSize.Width <= 40) return;
            int prevSum = 0;
            for (int i = 0; i < Columns.Count - 1; i++)
            {
                prevSum += Columns[i].Width;
            }
            int remaining = ClientSize.Width - prevSum - 2;
            if (remaining >= 60)
            {
                Columns[Columns.Count - 1].Width = remaining;
            }
        }

        protected override void OnResize(EventArgs e)
        {
            base.OnResize(e);
            AutoFillLastColumn();
        }

        protected override void OnDrawColumnHeader(DrawListViewColumnHeaderEventArgs e)
        {
            using (SolidBrush bg = new SolidBrush(Color.FromArgb(18, 27, 42)))
            {
                e.Graphics.FillRectangle(bg, e.Bounds);
            }
            using (Pen border = new Pen(TechTheme.BorderSubtle, 1f))
            {
                e.Graphics.DrawLine(border, e.Bounds.Left, e.Bounds.Bottom - 1, e.Bounds.Right, e.Bounds.Bottom - 1);
                e.Graphics.DrawLine(border, e.Bounds.Right - 1, e.Bounds.Top + 4, e.Bounds.Right - 1, e.Bounds.Bottom - 4);
            }
            Rectangle tr = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(4, e.Bounds.Width - 12), e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, e.Header.Text, Font, tr, TechTheme.AccentCyanBright, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }

        protected override void OnDrawItem(DrawListViewItemEventArgs e)
        {
            // 子项在 OnDrawSubItem 绘制
        }

        protected override void OnDrawSubItem(DrawListViewSubItemEventArgs e)
        {
            bool selected = e.Item.Selected;
            Color bg = selected
                ? Color.FromArgb(26, 48, 76)
                : (e.ItemIndex % 2 == 0 ? TechTheme.BgInput : Color.FromArgb(16, 23, 36));

            using (SolidBrush br = new SolidBrush(bg))
            {
                e.Graphics.FillRectangle(br, e.Bounds);
            }

            Color fg = TechTheme.TextPrimary;
            if (e.SubItem.ForeColor != Color.Empty && e.SubItem.ForeColor != ForeColor)
            {
                fg = e.SubItem.ForeColor;
            }
            else if (e.Item.ForeColor != Color.Empty && e.Item.ForeColor != ForeColor && e.ColumnIndex == 0)
            {
                fg = e.Item.ForeColor;
            }

            Rectangle tr = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(4, e.Bounds.Width - 12), e.Bounds.Height);
            TextRenderer.DrawText(e.Graphics, e.SubItem.Text, Font, tr, fg, TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.EndEllipsis);
        }
    }

    // ==================== GUI 主窗体 ====================
    internal class MainForm : Form
    {
        private AppSettings _settings;
        private UiScaler _scaler;
        private bool _isBusy = false;
        private bool _isRescaling = false;
        private int _activePageIndex = 0;
        private int _activeRuleSubTab = 0;

        // 顶部 HUD
        private HudBannerPanel _headerPanel;
        private Panel _headerLogoBox;
        private Label _lblTitle;
        private Label _lblSubtitle;
        private Label _lblAuthor;
        private Label _lblZoomLabel;
        private TechComboBox _cmbZoom;
        private Label _lblAdminBadge;
        private TechButton _btnElevate;
        private TechButton _btnRefresh;

        // 左侧导航栏
        private Panel _sidebarPanel;
        private NavRailButton[] _navButtons;
        private Label _lblShieldFooter;

        // 内容区容器
        private Panel _contentHost;
        private Panel[] _pages;

        // Page 0: 总览控制台
        private TableLayoutPanel _cardsGrid;
        private HudCard _cardHosts;
        private HudCard _cardFirewall;
        private HudCard _cardServices;
        private HudCard _cardProxy;
        private TechButton _btnApply;
        private TechButton _btnCheckUpdate;
        private TechButton _btnRemove;
        private TechButton _btnRestore;
        private TechProgressBar _progressBar;
        private TechSectionPanel _logSection;
        private Label _lblLogTitle;
        private TechButton _btnOpenHosts;
        private TechButton _btnOpenAppData;
        private TechButton _btnCopyLog;
        private TechButton _btnClearLog;
        private RichTextBox _rtbLog;

        // Page 1: 策略、代理与自动更新
        private TechSectionPanel _strategyCard;
        private Label _lblStrategyHeader;
        private Label _lblFwMode;
        private TechComboBox _cmbFirewallMode;
        private Label _lblProxyMode;
        private TechComboBox _cmbProxyMode;
        private Label _lblHttpProxy;
        private TechInputBox _txtHttpProxy;
        private TechButton _btnReadSysProxy;
        private Label _lblV2RayCfg;
        private TechInputBox _txtV2RayConfig;
        private TechButton _btnBrowseV2Ray;
        private TechToggle _togOfflineOnly;
        private TechToggle _togAutoDisableAgs;
        private TechSectionPanel _sourcesCard;
        private Label _lblSourcesHeader;
        private Label _lblSourcesHint;
        private TextBox _txtCustomSources;
        private TechButton _btnResetSources;
        private TechButton _btnSaveSettings;
        private TechSectionPanel _taskCard;
        private Label _lblTaskHeader;
        private Label _lblTaskStatus;
        private Label _lblTaskFreq;
        private TechComboBox _cmbTaskFreq;
        private Label _lblTaskTime;
        private TechInputBox _txtTaskTime;
        private TechButton _btnCreateTask;
        private TechButton _btnDeleteTask;

        // Page 2: 服务与进程管控
        private TechSectionPanel _servicesCard;
        private Label _lblSvcHeader;
        private TechButton _btnDisableAgs;
        private TechButton _btnRestoreAgs;
        private TechListView _lvServices;
        private TechSectionPanel _procsCard;
        private Label _lblProcHeader;
        private TechButton _btnKillPopupProcs;
        private TechButton _btnKillSelectedProc;
        private TechButton _btnAddProcFirewall;
        private TechListView _lvProcesses;

        // Page 3: 规则与白名单
        private TechButton[] _ruleSubButtons;
        private Panel[] _ruleSubPanels;
        private Label _lblExtraHostsHint;
        private TextBox _txtExtraHosts;
        private Label _lblWhitelistHint;
        private TextBox _txtWhitelist;
        private Label _lblExtraFwHint;
        private TechButton _btnBrowseExtraExe;
        private TextBox _txtExtraFw;
        private TechButton _btnSaveRules;
        private TechButton _btnExportBundles;
        private TechInputBox _txtRuleSearch;
        private Label _lblRuleCountInfo;
        private TechListView _lvRulesBrowser;
        private List<string> _allCachedDomains = new List<string>();
        private List<string> _filteredDomains = new List<string>();

        // Page 4: 系统诊断与自检
        private TechButton _btnRunDnsCheck;
        private TechButton _btnProbeMirrors;
        private TechButton _btnFlushDns;
        private TechListView _lvDnsResults;
        private TechListView _lvMirrorResults;
        private Label _lblHealthSummary;

        private SystemStatusSnapshot _lastSnapshot;

        public MainForm(AppSettings settings)
        {
            _settings = settings ?? new AppSettings();
            int initDpi = NativeMethods.GetWindowDpiSafe(IntPtr.Zero);
            _scaler = new UiScaler(initDpi, _settings.UiZoomPercent);

            AutoScaleMode = AutoScaleMode.None;
            Text = "AdobeHostsManager";
            FormBorderStyle = FormBorderStyle.Sizable;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = TechTheme.BgObsidian;
            ForeColor = TechTheme.TextPrimary;
            KeyPreview = true;

            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }

            BuildAllUi();
            ApplyScalingAndLayout(false);
            LoadSettingsToUi();
            LoadRuleFilesToEditor();
            WindowState = FormWindowState.Maximized;

            Load += OnFormLoad;
            Resize += OnFormResize;
            FormClosing += OnFormClosing;
            KeyDown += OnFormKeyDown;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeMethods.EnableDarkTitleBar(Handle);
            int realDpi = NativeMethods.GetWindowDpiSafe(Handle);
            if (realDpi != _scaler.SystemDpi)
            {
                _scaler.Update(realDpi, _settings.UiZoomPercent);
                ApplyScalingAndLayout(false);
            }
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == NativeMethods.WM_DPICHANGED && IsHandleCreated)
            {
                int newDpi = (int)(m.WParam.ToInt64() & 0xFFFF);
                if (newDpi >= 72 && newDpi <= 480 && newDpi != _scaler.SystemDpi)
                {
                    _scaler.Update(newDpi, _settings.UiZoomPercent);
                    try
                    {
                        NativeMethods.RECT suggested = (NativeMethods.RECT)Marshal.PtrToStructure(m.LParam, typeof(NativeMethods.RECT));
                        _isRescaling = true;
                        SetBounds(suggested.Left, suggested.Top,
                            suggested.Right - suggested.Left,
                            suggested.Bottom - suggested.Top);
                    }
                    catch { }
                    finally { _isRescaling = false; }

                    ApplyScalingAndLayout(false);
                }
            }
            base.WndProc(ref m);
        }

        // ==================== UI 构建 ====================
        private void BuildAllUi()
        {
            BuildHeaderHud();
            BuildSidebar();
            BuildContentPages();
            SwitchPage(0);
        }

        private void BuildHeaderHud()
        {
            _headerPanel = new HudBannerPanel { Dock = DockStyle.Top };

            _headerLogoBox = new Panel { BackColor = Color.Transparent };
            _headerLogoBox.Paint += delegate(object s, PaintEventArgs pe)
            {
                VectorIcons.DrawIcon(pe.Graphics, TechIconKind.Shield,
                    new RectangleF(2, 2, _headerLogoBox.Width - 4, _headerLogoBox.Height - 4),
                    TechTheme.AccentCyanBright, Math.Max(1.8f, _headerLogoBox.Width / 14f));
            };

            _lblTitle = new Label
            {
                Text = "ADOBE HOSTS MANAGER",
                ForeColor = Color.White,
                BackColor = Color.Transparent,
                AutoSize = true
            };

            _lblSubtitle = new Label
            {
                Text = "// SYSTEM SHIELD & TELEMETRY INTERCEPTOR",
                ForeColor = TechTheme.AccentCyan,
                BackColor = Color.Transparent,
                UseMnemonic = false,
                AutoSize = true
            };

            _lblAuthor = new Label
            {
                Text = "@空影メイオウ SORAKAGEMEIOU  [GitHub]",
                ForeColor = TechTheme.TextSecondary,
                BackColor = Color.Transparent,
                AutoSize = true,
                Cursor = Cursors.Hand
            };
            _lblAuthor.MouseEnter += delegate { _lblAuthor.ForeColor = TechTheme.AccentCyanBright; };
            _lblAuthor.MouseLeave += delegate { _lblAuthor.ForeColor = TechTheme.TextSecondary; };
            _lblAuthor.Click += delegate { OpenUrl("https://github.com/SorakageMeiou/AdobeHostsManager"); };

            _lblZoomLabel = new Label
            {
                Text = "缩放:",
                ForeColor = TechTheme.TextSecondary,
                BackColor = Color.Transparent,
                TextAlign = ContentAlignment.MiddleRight
            };

            _cmbZoom = new TechComboBox();
            _cmbZoom.Items.AddRange(new object[] { "自动", "90%", "100%", "115%", "125%", "150%", "175%" });
            _cmbZoom.SelectedIndexChanged += OnZoomChanged;

            _lblAdminBadge = new Label
            {
                Text = "检测中...",
                TextAlign = ContentAlignment.MiddleCenter,
                ForeColor = Color.White,
                BackColor = TechTheme.AccentEmerald
            };

            _btnElevate = new TechButton
            {
                Text = "管理员重启",
                ButtonStyle = TechButtonStyle.WarningAmber,
                Visible = false
            };
            _btnElevate.Click += OnElevateClick;

            _btnRefresh = new TechButton
            {
                Text = "刷新遥测",
                ButtonStyle = TechButtonStyle.Secondary,
                IconKind = TechIconKind.Refresh
            };
            _btnRefresh.Click += delegate { RefreshStatusAsync(); };

            _headerPanel.Controls.Add(_headerLogoBox);
            _headerPanel.Controls.Add(_lblTitle);
            _headerPanel.Controls.Add(_lblSubtitle);
            _headerPanel.Controls.Add(_lblAuthor);
            _headerPanel.Controls.Add(_lblZoomLabel);
            _headerPanel.Controls.Add(_cmbZoom);
            _headerPanel.Controls.Add(_lblAdminBadge);
            _headerPanel.Controls.Add(_btnElevate);
            _headerPanel.Controls.Add(_btnRefresh);
            Controls.Add(_headerPanel);
        }

        private void BuildSidebar()
        {
            _sidebarPanel = new Panel
            {
                Dock = DockStyle.Left,
                BackColor = TechTheme.BgSidebar
            };
            _sidebarPanel.Paint += delegate(object s, PaintEventArgs pe)
            {
                using (Pen p = new Pen(TechTheme.BorderSubtle, 1f))
                {
                    pe.Graphics.DrawLine(p, _sidebarPanel.Width - 1, 0, _sidebarPanel.Width - 1, _sidebarPanel.Height);
                }
            };

            _navButtons = new NavRailButton[5];
            string[] titles = { "总览控制台", "策略与联动", "服务与进程", "规则与白名单", "诊断与自检" };
            TechIconKind[] icons = { TechIconKind.Dashboard, TechIconKind.Sliders, TechIconKind.Cpu, TechIconKind.List, TechIconKind.Radar };

            for (int i = 0; i < 5; i++)
            {
                int idx = i;
                NavRailButton btn = new NavRailButton
                {
                    Text = titles[i],
                    IconKind = icons[i]
                };
                btn.Click += delegate { SwitchPage(idx); };
                _navButtons[i] = btn;
                _sidebarPanel.Controls.Add(btn);
            }

            _lblShieldFooter = new Label
            {
                Text = "● 防护引擎待命\r\nCtrl + (+/-) 缩放",
                ForeColor = TechTheme.TextMuted,
                BackColor = Color.Transparent
            };
            _sidebarPanel.Controls.Add(_lblShieldFooter);
            Controls.Add(_sidebarPanel);
        }

        private void BuildContentPages()
        {
            _contentHost = new Panel
            {
                Dock = DockStyle.Fill,
                BackColor = TechTheme.BgObsidian
            };
            Controls.Add(_contentHost);
            // 确保 Dock 顺序：Header(Top) -> Sidebar(Left) -> ContentHost(Fill)
            _contentHost.BringToFront();

            _pages = new Panel[5];
            for (int i = 0; i < 5; i++)
            {
                _pages[i] = new Panel
                {
                    Dock = DockStyle.Fill,
                    BackColor = TechTheme.BgObsidian,
                    AutoScroll = true,
                    Visible = false
                };
                _contentHost.Controls.Add(_pages[i]);
            }

            BuildPageDashboard(_pages[0]);
            BuildPageStrategy(_pages[1]);
            BuildPageServices(_pages[2]);
            BuildPageRules(_pages[3]);
            BuildPageDiagnostics(_pages[4]);
        }

        private void BuildPageDashboard(Panel page)
        {
            _cardsGrid = new TableLayoutPanel
            {
                ColumnCount = 4,
                RowCount = 1,
                BackColor = Color.Transparent
            };
            for (int c = 0; c < 4; c++)
            {
                _cardsGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 25f));
            }
            _cardsGrid.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            _cardHosts = new HudCard { Dock = DockStyle.Fill, HeadingText = "系统 HOSTS 拦截", IconKind = TechIconKind.Shield, AccentColor = TechTheme.AccentCyan };
            _cardFirewall = new HudCard { Dock = DockStyle.Fill, HeadingText = "WINDOWS 防火墙", IconKind = TechIconKind.Firewall, AccentColor = TechTheme.AccentEmerald };
            _cardServices = new HudCard { Dock = DockStyle.Fill, HeadingText = "ADOBE 验证服务", IconKind = TechIconKind.Service, AccentColor = TechTheme.AccentAmber };
            _cardProxy = new HudCard { Dock = DockStyle.Fill, HeadingText = "本机代理联动", IconKind = TechIconKind.Proxy, AccentColor = TechTheme.AccentViolet };

            _cardsGrid.Controls.Add(_cardHosts, 0, 0);
            _cardsGrid.Controls.Add(_cardFirewall, 1, 0);
            _cardsGrid.Controls.Add(_cardServices, 2, 0);
            _cardsGrid.Controls.Add(_cardProxy, 3, 0);

            _btnApply = new TechButton { Text = "一键更新 / 启用防护", ButtonStyle = TechButtonStyle.PrimaryCrimson, IconKind = TechIconKind.Zap };
            _btnApply.Click += OnApplyClick;

            _btnCheckUpdate = new TechButton { Text = "检查规则更新", ButtonStyle = TechButtonStyle.AccentCyan, IconKind = TechIconKind.Refresh };
            _btnCheckUpdate.Click += OnCheckUpdateClick;

            _btnRemove = new TechButton { Text = "移除受管规则", ButtonStyle = TechButtonStyle.Secondary };
            _btnRemove.Click += OnRemoveClick;

            _btnRestore = new TechButton { Text = "还原 hosts 备份", ButtonStyle = TechButtonStyle.Secondary };
            _btnRestore.Click += OnRestoreClick;

            _progressBar = new TechProgressBar { Visible = false };

            _logSection = new TechSectionPanel { BackColor = TechTheme.BgCard };
            _lblLogTitle = new Label
            {
                Text = "TELEMETRY STREAM // 实时执行日志",
                ForeColor = TechTheme.AccentCyanBright,
                BackColor = Color.Transparent
            };

            _btnOpenHosts = new TechButton { Text = "hosts 目录", ButtonStyle = TechButtonStyle.Secondary };
            _btnOpenHosts.Click += delegate { OpenExplorerFolder(CoreEngine.HostsDir); };

            _btnOpenAppData = new TechButton { Text = "数据目录", ButtonStyle = TechButtonStyle.Secondary };
            _btnOpenAppData.Click += delegate
            {
                try { Directory.CreateDirectory(CoreEngine.AppDataFolder); } catch { }
                OpenExplorerFolder(CoreEngine.AppDataFolder);
            };

            _btnCopyLog = new TechButton { Text = "复制日志", ButtonStyle = TechButtonStyle.Secondary };
            _btnCopyLog.Click += delegate
            {
                try
                {
                    if (!string.IsNullOrEmpty(_rtbLog.Text))
                    {
                        Clipboard.SetText(_rtbLog.Text);
                        AppendLog("已将当前遥测日志复制到剪贴板。", LogLevel.Detail);
                    }
                }
                catch { }
            };

            _btnClearLog = new TechButton { Text = "清空", ButtonStyle = TechButtonStyle.Secondary };
            _btnClearLog.Click += delegate { _rtbLog.Clear(); };

            _rtbLog = new RichTextBox
            {
                ReadOnly = true,
                BorderStyle = BorderStyle.None,
                BackColor = TechTheme.BgTerminal,
                ForeColor = TechTheme.TextPrimary,
                DetectUrls = false
            };

            _logSection.Controls.Add(_lblLogTitle);
            _logSection.Controls.Add(_btnOpenHosts);
            _logSection.Controls.Add(_btnOpenAppData);
            _logSection.Controls.Add(_btnCopyLog);
            _logSection.Controls.Add(_btnClearLog);
            _logSection.Controls.Add(_rtbLog);

            page.Controls.Add(_cardsGrid);
            page.Controls.Add(_btnApply);
            page.Controls.Add(_btnCheckUpdate);
            page.Controls.Add(_btnRemove);
            page.Controls.Add(_btnRestore);
            page.Controls.Add(_progressBar);
            page.Controls.Add(_logSection);
            page.Resize += delegate { LayoutDashboardPage(); };
        }

        private void BuildPageStrategy(Panel page)
        {
            _strategyCard = new TechSectionPanel();
            _lblStrategyHeader = new Label { Text = "核心拦截与代理联动策略", ForeColor = TechTheme.AccentCyanBright, BackColor = Color.Transparent };

            _lblFwMode = new Label { Text = "防火墙策略：", ForeColor = TechTheme.TextSecondary, BackColor = Color.Transparent };
            _cmbFirewallMode = new TechComboBox();
            _cmbFirewallMode.Items.AddRange(new object[]
            {
                "智能扫描（已有类似规则时自动更新）",
                "强制开启并写入全套拦截规则",
                "跳过防火墙配置"
            });

            _lblProxyMode = new Label { Text = "代理联动模式：", ForeColor = TechTheme.TextSecondary, BackColor = Color.Transparent };
            _cmbProxyMode = new TechComboBox();
            _cmbProxyMode.Items.AddRange(new object[]
            {
                "自动检测本机代理（推荐）",
                "仅 Clash / Mihomo Party",
                "仅 V2Ray / v2rayN",
                "全部生成并注入（含 Sing-box）",
                "不联动（仅修改 hosts 与防火墙）"
            });

            _lblHttpProxy = new Label { Text = "拉取 HTTP 代理：", ForeColor = TechTheme.TextSecondary, BackColor = Color.Transparent };
            _txtHttpProxy = new TechInputBox();
            _btnReadSysProxy = new TechButton { Text = "读取系统代理", ButtonStyle = TechButtonStyle.Secondary };
            _btnReadSysProxy.Click += delegate
            {
                string detected = CoreEngine.DetectSystemHttpProxy();
                if (!string.IsNullOrEmpty(detected))
                {
                    _txtHttpProxy.InnerTextBox.Text = detected;
                    AppendLog("已读取系统当前 HTTP 代理：" + detected, LogLevel.Success);
                }
                else
                {
                    AppendLog("当前系统未开启全局 HTTP 代理。", LogLevel.Warning);
                }
            };

            _lblV2RayCfg = new Label { Text = "V2Ray 配置文件：", ForeColor = TechTheme.TextSecondary, BackColor = Color.Transparent };
            _txtV2RayConfig = new TechInputBox();
            _btnBrowseV2Ray = new TechButton { Text = "浏览...", ButtonStyle = TechButtonStyle.Secondary };
            _btnBrowseV2Ray.Click += OnBrowseV2RayClick;

            _togOfflineOnly = new TechToggle { Text = "仅使用本地离线缓存列表（断网/内网环境）" };
            _togAutoDisableAgs = new TechToggle { Text = "启用防护时同时停止并禁用 AGSService / AGMService 验证服务" };

            _strategyCard.Controls.AddRange(new Control[]
            {
                _lblStrategyHeader, _lblFwMode, _cmbFirewallMode, _lblProxyMode, _cmbProxyMode,
                _lblHttpProxy, _txtHttpProxy, _btnReadSysProxy, _lblV2RayCfg, _txtV2RayConfig, _btnBrowseV2Ray,
                _togOfflineOnly, _togAutoDisableAgs
            });

            _sourcesCard = new TechSectionPanel();
            _lblSourcesHeader = new Label { Text = "在线规则源与镜像列表", ForeColor = TechTheme.AccentCyanBright, BackColor = Color.Transparent };
            _lblSourcesHint = new Label { Text = "每行一个 URL，按从上到下顺序自动故障转移。留空则恢复使用内置官方源与 CDN 镜像：", ForeColor = TechTheme.TextMuted, BackColor = Color.Transparent };
            _txtCustomSources = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Both,
                WordWrap = false,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = TechTheme.BgInput,
                ForeColor = TechTheme.TextPrimary
            };
            _btnResetSources = new TechButton { Text = "恢复默认镜像", ButtonStyle = TechButtonStyle.Secondary };
            _btnResetSources.Click += delegate
            {
                _txtCustomSources.Text = string.Join("\r\n", CoreEngine.DefaultSourceUrls);
            };
            _btnSaveSettings = new TechButton { Text = "保存当前策略配置", ButtonStyle = TechButtonStyle.AccentCyan };
            _btnSaveSettings.Click += delegate
            {
                SaveSettingsFromUi();
                AppendLog("策略与镜像配置已保存至 settings.json。", LogLevel.Success);
            };

            _sourcesCard.Controls.AddRange(new Control[]
            {
                _lblSourcesHeader, _lblSourcesHint, _txtCustomSources, _btnResetSources, _btnSaveSettings
            });

            _taskCard = new TechSectionPanel();
            _lblTaskHeader = new Label { Text = "Windows 计划任务自动更新", ForeColor = TechTheme.AccentCyanBright, BackColor = Color.Transparent };
            _lblTaskStatus = new Label { Text = "任务状态：检测中...", ForeColor = TechTheme.TextSecondary, BackColor = Color.Transparent };
            _lblTaskFreq = new Label { Text = "更新频率：", ForeColor = TechTheme.TextSecondary, BackColor = Color.Transparent };
            _cmbTaskFreq = new TechComboBox();
            _cmbTaskFreq.Items.AddRange(new object[] { "每天定时 (DAILY)", "每周日定时 (WEEKLY)", "用户登录时 (ONLOGON)" });
            _cmbTaskFreq.SelectedIndex = 0;

            _lblTaskTime = new Label { Text = "触发时间：", ForeColor = TechTheme.TextSecondary, BackColor = Color.Transparent };
            _txtTaskTime = new TechInputBox();
            _txtTaskTime.InnerTextBox.Text = "03:00";

            _btnCreateTask = new TechButton { Text = "创建 / 更新自动任务", ButtonStyle = TechButtonStyle.AccentCyan };
            _btnCreateTask.Click += OnCreateTaskClick;
            _btnDeleteTask = new TechButton { Text = "删除自动任务", ButtonStyle = TechButtonStyle.Secondary };
            _btnDeleteTask.Click += OnDeleteTaskClick;

            _taskCard.Controls.AddRange(new Control[]
            {
                _lblTaskHeader, _lblTaskStatus, _lblTaskFreq, _cmbTaskFreq, _lblTaskTime, _txtTaskTime,
                _btnCreateTask, _btnDeleteTask
            });

            page.Controls.Add(_strategyCard);
            page.Controls.Add(_sourcesCard);
            page.Controls.Add(_taskCard);
            page.Resize += delegate { LayoutStrategyPage(); };
        }

        private void BuildPageServices(Panel page)
        {
            _servicesCard = new TechSectionPanel();
            _lblSvcHeader = new Label { Text = "Adobe 正版验证与后台系统服务 (Windows Services)", ForeColor = TechTheme.AccentCyanBright, BackColor = Color.Transparent };
            _btnDisableAgs = new TechButton { Text = "停止并禁用正版验证服务 (AGS/AGM)", ButtonStyle = TechButtonStyle.PrimaryCrimson };
            _btnDisableAgs.Click += OnDisableAgsClick;
            _btnRestoreAgs = new TechButton { Text = "恢复服务默认状态", ButtonStyle = TechButtonStyle.Secondary };
            _btnRestoreAgs.Click += OnRestoreAgsClick;

            _lvServices = new TechListView();
            _lvServices.Columns.Add("服务名", 140);
            _lvServices.Columns.Add("显示名称", 220);
            _lvServices.Columns.Add("运行状态", 100);
            _lvServices.Columns.Add("启动方式", 100);
            _lvServices.Columns.Add("程序路径", 300);

            _servicesCard.Controls.AddRange(new Control[] { _lblSvcHeader, _btnDisableAgs, _btnRestoreAgs, _lvServices });

            _procsCard = new TechSectionPanel();
            _lblProcHeader = new Label { Text = "正在运行的 Adobe 后台与弹窗相关进程", ForeColor = TechTheme.AccentCyanBright, BackColor = Color.Transparent };
            _btnKillPopupProcs = new TechButton { Text = "一键清理验证弹窗进程", ButtonStyle = TechButtonStyle.WarningAmber };
            _btnKillPopupProcs.Click += OnKillPopupProcsClick;
            _btnKillSelectedProc = new TechButton { Text = "结束选中进程", ButtonStyle = TechButtonStyle.Secondary };
            _btnKillSelectedProc.Click += OnKillSelectedProcClick;
            _btnAddProcFirewall = new TechButton { Text = "将选中进程加入防火墙规则", ButtonStyle = TechButtonStyle.AccentCyan };
            _btnAddProcFirewall.Click += OnAddSelectedProcToFirewallClick;

            _lvProcesses = new TechListView();
            _lvProcesses.Columns.Add("PID", 75);
            _lvProcesses.Columns.Add("进程名", 180);
            _lvProcesses.Columns.Add("类型标记", 120);
            _lvProcesses.Columns.Add("内存", 80);
            _lvProcesses.Columns.Add("可执行文件路径", 360);

            _procsCard.Controls.AddRange(new Control[] { _lblProcHeader, _btnKillPopupProcs, _btnKillSelectedProc, _btnAddProcFirewall, _lvProcesses });

            page.Controls.Add(_servicesCard);
            page.Controls.Add(_procsCard);
            page.Resize += delegate { LayoutServicesPage(); };
        }

        private void BuildPageRules(Panel page)
        {
            string[] subTitles = { "额外屏蔽域名", "白名单放行", "额外防火墙目标", "规则浏览器 & 导出" };
            _ruleSubButtons = new TechButton[4];
            _ruleSubPanels = new Panel[4];

            for (int i = 0; i < 4; i++)
            {
                int idx = i;
                _ruleSubButtons[i] = new TechButton { Text = subTitles[i], ButtonStyle = TechButtonStyle.Secondary };
                _ruleSubButtons[i].Click += delegate { SwitchRuleSubTab(idx); };
                page.Controls.Add(_ruleSubButtons[i]);

                _ruleSubPanels[i] = new Panel { BackColor = TechTheme.BgCard, Visible = false };
                page.Controls.Add(_ruleSubPanels[i]);
            }

            _btnSaveRules = new TechButton { Text = "保存规则配置", ButtonStyle = TechButtonStyle.PrimaryCrimson };
            _btnSaveRules.Click += OnSaveRuleFilesClick;
            _btnExportBundles = new TechButton { Text = "导出全套规则包", ButtonStyle = TechButtonStyle.AccentCyan };
            _btnExportBundles.Click += OnExportBundlesClick;
            page.Controls.Add(_btnSaveRules);
            page.Controls.Add(_btnExportBundles);

            // SubTab 0: Extra Hosts
            _lblExtraHostsHint = new Label
            {
                Text = "每行填写一个需要额外屏蔽的域名（支持 example.com 或 0.0.0.0 example.com，# 为注释）。保存至 AppData。",
                ForeColor = TechTheme.TextSecondary,
                BackColor = Color.Transparent
            };
            _txtExtraHosts = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Both,
                WordWrap = false,
                AcceptsReturn = true,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = TechTheme.BgInput,
                ForeColor = TechTheme.TextPrimary
            };
            _ruleSubPanels[0].Controls.Add(_lblExtraHostsHint);
            _ruleSubPanels[0].Controls.Add(_txtExtraHosts);

            // SubTab 1: Whitelist
            _lblWhitelistHint = new Label
            {
                Text = "白名单域名将被自动放行（例如需要恢复 Adobe Fonts、Behance 或特定云服务时在此逐行添加域名）。",
                ForeColor = TechTheme.TextSecondary,
                BackColor = Color.Transparent
            };
            _txtWhitelist = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Both,
                WordWrap = false,
                AcceptsReturn = true,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = TechTheme.BgInput,
                ForeColor = TechTheme.TextPrimary
            };
            _ruleSubPanels[1].Controls.Add(_lblWhitelistHint);
            _ruleSubPanels[1].Controls.Add(_txtWhitelist);

            // SubTab 2: Extra Firewall
            _lblExtraFwHint = new Label
            {
                Text = "每行填写一个 .exe 程序完整路径或 IP/CIDR 段（例如 192.150.14.0/24）。",
                ForeColor = TechTheme.TextSecondary,
                BackColor = Color.Transparent
            };
            _btnBrowseExtraExe = new TechButton { Text = "浏览添加 .exe...", ButtonStyle = TechButtonStyle.Secondary };
            _btnBrowseExtraExe.Click += OnBrowseExtraExeClick;
            _txtExtraFw = new TextBox
            {
                Multiline = true,
                ScrollBars = ScrollBars.Both,
                WordWrap = false,
                AcceptsReturn = true,
                BorderStyle = BorderStyle.FixedSingle,
                BackColor = TechTheme.BgInput,
                ForeColor = TechTheme.TextPrimary
            };
            _ruleSubPanels[2].Controls.Add(_lblExtraFwHint);
            _ruleSubPanels[2].Controls.Add(_btnBrowseExtraExe);
            _ruleSubPanels[2].Controls.Add(_txtExtraFw);

            // SubTab 3: Virtual Rule Browser
            _txtRuleSearch = new TechInputBox();
            _txtRuleSearch.InnerTextBox.TextChanged += delegate { FilterRuleBrowser(); };
            _lblRuleCountInfo = new Label
            {
                Text = "规则加载中...",
                ForeColor = TechTheme.TextSecondary,
                BackColor = Color.Transparent,
                TextAlign = ContentAlignment.MiddleRight
            };
            _lvRulesBrowser = new TechListView { VirtualMode = true };
            _lvRulesBrowser.Columns.Add("#", 70);
            _lvRulesBrowser.Columns.Add("拦截域名", 420);
            _lvRulesBrowser.Columns.Add("映射目标", 160);
            _lvRulesBrowser.RetrieveVirtualItem += delegate(object s, RetrieveVirtualItemEventArgs e)
            {
                if (e.ItemIndex >= 0 && e.ItemIndex < _filteredDomains.Count)
                {
                    string dom = _filteredDomains[e.ItemIndex];
                    ListViewItem lvi = new ListViewItem((e.ItemIndex + 1).ToString());
                    lvi.SubItems.Add(dom);
                    lvi.SubItems.Add("0.0.0.0 (已阻断)");
                    e.Item = lvi;
                }
            };
            _ruleSubPanels[3].Controls.Add(_txtRuleSearch);
            _ruleSubPanels[3].Controls.Add(_lblRuleCountInfo);
            _ruleSubPanels[3].Controls.Add(_lvRulesBrowser);

            SwitchRuleSubTab(0);
            page.Resize += delegate { LayoutRulesPage(); };
        }

        private void BuildPageDiagnostics(Panel page)
        {
            _btnRunDnsCheck = new TechButton { Text = "执行核心域名 DNS 拦截验证", ButtonStyle = TechButtonStyle.PrimaryCrimson, IconKind = TechIconKind.Radar };
            _btnRunDnsCheck.Click += OnRunDnsDiagnosticsClick;

            _btnProbeMirrors = new TechButton { Text = "测试全镜像源延迟与版本", ButtonStyle = TechButtonStyle.AccentCyan };
            _btnProbeMirrors.Click += OnProbeMirrorsClick;

            _btnFlushDns = new TechButton { Text = "刷新系统 DNS 缓存", ButtonStyle = TechButtonStyle.Secondary };
            _btnFlushDns.Click += delegate
            {
                CoreEngine.FlushDns();
                AppendLog("已执行 ipconfig /flushdns 刷新系统 DNS 缓存。", LogLevel.Success);
            };

            _lblHealthSummary = new Label
            {
                Text = "点击上方按钮可实时检测关键 Adobe 验证域名是否已成功解析为 0.0.0.0，以及各 CDN 镜像连通性。",
                ForeColor = TechTheme.TextSecondary,
                BackColor = Color.Transparent
            };

            _lvDnsResults = new TechListView();
            _lvDnsResults.Columns.Add("关键验证域名", 220);
            _lvDnsResults.Columns.Add("Hosts 状态", 110);
            _lvDnsResults.Columns.Add("当前实际 DNS 解析", 210);
            _lvDnsResults.Columns.Add("诊断结论", 280);

            _lvMirrorResults = new TechListView();
            _lvMirrorResults.Columns.Add("规则源 / CDN 镜像 URL", 380);
            _lvMirrorResults.Columns.Add("延迟", 80);
            _lvMirrorResults.Columns.Add("规则版本", 150);
            _lvMirrorResults.Columns.Add("状态", 200);

            page.Controls.AddRange(new Control[]
            {
                _btnRunDnsCheck, _btnProbeMirrors, _btnFlushDns, _lblHealthSummary, _lvDnsResults, _lvMirrorResults
            });
            page.Resize += delegate { LayoutDiagnosticsPage(); };
        }

        private int S(float px) { return _scaler.S(px); }

        // ==================== 动态 DPI / 用户缩放与响应式布局 ====================
        private void ApplyScalingAndLayout(bool resizeWindowFromZoom)
        {
            if (_isRescaling) return;
            _isRescaling = true;
            SuspendLayout();
            try
            {
                Font fTitle = _scaler.Font(13f, FontStyle.Bold, false);
                Font fSub = _scaler.Font(7.8f, FontStyle.Bold, true);
                Font fUi = _scaler.Font(9f, FontStyle.Regular, false);
                Font fUiBold = _scaler.Font(9f, FontStyle.Bold, false);
                Font fSmall = _scaler.Font(8.2f, FontStyle.Regular, false);
                Font fCardState = _scaler.Font(11f, FontStyle.Bold, false);
                Font fMono = _scaler.Font(9f, FontStyle.Regular, true);

                Font = fUi;

                Rectangle workArea = Screen.FromControl(this).WorkingArea;
                int minW = Math.Min(workArea.Width - 24, S(860));
                int minH = Math.Min(workArea.Height - 24, S(580));
                MinimumSize = new Size(minW, minH);

                if (WindowState != FormWindowState.Maximized)
                {
                    if (resizeWindowFromZoom)
                    {
                        int targetW = Math.Min(workArea.Width - 24, Math.Max(minW, S(1040)));
                        int targetH = Math.Min(workArea.Height - 24, Math.Max(minH, S(720)));
                        Size = new Size(targetW, targetH);
                    }
                    else if (Width < minW || Height < minH)
                    {
                        Size = new Size(Math.Max(Width, minW), Math.Max(Height, minH));
                    }
                }

                // Header
                _headerPanel.Height = S(68);
                _headerLogoBox.Bounds = new Rectangle(S(18), S(14), S(38), S(38));
                _lblTitle.Font = fTitle;
                _lblTitle.Location = new Point(S(64), S(10));
                _lblSubtitle.Font = fSub;
                _lblSubtitle.Location = new Point(S(65), S(36));
                _lblAuthor.Font = fSmall;
                _lblZoomLabel.Font = fSmall;
                _cmbZoom.Font = fSmall;
                _lblAdminBadge.Font = fSmall;
                _btnElevate.Font = fSmall;
                _btnRefresh.Font = fSmall;
                LayoutHeaderRightControls();

                // Sidebar
                _sidebarPanel.Width = S(186);
                int navY = S(16);
                int navH = S(42);
                int navGap = S(6);
                foreach (NavRailButton nav in _navButtons)
                {
                    nav.Font = fUiBold;
                    nav.Bounds = new Rectangle(0, navY, _sidebarPanel.Width - 1, navH);
                    navY += navH + navGap;
                }
                _lblShieldFooter.Font = fSmall;
                _lblShieldFooter.Bounds = new Rectangle(S(16), _sidebarPanel.Height - S(52), _sidebarPanel.Width - S(24), S(40));
                _lblShieldFooter.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;

                // Cards fonts
                HudCard[] cards = { _cardHosts, _cardFirewall, _cardServices, _cardProxy };
                foreach (HudCard c in cards)
                {
                    c.HeadingFont = fSmall;
                    c.StateFont = fCardState;
                    c.DetailFont = fSmall;
                    c.Margin = new Padding(S(5));
                }

                // Dashboard buttons & log
                _btnApply.Font = fUiBold;
                _btnCheckUpdate.Font = fUiBold;
                _btnRemove.Font = fUi;
                _btnRestore.Font = fUi;
                _lblLogTitle.Font = fSub;
                _btnOpenHosts.Font = fSmall;
                _btnOpenAppData.Font = fSmall;
                _btnCopyLog.Font = fSmall;
                _btnClearLog.Font = fSmall;
                _rtbLog.Font = fMono;

                // Strategy page fonts
                _lblStrategyHeader.Font = fUiBold;
                _lblFwMode.Font = fUi;
                _cmbFirewallMode.Font = fUi;
                _lblProxyMode.Font = fUi;
                _cmbProxyMode.Font = fUi;
                _lblHttpProxy.Font = fUi;
                _txtHttpProxy.InnerTextBox.Font = fMono;
                _btnReadSysProxy.Font = fSmall;
                _lblV2RayCfg.Font = fUi;
                _txtV2RayConfig.InnerTextBox.Font = fMono;
                _btnBrowseV2Ray.Font = fSmall;
                _togOfflineOnly.Font = fUi;
                _togAutoDisableAgs.Font = fUi;
                _lblSourcesHeader.Font = fUiBold;
                _lblSourcesHint.Font = fSmall;
                _txtCustomSources.Font = fMono;
                _btnResetSources.Font = fUi;
                _btnSaveSettings.Font = fUiBold;
                _lblTaskHeader.Font = fUiBold;
                _lblTaskStatus.Font = fSmall;
                _lblTaskFreq.Font = fUi;
                _cmbTaskFreq.Font = fUi;
                _lblTaskTime.Font = fUi;
                _txtTaskTime.InnerTextBox.Font = fMono;
                _btnCreateTask.Font = fUiBold;
                _btnDeleteTask.Font = fUi;

                // Services page fonts
                _lblSvcHeader.Font = fUiBold;
                _btnDisableAgs.Font = fUiBold;
                _btnRestoreAgs.Font = fUi;
                _lvServices.Font = fSmall;
                _lblProcHeader.Font = fUiBold;
                _btnKillPopupProcs.Font = fUiBold;
                _btnKillSelectedProc.Font = fUi;
                _btnAddProcFirewall.Font = fUi;
                _lvProcesses.Font = fSmall;

                // Rules page fonts
                foreach (TechButton b in _ruleSubButtons) b.Font = fUiBold;
                _btnSaveRules.Font = fUiBold;
                _btnExportBundles.Font = fUiBold;
                _lblExtraHostsHint.Font = fSmall;
                _txtExtraHosts.Font = fMono;
                _lblWhitelistHint.Font = fSmall;
                _txtWhitelist.Font = fMono;
                _lblExtraFwHint.Font = fSmall;
                _btnBrowseExtraExe.Font = fSmall;
                _txtExtraFw.Font = fMono;
                _txtRuleSearch.InnerTextBox.Font = fUi;
                _lblRuleCountInfo.Font = fSmall;
                _lvRulesBrowser.Font = fSmall;

                // Diagnostics page fonts
                _btnRunDnsCheck.Font = fUiBold;
                _btnProbeMirrors.Font = fUiBold;
                _btnFlushDns.Font = fUi;
                _lblHealthSummary.Font = fSmall;
                _lvDnsResults.Font = fSmall;
                _lvMirrorResults.Font = fSmall;

                ScaleListViewColumns();
                LayoutAllPages();
            }
            finally
            {
                ResumeLayout(true);
                _isRescaling = false;
            }
        }

        private void ScaleListViewColumns()
        {
            float f = _scaler.EffectiveScale;
            TechListView[] lvs = { _lvServices, _lvProcesses, _lvRulesBrowser, _lvDnsResults, _lvMirrorResults };
            int[][] baseWidths =
            {
                new[] { 125, 220, 90, 90, 240 },
                new[] { 65, 165, 110, 80, 320 },
                new[] { 70, 440, 170 },
                new[] { 200, 100, 190, 260 },
                new[] { 340, 80, 145, 185 }
            };

            for (int i = 0; i < lvs.Length; i++)
            {
                for (int c = 0; c < lvs[i].Columns.Count && c < baseWidths[i].Length; c++)
                {
                    lvs[i].Columns[c].Width = Math.Max(40, (int)Math.Round(baseWidths[i][c] * f));
                }
                lvs[i].AutoFillLastColumn();
            }
        }

        private void LayoutHeaderRightControls()
        {
            int w = _headerPanel.ClientSize.Width;
            int h = _headerPanel.ClientSize.Height;
            int pad = S(16);
            int gap = S(8);

            int btnH = S(30);
            int topY = (h - btnH) / 2;

            _btnRefresh.Bounds = new Rectangle(w - pad - S(96), topY, S(96), btnH);
            int cursorX = _btnRefresh.Left - gap;

            if (_btnElevate.Visible)
            {
                _btnElevate.Bounds = new Rectangle(cursorX - S(96), topY, S(96), btnH);
                cursorX = _btnElevate.Left - gap;
            }

            int badgeH = S(26);
            _lblAdminBadge.Bounds = new Rectangle(cursorX - S(104), (h - badgeH) / 2, S(104), badgeH);
            cursorX = _lblAdminBadge.Left - gap * 2;

            int cmbW = S(78);
            int cmbH = S(26);
            _cmbZoom.Bounds = new Rectangle(cursorX - cmbW, (h - cmbH) / 2, cmbW, cmbH);
            cursorX = _cmbZoom.Left - S(4);

            _lblZoomLabel.Bounds = new Rectangle(cursorX - S(42), (h - badgeH) / 2, S(42), badgeH);

            int authorX = _lblSubtitle.Right + S(18);
            _lblAuthor.Location = new Point(authorX, S(36));
            _lblAuthor.Visible = (_lblAuthor.Right + S(10) < _lblZoomLabel.Left);
        }

        private void LayoutAllPages()
        {
            LayoutHeaderRightControls();
            LayoutDashboardPage();
            LayoutStrategyPage();
            LayoutServicesPage();
            LayoutRulesPage();
            LayoutDiagnosticsPage();
        }

        private void LayoutDashboardPage()
        {
            Panel page = _pages[0];
            int pad = S(16);
            int w = Math.Max(S(500), page.ClientSize.Width - pad * 2);

            _cardsGrid.Bounds = new Rectangle(pad, pad, w, S(126));

            int barY = _cardsGrid.Bottom + S(14);
            int btnH = S(38);
            int gap = S(10);
            _btnApply.Bounds = new Rectangle(pad, barY, S(196), btnH);
            _btnCheckUpdate.Bounds = new Rectangle(_btnApply.Right + gap, barY, S(132), btnH);
            _btnRemove.Bounds = new Rectangle(_btnCheckUpdate.Right + gap, barY, S(124), btnH);
            _btnRestore.Bounds = new Rectangle(_btnRemove.Right + gap, barY, S(134), btnH);

            int progX = _btnRestore.Right + S(14);
            int progW = Math.Max(S(60), pad + w - progX);
            _progressBar.Bounds = new Rectangle(progX, barY + S(11), progW, S(16));

            int logY = barY + btnH + S(14);
            int logH = Math.Max(S(210), page.ClientSize.Height - logY - pad);
            _logSection.Bounds = new Rectangle(pad, logY, w, logH);

            int secPad = S(12);
            int miniH = S(26);
            int miniGap = S(6);
            int rightX = w - secPad;
            _btnClearLog.Bounds = new Rectangle(rightX - S(62), secPad, S(62), miniH);
            _btnCopyLog.Bounds = new Rectangle(_btnClearLog.Left - miniGap - S(82), secPad, S(82), miniH);
            _btnOpenAppData.Bounds = new Rectangle(_btnCopyLog.Left - miniGap - S(84), secPad, S(84), miniH);
            _btnOpenHosts.Bounds = new Rectangle(_btnOpenAppData.Left - miniGap - S(88), secPad, S(88), miniH);

            _lblLogTitle.Bounds = new Rectangle(secPad, secPad, Math.Max(S(120), _btnOpenHosts.Left - secPad - S(8)), miniH);

            int termY = secPad + miniH + S(8);
            _rtbLog.Bounds = new Rectangle(secPad, termY, w - secPad * 2, Math.Max(S(100), logH - termY - secPad));
        }

        private void LayoutStrategyPage()
        {
            Panel page = _pages[1];
            int pad = S(16);
            int w = Math.Max(S(540), page.ClientSize.Width - pad * 2);
            int innerPad = S(16);
            int innerW = w - innerPad * 2;
            int lblW = S(120);
            int rowH = S(32);

            // Card 1: Strategy
            int card1H = S(246);
            _strategyCard.Bounds = new Rectangle(pad, pad, w, card1H);
            _lblStrategyHeader.Bounds = new Rectangle(innerPad, S(12), innerW, S(24));

            int col2X = innerPad + innerW / 2 + S(10);
            int halfFieldW = Math.Max(S(120), innerW / 2 - lblW - S(16));

            int y1 = S(46);
            _lblFwMode.Bounds = new Rectangle(innerPad, y1 + S(4), lblW, S(22));
            _cmbFirewallMode.Bounds = new Rectangle(innerPad + lblW, y1, halfFieldW, rowH);
            _lblProxyMode.Bounds = new Rectangle(col2X, y1 + S(4), lblW, S(22));
            _cmbProxyMode.Bounds = new Rectangle(col2X + lblW, y1, Math.Max(S(120), innerPad + innerW - (col2X + lblW)), rowH);

            int y2 = y1 + S(42);
            int readProxyW = S(112);
            _lblHttpProxy.Bounds = new Rectangle(innerPad, y2 + S(4), lblW, S(22));
            _btnReadSysProxy.Bounds = new Rectangle(innerPad + innerW - readProxyW, y2, readProxyW, S(28));
            _txtHttpProxy.Bounds = new Rectangle(innerPad + lblW, y2, Math.Max(S(120), _btnReadSysProxy.Left - (innerPad + lblW) - S(8)), S(28));

            int y3 = y2 + S(40);
            int browseW = S(86);
            _lblV2RayCfg.Bounds = new Rectangle(innerPad, y3 + S(4), lblW, S(22));
            _btnBrowseV2Ray.Bounds = new Rectangle(innerPad + innerW - browseW, y3, browseW, S(28));
            _txtV2RayConfig.Bounds = new Rectangle(innerPad + lblW, y3, Math.Max(S(120), _btnBrowseV2Ray.Left - (innerPad + lblW) - S(8)), S(28));

            int y4 = y3 + S(40);
            _togOfflineOnly.Bounds = new Rectangle(innerPad, y4, innerW, S(28));
            _togAutoDisableAgs.Bounds = new Rectangle(innerPad, y4 + S(32), innerW, S(28));

            // Card 2: Sources
            int card2H = S(184);
            _sourcesCard.Bounds = new Rectangle(pad, _strategyCard.Bottom + S(12), w, card2H);
            _lblSourcesHeader.Bounds = new Rectangle(innerPad, S(12), innerW, S(22));
            _lblSourcesHint.Bounds = new Rectangle(innerPad, S(36), innerW, S(20));
            _txtCustomSources.Bounds = new Rectangle(innerPad, S(60), innerW, S(76));
            _btnResetSources.Bounds = new Rectangle(innerPad, S(144), S(124), S(30));
            _btnSaveSettings.Bounds = new Rectangle(innerPad + innerW - S(156), S(144), S(156), S(30));

            // Card 3: Scheduled Task
            int card3H = S(128);
            _taskCard.Bounds = new Rectangle(pad, _sourcesCard.Bottom + S(12), w, card3H);
            _lblTaskHeader.Bounds = new Rectangle(innerPad, S(12), innerW / 2, S(22));
            _lblTaskStatus.Bounds = new Rectangle(innerPad + innerW / 2, S(12), innerW / 2, S(22));
            _lblTaskStatus.TextAlign = ContentAlignment.MiddleRight;

            int ty = S(46);
            _lblTaskFreq.Bounds = new Rectangle(innerPad, ty + S(4), S(80), S(22));
            _cmbTaskFreq.Bounds = new Rectangle(innerPad + S(84), ty, S(186), rowH);
            _lblTaskTime.Bounds = new Rectangle(_cmbTaskFreq.Right + S(16), ty + S(4), S(76), S(22));
            _txtTaskTime.Bounds = new Rectangle(_lblTaskTime.Right + S(4), ty, S(76), S(28));

            _btnDeleteTask.Bounds = new Rectangle(innerPad + innerW - S(116), ty, S(116), S(30));
            _btnCreateTask.Bounds = new Rectangle(_btnDeleteTask.Left - S(8) - S(156), ty, S(156), S(30));
        }

        private void LayoutServicesPage()
        {
            Panel page = _pages[2];
            int pad = S(16);
            int w = Math.Max(S(540), page.ClientSize.Width - pad * 2);
            int innerPad = S(14);
            int innerW = w - innerPad * 2;

            int svcCardH = S(220);
            _servicesCard.Bounds = new Rectangle(pad, pad, w, svcCardH);
            _btnRestoreAgs.Bounds = new Rectangle(innerPad + innerW - S(140), S(10), S(140), S(30));
            _btnDisableAgs.Bounds = new Rectangle(_btnRestoreAgs.Left - S(8) - S(238), S(10), S(238), S(30));
            _lblSvcHeader.Bounds = new Rectangle(innerPad, S(14), Math.Max(S(140), _btnDisableAgs.Left - innerPad - S(8)), S(24));
            _lvServices.Bounds = new Rectangle(innerPad, S(48), innerW, svcCardH - S(62));

            int procY = _servicesCard.Bottom + S(12);
            int procH = Math.Max(S(240), page.ClientSize.Height - procY - pad);
            _procsCard.Bounds = new Rectangle(pad, procY, w, procH);
            _btnAddProcFirewall.Bounds = new Rectangle(innerPad + innerW - S(172), S(10), S(172), S(30));
            _btnKillSelectedProc.Bounds = new Rectangle(_btnAddProcFirewall.Left - S(8) - S(112), S(10), S(112), S(30));
            _btnKillPopupProcs.Bounds = new Rectangle(_btnKillSelectedProc.Left - S(8) - S(164), S(10), S(164), S(30));
            _lblProcHeader.Bounds = new Rectangle(innerPad, S(14), Math.Max(S(120), _btnKillPopupProcs.Left - innerPad - S(8)), S(24));
            _lvProcesses.Bounds = new Rectangle(innerPad, S(48), innerW, procH - S(62));
        }

        private void LayoutRulesPage()
        {
            Panel page = _pages[3];
            int pad = S(16);
            int w = Math.Max(S(540), page.ClientSize.Width - pad * 2);

            int tabX = pad;
            int tabH = S(32);
            int[] tabWidths = { S(116), S(104), S(130), S(148) };
            for (int i = 0; i < 4; i++)
            {
                _ruleSubButtons[i].Bounds = new Rectangle(tabX, pad, tabWidths[i], tabH);
                tabX += tabWidths[i] + S(6);
            }

            _btnExportBundles.Bounds = new Rectangle(pad + w - S(132), pad, S(132), tabH);
            _btnSaveRules.Bounds = new Rectangle(_btnExportBundles.Left - S(8) - S(118), pad, S(118), tabH);

            int bodyY = pad + tabH + S(12);
            int bodyH = Math.Max(S(280), page.ClientSize.Height - bodyY - pad);
            int innerPad = S(14);
            int innerW = w - innerPad * 2;

            for (int i = 0; i < 4; i++)
            {
                _ruleSubPanels[i].Bounds = new Rectangle(pad, bodyY, w, bodyH);
            }

            _lblExtraHostsHint.Bounds = new Rectangle(innerPad, innerPad, innerW, S(24));
            _txtExtraHosts.Bounds = new Rectangle(innerPad, S(44), innerW, bodyH - S(58));

            _lblWhitelistHint.Bounds = new Rectangle(innerPad, innerPad, innerW, S(24));
            _txtWhitelist.Bounds = new Rectangle(innerPad, S(44), innerW, bodyH - S(58));

            _btnBrowseExtraExe.Bounds = new Rectangle(innerPad + innerW - S(136), S(10), S(136), S(28));
            _lblExtraFwHint.Bounds = new Rectangle(innerPad, S(14), Math.Max(S(140), _btnBrowseExtraExe.Left - innerPad - S(8)), S(24));
            _txtExtraFw.Bounds = new Rectangle(innerPad, S(46), innerW, bodyH - S(60));

            _lblRuleCountInfo.Bounds = new Rectangle(innerPad + innerW - S(220), S(12), S(220), S(28));
            _txtRuleSearch.Bounds = new Rectangle(innerPad, S(12), Math.Max(S(180), _lblRuleCountInfo.Left - innerPad - S(12)), S(28));
            _lvRulesBrowser.Bounds = new Rectangle(innerPad, S(48), innerW, bodyH - S(62));
        }

        private void LayoutDiagnosticsPage()
        {
            Panel page = _pages[4];
            int pad = S(16);
            int w = Math.Max(S(540), page.ClientSize.Width - pad * 2);

            _btnRunDnsCheck.Bounds = new Rectangle(pad, pad, S(204), S(36));
            _btnProbeMirrors.Bounds = new Rectangle(_btnRunDnsCheck.Right + S(10), pad, S(186), S(36));
            _btnFlushDns.Bounds = new Rectangle(_btnProbeMirrors.Right + S(10), pad, S(148), S(36));

            _lblHealthSummary.Bounds = new Rectangle(pad, _btnRunDnsCheck.Bottom + S(10), w, S(24));

            int availH = Math.Max(S(300), page.ClientSize.Height - _lblHealthSummary.Bottom - pad * 2);
            int dnsH = availH / 2;
            _lvDnsResults.Bounds = new Rectangle(pad, _lblHealthSummary.Bottom + S(8), w, dnsH);
            _lvMirrorResults.Bounds = new Rectangle(pad, _lvDnsResults.Bottom + S(12), w, Math.Max(S(140), availH - dnsH - S(12)));
        }

        private void SwitchPage(int index)
        {
            _activePageIndex = index;
            for (int i = 0; i < _pages.Length; i++)
            {
                _pages[i].Visible = (i == index);
                _navButtons[i].IsActive = (i == index);
            }
            LayoutAllPages();
        }

        private void SwitchRuleSubTab(int idx)
        {
            _activeRuleSubTab = idx;
            for (int i = 0; i < 4; i++)
            {
                _ruleSubPanels[i].Visible = (i == idx);
                _ruleSubButtons[i].ButtonStyle = (i == idx) ? TechButtonStyle.AccentCyan : TechButtonStyle.Secondary;
            }
            if (idx == 3 && _allCachedDomains.Count == 0)
            {
                LoadRulesIntoBrowserAsync();
            }
        }

        // ==================== 配置同步与窗体事件 ====================
        private void LoadSettingsToUi()
        {
            if (string.Equals(_settings.FirewallMode, "Force", StringComparison.OrdinalIgnoreCase)) _cmbFirewallMode.SelectedIndex = 1;
            else if (string.Equals(_settings.FirewallMode, "Skip", StringComparison.OrdinalIgnoreCase)) _cmbFirewallMode.SelectedIndex = 2;
            else _cmbFirewallMode.SelectedIndex = 0;

            if (string.Equals(_settings.ProxyMode, "Clash", StringComparison.OrdinalIgnoreCase)) _cmbProxyMode.SelectedIndex = 1;
            else if (string.Equals(_settings.ProxyMode, "V2Ray", StringComparison.OrdinalIgnoreCase)) _cmbProxyMode.SelectedIndex = 2;
            else if (string.Equals(_settings.ProxyMode, "All", StringComparison.OrdinalIgnoreCase)) _cmbProxyMode.SelectedIndex = 3;
            else if (string.Equals(_settings.ProxyMode, "None", StringComparison.OrdinalIgnoreCase)) _cmbProxyMode.SelectedIndex = 4;
            else _cmbProxyMode.SelectedIndex = 0;

            _txtHttpProxy.InnerTextBox.Text = _settings.HttpProxy ?? "";
            _txtV2RayConfig.InnerTextBox.Text = _settings.ProxyConfigPath ?? "";
            _togOfflineOnly.Checked = _settings.OfflineOnly;
            _togAutoDisableAgs.Checked = _settings.AutoDisableAgs;

            if (_settings.CustomSourceUrls != null && _settings.CustomSourceUrls.Count > 0)
            {
                _txtCustomSources.Text = string.Join("\r\n", _settings.CustomSourceUrls.ToArray());
            }
            else
            {
                _txtCustomSources.Text = string.Join("\r\n", CoreEngine.DefaultSourceUrls);
            }

            _isRescaling = true;
            try
            {
                switch (_settings.UiZoomPercent)
                {
                    case 90: _cmbZoom.SelectedIndex = 1; break;
                    case 100: _cmbZoom.SelectedIndex = 2; break;
                    case 115: _cmbZoom.SelectedIndex = 3; break;
                    case 125: _cmbZoom.SelectedIndex = 4; break;
                    case 150: _cmbZoom.SelectedIndex = 5; break;
                    case 175: _cmbZoom.SelectedIndex = 6; break;
                    default: _cmbZoom.SelectedIndex = 0; break;
                }
            }
            finally { _isRescaling = false; }

            if (_settings.WindowWidth >= MinimumSize.Width && _settings.WindowHeight >= MinimumSize.Height)
            {
                Rectangle wa = Screen.FromControl(this).WorkingArea;
                Size = new Size(Math.Min(wa.Width - 20, _settings.WindowWidth), Math.Min(wa.Height - 20, _settings.WindowHeight));
            }
        }

        private void SaveSettingsFromUi()
        {
            CliOptions opts = BuildCurrentOptions();
            _settings.FirewallMode = opts.FirewallMode;
            _settings.ProxyMode = opts.ProxyMode;
            _settings.HttpProxy = opts.Proxy;
            _settings.ProxyConfigPath = opts.ProxyConfigPath;
            _settings.OfflineOnly = opts.OfflineOnly;
            _settings.AutoDisableAgs = opts.DisableAgs;
            _settings.WindowWidth = (WindowState == FormWindowState.Normal) ? Width : RestoreBounds.Width;
            _settings.WindowHeight = (WindowState == FormWindowState.Normal) ? Height : RestoreBounds.Height;

            List<string> custom = new List<string>();
            foreach (string raw in _txtCustomSources.Text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = raw.Trim();
                if (!string.IsNullOrEmpty(t)) custom.Add(t);
            }
            _settings.CustomSourceUrls = custom;
            CoreEngine.SaveSettings(_settings);
        }

        private void OnZoomChanged(object sender, EventArgs e)
        {
            if (_isRescaling) return;
            int[] map = { 0, 90, 100, 115, 125, 150, 175 };
            int idx = _cmbZoom.SelectedIndex;
            int pct = (idx >= 0 && idx < map.Length) ? map[idx] : 0;
            _settings.UiZoomPercent = pct;
            _scaler.Update(NativeMethods.GetWindowDpiSafe(Handle), pct);
            ApplyScalingAndLayout(true);
            CoreEngine.SaveSettings(_settings);
        }

        private void OnFormKeyDown(object sender, KeyEventArgs e)
        {
            if (e.Control && (e.KeyCode == Keys.Oemplus || e.KeyCode == Keys.Add))
            {
                int idx = Math.Min(_cmbZoom.Items.Count - 1, _cmbZoom.SelectedIndex + 1);
                if (idx == 0) idx = 3; // 从自动跳到 115%
                _cmbZoom.SelectedIndex = idx;
                e.Handled = true;
            }
            else if (e.Control && (e.KeyCode == Keys.OemMinus || e.KeyCode == Keys.Subtract))
            {
                int idx = Math.Max(1, _cmbZoom.SelectedIndex - 1);
                _cmbZoom.SelectedIndex = idx;
                e.Handled = true;
            }
            else if (e.Control && (e.KeyCode == Keys.D0 || e.KeyCode == Keys.NumPad0))
            {
                _cmbZoom.SelectedIndex = 0;
                e.Handled = true;
            }
        }

        private void OnFormLoad(object sender, EventArgs e)
        {
            try
            {
                NativeMethods.SendMessage(_txtHttpProxy.InnerTextBox.Handle, NativeMethods.EM_SETCUEBANNER, IntPtr.Zero, "可选，如 http://127.0.0.1:7890");
                NativeMethods.SendMessage(_txtV2RayConfig.InnerTextBox.Handle, NativeMethods.EM_SETCUEBANNER, IntPtr.Zero, "可选：指定 V2Ray/Xray 的 config.json 路径");
                NativeMethods.SendMessage(_txtRuleSearch.InnerTextBox.Handle, NativeMethods.EM_SETCUEBANNER, IntPtr.Zero, "输入关键词实时检索已拦截/缓存域名...");
            }
            catch { }

            AppendLog("AdobeHostsManager 1.1 已就绪。所有缓存、自定义规则与配置隔离存放于 %APPDATA%\\AdobeHostsManager。", LogLevel.Detail);
            RefreshStatusAsync();
        }

        private void OnFormResize(object sender, EventArgs e)
        {
            if (_isRescaling) return;
            LayoutAllPages();
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            SaveSettingsFromUi();
        }

        // ==================== 构建 CLIOptions 与日志 ====================
        private CliOptions BuildCurrentOptions()
        {
            CliOptions opts = new CliOptions();

            switch (_cmbFirewallMode.SelectedIndex)
            {
                case 1: opts.FirewallMode = "Force"; break;
                case 2: opts.FirewallMode = "Skip"; break;
                default: opts.FirewallMode = "Auto"; break;
            }

            switch (_cmbProxyMode.SelectedIndex)
            {
                case 1: opts.ProxyMode = "Clash"; break;
                case 2: opts.ProxyMode = "V2Ray"; break;
                case 3: opts.ProxyMode = "All"; break;
                case 4: opts.ProxyMode = "None"; break;
                default: opts.ProxyMode = "Auto"; break;
            }

            opts.Proxy = _txtHttpProxy.InnerTextBox.Text.Trim();
            opts.OfflineOnly = _togOfflineOnly.Checked;
            opts.DisableAgs = _togAutoDisableAgs.Checked;
            opts.ProxyConfigPath = _txtV2RayConfig.InnerTextBox.Text.Trim();

            List<string> urls = new List<string>();
            foreach (string raw in _txtCustomSources.Text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries))
            {
                string t = raw.Trim();
                if (!string.IsNullOrEmpty(t)) urls.Add(t);
            }
            if (urls.Count > 0) opts.SourceUrls = urls;

            return opts;
        }

        private void SetBusy(bool busy)
        {
            if (InvokeRequired)
            {
                BeginInvoke((MethodInvoker)delegate { SetBusy(busy); });
                return;
            }

            _isBusy = busy;
            bool isAdmin = CoreEngine.TestAdministrator();
            _btnApply.Enabled = !busy && isAdmin;
            _btnRemove.Enabled = !busy && isAdmin;
            _btnRestore.Enabled = !busy && isAdmin && File.Exists(CoreEngine.BackupFile);
            _btnCheckUpdate.Enabled = !busy;
            _btnRefresh.Enabled = !busy;
            _btnDisableAgs.Enabled = !busy && isAdmin;
            _btnRestoreAgs.Enabled = !busy && isAdmin;
            _btnCreateTask.Enabled = !busy && isAdmin;
            _btnDeleteTask.Enabled = !busy && isAdmin;
            _btnRunDnsCheck.Enabled = !busy;
            _btnProbeMirrors.Enabled = !busy;

            _progressBar.Visible = busy;
            _progressBar.IsActive = busy;
        }

        private void AppendLog(string message, LogLevel level)
        {
            if (IsDisposed) return;
            if (InvokeRequired)
            {
                BeginInvoke((MethodInvoker)delegate { AppendLog(message, level); });
                return;
            }

            Color color;
            string tag;
            switch (level)
            {
                case LogLevel.Success: color = Color.FromArgb(52, 211, 153); tag = "[OK]   "; break;
                case LogLevel.Info: color = TechTheme.AccentCyanBright; tag = "[INFO] "; break;
                case LogLevel.Warning: color = Color.FromArgb(251, 191, 36); tag = "[WARN] "; break;
                case LogLevel.Error: color = Color.FromArgb(248, 113, 113); tag = "[ERR]  "; break;
                default: color = TechTheme.TextSecondary; tag = "[SYS]  "; break;
            }

            string stamp = DateTime.Now.ToString("HH:mm:ss ");
            _rtbLog.SelectionStart = _rtbLog.TextLength;
            _rtbLog.SelectionLength = 0;
            _rtbLog.SelectionColor = TechTheme.TextMuted;
            _rtbLog.AppendText(stamp);

            _rtbLog.SelectionStart = _rtbLog.TextLength;
            _rtbLog.SelectionLength = 0;
            _rtbLog.SelectionColor = color;
            _rtbLog.AppendText(tag + message + "\r\n");
            _rtbLog.ScrollToCaret();
        }

        // ==================== 状态刷新 ====================
        private void RefreshStatusAsync()
        {
            if (_isBusy) return;
            string proxyCfgPath = _txtV2RayConfig.InnerTextBox.Text.Trim();
            _btnRefresh.Enabled = false;

            ThreadPool.QueueUserWorkItem(delegate
            {
                SystemStatusSnapshot snap = CoreEngine.CollectStatusSnapshot(proxyCfgPath);
                if (IsDisposed) return;
                BeginInvoke((MethodInvoker)delegate
                {
                    ApplySnapshotToUi(snap);
                    if (!_isBusy) _btnRefresh.Enabled = true;
                });
            });
        }

        private void ApplySnapshotToUi(SystemStatusSnapshot snap)
        {
            _lastSnapshot = snap;

            if (snap.IsAdmin)
            {
                _lblAdminBadge.Text = "ADMIN ROOT";
                _lblAdminBadge.BackColor = Color.FromArgb(16, 130, 92);
                _btnElevate.Visible = false;
            }
            else
            {
                _lblAdminBadge.Text = "只读模式";
                _lblAdminBadge.BackColor = Color.FromArgb(180, 83, 9);
                _btnElevate.Visible = true;
            }
            LayoutHeaderRightControls();

            // Card 1: Hosts
            if (snap.Hosts.Enabled)
            {
                _cardHosts.StateText = string.Format("已启用 ({0} 条)", snap.Hosts.ActiveRuleCount);
                _cardHosts.StateColor = TechTheme.AccentEmerald;
                _cardHosts.AccentColor = TechTheme.AccentEmerald;
            }
            else
            {
                _cardHosts.StateText = "未启用拦截";
                _cardHosts.StateColor = TechTheme.AccentAmber;
                _cardHosts.AccentColor = TechTheme.AccentAmber;
            }
            string revText = !string.IsNullOrEmpty(snap.Hosts.InstalledRevision)
                ? "版本: " + snap.Hosts.InstalledRevision
                : (snap.LocalOffline != null ? "缓存: " + snap.LocalOffline.Revision : "尚无离线缓存");
            string backupText = snap.Hosts.HasBackup ? "初始备份: 已保留" : "初始备份: 尚无";
            _cardHosts.DetailText = revText + "\r\n" + backupText;
            _cardHosts.Invalidate();

            // Card 2: Firewall
            if (snap.Firewall.IsFullyEnabled)
            {
                _cardFirewall.StateText = "防火墙已开启";
                _cardFirewall.StateColor = TechTheme.AccentEmerald;
                _cardFirewall.AccentColor = TechTheme.AccentEmerald;
            }
            else
            {
                _cardFirewall.StateText = "未完全开启";
                _cardFirewall.StateColor = TechTheme.AccentAmber;
                _cardFirewall.AccentColor = TechTheme.AccentAmber;
            }
            string fwRuleText = snap.Firewall.Scan.HasAnyExistingOrSimilar
                ? string.Format("受管 {0} 条 / 外部 {1} 条", snap.Firewall.Scan.ManagedRuleNames.Count, snap.Firewall.Scan.SimilarExternalRules.Count)
                : "尚无 Adobe 拦截规则";
            _cardFirewall.DetailText = string.Format("服务: {0}\r\n{1}", snap.Firewall.ServiceRunning ? "MpsSvc 运行中" : "已停止", fwRuleText);
            _cardFirewall.Invalidate();

            // Card 3: Services & Processes
            int runningPopupProcs = 0;
            foreach (AdobeProcessInfo p in snap.Processes)
            {
                if (p.IsPopupOrGenuine) runningPopupProcs++;
            }
            int activeAgsSvc = 0;
            foreach (AdobeServiceInfo s in snap.Services)
            {
                if ((s.ServiceName == "AGSService" || s.ServiceName == "AGMService") && s.IsRunning) activeAgsSvc++;
            }
            if (activeAgsSvc == 0 && runningPopupProcs == 0)
            {
                _cardServices.StateText = "无弹窗验证活动";
                _cardServices.StateColor = TechTheme.AccentEmerald;
                _cardServices.AccentColor = TechTheme.AccentEmerald;
            }
            else
            {
                _cardServices.StateText = string.Format("检测到 {0} 服务 / {1} 进程", activeAgsSvc, runningPopupProcs);
                _cardServices.StateColor = TechTheme.AccentAmber;
                _cardServices.AccentColor = TechTheme.AccentAmber;
            }
            _cardServices.DetailText = string.Format("Adobe 总进程: {0} 个\r\n可在「服务与进程」中管控", snap.Processes.Count);
            _cardServices.Invalidate();

            // Card 4: Proxy
            if (snap.Proxy.DetectedClientNames.Count > 0)
            {
                _cardProxy.StateText = string.Join(" / ", snap.Proxy.DetectedClientNames.ToArray());
                _cardProxy.StateColor = TechTheme.AccentCyanBright;
                _cardProxy.AccentColor = TechTheme.AccentCyan;
                _cardProxy.DetailText = string.Format("规则注入目录: {0} 个\r\n支持 Clash / V2Ray / SingBox", snap.Proxy.InjectedCount);
            }
            else
            {
                _cardProxy.StateText = "未检测到代理";
                _cardProxy.StateColor = TechTheme.TextSecondary;
                _cardProxy.AccentColor = TechTheme.AccentViolet;
                _cardProxy.DetailText = "仅维护 hosts 与防火墙\r\n可手动指定代理规则联动";
            }
            _cardProxy.Invalidate();

            // Sidebar footer & Task status
            _lblShieldFooter.Text = (snap.Hosts.Enabled ? "● 防护已激活" : "○ 防护未启用") + "\r\nCtrl + (+/-) 缩放";
            _lblShieldFooter.ForeColor = snap.Hosts.Enabled ? TechTheme.AccentEmerald : TechTheme.TextMuted;

            _lblTaskStatus.Text = snap.AutoTask.Exists
                ? string.Format("自动任务：{0}（{1}，下次 {2}）", snap.AutoTask.Status, snap.AutoTask.ScheduleType, snap.AutoTask.NextRunTime)
                : "自动任务：尚未创建";

            // Services ListView
            _lvServices.BeginUpdate();
            _lvServices.Items.Clear();
            foreach (AdobeServiceInfo s in snap.Services)
            {
                ListViewItem item = new ListViewItem(s.ServiceName);
                item.UseItemStyleForSubItems = false;
                item.SubItems.Add(s.DisplayName);
                ListViewItem.ListViewSubItem stSub = item.SubItems.Add(s.StateText);
                stSub.ForeColor = s.IsRunning ? TechTheme.AccentAmber : (s.Installed ? TechTheme.AccentEmerald : TechTheme.TextMuted);
                item.SubItems.Add(s.StartMode);
                item.SubItems.Add(s.BinaryPath);
                _lvServices.Items.Add(item);
            }
            _lvServices.EndUpdate();

            // Processes ListView
            _lvProcesses.BeginUpdate();
            _lvProcesses.Items.Clear();
            foreach (AdobeProcessInfo p in snap.Processes)
            {
                ListViewItem item = new ListViewItem(p.Pid.ToString());
                item.Tag = p;
                item.UseItemStyleForSubItems = false;
                item.SubItems.Add(p.ProcessName + ".exe");
                ListViewItem.ListViewSubItem typeSub = item.SubItems.Add(p.IsPopupOrGenuine ? "弹窗/正版验证" : "Adobe 组件");
                typeSub.ForeColor = p.IsPopupOrGenuine ? TechTheme.AccentCrimsonHover : TechTheme.TextSecondary;
                item.SubItems.Add(p.MemoryMb.ToString("0.0") + " MB");
                item.SubItems.Add(string.IsNullOrEmpty(p.ExecutablePath) ? "(路径受权限保护)" : p.ExecutablePath);
                _lvProcesses.Items.Add(item);
            }
            _lvProcesses.EndUpdate();

            _btnApply.Enabled = !_isBusy && snap.IsAdmin;
            _btnRemove.Enabled = !_isBusy && snap.IsAdmin;
            _btnRestore.Enabled = !_isBusy && snap.IsAdmin && snap.Hosts.HasBackup;
            _btnDisableAgs.Enabled = !_isBusy && snap.IsAdmin;
            _btnRestoreAgs.Enabled = !_isBusy && snap.IsAdmin;
            _btnCreateTask.Enabled = !_isBusy && snap.IsAdmin;
            _btnDeleteTask.Enabled = !_isBusy && snap.IsAdmin && snap.AutoTask.Exists;
        }

        // ==================== 核心业务按钮回调 ====================
        private bool PromptFirewallEnableDialog(FirewallStatusInfo status)
        {
            bool allow = false;
            Invoke((MethodInvoker)delegate
            {
                string msg = string.Format(
                    "检测到系统防火墙中存在 Adobe 拦截规则，但 Windows 防火墙当前未完全开启：\r\n\r\n" +
                    "  防火墙服务 (MpsSvc)：{0}\r\n" +
                    "  域网络：{1}  |  专用网络：{2}  |  公用网络：{3}\r\n\r\n" +
                    "若不开启防火墙，出站拦截规则将无法生效。\r\n是否立即开启 Windows 防火墙并更新最新拦截规则？",
                    status.ServiceRunning ? "运行中" : "已停止",
                    status.DomainEnabled ? "开启" : "关闭",
                    status.PrivateEnabled ? "开启" : "关闭",
                    status.PublicEnabled ? "开启" : "关闭"
                );
                DialogResult dr = MessageBox.Show(this, msg, "AdobeHostsManager - Windows 防火墙提示",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                allow = (dr == DialogResult.Yes);
            });
            return allow;
        }

        private void LogFailureHelp(Exception ex, RuleList fallbackList, string sourceLabel, bool isRemove)
        {
            AppendLog("执行失败：" + ex.Message, LogLevel.Error);
            AppendLog("排查建议：1) 暂时关闭火绒/360/Defender 的 hosts 或防火墙锁定；2) 确认未被编辑器或 SwitchHosts 占用；3) 如网络受限可在「策略与联动」中填写 HTTP 代理或启用离线列表。", LogLevel.Warning);

            if (!isRemove && fallbackList != null && CoreEngine.ExportManualRuleFile(fallbackList, sourceLabel))
            {
                AppendLog("已导出可供手动粘贴的规则文件：" + CoreEngine.ManualExportFile, LogLevel.Info);
            }
        }

        private void OnApplyClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            SaveSettingsFromUi();
            CliOptions opts = BuildCurrentOptions();
            SetBusy(true);

            ThreadPool.QueueUserWorkItem(delegate
            {
                RuleList fallback = null;
                string sourceLabel = "";
                try
                {
                    CoreEngine.ExecuteApply(opts, AppendLog, PromptFirewallEnableDialog, out fallback, out sourceLabel);
                    BeginInvoke((MethodInvoker)delegate { LoadRulesIntoBrowserAsync(); });
                }
                catch (Exception ex)
                {
                    LogFailureHelp(ex, fallback, sourceLabel, false);
                }
                finally
                {
                    SetBusy(false);
                    RefreshStatusAsync();
                }
            });
        }

        private void OnCheckUpdateClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            CliOptions opts = BuildCurrentOptions();
            opts.OfflineOnly = false;
            SetBusy(true);
            AppendLog("正在连接上游规则源比对最新版本...", LogLevel.Info);

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    ResolvedRules remote = CoreEngine.CheckRemoteUpdate(opts, AppendLog);
                    string installedRev = (_lastSnapshot != null && _lastSnapshot.Hosts != null)
                        ? _lastSnapshot.Hosts.InstalledRevision
                        : "";
                    bool same = !string.IsNullOrEmpty(installedRev) &&
                                string.Equals(installedRev, remote.List.Revision, StringComparison.OrdinalIgnoreCase);

                    AppendLog(string.Format(
                        "版本对比完成 -> 远程最新：{0}（{1} 条，源：{2}）| 当前系统已装：{3} -> {4}",
                        remote.List.Revision,
                        remote.List.Count,
                        remote.SourceLabel,
                        string.IsNullOrEmpty(installedRev) ? "未安装" : installedRev,
                        same ? "已是最新" : "可点击「一键更新」部署"
                    ), same ? LogLevel.Success : LogLevel.Info);

                    BeginInvoke((MethodInvoker)delegate { LoadRulesIntoBrowserAsync(); });
                }
                catch (Exception ex)
                {
                    AppendLog("检查更新失败：" + ex.Message, LogLevel.Error);
                }
                finally
                {
                    SetBusy(false);
                    RefreshStatusAsync();
                }
            });
        }

        private void OnRemoveClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            DialogResult dr = MessageBox.Show(this,
                "确定要移除所有受管的 Adobe hosts 规则、受管防火墙规则及自动注入的代理规则吗？",
                "AdobeHostsManager", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (dr != DialogResult.Yes) return;

            CliOptions opts = BuildCurrentOptions();
            SetBusy(true);

            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    CoreEngine.ExecuteRemove(opts, AppendLog);
                }
                catch (Exception ex)
                {
                    LogFailureHelp(ex, null, "", true);
                }
                finally
                {
                    SetBusy(false);
                    RefreshStatusAsync();
                }
            });
        }

        private void OnRestoreClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            DialogResult dr = MessageBox.Show(this,
                "确定要将系统 hosts 文件还原为首次运行本工具前的初始备份（hosts.didixk-backup）吗？\r\n还原将覆盖当前 hosts 中之后手动新增的内容。",
                "AdobeHostsManager - 还原备份", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (dr != DialogResult.Yes) return;

            SetBusy(true);
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    CoreEngine.ExecuteRestoreBackup(AppendLog);
                }
                catch (Exception ex)
                {
                    AppendLog("还原失败：" + ex.Message, LogLevel.Error);
                }
                finally
                {
                    SetBusy(false);
                    RefreshStatusAsync();
                }
            });
        }

        private void OnElevateClick(object sender, EventArgs e)
        {
            string err;
            if (CoreEngine.TryInvokeSelfElevation(new string[0], out err))
            {
                Close();
            }
            else
            {
                MessageBox.Show(this, "管理员提权失败或被取消：" + err, "AdobeHostsManager", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void OnBrowseV2RayClick(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "选择 V2Ray / Xray 的 config.json 文件";
                ofd.Filter = "JSON 配置文件 (*.json)|*.json|所有文件 (*.*)|*.*";
                if (ofd.ShowDialog(this) == DialogResult.OK)
                {
                    _txtV2RayConfig.InnerTextBox.Text = ofd.FileName;
                }
            }
        }

        // ==================== 计划任务回调 ====================
        private void OnCreateTaskClick(object sender, EventArgs e)
        {
            string freq = "DAILY";
            if (_cmbTaskFreq.SelectedIndex == 1) freq = "WEEKLY";
            else if (_cmbTaskFreq.SelectedIndex == 2) freq = "ONLOGON";

            string timeStr = _txtTaskTime.InnerTextBox.Text.Trim();
            if (freq != "ONLOGON" && !Regex.IsMatch(timeStr, @"^([01]?\d|2[0-3]):[0-5]\d$"))
            {
                MessageBox.Show(this, "请输入有效的 24 小时制时间，例如 03:00 或 18:30。", "AdobeHostsManager", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            if (timeStr.Length == 4) timeStr = "0" + timeStr;

            SaveSettingsFromUi();
            CliOptions opts = BuildCurrentOptions();
            try
            {
                CoreEngine.CreateOrUpdateScheduledTask(freq, timeStr, opts);
                AppendLog("已成功创建/更新 Windows 自动更新计划任务（" + CoreEngine.ScheduledTaskName + "）。", LogLevel.Success);
                RefreshStatusAsync();
            }
            catch (Exception ex)
            {
                AppendLog("创建计划任务失败：" + ex.Message, LogLevel.Error);
            }
        }

        private void OnDeleteTaskClick(object sender, EventArgs e)
        {
            try
            {
                CoreEngine.DeleteScheduledTask();
                AppendLog("已删除 Windows 自动更新计划任务。", LogLevel.Info);
                RefreshStatusAsync();
            }
            catch (Exception ex)
            {
                AppendLog("删除计划任务失败：" + ex.Message, LogLevel.Error);
            }
        }

        // ==================== 服务与进程管控回调 ====================
        private void OnDisableAgsClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            SetBusy(true);
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string msg = CoreEngine.SetAdobeGenuineServicesDisabled();
                    AppendLog(msg, LogLevel.Success);
                }
                catch (Exception ex)
                {
                    AppendLog("禁用验证服务失败：" + ex.Message, LogLevel.Error);
                }
                finally
                {
                    SetBusy(false);
                    RefreshStatusAsync();
                }
            });
        }

        private void OnRestoreAgsClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            SetBusy(true);
            ThreadPool.QueueUserWorkItem(delegate
            {
                try
                {
                    string msg = CoreEngine.RestoreAdobeGenuineServices();
                    AppendLog(msg, LogLevel.Info);
                }
                catch (Exception ex)
                {
                    AppendLog("恢复服务失败：" + ex.Message, LogLevel.Error);
                }
                finally
                {
                    SetBusy(false);
                    RefreshStatusAsync();
                }
            });
        }

        private void OnKillPopupProcsClick(object sender, EventArgs e)
        {
            int count = CoreEngine.KillAdobePopupProcessesOnly();
            AppendLog(count > 0 ? string.Format("已终止 {0} 个 Adobe 正版验证/弹窗进程。", count) : "当前未发现正在运行的 Adobe 弹窗验证进程。", count > 0 ? LogLevel.Success : LogLevel.Info);
            RefreshStatusAsync();
        }

        private void OnKillSelectedProcClick(object sender, EventArgs e)
        {
            if (_lvProcesses.SelectedItems.Count == 0)
            {
                MessageBox.Show(this, "请先在列表中选择需要结束的进程。", "AdobeHostsManager", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            List<int> pids = new List<int>();
            foreach (ListViewItem item in _lvProcesses.SelectedItems)
            {
                AdobeProcessInfo info = item.Tag as AdobeProcessInfo;
                if (info != null) pids.Add(info.Pid);
            }
            int killed = CoreEngine.KillAdobeProcessesByPids(pids);
            AppendLog(string.Format("已终止选中的 {0} 个进程。", killed), LogLevel.Info);
            RefreshStatusAsync();
        }

        private void OnAddSelectedProcToFirewallClick(object sender, EventArgs e)
        {
            if (_lvProcesses.SelectedItems.Count == 0)
            {
                MessageBox.Show(this, "请先选择一个具有可执行文件路径的进程。", "AdobeHostsManager", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            int added = 0;
            foreach (ListViewItem item in _lvProcesses.SelectedItems)
            {
                AdobeProcessInfo info = item.Tag as AdobeProcessInfo;
                if (info != null && !string.IsNullOrEmpty(info.ExecutablePath))
                {
                    CoreEngine.AppendExtraFirewallPath(info.ExecutablePath);
                    added++;
                }
            }
            if (added > 0)
            {
                LoadRuleFilesToEditor();
                AppendLog(string.Format("已将 {0} 个程序路径加入额外防火墙拦截列表（切换至「策略」强制或「一键更新」生效）。", added), LogLevel.Success);
            }
            else
            {
                AppendLog("所选进程路径受系统权限保护，无法自动读取。", LogLevel.Warning);
            }
        }

        // ==================== 规则编辑、白名单与浏览器 ====================
        private void LoadRuleFilesToEditor()
        {
            string domSource = File.Exists(CoreEngine.AppDataExtraHostsFile)
                ? CoreEngine.AppDataExtraHostsFile
                : (File.Exists(CoreEngine.LegacyExtraHostsFile) ? CoreEngine.LegacyExtraHostsFile : null);
            _txtExtraHosts.Text = domSource != null
                ? SafeReadText(domSource)
                : "# 在下方每行添加一个额外需要屏蔽的域名\r\n";

            string wlSource = File.Exists(CoreEngine.AppDataWhitelistFile)
                ? CoreEngine.AppDataWhitelistFile
                : (File.Exists(CoreEngine.LegacyWhitelistFile) ? CoreEngine.LegacyWhitelistFile : null);
            _txtWhitelist.Text = wlSource != null
                ? SafeReadText(wlSource)
                : "# 在下方每行添加一个需要白名单放行的域名（不会被写入 hosts / 代理拦截规则）\r\n# 例如：use.typekit.net\r\n";

            string fwSource = File.Exists(CoreEngine.AppDataExtraFirewallFile)
                ? CoreEngine.AppDataExtraFirewallFile
                : (File.Exists(CoreEngine.LegacyExtraFirewallFile) ? CoreEngine.LegacyExtraFirewallFile : null);
            _txtExtraFw.Text = fwSource != null
                ? SafeReadText(fwSource)
                : "# 在下方每行添加一个 .exe 完整路径或 IP/CIDR 段\r\n";
        }

        private static string SafeReadText(string path)
        {
            try { return File.ReadAllText(path, Encoding.UTF8); } catch { return ""; }
        }

        private void OnSaveRuleFilesClick(object sender, EventArgs e)
        {
            try
            {
                Directory.CreateDirectory(CoreEngine.AppDataFolder);
                UTF8Encoding utf8NoBom = new UTF8Encoding(false);
                File.WriteAllText(CoreEngine.AppDataExtraHostsFile, _txtExtraHosts.Text.Replace("\r\n", "\n").Replace("\n", "\r\n"), utf8NoBom);
                File.WriteAllText(CoreEngine.AppDataWhitelistFile, _txtWhitelist.Text.Replace("\r\n", "\n").Replace("\n", "\r\n"), utf8NoBom);
                File.WriteAllText(CoreEngine.AppDataExtraFirewallFile, _txtExtraFw.Text.Replace("\r\n", "\n").Replace("\n", "\r\n"), utf8NoBom);
                AppendLog("额外屏蔽、白名单与防火墙自定义规则已保存至 AppData，下次更新/应用立即生效。", LogLevel.Success);
                LoadRulesIntoBrowserAsync();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "保存规则文件失败：" + ex.Message, "AdobeHostsManager", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        private void OnBrowseExtraExeClick(object sender, EventArgs e)
        {
            using (OpenFileDialog ofd = new OpenFileDialog())
            {
                ofd.Title = "选择需要防火墙出站拦截的程序 (.exe)";
                ofd.Filter = "可执行程序 (*.exe)|*.exe|所有文件 (*.*)|*.*";
                string adobePf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Adobe");
                if (Directory.Exists(adobePf)) ofd.InitialDirectory = adobePf;
                if (ofd.ShowDialog(this) == DialogResult.OK && !string.IsNullOrWhiteSpace(ofd.FileName))
                {
                    string current = _txtExtraFw.Text;
                    if (current.Length > 0 && !current.EndsWith("\n")) _txtExtraFw.AppendText("\r\n");
                    _txtExtraFw.AppendText(ofd.FileName + "\r\n");
                }
            }
        }

        private void OnExportBundlesClick(object sender, EventArgs e)
        {
            try
            {
                RuleList list = CoreEngine.ReadLocalList();
                string dir = CoreEngine.ExportAllRuleBundles(list);
                AppendLog("已导出 Hosts / Clash / Mihomo / V2Ray / Sing-box 全套规则至：" + dir, LogLevel.Success);
                OpenExplorerFolder(dir);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, ex.Message, "AdobeHostsManager - 导出失败", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void LoadRulesIntoBrowserAsync()
        {
            ThreadPool.QueueUserWorkItem(delegate
            {
                List<string> domains = CoreEngine.ReadActiveHostsDomains();
                string label = "已激活 Hosts";
                if (domains.Count == 0)
                {
                    try
                    {
                        RuleList local = CoreEngine.ReadLocalList();
                        if (local != null && local.Domains != null)
                        {
                            domains = new List<string>(local.Domains);
                            label = "本地离线缓存";
                        }
                    }
                    catch { }
                }

                if (IsDisposed) return;
                BeginInvoke((MethodInvoker)delegate
                {
                    _allCachedDomains = domains;
                    FilterRuleBrowser();
                    if (_allCachedDomains.Count == 0)
                    {
                        _lblRuleCountInfo.Text = "暂无规则缓存";
                    }
                    else
                    {
                        _lblRuleCountInfo.Text = string.Format("{0}：{1} / {2} 条", label, _filteredDomains.Count, _allCachedDomains.Count);
                    }
                });
            });
        }

        private void FilterRuleBrowser()
        {
            string kw = _txtRuleSearch.InnerTextBox.Text.Trim().ToLowerInvariant();
            _filteredDomains = new List<string>(_allCachedDomains.Count);
            if (string.IsNullOrEmpty(kw))
            {
                _filteredDomains.AddRange(_allCachedDomains);
            }
            else
            {
                foreach (string d in _allCachedDomains)
                {
                    if (d.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        _filteredDomains.Add(d);
                    }
                }
            }

            _lvRulesBrowser.VirtualListSize = _filteredDomains.Count;
            _lvRulesBrowser.Invalidate();
            if (_allCachedDomains.Count > 0)
            {
                _lblRuleCountInfo.Text = string.Format("显示 {0} / 共 {1} 条", _filteredDomains.Count, _allCachedDomains.Count);
            }
        }

        // ==================== 诊断与自检回调 ====================
        private void OnRunDnsDiagnosticsClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            SetBusy(true);
            _lblHealthSummary.Text = "正在检测关键 Adobe 验证域名的实际 DNS 解析状态...";

            ThreadPool.QueueUserWorkItem(delegate
            {
                List<DnsCheckResult> results = CoreEngine.RunDnsDiagnostics();
                if (IsDisposed) return;
                BeginInvoke((MethodInvoker)delegate
                {
                    _lvDnsResults.BeginUpdate();
                    _lvDnsResults.Items.Clear();
                    int blockedCount = 0;
                    foreach (DnsCheckResult r in results)
                    {
                        if (r.IsBlocked) blockedCount++;
                        ListViewItem lvi = new ListViewItem(r.Domain);
                        lvi.UseItemStyleForSubItems = false;
                        lvi.SubItems.Add(r.InHostsFile ? "已写入" : "未写入");
                        lvi.SubItems.Add(r.ResolvedIps);
                        ListViewItem.ListViewSubItem vSub = lvi.SubItems.Add(r.Verdict);
                        vSub.ForeColor = r.IsBlocked ? TechTheme.AccentEmerald : TechTheme.AccentCrimsonHover;
                        _lvDnsResults.Items.Add(lvi);
                    }
                    _lvDnsResults.EndUpdate();

                    _lblHealthSummary.Text = string.Format("DNS 验证完成：{0}/{1} 个核心验证域名已被有效阻断。", blockedCount, results.Count);
                    AppendLog(_lblHealthSummary.Text, blockedCount == results.Count ? LogLevel.Success : LogLevel.Warning);
                    SetBusy(false);
                });
            });
        }

        private void OnProbeMirrorsClick(object sender, EventArgs e)
        {
            if (_isBusy) return;
            CliOptions opts = BuildCurrentOptions();
            SetBusy(true);
            _lblHealthSummary.Text = "正在并发探测各规则源与 CDN 镜像延迟...";

            ThreadPool.QueueUserWorkItem(delegate
            {
                List<MirrorProbeResult> results = CoreEngine.ProbeAllMirrors(opts);
                if (IsDisposed) return;
                BeginInvoke((MethodInvoker)delegate
                {
                    _lvMirrorResults.BeginUpdate();
                    _lvMirrorResults.Items.Clear();
                    int okCount = 0;
                    foreach (MirrorProbeResult m in results)
                    {
                        if (m.Reachable) okCount++;
                        ListViewItem lvi = new ListViewItem(m.Url);
                        lvi.UseItemStyleForSubItems = false;
                        lvi.SubItems.Add(m.LatencyMs + " ms");
                        lvi.SubItems.Add(m.Revision);
                        ListViewItem.ListViewSubItem stSub = lvi.SubItems.Add(m.Message);
                        stSub.ForeColor = m.Reachable ? TechTheme.AccentEmerald : TechTheme.AccentCrimsonHover;
                        _lvMirrorResults.Items.Add(lvi);
                    }
                    _lvMirrorResults.EndUpdate();

                    _lblHealthSummary.Text = string.Format("镜像测速完成：{0}/{1} 个规则源可达。", okCount, results.Count);
                    AppendLog(_lblHealthSummary.Text, okCount > 0 ? LogLevel.Success : LogLevel.Error);
                    SetBusy(false);
                });
            });
        }

        // ==================== 工具方法 ====================
        private void OpenExplorerFolder(string path)
        {
            try
            {
                if (Directory.Exists(path)) Process.Start("explorer.exe", path);
                else AppendLog("目录不存在：" + path, LogLevel.Warning);
            }
            catch (Exception ex)
            {
                AppendLog("无法打开目录：" + ex.Message, LogLevel.Error);
            }
        }

        private void OpenUrl(string url)
        {
            try
            {
                Process.Start(new ProcessStartInfo { FileName = url, UseShellExecute = true });
            }
            catch (Exception ex)
            {
                AppendLog("无法打开链接：" + ex.Message, LogLevel.Warning);
            }
        }
    }

    // ==================== 程序入口（自动识别 GUI 模式 / CLI 命令行模式） ====================
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            bool cliMode = args != null && args.Length > 0;
            if (cliMode)
            {
                foreach (string a in args)
                {
                    string k = a.TrimStart('-', '/').ToLowerInvariant();
                    if (k == "gui")
                    {
                        cliMode = false;
                        break;
                    }
                }
            }

            if (!cliMode)
            {
                return RunGuiMode();
            }

            return RunCliMode(args);
        }

        private static int RunGuiMode()
        {
            NativeMethods.EnableBestDpiAwareness();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (!CoreEngine.TestAdministrator())
            {
                string err;
                if (CoreEngine.TryInvokeSelfElevation(new string[0], out err))
                {
                    return 0;
                }
                MessageBox.Show(
                    "未授予管理员权限，程序将以只读模式打开（仅可查看状态、诊断与编辑扩展规则；如需修改 hosts、防火墙或服务，请点击右上角「管理员重启」）。",
                    "AdobeHostsManager",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information
                );
            }

            AppSettings settings = CoreEngine.LoadSettings();
            Application.Run(new MainForm(settings));
            return 0;
        }

        private static int RunCliMode(string[] args)
        {
            try { NativeMethods.AttachConsole(NativeMethods.ATTACH_PARENT_PROCESS); } catch { }
            try { Console.OutputEncoding = new UTF8Encoding(false); } catch { }
            try { Console.Title = "AdobeHostsManager"; } catch { }

            CliOptions opts;
            try
            {
                opts = ParseArgs(args);
            }
            catch (Exception ex)
            {
                WriteCliLine("参数错误：" + ex.Message, LogLevel.Error);
                return 1;
            }

            if (opts.ShowHelp)
            {
                PrintHelp();
                return 0;
            }

            if (!string.Equals(opts.Action, "Status", StringComparison.OrdinalIgnoreCase) && !CoreEngine.TestAdministrator())
            {
                string err;
                if (CoreEngine.TryInvokeSelfElevation(args, out err))
                {
                    return 0;
                }
                WriteCliLine("UAC 提权被取消或失败：" + err, LogLevel.Error);
                return 1;
            }

            RuleList fallbackList = null;
            string sourceLabel = "";
            int exitCode = 0;

            try
            {
                if (string.Equals(opts.Action, "Status", StringComparison.OrdinalIgnoreCase))
                {
                    SystemStatusSnapshot snap = CoreEngine.CollectStatusSnapshot(opts.ProxyConfigPath);
                    string localInfo = snap.LocalOffline != null
                        ? string.Format("{0} ({1} 条)", snap.LocalOffline.Revision, snap.LocalOffline.Count)
                        : "无";
                    string hostInfo = snap.Hosts.Enabled
                        ? string.Format("已启用 ({0} 条)", snap.Hosts.ActiveRuleCount)
                        : "未启用";
                    string fwRuleSummary = snap.Firewall.Scan.HasAnyExistingOrSimilar
                        ? string.Format("受管 {0} 条 / 类似 {1} 条", snap.Firewall.Scan.ManagedRuleNames.Count, snap.Firewall.Scan.SimilarExternalRules.Count)
                        : "无相关规则";
                    string fwText = string.Format("{0} ({1})", snap.Firewall.IsFullyEnabled ? "已开启" : "未完全开启", fwRuleSummary);
                    string proxyText = snap.Proxy.DetectedClientNames.Count > 0
                        ? string.Join(", ", snap.Proxy.DetectedClientNames.ToArray())
                        : "未检测到";

                    WriteCliLine(string.Format("离线列表：{0} | hosts：{1} | 防火墙：{2} | 本机代理：{3}", localInfo, hostInfo, fwText, proxyText), LogLevel.Info);
                }
                else if (string.Equals(opts.Action, "Remove", StringComparison.OrdinalIgnoreCase))
                {
                    CoreEngine.ExecuteRemove(opts, WriteCliLine);
                }
                else if (string.Equals(opts.Action, "Restore", StringComparison.OrdinalIgnoreCase))
                {
                    CoreEngine.ExecuteRestoreBackup(WriteCliLine);
                }
                else
                {
                    CoreEngine.ExecuteApply(opts, WriteCliLine, PromptFirewallCli, out fallbackList, out sourceLabel);
                }
            }
            catch (Exception ex)
            {
                exitCode = 1;
                WriteCliLine("执行失败：" + ex.Message, LogLevel.Error);
                if (!string.Equals(opts.Action, "Remove", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(opts.Action, "Restore", StringComparison.OrdinalIgnoreCase) &&
                    CoreEngine.ExportManualRuleFile(fallbackList, sourceLabel))
                {
                    WriteCliLine("已导出手动粘贴规则文件：" + CoreEngine.ManualExportFile, LogLevel.Info);
                }
            }

            return exitCode;
        }

        private static bool PromptFirewallCli(FirewallStatusInfo status)
        {
            Console.WriteLine();
            WriteCliLine("[提示] 检测到防火墙中存在 Adobe 拦截规则，但 Windows 防火墙未完全开启。", LogLevel.Warning);
            while (true)
            {
                Console.Write("是否立即开启 Windows 防火墙并更新最新拦截规则？请输入 yes 或 no（按回车确认）：");
                string input = Console.ReadLine();
                if (input == null) return false;
                string trimmed = input.Trim().ToLowerInvariant();
                if (trimmed == "yes" || trimmed == "y") return true;
                if (trimmed == "no" || trimmed == "n") return false;
                WriteCliLine("输入无效，请输入 yes 或 no 后按回车。", LogLevel.Warning);
            }
        }

        private static void WriteCliLine(string text, LogLevel level)
        {
            ConsoleColor prev = Console.ForegroundColor;
            try
            {
                switch (level)
                {
                    case LogLevel.Success: Console.ForegroundColor = ConsoleColor.Green; break;
                    case LogLevel.Info: Console.ForegroundColor = ConsoleColor.Cyan; break;
                    case LogLevel.Warning: Console.ForegroundColor = ConsoleColor.Yellow; break;
                    case LogLevel.Error: Console.ForegroundColor = ConsoleColor.Red; break;
                    default: Console.ForegroundColor = ConsoleColor.Gray; break;
                }
                Console.WriteLine(text);
            }
            catch { }
            finally
            {
                try { Console.ForegroundColor = prev; } catch { }
            }
        }

        private static CliOptions ParseArgs(string[] args)
        {
            CliOptions opts = new CliOptions();
            bool customUrlsProvided = false;

            for (int i = 0; i < args.Length; i++)
            {
                string key = args[i].TrimStart('-', '/').ToLowerInvariant();
                switch (key)
                {
                    case "h":
                    case "help":
                    case "?":
                        opts.ShowHelp = true;
                        break;

                    case "gui":
                        opts.ForceGui = true;
                        break;

                    case "action":
                        if (i + 1 >= args.Length) throw new ArgumentException("参数 -Action 缺少值（Apply | Remove | Restore | Status）。");
                        string act = args[++i];
                        if (string.Equals(act, "Apply", StringComparison.OrdinalIgnoreCase)) opts.Action = "Apply";
                        else if (string.Equals(act, "Remove", StringComparison.OrdinalIgnoreCase)) opts.Action = "Remove";
                        else if (string.Equals(act, "Restore", StringComparison.OrdinalIgnoreCase)) opts.Action = "Restore";
                        else if (string.Equals(act, "Status", StringComparison.OrdinalIgnoreCase)) opts.Action = "Status";
                        else throw new ArgumentException("无效的 -Action 参数值：" + act);
                        break;

                    case "proxymode":
                        if (i + 1 >= args.Length) throw new ArgumentException("参数 -ProxyMode 缺少值（Auto | None | Clash | V2Ray | All）。");
                        string pm = args[++i];
                        if (string.Equals(pm, "Auto", StringComparison.OrdinalIgnoreCase)) opts.ProxyMode = "Auto";
                        else if (string.Equals(pm, "None", StringComparison.OrdinalIgnoreCase)) opts.ProxyMode = "None";
                        else if (string.Equals(pm, "Clash", StringComparison.OrdinalIgnoreCase)) opts.ProxyMode = "Clash";
                        else if (string.Equals(pm, "V2Ray", StringComparison.OrdinalIgnoreCase)) opts.ProxyMode = "V2Ray";
                        else if (string.Equals(pm, "All", StringComparison.OrdinalIgnoreCase)) opts.ProxyMode = "All";
                        else throw new ArgumentException("无效的 -ProxyMode 参数值：" + pm);
                        break;

                    case "firewallmode":
                        if (i + 1 >= args.Length) throw new ArgumentException("参数 -FirewallMode 缺少值（Auto | Force | Skip）。");
                        string fm = args[++i];
                        if (string.Equals(fm, "Auto", StringComparison.OrdinalIgnoreCase)) opts.FirewallMode = "Auto";
                        else if (string.Equals(fm, "Force", StringComparison.OrdinalIgnoreCase)) opts.FirewallMode = "Force";
                        else if (string.Equals(fm, "Skip", StringComparison.OrdinalIgnoreCase)) opts.FirewallMode = "Skip";
                        else throw new ArgumentException("无效的 -FirewallMode 参数值：" + fm);
                        break;

                    case "proxyconfigpath":
                        if (i + 1 >= args.Length) throw new ArgumentException("参数 -ProxyConfigPath 缺少文件路径。");
                        opts.ProxyConfigPath = args[++i];
                        break;

                    case "offlineonly":
                        opts.OfflineOnly = true;
                        break;

                    case "disableags":
                        opts.DisableAgs = true;
                        break;

                    case "sourceurl":
                        if (i + 1 >= args.Length) throw new ArgumentException("参数 -SourceUrl 缺少 URL。");
                        if (!customUrlsProvided)
                        {
                            opts.SourceUrls.Clear();
                            customUrlsProvided = true;
                        }
                        string[] parts = args[++i].Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                        foreach (string u in parts)
                        {
                            string trimmed = u.Trim();
                            if (!string.IsNullOrEmpty(trimmed)) opts.SourceUrls.Add(trimmed);
                        }
                        break;

                    case "proxy":
                        if (i + 1 >= args.Length) throw new ArgumentException("参数 -Proxy 缺少代理地址。");
                        opts.Proxy = args[++i];
                        break;

                    case "nopause":
                        opts.NoPause = true;
                        break;

                    default:
                        throw new ArgumentException("未知参数：" + args[i]);
                }
            }

            return opts;
        }

        private static void PrintHelp()
        {
            Console.WriteLine("AdobeHostsManager 1.1");
            Console.WriteLine("作者：@空影メイオウ SORAKAGEMEIOU");
            Console.WriteLine();
            Console.WriteLine("直接双击运行打开图形界面；带命令行参数运行时自动切换至命令行模式：");
            Console.WriteLine("  AdobeHostsManager.exe -Action Apply|Remove|Restore|Status");
            Console.WriteLine("  AdobeHostsManager.exe -FirewallMode Auto|Force|Skip");
            Console.WriteLine("  AdobeHostsManager.exe -ProxyMode Auto|Clash|V2Ray|All|None");
            Console.WriteLine("  AdobeHostsManager.exe -Proxy \"http://127.0.0.1:7890\"");
            Console.WriteLine("  AdobeHostsManager.exe -OfflineOnly -DisableAgs -NoPause");
        }
    }
}
