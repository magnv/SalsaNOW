using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace SalsaNOW
{
    // Logs why the desktop does not come up: what the GFN image looks like, what StartDesktop.exe and explorer.exe do,
    // which shell windows exist, and what Windows logged about crashes or blocked programs. Logging only; changes nothing.
    internal static class DesktopDiagnostics
    {
        private const int MaxLauncherWatches = 5;
        private const int MaxExplorerEvents = 40;
        private static readonly TimeSpan ExplorerWatchLength = TimeSpan.FromMinutes(3);

        private static readonly object Sync = new object();
        private static int launcherWatches;
        private static bool explorerWatchStarted;
        private static int notAvailableCount;
        private static string lastWindowState;

        private static readonly KeyValuePair<string, string>[] ShellClasses =
        {
            new KeyValuePair<string, string>("DesktopWallpaper", "{C2CF3110-460E-4FC1-B9D0-8A1C0C9CC4BD}"),
            new KeyValuePair<string, string>("ShellWindows", "{9BA05972-F6A8-11CF-A442-00A0C90A8F39}"),
            new KeyValuePair<string, string>("ImmersiveShell", "{C2F03A33-21F5-47FA-B4BB-156362A2F239}"),
            new KeyValuePair<string, string>("ShellDesktop", "{00021400-0000-0000-C000-000000000046}"),
        };

        // Once, before the desktop app is started.
        public static void LogEnvironment(string exePath, string appDir)
        {
            try
            {
                Log("OS: " + DescribeOs());

                string marker = Path.Combine(appDir, ".version");
                string version = File.Exists(marker) ? File.ReadAllText(marker).Trim() : "(no .version)";
                Log("Desktop app " + exePath + (File.Exists(exePath) ? " exists" : " is MISSING") + ", version " + version + ".");

                Log("Winlogon Shell: HKCU=" + ReadValue(RegistryHive.CurrentUser, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell")
                    + ", HKLM=" + ReadValue(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "Shell"));

                Log("Explorer policies: HKCU {" + DescribeValues(RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer")
                    + "}, HKLM {" + DescribeValues(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer") + "}");

                Log("explorer.exe IFEO: {" + DescribeValues(RegistryHive.LocalMachine,
                    @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\explorer.exe") + "}");

                Log("AppLocker: " + DescribeSubKeys(RegistryHive.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\SrpV2")
                    + ", SRP: " + DescribeSubKeys(RegistryHive.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"));

                foreach (var shellClass in ShellClasses)
                    Log("COM " + shellClass.Key + " " + shellClass.Value + ": " + DescribeClass(shellClass.Value));
            }
            catch (Exception ex)
            {
                Log("Environment check failed: " + ex.Message);
            }
        }

        // After each start of the desktop app. Logs the launcher's exit code and every explorer.exe that starts or exits.
        public static void WatchStart(Process launcher, string exePath)
        {
            try
            {
                StartExplorerWatch();

                if (launcher == null)
                {
                    Log("Starting " + Path.GetFileName(exePath) + " returned no process.");
                    return;
                }

                int watch;
                lock (Sync)
                    watch = ++launcherWatches;

                if (watch > MaxLauncherWatches)
                {
                    if (watch == MaxLauncherWatches + 1)
                        Log("Further starts of " + Path.GetFileName(exePath) + " are not watched.");
                    launcher.Dispose();
                    return;
                }

                int pid = launcher.Id;
                Log(Path.GetFileName(exePath) + " started, PID " + pid + ".");
                _ = Task.Run(() => WatchLauncher(launcher, pid, exePath));
            }
            catch (Exception ex)
            {
                Log("Start watch failed: " + ex.Message);
            }
        }

        // Each time the desktop is found missing. Window state is logged when it changes; event logs on the
        // 1st and 12th miss (about 5 seconds and 1 minute in).
        public static void LogDesktopNotAvailable()
        {
            try
            {
                int count;
                lock (Sync)
                    count = ++notAvailableCount;

                string state = DescribeShellWindows() + " | explorer.exe: " + DescribeExplorerProcesses();
                bool changed;
                lock (Sync)
                {
                    changed = state != lastWindowState;
                    lastWindowState = state;
                }

                if (changed || count == 1)
                    Log("Desktop state (miss " + count + "): " + state);

                if (count == 1 || count == 12)
                    LogEvents();
            }
            catch (Exception ex)
            {
                Log("Desktop state check failed: " + ex.Message);
            }
        }

        private static async Task WatchLauncher(Process launcher, int pid, string exePath)
        {
            try
            {
                DateTime started = DateTime.UtcNow;
                bool exited = await Task.Run(() => launcher.WaitForExit(30000));
                if (!exited)
                {
                    Log(Path.GetFileName(exePath) + " PID " + pid + " still running after 30 s.");
                    return;
                }

                double seconds = (DateTime.UtcNow - started).TotalSeconds;
                Log(Path.GetFileName(exePath) + " PID " + pid + " exited after " + seconds.ToString("0.0") + " s, exit code "
                    + DescribeExitCode(unchecked((uint)launcher.ExitCode)) + ".");
            }
            catch (Exception ex)
            {
                Log("Launcher watch failed for PID " + pid + ": " + ex.Message);
            }
            finally
            {
                launcher.Dispose();
            }
        }

        private static void StartExplorerWatch()
        {
            lock (Sync)
            {
                if (explorerWatchStarted)
                    return;
                explorerWatchStarted = true;
            }

            _ = Task.Run(() => WatchExplorerAsync());
        }

        private sealed class WatchedProcess
        {
            public IntPtr Handle;
            public DateTime Seen;
            public string Path;
        }

        // Holds a handle to every explorer.exe it sees so the exit code can still be read after the process is gone.
        private static async Task WatchExplorerAsync()
        {
            var watched = new Dictionary<int, WatchedProcess>();
            var finished = new HashSet<int>();
            int events = 0;
            DateTime end = DateTime.UtcNow + ExplorerWatchLength;

            try
            {
                while (DateTime.UtcNow < end && events < MaxExplorerEvents)
                {
                    foreach (int pid in ExplorerPids())
                    {
                        if (watched.ContainsKey(pid) || finished.Contains(pid))
                            continue;

                        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);
                        int openError = handle == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
                        string path = QueryImagePath(pid);
                        watched[pid] = new WatchedProcess { Handle = handle, Seen = DateTime.UtcNow, Path = path };
                        Log("explorer.exe PID " + pid + " seen, " + (path ?? "path unknown")
                            + (handle == IntPtr.Zero ? ", cannot open it (error " + openError + ")" : "") + ".");
                        events++;
                    }

                    foreach (int pid in watched.Keys.ToList())
                    {
                        WatchedProcess process = watched[pid];
                        if (process.Handle == IntPtr.Zero || WaitForSingleObject(process.Handle, 0) != WAIT_OBJECT_0)
                            continue;

                        uint code;
                        string exit = GetExitCodeProcess(process.Handle, out code) ? DescribeExitCode(code) : "unknown";
                        double seconds = (DateTime.UtcNow - process.Seen).TotalSeconds;
                        Log("explorer.exe PID " + pid + " exited about " + seconds.ToString("0.0") + " s after it was seen, exit code " + exit + ".");
                        CloseHandle(process.Handle);
                        watched.Remove(pid);
                        finished.Add(pid);
                        events++;
                    }

                    await Task.Delay(250);
                }

                Log(events >= MaxExplorerEvents
                    ? "explorer.exe watch stopped after " + MaxExplorerEvents + " events."
                    : "explorer.exe watch finished. Still running: " + (watched.Count == 0 ? "none" : string.Join(", ", watched.Keys)) + ".");
            }
            catch (Exception ex)
            {
                Log("explorer.exe watch failed: " + ex.Message);
            }
            finally
            {
                foreach (WatchedProcess process in watched.Values)
                    if (process.Handle != IntPtr.Zero)
                        CloseHandle(process.Handle);
            }
        }

        private static List<int> ExplorerPids()
        {
            var pids = new List<int>();
            foreach (Process process in Process.GetProcessesByName("explorer"))
            {
                pids.Add(process.Id);
                process.Dispose();
            }
            return pids;
        }

        private static string DescribeExplorerProcesses()
        {
            List<int> pids = ExplorerPids();
            if (pids.Count == 0)
                return "none";
            return string.Join(", ", pids.Select(pid => pid + " (" + (QueryImagePath(pid) ?? "path unknown") + ")"));
        }

        private static string DescribeShellWindows()
        {
            var parts = new List<string>();
            foreach (string className in new[] { "Progman", "Shell_TrayWnd", "WorkerW" })
            {
                IntPtr window = NativeMethods.FindWindow(className, null);
                if (window == IntPtr.Zero)
                {
                    parts.Add(className + " missing");
                    continue;
                }

                uint pid;
                NativeMethods.GetWindowThreadProcessId(window, out pid);
                parts.Add(className + " " + (IsWindowVisible(window) ? "visible" : "hidden") + ", owner " + DescribePid((int)pid));
            }
            IntPtr shell = GetShellWindow();
            if (shell == IntPtr.Zero)
            {
                parts.Add("shell window none");
            }
            else
            {
                uint shellPid;
                NativeMethods.GetWindowThreadProcessId(shell, out shellPid);
                parts.Add("shell window owner " + DescribePid((int)shellPid));
            }

            return string.Join("; ", parts);
        }

        private static string DescribePid(int pid)
        {
            string path = QueryImagePath(pid);
            return pid + " (" + (path != null ? Path.GetFileName(path) : "unknown") + ")";
        }

        private static void LogEvents()
        {
            DateTime since = Process.GetCurrentProcess().StartTime.ToUniversalTime().AddMinutes(-2);
            string time = "TimeCreated[@SystemTime>='" + since.ToString("yyyy-MM-ddTHH:mm:ss.fffZ") + "']";

            LogEvents("Application", "*[System[(EventID=1000 or EventID=1002 or EventID=1026) and " + time + "]]");
            LogEvents("Microsoft-Windows-AppLocker/EXE and DLL", "*[System[(EventID=8004 or EventID=8007) and " + time + "]]");
            LogEvents("Microsoft-Windows-CodeIntegrity/Operational", "*[System[(EventID=3033 or EventID=3077) and " + time + "]]");
        }

        private static void LogEvents(string logName, string xpath)
        {
            try
            {
                var query = new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = true };
                int shown = 0;
                using (var reader = new EventLogReader(query))
                {
                    for (EventRecord record = reader.ReadEvent(); record != null && shown < 6; record = reader.ReadEvent())
                    {
                        using (record)
                        {
                            string text = SafeDescription(record);
                            Log("Event " + logName + " " + record.Id + " at " + (record.TimeCreated?.ToString("HH:mm:ss") ?? "?") + ": " + text);
                            shown++;
                        }
                    }
                }

                if (shown == 0)
                    Log("Event " + logName + ": nothing since SalsaNOW started.");
            }
            catch (EventLogNotFoundException)
            {
                Log("Event " + logName + ": log not found.");
            }
            catch (UnauthorizedAccessException)
            {
                Log("Event " + logName + ": access denied.");
            }
            catch (Exception ex)
            {
                Log("Event " + logName + ": " + ex.Message);
            }
        }

        private static string SafeDescription(EventRecord record)
        {
            string text = null;
            try { text = record.FormatDescription(); } catch { }

            if (string.IsNullOrEmpty(text))
            {
                try { text = string.Join(" | ", record.Properties.Select(p => Convert.ToString(p.Value))); } catch { }
            }

            text = (text ?? "(no description)").Replace("\r", " ").Replace("\n", " ");
            while (text.Contains("  "))
                text = text.Replace("  ", " ");
            return text.Length > 400 ? text.Substring(0, 400) + "..." : text;
        }

        private static string DescribeOs()
        {
            const string key = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
            return ReadValue(RegistryHive.LocalMachine, key, "ProductName") + " "
                + ReadValue(RegistryHive.LocalMachine, key, "DisplayVersion") + ", build "
                + ReadValue(RegistryHive.LocalMachine, key, "CurrentBuild") + "."
                + ReadValue(RegistryHive.LocalMachine, key, "UBR") + ", "
                + ReadValue(RegistryHive.LocalMachine, key, "BuildLabEx");
        }

        private static string DescribeClass(string clsid)
        {
            var parts = new List<string>();
            foreach (var place in new[]
            {
                new KeyValuePair<RegistryHive, string>(RegistryHive.CurrentUser, @"Software\Classes\CLSID\" + clsid),
                new KeyValuePair<RegistryHive, string>(RegistryHive.LocalMachine, @"SOFTWARE\Classes\CLSID\" + clsid),
            })
            {
                string hive = place.Key == RegistryHive.CurrentUser ? "HKCU" : "HKLM";
                using (RegistryKey key = OpenKey(place.Key, place.Value))
                {
                    if (key == null)
                    {
                        parts.Add(hive + " missing");
                        continue;
                    }

                    var servers = new List<string>();
                    foreach (string server in new[] { "InprocServer32", "LocalServer32" })
                    {
                        using (RegistryKey sub = key.OpenSubKey(server))
                        {
                            if (sub != null)
                                servers.Add(server + "=" + (Convert.ToString(sub.GetValue("")) ?? ""));
                        }
                    }

                    string appId = Convert.ToString(key.GetValue("AppID"));
                    if (!string.IsNullOrEmpty(appId))
                        servers.Add("AppID=" + appId);

                    parts.Add(hive + " " + (servers.Count == 0 ? "present, no server" : string.Join(", ", servers)));
                }
            }
            return string.Join("; ", parts);
        }

        private static string ReadValue(RegistryHive hive, string path, string name)
        {
            try
            {
                using (RegistryKey key = OpenKey(hive, path))
                {
                    object value = key?.GetValue(name);
                    return value == null ? "(not set)" : Convert.ToString(value);
                }
            }
            catch (Exception ex)
            {
                return "(" + ex.Message + ")";
            }
        }

        private static string DescribeValues(RegistryHive hive, string path)
        {
            try
            {
                using (RegistryKey key = OpenKey(hive, path))
                {
                    if (key == null)
                        return "no key";
                    string[] names = key.GetValueNames();
                    if (names.Length == 0)
                        return "empty";
                    return string.Join(", ", names.Select(n => (n.Length == 0 ? "(default)" : n) + "=" + Convert.ToString(key.GetValue(n))));
                }
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }

        private static string DescribeSubKeys(RegistryHive hive, string path)
        {
            try
            {
                using (RegistryKey key = OpenKey(hive, path))
                {
                    if (key == null)
                        return "no key";
                    string[] names = key.GetSubKeyNames();
                    return names.Length == 0 ? "key, no rules" : string.Join(", ", names);
                }
            }
            catch (Exception ex)
            {
                return ex.Message;
            }
        }

        private static RegistryKey OpenKey(RegistryHive hive, string path)
        {
            using (RegistryKey root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64))
                return root.OpenSubKey(path);
        }

        private static string DescribeExitCode(uint code)
        {
            string hex = "0x" + code.ToString("X8");
            switch (code)
            {
                case 0: return "0";
                case 1: return "1";
                case 0xC0000005: return hex + " (access violation)";
                case 0xC0000022: return hex + " (access denied)";
                case 0xC0000135: return hex + " (DLL not found)";
                case 0xC0000139: return hex + " (entry point not found)";
                case 0xC0000142: return hex + " (DLL init failed)";
                case 0xC0000409: return hex + " (stack buffer overrun / fail fast)";
                case 0xC000041D: return hex + " (unhandled exception in callback)";
                case 0xC0000374: return hex + " (heap corruption)";
                case 0xC0000417: return hex + " (invalid CRT parameter)";
                case 0x40010004: return hex + " (terminated by debugger)";
                default: return code < 0x10000 ? code + " (" + hex + ")" : hex;
            }
        }

        private static void Log(string message)
        {
            SalsaLogger.Info("[Desktop diag] " + message);
        }

        private static string QueryImagePath(int pid)
        {
            IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (handle == IntPtr.Zero)
                return null;
            try
            {
                var buffer = new StringBuilder(1024);
                int size = buffer.Capacity;
                return QueryFullProcessImageName(handle, 0, buffer, ref size) ? buffer.ToString(0, size) : null;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        private const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        private const int SYNCHRONIZE = 0x00100000;
        private const uint WAIT_OBJECT_0 = 0;

        [DllImport("user32.dll")]
        private static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern IntPtr GetShellWindow();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(int access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);
    }
}
