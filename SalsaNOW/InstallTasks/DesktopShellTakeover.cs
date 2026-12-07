using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace SalsaNOW
{
    // GFN's own shell (ShellAppRuntime.exe) can hold the desktop window (Progman / the shell window). While it does,
    // explorer.exe hands off to it and exits instead of becoming the desktop. This frees the desktop for Explorer:
    // first by asking that window to close, then, when allowed, by ending the process that owns it.
    internal static class DesktopShellTakeover
    {
        private const int MaxKills = 3;
        private const string UserWinlogonKey = @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon";

        private static readonly object Sync = new object();
        private static int kills;
        private static bool killLimitLogged;
        private static bool userShellSet;

        private static readonly HashSet<string> NeverEnd = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "explorer", "csrss", "winlogon", "dwm", "lsass", "services", "svchost", "smss", "wininit",
            "System", "Idle", "fontdrvhost", "ctfmon", "sihost", "StartDesktop"
        };

        private sealed class ForeignWindow
        {
            public IntPtr Handle;
            public string Kind;
            public int Pid;
            public string Name;
        }

        // allowEnd: also end the owning process if asking its window to close did not free the desktop.
        public static void FreeDesktop(bool allowEnd)
        {
            try
            {
                SetUserShellToExplorer();

                List<ForeignWindow> foreign = FindForeignShellWindows();
                if (foreign.Count == 0)
                    return;

                foreach (ForeignWindow window in foreign)
                {
                    Log(window.Kind + " window is owned by " + window.Name + " PID " + window.Pid + ". Asking it to close.");
                    NativeMethods.PostMessage(window.Handle, (uint)NativeMethods.WM_CLOSE, IntPtr.Zero, IntPtr.Zero);
                }

                if (WaitUntil(() => FindForeignShellWindows().Count == 0, 2000))
                {
                    Log("The desktop window closed. Explorer can take the desktop.");
                    return;
                }

                List<ForeignWindow> remaining = FindForeignShellWindows();
                Log("The desktop window is still open: " + Describe(remaining) + ".");

                if (!allowEnd)
                    return;

                foreach (int pid in remaining.Select(w => w.Pid).Distinct())
                    EndOwner(pid, remaining.First(w => w.Pid == pid).Name);

                if (WaitUntil(() => FindForeignShellWindows().Count == 0, 2000))
                    Log("The desktop is free. Explorer can take the desktop.");
                else
                    Log("The desktop window is still held: " + Describe(FindForeignShellWindows()) + ".");
            }
            catch (Exception ex)
            {
                Log("Freeing the desktop failed: " + ex.Message);
            }
        }

        // Called once Explorer owns the desktop: the per-user shell value is only needed while Explorer starts.
        public static void DesktopIsAvailable()
        {
            lock (Sync)
            {
                if (!userShellSet)
                    return;
                userShellSet = false;
            }

            try
            {
                using (RegistryKey key = Registry.CurrentUser.OpenSubKey(UserWinlogonKey, true))
                    key?.DeleteValue("Shell", false);
                Log("Removed the per-user Shell value again.");
            }
            catch (Exception ex)
            {
                Log("Could not remove the per-user Shell value: " + ex.Message);
            }
        }

        // Explorer only becomes the desktop when it is the configured shell. GFN configures ShellAppRuntime.exe
        // in HKLM; the per-user value overrides it for this user.
        private static void SetUserShellToExplorer()
        {
            lock (Sync)
            {
                if (userShellSet)
                    return;
            }

            try
            {
                string machineShell;
                using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"))
                    machineShell = Convert.ToString(key?.GetValue("Shell"));

                if (string.IsNullOrEmpty(machineShell) || machineShell.Trim().StartsWith("explorer", StringComparison.OrdinalIgnoreCase))
                    return;

                using (RegistryKey key = Registry.CurrentUser.CreateSubKey(UserWinlogonKey))
                {
                    string current = Convert.ToString(key?.GetValue("Shell"));
                    if (!string.IsNullOrEmpty(current) && !current.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
                        return; // the user set one themselves: leave it

                    // explorer.exe already there is ours, left over from a saved registry backup.
                    key?.SetValue("Shell", "explorer.exe", RegistryValueKind.String);
                }

                lock (Sync)
                    userShellSet = true;
                Log("Shell is " + machineShell + ". Set the per-user Shell value to explorer.exe until the desktop is up.");
            }
            catch (Exception ex)
            {
                Log("Could not set the per-user Shell value: " + ex.Message);
            }
        }

        private static void EndOwner(int pid, string name)
        {
            lock (Sync)
            {
                if (kills >= MaxKills)
                {
                    if (!killLimitLogged)
                        Log("Ended the desktop owner " + MaxKills + " times already. Not ending it again.");
                    killLimitLogged = true;
                    return;
                }
            }

            if (pid == Process.GetCurrentProcess().Id || NeverEnd.Contains(name))
            {
                Log("Not ending " + name + " PID " + pid + ".");
                return;
            }

            try
            {
                using (Process process = Process.GetProcessById(pid))
                {
                    process.Kill();
                    bool exited = process.WaitForExit(3000);
                    lock (Sync)
                        kills++;
                    Log("Ended " + name + " PID " + pid + (exited ? "." : ", but it has not exited yet."));
                }
            }
            catch (Exception ex)
            {
                Log("Could not end " + name + " PID " + pid + ": " + ex.Message);
                return;
            }

            // Tells us whether GFN starts its shell again.
            Thread.Sleep(1000);
            Process[] again = Process.GetProcessesByName(name);
            try
            {
                if (again.Length > 0)
                    Log(name + " is running again: PID " + string.Join(", ", again.Select(p => p.Id)) + ".");
            }
            finally
            {
                foreach (Process process in again)
                    process.Dispose();
            }
        }

        // The Progman windows and the shell window that belong to a process other than explorer.exe.
        private static List<ForeignWindow> FindForeignShellWindows()
        {
            var result = new List<ForeignWindow>();
            var seen = new HashSet<IntPtr>();

            foreach (IntPtr window in DesktopInstaller.FindTopLevelWindows("Progman"))
                AddIfForeign(result, seen, window, "Progman");

            IntPtr shell = GetShellWindow();
            if (shell != IntPtr.Zero)
                AddIfForeign(result, seen, shell, "Shell");

            return result;
        }

        private static void AddIfForeign(List<ForeignWindow> result, HashSet<IntPtr> seen, IntPtr window, string kind)
        {
            if (!seen.Add(window))
                return;

            uint pid;
            NativeMethods.GetWindowThreadProcessId(window, out pid);
            string name = ProcessName((int)pid);
            if (string.Equals(name, "explorer", StringComparison.OrdinalIgnoreCase))
                return;

            result.Add(new ForeignWindow { Handle = window, Kind = kind, Pid = (int)pid, Name = name ?? "unknown" });
        }

        private static string ProcessName(int pid)
        {
            try
            {
                using (Process process = Process.GetProcessById(pid))
                    return process.ProcessName;
            }
            catch
            {
                return null;
            }
        }

        private static string Describe(List<ForeignWindow> windows)
        {
            return windows.Count == 0
                ? "none"
                : string.Join(", ", windows.Select(w => w.Kind + " (" + w.Name + " PID " + w.Pid + ")"));
        }

        private static bool WaitUntil(Func<bool> condition, int milliseconds)
        {
            DateTime end = DateTime.UtcNow.AddMilliseconds(milliseconds);
            while (true)
            {
                if (condition())
                    return true;
                if (DateTime.UtcNow >= end)
                    return false;
                Thread.Sleep(100);
            }
        }

        private static void Log(string message)
        {
            SalsaLogger.Info("[Desktop takeover] " + message);
        }

        [DllImport("user32.dll")]
        private static extern IntPtr GetShellWindow();
    }
}
