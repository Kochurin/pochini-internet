using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace PochiniInternet
{
    /// <summary>Единственное место, где программа что-то меняет. Прежнее значение сначала пишется в файл</summary>
    public class Fixer
    {
        public const string InternetKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        readonly string key, envKey, file;

        public Fixer(string key = InternetKey, string envKey = "Environment", string file = null)
        {
            this.key = key; this.envKey = envKey;
            this.file = file ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PochiniInternet", "backup.txt");
        }

        public bool HasBackup { get { return File.Exists(file); } }

        void Remember(string what, string value)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file));
            File.AppendAllText(file, what + "\t" + Convert.ToBase64String(Encoding.UTF8.GetBytes(value)) + "\n");
        }

        /// <returns>Что не получилось, пустой список: всё починено</returns>
        public List<string> Apply(IEnumerable<Finding> list)
        {
            var failed = new List<string>();
            var admin = new List<string>();
            foreach (var f in list.Where(x => x.Fix != null))
            {
                try
                {
                    if (f.Fix == "proxy") { Remember("proxy", "1"); Set(key, "ProxyEnable", 0); Notify(); }
                    else if (f.Fix == "pac") { Remember("pac", Get(key, "AutoConfigURL")); Set(key, "AutoConfigURL", null); Notify(); }
                    else if (f.Fix.StartsWith("env:")) { var n = f.Fix.Substring(4); Remember(f.Fix, Get(envKey, n)); Set(envKey, n, null); NotifyEnv(); }
                    else if (f.Fix == "winhttp") { Remember("winhttp", Probe.WinHttpProxy() ?? ""); admin.Add(f.Fix); }
                    else if (f.Fix.StartsWith("dns:")) { Remember(f.Fix, string.Join(",", DnsOf(int.Parse(f.Fix.Substring(4))))); admin.Add(f.Fix); }
                    else if (f.Fix == "clock") admin.Add(f.Fix);
                }
                catch (Exception e) { failed.Add(f.Title + ": " + e.Message); }
            }
            if (admin.Count > 0 && !Elevate(admin)) failed.Add("Часть настроек меняется только с разрешения Windows. Нажмите «Да» в её окне");
            return failed;
        }

        public List<string> Undo()
        {
            var failed = new List<string>();
            var admin = new List<string>();
            var lines = File.ReadAllLines(file).Reverse().ToList();
            foreach (var l in lines)
            {
                var p = l.Split('\t');
                if (p.Length != 2) continue;
                var v = Encoding.UTF8.GetString(Convert.FromBase64String(p[1]));
                if (p[0] == "proxy") Set(key, "ProxyEnable", 1);
                else if (p[0] == "pac") Set(key, "AutoConfigURL", v);
                else if (p[0].StartsWith("env:")) Set(envKey, p[0].Substring(4), v);
                else if (p[0] == "winhttp" && v != "") admin.Add("undo-winhttp:" + v);
                else if (p[0].StartsWith("dns:") && v != "") admin.Add("undo-" + p[0] + ":" + v);
            }
            Notify(); NotifyEnv();
            if (admin.Count > 0 && !Elevate(admin)) { failed.Add("Без разрешения Windows вернулась только часть настроек"); return failed; }
            File.Delete(file);
            return failed;
        }

        static IEnumerable<string> DnsOf(int index)
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            {
                try { if (n.GetIPProperties().GetIPv4Properties().Index == index) return Probe.StaticDns(n.Id); }
                catch (NetworkInformationException) { }
            }
            return new string[0];
        }

        static string Get(string k, string name) { using (var r = Registry.CurrentUser.OpenSubKey(k)) return r == null ? "" : r.GetValue(name, "", RegistryValueOptions.DoNotExpandEnvironmentNames) as string ?? ""; }

        static void Set(string k, string name, object v)
        {
            using (var r = Registry.CurrentUser.CreateSubKey(k)) { if (v == null) r.DeleteValue(name, false); else r.SetValue(name, v); }
        }

        // ---- часть с правами администратора: та же программа, запущенная отдельно
        static bool Elevate(List<string> jobs)
        {
            try
            {
                var s = new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "--do " + string.Join(" ", jobs.Select(j => "\"" + j + "\""))) { Verb = "runas", UseShellExecute = true };
                using (var p = Process.Start(s)) { p.WaitForExit(); return p.ExitCode == 0; }
            }
            catch (Win32Exception) { return false; }   // в окне Windows нажали «Нет»
        }

        /// <summary>Превращает задание в аргументы netsh. Непонятное задание даёт null, ничего лишнего с правами администратора не запустить</summary>
        public static List<string> Netsh(string job)
        {
            Match m;
            if (job == "winhttp") return new List<string> { "winhttp reset proxy" };
            if ((m = Regex.Match(job, @"^undo-winhttp:([\w.:;=/\[\]-]{3,300})$")).Success) return new List<string> { "winhttp set proxy " + m.Groups[1].Value };
            if ((m = Regex.Match(job, @"^dns:(\d{1,6})$")).Success) return new List<string> { "interface ipv4 set dnsservers name=" + m.Groups[1].Value + " source=dhcp" };
            if ((m = Regex.Match(job, @"^undo-dns:(\d{1,6}):([\d.,]+)$")).Success)
            {
                IPAddress ip;
                var ips = m.Groups[2].Value.Split(',');
                if (!ips.All(x => IPAddress.TryParse(x, out ip) && x.Split('.').Length == 4)) return null;
                return ips.Select((x, i) => i == 0
                    ? "interface ipv4 set dnsservers name=" + m.Groups[1].Value + " source=static address=" + x + " validate=no"
                    : "interface ipv4 add dnsservers name=" + m.Groups[1].Value + " address=" + x + " index=" + (i + 1) + " validate=no").ToList();
            }
            return null;
        }

        public static int RunElevated(string[] jobs)
        {
            bool ok = true;
            foreach (var j in jobs)
            {
                if (j == "clock") { ok &= FixClock(); continue; }
                var cmds = Netsh(j);
                if (cmds == null) { ok = false; continue; }
                foreach (var c in cmds)
                    using (var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"), c) { UseShellExecute = false, CreateNoWindow = true })) { p.WaitForExit(); ok &= p.ExitCode == 0; }
            }
            return ok ? 0 : 1;
        }

        static bool FixClock()
        {
            var off = Probe.ClockOffset();
            if (off == null) return false;
            var t = DateTime.UtcNow.AddSeconds(off.Value);
            var s = new SystemTime { Year = (ushort)t.Year, Month = (ushort)t.Month, Day = (ushort)t.Day, Hour = (ushort)t.Hour, Minute = (ushort)t.Minute, Second = (ushort)t.Second, Ms = (ushort)t.Millisecond };
            return SetSystemTime(ref s);
        }

        [StructLayout(LayoutKind.Sequential)] struct SystemTime { public ushort Year, Month, DayOfWeek, Day, Hour, Minute, Second, Ms; }
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetSystemTime(ref SystemTime t);
        [DllImport("wininet.dll")] static extern bool InternetSetOption(IntPtr h, int option, IntPtr buf, int len);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SendMessageTimeout(IntPtr w, uint msg, UIntPtr wp, string lp, uint flags, uint ms, out UIntPtr res);

        void Notify() { if (key == InternetKey) { InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); } }
        void NotifyEnv() { UIntPtr r; if (envKey == "Environment") SendMessageTimeout((IntPtr)0xffff, 0x1A, UIntPtr.Zero, "Environment", 2, 1000, out r); }
    }
}
