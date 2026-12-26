using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.Win32;

namespace PochiniInternet
{
    /// <summary>PochiniInternet.exe --test log.txt. Настоящие настройки Windows не трогает: реестр берёт отдельный раздел</summary>
    public static class Tests
    {
        static StringBuilder log; static int bad;
        static void Is(bool ok, string name) { log.AppendLine((ok ? "ok    " : "FAIL  ") + name); if (!ok) bad++; }

        static ProxyRef Dead(string v = "127.0.0.1:2080") { return new ProxyRef { Name = "x", Value = v, Local = true }; }

        public static Facts Scene(string s)
        {
            var home = new Adapter { Index = 7, Name = "Ethernet" };
            var tun = new Adapter { Index = 9, Name = "wintun", Virtual = true };
            var f = new Facts { Adapters = { home } };
            switch (s)
            {
                case "proxy": f.Proxy = Dead(); f.RuOk = true; break;
                case "many": f.Proxy = Dead(); f.ClockOffset = 10800; home.StaticDns.Add("172.19.0.2"); home.StaticDnsDead = true; f.DnsOk = false; f.RuOk = false; f.Env.Add(new ProxyRef { Name = "HTTPS_PROXY", Value = "127.0.0.1:2080", Local = true }); break;
                case "work": f.Proxy = new ProxyRef { Value = "proxy.firma.ru:8080" }; break;
                case "nonet": f.NetOk = f.DnsOk = f.RuOk = false; f.ClockOffset = null; home.StaticDns.Add("1.1.1.1"); home.StaticDnsDead = true; break;
                case "nolink": f.HasGateway = f.NetOk = f.DnsOk = f.RuOk = false; f.ClockOffset = null; f.Adapters.Clear(); break;
                case "vpndead": f.Adapters.Add(tun); f.NetOk = f.DnsOk = f.RuOk = false; f.ClockOffset = null; break;
                case "vpnbad": f.Adapters.Add(tun); f.Closed.AddRange(new[] { "YouTube", "Discord" }); break;
                case "closed": f.Closed.AddRange(new[] { "YouTube", "Discord", "Instagram" }); break;
                case "two": f.Adapters.Add(tun); f.Adapters.Add(new Adapter { Index = 11, Name = "AmneziaVPN", Virtual = true }); f.FirewallBlocksOut = true; f.Hosts.Add("discord.com"); break;
            }
            return f;
        }

        static Verdict V(string s) { var f = Scene(s); return Diagnosis.Judge(f, Diagnosis.Run(f)); }
        static string Fixes(string s) { return string.Join(" ", Diagnosis.Run(Scene(s)).Where(x => x.Fix != null).Select(x => x.Fix)); }

        public static int Run(string path)
        {
            log = new StringBuilder(); bad = 0;
            try { Logic(); Parsing(); RegistryRoundTrip(); Elevated(); }
            catch (Exception e) { Is(false, "исключение: " + e); }
            log.AppendLine(bad == 0 ? "ВСЁ ПРОШЛО" : "ОШИБОК: " + bad);
            File.WriteAllText(path, log.ToString(), new UTF8Encoding(true));
            return bad == 0 ? 0 : 1;
        }

        static void Logic()
        {
            Is(V("fine") == Verdict.Fine, "исправный компьютер");
            Is(V("proxy") == Verdict.Fixable && Fixes("proxy") == "proxy", "забытый прокси чинится");
            Is(Fixes("many") == "proxy env:HTTPS_PROXY dns:7 clock", "несколько поломок сразу");
            Is(Fixes("work") == "", "прокси с работы не трогаем");
            Is(V("nonet") == Verdict.NoNetwork && Fixes("nonet") == "", "без интернета DNS не сбрасываем");
            Is(V("nolink") == Verdict.NoNetwork, "нет сети");
            Is(V("vpndead") == Verdict.VpnDead, "VPN включён, данных нет");
            Is(V("vpnbad") == Verdict.VpnDead, "VPN включён, сайты закрыты");
            Is(V("closed") == Verdict.SitesClosed, "интернет исправен, сайты закрыты");
            Is(V("two") == Verdict.Fine && Diagnosis.Run(Scene("two")).Count(x => x.Level == Level.Warn) == 3, "предупреждения без починки");
            var edge = Scene("fine"); edge.ClockOffset = -119; Is(Diagnosis.Run(edge).All(x => x.Fix == null), "разница в часах до двух минут допустима");
        }

        static void Parsing()
        {
            string h; int p;
            Is(Probe.ParseProxy("127.0.0.1:2080", out h, out p) && h == "127.0.0.1" && p == 2080, "прокси: адрес и порт");
            Is(Probe.ParseProxy("http=127.0.0.1:7890;https=127.0.0.1:7890", out h, out p) && h == "127.0.0.1" && p == 7890, "прокси: список по протоколам");
            Is(Probe.ParseProxy("socks5://user:pw@localhost:1080", out h, out p) && h == "localhost" && p == 1080, "прокси: ссылка с паролем");
            Is(Probe.ParseProxy("http://127.0.0.1:10809/proxy.pac", out h, out p) && p == 10809, "прокси: сценарий PAC");
            Is(Probe.ParseProxy("http://[::1]:8080", out h, out p) && h == "::1" && p == 8080, "прокси: IPv6");
            Is(!Probe.ParseProxy(";", out h, out p), "прокси: пустая строка");
            var s = "127.0.0.1:2080";
            var b = new byte[16].Concat(Encoding.ASCII.GetBytes(s)).ToArray(); b[8] = 3; b[12] = (byte)s.Length;
            Is(Probe.ParseWinHttp(b) == s, "WinHTTP: прокси включён");
            b[8] = 1; Is(Probe.ParseWinHttp(b) == null, "WinHTTP: прямое подключение");
            b[8] = 3; b[12] = 200; Is(Probe.ParseWinHttp(b) == null, "WinHTTP: битая длина");
            var q = Probe.DnsQuery(0x5359, "ya.ru");
            Is(q.Length == 23 && !Probe.IsDnsAnswer(q, 0x5359), "DNS: вопрос не принимаем за ответ");
            q[2] |= 0x80; Is(Probe.IsDnsAnswer(q, 0x5359) && !Probe.IsDnsAnswer(q, 1), "DNS: ответ с нашим номером");
            Is(Probe.Agree(new List<double> { 10800, 10802, 0 }) == 10801, "часы: два ответа совпали");
            Is(Probe.Agree(new List<double> { 0, 500 }) == null, "часы: ответы разошлись, время не трогаем");
            var hosts = Probe.HostsEntries(new[] { "# 1.1.1.1 discord.com", "127.0.0.1 localhost", "1.2.3.4\twww.youtube.com # x", "1.2.3.4 notdiscord.com" });
            Is(hosts.Count == 1 && hosts[0] == "www.youtube.com", "hosts: только нужные строки");
            var l = new TcpListener(IPAddress.Loopback, 0); l.Start(); int port = ((IPEndPoint)l.LocalEndpoint).Port;
            Is(Probe.Ref("t", "127.0.0.1:" + port).Alive, "живой прокси виден"); l.Stop();
            Is(Probe.Ref("t", "127.0.0.1:" + port).Dead, "закрытый прокси виден");
        }

        static void RegistryRoundTrip()
        {
            const string root = @"Software\PochiniInternetTest";
            var tmp = Path.Combine(Path.GetTempPath(), "pochini-" + Guid.NewGuid().ToString("N") + ".txt");
            try
            {
                using (var k = Registry.CurrentUser.CreateSubKey(root)) { k.SetValue("ProxyEnable", 1); k.SetValue("ProxyServer", "127.0.0.1:1"); k.SetValue("AutoConfigURL", "http://127.0.0.1:1/a.pac"); }
                using (var k = Registry.CurrentUser.CreateSubKey(root + @"\Env")) k.SetValue("HTTPS_PROXY", "http://127.0.0.1:1");
                var fx = new Fixer(root, root + @"\Env", tmp);
                Is(Probe.SystemProxy(root) != null && Probe.SystemProxy(root).Dead, "реестр: мёртвый прокси найден");
                Is(fx.Apply(new[] { "proxy", "pac", "env:HTTPS_PROXY" }.Select(x => new Finding { Fix = x, Title = x })).Count == 0, "реестр: починка без ошибок");
                using (var k = Registry.CurrentUser.OpenSubKey(root)) Is(Probe.SystemProxy(root) == null && k.GetValue("AutoConfigURL") == null && (string)k.GetValue("ProxyServer") == "127.0.0.1:1", "реестр: прокси выключен, адрес сохранён");
                using (var k = Registry.CurrentUser.OpenSubKey(root + @"\Env")) Is(k.GetValue("HTTPS_PROXY") == null, "реестр: переменная убрана");
                Is(fx.HasBackup && fx.Undo().Count == 0 && !fx.HasBackup, "реестр: возврат");
                using (var k = Registry.CurrentUser.OpenSubKey(root)) using (var e = Registry.CurrentUser.OpenSubKey(root + @"\Env"))
                    Is((int)k.GetValue("ProxyEnable") == 1 && (string)k.GetValue("AutoConfigURL") == "http://127.0.0.1:1/a.pac" && (string)e.GetValue("HTTPS_PROXY") == "http://127.0.0.1:1", "реестр: всё как было");
            }
            finally { Registry.CurrentUser.DeleteSubKeyTree(root, false); File.Delete(tmp); }
        }

        static void Elevated()
        {
            Is(Fixer.Netsh("dns:7").Single() == "interface ipv4 set dnsservers name=7 source=dhcp", "права: сброс DNS");
            Is(Fixer.Netsh("undo-dns:7:1.1.1.1,8.8.8.8").Count == 2, "права: возврат двух DNS");
            foreach (var x in new[] { "dns:7 & calc", "undo-dns:7:1.1.1", "undo-winhttp:a b", "undo-winhttp:a&b", "calc", "" }) Is(Fixer.Netsh(x) == null, "права: отклонено «" + x + "»");
        }
    }
}
