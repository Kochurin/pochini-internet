using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace PochiniInternet
{
    /// <summary>Собирает факты. Ничего не меняет</summary>
    public static class Probe
    {
        static readonly Regex Tun = new Regex(@"wintun|wireguard|\btap\b|tap-|\btun\b|tun\d|sing-|openvpn|amnezia|nekoray|hiddify|\bvpn\b|xray|v2ray|clash|mihomo|happ|incy", RegexOptions.IgnoreCase);
        static readonly Regex NotTun = new Regex(@"hyper-v|vmware|virtualbox|loopback|teredo|isatap|6to4|bluetooth|wi-fi direct|wan miniport", RegexOptions.IgnoreCase);
        static readonly string[] Watched = { "youtube.com", "discord.com", "instagram.com", "telegram.org", "whatsapp.com", "chatgpt.com", "google.com", "facebook.com", "x.com", "steampowered.com", "roblox.com" };

        public static Facts Collect(string internetKey = Fixer.InternetKey)
        {
            var f = new Facts();
            var jobs = new List<Task>
            {
                Task.Run(() => { f.Proxy = SystemProxy(internetKey); }),
                Task.Run(() => { f.Pac = PacProxy(internetKey); }),
                Task.Run(() => { f.WinHttp = Ref("WinHTTP", WinHttpProxy()); }),
                Task.Run(() => { f.Env = EnvProxies(); }),
                Task.Run(() => { ReadAdapters(f); }),
                Task.Run(() => { f.NetOk = AnyTcp(); }),
                Task.Run(() => { f.DnsOk = SystemDns("ya.ru") || SystemDns("example.com"); }),
                Task.Run(() => { f.ClockOffset = ClockOffset(); }),
                Task.Run(() => { f.FirewallBlocksOut = FirewallBlocks(); }),
                Task.Run(() => { f.Hosts = HostsEntries(ReadHosts()); }),
                Task.Run(() => { f.RuOk = Tls("ya.ru") || Tls("vk.com"); }),
                Task.Run(() =>
                {
                    var names = new Dictionary<string, string> { { "YouTube", "www.youtube.com" }, { "Discord", "discord.com" }, { "Instagram", "www.instagram.com" } };
                    // Если прокси жив, браузер ходит через него: проверяем тем же путём
                    var px = SystemProxy(internetKey);
                    var hop = px != null && px.Alive ? px.Value : null;
                    f.Closed = names.AsParallel().AsOrdered().Where(n => !Tls(n.Value, hop)).Select(n => n.Key).ToList();
                })
            };
            Task.WaitAll(jobs.ToArray());
            return f;
        }

        // ---- прокси
        public static ProxyRef SystemProxy(string key)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(key))
            {
                if (k == null || Convert.ToInt32(k.GetValue("ProxyEnable", 0)) == 0) return null;
                return Ref("Windows", k.GetValue("ProxyServer") as string);
            }
        }

        static ProxyRef PacProxy(string key)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(key)) return k == null ? null : Ref("PAC", k.GetValue("AutoConfigURL") as string);
        }

        static List<ProxyRef> EnvProxies()
        {
            return new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" }
                .Select(n => Ref(n, Environment.GetEnvironmentVariable(n, EnvironmentVariableTarget.User)))
                .Where(p => p != null).ToList();
        }

        public static ProxyRef Ref(string name, string value)
        {
            string host; int port;
            if (string.IsNullOrWhiteSpace(value) || !ParseProxy(value, out host, out port)) return null;
            return new ProxyRef { Name = name, Value = host + ":" + port, Local = IsLocal(host), Alive = Tcp(host, port, 2000) };
        }

        /// <summary>Понимает «127.0.0.1:2080», «http=127.0.0.1:2080;https=…», «socks5://127.0.0.1:1080» и адрес PAC</summary>
        public static bool ParseProxy(string v, out string host, out int port)
        {
            host = null; port = 0;
            var part = v.Split(';').Select(s => s.Trim()).FirstOrDefault(s => s.Length > 0);
            if (part == null) return false;
            var m = Regex.Match(part, @"^(?:\w+=)?(?:(?<s>\w+)://)?(?:[^@/]*@)?(?<h>\[[0-9a-fA-F:]+\]|[^:/\s]+)(?::(?<p>\d{1,5}))?(?:/.*)?$");
            if (!m.Success) return false;
            host = m.Groups["h"].Value.Trim('[', ']');
            port = m.Groups["p"].Success ? int.Parse(m.Groups["p"].Value) : m.Groups["s"].Value == "https" ? 443 : 80;
            return port > 0 && port < 65536;
        }

        static bool IsLocal(string h)
        {
            IPAddress ip;
            return h.Equals("localhost", StringComparison.OrdinalIgnoreCase) || (IPAddress.TryParse(h, out ip) && IPAddress.IsLoopback(ip));
        }

        public static string WinHttpProxy()
        {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections"))
                return k == null ? null : ParseWinHttp(k.GetValue("WinHttpSettings") as byte[]);
        }

        /// <summary>Байты 8–11: флаги (бит 2 — прокси включён), 12–15: длина строки, дальше сама строка</summary>
        public static string ParseWinHttp(byte[] b)
        {
            if (b == null || b.Length < 16 || (BitConverter.ToInt32(b, 8) & 2) == 0) return null;
            int n = BitConverter.ToInt32(b, 12);
            return n <= 0 || 16 + n > b.Length ? null : Encoding.ASCII.GetString(b, 16, n);
        }

        // ---- сеть
        static void ReadAdapters(Facts f)
        {
            bool gateway = false;
            var list = new List<Adapter>();
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces().Where(x => x.OperationalStatus == OperationalStatus.Up && x.NetworkInterfaceType != NetworkInterfaceType.Loopback))
            {
                var label = n.Name + " " + n.Description;
                if (NotTun.IsMatch(label)) continue;
                var ip = n.GetIPProperties();
                bool tun = Tun.IsMatch(label);
                if (!tun && ip.GatewayAddresses.Any(g => !g.Address.Equals(IPAddress.Any))) gateway = true;
                IPv4InterfaceProperties v4;
                try { v4 = ip.GetIPv4Properties(); } catch (NetworkInformationException) { continue; }
                if (v4 == null) continue;
                var a = new Adapter { Index = v4.Index, Name = n.Name, Virtual = tun, StaticDns = StaticDns(n.Id) };
                // Мёртвым считаем только список, где молчат все адреса, причём дважды
                a.StaticDnsDead = a.StaticDns.Count > 0 && a.StaticDns.AsParallel().All(d => !Dns(d) && !Dns(d));
                list.Add(a);
            }
            f.Adapters = list;
            f.HasGateway = gateway;
        }

        public static List<string> StaticDns(string adapterId)
        {
            using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + adapterId))
            {
                var v = k == null ? null : k.GetValue("NameServer") as string;
                IPAddress ip;
                return (v ?? "").Split(new[] { ',', ' ' }, StringSplitOptions.RemoveEmptyEntries).Where(s => IPAddress.TryParse(s, out ip)).ToList();
            }
        }

        static bool AnyTcp()
        {
            return new[] { "77.88.8.8:53", "1.1.1.1:443", "8.8.8.8:53", "9.9.9.9:53" }.AsParallel().WithDegreeOfParallelism(4)
                .Select(x => x.Split(':')).Any(x => Tcp(x[0], int.Parse(x[1]), 4000));
        }

        public static bool Tcp(string host, int port, int ms)
        {
            try { using (var c = new TcpClient()) return c.ConnectAsync(host, port).Wait(ms) && c.Connected; }
            catch (Exception) { return false; }
        }

        static bool SystemDns(string name)
        {
            try { var t = System.Net.Dns.GetHostAddressesAsync(name); return t.Wait(5000) && t.Result.Length > 0; }
            catch (Exception) { return false; }
        }

        /// <summary>Прямой вопрос серверу DNS, без кэша Windows</summary>
        public static bool Dns(string server)
        {
            try
            {
                var q = DnsQuery(0x5359, "ya.ru");
                var ip = IPAddress.Parse(server);
                using (var u = new UdpClient(ip.AddressFamily))
                {
                    u.Client.ReceiveTimeout = 2000;
                    u.Connect(ip, 53);
                    u.Send(q, q.Length);
                    IPEndPoint from = null;
                    return IsDnsAnswer(u.Receive(ref from), 0x5359);
                }
            }
            catch (Exception) { return false; }
        }

        public static byte[] DnsQuery(int id, string name)
        {
            var b = new List<byte> { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (var l in name.Split('.')) { b.Add((byte)l.Length); b.AddRange(Encoding.ASCII.GetBytes(l)); }
            b.AddRange(new byte[] { 0, 0, 1, 0, 1 });
            return b.ToArray();
        }

        public static bool IsDnsAnswer(byte[] a, int id)
        {
            return a != null && a.Length >= 12 && ((a[0] << 8) | a[1]) == id && (a[2] & 0x80) != 0 && (a[3] & 0x0F) == 0;
        }

        /// <summary>Сайт отвечает, если дошли до защищённого соединения. Сертификат не сверяем и ничего не отправляем: важно только, есть ли связь</summary>
        static bool Tls(string host, string proxy = null)
        {
            var job = Task.Run(() =>
            {
                try
                {
                    var hop = proxy == null ? new[] { host, "443" } : new[] { proxy.Substring(0, proxy.LastIndexOf(':')), proxy.Substring(proxy.LastIndexOf(':') + 1) };
                    using (var c = new TcpClient())
                    {
                        if (!c.ConnectAsync(hop[0], int.Parse(hop[1])).Wait(5000)) return false;
                        var s = c.GetStream();
                        s.ReadTimeout = s.WriteTimeout = 5000;
                        if (proxy != null)
                        {
                            var ask = Encoding.ASCII.GetBytes("CONNECT " + host + ":443 HTTP/1.1\r\nHost: " + host + ":443\r\n\r\n");
                            s.Write(ask, 0, ask.Length);
                            var head = new StringBuilder();
                            int ch;
                            while (!head.ToString().EndsWith("\r\n\r\n") && head.Length < 4096 && (ch = s.ReadByte()) >= 0) head.Append((char)ch);
                            if (!Regex.IsMatch(head.ToString(), @"^HTTP/1\.\d 200")) return false;
                        }
                        using (var ssl = new SslStream(s, false, (a, b, d, e) => true)) { ssl.AuthenticateAsClient(host); return ssl.IsAuthenticated; }
                    }
                }
                catch (Exception) { return false; }
            });
            return job.Wait(9000) && job.Result;
        }

        // ---- часы: на сколько секунд настоящее время впереди компьютера. Нужны два совпавших ответа
        public static double? ClockOffset()
        {
            var got = new[] { "http://ya.ru/", "http://www.msftconnecttest.com/connecttest.txt", "http://www.google.com/generate_204", "http://vk.com/" }
                .AsParallel().WithDegreeOfParallelism(4).Select(HttpDate).Where(x => x != null).Select(x => x.Value).ToList();
            return Agree(got);
        }

        public static double? Agree(List<double> v)
        {
            v = v.OrderBy(x => x).ToList();
            for (int i = 0; i + 1 < v.Count; i++) if (v[i + 1] - v[i] < 30) return (v[i] + v[i + 1]) / 2;
            return null;
        }

        static double? HttpDate(string url)
        {
            try
            {
                var r = (HttpWebRequest)WebRequest.Create(url);
                r.Method = "HEAD"; r.Proxy = null; r.Timeout = 5000; r.AllowAutoRedirect = false;
                using (var a = (HttpWebResponse)r.GetResponse())
                {
                    DateTime d;
                    return DateTime.TryParseExact(a.Headers["Date"], "r", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out d)
                        ? (d - DateTime.UtcNow).TotalSeconds : (double?)null;
                }
            }
            catch (Exception) { return null; }
        }

        // ---- брандмауэр и hosts
        static bool FirewallBlocks()
        {
            foreach (var p in new[] { "StandardProfile", "PublicProfile" })
                using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\" + p))
                    if (k != null && Convert.ToInt32(k.GetValue("EnableFirewall", 0)) == 1 && Convert.ToInt32(k.GetValue("DefaultOutboundAction", 0)) == 1) return true;
            return false;
        }

        static string[] ReadHosts()
        {
            try { return File.ReadAllLines(Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts")); }
            catch (Exception) { return new string[0]; }
        }

        public static List<string> HostsEntries(string[] lines)
        {
            return lines.Select(l => l.Split('#')[0].Trim()).Where(l => l.Length > 0)
                .SelectMany(l => l.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries).Skip(1))
                .Where(h => Watched.Any(w => h.Equals(w, StringComparison.OrdinalIgnoreCase) || h.EndsWith("." + w, StringComparison.OrdinalIgnoreCase)))
                .Distinct().ToList();
        }
    }
}
