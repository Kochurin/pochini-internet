using System;
using System.Collections.Generic;
using System.Linq;

namespace PochiniInternet
{
    public enum Level { Ok, Info, Warn, Bad }

    public class Adapter
    {
        public int Index;
        public string Name = "";
        public bool Virtual;
        public List<string> StaticDns = new List<string>();
        public bool StaticDnsDead;
    }

    public class ProxyRef
    {
        public string Name = "";
        public string Value = "";
        public bool Local;
        public bool Alive;
        public bool Dead { get { return Local && !Alive; } }
    }

    /// <summary>Всё, что программа увидела на компьютере. Решения принимает только Diagnosis, поэтому их можно проверить без сети</summary>
    public class Facts
    {
        public ProxyRef Proxy;
        public ProxyRef Pac;
        public ProxyRef WinHttp;
        public List<ProxyRef> Env = new List<ProxyRef>();
        public List<Adapter> Adapters = new List<Adapter>();
        public bool HasGateway = true;
        public bool NetOk = true;
        public bool DnsOk = true;
        public double? ClockOffset = 0;
        public bool FirewallBlocksOut;
        public List<string> Hosts = new List<string>();
        public bool RuOk = true;
        public List<string> Closed = new List<string>();
    }

    public class Finding
    {
        public string Id, Title, Text;
        public Level Level;
        public string Fix;      // null: сама программа это не чинит
        public bool Admin;
    }

    public enum Verdict { Fixable, NoNetwork, NeedHands, VpnDead, SitesClosed, Fine }

    public static class Diagnosis
    {
        public const double ClockLimit = 120;

        public static List<Finding> Run(Facts f)
        {
            var r = new List<Finding>();

            if (!f.HasGateway)
                r.Add(Bad("link", "Нет подключения к сети", "Компьютер не получил адрес от роутера. Проверьте Wi-Fi или кабель, затем перезагрузите роутер"));
            else if (!f.NetOk)
                r.Add(Bad("link", "Сеть есть, интернета нет", f.Adapters.Any(a => a.Virtual)
                    ? "VPN включён, но данные через него не проходят. Отключите его и нажмите «Проверить ещё раз»"
                    : "Роутер отвечает, а дальше связи нет. Перезагрузите роутер. Не помогло, значит сбой у провайдера"));
            else r.Add(Good("link", "Подключение к интернету"));

            Proxy(r, f.Proxy, "proxy", "Системный прокси",
                "Windows отправляет браузеры в {0}, но эта программа закрыта. Так бывает, когда VPN вылетел или его удалили", "proxy", false);
            if (f.Pac != null) Proxy(r, f.Pac, "pac", "Сценарий прокси",
                "Windows берёт настройки прокси по адресу {0}, а там никто не отвечает", "pac", false);
            if (f.WinHttp != null) Proxy(r, f.WinHttp, "winhttp", "Прокси системных служб",
                "Обновления Windows и магазин идут через {0}, а эта программа закрыта", "winhttp", true);
            foreach (var e in f.Env.Where(x => x.Dead))
                r.Add(new Finding { Id = "env", Level = Level.Bad, Title = "Прокси в переменной " + e.Name, Fix = "env:" + e.Name,
                    Text = "Программы для разработки и часть игр ходят через " + e.Value + ", а там никто не отвечает" });

            var dead = f.Adapters.Where(a => a.StaticDnsDead).ToList();
            foreach (var a in dead)
            {
                // При полном отсутствии связи молчат любые DNS: винить их нельзя
                bool sure = f.NetOk && !a.Virtual;
                r.Add(new Finding { Id = "dns", Level = sure ? Level.Bad : Level.Warn, Title = "DNS в «" + a.Name + "»",
                    Text = "Вписан адрес " + string.Join(", ", a.StaticDns) + ", и он не отвечает. " + (sure ? "Верну автоматический" : "Проверю ещё раз, когда появится связь"),
                    Fix = sure ? "dns:" + a.Index : null, Admin = sure });
            }
            if (dead.Count == 0)
            {
                if (f.DnsOk) r.Add(Good("dns", "Адреса сайтов находятся (DNS)"));
                else if (f.NetOk) r.Add(Bad("dns", "Адреса сайтов не находятся (DNS)", "DNS роутера не отвечает. Перезагрузите роутер. Если включён VPN, отключите его и проверьте снова"));
            }

            if (f.ClockOffset == null) r.Add(new Finding { Id = "clock", Level = Level.Info, Title = "Часы компьютера", Text = "Сверить время не удалось, нет связи с серверами" });
            else if (Math.Abs(f.ClockOffset.Value) > ClockLimit)
                r.Add(new Finding { Id = "clock", Level = Level.Bad, Title = "Часы компьютера", Fix = "clock", Admin = true,
                    Text = "Время " + (f.ClockOffset > 0 ? "отстаёт" : "спешит") + " на " + Span(Math.Abs(f.ClockOffset.Value)) + ". Из-за этого VPN не подключается, а сайты ругаются на сертификат" });
            else r.Add(Good("clock", "Часы компьютера"));

            var tunnels = f.Adapters.Where(a => a.Virtual).ToList();
            if (tunnels.Count > 1)
                r.Add(new Finding { Id = "tunnels", Level = Level.Warn, Title = "Включено несколько VPN",
                    Text = string.Join(", ", tunnels.Select(t => "«" + t.Name + "»")) + ". Они мешают друг другу, оставьте один" });

            if (f.FirewallBlocksOut)
                r.Add(new Finding { Id = "firewall", Level = Level.Warn, Title = "Брандмауэр запрещает исходящие соединения",
                    Text = "Обычно так остаётся после защиты от обрыва (Kill Switch). Откройте VPN, выключите её и закройте VPN обычным способом. Если вы настраивали это сами, ничего не меняйте" });

            if (f.Hosts.Count > 0)
                r.Add(new Finding { Id = "hosts", Level = Level.Warn, Title = "Адреса сайтов вписаны вручную",
                    Text = "В файле hosts есть " + string.Join(", ", f.Hosts.Take(4)) + (f.Hosts.Count > 4 ? " и ещё " + (f.Hosts.Count - 4) : "") + ". Если сайт не открывается, причина может быть здесь" });

            return r;
        }

        public static Verdict Judge(Facts f, List<Finding> list)
        {
            if (list.Any(x => x.Fix != null)) return Verdict.Fixable;
            if (!f.HasGateway) return Verdict.NoNetwork;
            if (!f.NetOk) return f.Adapters.Any(a => a.Virtual) ? Verdict.VpnDead : Verdict.NoNetwork;
            if (list.Any(x => x.Level == Level.Bad) || !f.RuOk) return Verdict.NeedHands;
            if (f.Closed.Count > 0) return f.Adapters.Any(a => a.Virtual) || f.Proxy != null ? Verdict.VpnDead : Verdict.SitesClosed;
            return Verdict.Fine;
        }

        static void Proxy(List<Finding> r, ProxyRef p, string id, string title, string text, string fix, bool admin)
        {
            if (p == null) { r.Add(Good(id, title)); return; }
            if (p.Alive) { r.Add(new Finding { Id = id, Level = Level.Ok, Title = title, Text = p.Value + " отвечает" }); return; }
            if (p.Local) r.Add(new Finding { Id = id, Level = Level.Bad, Title = title, Text = string.Format(text, p.Value), Fix = fix, Admin = admin });
            // Чужой адрес может быть прокси с работы: сами его не выключаем
            else r.Add(new Finding { Id = id, Level = Level.Warn, Title = title, Text = p.Value + " не отвечает. Это не адрес вашего компьютера, возможно, прокси с работы. Программа его не трогает" });
        }

        static Finding Good(string id, string t) { return new Finding { Id = id, Title = t, Text = "", Level = Level.Ok }; }
        static Finding Bad(string id, string t, string x) { return new Finding { Id = id, Title = t, Text = x, Level = Level.Bad }; }

        public static string Span(double s)
        {
            if (s >= 172800) return Math.Round(s / 86400) + " дн";
            if (s >= 7200) return Math.Round(s / 3600) + " ч";
            return Math.Round(s / 60) + " мин";
        }
    }
}
