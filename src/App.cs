using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace PochiniInternet
{
    public static class Program
    {
        [STAThread]
        public static int Main(string[] a)
        {
            if (a.Length > 1 && a[0] == "--do") return Fixer.RunElevated(a.Skip(1).ToArray());
            if (a.Length > 1 && a[0] == "--test") return Tests.Run(a[1]);
            if (a.Length > 1 && a[0] == "--report") { var f = Probe.Collect(); File.WriteAllText(a[1], Window1.Report(f, Diagnosis.Run(f)), new UTF8Encoding(true)); return 0; }
            var w = new Window1();
            if (a.Length > 2 && a[0] == "--shot") { w.Shot(a[1], a[2]); return 0; }
            w.Loaded += async (s, e) => await w.Check();
            new Application().Run(w);
            return 0;
        }
    }

    public class Window1 : Window
    {
        const string Bot = "https://t.me/SkyrimVPN_bot?start=pochini";
        static readonly Brush Paper = B("#F4F1EA"), Card = B("#FFFFFF"), Ink = B("#1E1C19"), Soft = B("#625D55"), Red = B("#B3261E"), Green = B("#2B6E3F"), Amber = B("#8A5A00"), Line = B("#DDD7CB");
        readonly TextBlock title = T("", 26, Ink, true), sub = T("", 15, Soft);
        readonly StackPanel rows = new StackPanel(), offer = new StackPanel();
        readonly Button main, undo, copy;
        readonly Fixer fixer = new Fixer();
        Facts facts; List<Finding> list; Verdict verdict; bool busy;

        public Window1()
        {
            Title = "Почини интернет"; Width = 620; Height = 740; MinWidth = 460; MinHeight = 480;
            Background = Paper; FontFamily = new FontFamily("Segoe UI"); WindowStartupLocation = WindowStartupLocation.CenterScreen;
            main = Btn("Проверить", Ink, Brushes.White); undo = Btn("Вернуть как было", Paper, Ink); copy = Btn("Скопировать отчёт", Paper, Ink);
            main.IsDefault = true;
            main.Click += async (s, e) => { if (verdict == Verdict.Fixable && list != null) await Fix(); else await Check(); };
            undo.Click += async (s, e) => { if (!busy) await Work("Возвращаю прежние настройки", () => fixer.Undo()); };
            copy.Click += (s, e) => { try { Clipboard.SetText(Report(facts, list)); copy.Content = "Отчёт скопирован"; } catch (System.Runtime.InteropServices.COMException) { copy.Content = "Буфер занят, ещё раз"; } };
            var bar = new WrapPanel { Margin = new Thickness(0, 20, 0, 0) };
            foreach (var b in new[] { main, undo, copy }) bar.Children.Add(b);
            sub.Margin = new Thickness(0, 6, 0, 0);
            var page = new StackPanel { Margin = new Thickness(28, 24, 28, 28) };
            page.Children.Add(title); page.Children.Add(sub); page.Children.Add(bar); page.Children.Add(offer);
            rows.Margin = new Thickness(0, 22, 0, 0); page.Children.Add(rows);
            Content = new ScrollViewer { Content = page, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
        }

        public async Task Check(List<string> failed = null)
        {
            if (busy) return;
            Busy("Проверяю интернет", "Это займёт до 15 секунд. Пока ничего не меняю");
            facts = await Task.Run(() => Probe.Collect());
            busy = false;
            Show(failed);
        }

        Task Fix() { var todo = list; return Work("Чиню", () => fixer.Apply(todo)); }

        async Task Work(string name, Func<List<string>> job)
        {
            if (busy) return;
            Busy(name, "Если Windows спросит разрешение, нажмите «Да»");
            List<string> failed;
            try { failed = await Task.Run(job); } catch (Exception e) { failed = new List<string> { e.Message }; }
            busy = false;
            await Check(failed);
        }

        void Busy(string a, string b)
        {
            busy = true; title.Text = a; sub.Text = b; rows.Children.Clear(); offer.Children.Clear();
            main.IsEnabled = undo.IsEnabled = copy.IsEnabled = false;
        }

        void Show(List<string> failed)
        {
            list = Diagnosis.Run(facts); verdict = Diagnosis.Judge(facts, list);
            var words = Words(verdict, facts, list);
            title.Text = words[0]; sub.Text = failed != null && failed.Count > 0 ? string.Join("\n", failed) : words[1];
            sub.Foreground = failed != null && failed.Count > 0 ? Red : Soft;
            main.Content = verdict == Verdict.Fixable ? "Починить" : "Проверить ещё раз";
            main.Background = verdict == Verdict.Fixable ? Red : Ink;
            main.IsEnabled = undo.IsEnabled = copy.IsEnabled = true; copy.Content = "Скопировать отчёт";
            undo.Visibility = fixer.HasBackup ? Visibility.Visible : Visibility.Collapsed;
            rows.Children.Clear(); offer.Children.Clear();
            foreach (var f in list.OrderByDescending(x => x.Level)) rows.Children.Add(Row(f));
            // Предложение VPN только там, где с Windows всё в порядке и дело в самом VPN или доступе к сайтам
            if (verdict == Verdict.VpnDead || verdict == Verdict.SitesClosed) offer.Children.Add(Offer());
        }

        public static string[] Words(Verdict v, Facts f, List<Finding> l)
        {
            switch (v)
            {
                case Verdict.Fixable: int n = l.Count(x => x.Fix != null); return new[] { n == 1 ? "Нашёл причину" : "Нашёл причины: " + n, "Нажмите «Починить». Прежние настройки запомню, их можно будет вернуть" + (l.Any(x => x.Fix == "clock") ? ". Часы просто поставлю верно" : "") };
                case Verdict.NoNetwork: return new[] { "Интернет не доходит до компьютера", "Настройки Windows тут ни при чём, что сделать, написано ниже" };
                case Verdict.NeedHands: return new[] { "Есть проблема, которую решать вам", "Программа не меняет то, в чём не уверена. Что сделать, написано ниже" };
                case Verdict.VpnDead: return new[] { "Дело в самом VPN", f.NetOk ? "Windows настроена верно, но через VPN не открываются: " + string.Join(", ", f.Closed) + ". Смените в нём сервер" : "VPN включён, а данные не проходят. Смените сервер или отключите VPN" };
                case Verdict.SitesClosed: return new[] { "Интернет исправен", "Но не открываются: " + string.Join(", ", f.Closed) + ". Настройки Windows тут ни при чём" };
                default: return new[] { "Всё в порядке", "Поломок не нашлось. Если не работает одна программа, перезапустите её" };
            }
        }

        public static string Report(Facts f, List<Finding> l)
        {
            var s = new StringBuilder("Почини интернет 0.1.0, Windows " + Environment.OSVersion.Version + "\n" + Words(Diagnosis.Judge(f, l), f, l)[0] + "\n");
            foreach (var x in l) s.Append(x.Level == Level.Ok ? "[ок] " : x.Level == Level.Bad ? "[сломано] " : "[внимание] ").Append(x.Title).Append(x.Text == "" ? "" : ": " + x.Text).Append('\n');
            return s.Append("Не открываются: " + (f.Closed.Count == 0 ? "нет таких" : string.Join(", ", f.Closed))).ToString();
        }

        UIElement Row(Finding f)
        {
            var c = f.Level == Level.Ok ? Green : f.Level == Level.Bad ? Red : Amber;
            var g = new Grid { Margin = new Thickness(0, 11, 0, 11) };
            g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(96) }); g.ColumnDefinitions.Add(new ColumnDefinition());
            var mark = T(f.Level == Level.Ok ? "Работает" : f.Level == Level.Bad ? "Сломано" : f.Level == Level.Warn ? "Внимание" : "Неясно", 14, c, true);
            var body = new StackPanel(); Grid.SetColumn(body, 1);
            body.Children.Add(T(f.Title, 15, Ink, f.Level != Level.Ok));
            if (f.Text != "") body.Children.Add(T(f.Text, 14, Soft));
            g.Children.Add(mark); g.Children.Add(body);
            return new Border { Child = g, BorderBrush = Line, BorderThickness = new Thickness(0, 1, 0, 0) };
        }

        UIElement Offer()
        {
            var p = new StackPanel();
            p.Children.Add(T("Реклама", 12, Soft));
            p.Children.Add(T("Попробуйте SkyrimVPN", 18, Ink, true));
            var t = T("3 дня бесплатно в Telegram, дальше от 250 ₽ в месяц", 14, Soft); t.Margin = new Thickness(0, 2, 0, 12); p.Children.Add(t);
            var b = Btn("Открыть @SkyrimVPN_bot", Ink, Brushes.White); b.Margin = new Thickness(0); b.HorizontalAlignment = HorizontalAlignment.Left;
            b.Click += (s, e) => Process.Start(new ProcessStartInfo(Bot) { UseShellExecute = true });
            p.Children.Add(b);
            return new Border { Child = p, Background = Card, BorderBrush = Line, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), Padding = new Thickness(18, 14, 18, 18), Margin = new Thickness(0, 14, 0, 0) };
        }

        public void Shot(string scene, string path)
        {
            facts = Tests.Scene(scene); Show(null);
            var root = (FrameworkElement)((ScrollViewer)Content).Content; ((ScrollViewer)Content).Content = null;
            var box = new Border { Background = Paper, Child = root, Width = 600 };
            TextElement.SetFontFamily(box, FontFamily);
            box.Measure(new Size(600, 3000)); box.Arrange(new Rect(box.DesiredSize)); box.UpdateLayout();
            var bmp = new RenderTargetBitmap((int)(box.ActualWidth * 1.5), (int)(box.ActualHeight * 1.5), 144, 144, PixelFormats.Pbgra32); bmp.Render(box);
            var enc = new PngBitmapEncoder(); enc.Frames.Add(BitmapFrame.Create(bmp));
            using (var o = File.Create(path)) enc.Save(o);
        }

        static Brush B(string c) { var b = (Brush)new BrushConverter().ConvertFromString(c); b.Freeze(); return b; }
        static TextBlock T(string s, double size, Brush c, bool bold = false) { return new TextBlock { Text = s, FontSize = size, Foreground = c, TextWrapping = TextWrapping.Wrap, FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal }; }

        static Button Btn(string text, Brush back, Brush fore)
        {
            var edge = new FrameworkElementFactory(typeof(Border), "edge");
            edge.SetValue(Border.CornerRadiusProperty, new CornerRadius(6)); edge.SetValue(Border.BorderThicknessProperty, new Thickness(1)); edge.SetValue(Border.BorderBrushProperty, Ink);
            edge.SetBinding(Border.BackgroundProperty, new System.Windows.Data.Binding("Background") { RelativeSource = System.Windows.Data.RelativeSource.TemplatedParent });
            var c = new FrameworkElementFactory(typeof(ContentPresenter)); c.SetValue(MarginProperty, new Thickness(18, 10, 18, 11)); c.SetValue(HorizontalAlignmentProperty, HorizontalAlignment.Center); edge.AppendChild(c);
            var t = new ControlTemplate(typeof(Button)) { VisualTree = edge };
            var hover = new Trigger { Property = IsMouseOverProperty, Value = true }; hover.Setters.Add(new Setter(OpacityProperty, 0.85, "edge")); t.Triggers.Add(hover);
            var off = new Trigger { Property = IsEnabledProperty, Value = false }; off.Setters.Add(new Setter(OpacityProperty, 0.4, "edge")); t.Triggers.Add(off);
            return new Button { Content = text, Background = back, Foreground = fore, FontSize = 15, Template = t, Margin = new Thickness(0, 0, 10, 10), Cursor = System.Windows.Input.Cursors.Hand };
        }
    }
}
