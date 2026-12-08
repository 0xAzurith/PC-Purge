using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace PCPurge
{
    /// <summary>
    /// Tests.exe                    schnelle Prüfungen
    /// Tests.exe scan ZIEL C:\ ...  echter, rein lesender Scan; Bericht und Bilder der Oberfläche nach ZIEL
    /// </summary>
    public static class Tests
    {
        static int fehler, anzahl;
        static void Pruefe(bool ok, string was) { anzahl++; if (!ok) { fehler++; Console.WriteLine("FEHLER  " + was); } }

        [STAThread]
        public static int Main(string[] a)
        {
            Console.OutputEncoding = System.Text.Encoding.UTF8;
            if (a.Length > 2 && a[0] == "scan") { Echt(a[1], a.Skip(2).ToArray()); return 0; }
            SchutzTests(); BefehlTests(); SummenTests(); OrdnerTests(); SignaturTests(); OberflaecheTest();
            Console.WriteLine(anzahl + " Prüfungen, " + fehler + " Fehler");
            return fehler == 0 ? 0 : 1;
        }

        static void SchutzTests()
        {
            string[] gesperrt =
            {
                null, "", @"C:\", @"D:\", "C:", @"C:\Windows", @"C:\Windows\System32", @"C:\windows\system32\drivers\x.sys", @"C:\Windows\SoftwareDistribution", @"C:\Program Files", @"C:\Program Files\WindowsApps\x",
                @"C:\ProgramData", @"C:\ProgramData\Microsoft\Windows", @"C:\Users", Orte.Profil, Orte.Local, Orte.Roaming, Orte.Temp + @"\..\..", @"C:\Windows\Temp\..\System32", @"C:\PROGRA~1", @"C:\Users\*", @"%TEMP%", @"\\server\x", "relativ",
                @"C:\Windows \System32", @"C:\Windows.\System32", @"C:\x:strom", @"C:\Boot", @"C:\pagefile.sys", @"C:\System Volume Information\x",
                Path.Combine(Orte.Profil, "Documents"), Path.Combine(Orte.Profil, @"Pictures\Urlaub"), Path.Combine(Orte.Profil, ".ssh"), Path.Combine(Orte.Profil, @"Downloads\x"), Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                Orte.L(@"BraveSoftware\Brave-Browser\User Data\Default"), Orte.L(@"Google\Chrome\User Data"), Path.Combine(Orte.Roaming, @"Mozilla\Firefox\Profiles\abc"), Path.GetFullPath(@"src"), @"C:\Dokumente und Einstellungen\x",
            };
            foreach (var p in gesperrt) Pruefe(Schutz.SperrGrund(p) != null, "muss gesperrt sein: " + p);
            string[] erlaubt = { Orte.Temp, Orte.W("Temp"), Orte.W(@"SoftwareDistribution\Download"), Orte.L(@"NVIDIA\DXCache"), Path.Combine(Orte.Profil, @".gradle\caches"), Orte.L(@"BraveSoftware\Brave-Browser\User Data\Default\Cache"), @"C:\ProgramData\NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts", @"C:\Program Files\Altes Programm" };
            foreach (var p in erlaubt) Pruefe(Schutz.SperrGrund(p) == null, "muss erlaubt sein: " + p + " (" + Schutz.SperrGrund(p) + ")");
            foreach (var d in new[] { "WinDefend", "Tailscale", "hmevpnsvc", "Audiosrv", "NVDisplay.ContainerLocalSystem" }) Pruefe(Schutz.DienstGeschuetzt(d), "Dienst geschützt: " + d);
            var x = new ScanKontext(new[] { @"C:\" }, CancellationToken.None, null);
            x.Add(new Fund { Art = Massnahme.Loeschen, Risiko = Risiko.Sicher, Pfade = { @"C:\Windows\System32" } });
            var f = x.Ergebnis()[0]; f.Gewaehlt = true;
            Pruefe(!f.Waehlbar && !f.Gewaehlt, "geschützter Fund darf nicht auswählbar sein");
            Pruefe(SicherheitScanner.AusnahmeGefaehrlich("ExclusionPath", @"C:\") && SicherheitScanner.AusnahmeGefaehrlich("ExclusionPath", Orte.Temp) && !SicherheitScanner.AusnahmeGefaehrlich("ExclusionPath", @"D:\Projekte\X"), "Defender-Ausnahmen bewerten");
        }

        static void BefehlTests()
        {
            string n = Orte.W("notepad.exe");
            Pruefe(Befehl.ExePfad("\"C:\\A B\\x.exe\" -y") == @"C:\A B\x.exe", "Anführungszeichen");
            Pruefe(Befehl.ExePfad(@"C:\A B\x.exe /s") == @"C:\A B\x.exe", "Leerzeichen ohne Anführungszeichen");
            Pruefe(Orte.Gleich(Befehl.ExePfad(@"%windir%\notepad.exe -x"), n), "Umgebungsvariable");
            Pruefe(Befehl.ExePfad("rundll32.exe a,b") != null, "Suche über PATH");
            Pruefe(Befehl.ExePfad("") == null && Befehl.ExePfad(null) == null, "leer");
            Pruefe(Befehl.FehltSicher(@"C:\Gibt Es Nicht\x.exe") && !Befehl.FehltSicher(n) && !Befehl.FehltSicher(@"Q:\x.exe") && !Befehl.FehltSicher(null), "Fehlen sicher erkennen");
        }

        static void SummenTests()
        {
            Func<string, long, Fund> f = (p, g) => new Fund { Groesse = g, Pfade = { p } };
            Pruefe(Auswahl.Summe(new[] { f(@"C:\a", 100), f(@"C:\a\b", 40), f(@"C:\ab", 7) }) == 107, "verschachtelte Pfade nur einmal");
            Pruefe(Auswahl.Summe(new[] { f(@"C:\a", 100), f(@"C:\A\", 100) }) == 100, "gleiche Pfade nur einmal");
        }

        static void OrdnerTests()
        {
            string t = Path.Combine(Path.GetTempPath(), "pcpurge-test-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(Path.Combine(t, "a"));
            try
            {
                Pruefe(Ordner.Messen(t, CancellationToken.None).Dateien == 0, "leerer Ordner");
                File.WriteAllBytes(Path.Combine(t, "a", "x"), new byte[1000]); File.WriteAllBytes(Path.Combine(t, "y"), new byte[234]);
                File.SetLastWriteTime(Path.Combine(t, "y"), DateTime.Now.AddDays(-5));
                var i = Ordner.Messen(t, CancellationToken.None);
                Pruefe(i.Groesse == 1234 && i.Dateien == 2 && !i.Unvollstaendig, "Größe messen: " + i.Groesse);
                Pruefe(Ordner.Messen(t, CancellationToken.None, DateTime.Now.AddDays(-1)).Groesse == 234, "nur ältere Dateien");
                Pruefe(Ordner.Messen(Path.Combine(t, "fehlt"), CancellationToken.None).Unvollstaendig, "nicht lesbar ist nicht leer");
                var ab = new CancellationTokenSource(); ab.Cancel(); bool aus = false;
                try { Ordner.Messen(t, ab.Token); } catch (OperationCanceledException) { aus = true; }
                Pruefe(aus, "Abbruch");
                Pruefe(Signaturen.Pruefe(Path.Combine(t, "y")) == Signatur.Fehlt, "unsignierte Datei");
            }
            finally { Directory.Delete(t, true); }
        }

        static void SignaturTests()
        {
            Pruefe(Signaturen.Pruefe(Orte.W("explorer.exe")) == Signatur.Gueltig, "explorer.exe ist signiert");
            Pruefe(Signaturen.Pruefe(Orte.W(@"System32\cmd.exe")) == Signatur.Gueltig, "cmd.exe ist über Katalog signiert");
            Pruefe(Signaturen.Pruefe(@"C:\gibtesnicht.exe") == Signatur.Unbekannt, "fehlende Datei ist unbekannt, nicht unsigniert");
        }

        static void OberflaecheTest()
        {
            var h = new Hauptfenster();
            var f = new Fund { Kategorie = Kategorie.A, Gruppe = "T", Titel = "T", Risiko = Risiko.Sicher, Groesse = 5 << 20, Pfade = { @"C:\x" } };
            h.ZeigeFunde(new List<Fund> { f });
            Pruefe(!f.Gewaehlt, "nichts vorausgewählt");
            f.Gewaehlt = true;
            Pruefe(((TextBlock)h.Fenster.FindName("SummeText")).Text.StartsWith("5 MB") && ((Button)h.Fenster.FindName("PurgeKnopf")).IsEnabled, "Live-Summe");
            Pruefe(Vorschau.Text(new List<Fund> { f }).Contains("NICHTS gelöscht"), "Vorschau-Text");
        }

        static void Echt(string ziel, string[] laufwerke)
        {
            Directory.CreateDirectory(ziel);
            var uhr = System.Diagnostics.Stopwatch.StartNew();
            var funde = Scanlauf.Alles(new ScanKontext(laufwerke, CancellationToken.None, s => Console.WriteLine(uhr.Elapsed.ToString(@"mm\:ss") + " " + s)));
            File.WriteAllLines(Path.Combine(ziel, "bericht.txt"), funde.Select(f => f.Kategorie + " | " + f.RisikoText + (f.Waehlbar ? "" : "*") + " | " + f.Gruppe + " | " + f.Titel + " | " + f.GroesseText + " | " + f.DetailsAnzeige + " | " + f.Pfad));
            Console.WriteLine(uhr.Elapsed + "  " + funde.Count + " Funde");
            var h = new Hauptfenster(); h.ZeigeFunde(funde);
            foreach (var f in funde.Where(f => f.Kategorie == Kategorie.A && f.Risiko == Risiko.Sicher)) f.Gewaehlt = true;
            var w = h.Fenster; w.WindowStartupLocation = WindowStartupLocation.Manual; w.Left = -20000; w.Top = -20000; w.ShowInTaskbar = false; w.ShowActivated = false; w.Show();
            for (int i = 0; i < 4; i++)
            {
                ((RadioButton)w.FindName("Nav" + i)).IsChecked = true;
                w.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
                var c = (FrameworkElement)w.Content;
                var v = new DrawingVisual(); using (var dc = v.RenderOpen()) { dc.DrawRectangle(w.Background, null, new Rect(c.RenderSize)); dc.DrawRectangle(new VisualBrush(c), null, new Rect(c.RenderSize)); }
                var b = new RenderTargetBitmap((int)c.ActualWidth, (int)c.ActualHeight, 96, 96, PixelFormats.Pbgra32); b.Render(v);
                var e = new PngBitmapEncoder(); e.Frames.Add(BitmapFrame.Create(b)); using (var fs = File.Create(Path.Combine(ziel, "seite" + i + ".png"))) e.Save(fs);
            }
            w.Close();
        }
    }
}
