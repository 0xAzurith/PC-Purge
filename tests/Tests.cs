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
            if (a.Length > 1 && a[0] == "log") { var sw = new StreamWriter(a[1], false, new System.Text.UTF8Encoding(true)) { AutoFlush = true }; Console.SetOut(sw); }
            if (a.Length > 2 && a[0] == "scan") { Echt(a[1], a.Skip(2).ToArray()); return 0; }
            SchutzTests(); BefehlTests(); SummenTests(); OrdnerTests(); SignaturTests(); OberflaecheTest(); BereinigungTests(); if (Rechte.IstAdmin) AdminTests();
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
            x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "", Art = Massnahme.Loeschen, Risiko = Risiko.Sicher, Pfade = { @"C:\Windows\System32" } });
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
            var f = new Fund { Kategorie = Kategorie.A, Gruppe = "T", Titel = "T", Risiko = Risiko.Sicher, Groesse = 5 << 20, Pfade = { @"C:\x" }, Tun = l => { } };
            h.ZeigeFunde(new List<Fund> { f });
            Pruefe(!f.Gewaehlt, "nichts vorausgewählt");
            f.Gewaehlt = true;
            Pruefe(((TextBlock)h.Fenster.FindName("SummeText")).Text.StartsWith("5 MB") && ((Button)h.Fenster.FindName("PurgeKnopf")).IsEnabled, "Live-Summe");
            Pruefe(Vorschau.Text(new List<Fund> { f }).Contains("Noch ist nichts verändert"), "Aktionsplan");
        }

        static LaufErgebnis Laufe(string basis, bool punkt, params Fund[] f)
        {
            Bereinigung.BackupWurzel = Path.Combine(basis, "backup");
            return Bereinigung.Starte(f, CancellationToken.None, s => { }, g => !punkt, punkt);
        }
        static string Art(LaufErgebnis e, int i = 0) { return e.Posten[i].Ausgang + " " + e.Posten[i].Text; }
        static Fund Loesch(string p) { if ((File.Exists(p) || Directory.Exists(p)) && p.IndexOf(@"\pcpurge-test-", StringComparison.OrdinalIgnoreCase) < 0) throw new InvalidOperationException("Test darf keine echten Ziele anfassen: " + p); var f = new Fund { Kategorie = Kategorie.A, Gruppe = "", Titel = p, Art = Massnahme.Loeschen, Risiko = Risiko.Sicher, Pfade = { p } }; f.Tun = l => l.Loeschen(f); return f; }
        static Fund Tat(Action<Lauf> t) { return new Fund { Kategorie = Kategorie.A, Gruppe = "", Titel = "Test", Risiko = Risiko.Sicher, Tun = t }; }

        // Alles spielt sich in einem eigenen Testordner und eigenen Test-Schlüsseln ab
        static void BereinigungTests()
        {
            string t = Path.Combine(Path.GetTempPath(), "pcpurge-test-" + Guid.NewGuid().ToString("N"));
            t = new DirectoryInfo(Directory.CreateDirectory(t).FullName).FullName;
            Func<string, string> P = n => Path.Combine(t, n);
            try
            {
                // Inhalt löschen, gesperrte und schreibgeschützte Dateien
                Directory.CreateDirectory(P(@"c\tief")); File.WriteAllBytes(P(@"c\a"), new byte[5000]); File.WriteAllBytes(P(@"c\tief\b"), new byte[10]); File.SetAttributes(P(@"c\tief\b"), FileAttributes.ReadOnly); File.WriteAllText(P(@"c\zu"), "x");
                var f = Loesch(P("c")); f.NurInhalt = true;
                using (File.Open(P(@"c\zu"), FileMode.Open, FileAccess.Read, FileShare.None))
                {
                    var e = Laufe(t, false, f);
                    Pruefe(e.Posten[0].Ausgang == Ausgang.Teilweise && e.DateienUebersprungen == 1, "gesperrte Datei: " + Art(e));
                    Pruefe(File.Exists(P(@"c\zu")) && !File.Exists(P(@"c\a")) && !Directory.Exists(P(@"c\tief")), "Rest trotzdem gelöscht");
                    Pruefe(File.ReadAllText(e.Protokoll).Contains("in Benutzung"), "gesperrte Datei im Protokoll");
                    Pruefe(Directory.GetFiles(e.Ordner, "*.reg").Length >= 9 && new[] { "Run", "RunOnce", "Uninstall", "Services" }.All(n => Directory.GetFiles(e.Ordner, "*_" + n + ".reg").Length > 0), "Registry-Sicherung");
                    Pruefe(e.Text().Contains("vorher") && e.Text().Contains("teilweise"), "Ergebnistext");
                }
                Pruefe(Laufe(t, false, f).Posten[0].Ausgang == Ausgang.Erledigt && Directory.Exists(P("c")), "Inhalt weg, Ordner bleibt");

                // Nur ältere Dateien
                Directory.CreateDirectory(P("alt")); File.WriteAllText(P(@"alt\neu"), "x"); File.WriteAllText(P(@"alt\alt"), "x"); File.SetLastWriteTime(P(@"alt\alt"), DateTime.Now.AddDays(-9));
                f = Loesch(P("alt")); f.NurInhalt = true; f.AelterAls = DateTime.Now.AddDays(-1); Laufe(t, false, f);
                Pruefe(File.Exists(P(@"alt\neu")) && !File.Exists(P(@"alt\alt")), "nur ältere Dateien löschen");

                // Verknüpfte Ordner dürfen nie verfolgt werden
                Directory.CreateDirectory(P("wertvoll")); File.WriteAllText(P(@"wertvoll\foto"), "x"); Directory.CreateDirectory(P("j"));
                var mk = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c mklink /J \"" + P(@"j\link") + "\" \"" + P("wertvoll") + "\"") { UseShellExecute = false, CreateNoWindow = true }); mk.WaitForExit();
                Pruefe(Directory.Exists(P(@"j\link")), "Junction angelegt");
                Laufe(t, false, Loesch(P("j"))); Laufe(t, false, Loesch(P(@"j\link"))); Laufe(t, false, Loesch(P(@"j\link\foto")));
                Pruefe(File.Exists(P(@"wertvoll\foto")), "Ziel einer Verknüpfung bleibt unberührt");
                Pruefe(SicheresLoeschen.Loesche(P(@"j\link\foto")) == "Pfad ist umgeleitet" && File.Exists(P(@"wertvoll\foto")), "umgeleiteter Pfad wird erkannt");

                // Geschützte Ziele, auch wenn sie irgendwie ausgewählt wurden
                foreach (var g in new[] { @"C:\Windows\System32\pcpurge-erfunden", Path.Combine(Orte.Profil, @"Documents\pcpurge-erfunden"), @"D:\Projekte\pcpurge-erfunden" })
                    Pruefe(Laufe(t, false, Loesch(g)).Posten[0].Text.StartsWith("geschützt"), "geschützt: " + g);
                Pruefe(Schutz.SperrGrund(@"D:\Projekte\x") != null && Schutz.SperrGrund(@"C:\PC-Purge_Backup\x") != null, "Projekte und Sicherungen gesperrt");
                Pruefe(Vertrauen.Gilt(@"d:\projekte\RackIntel\RackIntel.exe") && !Vertrauen.Gilt(@"D:\Projekte2\x.exe") && !Vertrauen.Gilt(@"D:\Projekte\..\x.exe"), "Vertrauensliste");

                // Sichern und löschen
                Directory.CreateDirectory(P(@"waise\u")); File.WriteAllText(P(@"waise\u\spielstand"), "wichtig");
                f = Loesch(P("waise")); f.VorherSichern = true; var r = Laufe(t, false, f);
                Pruefe(!Directory.Exists(P("waise")) && Directory.GetFiles(r.Ordner, "spielstand", SearchOption.AllDirectories).Length == 1, "Waise gesichert und gelöscht: " + Art(r));

                // Offenes Programm, Fehler, Abbruch
                File.WriteAllText(P("cache"), "x"); f = Loesch(P("cache")); f.Prozesse = new[] { "explorer" };
                Pruefe(Laufe(t, false, f).Posten[0].Text.Contains("noch geöffnet") && File.Exists(P("cache")), "offenes Programm");
                r = Laufe(t, false, Tat(l => { throw new Exception("kaputt"); }), Loesch(P("cache")));
                Pruefe(r.Posten[0].Text == "kaputt" && r.Posten[1].Ausgang == Ausgang.Erledigt, "Fehler stoppt nicht den Rest");
                var ab = new CancellationTokenSource(); r = Bereinigung.Starte(new[] { Tat(l => ab.Cancel()), Tat(l => { throw new Exception("darf nicht laufen"); }) }, ab.Token, s => { }, g => true, false);
                Pruefe(r.Abgebrochen && r.Posten[1].Text == "nicht mehr ausgeführt", "Anhalten");
                bool sicher = false; Bereinigung.BackupWurzel = P(@"wertvoll\foto"); bool lief = false;
                try { Bereinigung.Starte(new[] { Tat(l => lief = true) }, CancellationToken.None, s => { }, g => true, false); } catch (SicherungFehlgeschlagen) { sicher = true; }
                Pruefe(sicher && !lief, "ohne Sicherung keine Änderung");
                if (!Rechte.IstAdmin)
                {
                    bool aus = false; Bereinigung.BackupWurzel = P("backup");
                    try { Bereinigung.Starte(new[] { Tat(l => lief = true) }, CancellationToken.None, s => { }, g => false); } catch (OperationCanceledException) { aus = true; }
                    Pruefe(aus && !lief, "Ablehnung ohne Wiederherstellungspunkt");
                }

                // Registry: Autostart aus, toter Eintrag weg, Uninstall, Einstellung
                var cu = Microsoft.Win32.Registry.CurrentUser; const string run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", un = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", ap = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", nm = "PCPurgeTest";
                try
                {
                    using (var k = cu.OpenSubKey(run, true)) k.SetValue(nm, @"C:\GibtEsNicht\x.exe");
                    var s = new Inventar().Starts.Single(q => q.Name == nm);
                    Pruefe(s.Aktiv, "Autostart erkannt"); Laufe(t, false, Tat(l => l.StartAusschalten(s)));
                    Pruefe(!new Inventar().Starts.Single(q => q.Name == nm).Aktiv, "Autostart ausgeschaltet");
                    Laufe(t, false, Tat(l => l.TotenStartEntfernen(s)));
                    Pruefe(!new Inventar().Starts.Any(q => q.Name == nm), "toter Autostart entfernt");
                    using (var k = cu.CreateSubKey(un + "\\" + nm)) { k.SetValue("DisplayName", nm); k.SetValue("UninstallString", @"C:\GibtEsNicht\u.exe"); }
                    var pr = new Inventar().Programme.Single(q => q.Name == nm); Laufe(t, false, Tat(l => l.UninstallEintrag(pr)));
                    Pruefe(!new Inventar().Programme.Any(q => q.Name == nm), "Uninstall-Eintrag entfernt");
                    r = Laufe(t, false, Tat(l => l.UninstallEintrag(new Programm { Schluessel = @"HKEY_CURRENT_USER\Software\Microsoft", Deinstall = @"C:\GibtEsNicht\u.exe" })));
                    Pruefe(r.Posten[0].Text == "unerwarteter Registry-Pfad", "fremder Registry-Pfad abgelehnt");
                    Laufe(t, false, Tat(l => l.WertAufNull(@"Software\" + nm, new[] { "x" })));
                    using (var k = cu.OpenSubKey(@"Software\" + nm)) Pruefe((int)k.GetValue("x") == 0, "Einstellung gesetzt");
                }
                finally
                {
                    using (var k = cu.OpenSubKey(run, true)) k.DeleteValue(nm, false); using (var k = cu.OpenSubKey(ap, true)) if (k != null) k.DeleteValue(nm, false);
                    cu.DeleteSubKeyTree(un + "\\" + nm, false); cu.DeleteSubKeyTree(@"Software\" + nm, false);
                }
                // Geplante Aufgabe
                try
                {
                    int c; Befehl.Lesen("schtasks.exe", "/create /tn PCPurgeTest /tr notepad.exe /sc once /st 23:59 /sd 01/01/2099 /f", CancellationToken.None, 30, out c);
                    if (c != 0) Befehl.Lesen("schtasks.exe", "/create /tn PCPurgeTest /tr notepad.exe /sc once /st 23:59 /f", CancellationToken.None, 30, out c);
                    if (c == 0) { r = Laufe(t, false, Tat(l => l.AufgabeAus(@"\PCPurgeTest"))); Pruefe(!new Inventar().Aufgaben.Single(q => q.Pfad == @"\PCPurgeTest").Aktiv, "Aufgabe deaktiviert: " + Art(r)); }
                    else Console.WriteLine("Hinweis: Aufgabentest ohne Admin nicht möglich");
                }
                finally { int c; Befehl.Lesen("schtasks.exe", "/delete /tn PCPurgeTest /f", CancellationToken.None, 30, out c); }
                r = Laufe(t, false, Tat(l => l.AppEntfernen("Microsoft.PCPurgeErfunden", t)), Tat(l => l.DienstStart("WinDefend-PCPurgeErfunden", "Disabled")));
                Pruefe(r.Posten[0].Text.Contains("nicht auf der Liste") && r.Posten[1].Text == "geschützter Dienst", "fremde Apps und geschützte Dienste sind tabu");
                if (!Rechte.IstAdmin) Pruefe(Laufe(t, false, Tat(l => l.DienstStart("PCPurgeErfunden", "Disabled"))).Posten[0].Text.Contains("Administrator"), "Hinweis auf Administratorrechte");
            }
            finally
            {
                if (Directory.Exists(P(@"j\link"))) Directory.Delete(P(@"j\link"));
                Directory.Delete(t, true);
            }
        }

        static void AdminTests()
        {
            string t = Path.Combine(Path.GetTempPath(), "pcpurge-admin-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(t);
            try
            {
                int c; Befehl.Lesen("sc.exe", "create PCPurgeTest binPath= C:\\Windows\\System32\\notepad.exe start= auto", CancellationToken.None, 30, out c);
                var r = Laufe(t, true, Tat(l => l.DienstStart("PCPurgeTest", "Manual")), Tat(l => l.DienstStart("PCPurgeTest", "Disabled")));
                Console.WriteLine("Admin: Wiederherstellungspunkt=" + r.Punkt + "  " + Art(r, 0) + "  " + Art(r, 1));
                Pruefe(r.Punkt, "Wiederherstellungspunkt"); Pruefe(r.Posten.All(p => p.Ausgang == Ausgang.Erledigt) && new Inventar().Dienste.Single(d => d.Name == "PCPurgeTest").Start == "Disabled", "Dienst umgestellt");
            }
            finally { int c; Befehl.Lesen("sc.exe", "delete PCPurgeTest", CancellationToken.None, 30, out c); Directory.Delete(t, true); }
            string d1 = SicherheitScanner.DefenderOrdner(Path.GetFullPath("src"), CancellationToken.None), d2 = SicherheitScanner.DefenderOrdner(Orte.W("notepad.exe"), CancellationToken.None);
            Console.WriteLine("Admin: Defender Ordner: " + d1 + " | Datei: " + d2);
            Pruefe(d1.StartsWith("Keine Bedrohungen") && d2.StartsWith("Keine Bedrohungen"), "Defender-Prüfung als Administrator");
            var funde = Scanlauf.Alles(new ScanKontext(new[] { @"C:\" }, CancellationToken.None, s => { }));
            foreach (var f in funde.Where(f => f.Gruppe == "System" || f.Gruppe == "Windows Defender" || f.Gruppe == "Nicht geprüft")) Console.WriteLine("Admin-Scan: " + f.RisikoText + " | " + f.Titel + " | " + f.GroesseText + " | " + f.Details);
            Pruefe(!funde.Any(f => f.Details.Contains("als Administrator starten")), "Admin-Scan vollständig");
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
