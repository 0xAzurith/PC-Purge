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
    /// Tests.exe bilder ZIEL        Bilder der Oberfläche mit erfundenen Beispieldaten, deutsch und englisch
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
            string lz = Path.Combine(Path.GetTempPath(), "pcpurge-lizenz-" + Guid.NewGuid().ToString("N"));
            Lizenz.OrdnerLokal = Path.Combine(lz, "l"); Lizenz.OrdnerRoaming = Path.Combine(lz, "r"); Lizenz.Laden();
            AppDomain.CurrentDomain.ProcessExit += (s, e) => { if (Directory.Exists(lz)) Directory.Delete(lz, true); };
            if (a.Length > 2 && a[0] == "scan") { Echt(a[1], a.Skip(2).ToArray()); return 0; }
            if (a.Length > 1 && a[0] == "bilder") { Bilder(a[1]); return 0; }
            SchutzTests(); BefehlTests(); SummenTests(); OrdnerTests(); SignaturTests(); OberflaecheTest(); LizenzTests(); SpracheTests(); BereinigungTests(); if (Rechte.IstAdmin) AdminTests();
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
            foreach (var p in erlaubt) Pruefe(Schutz.SperrGrund(p) == null, "muss erlaubt sein: " + p + " (" + Convert.ToString(Schutz.SperrGrund(p)) + ")");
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
        static string Art(LaufErgebnis e, int i = 0) { return e.Posten[i].Ausgang + " " + e.Posten[i].Text.De; }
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
                Pruefe(SicheresLoeschen.Loesche(P(@"j\link\foto")).De == "Pfad ist umgeleitet" && File.Exists(P(@"wertvoll\foto")), "umgeleiteter Pfad wird erkannt");

                // Geschützte Ziele, auch wenn sie irgendwie ausgewählt wurden
                foreach (var g in new[] { @"C:\Windows\System32\pcpurge-erfunden", Path.Combine(Orte.Profil, @"Documents\pcpurge-erfunden"), @"D:\Projekte\pcpurge-erfunden" })
                    Pruefe(Laufe(t, false, Loesch(g)).Posten[0].Text.De.StartsWith("geschützt"), "geschützt: " + g);
                Pruefe(Schutz.SperrGrund(@"D:\Projekte\x") != null && Schutz.SperrGrund(@"C:\PC-Purge_Backup\x") != null, "Projekte und Sicherungen gesperrt");
                Pruefe(Vertrauen.Gilt(@"d:\projekte\Beispiel\Beispiel.exe") && !Vertrauen.Gilt(@"D:\Projekte2\x.exe") && !Vertrauen.Gilt(@"D:\Projekte\..\x.exe"), "Vertrauensliste");

                // Sichern und löschen
                Directory.CreateDirectory(P(@"waise\u")); File.WriteAllText(P(@"waise\u\spielstand"), "wichtig");
                f = Loesch(P("waise")); f.VorherSichern = true; var r = Laufe(t, false, f);
                Pruefe(!Directory.Exists(P("waise")) && Directory.GetFiles(r.Ordner, "spielstand", SearchOption.AllDirectories).Length == 1, "Waise gesichert und gelöscht: " + Art(r));

                // Offenes Programm, Fehler, Abbruch
                File.WriteAllText(P("cache"), "x"); f = Loesch(P("cache")); f.Prozesse = new[] { "explorer" };
                Pruefe(Laufe(t, false, f).Posten[0].Text.De.Contains("noch geöffnet") && File.Exists(P("cache")), "offenes Programm");
                r = Laufe(t, false, Tat(l => { throw new Exception("kaputt"); }), Loesch(P("cache")));
                Pruefe(r.Posten[0].Text.De == "kaputt" && r.Posten[1].Ausgang == Ausgang.Erledigt, "Fehler stoppt nicht den Rest");
                var ab = new CancellationTokenSource(); r = Bereinigung.Starte(new[] { Tat(l => ab.Cancel()), Tat(l => { throw new Exception("darf nicht laufen"); }) }, ab.Token, s => { }, g => true, false);
                Pruefe(r.Abgebrochen && r.Posten[1].Text.De == "nicht mehr ausgeführt", "Anhalten");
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
                    Pruefe(r.Posten[0].Text.De == "unerwarteter Registry-Pfad", "fremder Registry-Pfad abgelehnt");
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
                Pruefe(r.Posten[0].Text.De.Contains("nicht auf der Liste") && r.Posten[1].Text.De == "geschützter Dienst", "fremde Apps und geschützte Dienste sind tabu");
                if (!Rechte.IstAdmin) Pruefe(Laufe(t, false, Tat(l => l.DienstStart("PCPurgeErfunden", "Disabled"))).Posten[0].Text.De.Contains("Administrator"), "Hinweis auf Administratorrechte");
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
            Txt d1 = SicherheitScanner.DefenderOrdner(Path.GetFullPath("src"), CancellationToken.None), d2 = SicherheitScanner.DefenderOrdner(Orte.W("notepad.exe"), CancellationToken.None);
            Console.WriteLine("Admin: Defender Ordner: " + d1 + " | Datei: " + d2);
            Pruefe(d1.De.StartsWith("Keine Bedrohungen") && d2.De.StartsWith("Keine Bedrohungen"), "Defender-Prüfung als Administrator");
            var funde = Scanlauf.Alles(new ScanKontext(new[] { @"C:\" }, CancellationToken.None, s => { }));
            foreach (var f in funde.Where(f => f.Gruppe.De == "System" || f.Gruppe.De == "Windows Defender" || f.Gruppe.De == "Nicht geprüft")) Console.WriteLine("Admin-Scan: " + f.RisikoText + " | " + f.Titel + " | " + f.GroesseText + " | " + f.Details);
            Pruefe(!funde.Any(f => f.Details.De.Contains("als Administrator starten")), "Admin-Scan vollständig");
        }

        static void Echt(string ziel, string[] laufwerke)
        {
            Directory.CreateDirectory(ziel);
            var uhr = System.Diagnostics.Stopwatch.StartNew();
            var funde = Scanlauf.Alles(new ScanKontext(laufwerke, CancellationToken.None, s => Console.WriteLine(uhr.Elapsed.ToString(@"mm\:ss") + " " + s)));
            File.WriteAllLines(Path.Combine(ziel, "bericht.txt"), funde.Select(f => (f.Kategorie + " | " + f.RisikoText + (f.Waehlbar ? "" : "*") + " | " + f.Gruppe + " | " + f.Titel + " | " + f.GroesseText + " | " + f.DetailsAnzeige + " | " + f.Pfad).ToString()));
            Console.WriteLine(uhr.Elapsed + "  " + funde.Count + " Funde");
            var h = new Hauptfenster(); h.ZeigeFunde(funde);
            foreach (var f in funde.Where(f => f.Kategorie == Kategorie.A && f.Risiko == Risiko.Sicher)) f.Gewaehlt = true;
            Zeige(h.Fenster, 1200, 780);
            for (int i = 0; i < 4; i++) { Seite(h, i); Bild(h.Fenster, Path.Combine(ziel, "seite" + i + ".png")); }
            h.Fenster.Close();
        }

        // ---- Lizenz ----
        static void LizenzLeeren() { foreach (var o in new[] { Lizenz.OrdnerLokal, Lizenz.OrdnerRoaming }) if (Directory.Exists(o)) Directory.Delete(o, true); }
        /// <summary>Stellt den Zustand so her, als wäre der erste Start vor "tage" Tagen gewesen.</summary>
        static void Zeitreise(double tage)
        {
            LizenzLeeren(); Lizenz.Jetzt = () => DateTime.UtcNow.AddDays(-tage); Lizenz.Laden(); Lizenz.Jetzt = () => DateTime.UtcNow; Lizenz.Laden();
        }
        static string TestSchluessel(System.Security.Cryptography.CngKey k, byte kennung = 1)
        {
            var d = new byte[9]; new Random().NextBytes(d); d[0] = kennung;
            using (var e = new System.Security.Cryptography.ECDsaCng(k) { HashAlgorithm = System.Security.Cryptography.CngAlgorithm.Sha256 }) return "PCP-" + Convert.ToBase64String(d.Concat(e.SignData(d)).ToArray()).TrimEnd((char)61).Replace("+", "-").Replace("/", "_");
        }

        static void LizenzTests()
        {
            string echt = Lizenz.OeffentlicherSchluessel;
            try
            {
                Zeitreise(0); Pruefe(Lizenz.Aktiv && Lizenz.Resttage == 30 && !Lizenz.Vollversion, "erster Start: 30 Tage");
                Zeitreise(1.5); Pruefe(Lizenz.Resttage == 29, "Tag 2: " + Lizenz.Resttage);
                Zeitreise(29.5); Pruefe(Lizenz.Aktiv && Lizenz.Resttage == 1, "letzter Tag: " + Lizenz.Resttage);
                Zeitreise(30.01); Pruefe(!Lizenz.Aktiv && Lizenz.Resttage == 0, "nach 30 Tagen gesperrt");
                Lizenz.Jetzt = () => DateTime.UtcNow.AddDays(-25); Lizenz.Laden(); Pruefe(!Lizenz.Aktiv, "Uhr zurückstellen hilft nicht"); Lizenz.Jetzt = () => DateTime.UtcNow;
                foreach (var o in new[] { Lizenz.OrdnerLokal, Lizenz.OrdnerRoaming }) { Zeitreise(40); Directory.Delete(o, true); Lizenz.Laden(); Pruefe(!Lizenz.Aktiv, "eine gelöschte Datei hilft nicht"); }
                Zeitreise(0); foreach (var o in new[] { Lizenz.OrdnerLokal, Lizenz.OrdnerRoaming }) File.WriteAllText(Path.Combine(o, "trial.txt"), "1|2|x"); Lizenz.Laden(); Pruefe(!Lizenz.Aktiv, "veränderte Dateien");

                // Gesperrt: nur noch einfacher Datenmüll und Defender
                Zeitreise(40);
                Func<Kategorie, Risiko, Massnahme, bool> frei = (k, r, m) => Lizenz.Frei(new Fund { Kategorie = k, Risiko = r, Art = m });
                Pruefe(frei(Kategorie.A, Risiko.Sicher, Massnahme.Loeschen) && frei(Kategorie.C, Risiko.Verdaechtig, Massnahme.DefenderPruefung), "bleibt frei");
                Pruefe(!frei(Kategorie.A, Risiko.Pruefen, Massnahme.Loeschen) && !frei(Kategorie.A, Risiko.Sicher, Massnahme.System) && !frei(Kategorie.F, Risiko.Sicher, Massnahme.Einstellung) && !frei(Kategorie.D, Risiko.Sicher, Massnahme.AppEntfernen) && !frei(Kategorie.B, Risiko.Sicher, Massnahme.Loeschen), "ist gesperrt");
                string t = Path.Combine(Path.GetTempPath(), "pcpurge-test-" + Guid.NewGuid().ToString("N")); Directory.CreateDirectory(t);
                try { bool lief = false; var erg = Laufe(t, false, Tat(l => lief = true)); Pruefe(!lief && erg.Posten[0].Text.De == "nur in der Vollversion", "Sperre gilt auch im Kern"); } finally { Directory.Delete(t, true); }

                // Schlüssel (mit eigenem Testschlüsselpaar)
                using (var k = System.Security.Cryptography.CngKey.Create(System.Security.Cryptography.CngAlgorithm.ECDsaP256))
                {
                    string s = TestSchluessel(k); Pruefe(!Lizenz.Aktiviere(s), "fremd signierter Schlüssel");
                    Lizenz.OeffentlicherSchluessel = Convert.ToBase64String(k.Export(System.Security.Cryptography.CngKeyBlobFormat.EccPublicBlob));
                    foreach (var f in new[] { null, "", "PCP-", "PCP-abc", "quatsch", s.Substring(0, s.Length - 4), "PCP-" + new string((char)65, 98), s.Substring(0, 10) + (s[10] == (char)65 ? "B" : "A") + s.Substring(11), TestSchluessel(k, 2), "PCP-ä€" }) Pruefe(!Lizenz.Aktiviere(f) && !Lizenz.Aktiv, "falscher Schlüssel: " + f);
                    Pruefe(Lizenz.Aktiviere("  " + s.Substring(0, 40) + "\r\n " + s.Substring(40) + " ") && Lizenz.Vollversion && Lizenz.Aktiv, "echter Schlüssel, auch mit Umbruch");
                    Lizenz.Laden(); Pruefe(Lizenz.Vollversion && frei(Kategorie.F, Risiko.Sicher, Massnahme.Einstellung), "Freischaltung bleibt nach Neustart");
                    Lizenz.OeffentlicherSchluessel = echt; Lizenz.Laden(); Pruefe(!Lizenz.Vollversion, "Schlüssel gilt nur für dieses Programm");
                }
            }
            finally { Lizenz.OeffentlicherSchluessel = echt; Lizenz.Jetzt = () => DateTime.UtcNow; Zeitreise(0); }
        }

        // ---- Sprache ----
        static void Zeige(Window w, double breite, double hoehe)
        {
            w.WindowStartupLocation = WindowStartupLocation.Manual; w.Left = -20000; w.Top = -20000; w.Width = breite; if (w.SizeToContent == SizeToContent.Manual) w.Height = hoehe; w.ShowInTaskbar = false; w.ShowActivated = false; w.Show(); Ruhe(w);
        }
        static void Ruhe(Window w) { w.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle); }
        static void Seite(Hauptfenster h, int i) { ((RadioButton)h.Fenster.FindName("Nav" + i)).IsChecked = true; Ruhe(h.Fenster); }
        static void Bild(Window w, string datei)
        {
            Ruhe(w); var c = (FrameworkElement)w.Content; var g = new Rect(0, 0, c.ActualWidth + c.Margin.Left + c.Margin.Right, c.ActualHeight + c.Margin.Top + c.Margin.Bottom);
            var v = new DrawingVisual(); using (var dc = v.RenderOpen()) { dc.DrawRectangle(w.Background, null, g); dc.DrawRectangle(new VisualBrush(c) { Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top }, null, new Rect(c.Margin.Left, c.Margin.Top, c.ActualWidth, c.ActualHeight)); }
            var b = new RenderTargetBitmap((int)g.Width, (int)g.Height, 96, 96, PixelFormats.Pbgra32); b.Render(v);
            var e = new PngBitmapEncoder(); e.Frames.Add(BitmapFrame.Create(b)); using (var fs = File.Create(datei)) e.Save(fs);
        }
        static IEnumerable<DependencyObject> Baum(DependencyObject o)
        {
            yield return o;
            for (int i = 0; i < VisualTreeHelper.GetChildrenCount(o); i++) foreach (var k in Baum(VisualTreeHelper.GetChild(o, i))) yield return k;
        }

        static void Waehle(Hauptfenster h, bool en) { ((RadioButton)h.Fenster.FindName(en ? "SpracheEn" : "SpracheDe")).IsChecked = true; Ruhe(h.Fenster); }

        /// <summary>Sucht abgeschnittene, überlappende und (im Englischen) deutsche Texte.</summary>
        static void PruefeTexte(Window w, bool en, string wo)
        {
            Ruhe(w); var wurzel = (FrameworkElement)w.Content; var rahmen = new Rect(0, 0, wurzel.ActualWidth, wurzel.ActualHeight);
            foreach (var t in Baum(wurzel).OfType<TextBlock>().Where(t => t.IsVisible && t.Text != ""))
            {
                string n = wo + (en ? " EN" : " DE") + ": " + t.Text;
                if (en) Pruefe(!System.Text.RegularExpressions.Regex.IsMatch(t.Text, "[äöüÄÖÜß„]"), "deutscher Text " + n);
                if (t.TextWrapping == TextWrapping.NoWrap && t.FontFamily.Source != "Consolas")
                {
                    var ft = new FormattedText(t.Text, System.Globalization.CultureInfo.InvariantCulture, FlowDirection.LeftToRight, new Typeface(t.FontFamily, t.FontStyle, t.FontWeight, t.FontStretch), t.FontSize, Brushes.Black, null, TextFormattingMode.Display, 1);
                    Pruefe(ft.WidthIncludingTrailingWhitespace <= t.ActualWidth + 2.5, "abgeschnitten (" + (int)ft.Width + " > " + (int)t.ActualWidth + ") " + n);
                }
                var r = t.TransformToAncestor(wurzel).TransformBounds(new Rect(t.RenderSize));
                Pruefe(r.Left >= -1 && r.Right <= rahmen.Right + 1, "ragt heraus " + n);
            }
            var fest = Baum(wurzel).OfType<FrameworkElement>().Where(x => x.IsVisible && (x is Button || x is RadioButton || x.Name == "SeitenTitel" || x.Name == "SeitenText")).Select(x => new { x, r = x.TransformToAncestor(wurzel).TransformBounds(new Rect(x.RenderSize)) }).ToList();
            for (int i = 0; i < fest.Count; i++) for (int j = i + 1; j < fest.Count; j++) { var s = Rect.Intersect(fest[i].r, fest[j].r); Pruefe(s.IsEmpty || s.Width < 1 || s.Height < 1, "überlappt " + wo + ": " + fest[i].x + " / " + fest[j].x); }
        }

        static void SpracheTests()
        {
            string alt = Sprache.Datei, t = Path.Combine(Path.GetTempPath(), "pcpurge-test-" + Guid.NewGuid().ToString("N"));
            Sprache.Datei = Path.Combine(t, "language.txt");
            try
            {
                foreach (var k in new[] { "de-DE", "de-AT", "de-CH", "de" }) { Sprache.Laden(k); Pruefe(!Sprache.En, "Deutsch bei " + k); }
                foreach (var k in new[] { "en-US", "fr-FR", "den-X", "" }) { Sprache.Laden(k); Pruefe(Sprache.En, "Englisch bei " + k); }
                Pruefe(!File.Exists(Sprache.Datei), "automatische Wahl wird nicht festgeschrieben");
                Pruefe(Format.Bytes(1610612736).De == "1,5 GB" && Format.Bytes(1610612736).En == "1.5 GB", "Zahlenformat");
                Sprache.Setze(false);

                var h = new Hauptfenster(); h.ZeigeLaufwerke(BeispielLaufwerke()); Zeige(h.Fenster, 980, 620);
                h.ZeigeFunde(Beispiele()); var f = Beispiele();
                foreach (bool en in new[] { true, false, true })
                {
                    Waehle(h, en);
                    Pruefe(Sprache.En == en && File.ReadAllText(Sprache.Datei) == (en ? "en" : "de"), "Wahl wird gemerkt");
                    Sprache.Laden(en ? "de-DE" : "en-US"); Pruefe(Sprache.En == en, "gemerkte Wahl geht vor Windows-Sprache");
                    for (int i = 0; i < 4; i++) { Seite(h, i); PruefeTexte(h.Fenster, en, "Seite " + i); }
                    Pruefe((string)((Button)h.Fenster.FindName("ScanKnopf")).Content == (en ? "Scan system" : "System scannen"), "Knopf übersetzt");
                    Seite(h, 1); Pruefe(Baum(h.Fenster).OfType<TextBlock>().Any(x => x.IsVisible && x.Text == (en ? "Recycle Bin on C:" : "Papierkorb auf C:")), "vorhandene Funde wechseln mit");
                    var plan = Vorschau.Text(f).ToString(); Pruefe(plan.Contains(en ? "[Review]" : "[Prüfen]") && plan.Contains(en ? "Nothing has been changed yet" : "Noch ist nichts verändert"), "Aktionsplan übersetzt");
                    var e = new LaufErgebnis { Ordner = @"C:\PC-Purge_Backup\x", DateienUebersprungen = 2 }; e.Vorher[@"C:\"] = 1L << 30; e.Nachher[@"C:\"] = 2L << 30;
                    e.Posten.Add(new Posten { Fund = f[0], Ausgang = Ausgang.Erledigt, Text = Format.Bytes(5 << 20) + L.T(" gelöscht", " deleted") }); e.Posten.Add(new Posten { Fund = f[1], Ausgang = Ausgang.Uebersprungen, Text = L.T("nicht mehr ausgeführt", "not run") });
                    string text = e.Text().ToString(); Pruefe(text.Contains(en ? "FREE SPACE" : "FREIER SPEICHER") && text.Contains(en ? "1 done,  0 partly done,  1 skipped" : "1 erledigt,  0 teilweise erledigt,  1 übersprungen"), "Abschlussbericht übersetzt: " + text);
                    if (en) foreach (var s in new[] { plan, text }) Pruefe(!System.Text.RegularExpressions.Regex.IsMatch(s, "[äöüÄÖÜß„]"), "deutscher Rest im Bericht: " + s);
                    var d = h.TextFenster(L.T("Bereinigung bestätigen", "Confirm cleanup"), plan, "x.txt", L.T("Jetzt bereinigen", "Clean now"), L.T("Ich habe die 12 mit „Prüfen“ oder „Verdächtig“ markierten Punkte geprüft.", "I have checked the 12 items marked “Review” or “Suspicious”.")); Zeige(d, 860, 600); PruefeTexte(d, en, "Dialog"); d.Close();
                    foreach (var tag in new[] { 0, 99 }) { Zeitreise(tag); h.LizenzAnzeige(); Seite(h, 0); PruefeTexte(h.Fenster, en, "Lizenz " + tag); var li = h.LizenzFenster(); Zeige(li, 600, 500); PruefeTexte(li, en, "Lizenzfenster " + tag); li.Close(); } Zeitreise(0);
                    var q = h.FrageFenster("x", "x", 0, new[] { L.T("Als Administrator neu starten", "Restart as administrator"), L.T("Ohne Wiederherstellungspunkt bereinigen", "Clean without restore point"), L.T("Abbrechen", "Cancel") }, n => { }); Zeige(q, 720, 200); PruefeTexte(q, en, "Frage"); q.Close();
                }
                h.Fenster.Close();

                // Jedes Textpaar im Quellcode: beide Seiten gefüllt, Englisch ohne deutsche Zeichen, gleiche Ränder
                int paare = 0;
                foreach (var datei in Directory.GetFiles("src", "*.cs", SearchOption.AllDirectories))
                    foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(datei), "L\\.T\\(@?\"((?:\\\\.|[^\"\\\\])*)\", @?\"((?:\\\\.|[^\"\\\\])*)\"\\)"))
                    {
                        string de = m.Groups[1].Value, en = m.Groups[2].Value; paare++;
                        Pruefe(en != "" && !System.Text.RegularExpressions.Regex.IsMatch(en, "[äöüÄÖÜß„]") && de.EndsWith(" ") == en.EndsWith(" "), "Textpaar: " + de + " = " + en);
                    }
                Pruefe(paare > 250, "Textpaare gefunden: " + paare);
            }
            finally { Sprache.Datei = alt; Sprache.Setze(false); if (Directory.Exists(t)) Directory.Delete(t, true); }
        }

        static List<LaufwerkAnzeige> BeispielLaufwerke()
        {
            Func<string, Txt, long, long, bool, LaufwerkAnzeige> l = (w, n, frei, ges, an) => new LaufwerkAnzeige { Wurzel = w, Titel = w.TrimEnd('\\') + "  " + n, Text = Format.Bytes(frei << 30) + L.T(" frei von ", " free of ") + Format.Bytes(ges << 30), Balken = 232 * (1 - frei / (double)ges), Farbe = Farben.Fuer(frei * 10 < ges ? Risiko.Verdaechtig : Risiko.Sicher), Gewaehlt = an };
            return new List<LaufwerkAnzeige> { l(@"C:\", "Windows", 21, 476, true), l(@"D:\", L.T("Lokaler Datenträger", "Local Disk"), 612, 931, false) };
        }

        static List<Fund> Beispiele()
        {
            var x = new ScanKontext(new[] { @"C:\" }, CancellationToken.None, null); const string u = @"C:\Users\Alex\";
            Action<Kategorie, Txt, Txt, Risiko, long, Txt, Txt, string> a = (k, g, n, r, mb, d, ak, p) => x.Add(new Fund { Kategorie = k, Gruppe = g, Titel = n, Risiko = r, Groesse = k == Kategorie.E ? 0 : mb << 20, Ram = k == Kategorie.E ? mb << 20 : 0, Details = d, Aktion = ak, Pfad = p, Tun = l => { } });
            Txt junk = L.T("Datenmüll", "Junk files"), inhalt = L.T("Inhalt löschen", "Delete contents");
            a(Kategorie.A, junk, L.T("Temporäre Dateien (Benutzer)", "Temporary files (user)"), Risiko.Sicher, 1840, L.T("Nur Dateien, die älter als ein Tag sind.", "Only files older than one day."), L.T("Ältere Dateien löschen", "Delete older files"), u + @"AppData\Local\Temp");
            a(Kategorie.A, junk, L.T("Papierkorb auf C:", "Recycle Bin on C:"), Risiko.Pruefen, 734, L.T("Vorher hineinschauen: Danach sind die Dateien endgültig weg.", "Take a look first: the files will be gone for good."), L.T("Papierkorb leeren", "Empty Recycle Bin"), @"C:\$Recycle.Bin");
            a(Kategorie.A, junk, L.T("Windows-Update-Downloads", "Windows Update downloads"), Risiko.Sicher, 3120, L.T("Windows lädt sie bei Bedarf neu.", "Windows downloads them again if needed."), inhalt, @"C:\Windows\SoftwareDistribution\Download");
            a(Kategorie.A, L.T("Grafik & Treiber", "Graphics & drivers"), L.T("NVIDIA-Shader-Cache (älter als 30 Tage)", "NVIDIA shader cache (older than 30 days)"), Risiko.Sicher, 2210, L.T("Spiele laden einmalig etwas langsamer.", "Games load a little slower once."), L.T("Ältere Dateien löschen", "Delete older files"), u + @"AppData\Local\NVIDIA\DXCache");
            a(Kategorie.A, L.T("Programm-Caches", "App caches"), "Edge" + L.T(": Browser-Cache", ": browser cache"), Risiko.Sicher, 912, L.T("Passwörter, Lesezeichen und Anmeldungen bleiben. Browser vorher schließen.", "Passwords, bookmarks and sign-ins are kept. Close the browser first."), inhalt, u + @"AppData\Local\Microsoft\Edge\User Data\Default\Cache");
            a(Kategorie.B, L.T("Vermutlich verwaiste Ordner", "Probably orphaned folders"), "OldPhotoTool", Risiko.Pruefen, 318, L.T("Keine passende Software gefunden, zuletzt verändert am ", "No matching software found, last modified ") + L.Datum(new DateTime(2024, 3, 9)) + L.T(". Kann Spielstände oder Einstellungen enthalten.", ". May contain saved games or settings."), L.T("Sichern und löschen", "Back up and delete"), u + @"AppData\Roaming\OldPhotoTool");
            a(Kategorie.C, L.T("Portable & heruntergeladene Programme", "Portable & downloaded programs"), "FreeConverterSetup.exe", Risiko.Verdaechtig, 0, L.T("Nicht installiert", "Not installed") + ": " + L.T("keine digitale Signatur", "no digital signature") + L.T(", ungewöhnlicher Speicherort.", ", unusual location."), L.T("Mit Defender prüfen", "Scan with Defender"), u + @"Downloads\FreeConverterSetup.exe");
            a(Kategorie.C, "Windows Defender", L.T("Ausnahme: ", "Exclusion: ") + @"D:\Dev", Risiko.Pruefen, 0, L.T("Wird vom Virenschutz übersprungen. Selbst angelegt?", "Skipped by the antivirus. Did you add it yourself?"), L.T("Ausnahme entfernen", "Remove exclusion"), @"D:\Dev");
            x.Hinweis(Kategorie.C, "Windows Defender", L.T("Echtzeitschutz", "Real-time protection"), L.T("Aktiv. Alles in Ordnung.", "Active. Everything is fine."));
            a(Kategorie.D, L.T("Vorinstallierte Apps", "Preinstalled apps"), L.T("Nachrichten", "News"), Risiko.Sicher, 48, "", L.T("Daten sichern und deinstallieren", "Back up data and uninstall"), "Microsoft.BingNews");
            a(Kategorie.D, L.T("Vorinstallierte Apps", "Preinstalled apps"), "Clipchamp", Risiko.Pruefen, 96, L.T("Vorher Videos exportieren: Projekte gehen verloren.", "Export your videos first: projects will be lost."), L.T("Daten sichern und deinstallieren", "Back up data and uninstall"), "Clipchamp.Clipchamp");
            a(Kategorie.E, L.T("Programme", "Programs"), "Discord", Risiko.Pruefen, 412, L.T("Startet automatisch mit.", "Starts with Windows."), L.T("Autostart ausschalten", "Turn off startup"), u + @"AppData\Local\Discord\Update.exe --processStart Discord.exe");
            foreach (var s in OptimierungScanner.Liste) a(Kategorie.F, L.Paar(s[0]), L.Paar(s[1]), s[5] == "S" ? Risiko.Sicher : Risiko.Pruefen, 0, L.Paar(s[2]), L.T("Ausschalten", "Turn off"), @"HKEY_CURRENT_USER\" + s[3]);
            return x.Ergebnis();
        }

        static void Bilder(string ziel)
        {
            Directory.CreateDirectory(ziel); Sprache.Datei = Path.Combine(Path.GetTempPath(), "pcpurge-bilder-sprache.txt");
            var h = new Hauptfenster(); h.ZeigeLaufwerke(BeispielLaufwerke()); var f = Beispiele(); h.ZeigeFunde(f); Zeige(h.Fenster, 1200, 780);
            h.Melde(L.T("19 Funde in 14 Sekunden. Es wurde nichts verändert.", "19 findings in 14 seconds. Nothing was changed."));
            foreach (var q in f.Where(q => q.Kategorie == Kategorie.A && q.Risiko == Risiko.Sicher)) q.Gewaehlt = true;
            foreach (bool en in new[] { true, false })
            {
                Waehle(h, en); string s = en ? "-en.png" : "-de.png"; var namen = new[] { "overview", "storage", "bloatware", "security" };
                for (int i = 0; i < 4; i++) { Seite(h, i); Bild(h.Fenster, Path.Combine(ziel, namen[i] + s)); }
                var d = h.TextFenster(L.T("Bereinigung bestätigen", "Confirm cleanup"), Vorschau.Text(f.Where(q => q.Gewaehlt).ToList()), "x.txt", L.T("Jetzt bereinigen", "Clean now")); Zeige(d, 860, 600); Bild(d, Path.Combine(ziel, "confirm" + s)); d.Close();
                var lf = h.LizenzFenster(); Zeige(lf, 600, 500); Bild(lf, Path.Combine(ziel, "license" + s)); lf.Close();
                Zeitreise(99); h.LizenzAnzeige(); Seite(h, 0); Bild(h.Fenster, Path.Combine(ziel, "expired" + s)); lf = h.LizenzFenster(); Zeige(lf, 600, 500); Bild(lf, Path.Combine(ziel, "license-expired" + s)); lf.Close(); Zeitreise(0); h.LizenzAnzeige();
                var fr = h.FrageFenster("x", L.T("PC-Purge läuft ohne Administratorrechte.", "PC-Purge is running without administrator rights."), 0, new[] { L.T("Als Administrator neu starten", "Restart as administrator"), L.T("Ohne Wiederherstellungspunkt bereinigen", "Clean without restore point"), L.T("Abbrechen", "Cancel") }, n => { }); Zeige(fr, 720, 200); Bild(fr, Path.Combine(ziel, "question" + s)); fr.Close();
            }
            h.Fenster.Close(); File.Delete(Sprache.Datei);
        }
    }
}
