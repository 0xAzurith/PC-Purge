using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace PCPurge
{
    /// <summary>Kategorie A: Datenmüll und große Brocken.</summary>
    public static class SpeicherScanner
    {
        const long MB = 1L << 20, GB = 1L << 30;

        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.A, "Papierkorb", () => Papierkoerbe(x));
            if (x.SystemlaufwerkGewaehlt)
            {
                x.Bereich(Kategorie.A, "Ruhezustand", () => Ruhezustand(x));
                x.Bereich(Kategorie.A, "Windows-Zwischenspeicher", () => WindowsCaches(x));
            }
            x.Bereich(Kategorie.A, "Grafik-Caches", () => Grafik(x));
            x.Bereich(Kategorie.A, "Browser- und App-Caches", () => Apps(x));
            x.Bereich(Kategorie.A, "Entwickler-Caches", () => Entwickler(x));
            x.Bereich(Kategorie.A, "Große App-Daten", () => AppDaten(x));
            x.Bereich(Kategorie.A, "Top-Speicherfresser", () => Top(x));
            if (x.SystemlaufwerkGewaehlt)
            {
                x.Bereich(Kategorie.A, "Wiederherstellungspunkte", () => Schatten(x));
                x.Bereich(Kategorie.A, "Windows-Komponentenspeicher (1–3 Minuten)", () => WinSxS(x));
            }
        }

        /// <summary>Misst Pfade und legt daraus einen Fund an, sofern er groß genug ist.</summary>
        static void Cache(ScanKontext x, string gruppe, string titel, Risiko r, string details, long minimum, DateTime? aelterAls, params string[] pfade)
        {
            CacheP(x, gruppe, titel, r, details, minimum, aelterAls, new string[0], pfade);
        }
        static void CacheP(ScanKontext x, string gruppe, string titel, Risiko r, string details, long minimum, DateTime? aelterAls, string[] prozesse, string[] pfade)
        {
            long summe = 0; var da = new List<string>(); bool luecke = false;
            foreach (var p in pfade.Where(p => x.LaufwerkGewaehlt(p) && (Directory.Exists(p) || File.Exists(p))))
            {
                var i = Ordner.Messen(p, x.Abbruch, aelterAls);
                if (i.Unvollstaendig) luecke = true;
                if (i.Groesse > 0) { summe += i.Groesse; da.Add(p); }
            }
            if (summe < minimum || da.Count == 0)
            {
                if (luecke && !x.IstAdmin) x.Hinweis(Kategorie.A, gruppe, titel, "Ohne Administratorrechte nicht vollständig lesbar.");
                return;
            }
            if (luecke && !x.IstAdmin) details += " Größe ohne Administratorrechte evtl. unvollständig.";
            x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = gruppe, Titel = titel, Pfade = da, Pfad = string.Join("  |  ", da), Groesse = summe, Risiko = r, Art = Massnahme.Loeschen, NurInhalt = true, AelterAls = aelterAls, Prozesse = prozesse, Details = details, Aktion = aelterAls.HasValue ? "Ältere Dateien löschen" : "Inhalt löschen" });
        }

        static void Papierkoerbe(ScanKontext x)
        {
            foreach (var l in x.Laufwerke)
            {
                long g = Papierkorb.Groesse(l);
                if (g > MB) x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "Datenmüll", Titel = "Papierkorb auf " + l.TrimEnd('\\'), Pfad = l + "$Recycle.Bin", Groesse = g, Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = "Vorher hineinschauen: Danach sind die Dateien endgültig weg.", Aktion = "Papierkorb leeren", Tun = y => y.PapierkorbLeeren(l) });
            }
        }

        static void Ruhezustand(ScanKontext x)
        {
            var f = new DirectoryInfo(Orte.SystemLaufwerk).GetFiles("hiberfil.sys").FirstOrDefault();
            if (f == null) return;
            bool akku = (SystemInformation.PowerStatus.BatteryChargeStatus & BatteryChargeStatus.NoSystemBattery) == 0;
            x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "System", Titel = "Ruhezustand und Schnellstart", Pfad = f.FullName, Groesse = f.Length, Risiko = akku ? Risiko.Pruefen : Risiko.Sicher, Art = Massnahme.System, Details = akku ? "Laptop: Der Ruhezustand sichert offene Arbeit bei leerem Akku." : "Normaler Standby bleibt erhalten, der PC startet etwas langsamer.", Aktion = "Abschalten (powercfg -h off)", Tun = l => l.RuhezustandAus() });
        }

        static void WindowsCaches(ScanKontext x)
        {
            const string g = "Datenmüll"; var gestern = DateTime.Now.AddDays(-1);
            Cache(x, g, "Temporäre Dateien (Benutzer)", Risiko.Sicher, "Nur Dateien, die älter als ein Tag sind.", MB, gestern, Orte.Temp);
            Cache(x, g, "Temporäre Dateien (Windows)", Risiko.Sicher, "Nur Dateien, die älter als ein Tag sind.", MB, gestern, Orte.W("Temp"));
            Cache(x, g, "Windows-Update-Downloads", Risiko.Sicher, "Windows lädt sie bei Bedarf neu.", MB, null, Orte.W(@"SoftwareDistribution\Download"));
            Cache(x, g, "Übermittlungsoptimierung", Risiko.Sicher, "Zwischenspeicher für Updates.", MB, null, Orte.W(@"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"));
            Cache(x, g, "Absturzberichte", Risiko.Sicher, "Nur nötig, wenn gerade ein Absturz untersucht wird.", MB, null, Orte.L("CrashDumps"), Orte.W("Minidump"), Orte.W("MEMORY.DMP"), Orte.W("LiveKernelReports"), Path.Combine(Orte.ProgramData, @"Microsoft\Windows\WER\ReportArchive"), Path.Combine(Orte.ProgramData, @"Microsoft\Windows\WER\ReportQueue"));
            foreach (var n in new[] { "Windows.old", "$Windows.~BT", "$Windows.~WS" })
            {
                string p = Orte.SystemLaufwerk + n;
                if (Directory.Exists(p)) x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "System", Titel = "Reste eines Windows-Upgrades: " + n, Pfad = p, Pfade = { p }, Groesse = Ordner.Messen(p, x.Abbruch).Groesse, Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = "Bitte über Einstellungen > System > Speicher > Temporäre Dateien entfernen. Danach ist keine Rückkehr zur alten Version möglich." });
            }
        }

        static void Grafik(ScanKontext x)
        {
            const string g = "Grafik & Treiber"; var alt = DateTime.Now.AddDays(-30);
            Cache(x, g, "NVIDIA-Shader-Cache (älter als 30 Tage)", Risiko.Sicher, "Spiele laden einmalig etwas langsamer.", 10 * MB, alt, Orte.L(@"NVIDIA\DXCache"), Orte.L(@"NVIDIA\GLCache"), Path.Combine(Orte.LocalLow, @"NVIDIA\PerDriverVersion\DXCache"));
            Cache(x, g, "AMD-Shader-Cache (älter als 30 Tage)", Risiko.Sicher, "Spiele laden einmalig etwas langsamer.", 10 * MB, alt, Orte.L(@"AMD\DxCache"), Orte.L(@"AMD\DxcCache"), Orte.L(@"AMD\VkCache"), Orte.L(@"AMD\GLCache"));
            Cache(x, g, "DirectX- und Intel-Shader-Cache", Risiko.Sicher, "Wird automatisch neu angelegt.", 10 * MB, null, Orte.L("D3DSCache"), Path.Combine(Orte.LocalLow, @"Intel\ShaderCache"));
            Cache(x, g, "NVIDIA-Treiberpakete", Risiko.Sicher, "Nur Installationspakete; der installierte Treiber bleibt.", 10 * MB, null, Path.Combine(Orte.ProgramData, @"NVIDIA Corporation\Downloader"), Path.Combine(Orte.ProgramData, @"NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts"), Orte.SystemLaufwerk + "NVIDIA");
            Cache(x, g, "AMD-Treiberpakete", Risiko.Sicher, "Nur Installationspakete; der installierte Treiber bleibt.", 10 * MB, null, Orte.SystemLaufwerk + "AMD");
        }

        static void Apps(ScanKontext x)
        {
            const string g = "Programm-Caches";
            foreach (var b in new[] { new[] { "Brave", @"BraveSoftware\Brave-Browser", "brave" }, new[] { "Chrome", @"Google\Chrome", "chrome" }, new[] { "Edge", @"Microsoft\Edge", "msedge" }, new[] { "Vivaldi", "Vivaldi", "vivaldi" } })
            {
                var pfade = Ordner.Unterordner(Orte.L(b[1] + @"\User Data")).Where(p => Regex.IsMatch(Path.GetFileName(p), @"^(Default|Profile \d+)$"))
                    .SelectMany(p => new[] { "Cache", "Code Cache", "GPUCache" }.Select(c => Path.Combine(p, c))).ToArray();
                CacheP(x, g, b[0] + ": Browser-Cache", Risiko.Sicher, "Passwörter, Lesezeichen und Anmeldungen bleiben. Browser vorher schließen.", 20 * MB, null, new[] { b[2] }, pfade);
            }
            CacheP(x, g, "Firefox: Browser-Cache", Risiko.Sicher, "Passwörter und Lesezeichen bleiben. Browser vorher schließen.", 20 * MB, null, new[] { "firefox" }, Ordner.Unterordner(Orte.L(@"Mozilla\Firefox\Profiles")).Select(p => Path.Combine(p, "cache2")).ToArray());
            CacheP(x, g, "Discord-Cache", Risiko.Sicher, "Wird bei Bedarf neu geladen. Discord vorher schließen.", 20 * MB, null, new[] { "Discord" }, new[] { Path.Combine(Orte.Roaming, @"discord\Cache"), Path.Combine(Orte.Roaming, @"discord\Code Cache"), Path.Combine(Orte.Roaming, @"discord\GPUCache") });
            var spotify = Ordner.Unterordner(Orte.L("Packages")).Where(p => Path.GetFileName(p).StartsWith("SpotifyAB.")).Select(p => Path.Combine(p, @"LocalCache\Spotify\Data")).Concat(new[] { Orte.L(@"Spotify\Data"), Orte.L(@"Spotify\Storage") }).ToArray();
            CacheP(x, g, "Spotify-Cache", Risiko.Pruefen, "Enthält auch Musik, die du zum Offline-Hören geladen hast. Spotify vorher schließen.", 50 * MB, null, new[] { "Spotify" }, spotify);
        }

        static void Entwickler(ScanKontext x)
        {
            const string g = "Entwickler-Caches"; string p = Orte.Profil;
            Action<string, string[]> c = (t, o) => Cache(x, g, t, Risiko.Sicher, "Wird beim nächsten Bauen neu heruntergeladen.", 20 * MB, null, o);
            c("Gradle-Cache", new[] { Path.Combine(p, @".gradle\caches") });
            c("npm-Cache", new[] { Orte.L("npm-cache"), Path.Combine(Orte.Roaming, "npm-cache") });
            c("pip-Cache", new[] { Orte.L(@"pip\cache") });
            c("NuGet-Cache", new[] { Path.Combine(p, @".nuget\packages"), Orte.L(@"NuGet\v3-cache") });
            c("Yarn- und pnpm-Cache", new[] { Orte.L(@"Yarn\Cache"), Orte.L("pnpm-cache") });
            c("uv-Cache", new[] { Orte.L(@"uv\cache") });
            c("Cargo-Cache", new[] { Path.Combine(p, @".cargo\registry\cache") });
            foreach (var avd in Ordner.Unterordner(Path.Combine(p, @".android\avd")).Where(d => d.EndsWith(".avd") && x.LaufwerkGewaehlt(d)))
            {
                var i = Ordner.Messen(avd, x.Abbruch);
                x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = g, Titel = "Android-Emulator " + Path.GetFileNameWithoutExtension(avd), Pfade = new[] { avd, Path.ChangeExtension(avd, ".ini") }.ToList(), Pfad = avd, Prozesse = new[] { "qemu-system.*", "emulator.*" }, Groesse = i.Groesse, Risiko = Risiko.Pruefen, Art = Massnahme.Loeschen, Details = "Zuletzt verändert am " + i.Neueste.ToString("dd.MM.yyyy") + ". Alle Daten im Emulator gehen verloren.", Aktion = "Emulator löschen" });
            }
            string docker = Orte.L(@"Docker\wsl");
            if (Directory.Exists(docker) && x.LaufwerkGewaehlt(docker))
                x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = g, Titel = "Docker-Daten", Pfad = docker, Groesse = Ordner.Messen(docker, x.Abbruch).Groesse, Waehlbar = false, Risiko = Risiko.Pruefen, Details = "Bitte in Docker selbst aufräumen." });
        }

        static readonly string[] medien = { ".mp4", ".mov", ".mkv", ".avi", ".webm", ".mp3", ".wav", ".m4a", ".jpg", ".jpeg", ".png", ".heic", ".docx", ".xlsx", ".pdf", ".psd" };

        static void AppDaten(ScanKontext x)
        {
            if (!x.LaufwerkGewaehlt(Orte.Local)) return;
            foreach (var d in Ordner.Unterordner(Orte.L("Packages")).Where(d => !Path.GetFileName(d).StartsWith("SpotifyAB.")))
            {
                int n = 0, blobs = 0;
                var i = Ordner.Messen(d, x.Abbruch, null, null, (f, g) =>
                {
                    if (g > 200 * 1024 && medien.Any(e => f.EndsWith(e, StringComparison.OrdinalIgnoreCase))) n++;
                    if (g > 50 * MB && Regex.IsMatch(f, @"\\(IndexedDB|File System)\\", RegexOptions.IgnoreCase)) blobs++;
                });
                if (i.Groesse < 500 * MB) continue;
                string warn = blobs > 0 ? blobs + " große Dateien im App-Speicher, vermutlich eigene Videos oder Projekte. " : n > 0 ? n + " Medien- oder Dokumentdateien enthalten. " : "";
                x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "Große App-Daten", Titel = Path.GetFileName(d).Split('_')[0], Pfad = d, Pfade = { d }, Groesse = i.Groesse, Risiko = Risiko.Pruefen, Waehlbar = false, Details = warn + "Bitte in der App selbst prüfen und sichern." });
            }
        }

        static readonly HashSet<string> sammel = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "Users", "AppData", "Local", "LocalLow", "Roaming", "Program Files", "Program Files (x86)", "ProgramData", "Packages", "steamapps", "common", "SteamLibrary", "Steam_Games", "Programs", "Spiele", "Games", "Projekte" };

        static bool Sammel(string p)
        {
            if (Orte.LiegtIn(p, Orte.Windows)) return false;
            return Orte.Gleich(p, Orte.Profil) || sammel.Contains(Path.GetFileName(p)) || (Path.GetDirectoryName(p).Length <= 3 && Regex.IsMatch(Path.GetFileName(p), "games|spiele|steam", RegexOptions.IgnoreCase));
        }

        static void Top(ScanKontext x)
        {
            foreach (var l in x.Laufwerke)
            {
                x.Status("Top-Speicherfresser auf " + l.TrimEnd('\\'));
                var k = new List<Tuple<string, long>>();
                Ordner.Messen(l, x.Abbruch, null, (p, g, kind) =>
                {
                    // Gezählt werden direkte Kinder von Laufwerk, Profil und Sammelordnern: also ganze Programme oder Spiele
                    if (p.Length <= 3 || g < 500 * MB || Sammel(p)) return;
                    string oben = Path.GetDirectoryName(p);
                    if (oben.Length <= 3 || Sammel(oben)) k.Add(Tuple.Create(p, g));
                }, (p, g) => { if (g > GB && p.IndexOf('\\', 3) < 0) k.Add(Tuple.Create(p, g)); });
                var genommen = new List<string>();
                foreach (var t in k.OrderByDescending(t => t.Item2))
                {
                    if (genommen.Any(q => Orte.LiegtIn(t.Item1, q) || Orte.LiegtIn(q, t.Item1))) continue;
                    genommen.Add(t.Item1);
                    x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "Top-Speicherfresser " + l.TrimEnd('\\'), Titel = Path.GetFileName(t.Item1), Pfad = t.Item1, Groesse = t.Item2, Risiko = Risiko.Info, Details = Orte.Gleich(t.Item1, Orte.Windows) ? "Windows selbst; durch Mehrfachzählung real etwas kleiner." : "Nur zur Orientierung." });
                    if (genommen.Count == 15) break;
                }
            }
        }

        static void Schatten(ScanKontext x)
        {
            if (!x.IstAdmin) { x.Hinweis(Kategorie.A, "System", "Wiederherstellungspunkte", "Für diese Prüfung bitte als Administrator starten."); return; }
            using (var s = new ManagementObjectSearcher("SELECT UsedSpace,MaxSpace FROM Win32_ShadowStorage"))
                foreach (ManagementObject o in s.Get())
                    x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "System", Titel = "Wiederherstellungspunkte", Groesse = Convert.ToInt64(o["UsedSpace"]), Risiko = Risiko.Info, Details = "Höchstens " + Format.Bytes((long)Math.Min(Convert.ToUInt64(o["MaxSpace"]), (ulong)long.MaxValue)) + ". Bleibt als Sicherheitsnetz erhalten." });
        }

        static void WinSxS(ScanKontext x)
        {
            if (!x.IstAdmin) { x.Hinweis(Kategorie.A, "System", "Windows-Komponentenspeicher (WinSxS)", "Für diese Prüfung bitte als Administrator starten."); return; }
            int code; string t = Befehl.Lesen(Orte.W(@"System32\Dism.exe"), "/Online /English /Cleanup-Image /AnalyzeComponentStore", x.Abbruch, 600, out code);
            if (code != 0) throw new Exception("DISM meldet Fehler " + code);
            var m = Regex.Match(t, @"Number of Reclaimable Packages\s*:\s*(\d+)"); bool ja = Regex.IsMatch(t, @"Cleanup Recommended\s*:\s*Yes");
            x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "System", Titel = "Windows-Komponentenspeicher (WinSxS)", Pfad = Orte.W("WinSxS"), Risiko = ja ? Risiko.Sicher : Risiko.Info, Art = Massnahme.System, Details = ja ? (m.Success ? m.Groups[1].Value : "Einige") + " überholte Update-Pakete. Die Ersparnis steht erst danach fest." : "Keine Bereinigung nötig.", Aktion = "Mit Windows (DISM) bereinigen", Tun = l => l.WinSxSBereinigen() });
        }
    }
}
