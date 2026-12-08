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
            x.Bereich(Kategorie.A, L.T("Papierkorb", "Recycle Bin"), () => Papierkoerbe(x));
            if (x.SystemlaufwerkGewaehlt)
            {
                x.Bereich(Kategorie.A, L.T("Ruhezustand", "Hibernation"), () => Ruhezustand(x));
                x.Bereich(Kategorie.A, L.T("Windows-Zwischenspeicher", "Windows caches"), () => WindowsCaches(x));
            }
            x.Bereich(Kategorie.A, L.T("Grafik-Caches", "Graphics caches"), () => Grafik(x));
            x.Bereich(Kategorie.A, L.T("Browser- und App-Caches", "Browser and app caches"), () => Apps(x));
            x.Bereich(Kategorie.A, L.T("Entwickler-Caches", "Developer caches"), () => Entwickler(x));
            x.Bereich(Kategorie.A, L.T("Große App-Daten", "Large app data"), () => AppDaten(x));
            x.Bereich(Kategorie.A, L.T("Top-Speicherfresser", "Largest folders"), () => Top(x));
            if (x.SystemlaufwerkGewaehlt)
            {
                x.Bereich(Kategorie.A, L.T("Wiederherstellungspunkte", "Restore points"), () => Schatten(x));
                x.Bereich(Kategorie.A, L.T("Windows-Komponentenspeicher (1–3 Minuten)", "Windows component store (1–3 minutes)"), () => WinSxS(x));
            }
        }

        /// <summary>Misst Pfade und legt daraus einen Fund an, sofern er groß genug ist.</summary>
        static void Cache(ScanKontext x, Txt gruppe, Txt titel, Risiko r, Txt details, long minimum, DateTime? aelterAls, params string[] pfade)
        {
            CacheP(x, gruppe, titel, r, details, minimum, aelterAls, new string[0], pfade);
        }
        static void CacheP(ScanKontext x, Txt gruppe, Txt titel, Risiko r, Txt details, long minimum, DateTime? aelterAls, string[] prozesse, string[] pfade)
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
                if (luecke && !x.IstAdmin) x.Hinweis(Kategorie.A, gruppe, titel, L.T("Ohne Administratorrechte nicht vollständig lesbar.", "Not fully readable without administrator rights."));
                return;
            }
            if (luecke && !x.IstAdmin) details += L.T(" Größe ohne Administratorrechte evtl. unvollständig.", " Size may be incomplete without administrator rights.");
            x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = gruppe, Titel = titel, Pfade = da, Pfad = string.Join("  |  ", da), Groesse = summe, Risiko = r, Art = Massnahme.Loeschen, NurInhalt = true, AelterAls = aelterAls, Prozesse = prozesse, Details = details, Aktion = aelterAls.HasValue ? L.T("Ältere Dateien löschen", "Delete older files") : L.T("Inhalt löschen", "Delete contents") });
        }

        static void Papierkoerbe(ScanKontext x)
        {
            foreach (var l in x.Laufwerke)
            {
                long g = Papierkorb.Groesse(l);
                if (g > MB) x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = L.T("Datenmüll", "Junk files"), Titel = L.T("Papierkorb auf ", "Recycle Bin on ") + l.TrimEnd('\\'), Pfad = l + "$Recycle.Bin", Groesse = g, Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = L.T("Vorher hineinschauen: Danach sind die Dateien endgültig weg.", "Take a look first: the files will be gone for good."), Aktion = L.T("Papierkorb leeren", "Empty Recycle Bin"), Tun = y => y.PapierkorbLeeren(l) });
            }
        }

        static void Ruhezustand(ScanKontext x)
        {
            var f = new DirectoryInfo(Orte.SystemLaufwerk).GetFiles("hiberfil.sys").FirstOrDefault();
            if (f == null) return;
            bool akku = (SystemInformation.PowerStatus.BatteryChargeStatus & BatteryChargeStatus.NoSystemBattery) == 0;
            x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "System", Titel = L.T("Ruhezustand und Schnellstart", "Hibernation and Fast Startup"), Pfad = f.FullName, Groesse = f.Length, Risiko = akku ? Risiko.Pruefen : Risiko.Sicher, Art = Massnahme.System, Details = akku ? L.T("Laptop: Der Ruhezustand sichert offene Arbeit bei leerem Akku.", "Laptop: hibernation saves open work when the battery runs out.") : L.T("Normaler Standby bleibt erhalten, der PC startet etwas langsamer.", "Normal sleep still works; the PC starts a little slower."), Aktion = L.T("Abschalten (powercfg -h off)", "Turn off (powercfg -h off)"), Tun = l => l.RuhezustandAus() });
        }

        static void WindowsCaches(ScanKontext x)
        {
            Txt g = L.T("Datenmüll", "Junk files"); var gestern = DateTime.Now.AddDays(-1);
            Cache(x, g, L.T("Temporäre Dateien (Benutzer)", "Temporary files (user)"), Risiko.Sicher, L.T("Nur Dateien, die älter als ein Tag sind.", "Only files older than one day."), MB, gestern, Orte.Temp);
            Cache(x, g, L.T("Temporäre Dateien (Windows)", "Temporary files (Windows)"), Risiko.Sicher, L.T("Nur Dateien, die älter als ein Tag sind.", "Only files older than one day."), MB, gestern, Orte.W("Temp"));
            Cache(x, g, L.T("Windows-Update-Downloads", "Windows Update downloads"), Risiko.Sicher, L.T("Windows lädt sie bei Bedarf neu.", "Windows downloads them again if needed."), MB, null, Orte.W(@"SoftwareDistribution\Download"));
            Cache(x, g, L.T("Übermittlungsoptimierung", "Delivery Optimization"), Risiko.Sicher, L.T("Zwischenspeicher für Updates.", "Cache for updates."), MB, null, Orte.W(@"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"));
            Cache(x, g, L.T("Absturzberichte", "Crash reports"), Risiko.Sicher, L.T("Nur nötig, wenn gerade ein Absturz untersucht wird.", "Only needed while investigating a crash."), MB, null, Orte.L("CrashDumps"), Orte.W("Minidump"), Orte.W("MEMORY.DMP"), Orte.W("LiveKernelReports"), Path.Combine(Orte.ProgramData, @"Microsoft\Windows\WER\ReportArchive"), Path.Combine(Orte.ProgramData, @"Microsoft\Windows\WER\ReportQueue"));
            foreach (var n in new[] { "Windows.old", "$Windows.~BT", "$Windows.~WS" })
            {
                string p = Orte.SystemLaufwerk + n;
                if (Directory.Exists(p)) x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "System", Titel = L.T("Reste eines Windows-Upgrades: ", "Leftovers of a Windows upgrade: ") + n, Pfad = p, Pfade = { p }, Groesse = Ordner.Messen(p, x.Abbruch).Groesse, Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = L.T("Bitte über Einstellungen > System > Speicher > Temporäre Dateien entfernen. Danach ist keine Rückkehr zur alten Version möglich.", "Please remove via Settings > System > Storage > Temporary files. You cannot go back to the old version afterwards.") });
            }
        }

        static void Grafik(ScanKontext x)
        {
            Txt g = L.T("Grafik & Treiber", "Graphics & drivers"); var alt = DateTime.Now.AddDays(-30);
            Cache(x, g, L.T("NVIDIA-Shader-Cache (älter als 30 Tage)", "NVIDIA shader cache (older than 30 days)"), Risiko.Sicher, L.T("Spiele laden einmalig etwas langsamer.", "Games load a little slower once."), 10 * MB, alt, Orte.L(@"NVIDIA\DXCache"), Orte.L(@"NVIDIA\GLCache"), Path.Combine(Orte.LocalLow, @"NVIDIA\PerDriverVersion\DXCache"));
            Cache(x, g, L.T("AMD-Shader-Cache (älter als 30 Tage)", "AMD shader cache (older than 30 days)"), Risiko.Sicher, L.T("Spiele laden einmalig etwas langsamer.", "Games load a little slower once."), 10 * MB, alt, Orte.L(@"AMD\DxCache"), Orte.L(@"AMD\DxcCache"), Orte.L(@"AMD\VkCache"), Orte.L(@"AMD\GLCache"));
            Cache(x, g, L.T("DirectX- und Intel-Shader-Cache", "DirectX and Intel shader cache"), Risiko.Sicher, L.T("Wird automatisch neu angelegt.", "Recreated automatically."), 10 * MB, null, Orte.L("D3DSCache"), Path.Combine(Orte.LocalLow, @"Intel\ShaderCache"));
            Cache(x, g, L.T("NVIDIA-Treiberpakete", "NVIDIA driver packages"), Risiko.Sicher, L.T("Nur Installationspakete; der installierte Treiber bleibt.", "Installation packages only; the installed driver stays."), 10 * MB, null, Path.Combine(Orte.ProgramData, @"NVIDIA Corporation\Downloader"), Path.Combine(Orte.ProgramData, @"NVIDIA Corporation\NVIDIA App\UpdateFramework\ota-artifacts"), Orte.SystemLaufwerk + "NVIDIA");
            Cache(x, g, L.T("AMD-Treiberpakete", "AMD driver packages"), Risiko.Sicher, L.T("Nur Installationspakete; der installierte Treiber bleibt.", "Installation packages only; the installed driver stays."), 10 * MB, null, Orte.SystemLaufwerk + "AMD");
        }

        static void Apps(ScanKontext x)
        {
            Txt g = L.T("Programm-Caches", "App caches");
            foreach (var b in new[] { new[] { "Brave", @"BraveSoftware\Brave-Browser", "brave" }, new[] { "Chrome", @"Google\Chrome", "chrome" }, new[] { "Edge", @"Microsoft\Edge", "msedge" }, new[] { "Vivaldi", "Vivaldi", "vivaldi" } })
            {
                var pfade = Ordner.Unterordner(Orte.L(b[1] + @"\User Data")).Where(p => Regex.IsMatch(Path.GetFileName(p), @"^(Default|Profile \d+)$"))
                    .SelectMany(p => new[] { "Cache", "Code Cache", "GPUCache" }.Select(c => Path.Combine(p, c))).ToArray();
                CacheP(x, g, b[0] + L.T(": Browser-Cache", ": browser cache"), Risiko.Sicher, L.T("Passwörter, Lesezeichen und Anmeldungen bleiben. Browser vorher schließen.", "Passwords, bookmarks and sign-ins are kept. Close the browser first."), 20 * MB, null, new[] { b[2] }, pfade);
            }
            CacheP(x, g, L.T("Firefox: Browser-Cache", "Firefox: browser cache"), Risiko.Sicher, L.T("Passwörter und Lesezeichen bleiben. Browser vorher schließen.", "Passwords and bookmarks are kept. Close the browser first."), 20 * MB, null, new[] { "firefox" }, Ordner.Unterordner(Orte.L(@"Mozilla\Firefox\Profiles")).Select(p => Path.Combine(p, "cache2")).ToArray());
            CacheP(x, g, L.T("Discord-Cache", "Discord cache"), Risiko.Sicher, L.T("Wird bei Bedarf neu geladen. Discord vorher schließen.", "Reloaded when needed. Close Discord first."), 20 * MB, null, new[] { "Discord" }, new[] { Path.Combine(Orte.Roaming, @"discord\Cache"), Path.Combine(Orte.Roaming, @"discord\Code Cache"), Path.Combine(Orte.Roaming, @"discord\GPUCache") });
            var spotify = Ordner.Unterordner(Orte.L("Packages")).Where(p => Path.GetFileName(p).StartsWith("SpotifyAB.")).Select(p => Path.Combine(p, @"LocalCache\Spotify\Data")).Concat(new[] { Orte.L(@"Spotify\Data"), Orte.L(@"Spotify\Storage") }).ToArray();
            CacheP(x, g, L.T("Spotify-Cache", "Spotify cache"), Risiko.Pruefen, L.T("Enthält auch Musik, die du zum Offline-Hören geladen hast. Spotify vorher schließen.", "Also contains music you downloaded for offline listening. Close Spotify first."), 50 * MB, null, new[] { "Spotify" }, spotify);
        }

        static void Entwickler(ScanKontext x)
        {
            Txt g = L.T("Entwickler-Caches", "Developer caches"); string p = Orte.Profil;
            Action<Txt, string[]> c = (t, o) => Cache(x, g, t, Risiko.Sicher, L.T("Wird beim nächsten Bauen neu heruntergeladen.", "Downloaded again on the next build."), 20 * MB, null, o);
            c(L.T("Gradle-Cache", "Gradle cache"), new[] { Path.Combine(p, @".gradle\caches") });
            c(L.T("npm-Cache", "npm cache"), new[] { Orte.L("npm-cache"), Path.Combine(Orte.Roaming, "npm-cache") });
            c(L.T("pip-Cache", "pip cache"), new[] { Orte.L(@"pip\cache") });
            c(L.T("NuGet-Cache", "NuGet cache"), new[] { Path.Combine(p, @".nuget\packages"), Orte.L(@"NuGet\v3-cache") });
            c(L.T("Yarn- und pnpm-Cache", "Yarn and pnpm cache"), new[] { Orte.L(@"Yarn\Cache"), Orte.L("pnpm-cache") });
            c(L.T("uv-Cache", "uv cache"), new[] { Orte.L(@"uv\cache") });
            c(L.T("Cargo-Cache", "Cargo cache"), new[] { Path.Combine(p, @".cargo\registry\cache") });
            foreach (var avd in Ordner.Unterordner(Path.Combine(p, @".android\avd")).Where(d => d.EndsWith(".avd") && x.LaufwerkGewaehlt(d)))
            {
                var i = Ordner.Messen(avd, x.Abbruch);
                x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = g, Titel = L.T("Android-Emulator ", "Android emulator ") + Path.GetFileNameWithoutExtension(avd), Pfade = new[] { avd, Path.ChangeExtension(avd, ".ini") }.ToList(), Pfad = avd, Prozesse = new[] { "qemu-system.*", "emulator.*" }, Groesse = i.Groesse, Risiko = Risiko.Pruefen, Art = Massnahme.Loeschen, Details = L.T("Zuletzt verändert am ", "Last modified ") + L.Datum(i.Neueste) + L.T(". Alle Daten im Emulator gehen verloren.", ". All data inside the emulator will be lost."), Aktion = L.T("Emulator löschen", "Delete emulator") });
            }
            string docker = Orte.L(@"Docker\wsl");
            if (Directory.Exists(docker) && x.LaufwerkGewaehlt(docker))
                x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = g, Titel = L.T("Docker-Daten", "Docker data"), Pfad = docker, Groesse = Ordner.Messen(docker, x.Abbruch).Groesse, Waehlbar = false, Risiko = Risiko.Pruefen, Details = L.T("Bitte in Docker selbst aufräumen.", "Please clean up inside Docker.") });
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
                Txt warn = blobs > 0 ? blobs + L.T(" große Dateien im App-Speicher, vermutlich eigene Videos oder Projekte. ", " large files in app storage, probably your own videos or projects. ") : n > 0 ? n + L.T(" Medien- oder Dokumentdateien enthalten. ", " media or document files inside. ") : "";
                x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = L.T("Große App-Daten", "Large app data"), Titel = Path.GetFileName(d).Split('_')[0], Pfad = d, Pfade = { d }, Groesse = i.Groesse, Risiko = Risiko.Pruefen, Waehlbar = false, Details = warn + L.T("Bitte in der App selbst prüfen und sichern.", "Please check and back up inside the app.") });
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
                x.Status(L.T("Top-Speicherfresser auf ", "Largest folders on ") + l.TrimEnd('\\'));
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
                    x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = L.T("Top-Speicherfresser ", "Largest folders on ") + l.TrimEnd('\\'), Titel = Path.GetFileName(t.Item1), Pfad = t.Item1, Groesse = t.Item2, Risiko = Risiko.Info, Details = Orte.Gleich(t.Item1, Orte.Windows) ? L.T("Windows selbst; durch Mehrfachzählung real etwas kleiner.", "Windows itself; actually a bit smaller because some files are counted twice.") : L.T("Nur zur Orientierung.", "For information only.") });
                    if (genommen.Count == 15) break;
                }
            }
        }

        static void Schatten(ScanKontext x)
        {
            if (!x.IstAdmin) { x.Hinweis(Kategorie.A, "System", L.T("Wiederherstellungspunkte", "Restore points"), L.T("Für diese Prüfung bitte als Administrator starten.", "Start as administrator for this check.")); return; }
            using (var s = new ManagementObjectSearcher("SELECT UsedSpace,MaxSpace FROM Win32_ShadowStorage"))
                foreach (ManagementObject o in s.Get())
                    x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "System", Titel = L.T("Wiederherstellungspunkte", "Restore points"), Groesse = Convert.ToInt64(o["UsedSpace"]), Risiko = Risiko.Info, Details = L.T("Höchstens ", "At most ") + Format.Bytes((long)Math.Min(Convert.ToUInt64(o["MaxSpace"]), (ulong)long.MaxValue)) + L.T(". Bleibt als Sicherheitsnetz erhalten.", ". Kept as a safety net.") });
        }

        static void WinSxS(ScanKontext x)
        {
            if (!x.IstAdmin) { x.Hinweis(Kategorie.A, "System", L.T("Windows-Komponentenspeicher (WinSxS)", "Windows component store (WinSxS)"), L.T("Für diese Prüfung bitte als Administrator starten.", "Start as administrator for this check.")); return; }
            int code; string t = Befehl.Lesen(Orte.W(@"System32\Dism.exe"), "/Online /English /Cleanup-Image /AnalyzeComponentStore", x.Abbruch, 600, out code);
            if (code != 0) throw new Exception((L.T("DISM meldet Fehler ", "DISM reports error ") + code).ToString());
            var m = Regex.Match(t, @"Number of Reclaimable Packages\s*:\s*(\d+)"); bool ja = Regex.IsMatch(t, @"Cleanup Recommended\s*:\s*Yes");
            x.Add(new Fund { Kategorie = Kategorie.A, Gruppe = "System", Titel = L.T("Windows-Komponentenspeicher (WinSxS)", "Windows component store (WinSxS)"), Pfad = Orte.W("WinSxS"), Risiko = ja ? Risiko.Sicher : Risiko.Info, Art = Massnahme.System, Details = ja ? (m.Success ? m.Groups[1].Value : L.T("Einige", "Some")) + L.T(" überholte Update-Pakete. Die Ersparnis steht erst danach fest.", " superseded update packages. The space saved is only known afterwards.") : L.T("Keine Bereinigung nötig.", "No cleanup needed."), Aktion = L.T("Mit Windows (DISM) bereinigen", "Clean up with Windows (DISM)"), Tun = l => l.WinSxSBereinigen() });
        }
    }
}
