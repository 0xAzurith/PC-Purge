using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace PCPurge
{
    /// <summary>Kategorie C: Sicherheitsprüfung.</summary>
    public static class SicherheitScanner
    {
        static readonly string[] adware = "reimage reimagerepair segurazo santivirus bytefence webcompanion conduit babylontoolbar asktoolbar mywebsearch mindspark opencandy wajam crossrider searchprotect pcacceleratepro onelaunch wavebrowser pcappstore chromnius slimwareutilities drivertonic deltatoolbar relevantknowledge installcore advancedpccare".Split(' ');

        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.C, L.T("Laufende Programme", "Running programs"), () => Laufend(x));
            x.Bereich(Kategorie.C, L.T("Autostart-Signaturen", "Startup signatures"), () => Starts(x));
            x.Bereich(Kategorie.C, "Windows Defender", () => Defender(x));
            x.Bereich(Kategorie.C, L.T("Adware und Browser", "Adware and browsers"), () => Pup(x));
            x.Bereich(Kategorie.C, L.T("Portable Programme", "Portable programs"), () => Portabel(x));
        }

        public static bool UngewoehnlicherOrt(string p)
        {
            return Regex.IsMatch(p, @"\\(Temp|Downloads|\$Recycle\.Bin|Users\\Public|AppData\\Roaming|ProgramData)\\", RegexOptions.IgnoreCase);
        }

        static Fund Auffaellig(string pfad, Txt gruppe, Txt was, bool autostart = false)
        {
            var s = Signaturen.Pruefe(pfad); bool ort = UngewoehnlicherOrt(pfad) && !Orte.LiegtIn(pfad, Path.Combine(Orte.ProgramData, @"Microsoft\Windows Defender"));
            bool temp = autostart && ort || Regex.IsMatch(pfad, @"\\(Temp|Downloads)\\", RegexOptions.IgnoreCase);
            if (s == Signatur.Fehlt && Vertrauen.Gilt(pfad)) return null;
            if (s == Signatur.Unbekannt || (s == Signatur.Gueltig && !temp)) return null;
            Txt text = s == Signatur.Fehlt ? L.T("keine digitale Signatur", "no digital signature") : s == Signatur.Ungueltig ? L.T("digitale Signatur ungültig", "invalid digital signature") : L.T("signiert von ", "signed by ") + Signaturen.Herausgeber(pfad);
            bool rot = s != Signatur.Gueltig && (ort || s == Signatur.Ungueltig);
            return new Fund { Kategorie = Kategorie.C, Gruppe = gruppe, Titel = Path.GetFileName(pfad), Pfad = pfad, Risiko = rot ? Risiko.Verdaechtig : Risiko.Pruefen, Art = Massnahme.DefenderPruefung, Details = was + ": " + text + (ort ? L.T(", ungewöhnlicher Speicherort.", ", unusual location.") : "."), Aktion = L.T("Mit Defender prüfen", "Scan with Defender"), Tun = l => l.DefenderPruefen(pfad) };
        }

        static bool Eigenes(string p) { return Orte.Gleich(p, System.Reflection.Assembly.GetExecutingAssembly().Location); }

        static void Laufend(ScanKontext x)
        {
            var starts = new HashSet<string>(x.Inventar.Starts.Where(s => s.Aktiv && s.Exe != null).Select(s => s.Exe), StringComparer.OrdinalIgnoreCase);
            foreach (var p in x.Inventar.Ram.Keys.Where(p => p.Contains(":\\") && !starts.Contains(p) && !Eigenes(p) && !x.Inventar.InInstalliertemProgramm(p)))
            {
                x.Abbruch.ThrowIfCancellationRequested();
                var f = Auffaellig(p, L.T("Laufende Programme", "Running programs"), L.T("Läuft gerade", "Currently running")); if (f != null) x.Add(f);
            }
        }

        static void Starts(ScanKontext x)
        {
            var q = x.Inventar.Starts.Where(s => s.Aktiv).Select(s => Tuple.Create(s.Exe, L.T("Autostart „", "Startup entry “") + s.Name + L.T("“", "”")))
                .Concat(x.Inventar.Aufgaben.Where(a => a.Aktiv && !a.Pfad.StartsWith(@"\Microsoft\")).Select(a => Tuple.Create(a.Exe, L.T("Aufgabe „", "Task “") + a.Pfad.TrimStart('\\') + L.T("“", "”"))))
                .Concat(x.Inventar.Dienste.Where(d => d.Start == "Auto").Select(d => Tuple.Create(d.Exe, L.T("Dienst „", "Service “") + d.Anzeige + L.T("“", "”"))));
            var schon = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var t in q.Where(t => t.Item1 != null && File.Exists(t.Item1) && schon.Add(t.Item1)))
            {
                x.Abbruch.ThrowIfCancellationRequested();
                var f = Auffaellig(t.Item1, L.T("Auffälliger Autostart", "Unusual startup entries"), t.Item2, true);
                // In installierter Software nur melden, wenn es wirklich verdächtig ist
                if (f != null && (UngewoehnlicherOrt(t.Item1) || f.Risiko == Risiko.Verdaechtig || !x.Inventar.InInstalliertemProgramm(t.Item1))) x.Add(f);
            }
        }

        static void Defender(ScanKontext x)
        {
            Txt g = "Windows Defender";
            using (var s = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpPreference"))
                foreach (ManagementObject o in s.Get())
                {
                    int pua = Convert.ToInt32(o["PUAProtection"] ?? 0);
                    if (pua == 1) x.Hinweis(Kategorie.C, g, L.T("Schutz vor unerwünschten Programmen", "Protection against unwanted apps"), L.T("Aktiv. Alles in Ordnung.", "Active. Everything is fine."));
                    else x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = L.T("Schutz vor unerwünschten Programmen", "Protection against unwanted apps"), Risiko = Risiko.Sicher, Art = Massnahme.Einstellung, Details = pua == 2 ? L.T("Meldet nur, blockiert nicht.", "Only reports, does not block.") : L.T("Ausgeschaltet.", "Turned off."), Aktion = L.T("PUA-Schutz einschalten", "Turn on PUA protection"), Tun = l => l.PuaEin() });
                    bool gesperrt = false;
                    foreach (var art in new[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension" })
                        foreach (var e in (o[art] as string[]) ?? new string[0])
                        {
                            if (e.StartsWith("N/A")) { gesperrt = true; continue; }
                            bool rot = AusnahmeGefaehrlich(art, e);
                            x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = L.T("Ausnahme: ", "Exclusion: ") + e, Pfad = e, Risiko = rot ? Risiko.Verdaechtig : Risiko.Pruefen, Art = Massnahme.Einstellung, Details = rot ? L.T("Sehr weit gefasst oder beliebtes Versteck für Schadsoftware.", "Very broad, or a popular hiding place for malware.") : L.T("Wird vom Virenschutz übersprungen. Selbst angelegt?", "Skipped by the antivirus. Did you add it yourself?"), Aktion = L.T("Ausnahme entfernen", "Remove exclusion"), Tun = l => l.AusnahmeEntfernen(art, e) });
                        }
                    if (gesperrt) x.Hinweis(Kategorie.C, g, L.T("Defender-Ausnahmen", "Defender exclusions"), L.T("Für diese Prüfung bitte als Administrator starten.", "Start as administrator for this check."));
                }
            using (var s = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus"))
                foreach (ManagementObject o in s.Get())
                    if (Convert.ToBoolean(o["RealTimeProtectionEnabled"] ?? false)) x.Hinweis(Kategorie.C, g, L.T("Echtzeitschutz", "Real-time protection"), L.T("Aktiv. Alles in Ordnung.", "Active. Everything is fine."));
                    else x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = L.T("Echtzeitschutz ist aus", "Real-time protection is off"), Risiko = Risiko.Verdaechtig, Waehlbar = false, Details = L.T("Bitte in „Windows-Sicherheit“ prüfen. Normal nur, wenn ein anderer Virenschutz läuft.", "Please check in “Windows Security”. Only normal if another antivirus is running.") });
        }

        public static bool AusnahmeGefaehrlich(string art, string e)
        {
            if (art == "ExclusionExtension") return Regex.IsMatch(e, @"^\.?(exe|dll|ps1|bat|cmd|vbs|js|scr|msi)$", RegexOptions.IgnoreCase);
            if (art == "ExclusionProcess") return Regex.IsMatch(e, @"(powershell|cmd|wscript|mshta|rundll32)", RegexOptions.IgnoreCase);
            string p = e.TrimEnd('\\', '*');
            return p.Length <= 3 || Orte.LiegtIn(Orte.Profil, p) || Orte.LiegtIn(Orte.Windows, p) || Orte.Gleich(p, Orte.ProgramData) || Regex.IsMatch(p + "\\", @"\\(Temp|Downloads|AppData\\Roaming|Public)\\", RegexOptions.IgnoreCase);
        }

        static void Pup(ScanKontext x)
        {
            Txt g = L.T("Adware & unerwünschte Programme", "Adware & unwanted programs");
            foreach (var p in x.Inventar.Programme.Where(p => adware.Contains(Inventar.Norm(p.Name))))
                x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = p.Name, Pfad = p.Schluessel, Risiko = Risiko.Verdaechtig, Waehlbar = false, Details = L.T("Als unerwünschtes Programm bekannt. Bitte über die Windows-Einstellungen deinstallieren.", "Known unwanted program. Please uninstall it via Windows Settings.") });
            foreach (var d in new[] { Orte.Programme, Orte.Programme86, Orte.ProgramData, Orte.Local, Orte.Roaming }.SelectMany(Ordner.Unterordner).Where(d => adware.Contains(Inventar.Norm(Path.GetFileName(d)))))
                x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = Path.GetFileName(d), Pfad = d, Risiko = Risiko.Verdaechtig, Art = Massnahme.DefenderPruefung, Details = L.T("Ordner eines bekannten unerwünschten Programms.", "Folder of a known unwanted program."), Aktion = L.T("Mit Defender prüfen", "Scan with Defender"), Tun = l => l.DefenderPruefen(d) });
            foreach (var w in new[] { Registry.LocalMachine, Registry.CurrentUser })
                foreach (var b in new[] { @"Google\Chrome", @"Microsoft\Edge", @"BraveSoftware\Brave" })
                    using (var k = w.OpenSubKey(@"SOFTWARE\Policies\" + b + @"\ExtensionInstallForcelist"))
                        if (k != null) foreach (var n in k.GetValueNames())
                                x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = L.T("Browser & Netzwerk", "Browser & network"), Titel = L.T("Erzwungene Browser-Erweiterung", "Forced browser extension"), Pfad = Convert.ToString(k.GetValue(n)), Risiko = Risiko.Verdaechtig, Art = Massnahme.Registry, Details = L.T("Auf privaten PCs unüblich, typisch für Browser-Hijacker.", "Unusual on home PCs, typical of browser hijackers."), Aktion = L.T("Richtlinie entfernen", "Remove policy"), Tun = l => l.RichtlinieEntfernen(w, @"SOFTWARE\Policies\" + b + @"\ExtensionInstallForcelist", n) });
            using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
                if (k != null && (Convert.ToInt32(k.GetValue("ProxyEnable") ?? 0) == 1 || !string.IsNullOrEmpty(k.GetValue("AutoConfigURL") as string)))
                    x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = L.T("Browser & Netzwerk", "Browser & network"), Titel = L.T("Proxy ist eingerichtet", "A proxy is configured"), Pfad = Convert.ToString(k.GetValue("ProxyServer") ?? k.GetValue("AutoConfigURL")), Risiko = Risiko.Pruefen, Art = Massnahme.Einstellung, Details = L.T("Der Internetverkehr wird umgeleitet. Selbst eingerichtet?", "Internet traffic is being redirected. Did you set this up?"), Aktion = L.T("Proxy abschalten", "Turn off proxy"), Tun = l => l.ProxyAus() });
            string datei = Orte.W(@"System32\drivers\etc\hosts");
            var hosts = !File.Exists(datei) ? new List<string>() : File.ReadAllLines(datei).Select(z => z.Trim()).Where(z => z != "" && !z.StartsWith("#") && !Regex.IsMatch(z, @"^(127\.0\.0\.1|::1)\s+localhost$")).ToList();
            if (hosts.Count > 0) x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = L.T("Browser & Netzwerk", "Browser & network"), Titel = L.T("Einträge in der Hosts-Datei: ", "Entries in the hosts file: ") + hosts.Count, Pfad = datei, Risiko = Risiko.Pruefen, Waehlbar = false, Details = L.T("z. B. ", "e.g. ") + hosts[0] });
        }

        static void Portabel(ScanKontext x)
        {
            var ordner = new List<string>();
            foreach (var l in x.Laufwerke)
                foreach (var d in Ordner.Unterordner(l).Where(d => !new[] { Orte.Windows, Orte.Programme, Orte.Programme86, Orte.ProgramData }.Any(o => Orte.Gleich(d, o)) && !Path.GetFileName(d).StartsWith("$") && !Orte.LiegtIn(Orte.Profil, d)))
                { ordner.Add(d); ordner.AddRange(Ordner.Unterordner(d)); }
            string dl = Path.Combine(Orte.Profil, "Downloads");
            if (x.LaufwerkGewaehlt(dl)) { ordner.Add(dl); ordner.AddRange(Ordner.Unterordner(dl)); }
            foreach (var e in ordner.SelectMany(d => Ordner.Dateien(d, "*.exe")))
            {
                x.Abbruch.ThrowIfCancellationRequested();
                if (Eigenes(e) || x.Inventar.InInstalliertemProgramm(e) || Signaturen.Pruefe(e) == Signatur.Gueltig) continue;
                var f = Auffaellig(e, L.T("Portable & heruntergeladene Programme", "Portable & downloaded programs"), L.T("Nicht installiert", "Not installed")); if (f == null) continue;
                if (Regex.IsMatch(e, "portable|crack|keygen|activator|patcher", RegexOptions.IgnoreCase)) f.Risiko = Risiko.Verdaechtig;
                x.Add(f);
            }
        }

        /// <summary>Prüft einen Ordner mit Defender. -DisableRemediation: nur melden, nichts entfernen.</summary>
        public static Txt DefenderOrdner(string pfad, CancellationToken abbruch)
        {
            string exe = Ordner.Unterordner(Path.Combine(Orte.ProgramData, @"Microsoft\Windows Defender\Platform")).OrderByDescending(d => Directory.GetCreationTimeUtc(d)).Select(d => Path.Combine(d, "MpCmdRun.exe")).FirstOrDefault(File.Exists) ?? Path.Combine(Orte.Programme, @"Windows Defender\MpCmdRun.exe");
            if (!File.Exists(exe)) return L.T("Windows Defender wurde nicht gefunden.", "Windows Defender was not found.");
            string ziel = pfad.Length <= 3 ? pfad.TrimEnd('\\') + "\\\\" : pfad.TrimEnd('\\');
            int code; string aus = Befehl.Lesen(exe, "-Scan -ScanType 3 -File \"" + ziel + "\" -DisableRemediation", abbruch, 4 * 3600, out code).Trim();
            if (code == 0 && Regex.IsMatch(aus, "found no threats", RegexOptions.IgnoreCase)) return L.T("Keine Bedrohungen gefunden.", "No threats found.");
            if (Regex.IsMatch(aus, @"found \d+ threat|Threat information", RegexOptions.IgnoreCase)) return L.T("Defender hat etwas gefunden. PC-Purge hat nichts entfernt.\n\n", "Defender found something. PC-Purge did not remove anything.\n\n") + aus;
            return L.T("Kein eindeutiges Ergebnis (Code ", "No clear result (code ") + code + ")." + (Rechte.IstAdmin ? "" : L.T(" Eventuell als Administrator starten.", " Try starting as administrator.")) + "\n\n" + aus;
        }
    }
}
