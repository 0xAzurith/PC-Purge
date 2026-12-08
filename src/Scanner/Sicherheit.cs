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
            x.Bereich(Kategorie.C, "Laufende Programme", () => Laufend(x));
            x.Bereich(Kategorie.C, "Autostart-Signaturen", () => Starts(x));
            x.Bereich(Kategorie.C, "Windows Defender", () => Defender(x));
            x.Bereich(Kategorie.C, "Adware und Browser", () => Pup(x));
            x.Bereich(Kategorie.C, "Portable Programme", () => Portabel(x));
        }

        public static bool UngewoehnlicherOrt(string p)
        {
            return Regex.IsMatch(p, @"\\(Temp|Downloads|\$Recycle\.Bin|Users\\Public|AppData\\Roaming|ProgramData)\\", RegexOptions.IgnoreCase);
        }

        static Fund Auffaellig(string pfad, string gruppe, string was, bool autostart = false)
        {
            var s = Signaturen.Pruefe(pfad); bool ort = UngewoehnlicherOrt(pfad) && !Orte.LiegtIn(pfad, Path.Combine(Orte.ProgramData, @"Microsoft\Windows Defender"));
            bool temp = autostart && ort || Regex.IsMatch(pfad, @"\\(Temp|Downloads)\\", RegexOptions.IgnoreCase);
            if (s == Signatur.Fehlt && Vertrauen.Gilt(pfad)) return null;
            if (s == Signatur.Unbekannt || (s == Signatur.Gueltig && !temp)) return null;
            string text = s == Signatur.Fehlt ? "keine digitale Signatur" : s == Signatur.Ungueltig ? "digitale Signatur ungültig" : "signiert von " + Signaturen.Herausgeber(pfad);
            bool rot = s != Signatur.Gueltig && (ort || s == Signatur.Ungueltig);
            return new Fund { Kategorie = Kategorie.C, Gruppe = gruppe, Titel = Path.GetFileName(pfad), Pfad = pfad, Risiko = rot ? Risiko.Verdaechtig : Risiko.Pruefen, Art = Massnahme.DefenderPruefung, Details = was + ": " + text + (ort ? ", ungewöhnlicher Speicherort." : "."), Aktion = "Mit Defender prüfen", Tun = l => l.DefenderPruefen(pfad) };
        }

        static bool Eigenes(string p) { return Orte.Gleich(p, System.Reflection.Assembly.GetExecutingAssembly().Location); }

        static void Laufend(ScanKontext x)
        {
            var starts = new HashSet<string>(x.Inventar.Starts.Where(s => s.Aktiv && s.Exe != null).Select(s => s.Exe), StringComparer.OrdinalIgnoreCase);
            foreach (var p in x.Inventar.Ram.Keys.Where(p => p.Contains(":\\") && !starts.Contains(p) && !Eigenes(p) && !x.Inventar.InInstalliertemProgramm(p)))
            {
                x.Abbruch.ThrowIfCancellationRequested();
                var f = Auffaellig(p, "Laufende Programme", "Läuft gerade"); if (f != null) x.Add(f);
            }
        }

        static void Starts(ScanKontext x)
        {
            var q = x.Inventar.Starts.Where(s => s.Aktiv).Select(s => Tuple.Create(s.Exe, "Autostart „" + s.Name + "“"))
                .Concat(x.Inventar.Aufgaben.Where(a => a.Aktiv && !a.Pfad.StartsWith(@"\Microsoft\")).Select(a => Tuple.Create(a.Exe, "Aufgabe „" + a.Pfad.TrimStart('\\') + "“")))
                .Concat(x.Inventar.Dienste.Where(d => d.Start == "Auto").Select(d => Tuple.Create(d.Exe, "Dienst „" + d.Anzeige + "“")));
            var schon = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var t in q.Where(t => t.Item1 != null && File.Exists(t.Item1) && schon.Add(t.Item1)))
            {
                x.Abbruch.ThrowIfCancellationRequested();
                var f = Auffaellig(t.Item1, "Auffälliger Autostart", t.Item2, true);
                // In installierter Software nur melden, wenn es wirklich verdächtig ist
                if (f != null && (UngewoehnlicherOrt(t.Item1) || f.Risiko == Risiko.Verdaechtig || !x.Inventar.InInstalliertemProgramm(t.Item1))) x.Add(f);
            }
        }

        static void Defender(ScanKontext x)
        {
            const string g = "Windows Defender";
            using (var s = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpPreference"))
                foreach (ManagementObject o in s.Get())
                {
                    int pua = Convert.ToInt32(o["PUAProtection"] ?? 0);
                    if (pua == 1) x.Hinweis(Kategorie.C, g, "Schutz vor unerwünschten Programmen", "Aktiv. Alles in Ordnung.");
                    else x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = "Schutz vor unerwünschten Programmen", Risiko = Risiko.Sicher, Art = Massnahme.Einstellung, Details = pua == 2 ? "Meldet nur, blockiert nicht." : "Ausgeschaltet.", Aktion = "PUA-Schutz einschalten", Tun = l => l.PuaEin() });
                    bool gesperrt = false;
                    foreach (var art in new[] { "ExclusionPath", "ExclusionProcess", "ExclusionExtension" })
                        foreach (var e in (o[art] as string[]) ?? new string[0])
                        {
                            if (e.StartsWith("N/A")) { gesperrt = true; continue; }
                            bool rot = AusnahmeGefaehrlich(art, e);
                            x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = "Ausnahme: " + e, Pfad = e, Risiko = rot ? Risiko.Verdaechtig : Risiko.Pruefen, Art = Massnahme.Einstellung, Details = rot ? "Sehr weit gefasst oder beliebtes Versteck für Schadsoftware." : "Wird vom Virenschutz übersprungen. Selbst angelegt?", Aktion = "Ausnahme entfernen", Tun = l => l.AusnahmeEntfernen(art, e) });
                        }
                    if (gesperrt) x.Hinweis(Kategorie.C, g, "Defender-Ausnahmen", "Für diese Prüfung bitte als Administrator starten.");
                }
            using (var s = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender", "SELECT * FROM MSFT_MpComputerStatus"))
                foreach (ManagementObject o in s.Get())
                    if (Convert.ToBoolean(o["RealTimeProtectionEnabled"] ?? false)) x.Hinweis(Kategorie.C, g, "Echtzeitschutz", "Aktiv. Alles in Ordnung.");
                    else x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = "Echtzeitschutz ist aus", Risiko = Risiko.Verdaechtig, Waehlbar = false, Details = "Bitte in „Windows-Sicherheit“ prüfen. Normal nur, wenn ein anderer Virenschutz läuft." });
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
            const string g = "Adware & unerwünschte Programme";
            foreach (var p in x.Inventar.Programme.Where(p => adware.Contains(Inventar.Norm(p.Name))))
                x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = p.Name, Pfad = p.Schluessel, Risiko = Risiko.Verdaechtig, Waehlbar = false, Details = "Als unerwünschtes Programm bekannt. Bitte über die Windows-Einstellungen deinstallieren." });
            foreach (var d in new[] { Orte.Programme, Orte.Programme86, Orte.ProgramData, Orte.Local, Orte.Roaming }.SelectMany(Ordner.Unterordner).Where(d => adware.Contains(Inventar.Norm(Path.GetFileName(d)))))
                x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = g, Titel = Path.GetFileName(d), Pfad = d, Risiko = Risiko.Verdaechtig, Art = Massnahme.DefenderPruefung, Details = "Ordner eines bekannten unerwünschten Programms.", Aktion = "Mit Defender prüfen", Tun = l => l.DefenderPruefen(d) });
            foreach (var w in new[] { Registry.LocalMachine, Registry.CurrentUser })
                foreach (var b in new[] { @"Google\Chrome", @"Microsoft\Edge", @"BraveSoftware\Brave" })
                    using (var k = w.OpenSubKey(@"SOFTWARE\Policies\" + b + @"\ExtensionInstallForcelist"))
                        if (k != null) foreach (var n in k.GetValueNames())
                                x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = "Browser & Netzwerk", Titel = "Erzwungene Browser-Erweiterung", Pfad = Convert.ToString(k.GetValue(n)), Risiko = Risiko.Verdaechtig, Art = Massnahme.Registry, Details = "Auf privaten PCs unüblich, typisch für Browser-Hijacker.", Aktion = "Richtlinie entfernen", Tun = l => l.RichtlinieEntfernen(w, @"SOFTWARE\Policies\" + b + @"\ExtensionInstallForcelist", n) });
            using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings"))
                if (k != null && (Convert.ToInt32(k.GetValue("ProxyEnable") ?? 0) == 1 || !string.IsNullOrEmpty(k.GetValue("AutoConfigURL") as string)))
                    x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = "Browser & Netzwerk", Titel = "Proxy ist eingerichtet", Pfad = Convert.ToString(k.GetValue("ProxyServer") ?? k.GetValue("AutoConfigURL")), Risiko = Risiko.Pruefen, Art = Massnahme.Einstellung, Details = "Der Internetverkehr wird umgeleitet. Selbst eingerichtet?", Aktion = "Proxy abschalten", Tun = l => l.ProxyAus() });
            string datei = Orte.W(@"System32\drivers\etc\hosts");
            var hosts = !File.Exists(datei) ? new List<string>() : File.ReadAllLines(datei).Select(z => z.Trim()).Where(z => z != "" && !z.StartsWith("#") && !Regex.IsMatch(z, @"^(127\.0\.0\.1|::1)\s+localhost$")).ToList();
            if (hosts.Count > 0) x.Add(new Fund { Kategorie = Kategorie.C, Gruppe = "Browser & Netzwerk", Titel = "Hosts-Datei enthält " + hosts.Count + " Einträge", Pfad = datei, Risiko = Risiko.Pruefen, Waehlbar = false, Details = "z. B. " + hosts[0] });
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
                var f = Auffaellig(e, "Portable & heruntergeladene Programme", "Nicht installiert"); if (f == null) continue;
                if (Regex.IsMatch(e, "portable|crack|keygen|activator|patcher", RegexOptions.IgnoreCase)) f.Risiko = Risiko.Verdaechtig;
                x.Add(f);
            }
        }

        /// <summary>Prüft einen Ordner mit Defender. -DisableRemediation: nur melden, nichts entfernen.</summary>
        public static string DefenderOrdner(string pfad, CancellationToken abbruch)
        {
            string exe = Ordner.Unterordner(Path.Combine(Orte.ProgramData, @"Microsoft\Windows Defender\Platform")).OrderByDescending(d => Directory.GetCreationTimeUtc(d)).Select(d => Path.Combine(d, "MpCmdRun.exe")).FirstOrDefault(File.Exists) ?? Path.Combine(Orte.Programme, @"Windows Defender\MpCmdRun.exe");
            if (!File.Exists(exe)) return "Windows Defender wurde nicht gefunden.";
            string ziel = pfad.Length <= 3 ? pfad.TrimEnd('\\') + "\\\\" : pfad.TrimEnd('\\');
            int code; string aus = Befehl.Lesen(exe, "-Scan -ScanType 3 -File \"" + ziel + "\" -DisableRemediation", abbruch, 4 * 3600, out code).Trim();
            if (code == 0 && Regex.IsMatch(aus, "found no threats", RegexOptions.IgnoreCase)) return "Keine Bedrohungen gefunden.";
            if (Regex.IsMatch(aus, @"found \d+ threat|Threat information", RegexOptions.IgnoreCase)) return "Defender hat etwas gefunden. PC-Purge hat nichts entfernt.\n\n" + aus;
            return "Kein eindeutiges Ergebnis (Code " + code + ")." + (Rechte.IstAdmin ? "" : " Eventuell als Administrator starten.") + "\n\n" + aus;
        }
    }
}
