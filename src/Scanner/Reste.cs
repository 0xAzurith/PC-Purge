using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;

namespace PCPurge
{
    /// <summary>Kategorie B: Reste deinstallierter Software.</summary>
    public static class ResteScanner
    {
        // Ordner, die zu Windows gehören oder von vielen Programmen geteilt werden
        static readonly HashSet<string> bekannt = new HashSet<string>(("Packages|Temp|ModifiableWindowsApps|Common Files|Gemeinsame Dateien|Internet Explorer|Uninstall Information|Reference Assemblies|MSBuild|dotnet|XboxService|Package Cache|Programs|Publishers|VirtualStore|ConnectedDevicesPlatform|Comms|CrashDumps|D3DSCache|PeerDistRepub|PlaceholderTileLogoFolder|ToastNotificationManagerCompat|SquirrelTemp|USOPrivate|USOShared|SoftwareDistribution|ssh|regid.1991-06.com.microsoft|WHESvc|Intel|NVIDIA|NVIDIA Corporation|AMD|Realtek|CEF|Temporary Internet Files|Apps|History|Backup|speech|Diagnostics|ElevatedDiagnostics|Oracle|Sun|Java|fontconfig|cache|npm|npm-cache|pip|NuGet|Yarn|pnpm|uv|Mozilla|Google|Claude|Claude-3p|Claude-Data|claude-cli-nodejs|Adobe|com.adobe.dunamis|com.adobe.crashreporter|PC-Purge|NEO|AOE URL Helper|kotlin|main.kts.compiled.cache|Desktop|Dokumente|Documents|Startmenü|Start Menu|Templates|Vorlagen|Application Data|Anwendungsdaten|Verlauf|Frostbite|Packer|EA|Electronic Arts|eaanticheat|EasyAntiCheat|BattlEye").Split('|'), StringComparer.OrdinalIgnoreCase);

        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.B, "Deinstallations-Einträge", () => Uninstall(x));
            x.Bereich(Kategorie.B, "Tote Autostart-Einträge", () => Tot(x));
            x.Bereich(Kategorie.B, "Verwaiste Programmordner", () => Waisen(x));
            foreach (var f in x.Inventar.Fehler) x.Hinweis(Kategorie.B, "Nicht geprüft", "Bestandsaufnahme", f);
        }

        static void Uninstall(ScanKontext x)
        {
            foreach (var p in x.Inventar.Programme.Where(p => !p.Msi && p.Deinstall != ""))
            {
                string exe = Befehl.ExePfad(p.Deinstall);
                if (!Befehl.FehltSicher(exe)) continue;
                bool ortFehlt = p.Ort != "" && Befehl.FehltSicher(p.Ort);
                x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = "Registry: Deinstallations-Einträge", Titel = p.Name, Pfad = p.Schluessel, Risiko = ortFehlt ? Risiko.Sicher : Risiko.Pruefen, Art = Massnahme.Registry, Details = ortFehlt ? "Programmordner und Deinstallationsprogramm fehlen." : "Deinstallationsprogramm fehlt (" + exe + "), das Programm kann aber noch vorhanden sein.", Aktion = "Eintrag entfernen", Tun = l => l.UninstallEintrag(p) });
            }
        }

        static void Tot(ScanKontext x)
        {
            foreach (var s in x.Inventar.Starts.Where(s => Befehl.FehltSicher(s.Exe)))
                x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = "Registry: tote Autostart-Einträge", Titel = s.Name, Pfad = s.Ort, Risiko = Risiko.Sicher, Art = Massnahme.Registry, Details = "Zeigt auf ein fehlendes Programm: " + s.Exe, Aktion = "Eintrag entfernen", Tun = l => l.TotenStartEntfernen(s) });
            foreach (var a in x.Inventar.Aufgaben.Where(a => a.Aktiv && !a.Pfad.StartsWith(@"\Microsoft\") && Befehl.FehltSicher(a.Exe)))
                x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = "Tote geplante Aufgaben", Titel = a.Pfad.TrimStart('\\'), Pfad = a.Exe, Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = "Das aufgerufene Programm fehlt.", Aktion = "Aufgabe deaktivieren", Tun = l => l.AufgabeAus(a.Pfad) });
            foreach (var d in x.Inventar.Dienste.Where(d => d.Start != "Disabled" && !Schutz.DienstGeschuetzt(d.Name) && !Orte.LiegtIn(d.Exe ?? Orte.Windows, Orte.Windows) && Befehl.FehltSicher(d.Exe)))
                x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = "Tote Dienste", Titel = d.Anzeige, Pfad = d.Exe, Risiko = Risiko.Pruefen, Art = Massnahme.Dienst, Details = "Das Programm des Dienstes „" + d.Name + "“ fehlt.", Aktion = "Dienst deaktivieren", Tun = l => l.DienstStart(d.Name, "Disabled") });
        }

        static void Waisen(ScanKontext x)
        {
            foreach (var basis in new[] { Orte.Programme, Orte.Programme86, Orte.ProgramData, Orte.Local, Path.Combine(Orte.Local, "Programs"), Orte.Roaming, Orte.LocalLow }.Where(x.LaufwerkGewaehlt))
                foreach (var d in Ordner.Unterordner(basis))
                {
                    x.Abbruch.ThrowIfCancellationRequested();
                    string n = Path.GetFileName(d);
                    if (bekannt.Contains(n) || n.StartsWith("Windows", StringComparison.OrdinalIgnoreCase) || n.StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase) || n.StartsWith("Mozilla-")) continue;
                    if ((new DirectoryInfo(d).Attributes & (FileAttributes.System | FileAttributes.ReparsePoint)) != 0) continue;
                    if (x.Inventar.GehoertZuSoftware(d)) continue;
                    var i = Ordner.Messen(d, x.Abbruch);
                    if (i.Unvollstaendig) continue;
                    bool leer = i.Dateien == 0;
                    if (!leer && i.Neueste > DateTime.Now.AddDays(-30)) continue; // wird noch benutzt
                    x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = leer ? "Leere Ordner" : "Vermutlich verwaiste Ordner", Titel = n, Pfade = { d }, Groesse = i.Groesse, Risiko = leer ? Risiko.Sicher : Risiko.Pruefen, Art = Massnahme.Loeschen, VorherSichern = !leer, Details = leer ? "Keine Dateien, keine passende Software gefunden." : "Keine passende Software gefunden, zuletzt verändert am " + i.Neueste.ToString("dd.MM.yyyy") + ". Kann Spielstände oder Einstellungen enthalten.", Aktion = leer ? "Ordner löschen" : "Sichern und löschen" });
                }
        }
    }
}
