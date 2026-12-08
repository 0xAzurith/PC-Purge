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
            x.Bereich(Kategorie.B, L.T("Deinstallations-Einträge", "Uninstall entries"), () => Uninstall(x));
            x.Bereich(Kategorie.B, L.T("Tote Autostart-Einträge", "Dead startup entries"), () => Tot(x));
            x.Bereich(Kategorie.B, L.T("Verwaiste Programmordner", "Orphaned program folders"), () => Waisen(x));
            foreach (var f in x.Inventar.Fehler) x.Hinweis(Kategorie.B, L.T("Nicht geprüft", "Not checked"), L.T("Bestandsaufnahme", "Inventory"), f);
        }

        static void Uninstall(ScanKontext x)
        {
            foreach (var p in x.Inventar.Programme.Where(p => !p.Msi && p.Deinstall != ""))
            {
                string exe = Befehl.ExePfad(p.Deinstall);
                if (!Befehl.FehltSicher(exe)) continue;
                bool ortFehlt = p.Ort != "" && Befehl.FehltSicher(p.Ort);
                x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = L.T("Registry: Deinstallations-Einträge", "Registry: uninstall entries"), Titel = p.Name, Pfad = p.Schluessel, Risiko = ortFehlt ? Risiko.Sicher : Risiko.Pruefen, Art = Massnahme.Registry, Details = ortFehlt ? L.T("Programmordner und Deinstallationsprogramm fehlen.", "Program folder and uninstaller are missing.") : L.T("Deinstallationsprogramm fehlt (", "Uninstaller is missing (") + exe + L.T("), das Programm kann aber noch vorhanden sein.", "), but the program may still be present."), Aktion = L.T("Eintrag entfernen", "Remove entry"), Tun = l => l.UninstallEintrag(p) });
            }
        }

        static void Tot(ScanKontext x)
        {
            foreach (var s in x.Inventar.Starts.Where(s => Befehl.FehltSicher(s.Exe)))
                x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = L.T("Registry: tote Autostart-Einträge", "Registry: dead startup entries"), Titel = s.Name, Pfad = s.Ort, Risiko = Risiko.Sicher, Art = Massnahme.Registry, Details = L.T("Zeigt auf ein fehlendes Programm: ", "Points to a missing program: ") + s.Exe, Aktion = L.T("Eintrag entfernen", "Remove entry"), Tun = l => l.TotenStartEntfernen(s) });
            foreach (var a in x.Inventar.Aufgaben.Where(a => a.Aktiv && !a.Pfad.StartsWith(@"\Microsoft\") && Befehl.FehltSicher(a.Exe)))
                x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = L.T("Tote geplante Aufgaben", "Dead scheduled tasks"), Titel = a.Pfad.TrimStart('\\'), Pfad = a.Exe, Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = L.T("Das aufgerufene Programm fehlt.", "The program it runs is missing."), Aktion = L.T("Aufgabe deaktivieren", "Disable task"), Tun = l => l.AufgabeAus(a.Pfad) });
            foreach (var d in x.Inventar.Dienste.Where(d => d.Start != "Disabled" && !Schutz.DienstGeschuetzt(d.Name) && !Orte.LiegtIn(d.Exe ?? Orte.Windows, Orte.Windows) && Befehl.FehltSicher(d.Exe)))
                x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = L.T("Tote Dienste", "Dead services"), Titel = d.Anzeige, Pfad = d.Exe, Risiko = Risiko.Pruefen, Art = Massnahme.Dienst, Details = L.T("Das Programm des Dienstes „", "The program of the service “") + d.Name + L.T("“ fehlt.", "” is missing."), Aktion = L.T("Dienst deaktivieren", "Disable service"), Tun = l => l.DienstStart(d.Name, "Disabled") });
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
                    x.Add(new Fund { Kategorie = Kategorie.B, Gruppe = leer ? L.T("Leere Ordner", "Empty folders") : L.T("Vermutlich verwaiste Ordner", "Probably orphaned folders"), Titel = n, Pfade = { d }, Groesse = i.Groesse, Risiko = leer ? Risiko.Sicher : Risiko.Pruefen, Art = Massnahme.Loeschen, VorherSichern = !leer, Details = leer ? L.T("Keine Dateien, keine passende Software gefunden.", "No files and no matching software found.") : L.T("Keine passende Software gefunden, zuletzt verändert am ", "No matching software found, last modified ") + L.Datum(i.Neueste) + L.T(". Kann Spielstände oder Einstellungen enthalten.", ". May contain saved games or settings."), Aktion = leer ? L.T("Ordner löschen", "Delete folder") : L.T("Sichern und löschen", "Back up and delete") });
                }
        }
    }
}
