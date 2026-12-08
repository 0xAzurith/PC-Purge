using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace PCPurge
{
    /// <summary>Kategorie D: vorinstallierte Apps und unnötige Dienste.</summary>
    public static class BloatwareScanner
    {
        // Paketname | Anzeigename | S = sicher, P = prüfen | Hinweis
        static readonly string[] katalog =
        {
            "Clipchamp.Clipchamp|Clipchamp|P|Vorher Videos exportieren: Projekte gehen verloren.",
            "Microsoft.BingNews|Nachrichten|S|", "Microsoft.BingWeather|Wetter|S|", "Microsoft.BingSearch|Bing-Suche|S|", "Microsoft.BingFinance|Finanzen|S|", "Microsoft.BingSports|Sport|S|",
            "Microsoft.WindowsFeedbackHub|Feedback-Hub|S|", "Microsoft.GetHelp|Hilfe anfordern|S|", "Microsoft.Getstarted|Erste Schritte|S|", "Microsoft.Windows.DevHome|Dev Home|S|",
            "Microsoft.PowerAutomateDesktop|Power Automate|S|", "Microsoft.MicrosoftSolitaireCollection|Solitaire|S|", "Microsoft.MixedReality.Portal|Mixed Reality|S|", "Microsoft.549981C3F5F10|Cortana|S|", "Microsoft.Copilot|Copilot|P|",
            "MicrosoftWindows.Client.WebExperience|Widgets|S|", "Microsoft.StartExperiencesApp|Widgets-Nachrichten|S|", "Microsoft.WidgetsPlatformRuntime|Widgets-Laufzeit|S|",
            "MSTeams|Microsoft Teams|P|Nur entfernen, falls ungenutzt.", "Microsoft.OutlookForWindows|Outlook (neu)|P|Nur entfernen, falls ungenutzt.", "Microsoft.Todos|To Do|P|Nur entfernen, falls ungenutzt.", "Microsoft.MicrosoftStickyNotes|Haftnotizen|P|Vorher Notizen sichern.",
            "MicrosoftCorporationII.QuickAssist|Remotehilfe|P|", "Microsoft.YourPhone|Smartphone-Link|P|", "MicrosoftWindows.CrossDevice|Geräteübergreifende Dienste|P|Gehört zu Smartphone-Link.", "Microsoft.WindowsMaps|Karten|S|", "Microsoft.People|Kontakte|S|", "Microsoft.MicrosoftOfficeHub|Microsoft 365 (Werbe-App)|P|", "Microsoft.SkypeApp|Skype|S|", "Microsoft.ZuneVideo|Filme & TV|P|",
            "Microsoft.GamingApp|Xbox-App|P|Wird für den Game Pass gebraucht.", "Microsoft.XboxGamingOverlay|Xbox Game Bar|P|", "Microsoft.XboxSpeechToTextOverlay|Xbox-Spracheingabe|P|",
            "AppUp.IntelArcSoftware|Intel Graphics Software|P|Nur entfernen, falls der Monitor nicht an der Intel-Grafik hängt.", "AppUp.IntelGraphicsExperience|Intel Graphics Experience|P|",
            "king.com.CandyCrushSaga|Candy Crush|S|", "Facebook.Facebook|Facebook|P|", "BytedancePte.Ltd.TikTok|TikTok|P|", "Disney.37853FC22B2CE|Disney+|P|", "7EE7776C.LinkedInforWindows|LinkedIn|P|",
        };

        public static bool ImKatalog(string name) { return katalog.Any(z => z.Split('|')[0].Equals(name, StringComparison.OrdinalIgnoreCase)); }

        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.D, "Vorinstallierte Apps", () =>
            {
                foreach (var t in katalog.Select(z => z.Split('|')))
                {
                    var a = x.Inventar.Apps.FirstOrDefault(p => p.Name.Equals(t[0], StringComparison.OrdinalIgnoreCase)); if (a == null) continue;
                    string daten = Orte.L(@"Packages\" + a.Familie); long g = Directory.Exists(daten) ? Ordner.Messen(daten, x.Abbruch).Groesse : 0;
                    bool gross = g > 200L << 20;
                    x.Add(new Fund { Kategorie = Kategorie.D, Gruppe = "Vorinstallierte Apps", Titel = t[1], Pfad = a.Voll, Pfade = { daten }, Groesse = g, Risiko = t[2] == "S" && !gross ? Risiko.Sicher : Risiko.Pruefen, Art = Massnahme.AppEntfernen, Details = (t[3] + (gross ? " Große App-Daten: erst prüfen und sichern." : "")).Trim(), Aktion = "Daten sichern und deinstallieren", Tun = l => l.AppEntfernen(t[0], daten) });
                }
            });
            x.Bereich(Kategorie.D, "Telemetrie und Dienste", () =>
            {
                D(x, "DiagTrack", Risiko.Pruefen, "Sendet Diagnosedaten. Nicht abschalten, falls du Windows-Insider bist.");
                D(x, "dmwappushservice", Risiko.Pruefen, "Leitet Verwaltungsnachrichten weiter; privat selten nötig.");
                D(x, "MapsBroker", Risiko.Sicher, "Nur für Offline-Karten.");
                D(x, "RetailDemo", Risiko.Sicher, "Vorführmodus für Läden.");
                D(x, "WMPNetworkSvc", Risiko.Pruefen, "Medienfreigabe des Windows Media Player.");
                D(x, "Fax", Risiko.Sicher, "Faxen über den PC.");
                foreach (var a in x.Inventar.Aufgaben.Where(a => a.Aktiv && (a.Pfad.Contains(@"\Customer Experience Improvement Program\") || a.Pfad.Contains(@"\Feedback\Siuf\") || a.Pfad.Contains("Compatibility Appraiser"))))
                    x.Add(new Fund { Kategorie = Kategorie.D, Gruppe = "Telemetrie-Aufgaben", Titel = Path.GetFileName(a.Pfad), Pfad = a.Pfad, Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = "Sammelt Nutzungsdaten für Microsoft.", Aktion = "Aufgabe deaktivieren", Tun = l => l.AufgabeAus(a.Pfad) });
            });
        }

        static void D(ScanKontext x, string name, Risiko r, string text)
        {
            var d = x.Inventar.Dienste.FirstOrDefault(s => s.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (d == null || d.Start == "Disabled") return;
            x.Add(new Fund { Kategorie = Kategorie.D, Gruppe = "Unnötige Windows-Dienste", Titel = d.Anzeige, Pfad = d.Name, Risiko = r, Art = Massnahme.Dienst, Details = text + (d.Status == "Running" ? " Läuft gerade." : " Läuft gerade nicht."), Aktion = "Dienst deaktivieren", Tun = l => l.DienstStart(d.Name, "Disabled") });
        }
    }

    /// <summary>Kategorie E: Was beim Start von Windows mitläuft.</summary>
    public static class AutostartScanner
    {
        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.E, "Autostart-Programme", () =>
            {
                foreach (var s in x.Inventar.Starts.Where(s => !Befehl.FehltSicher(s.Exe)))
                {
                    bool schutz = s.Name.Equals("SecurityHealth", StringComparison.OrdinalIgnoreCase) || s.Name.StartsWith("RtkAud");
                    x.Add(new Fund { Kategorie = Kategorie.E, Gruppe = "Programme", Titel = s.Name, Pfad = s.Befehl, Ram = x.Inventar.RamVon(s.Exe), Risiko = !s.Aktiv || schutz ? Risiko.Info : Risiko.Pruefen, Art = Massnahme.Autostart, Details = schutz ? "Gehört zu Windows und bleibt an." : s.Aktiv ? "Startet automatisch mit." : "Bereits ausgeschaltet.", Aktion = "Autostart ausschalten", Tun = s.Art == null ? (Action<Lauf>)null : l => l.StartAusschalten(s) });
                }
            });
            x.Bereich(Kategorie.E, "Store-Apps im Autostart", () =>
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData"))
                    if (k != null) foreach (var a in x.Inventar.Apps)
                            using (var p = k.OpenSubKey(a.Familie))
                            {
                                if (p == null) continue;
                                foreach (var t in p.GetSubKeyNames())
                                    using (var e = p.OpenSubKey(t))
                                    {
                                        var st = e.GetValue("State"); if (!(st is int)) continue;
                                        bool an = (int)st == 2 || (int)st == 4;
                                        long ram = x.Inventar.Ram.Where(r => r.Key.IndexOf("\\" + a.Voll + "\\", StringComparison.OrdinalIgnoreCase) >= 0).Sum(r => r.Value);
                                        x.Add(new Fund { Kategorie = Kategorie.E, Gruppe = "Store-Apps", Titel = a.Name.Split('.').Last(), Pfad = a.Familie + "\\" + t, Ram = ram, Risiko = an ? Risiko.Pruefen : Risiko.Info, Art = Massnahme.Autostart, Details = an ? "Startet automatisch mit." : "Bereits ausgeschaltet.", Aktion = "Autostart ausschalten", Tun = l => l.StoreStartAusschalten(a.Familie, t) });
                                    }
                            }
            });
            x.Bereich(Kategorie.E, "Dienste und Aufgaben beim Start", () =>
            {
                foreach (var d in x.Inventar.Dienste.Where(d => d.Start == "Auto"))
                {
                    bool windows = d.Exe == null || VonMicrosoft(d.Exe), schutz = Schutz.DienstGeschuetzt(d.Name);
                    if (windows && !d.Verzoegert) continue;
                    x.Add(new Fund { Kategorie = Kategorie.E, Gruppe = d.Verzoegert ? "Dienste (verzögerter Start)" : "Dienste", Titel = d.Anzeige, Pfad = d.Exe ?? d.Befehl, Ram = windows ? 0 : d.Ram, Risiko = windows || schutz ? Risiko.Info : Risiko.Pruefen, Art = Massnahme.Dienst, Details = windows ? "Windows-Dienst, bleibt unverändert." : schutz ? "Geschützt (Treiber, Netzwerk, VPN oder Sicherheit)." : d.Status == "Running" ? "Läuft gerade." : "Läuft gerade nicht.", Aktion = "Auf „Manuell“ stellen", Tun = l => l.DienstStart(d.Name, "Manual") });
                }
                foreach (var a in x.Inventar.Aufgaben.Where(a => a.Aktiv && a.BeimAnmelden && !a.Pfad.StartsWith(@"\Microsoft\") && a.Exe != null && !Befehl.FehltSicher(a.Exe)))
                    x.Add(new Fund { Kategorie = Kategorie.E, Gruppe = "Geplante Aufgaben", Titel = Regex.Replace(a.Pfad.TrimStart('\\'), @"-S-1-5-[\d-]+", ""), Pfad = a.Exe, Ram = Orte.LiegtIn(a.Exe, Orte.Windows) ? 0 : x.Inventar.RamVon(a.Exe), Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = "Startet bei der Anmeldung.", Aktion = "Aufgabe deaktivieren", Tun = l => l.AufgabeAus(a.Pfad) });
            });
        }

        static bool VonMicrosoft(string exe)
        {
            if (exe.EndsWith("\\svchost.exe", StringComparison.OrdinalIgnoreCase)) return true;
            try { return (FileVersionInfo.GetVersionInfo(exe).CompanyName ?? "").StartsWith("Microsoft") && Signaturen.Pruefe(exe) == Signatur.Gueltig; } catch { return false; }
        }
    }

    /// <summary>Kategorie F: Schalter für Privatsphäre und Leistung.</summary>
    public static class OptimierungScanner
    {
        const string CV = @"Software\Microsoft\Windows\CurrentVersion\", CDM = CV + "ContentDeliveryManager";
        // Gruppe | Titel | Erklärung | Registry-Schlüssel | Werte (aus = 0) | S oder P
        static readonly string[] liste =
        {
            "Werbung & Tipps|Stille App-Installationen|Windows installiert ungefragt empfohlene Apps.|" + CDM + "|SilentInstalledAppsEnabled,PreInstalledAppsEnabled,OemPreInstalledAppsEnabled|S",
            "Werbung & Tipps|Tipps und Vorschläge in Windows|Werbung im Startmenü, in Einstellungen und auf dem Sperrbildschirm.|" + CDM + "|SoftLandingEnabled,SystemPaneSuggestionsEnabled,RotatingLockScreenOverlayEnabled,SubscribedContent-338389Enabled|S",
            "Werbung & Tipps|Empfehlungen im Startmenü|Vorgeschlagene Apps und Webseiten.|" + CV + @"Explorer\Advanced|Start_IrisRecommendations|S",
            "Werbung & Tipps|Werbung im Explorer|Hinweise auf OneDrive und Microsoft 365.|" + CV + @"Explorer\Advanced|ShowSyncProviderNotifications|S",
            "Privatsphäre|Werbe-ID|Apps erkennen dich über eine Kennung wieder.|" + CV + "AdvertisingInfo|Enabled|S",
            "Privatsphäre|Personalisierung mit Diagnosedaten|Microsoft nutzt Diagnosedaten für Tipps und Werbung.|" + CV + "Privacy|TailoredExperiencesWithDiagnosticDataEnabled|S",
            "Privatsphäre|Bing in der Windows-Suche|Eingaben im Startmenü gehen auch ins Internet.|" + CV + "Search|BingSearchEnabled|S",
            "Leistung|Xbox-Hintergrundaufnahme|Zeichnet Spiele im Hintergrund auf.|" + CV + "GameDVR|AppCaptureEnabled|S",
            @"Leistung|Spieleaufzeichnung (Game DVR)|Kostet beim Spielen etwas Leistung.|System\GameConfigStore|GameDVR_Enabled|S",
            "Leistung|Transparenzeffekte|Reine Optik; auf schnellen PCs kaum spürbar.|" + CV + @"Themes\Personalize|EnableTransparency|P",
        };

        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.F, "Windows-Einstellungen", () =>
            {
                foreach (var s in liste.Select(z => z.Split('|')))
                    using (var k = Registry.CurrentUser.OpenSubKey(s[3]))
                    {
                        // Fehlt der Wert, gilt die Windows-Vorgabe "an"
                        bool an = s[4].Split(',').Any(w => { var v = k == null ? null : k.GetValue(w); return v == null || Convert.ToInt32(v) != 0; });
                        x.Add(new Fund { Kategorie = Kategorie.F, Gruppe = s[0], Titel = s[1], Pfad = @"HKEY_CURRENT_USER\" + s[3], Risiko = !an ? Risiko.Info : s[5] == "S" ? Risiko.Sicher : Risiko.Pruefen, Art = Massnahme.Einstellung, Details = an ? s[2] : "Bereits ausgeschaltet.", Aktion = "Ausschalten", Tun = l => l.WertAufNull(s[3], s[4].Split(',')) });
                    }
            });
        }
    }

    public static class Scanlauf
    {
        public static List<Fund> Alles(ScanKontext x)
        {
            x.Status("Installierte Software wird gelesen"); var inv = x.Inventar;
            OptimierungScanner.Scan(x); BloatwareScanner.Scan(x); AutostartScanner.Scan(x); ResteScanner.Scan(x); SicherheitScanner.Scan(x); SpeicherScanner.Scan(x);
            return x.Ergebnis();
        }
    }

    /// <summary>Erzeugt den Text des Aktionsplans. Führt nichts davon aus.</summary>
    public static class Vorschau
    {
        public static string Text(IList<Fund> auswahl)
        {
            var z = new List<string>
            {
                "AKTIONSPLAN VOM " + DateTime.Now.ToString("dd.MM.yyyy HH:mm"),
                "Noch ist nichts verändert. Nach deiner Bestätigung passiert Folgendes:", "",
                "1. SICHERUNG", "   • Wiederherstellungspunkt „Vor PC-Purge Bereinigung“" + (Rechte.IstAdmin ? "" : " (nur als Administrator möglich)"),
                @"   • Registry-Export (Run, RunOnce, Uninstall, Services) nach C:\PC-Purge_Backup\"
            };
            if (auswahl.Any(f => f.Art == Massnahme.AppEntfernen || f.VorherSichern)) z.Add("   • Kopie der App-Daten und verwaisten Ordner");
            z.Add("   Gelöschte Caches, Papierkorb und Emulatoren lassen sich nicht wiederherstellen.");
            z.Add(""); z.Add("2. GEPLANTE SCHRITTE (" + auswahl.Count + ")");
            foreach (var g in auswahl.GroupBy(f => f.Kategorie).OrderBy(g => g.Key))
            {
                z.Add(""); z.Add("   " + g.Key + " – " + Format.KategorieName(g.Key));
                foreach (var f in g)
                {
                    z.Add("   [" + f.RisikoText + "] " + f.Titel + (f.Groesse > 0 ? "  (" + Format.Bytes(f.Groesse) + ")" : ""));
                    z.Add("        " + f.Aktion + (f.Pfad != "" ? ":  " + f.Pfad : ""));
                }
            }
            z.Add(""); z.Add("ERGEBNIS: etwa " + Format.Bytes(Auswahl.Summe(auswahl)) + " frei");
            return string.Join(Environment.NewLine, z);
        }
    }
}
