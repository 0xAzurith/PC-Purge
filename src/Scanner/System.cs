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
            "Clipchamp.Clipchamp|Clipchamp|P|Vorher Videos exportieren: Projekte gehen verloren.#Export your videos first: projects will be lost.",
            "Microsoft.BingNews|Nachrichten#News|S|", "Microsoft.BingWeather|Wetter#Weather|S|", "Microsoft.BingSearch|Bing-Suche#Bing Search|S|", "Microsoft.BingFinance|Finanzen#Money|S|", "Microsoft.BingSports|Sport#Sports|S|",
            "Microsoft.WindowsFeedbackHub|Feedback-Hub#Feedback Hub|S|", "Microsoft.GetHelp|Hilfe anfordern#Get Help|S|", "Microsoft.Getstarted|Erste Schritte#Tips|S|", "Microsoft.Windows.DevHome|Dev Home|S|",
            "Microsoft.PowerAutomateDesktop|Power Automate|S|", "Microsoft.MicrosoftSolitaireCollection|Solitaire|S|", "Microsoft.MixedReality.Portal|Mixed Reality|S|", "Microsoft.549981C3F5F10|Cortana|S|", "Microsoft.Copilot|Copilot|P|",
            "MicrosoftWindows.Client.WebExperience|Widgets|S|", "Microsoft.StartExperiencesApp|Widgets-Nachrichten#Widgets news|S|", "Microsoft.WidgetsPlatformRuntime|Widgets-Laufzeit#Widgets runtime|S|",
            "MSTeams|Microsoft Teams|P|Nur entfernen, falls ungenutzt.#Remove only if unused.", "Microsoft.OutlookForWindows|Outlook (neu)#Outlook (new)|P|Nur entfernen, falls ungenutzt.#Remove only if unused.", "Microsoft.Todos|To Do|P|Nur entfernen, falls ungenutzt.#Remove only if unused.", "Microsoft.MicrosoftStickyNotes|Haftnotizen#Sticky Notes|P|Vorher Notizen sichern.#Back up your notes first.",
            "MicrosoftCorporationII.QuickAssist|Remotehilfe#Quick Assist|P|", "Microsoft.YourPhone|Smartphone-Link#Phone Link|P|", "MicrosoftWindows.CrossDevice|Geräteübergreifende Dienste#Cross-device services|P|Gehört zu Smartphone-Link.#Part of Phone Link.", "Microsoft.WindowsMaps|Karten#Maps|S|", "Microsoft.People|Kontakte#People|S|", "Microsoft.MicrosoftOfficeHub|Microsoft 365 (Werbe-App)#Microsoft 365 (promo app)|P|", "Microsoft.SkypeApp|Skype|S|", "Microsoft.ZuneVideo|Filme & TV#Movies & TV|P|",
            "Microsoft.GamingApp|Xbox-App#Xbox app|P|Wird für den Game Pass gebraucht.#Needed for Game Pass.", "Microsoft.XboxGamingOverlay|Xbox Game Bar|P|", "Microsoft.XboxSpeechToTextOverlay|Xbox-Spracheingabe#Xbox speech input|P|",
            "AppUp.IntelArcSoftware|Intel Graphics Software|P|Nur entfernen, falls der Monitor nicht an der Intel-Grafik hängt.#Remove only if your monitor is not connected to Intel graphics.", "AppUp.IntelGraphicsExperience|Intel Graphics Experience|P|",
            "king.com.CandyCrushSaga|Candy Crush|S|", "Facebook.Facebook|Facebook|P|", "BytedancePte.Ltd.TikTok|TikTok|P|", "Disney.37853FC22B2CE|Disney+|P|", "7EE7776C.LinkedInforWindows|LinkedIn|P|",
        };

        public static bool ImKatalog(string name) { return katalog.Any(z => z.Split('|')[0].Equals(name, StringComparison.OrdinalIgnoreCase)); }

        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.D, L.T("Vorinstallierte Apps", "Preinstalled apps"), () =>
            {
                foreach (var t in katalog.Select(z => z.Split('|')))
                {
                    var a = x.Inventar.Apps.FirstOrDefault(p => p.Name.Equals(t[0], StringComparison.OrdinalIgnoreCase)); if (a == null) continue;
                    string daten = Orte.L(@"Packages\" + a.Familie); long g = Directory.Exists(daten) ? Ordner.Messen(daten, x.Abbruch).Groesse : 0;
                    bool gross = g > 200L << 20;
                    x.Add(new Fund { Kategorie = Kategorie.D, Gruppe = L.T("Vorinstallierte Apps", "Preinstalled apps"), Titel = L.Paar(t[1]), Pfad = a.Voll, Pfade = { daten }, Groesse = g, Risiko = t[2] == "S" && !gross ? Risiko.Sicher : Risiko.Pruefen, Art = Massnahme.AppEntfernen, Details = (L.Paar(t[3]) + (gross ? L.T(" Große App-Daten: erst prüfen und sichern.", " Large app data: check and back up first.") : "")).Trim(), Aktion = L.T("Daten sichern und deinstallieren", "Back up data and uninstall"), Tun = l => l.AppEntfernen(t[0], daten) });
                }
            });
            x.Bereich(Kategorie.D, L.T("Telemetrie und Dienste", "Telemetry and services"), () =>
            {
                D(x, "DiagTrack", "Connected User Experiences and Telemetry", Risiko.Pruefen, L.T("Sendet Diagnosedaten. Nicht abschalten, falls du Windows-Insider bist.", "Sends diagnostic data. Keep it on if you are a Windows Insider."));
                D(x, "dmwappushservice", "Device Management WAP Push message Routing Service", Risiko.Pruefen, L.T("Leitet Verwaltungsnachrichten weiter; privat selten nötig.", "Forwards management messages; rarely needed at home."));
                D(x, "MapsBroker", "Downloaded Maps Manager", Risiko.Sicher, L.T("Nur für Offline-Karten.", "Only for offline maps."));
                D(x, "RetailDemo", "Retail Demo Service", Risiko.Sicher, L.T("Vorführmodus für Läden.", "Demo mode for stores."));
                D(x, "WMPNetworkSvc", "Windows Media Player Network Sharing Service", Risiko.Pruefen, L.T("Medienfreigabe des Windows Media Player.", "Media sharing of Windows Media Player."));
                D(x, "Fax", "Fax", Risiko.Sicher, L.T("Faxen über den PC.", "Faxing from the PC."));
                foreach (var a in x.Inventar.Aufgaben.Where(a => a.Aktiv && (a.Pfad.Contains(@"\Customer Experience Improvement Program\") || a.Pfad.Contains(@"\Feedback\Siuf\") || a.Pfad.Contains("Compatibility Appraiser"))))
                    x.Add(new Fund { Kategorie = Kategorie.D, Gruppe = L.T("Telemetrie-Aufgaben", "Telemetry tasks"), Titel = Path.GetFileName(a.Pfad), Pfad = a.Pfad, Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = L.T("Sammelt Nutzungsdaten für Microsoft.", "Collects usage data for Microsoft."), Aktion = L.T("Aufgabe deaktivieren", "Disable task"), Tun = l => l.AufgabeAus(a.Pfad) });
            });
        }

        static void D(ScanKontext x, string name, string englisch, Risiko r, Txt text)
        {
            var d = x.Inventar.Dienste.FirstOrDefault(s => s.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
            if (d == null || d.Start == "Disabled") return;
            x.Add(new Fund { Kategorie = Kategorie.D, Gruppe = L.T("Unnötige Windows-Dienste", "Unneeded Windows services"), Titel = new Txt(d.Anzeige, englisch), Pfad = d.Name, Risiko = r, Art = Massnahme.Dienst, Details = text + (d.Status == "Running" ? L.T(" Läuft gerade.", " Currently running.") : L.T(" Läuft gerade nicht.", " Not running right now.")), Aktion = L.T("Dienst deaktivieren", "Disable service"), Tun = l => l.DienstStart(d.Name, "Disabled") });
        }
    }

    /// <summary>Kategorie E: Was beim Start von Windows mitläuft.</summary>
    public static class AutostartScanner
    {
        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.E, L.T("Autostart-Programme", "Startup programs"), () =>
            {
                foreach (var s in x.Inventar.Starts.Where(s => !Befehl.FehltSicher(s.Exe)))
                {
                    bool schutz = s.Name.Equals("SecurityHealth", StringComparison.OrdinalIgnoreCase) || s.Name.StartsWith("RtkAud");
                    x.Add(new Fund { Kategorie = Kategorie.E, Gruppe = L.T("Programme", "Programs"), Titel = s.Name, Pfad = s.Befehl, Ram = x.Inventar.RamVon(s.Exe), Risiko = !s.Aktiv || schutz ? Risiko.Info : Risiko.Pruefen, Art = Massnahme.Autostart, Details = schutz ? L.T("Gehört zu Windows und bleibt an.", "Part of Windows, stays on.") : s.Aktiv ? L.T("Startet automatisch mit.", "Starts with Windows.") : L.T("Bereits ausgeschaltet.", "Already turned off."), Aktion = L.T("Autostart ausschalten", "Turn off startup"), Tun = s.Art == null ? (Action<Lauf>)null : l => l.StartAusschalten(s) });
                }
            });
            x.Bereich(Kategorie.E, L.T("Store-Apps im Autostart", "Store apps at startup"), () =>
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
                                        x.Add(new Fund { Kategorie = Kategorie.E, Gruppe = L.T("Store-Apps", "Store apps"), Titel = a.Name.Split('.').Last(), Pfad = a.Familie + "\\" + t, Ram = ram, Risiko = an ? Risiko.Pruefen : Risiko.Info, Art = Massnahme.Autostart, Details = an ? L.T("Startet automatisch mit.", "Starts with Windows.") : L.T("Bereits ausgeschaltet.", "Already turned off."), Aktion = L.T("Autostart ausschalten", "Turn off startup"), Tun = l => l.StoreStartAusschalten(a.Familie, t) });
                                    }
                            }
            });
            x.Bereich(Kategorie.E, L.T("Dienste und Aufgaben beim Start", "Services and tasks at startup"), () =>
            {
                foreach (var d in x.Inventar.Dienste.Where(d => d.Start == "Auto"))
                {
                    bool windows = d.Exe == null || VonMicrosoft(d.Exe), schutz = Schutz.DienstGeschuetzt(d.Name);
                    if (windows && !d.Verzoegert) continue;
                    x.Add(new Fund { Kategorie = Kategorie.E, Gruppe = d.Verzoegert ? L.T("Dienste (verzögerter Start)", "Services (delayed start)") : L.T("Dienste", "Services"), Titel = d.Anzeige, Pfad = d.Exe ?? d.Befehl, Ram = windows ? 0 : d.Ram, Risiko = windows || schutz ? Risiko.Info : Risiko.Pruefen, Art = Massnahme.Dienst, Details = windows ? L.T("Windows-Dienst, bleibt unverändert.", "Windows service, stays unchanged.") : schutz ? L.T("Geschützt (Treiber, Netzwerk, VPN oder Sicherheit).", "Protected (driver, network, VPN or security).") : d.Status == "Running" ? L.T("Läuft gerade.", "Currently running.") : L.T("Läuft gerade nicht.", "Not running right now."), Aktion = L.T("Auf „Manuell“ stellen", "Set to “Manual”"), Tun = l => l.DienstStart(d.Name, "Manual") });
                }
                foreach (var a in x.Inventar.Aufgaben.Where(a => a.Aktiv && a.BeimAnmelden && !a.Pfad.StartsWith(@"\Microsoft\") && a.Exe != null && !Befehl.FehltSicher(a.Exe)))
                    x.Add(new Fund { Kategorie = Kategorie.E, Gruppe = L.T("Geplante Aufgaben", "Scheduled tasks"), Titel = Regex.Replace(a.Pfad.TrimStart('\\'), @"-S-1-5-[\d-]+", ""), Pfad = a.Exe, Ram = Orte.LiegtIn(a.Exe, Orte.Windows) ? 0 : x.Inventar.RamVon(a.Exe), Risiko = Risiko.Pruefen, Art = Massnahme.System, Details = L.T("Startet bei der Anmeldung.", "Starts when you sign in."), Aktion = L.T("Aufgabe deaktivieren", "Disable task"), Tun = l => l.AufgabeAus(a.Pfad) });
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
        public static IEnumerable<string[]> Liste { get { return liste.Select(z => z.Split('|')); } }
        static readonly string[] liste =
        {
            "Werbung & Tipps#Ads & tips|Stille App-Installationen#Silent app installs|Windows installiert ungefragt empfohlene Apps.#Windows installs suggested apps without asking.|" + CDM + "|SilentInstalledAppsEnabled,PreInstalledAppsEnabled,OemPreInstalledAppsEnabled|S",
            "Werbung & Tipps#Ads & tips|Tipps und Vorschläge in Windows#Tips and suggestions in Windows|Werbung im Startmenü, in Einstellungen und auf dem Sperrbildschirm.#Ads in the Start menu, in Settings and on the lock screen.|" + CDM + "|SoftLandingEnabled,SystemPaneSuggestionsEnabled,RotatingLockScreenOverlayEnabled,SubscribedContent-338389Enabled|S",
            "Werbung & Tipps#Ads & tips|Empfehlungen im Startmenü#Recommendations in the Start menu|Vorgeschlagene Apps und Webseiten.#Suggested apps and websites.|" + CV + @"Explorer\Advanced|Start_IrisRecommendations|S",
            "Werbung & Tipps#Ads & tips|Werbung im Explorer#Ads in File Explorer|Hinweise auf OneDrive und Microsoft 365.#Promotions for OneDrive and Microsoft 365.|" + CV + @"Explorer\Advanced|ShowSyncProviderNotifications|S",
            "Privatsphäre#Privacy|Werbe-ID#Advertising ID|Apps erkennen dich über eine Kennung wieder.#Apps recognize you by an identifier.|" + CV + "AdvertisingInfo|Enabled|S",
            "Privatsphäre#Privacy|Personalisierung mit Diagnosedaten#Personalization using diagnostic data|Microsoft nutzt Diagnosedaten für Tipps und Werbung.#Microsoft uses diagnostic data for tips and ads.|" + CV + "Privacy|TailoredExperiencesWithDiagnosticDataEnabled|S",
            "Privatsphäre#Privacy|Bing in der Windows-Suche#Bing in Windows Search|Eingaben im Startmenü gehen auch ins Internet.#What you type in the Start menu also goes to the internet.|" + CV + "Search|BingSearchEnabled|S",
            "Leistung#Performance|Xbox-Hintergrundaufnahme#Xbox background recording|Zeichnet Spiele im Hintergrund auf.#Records games in the background.|" + CV + "GameDVR|AppCaptureEnabled|S",
            @"Leistung#Performance|Spieleaufzeichnung (Game DVR)#Game recording (Game DVR)|Kostet beim Spielen etwas Leistung.#Costs some performance while gaming.|System\GameConfigStore|GameDVR_Enabled|S",
            "Leistung#Performance|Transparenzeffekte#Transparency effects|Reine Optik; auf schnellen PCs kaum spürbar.#Purely visual; barely noticeable on fast PCs.|" + CV + @"Themes\Personalize|EnableTransparency|P",
        };

        public static void Scan(ScanKontext x)
        {
            x.Bereich(Kategorie.F, L.T("Windows-Einstellungen", "Windows settings"), () =>
            {
                foreach (var s in Liste)
                    using (var k = Registry.CurrentUser.OpenSubKey(s[3]))
                    {
                        // Fehlt der Wert, gilt die Windows-Vorgabe "an"
                        bool an = s[4].Split(',').Any(w => { var v = k == null ? null : k.GetValue(w); return v == null || Convert.ToInt32(v) != 0; });
                        x.Add(new Fund { Kategorie = Kategorie.F, Gruppe = L.Paar(s[0]), Titel = L.Paar(s[1]), Pfad = @"HKEY_CURRENT_USER\" + s[3], Risiko = !an ? Risiko.Info : s[5] == "S" ? Risiko.Sicher : Risiko.Pruefen, Art = Massnahme.Einstellung, Details = an ? L.Paar(s[2]) : L.T("Bereits ausgeschaltet.", "Already turned off."), Aktion = L.T("Ausschalten", "Turn off"), Tun = l => l.WertAufNull(s[3], s[4].Split(',')) });
                    }
            });
        }
    }

    public static class Scanlauf
    {
        public static List<Fund> Alles(ScanKontext x)
        {
            x.Status(L.T("Installierte Software wird gelesen", "Reading installed software")); var inv = x.Inventar;
            OptimierungScanner.Scan(x); BloatwareScanner.Scan(x); AutostartScanner.Scan(x); ResteScanner.Scan(x); SicherheitScanner.Scan(x); SpeicherScanner.Scan(x);
            return x.Ergebnis();
        }
    }

    /// <summary>Erzeugt den Text des Aktionsplans. Führt nichts davon aus.</summary>
    public static class Vorschau
    {
        public static string Text(IList<Fund> auswahl)
        {
            var z = new List<Txt>
            {
                L.T("AKTIONSPLAN VOM ", "ACTION PLAN, ") + L.Datum(DateTime.Now) + DateTime.Now.ToString(" HH:mm"),
                L.T("Noch ist nichts verändert. Nach deiner Bestätigung passiert Folgendes:", "Nothing has been changed yet. Once you confirm, this will happen:"), "",
                L.T("1. SICHERUNG", "1. BACKUP"), L.T("   • Wiederherstellungspunkt „Vor PC-Purge Bereinigung“", "   • Restore point “Before PC-Purge cleanup”") + (Rechte.IstAdmin ? "" : L.T(" (nur als Administrator möglich)", " (administrator only)")),
                L.T(@"   • Registry-Export (Run, RunOnce, Uninstall, Services) nach C:\PC-Purge_Backup\", @"   • Registry export (Run, RunOnce, Uninstall, Services) to C:\PC-Purge_Backup\")
            };
            if (auswahl.Any(f => f.Art == Massnahme.AppEntfernen || f.VorherSichern)) z.Add(L.T("   • Kopie der App-Daten und verwaisten Ordner", "   • Copy of app data and orphaned folders"));
            z.Add(L.T("   Gelöschte Caches, Papierkorb und Emulatoren lassen sich nicht wiederherstellen.", "   Deleted caches, Recycle Bin contents and emulators cannot be restored."));
            z.Add(""); z.Add(L.T("2. GEPLANTE SCHRITTE (", "2. PLANNED STEPS (") + auswahl.Count + ")");
            foreach (var g in auswahl.GroupBy(f => f.Kategorie).OrderBy(g => g.Key))
            {
                z.Add(""); z.Add("   " + g.Key + " – " + Format.KategorieName(g.Key));
                foreach (var f in g)
                {
                    z.Add("   [" + f.RisikoText + "] " + f.Titel + (f.Groesse > 0 ? "  (" + Format.Bytes(f.Groesse) + ")" : ""));
                    z.Add("        " + f.Aktion + (f.Pfad != "" ? ":  " + f.Pfad : ""));
                }
            }
            z.Add(""); z.Add(L.T("ERGEBNIS: etwa ", "RESULT: about ") + Format.Bytes(Auswahl.Summe(auswahl)) + L.T(" frei", " freed"));
            return string.Join(Environment.NewLine, z);
        }
    }
}
