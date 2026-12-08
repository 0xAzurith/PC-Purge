using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace PCPurge
{
    // Nur in dieser Datei darf PC-Purge etwas löschen oder verändern (bauen.ps1 prüft das).

    public enum Ausgang { Erledigt, Teilweise, Uebersprungen }
    public class Ueberspringen : Exception { public Ueberspringen(string grund) : base(grund) { } }
    public class SicherungFehlgeschlagen : Exception { public SicherungFehlgeschlagen(string grund) : base(grund) { } }

    public class Posten { public Fund Fund; public Ausgang Ausgang; public string Text; }

    public class LaufErgebnis
    {
        public readonly List<Posten> Posten = new List<Posten>();
        public readonly Dictionary<string, long> Vorher = new Dictionary<string, long>(), Nachher = new Dictionary<string, long>();
        public string Ordner, Protokoll; public bool Punkt, Abgebrochen; public int DateienUebersprungen;
        public int Anzahl(Ausgang a) { return Posten.Count(p => p.Ausgang == a); }

        public string Text()
        {
            var z = new List<string> { Abgebrochen ? "Die Bereinigung wurde angehalten." : "Die Bereinigung ist abgeschlossen.", "", "FREIER SPEICHER" };
            foreach (var l in Vorher.Keys.Where(Nachher.ContainsKey))
            {
                long d = Nachher[l] - Vorher[l];
                z.Add("   " + l.TrimEnd('\\') + "  vorher " + Format.Bytes(Vorher[l]) + "  →  nachher " + Format.Bytes(Nachher[l]) + (Math.Abs(d) >= 1 << 20 ? "   (" + (d > 0 ? "+" : "−") + Format.Bytes(Math.Abs(d)) + ")" : ""));
            }
            z.Add(""); z.Add("ERGEBNIS");
            z.Add("   " + Anzahl(Ausgang.Erledigt) + " erledigt,  " + Anzahl(Ausgang.Teilweise) + " teilweise erledigt,  " + Anzahl(Ausgang.Uebersprungen) + " übersprungen");
            if (DateienUebersprungen > 0) z.Add("   " + DateienUebersprungen + " Dateien waren gesperrt oder geschützt und blieben unangetastet.");
            foreach (var a in new[] { Ausgang.Erledigt, Ausgang.Teilweise, Ausgang.Uebersprungen })
            {
                if (Anzahl(a) == 0) continue;
                z.Add(""); z.Add(a == Ausgang.Erledigt ? "ERLEDIGT" : a == Ausgang.Teilweise ? "TEILWEISE ERLEDIGT" : "ÜBERSPRUNGEN");
                foreach (var p in Posten.Where(p => p.Ausgang == a)) z.Add("   • " + p.Fund.Titel + (p.Text != "" ? ": " + p.Text : ""));
            }
            z.Add(""); z.Add("SICHERUNG");
            z.Add("   Wiederherstellungspunkt: " + (Punkt ? "erstellt" : "nicht erstellt"));
            z.Add("   Registry-Sicherung und Protokoll: " + Ordner);
            return string.Join(Environment.NewLine, z);
        }
    }

    /// <summary>Ablauf: erst sichern, dann Punkt für Punkt ausführen. Ein Fehler stoppt nur den einen Punkt.</summary>
    public static class Bereinigung
    {
        public static string BackupWurzel = Orte.SystemLaufwerk + "PC-Purge_Backup";

        /// <param name="ohnePunktWeiter">Wird gefragt, wenn kein Wiederherstellungspunkt möglich ist (Grund → weitermachen?).</param>
        /// <param name="mitPunkt">Nur für Tests abschaltbar.</param>
        public static LaufErgebnis Starte(IList<Fund> auswahl, CancellationToken abbruch, Action<string> status, Func<string, bool> ohnePunktWeiter, bool mitPunkt = true)
        {
            if (!Benutzer.IstAngemeldeter()) throw new SicherungFehlgeschlagen("PC-Purge läuft unter einem anderen Benutzerkonto als dem angemeldeten. Bitte mit dem eigenen Konto starten.");
            var e = new LaufErgebnis();
            Platz(e.Vorher);
            status("Registry wird gesichert");
            e.Ordner = Sicherung.OrdnerAnlegen(BackupWurzel);
            e.Protokoll = Path.Combine(e.Ordner, "Protokoll.txt");
            using (var log = new StreamWriter(e.Protokoll, false, new UTF8Encoding(true)) { AutoFlush = true })
            {
                var l = new Lauf(e, log, abbruch);
                l.Log("PC-Purge " + Hauptfenster.Version + ", Administrator: " + (Rechte.IstAdmin ? "ja" : "nein"));
                Sicherung.Registry(e.Ordner, l.Log);
                abbruch.ThrowIfCancellationRequested();
                if (mitPunkt)
                {
                    status("Wiederherstellungspunkt wird erstellt (kann eine Minute dauern)");
                    string grund = null;
                    if (!Rechte.IstAdmin) grund = "Dafür sind Administratorrechte nötig.";
                    else try { Sicherung.Punkt(); e.Punkt = true; l.Log("Wiederherstellungspunkt erstellt"); } catch (Exception ex) { grund = ex.Message; }
                    if (grund != null)
                    {
                        l.Log("Kein Wiederherstellungspunkt: " + grund);
                        if (!ohnePunktWeiter(grund)) { l.Log("Vom Benutzer abgebrochen, nichts verändert"); throw new OperationCanceledException(); }
                    }
                }
                foreach (var f in auswahl)
                {
                    if (abbruch.IsCancellationRequested) { e.Abgebrochen = true; e.Posten.Add(new Posten { Fund = f, Ausgang = Ausgang.Uebersprungen, Text = "nicht mehr ausgeführt" }); continue; }
                    status("Bereinige " + (e.Posten.Count + 1) + " von " + auswahl.Count + ": " + f.Titel);
                    var p = l.Ausfuehren(f); e.Posten.Add(p);
                    l.Log(p.Ausgang.ToString().ToUpperInvariant() + "  " + f.Titel + "  " + p.Text);
                }
                if (abbruch.IsCancellationRequested) e.Abgebrochen = true;
                e.DateienUebersprungen = l.Gesperrt;
                Platz(e.Nachher);
                l.Log(""); l.Log(e.Text());
            }
            return e;
        }

        static void Platz(Dictionary<string, long> ziel)
        {
            foreach (var d in DriveInfo.GetDrives()) try { if (d.IsReady && d.DriveType == DriveType.Fixed) ziel[d.Name] = d.TotalFreeSpace; } catch (IOException) { }
        }
    }

    public static class Benutzer
    {
        /// <summary>Verhindert, dass mit einem fremden Admin-Konto die falschen Benutzereinstellungen geändert werden.</summary>
        public static bool IstAngemeldeter()
        {
            string ich = WindowsIdentity.GetCurrent().User.Value; bool gefunden = false;
            int sitzung = System.Diagnostics.Process.GetCurrentProcess().SessionId;
            using (var s = new ManagementObjectSearcher("SELECT * FROM Win32_Process WHERE Name='explorer.exe' AND SessionId=" + sitzung))
                foreach (ManagementObject o in s.Get())
                {
                    var a = new object[1];
                    try { o.InvokeMethod("GetOwnerSid", a); } catch (ManagementException) { continue; }
                    if (a[0] == null) continue;
                    gefunden = true; if ((string)a[0] == ich) return true;
                }
            return !gefunden;
        }
    }

    public static class Sicherung
    {
        const string CV = @"Software\Microsoft\Windows\CurrentVersion\";
        static readonly string[] pflicht =
        {
            @"HKLM\" + CV + "Run", @"HKLM\" + CV + "RunOnce", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            @"HKCU\" + CV + "Run", @"HKCU\" + CV + "RunOnce", @"HKLM\" + CV + "Uninstall", @"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", @"HKCU\" + CV + "Uninstall",
            @"HKLM\SYSTEM\CurrentControlSet\Services",
            @"HKLM\" + CV + @"Explorer\StartupApproved", @"HKCU\" + CV + @"Explorer\StartupApproved", @"HKCU\" + CV + "ContentDeliveryManager", @"HKCU\" + CV + @"Explorer\Advanced", @"HKCU\" + CV + "AdvertisingInfo", @"HKCU\" + CV + "Privacy", @"HKCU\" + CV + "Search", @"HKCU\" + CV + "GameDVR", @"HKCU\" + CV + @"Themes\Personalize", @"HKCU\" + CV + "Internet Settings", @"HKCU\System\GameConfigStore",
            @"HKCU\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData", @"HKLM\SOFTWARE\Policies", @"HKCU\SOFTWARE\Policies",
        };

        public static string OrdnerAnlegen(string wurzel)
        {
            try
            {
                string p = Path.Combine(wurzel, DateTime.Now.ToString("yyyy-MM-dd_HH-mm-ss"));
                Directory.CreateDirectory(p);
                for (var d = new DirectoryInfo(p); d.Parent != null; d = d.Parent) if ((d.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException("Der Sicherungsordner ist umgeleitet.");
                return p;
            }
            catch (Exception ex) { throw new SicherungFehlgeschlagen("Der Sicherungsordner ließ sich nicht anlegen: " + ex.Message); }
        }

        static bool Vorhanden(string k)
        {
            try { using (var r = (k.StartsWith("HKLM") ? Microsoft.Win32.Registry.LocalMachine : Microsoft.Win32.Registry.CurrentUser).OpenSubKey(k.Substring(5))) return r != null; }
            catch (System.Security.SecurityException) { return true; }
        }

        public static void Registry(string ordner, Action<string> log)
        {
            foreach (var k in pflicht.Where(Vorhanden))
            {
                string datei = Path.Combine(ordner, Regex.Replace(k.Replace("SOFTWARE\\WOW6432Node", "32Bit").Replace(@"Microsoft\Windows\CurrentVersion\", "").Replace("Local Settings\\", ""), @"[\\ ]+", "_") + ".reg");
                int code; string aus = Befehl.Lesen(Orte.W(@"System32\reg.exe"), "export \"" + k + "\" \"" + datei + "\" /y", CancellationToken.None, 120, out code);
                bool ok = code == 0 && File.Exists(datei) && new FileInfo(datei).Length > 0;
                log((ok ? "Gesichert: " : "NICHT gesichert: ") + k);
                // Dienste lassen sich ohne Admin nicht ändern, dann ist eine Lücke dort unkritisch
                if (!ok && (Rechte.IstAdmin || !k.StartsWith("HKLM"))) throw new SicherungFehlgeschlagen("Die Registry-Sicherung ist fehlgeschlagen (" + k + "). Es wurde nichts verändert.\n" + aus.Trim());
            }
        }

        static HashSet<uint> Punkte()
        {
            var h = new HashSet<uint>();
            using (var s = new ManagementObjectSearcher(@"root\default", "SELECT SequenceNumber FROM SystemRestore")) foreach (ManagementObject o in s.Get()) h.Add(Convert.ToUInt32(o["SequenceNumber"]));
            return h;
        }

        public static void Punkt()
        {
            const string sr = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore", wert = "SystemRestorePointCreationFrequency";
            var vorher = Punkte();
            // Windows erlaubt sonst nur einen Punkt je 24 Stunden und meldet trotzdem "Erfolg"
            object alt;
            using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(sr, true)) { alt = k.GetValue(wert); k.SetValue(wert, 0, RegistryValueKind.DWord); }
            try
            {
                using (var c = new ManagementClass(@"root\default:SystemRestore"))
                {
                    uint r = Convert.ToUInt32(c.InvokeMethod("Enable", new object[] { Orte.SystemLaufwerk }));
                    if (r != 0) throw new Exception("Der Computerschutz ließ sich nicht einschalten (Code " + r + ").");
                    r = Convert.ToUInt32(c.InvokeMethod("CreateRestorePoint", new object[] { "Vor PC-Purge Bereinigung", 12, 100 }));
                    if (r != 0) throw new Exception("Windows konnte keinen Wiederherstellungspunkt erstellen (Code " + r + ").");
                }
                for (int i = 0; i < 30; i++) { if (Punkte().Except(vorher).Any()) return; Thread.Sleep(1000); }
                throw new Exception("Der Wiederherstellungspunkt ist nicht auffindbar.");
            }
            finally
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(sr, true)) { if (alt == null) k.DeleteValue(wert, false); else k.SetValue(wert, alt); }
            }
        }
    }

    /// <summary>Löscht über geöffnete Handles und vergleicht den wahren Pfad. Untergeschobene Verknüpfungen laufen so ins Leere.</summary>
    static class SicheresLoeschen
    {
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern Microsoft.Win32.SafeHandles.SafeFileHandle CreateFileW(string p, uint a, uint s, IntPtr sec, uint c, uint f, IntPtr t);
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern uint GetFinalPathNameByHandleW(Microsoft.Win32.SafeHandles.SafeFileHandle h, StringBuilder s, uint n, uint f);
        [DllImport("kernel32", SetLastError = true)] static extern bool SetFileInformationByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle h, int k, ref int d, int n);

        /// <summary>Liefert null bei Erfolg, sonst den Grund.</summary>
        public static string Loesche(string pfad)
        {
            using (var h = CreateFileW(@"\\?\" + pfad, 0x00110080, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero))
            {
                if (h.IsInvalid) { int f = Marshal.GetLastWin32Error(); return f == 2 || f == 3 ? null : f == 32 ? "in Benutzung" : f == 5 ? "Zugriff verweigert" : "Fehler " + f; }
                var sb = new StringBuilder(33000);
                uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
                if (n == 0 || !string.Equals(sb.ToString(), @"\\?\" + pfad, StringComparison.OrdinalIgnoreCase)) return "Pfad ist umgeleitet";
                int ex = 0x13; if (SetFileInformationByHandle(h, 21, ref ex, 4)) return null;   // auch schreibgeschützte
                int an = 1; if (SetFileInformationByHandle(h, 4, ref an, 1)) return null;
                int e = Marshal.GetLastWin32Error();
                return e == 32 || e == 1224 || e == 5 ? "in Benutzung oder geschützt" : e == 145 ? "Ordner nicht leer" : "Fehler " + e;
            }
        }
    }

    /// <summary>Die einzelnen Handgriffe. Jeder prüft seine Schutzregeln unmittelbar vor der Ausführung noch einmal.</summary>
    public class Lauf
    {
        readonly LaufErgebnis e; readonly TextWriter log; readonly CancellationToken abbruch;
        public int Gesperrt { get; private set; }
        long geloescht; int weg, stehen;

        public Lauf(LaufErgebnis e, TextWriter log, CancellationToken abbruch) { this.e = e; this.log = log; this.abbruch = abbruch; }
        public void Log(string t) { log.WriteLine(t == "" ? "" : DateTime.Now.ToString("HH:mm:ss") + "  " + t); }

        public Posten Ausfuehren(Fund f)
        {
            geloescht = 0; weg = 0; stehen = 0;
            var p = new Posten { Fund = f, Text = "" };
            try
            {
                if (!f.Waehlbar || f.Tun == null) throw new Ueberspringen("nicht ausführbar");
                Log("START  " + f.Titel + "  |  " + f.Aktion + "  |  " + f.Pfad);
                f.Tun(this);
                p.Ausgang = stehen > 0 ? (weg > 0 ? Ausgang.Teilweise : Ausgang.Uebersprungen) : Ausgang.Erledigt;
                p.Text = geloescht > 0 ? Format.Bytes(geloescht) + " gelöscht" : "";
                if (stehen > 0) p.Text += (p.Text != "" ? ", " : "") + stehen + " gesperrte oder geschützte Dateien/Ordner übersprungen";
                if (p.Text == "" && hinweis != null) p.Text = hinweis;
            }
            catch (Ueberspringen ex) { p.Ausgang = weg > 0 ? Ausgang.Teilweise : Ausgang.Uebersprungen; p.Text = ex.Message; }
            catch (OperationCanceledException) { p.Ausgang = weg > 0 ? Ausgang.Teilweise : Ausgang.Uebersprungen; p.Text = "angehalten"; }
            catch (Exception ex)
            {
                bool rechte = ex is UnauthorizedAccessException || ex is System.Security.SecurityException;
                p.Ausgang = weg > 0 ? Ausgang.Teilweise : Ausgang.Uebersprungen;
                p.Text = rechte ? "Zugriff verweigert" + (Rechte.IstAdmin ? "" : ", bitte als Administrator starten") : ex.Message.Trim();
            }
            Gesperrt += stehen; hinweis = null;
            return p;
        }
        string hinweis;

        void NurAdmin() { if (!Rechte.IstAdmin) throw new Ueberspringen("braucht Administratorrechte"); }

        // ---- Dateien ----
        public void Loeschen(Fund f)
        {
            if (f.Pfade.Count == 0) throw new Ueberspringen("kein Ziel");
            foreach (var p in f.Pfade) { string g = Schutz.SperrGrund(p); if (g != null) throw new Ueberspringen("geschützt: " + g); }
            foreach (var n in f.Prozesse)
                if (System.Diagnostics.Process.GetProcesses().Any(q => Regex.IsMatch(q.ProcessName, "^(" + n + ")$", RegexOptions.IgnoreCase))) throw new Ueberspringen("Programm ist noch geöffnet, bitte vorher schließen");
            if (f.VorherSichern) foreach (var p in f.Pfade) Kopie(p);
            foreach (var p in f.Pfade.Select(p => Path.GetFullPath(p).TrimEnd('\\')))
            {
                if (File.Exists(p)) Datei(p, new FileInfo(p).Length);
                else if (Directory.Exists(p)) { Inhalt(p, f.AelterAls); if (!f.NurInhalt && stehen == 0) Ordnerchen(p); }
            }
        }

        void Datei(string p, long groesse)
        {
            string g = SicheresLoeschen.Loesche(p);
            if (g == null) { weg++; geloescht += groesse; } else Stehen(p, g);
        }
        void Ordnerchen(string p) { string g = SicheresLoeschen.Loesche(p); if (g == null) weg++; else if (g != "Ordner nicht leer") Stehen(p, g); }
        void Stehen(string p, string g) { stehen++; if (Gesperrt + stehen <= 500) Log("   übersprungen (" + g + "): " + p); }

        void Inhalt(string ordner, DateTime? alt)
        {
            abbruch.ThrowIfCancellationRequested();
            var liste = Ordner.Eintraege(ordner);
            if (liste == null) { Stehen(ordner, "nicht lesbar"); return; }
            foreach (var x in liste)
            {
                abbruch.ThrowIfCancellationRequested();
                string p = ordner + "\\" + x.Name;
                if (x.Verknuepfung) { Stehen(p, "Verknüpfung"); continue; }
                if (x.IstOrdner) { Inhalt(p, alt); if (!alt.HasValue || x.Zeit <= alt.Value) Ordnerchen(p); }
                else if (!alt.HasValue || x.Zeit <= alt.Value) Datei(p, x.Groesse);
            }
        }

        /// <summary>Kopiert einen Ordner in die Sicherung und prüft das Ergebnis. Misslingt das, wird nichts gelöscht.</summary>
        public void Kopie(string quelle)
        {
            if (!Directory.Exists(quelle)) return;
            var m = Ordner.Messen(quelle, abbruch);
            if (m.Unvollstaendig) throw new Ueberspringen("Sicherung nicht möglich: Ordner nicht vollständig lesbar");
            string wurzel = e.Ordner;
            if (m.Groesse > 500L << 20)
            {
                // Große Daten auf das Laufwerk mit dem meisten Platz
                var d = DriveInfo.GetDrives().Where(q => q.DriveType == DriveType.Fixed && q.IsReady).OrderByDescending(q => q.AvailableFreeSpace).First();
                if (!Orte.Gleich(d.Name, Path.GetPathRoot(e.Ordner))) wurzel = Sicherung.OrdnerAnlegen(d.Name + "PC-Purge_Backup");
            }
            if (new DriveInfo(Path.GetPathRoot(wurzel)).AvailableFreeSpace < m.Groesse + (2L << 30)) throw new Ueberspringen("zu wenig Platz für die Sicherung (" + Format.Bytes(m.Groesse) + ")");
            string ziel = Path.Combine(wurzel, "Ordner", quelle.Replace(":", ""));
            try { KopiereBaum(quelle, ziel); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { throw new Ueberspringen("Sicherung fehlgeschlagen: " + ex.Message.Trim()); }
            var k = Ordner.Messen(ziel, abbruch);
            if (k.Unvollstaendig || k.Groesse != m.Groesse || k.Dateien != m.Dateien) throw new Ueberspringen("Sicherung unvollständig");
            Log("   Gesichert nach " + ziel); hinweis = "Daten gesichert nach " + ziel;
        }
        void KopiereBaum(string von, string nach)
        {
            abbruch.ThrowIfCancellationRequested();
            Directory.CreateDirectory(nach);
            var liste = Ordner.Eintraege(von); if (liste == null) throw new IOException("nicht lesbar: " + von);
            foreach (var x in liste)
            {
                if (x.Verknuepfung || x.NurCloud) throw new IOException("enthält Verknüpfungen oder Cloud-Dateien");
                if (x.IstOrdner) KopiereBaum(Path.Combine(von, x.Name), Path.Combine(nach, x.Name));
                else File.Copy(Path.Combine(von, x.Name), Path.Combine(nach, x.Name), false);
            }
        }

        [DllImport("shell32", CharSet = CharSet.Unicode)] static extern int SHEmptyRecycleBinW(IntPtr h, string p, uint f);
        public void PapierkorbLeeren(string laufwerk)
        {
            long v = Papierkorb.Groesse(laufwerk);
            int r = SHEmptyRecycleBinW(IntPtr.Zero, laufwerk, 7);
            if (r != 0 && Papierkorb.Groesse(laufwerk) > 0) throw new Ueberspringen("Papierkorb ließ sich nicht leeren (Code " + r.ToString("X") + ")");
            geloescht = v;
        }

        // ---- Registry ----
        const string UN = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", UN32 = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
        public void UninstallEintrag(Programm p)
        {
            var m = Regex.Match(p.Schluessel, @"^HKEY_(LOCAL_MACHINE|CURRENT_USER)\\(.+)\\([^\\]+)$");
            if (!m.Success || !(m.Groups[2].Value.Equals(UN, StringComparison.OrdinalIgnoreCase) || m.Groups[2].Value.Equals(UN32, StringComparison.OrdinalIgnoreCase))) throw new Ueberspringen("unerwarteter Registry-Pfad");
            if (!Befehl.FehltSicher(Befehl.ExePfad(p.Deinstall))) throw new Ueberspringen("das Programm ist wieder vorhanden");
            using (var k = (m.Groups[1].Value == "LOCAL_MACHINE" ? Registry.LocalMachine : Registry.CurrentUser).OpenSubKey(m.Groups[2].Value, true)) k.DeleteSubKeyTree(m.Groups[3].Value, false);
        }

        public void TotenStartEntfernen(Startbefehl s)
        {
            if (!Befehl.FehltSicher(s.Exe)) throw new Ueberspringen("das Programm ist wieder vorhanden");
            if (s.Datei != null)
            {
                File.Copy(s.Datei, Path.Combine(e.Ordner, "Autostart_" + Path.GetFileName(s.Datei)), true);
                string g = SicheresLoeschen.Loesche(s.Datei); if (g != null) throw new Ueberspringen(g); return;
            }
            using (var k = s.Wurzel.OpenSubKey(s.Schluessel, true))
            {
                if (Convert.ToString(k.GetValue(s.Wert)) != s.Befehl) throw new Ueberspringen("Eintrag hat sich geändert");
                k.DeleteValue(s.Wert, false);
            }
        }

        public void StartAusschalten(Startbefehl s)
        {
            if (s.Art == null) throw new Ueberspringen("lässt sich nicht ausschalten");
            var b = new byte[12]; b[0] = 3; Array.Copy(BitConverter.GetBytes(DateTime.Now.ToFileTime()), 0, b, 4, 8);
            using (var k = s.Wurzel.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + s.Art)) k.SetValue(s.Datei != null ? Path.GetFileName(s.Datei) : s.Wert, b, RegistryValueKind.Binary);
        }

        public void StoreStartAusschalten(string familie, string aufgabe)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\" + familie + "\\" + aufgabe, true))
            {
                if (k == null) throw new Ueberspringen("Eintrag nicht mehr vorhanden");
                Log("   alt: State=" + k.GetValue("State")); k.SetValue("State", 1, RegistryValueKind.DWord);
            }
        }

        public void WertAufNull(string schluessel, string[] werte)
        {
            using (var k = Registry.CurrentUser.CreateSubKey(schluessel))
                foreach (var w in werte) { Log("   alt: " + w + "=" + (k.GetValue(w) ?? "(fehlte)")); k.SetValue(w, 0, RegistryValueKind.DWord); }
        }

        public void ProxyAus()
        {
            using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
            {
                Log("   alt: ProxyEnable=" + k.GetValue("ProxyEnable") + " ProxyServer=" + k.GetValue("ProxyServer") + " AutoConfigURL=" + k.GetValue("AutoConfigURL"));
                k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord); k.DeleteValue("AutoConfigURL", false);
            }
        }

        public void RichtlinieEntfernen(RegistryKey wurzel, string schluessel, string wert)
        {
            if (!schluessel.StartsWith(@"SOFTWARE\Policies\") || !schluessel.EndsWith(@"\ExtensionInstallForcelist")) throw new Ueberspringen("unerwarteter Registry-Pfad");
            using (var k = wurzel.OpenSubKey(schluessel, true)) { Log("   alt: " + k.GetValue(wert)); k.DeleteValue(wert, false); }
        }

        // ---- Dienste, Aufgaben, Apps, System ----
        public void DienstStart(string name, string modus)
        {
            if (Schutz.DienstGeschuetzt(name)) throw new Ueberspringen("geschützter Dienst");
            NurAdmin();
            using (var o = new ManagementObject("Win32_Service.Name=\"" + name.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\""))
            {
                o.Get(); Log("   alt: " + o["StartMode"]);
                uint r = Convert.ToUInt32(o.InvokeMethod("ChangeStartMode", new object[] { modus }));
                if (r != 0) throw new Ueberspringen("Windows lehnt die Änderung ab (Code " + r + ")");
                o.Get(); if (Convert.ToString(o["StartMode"]) != modus) throw new Ueberspringen("Änderung wurde nicht übernommen");
                // Laufende Dienste enden spätestens beim Neustart; abgeschaltete gleich anhalten
                if (modus == "Disabled" && Convert.ToString(o["State"]) == "Running") try { o.InvokeMethod("StopService", null); } catch (ManagementException) { }
            }
        }

        public void AufgabeAus(string pfad)
        {
            dynamic s = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")); s.Connect();
            dynamic t = s.GetFolder("\\").GetTask(pfad); t.Enabled = false;
            if ((bool)s.GetFolder("\\").GetTask(pfad).Enabled) throw new Ueberspringen("Änderung wurde nicht übernommen");
        }

        static string Zitat(string s) { return "'" + Regex.Replace(s, "['\u2018\u2019\u201A\u201B]", "$0$0") + "'"; }
        string PowerShell(string skript, int sekunden = 300)
        {
            int code; string b = Convert.ToBase64String(Encoding.Unicode.GetBytes("$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';try{" + skript + "}catch{Write-Output $_.Exception.Message;exit 9}"));
            string aus = Befehl.Lesen(Orte.W(@"System32\WindowsPowerShell\v1.0\powershell.exe"), "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + b, CancellationToken.None, sekunden, out code);
            if (code != 0) throw new Ueberspringen(Regex.Replace(aus.Trim(), @"\s+", " "));
            return aus.Trim();
        }

        public void AppEntfernen(string name, string datenOrdner)
        {
            if (!BloatwareScanner.ImKatalog(name)) throw new Ueberspringen("App steht nicht auf der Liste");
            foreach (var u in new[] { "LocalState", "RoamingState" }) Kopie(Path.Combine(datenOrdner, u));
            PowerShell("Get-AppxPackage -Name " + Zitat(name) + " | Remove-AppxPackage; if(Get-AppxPackage -Name " + Zitat(name) + "){throw 'App ist noch vorhanden'}");
        }

        public void PuaEin() { NurAdmin(); PowerShell("Set-MpPreference -PUAProtection Enabled; if((Get-MpPreference).PUAProtection -ne 1){throw 'Einstellung wurde nicht übernommen'}"); }
        public void AusnahmeEntfernen(string art, string wert)
        {
            NurAdmin(); if (art != "ExclusionPath" && art != "ExclusionProcess" && art != "ExclusionExtension") throw new Ueberspringen("unbekannte Ausnahme");
            PowerShell("Remove-MpPreference -" + art + " " + Zitat(wert) + "; if((Get-MpPreference)." + art + " -contains " + Zitat(wert) + "){throw 'Ausnahme ist noch vorhanden'}");
        }
        public void DefenderPruefen(string pfad)
        {
            string r = SicherheitScanner.DefenderOrdner(pfad, abbruch); Log("   Defender: " + r); hinweis = r.Split('\n')[0].Trim();
            if (!r.StartsWith("Keine Bedrohungen")) throw new Ueberspringen(hinweis + " Details im Protokoll.");
        }
        public void RuhezustandAus()
        {
            NurAdmin(); int code;
            string aus = Befehl.Lesen(Orte.W(@"System32\powercfg.exe"), "/hibernate off", CancellationToken.None, 60, out code);
            if (code != 0) throw new Ueberspringen(aus.Trim());
        }
        public void WinSxSBereinigen()
        {
            NurAdmin(); int code; Befehl.Lesen(Orte.W(@"System32\Dism.exe"), "/Online /English /Cleanup-Image /StartComponentCleanup", CancellationToken.None, 3600, out code);
            if (code != 0 && code != 3010) throw new Ueberspringen("DISM meldet Fehler " + code);
        }
    }
}
