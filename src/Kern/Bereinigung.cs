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
    public class Ueberspringen : Exception { public readonly Txt Text; public Ueberspringen(Txt grund) : base(grund.ToString()) { Text = grund; } }
    public class SicherungFehlgeschlagen : Exception { public SicherungFehlgeschlagen(Txt grund) : base(grund.ToString()) { } }

    public class Posten { public Fund Fund; public Ausgang Ausgang; public Txt Text; }

    public class LaufErgebnis
    {
        public readonly List<Posten> Posten = new List<Posten>();
        public readonly Dictionary<string, long> Vorher = new Dictionary<string, long>(), Nachher = new Dictionary<string, long>();
        public string Ordner, Protokoll; public bool Punkt, Abgebrochen; public int DateienUebersprungen;
        public int Anzahl(Ausgang a) { return Posten.Count(p => p.Ausgang == a); }
        public static Txt Name(Ausgang a) { return a == Ausgang.Erledigt ? L.T("ERLEDIGT", "DONE") : a == Ausgang.Teilweise ? L.T("TEILWEISE ERLEDIGT", "PARTLY DONE") : L.T("ÜBERSPRUNGEN", "SKIPPED"); }

        public string Text()
        {
            var z = new List<Txt> { Abgebrochen ? L.T("Die Bereinigung wurde angehalten.", "The cleanup was stopped.") : L.T("Die Bereinigung ist abgeschlossen.", "The cleanup is complete."), "", L.T("FREIER SPEICHER", "FREE SPACE") };
            foreach (var l in Vorher.Keys.Where(Nachher.ContainsKey))
            {
                long d = Nachher[l] - Vorher[l];
                z.Add("   " + l.TrimEnd('\\') + L.T("  vorher ", "  before ") + Format.Bytes(Vorher[l]) + L.T("  →  nachher ", "  →  after ") + Format.Bytes(Nachher[l]) + (Math.Abs(d) >= 1 << 20 ? "   (" + (d > 0 ? "+" : "−") + Format.Bytes(Math.Abs(d)) + ")" : ""));
            }
            z.Add(""); z.Add(L.T("ERGEBNIS", "RESULT"));
            z.Add("   " + Anzahl(Ausgang.Erledigt) + L.T(" erledigt,  ", " done,  ") + Anzahl(Ausgang.Teilweise) + L.T(" teilweise erledigt,  ", " partly done,  ") + Anzahl(Ausgang.Uebersprungen) + L.T(" übersprungen", " skipped"));
            if (DateienUebersprungen > 0) z.Add("   " + DateienUebersprungen + L.T(" Dateien waren gesperrt oder geschützt und blieben unangetastet.", " files were locked or protected and left untouched."));
            foreach (var a in new[] { Ausgang.Erledigt, Ausgang.Teilweise, Ausgang.Uebersprungen })
            {
                if (Anzahl(a) == 0) continue;
                z.Add(""); z.Add(Name(a));
                foreach (var p in Posten.Where(p => p.Ausgang == a)) z.Add("   • " + p.Fund.Titel + (p.Text.Leer ? "" : ": " + p.Text));
            }
            z.Add(""); z.Add(L.T("SICHERUNG", "BACKUP"));
            z.Add(L.T("   Wiederherstellungspunkt: ", "   Restore point: ") + (Punkt ? L.T("erstellt", "created") : L.T("nicht erstellt", "not created")));
            z.Add(L.T("   Registry-Sicherung und Protokoll: ", "   Registry backup and log: ") + Ordner);
            return string.Join(Environment.NewLine, z);
        }
    }

    /// <summary>Ablauf: erst sichern, dann Punkt für Punkt ausführen. Ein Fehler stoppt nur den einen Punkt.</summary>
    public static class Bereinigung
    {
        public static string BackupWurzel = Orte.SystemLaufwerk + "PC-Purge_Backup";

        /// <param name="ohnePunktWeiter">Wird gefragt, wenn kein Wiederherstellungspunkt möglich ist (Grund → weitermachen?).</param>
        /// <param name="mitPunkt">Nur für Tests abschaltbar.</param>
        public static LaufErgebnis Starte(IList<Fund> auswahl, CancellationToken abbruch, Action<Txt> status, Func<string, bool> ohnePunktWeiter, bool mitPunkt = true)
        {
            if (!Benutzer.IstAngemeldeter()) throw new SicherungFehlgeschlagen(L.T("PC-Purge läuft unter einem anderen Benutzerkonto als dem angemeldeten. Bitte mit dem eigenen Konto starten.", "PC-Purge is running under a different user account than the one signed in. Please start it with your own account."));
            var e = new LaufErgebnis();
            Platz(e.Vorher);
            status(L.T("Registry wird gesichert", "Backing up the registry"));
            e.Ordner = Sicherung.OrdnerAnlegen(BackupWurzel);
            e.Protokoll = Path.Combine(e.Ordner, L.T("Protokoll.txt", "Log.txt").ToString());
            using (var log = new StreamWriter(e.Protokoll, false, new UTF8Encoding(true)) { AutoFlush = true })
            {
                var l = new Lauf(e, log, abbruch);
                l.Log("PC-Purge " + Hauptfenster.Version + ", Administrator: " + (Rechte.IstAdmin ? L.T("ja", "yes") : L.T("nein", "no")));
                Sicherung.Registry(e.Ordner, l.Log);
                abbruch.ThrowIfCancellationRequested();
                if (mitPunkt)
                {
                    status(L.T("Wiederherstellungspunkt wird erstellt (kann eine Minute dauern)", "Creating a restore point (may take a minute)"));
                    Txt grund = null;
                    if (!Rechte.IstAdmin) grund = L.T("Dafür sind Administratorrechte nötig.", "This requires administrator rights.");
                    else try { Sicherung.Punkt(); e.Punkt = true; l.Log(L.T("Wiederherstellungspunkt erstellt", "Restore point created")); } catch (Exception ex) { grund = ex.Message; }
                    if (grund != null)
                    {
                        l.Log(L.T("Kein Wiederherstellungspunkt: ", "No restore point: ") + grund);
                        if (!ohnePunktWeiter(grund.ToString())) { l.Log(L.T("Vom Benutzer abgebrochen, nichts verändert", "Cancelled by the user, nothing changed")); throw new OperationCanceledException(); }
                    }
                }
                foreach (var f in auswahl)
                {
                    if (abbruch.IsCancellationRequested) { e.Abgebrochen = true; e.Posten.Add(new Posten { Fund = f, Ausgang = Ausgang.Uebersprungen, Text = L.T("nicht mehr ausgeführt", "not run") }); continue; }
                    status(L.T("Bereinige ", "Cleaning ") + (e.Posten.Count + 1) + L.T(" von ", " of ") + auswahl.Count + ": " + f.Titel);
                    var p = l.Ausfuehren(f); e.Posten.Add(p);
                    l.Log(LaufErgebnis.Name(p.Ausgang) + "  " + f.Titel + "  " + p.Text);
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
                for (var d = new DirectoryInfo(p); d.Parent != null; d = d.Parent) if ((d.Attributes & FileAttributes.ReparsePoint) != 0) throw new IOException((L.T("Der Sicherungsordner ist umgeleitet.", "The backup folder is redirected.")).ToString());
                return p;
            }
            catch (Exception ex) { throw new SicherungFehlgeschlagen(L.T("Der Sicherungsordner ließ sich nicht anlegen: ", "The backup folder could not be created: ") + ex.Message); }
        }

        static bool Vorhanden(string k)
        {
            try { using (var r = (k.StartsWith("HKLM") ? Microsoft.Win32.Registry.LocalMachine : Microsoft.Win32.Registry.CurrentUser).OpenSubKey(k.Substring(5))) return r != null; }
            catch (System.Security.SecurityException) { return true; }
        }

        public static void Registry(string ordner, Action<Txt> log)
        {
            foreach (var k in pflicht.Where(Vorhanden))
            {
                string datei = Path.Combine(ordner, Regex.Replace(k.Replace("SOFTWARE\\WOW6432Node", "32Bit").Replace(@"Microsoft\Windows\CurrentVersion\", "").Replace("Local Settings\\", ""), @"[\\ ]+", "_") + ".reg");
                int code; string aus = Befehl.Lesen(Orte.W(@"System32\reg.exe"), "export \"" + k + "\" \"" + datei + "\" /y", CancellationToken.None, 120, out code);
                bool ok = code == 0 && File.Exists(datei) && new FileInfo(datei).Length > 0;
                log((ok ? L.T("Gesichert: ", "Backed up: ") : L.T("NICHT gesichert: ", "NOT backed up: ")) + k);
                // Dienste lassen sich ohne Admin nicht ändern, dann ist eine Lücke dort unkritisch
                if (!ok && (Rechte.IstAdmin || !k.StartsWith("HKLM"))) throw new SicherungFehlgeschlagen(L.T("Die Registry-Sicherung ist fehlgeschlagen (", "The registry backup failed (") + k + L.T("). Es wurde nichts verändert.\n", "). Nothing was changed.\n") + aus.Trim());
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
                    if (r != 0) throw new Exception((L.T("Der Computerschutz ließ sich nicht einschalten (Code ", "System Protection could not be turned on (code ") + r + ").").ToString());
                    r = Convert.ToUInt32(c.InvokeMethod("CreateRestorePoint", new object[] { L.T("Vor PC-Purge Bereinigung", "Before PC-Purge cleanup").ToString(), 12, 100 }));
                    if (r != 0) throw new Exception((L.T("Windows konnte keinen Wiederherstellungspunkt erstellen (Code ", "Windows could not create a restore point (code ") + r + ").").ToString());
                }
                for (int i = 0; i < 30; i++) { if (Punkte().Except(vorher).Any()) return; Thread.Sleep(1000); }
                throw new Exception((L.T("Der Wiederherstellungspunkt ist nicht auffindbar.", "The restore point could not be found.")).ToString());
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

        public static readonly Txt NichtLeer = L.T("Ordner nicht leer", "folder not empty");

        /// <summary>Liefert null bei Erfolg, sonst den Grund.</summary>
        public static Txt Loesche(string pfad)
        {
            using (var h = CreateFileW(@"\\?\" + pfad, 0x00110080, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero))
            {
                if (h.IsInvalid) { int f = Marshal.GetLastWin32Error(); return f == 2 || f == 3 ? null : f == 32 ? L.T("in Benutzung", "in use") : f == 5 ? L.T("Zugriff verweigert", "access denied") : L.T("Fehler ", "error ") + f; }
                var sb = new StringBuilder(33000);
                uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
                if (n == 0 || !string.Equals(sb.ToString(), @"\\?\" + pfad, StringComparison.OrdinalIgnoreCase)) return L.T("Pfad ist umgeleitet", "path is redirected");
                int ex = 0x13; if (SetFileInformationByHandle(h, 21, ref ex, 4)) return null;   // auch schreibgeschützte
                int an = 1; if (SetFileInformationByHandle(h, 4, ref an, 1)) return null;
                int e = Marshal.GetLastWin32Error();
                return e == 32 || e == 1224 || e == 5 ? L.T("in Benutzung oder geschützt", "in use or protected") : e == 145 ? NichtLeer : L.T("Fehler ", "error ") + e;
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
        public void Log(Txt t) { log.WriteLine(t.Leer ? "" : DateTime.Now.ToString("HH:mm:ss") + "  " + t.ToString()); }

        public Posten Ausfuehren(Fund f)
        {
            geloescht = 0; weg = 0; stehen = 0;
            var p = new Posten { Fund = f, Text = "" };
            try
            {
                if (!f.Waehlbar || f.Tun == null) throw new Ueberspringen(L.T("nicht ausführbar", "cannot be run"));
                if (!Lizenz.Frei(f)) throw new Ueberspringen(L.T("nur in der Vollversion", "full version only"));
                Log("START  " + f.Titel + "  |  " + f.Aktion + "  |  " + f.Pfad);
                f.Tun(this);
                p.Ausgang = stehen > 0 ? (weg > 0 ? Ausgang.Teilweise : Ausgang.Uebersprungen) : Ausgang.Erledigt;
                p.Text = geloescht > 0 ? Format.Bytes(geloescht) + L.T(" gelöscht", " deleted") : "";
                if (stehen > 0) p.Text += (p.Text.Leer ? "" : ", ") + stehen + L.T(" gesperrte oder geschützte Dateien/Ordner übersprungen", " locked or protected files/folders skipped");
                if (p.Text.Leer && hinweis != null) p.Text = hinweis;
            }
            catch (Ueberspringen ex) { p.Ausgang = weg > 0 ? Ausgang.Teilweise : Ausgang.Uebersprungen; p.Text = ex.Text; }
            catch (OperationCanceledException) { p.Ausgang = weg > 0 ? Ausgang.Teilweise : Ausgang.Uebersprungen; p.Text = L.T("angehalten", "stopped"); }
            catch (Exception ex)
            {
                bool rechte = ex is UnauthorizedAccessException || ex is System.Security.SecurityException;
                p.Ausgang = weg > 0 ? Ausgang.Teilweise : Ausgang.Uebersprungen;
                p.Text = rechte ? L.T("Zugriff verweigert", "access denied") + (Rechte.IstAdmin ? "" : L.T(", bitte als Administrator starten", ", please start as administrator")) : ex.Message.Trim();
            }
            Gesperrt += stehen; hinweis = null;
            return p;
        }
        Txt hinweis;

        void NurAdmin() { if (!Rechte.IstAdmin) throw new Ueberspringen(L.T("braucht Administratorrechte", "requires administrator rights")); }

        // ---- Dateien ----
        public void Loeschen(Fund f)
        {
            if (f.Pfade.Count == 0) throw new Ueberspringen(L.T("kein Ziel", "no target"));
            foreach (var p in f.Pfade) { Txt g = Schutz.SperrGrund(p); if (g != null) throw new Ueberspringen(L.T("geschützt: ", "protected: ") + g); }
            foreach (var n in f.Prozesse)
                if (System.Diagnostics.Process.GetProcesses().Any(q => Regex.IsMatch(q.ProcessName, "^(" + n + ")$", RegexOptions.IgnoreCase))) throw new Ueberspringen(L.T("Programm ist noch geöffnet, bitte vorher schließen", "program is still open, please close it first"));
            if (f.VorherSichern) foreach (var p in f.Pfade) Kopie(p);
            foreach (var p in f.Pfade.Select(p => Path.GetFullPath(p).TrimEnd('\\')))
            {
                if (File.Exists(p)) Datei(p, new FileInfo(p).Length);
                else if (Directory.Exists(p)) { Inhalt(p, f.AelterAls); if (!f.NurInhalt && stehen == 0) Ordnerchen(p); }
            }
        }

        void Datei(string p, long groesse)
        {
            Txt g = SicheresLoeschen.Loesche(p);
            if (g == null) { weg++; geloescht += groesse; } else Stehen(p, g);
        }
        void Ordnerchen(string p) { Txt g = SicheresLoeschen.Loesche(p); if (g == null) weg++; else if (g != SicheresLoeschen.NichtLeer) Stehen(p, g); }
        void Stehen(string p, Txt g) { stehen++; if (Gesperrt + stehen <= 500) Log(L.T("   übersprungen (", "   skipped (") + g + "): " + p); }

        void Inhalt(string ordner, DateTime? alt)
        {
            abbruch.ThrowIfCancellationRequested();
            var liste = Ordner.Eintraege(ordner);
            if (liste == null) { Stehen(ordner, L.T("nicht lesbar", "not readable")); return; }
            foreach (var x in liste)
            {
                abbruch.ThrowIfCancellationRequested();
                string p = ordner + "\\" + x.Name;
                if (x.Verknuepfung) { Stehen(p, L.T("Verknüpfung", "link")); continue; }
                if (x.IstOrdner) { Inhalt(p, alt); if (!alt.HasValue || x.Zeit <= alt.Value) Ordnerchen(p); }
                else if (!alt.HasValue || x.Zeit <= alt.Value) Datei(p, x.Groesse);
            }
        }

        /// <summary>Kopiert einen Ordner in die Sicherung und prüft das Ergebnis. Misslingt das, wird nichts gelöscht.</summary>
        public void Kopie(string quelle)
        {
            if (!Directory.Exists(quelle)) return;
            var m = Ordner.Messen(quelle, abbruch);
            if (m.Unvollstaendig) throw new Ueberspringen(L.T("Sicherung nicht möglich: Ordner nicht vollständig lesbar", "backup not possible: folder not fully readable"));
            string wurzel = e.Ordner;
            if (m.Groesse > 500L << 20)
            {
                // Große Daten auf das Laufwerk mit dem meisten Platz
                var d = DriveInfo.GetDrives().Where(q => q.DriveType == DriveType.Fixed && q.IsReady).OrderByDescending(q => q.AvailableFreeSpace).First();
                if (!Orte.Gleich(d.Name, Path.GetPathRoot(e.Ordner))) wurzel = Sicherung.OrdnerAnlegen(d.Name + "PC-Purge_Backup");
            }
            if (new DriveInfo(Path.GetPathRoot(wurzel)).AvailableFreeSpace < m.Groesse + (2L << 30)) throw new Ueberspringen(L.T("zu wenig Platz für die Sicherung (", "not enough space for the backup (") + Format.Bytes(m.Groesse) + ")");
            string ziel = Path.Combine(wurzel, "Ordner", quelle.Replace(":", ""));
            try { KopiereBaum(quelle, ziel); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { throw new Ueberspringen(L.T("Sicherung fehlgeschlagen: ", "backup failed: ") + ex.Message.Trim()); }
            var k = Ordner.Messen(ziel, abbruch);
            if (k.Unvollstaendig || k.Groesse != m.Groesse || k.Dateien != m.Dateien) throw new Ueberspringen(L.T("Sicherung unvollständig", "backup incomplete"));
            Log(L.T("   Gesichert nach ", "   Backed up to ") + ziel); hinweis = L.T("Daten gesichert nach ", "data backed up to ") + ziel;
        }
        void KopiereBaum(string von, string nach)
        {
            abbruch.ThrowIfCancellationRequested();
            Directory.CreateDirectory(nach);
            var liste = Ordner.Eintraege(von); if (liste == null) throw new IOException((L.T("nicht lesbar: ", "not readable: ") + von).ToString());
            foreach (var x in liste)
            {
                if (x.Verknuepfung || x.NurCloud) throw new IOException((L.T("enthält Verknüpfungen oder Cloud-Dateien", "contains links or cloud files")).ToString());
                if (x.IstOrdner) KopiereBaum(Path.Combine(von, x.Name), Path.Combine(nach, x.Name));
                else File.Copy(Path.Combine(von, x.Name), Path.Combine(nach, x.Name), false);
            }
        }

        [DllImport("shell32", CharSet = CharSet.Unicode)] static extern int SHEmptyRecycleBinW(IntPtr h, string p, uint f);
        public void PapierkorbLeeren(string laufwerk)
        {
            long v = Papierkorb.Groesse(laufwerk);
            int r = SHEmptyRecycleBinW(IntPtr.Zero, laufwerk, 7);
            if (r != 0 && Papierkorb.Groesse(laufwerk) > 0) throw new Ueberspringen(L.T("Papierkorb ließ sich nicht leeren (Code ", "Recycle Bin could not be emptied (code ") + r.ToString("X") + ")");
            geloescht = v;
        }

        // ---- Registry ----
        const string UN = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", UN32 = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
        public void UninstallEintrag(Programm p)
        {
            var m = Regex.Match(p.Schluessel, @"^HKEY_(LOCAL_MACHINE|CURRENT_USER)\\(.+)\\([^\\]+)$");
            if (!m.Success || !(m.Groups[2].Value.Equals(UN, StringComparison.OrdinalIgnoreCase) || m.Groups[2].Value.Equals(UN32, StringComparison.OrdinalIgnoreCase))) throw new Ueberspringen(L.T("unerwarteter Registry-Pfad", "unexpected registry path"));
            if (!Befehl.FehltSicher(Befehl.ExePfad(p.Deinstall))) throw new Ueberspringen(L.T("das Programm ist wieder vorhanden", "the program is present again"));
            using (var k = (m.Groups[1].Value == "LOCAL_MACHINE" ? Registry.LocalMachine : Registry.CurrentUser).OpenSubKey(m.Groups[2].Value, true)) k.DeleteSubKeyTree(m.Groups[3].Value, false);
        }

        public void TotenStartEntfernen(Startbefehl s)
        {
            if (!Befehl.FehltSicher(s.Exe)) throw new Ueberspringen(L.T("das Programm ist wieder vorhanden", "the program is present again"));
            if (s.Datei != null)
            {
                File.Copy(s.Datei, Path.Combine(e.Ordner, "Autostart_" + Path.GetFileName(s.Datei)), true);
                Txt g = SicheresLoeschen.Loesche(s.Datei); if (g != null) throw new Ueberspringen(g); return;
            }
            using (var k = s.Wurzel.OpenSubKey(s.Schluessel, true))
            {
                if (Convert.ToString(k.GetValue(s.Wert)) != s.Befehl) throw new Ueberspringen(L.T("Eintrag hat sich geändert", "the entry has changed"));
                k.DeleteValue(s.Wert, false);
            }
        }

        public void StartAusschalten(Startbefehl s)
        {
            if (s.Art == null) throw new Ueberspringen(L.T("lässt sich nicht ausschalten", "cannot be turned off"));
            var b = new byte[12]; b[0] = 3; Array.Copy(BitConverter.GetBytes(DateTime.Now.ToFileTime()), 0, b, 4, 8);
            using (var k = s.Wurzel.CreateSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + s.Art)) k.SetValue(s.Datei != null ? Path.GetFileName(s.Datei) : s.Wert, b, RegistryValueKind.Binary);
        }

        public void StoreStartAusschalten(string familie, string aufgabe)
        {
            using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\" + familie + "\\" + aufgabe, true))
            {
                if (k == null) throw new Ueberspringen(L.T("Eintrag nicht mehr vorhanden", "the entry no longer exists"));
                Log(L.T("   alt: State=", "   old: State=") + k.GetValue("State")); k.SetValue("State", 1, RegistryValueKind.DWord);
            }
        }

        public void WertAufNull(string schluessel, string[] werte)
        {
            using (var k = Registry.CurrentUser.CreateSubKey(schluessel))
                foreach (var w in werte) { Log(L.T("   alt: ", "   old: ") + w + "=" + (k.GetValue(w) ?? L.T("(fehlte)", "(missing)"))); k.SetValue(w, 0, RegistryValueKind.DWord); }
        }

        public void ProxyAus()
        {
            using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Internet Settings", true))
            {
                Log(L.T("   alt: ProxyEnable=", "   old: ProxyEnable=") + k.GetValue("ProxyEnable") + " ProxyServer=" + k.GetValue("ProxyServer") + " AutoConfigURL=" + k.GetValue("AutoConfigURL"));
                k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord); k.DeleteValue("AutoConfigURL", false);
            }
        }

        public void RichtlinieEntfernen(RegistryKey wurzel, string schluessel, string wert)
        {
            if (!schluessel.StartsWith(@"SOFTWARE\Policies\") || !schluessel.EndsWith(@"\ExtensionInstallForcelist")) throw new Ueberspringen(L.T("unerwarteter Registry-Pfad", "unexpected registry path"));
            using (var k = wurzel.OpenSubKey(schluessel, true)) { Log(L.T("   alt: ", "   old: ") + k.GetValue(wert)); k.DeleteValue(wert, false); }
        }

        // ---- Dienste, Aufgaben, Apps, System ----
        public void DienstStart(string name, string modus)
        {
            if (Schutz.DienstGeschuetzt(name)) throw new Ueberspringen(L.T("geschützter Dienst", "protected service"));
            NurAdmin();
            using (var o = new ManagementObject("Win32_Service.Name=\"" + name.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\""))
            {
                o.Get(); Log(L.T("   alt: ", "   old: ") + o["StartMode"]);
                uint r = Convert.ToUInt32(o.InvokeMethod("ChangeStartMode", new object[] { modus }));
                if (r != 0) throw new Ueberspringen(L.T("Windows lehnt die Änderung ab (Code ", "Windows rejected the change (code ") + r + ")");
                o.Get(); if (Convert.ToString(o["StartMode"]) != modus) throw new Ueberspringen(L.T("Änderung wurde nicht übernommen", "the change was not applied"));
                // Laufende Dienste enden spätestens beim Neustart; abgeschaltete gleich anhalten
                if (modus == "Disabled" && Convert.ToString(o["State"]) == "Running") try { o.InvokeMethod("StopService", null); } catch (ManagementException) { }
            }
        }

        public void AufgabeAus(string pfad)
        {
            dynamic s = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service")); s.Connect();
            dynamic t = s.GetFolder("\\").GetTask(pfad); t.Enabled = false;
            if ((bool)s.GetFolder("\\").GetTask(pfad).Enabled) throw new Ueberspringen(L.T("Änderung wurde nicht übernommen", "the change was not applied"));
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
            if (!BloatwareScanner.ImKatalog(name)) throw new Ueberspringen(L.T("App steht nicht auf der Liste", "the app is not on the list"));
            foreach (var u in new[] { "LocalState", "RoamingState" }) Kopie(Path.Combine(datenOrdner, u));
            PowerShell("Get-AppxPackage -Name " + Zitat(name) + " | Remove-AppxPackage; if(Get-AppxPackage -Name " + Zitat(name) + "){throw " + Zitat(L.T("App ist noch vorhanden", "the app is still present").ToString()) + "}");
        }

        public void PuaEin() { NurAdmin(); PowerShell("Set-MpPreference -PUAProtection Enabled; if((Get-MpPreference).PUAProtection -ne 1){throw " + Zitat(L.T("Einstellung wurde nicht übernommen", "the setting was not applied").ToString()) + "}"); }
        public void AusnahmeEntfernen(string art, string wert)
        {
            NurAdmin(); if (art != "ExclusionPath" && art != "ExclusionProcess" && art != "ExclusionExtension") throw new Ueberspringen(L.T("unbekannte Ausnahme", "unknown exclusion"));
            PowerShell("Remove-MpPreference -" + art + " " + Zitat(wert) + "; if((Get-MpPreference)." + art + " -contains " + Zitat(wert) + "){throw " + Zitat(L.T("Ausnahme ist noch vorhanden", "the exclusion is still present").ToString()) + "}");
        }
        public void DefenderPruefen(string pfad)
        {
            Txt r = SicherheitScanner.DefenderOrdner(pfad, abbruch); Log("   Defender: " + r); hinweis = r.ErsteZeile();
            if (!r.De.StartsWith("Keine Bedrohungen")) throw new Ueberspringen(hinweis + L.T(" Details im Protokoll.", " Details in the log."));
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
            if (code != 0 && code != 3010) throw new Ueberspringen(L.T("DISM meldet Fehler ", "DISM reports error ") + code);
        }
    }
}
