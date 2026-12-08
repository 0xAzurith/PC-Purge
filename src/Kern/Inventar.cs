using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Management;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace PCPurge
{
    public class Programm { public string Name, Hersteller, Ort, Deinstall, Schluessel; public bool Msi; }
    public class Dienst { public string Name, Anzeige, Status, Start, Befehl, Exe; public bool Verzoegert; public long Ram; }
    public class Aufgabe { public string Pfad, Exe, Argumente; public bool Aktiv, BeimAnmelden; }
    public class Startbefehl { public string Name, Befehl, Ort, Exe, Schluessel, Wert, Art, Datei; public RegistryKey Wurzel; public bool Aktiv; }
    public class StoreApp { public string Name, Voll, Familie; }

    /// <summary>Liest einmal je Scan, was auf dem PC installiert ist und automatisch startet.</summary>
    public class Inventar
    {
        public readonly List<Programm> Programme = new List<Programm>();
        public readonly List<Dienst> Dienste = new List<Dienst>();
        public readonly List<Aufgabe> Aufgaben = new List<Aufgabe>();
        public readonly List<Startbefehl> Starts = new List<Startbefehl>();
        public readonly List<StoreApp> Apps = new List<StoreApp>();
        public readonly Dictionary<string, long> Ram;
        public readonly List<Txt> Fehler = new List<Txt>();

        public Inventar()
        {
            Ram = Prozesse.RamJePfad();
            Versuch(L.T("Programme", "Programs"), LeseProgramme);
            Versuch(L.T("Dienste", "Services"), LeseDienste);
            Versuch(L.T("Aufgabenplanung", "Task Scheduler"), LeseAufgaben);
            Versuch(L.T("Autostart", "Startup"), LeseStarts);
            Versuch(L.T("Store-Apps", "Store apps"), LeseApps);
        }
        void Versuch(Txt n, Action a) { try { a(); } catch (Exception ex) { Fehler.Add(n + ": " + ex.Message); } }

        public long RamVon(string exe) { long r = 0; if (exe != null) Ram.TryGetValue(exe, out r); return r; }

        static string S(RegistryKey k, string n) { var v = k.GetValue(n); return v == null ? "" : v.ToString(); }

        void LeseProgramme()
        {
            const string u = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", w = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
            foreach (var q in new[] { Tuple.Create(Registry.LocalMachine, u), Tuple.Create(Registry.LocalMachine, w), Tuple.Create(Registry.CurrentUser, u) })
                using (var k = q.Item1.OpenSubKey(q.Item2))
                {
                    if (k == null) continue;
                    foreach (var n in k.GetSubKeyNames())
                        using (var e = k.OpenSubKey(n))
                        {
                            if (e == null || S(e, "DisplayName") == "") continue;
                            Programme.Add(new Programm { Name = S(e, "DisplayName"), Hersteller = S(e, "Publisher"), Ort = Environment.ExpandEnvironmentVariables(S(e, "InstallLocation").Trim().Trim('"')), Deinstall = S(e, "UninstallString"), Schluessel = e.Name, Msi = S(e, "WindowsInstaller") == "1" || S(e, "UninstallString").IndexOf("msiexec", StringComparison.OrdinalIgnoreCase) >= 0 });
                        }
                }
        }

        void LeseDienste()
        {
            using (var s = new ManagementObjectSearcher("SELECT Name,DisplayName,State,StartMode,PathName,DelayedAutoStart,ProcessId FROM Win32_Service"))
                foreach (ManagementObject o in s.Get())
                {
                    string befehl = Convert.ToString(o["PathName"]);
                    Dienste.Add(new Dienst { Name = Convert.ToString(o["Name"]), Anzeige = Convert.ToString(o["DisplayName"]), Status = Convert.ToString(o["State"]), Start = Convert.ToString(o["StartMode"]), Befehl = befehl, Exe = Befehl.ExePfad(befehl), Verzoegert = Convert.ToBoolean(o["DelayedAutoStart"] ?? false), Ram = RamVonPid(Convert.ToInt32(o["ProcessId"] ?? 0)) });
                }
        }

        static long RamVonPid(int pid)
        {
            if (pid == 0) return 0;
            try { using (var p = System.Diagnostics.Process.GetProcessById(pid)) return p.WorkingSet64; } catch { return 0; }
        }

        void LeseAufgaben()
        {
            dynamic s = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service"));
            s.Connect();
            AufgabenOrdner(s.GetFolder("\\"));
        }
        void AufgabenOrdner(dynamic o)
        {
            foreach (dynamic t in o.GetTasks(1))
                try
                {
                    var a = new Aufgabe { Pfad = (string)t.Path, Aktiv = (bool)t.Enabled };
                    foreach (dynamic x in t.Definition.Actions) if ((int)x.Type == 0 && a.Exe == null) { a.Argumente = (string)x.Arguments; a.Exe = Befehl.ExePfad((string)x.Path); }
                    foreach (dynamic x in t.Definition.Triggers) if ((int)x.Type == 8 || (int)x.Type == 9) a.BeimAnmelden = true;
                    Aufgaben.Add(a);
                }
                catch { }
            foreach (dynamic u in o.GetFolders(0)) { try { AufgabenOrdner(u); } catch { } }
        }

        void LeseStarts()
        {
            const string run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\", wow = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\";
            StartSchluessel(Registry.LocalMachine, run + "Run", "Run"); StartSchluessel(Registry.LocalMachine, wow + "Run", "Run32");
            StartSchluessel(Registry.CurrentUser, run + "Run", "Run");
            StartSchluessel(Registry.LocalMachine, run + "RunOnce", null); StartSchluessel(Registry.LocalMachine, wow + "RunOnce", null); StartSchluessel(Registry.CurrentUser, run + "RunOnce", null);
            StartOrdner(Registry.CurrentUser, Environment.GetFolderPath(Environment.SpecialFolder.Startup));
            StartOrdner(Registry.LocalMachine, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        }
        static bool Erlaubt(RegistryKey w, string art, string name)
        {
            if (art == null) return true;
            using (var k = w.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\" + art))
            {
                var b = k == null ? null : k.GetValue(name) as byte[];
                return b == null || b.Length == 0 || (b[0] & 1) == 0;
            }
        }
        void StartSchluessel(RegistryKey w, string pfad, string art)
        {
            using (var k = w.OpenSubKey(pfad))
            {
                if (k == null) return;
                foreach (var n in k.GetValueNames())
                {
                    string c = S(k, n); if (c == "") continue;
                    Starts.Add(new Startbefehl { Name = n == "" ? "(Standard)" : n, Befehl = c, Ort = k.Name, Wurzel = w, Schluessel = pfad, Wert = n, Art = n == "" ? null : art, Exe = Befehl.ExePfad(c), Aktiv = Erlaubt(w, art, n) });
                }
            }
        }
        void StartOrdner(RegistryKey w, string ordner)
        {
            foreach (var f in Ordner.Dateien(ordner, "*"))
            {
                if (Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                string ziel = f;
                if (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
                    try { dynamic sh = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell")); ziel = (string)sh.CreateShortcut(f).TargetPath; } catch { }
                Starts.Add(new Startbefehl { Name = Path.GetFileNameWithoutExtension(f), Befehl = ziel, Ort = f, Wurzel = w, Datei = f, Art = "StartupFolder", Exe = string.IsNullOrEmpty(ziel) ? null : ziel, Aktiv = Erlaubt(w, "StartupFolder", Path.GetFileName(f)) });
            }
        }

        void LeseApps()
        {
            using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"))
            {
                if (k == null) return;
                foreach (var n in k.GetSubKeyNames())
                {
                    var m = Regex.Match(n, @"^([^_]+)_[^_]*_[^_]*_([^_]*)_([a-z0-9]+)$"); if (!m.Success || m.Groups[2].Value != "") continue;
                    Apps.Add(new StoreApp { Name = m.Groups[1].Value, Voll = n, Familie = m.Groups[1].Value + "_" + m.Groups[3].Value });
                }
            }
        }

        // ---- Zuordnung Ordner → Software ----
        HashSet<string> namen; List<string> worte; List<string> orte;
        static readonly HashSet<string> fuellworte = new HashSet<string> { "microsoft", "corporation", "software", "games", "game", "studio", "studios", "version", "runtime", "windows", "update", "service", "system", "program", "programs", "files", "users", "appdata", "local", "roaming", "programdata", "common", "client", "driver", "tools", "entertainment", "technologies", "company", "limited", "desktop", "application", "framework", "host", "core", "project", "edition", "control", "center", "main", "data", "http", "https", "treiber", "autoren", "international", "technology", "developers", "foundation" };
        public static string Norm(string s) { return Regex.Replace(s.ToLowerInvariant(), @"[^a-z0-9äöüß]", ""); }

        void BaueIndex()
        {
            namen = new HashSet<string>(); orte = new List<string>(); var w = new HashSet<string>();
            foreach (var t in Programme.SelectMany(p => new[] { p.Name, p.Hersteller }).Concat(Apps.Select(a => a.Name)))
            {
                namen.Add(Norm(t));
                foreach (Match m in Regex.Matches(t.ToLowerInvariant(), @"[a-zäöüß]{4,}")) if (!fuellworte.Contains(m.Value)) w.Add(m.Value);
            }
            var pfade = Programme.Select(p => p.Ort).Concat(Programme.Select(p => Befehl.ExePfad(p.Deinstall))).Concat(Dienste.Select(d => d.Exe)).Concat(Aufgaben.Select(a => a.Exe)).Concat(Starts.Select(s => s.Exe)).Concat(Ram.Keys);
            foreach (var p in pfade.Where(p => !string.IsNullOrEmpty(p)))
            {
                orte.Add(p);
                foreach (var t in p.Split('\\')) { var n = Norm(t); if (n.Length >= 3 && !fuellworte.Contains(n)) namen.Add(n.EndsWith("exe") ? n.Substring(0, n.Length - 3) : n); }
            }
            worte = w.ToList();
        }

        /// <summary>Wahr, wenn ein Ordner erkennbar zu installierter oder laufender Software gehört. Im Zweifel: ja.</summary>
        public bool GehoertZuSoftware(string ordner)
        {
            if (namen == null) BaueIndex();
            string n = Norm(Path.GetFileName(ordner));
            if (n.Length < 3) return true;
            if (orte.Any(o => Orte.LiegtIn(o, ordner))) return true;
            return namen.Any(x => x == n || (n.Length >= 4 && x.Contains(n)) || (x.Length >= 6 && !fuellworte.Contains(x) && n.StartsWith(x))) || worte.Any(x => n.Contains(x));
        }
        public bool InInstalliertemProgramm(string pfad)
        {
            return Programme.Any(p => p.Ort.Length > 3 && Orte.LiegtIn(pfad, p.Ort));
        }
    }
}
