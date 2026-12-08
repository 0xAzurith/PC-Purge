using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace PCPurge
{
    public static class Rechte
    {
        public static readonly bool IstAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public class OrdnerInfo
    {
        public long Groesse, Dateien;
        public bool Unvollstaendig;   // Teile waren nicht lesbar: niemals als "leer" werten
        public DateTime Neueste = DateTime.MinValue;
    }

    /// <summary>Schnelles, rein lesendes Durchlaufen von Ordnern.</summary>
    public static class Ordner
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
        struct FindData
        {
            public uint Attribute; public long Erstellt, Zugriff, Geschrieben; public uint Hoch, Tief, Reparse, R1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Kurz;
        }
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileExW(string n, int info, out FindData d, int op, IntPtr f, int flags);
        [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool FindNextFileW(IntPtr h, out FindData d);
        [DllImport("kernel32")] static extern bool FindClose(IntPtr h);

        /// <param name="jeOrdner">Wird je Ordner aufgerufen: Pfad, Größe, Größe des größten Unterordners.</param>
        /// <param name="jeDatei">Wird je Datei aufgerufen: Pfad, Größe.</param>
        public static OrdnerInfo Messen(string pfad, CancellationToken abbruch, DateTime? aelterAls = null, Action<string, long, long> jeOrdner = null, Action<string, long> jeDatei = null)
        {
            var info = new OrdnerInfo();
            if (File.Exists(pfad)) { var fi = new FileInfo(pfad); info.Groesse = fi.Length; info.Dateien = 1; info.Neueste = fi.LastWriteTime; }
            else Lauf(pfad.TrimEnd('\\'), info, abbruch, aelterAls, jeOrdner, jeDatei);
            return info;
        }

        static long Lauf(string pfad, OrdnerInfo info, CancellationToken abbruch, DateTime? aelterAls, Action<string, long, long> jeOrdner, Action<string, long> jeDatei)
        {
            abbruch.ThrowIfCancellationRequested();
            long summe = 0, groesster = 0;
            FindData d;
            IntPtr h = FindFirstFileExW(@"\\?\" + pfad + @"\*", 1, out d, 0, IntPtr.Zero, 2);
            if (h == new IntPtr(-1)) { info.Unvollstaendig = true; return 0; }
            try
            {
                do
                {
                    if (d.Name == "." || d.Name == "..") continue;
                    string voll = pfad + "\\" + d.Name;
                    if ((d.Attribute & 0x10) != 0)
                    {
                        // Junctions und Symlinks nicht verfolgen
                        if ((d.Attribute & 0x400) != 0 && (d.Reparse == 0xA0000003 || d.Reparse == 0xA000000C)) { info.Dateien++; continue; }
                        long u = Lauf(voll, info, abbruch, aelterAls, jeOrdner, jeDatei);
                        summe += u; if (u > groesster) groesster = u;
                    }
                    else
                    {
                        info.Dateien++;
                        var zeit = DateTime.FromFileTime(Math.Max(0, d.Geschrieben));
                        if (zeit > info.Neueste) info.Neueste = zeit;
                        if (aelterAls.HasValue && zeit > aelterAls.Value) continue;
                        if ((d.Attribute & (0x400000 | 0x1000)) != 0) continue; // nur in der Cloud
                        long g = ((long)d.Hoch << 32) | d.Tief;
                        summe += g; info.Groesse += g;
                        if (jeDatei != null) jeDatei(voll, g);
                    }
                } while (FindNextFileW(h, out d));
                if (Marshal.GetLastWin32Error() != 18) info.Unvollstaendig = true;
            }
            finally { FindClose(h); }
            if (jeOrdner != null) jeOrdner(pfad, summe, groesster);
            return summe;
        }

        public class Eintrag { public string Name; public bool IstOrdner, Verknuepfung, NurCloud; public long Groesse; public DateTime Zeit; }

        /// <summary>Inhalt eines Ordners oder null, wenn er nicht vollständig lesbar ist.</summary>
        public static List<Eintrag> Eintraege(string pfad)
        {
            var l = new List<Eintrag>(); FindData d;
            IntPtr h = FindFirstFileExW(@"\\?\" + pfad.TrimEnd('\\') + @"\*", 1, out d, 0, IntPtr.Zero, 2);
            if (h == new IntPtr(-1)) return null;
            try
            {
                do
                {
                    if (d.Name == "." || d.Name == "..") continue;
                    l.Add(new Eintrag { Name = d.Name, IstOrdner = (d.Attribute & 0x10) != 0, Verknuepfung = (d.Attribute & 0x400) != 0 && (d.Reparse == 0xA0000003 || d.Reparse == 0xA000000C), NurCloud = (d.Attribute & (0x400000 | 0x1000)) != 0, Groesse = ((long)d.Hoch << 32) | d.Tief, Zeit = DateTime.FromFileTime(Math.Max(0, d.Geschrieben)) });
                } while (FindNextFileW(h, out d));
                return Marshal.GetLastWin32Error() == 18 ? l : null;
            }
            finally { FindClose(h); }
        }

        public static IEnumerable<string> Unterordner(string p)
        {
            try { return Directory.GetDirectories(p); } catch { return new string[0]; }
        }
        public static IEnumerable<string> Dateien(string p, string muster)
        {
            try { return Directory.GetFiles(p, muster); } catch { return new string[0]; }
        }
    }

    /// <summary>Zerlegt Befehlszeilen aus Registry, Diensten und Aufgaben.</summary>
    public static class Befehl
    {
        public static string ExePfad(string cmd)
        {
            if (string.IsNullOrWhiteSpace(cmd)) return null;
            string s = Environment.ExpandEnvironmentVariables(cmd.Trim());
            if (s.StartsWith(@"\??\")) s = s.Substring(4);
            if (s.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) s = Orte.W(s.Substring(12));
            string exe;
            if (s[0] == '"') { int e = s.IndexOf('"', 1); exe = e > 0 ? s.Substring(1, e - 1) : s.Substring(1); }
            else
            {
                exe = null; string erster = null;
                for (int i = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase); i >= 0; i = s.IndexOf(".exe", i + 4, StringComparison.OrdinalIgnoreCase))
                {
                    string k = s.Substring(0, i + 4); if (erster == null) erster = k;
                    if (File.Exists(k)) { exe = k; break; }
                }
                exe = exe ?? erster ?? (File.Exists(s) ? s : s.Split(' ')[0]);
            }
            exe = exe.Trim();
            try
            {
                if (exe.Length > 2 && exe[1] == ':' && exe[2] == '\\') return exe;
                if (exe.IndexOf('\\') > 0) { string r = Orte.W(exe); return File.Exists(r) ? r : null; }
                if (!Path.HasExtension(exe)) exe += ".exe";
                foreach (var d in new[] { Orte.W("System32"), Orte.Windows }.Concat((Environment.GetEnvironmentVariable("PATH") ?? "").Split(';')))
                {
                    if (d.Trim() == "") continue;
                    string v = Path.Combine(d.Trim().Trim('"'), exe);
                    if (File.Exists(v)) return v;
                }
            }
            catch (ArgumentException) { }
            return null;
        }

        /// <summary>Wahr nur, wenn das Fehlen sicher feststeht (Laufwerk da, übergeordneter Ordner lesbar).</summary>
        public static bool FehltSicher(string pfad)
        {
            if (string.IsNullOrEmpty(pfad) || File.Exists(pfad) || Directory.Exists(pfad)) return false;
            try
            {
                if (Orte.LiegtIn(pfad, Path.Combine(Orte.Programme, "WindowsApps"))) return false;
                if (!new DriveInfo(Path.GetPathRoot(pfad)).IsReady) return false;
                for (string p = Path.GetDirectoryName(pfad.TrimEnd('\\')); p != null; p = Path.GetDirectoryName(p))
                    if (Directory.Exists(p)) { Directory.GetFileSystemEntries(p); return true; }
            }
            catch { }
            return false;
        }

        /// <summary>Startet ein Windows-Werkzeug ohne Fenster und liefert Ausgabe und Rückgabewert.</summary>
        public static string Lesen(string exe, string args, CancellationToken abbruch, int maxSekunden, out int code)
        {
            var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.GetEncoding(850) };
            var sb = new StringBuilder();
            using (var p = new Process { StartInfo = psi })
            {
                DataReceivedEventHandler h = (o, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                p.OutputDataReceived += h; p.ErrorDataReceived += h;
                p.Start(); p.BeginOutputReadLine(); p.BeginErrorReadLine();
                var uhr = Stopwatch.StartNew();
                while (!p.WaitForExit(200))
                    if (abbruch.IsCancellationRequested || uhr.Elapsed.TotalSeconds > maxSekunden)
                    {
                        try { p.Kill(); } catch { }
                        abbruch.ThrowIfCancellationRequested();
                        throw new TimeoutException(L.T("Zeitüberschreitung", "Timed out").ToString());
                    }
                p.WaitForExit();
                code = p.ExitCode;
                lock (sb) return sb.ToString();
            }
        }
    }

    public static class Prozesse
    {
        [DllImport("kernel32", SetLastError = true)] static extern IntPtr OpenProcess(int a, bool i, int pid);
        [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr h, int f, StringBuilder s, ref int n);

        /// <summary>Programmpfad → belegter Arbeitsspeicher aller Prozesse dieses Programms.</summary>
        public static Dictionary<string, long> RamJePfad()
        {
            var d = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
            foreach (var p in Process.GetProcesses())
                using (p)
                {
                    try
                    {
                        IntPtr h = OpenProcess(0x1000, false, p.Id); if (h == IntPtr.Zero) continue;
                        var sb = new StringBuilder(2048); int n = sb.Capacity;
                        bool ok = QueryFullProcessImageNameW(h, 0, sb, ref n); CloseHandle(h);
                        if (!ok) continue;
                        long alt; d.TryGetValue(sb.ToString(), out alt); d[sb.ToString()] = alt + p.WorkingSet64;
                    }
                    catch { }
                }
            return d;
        }
    }

    public enum Signatur { Gueltig, Fehlt, Ungueltig, Unbekannt }

    /// <summary>Prüft digitale Signaturen (eingebettet oder über Windows-Kataloge), ohne Internetzugriff.</summary>
    public static class Signaturen
    {
        [StructLayout(LayoutKind.Sequential)] struct FileInfoW { public uint cb; public IntPtr pfad; public IntPtr h; public IntPtr guid; }
        [StructLayout(LayoutKind.Sequential)]
        struct Daten { public uint cb; public IntPtr p1, p2; public uint ui, revoke, union; public IntPtr file; public uint state; public IntPtr hState, url; public uint flags, ctx; public IntPtr settings; }
        [DllImport("wintrust")] static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid g, ref Daten d);
        [DllImport("wintrust", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool CryptCATAdminAcquireContext2(out IntPtr h, IntPtr sub, string alg, IntPtr pol, uint f);
        [DllImport("wintrust", SetLastError = true)] static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr h, IntPtr file, ref uint n, byte[] hash, uint f);
        [DllImport("wintrust", SetLastError = true)] static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr h, byte[] hash, uint n, uint f, IntPtr prev);
        [DllImport("wintrust")] static extern bool CryptCATAdminReleaseCatalogContext(IntPtr h, IntPtr c, uint f);
        [DllImport("wintrust")] static extern bool CryptCATAdminReleaseContext(IntPtr h, uint f);

        static readonly ConcurrentDictionary<string, Signatur> merker = new ConcurrentDictionary<string, Signatur>(StringComparer.OrdinalIgnoreCase);
        public static Signatur Pruefe(string pfad) { return merker.GetOrAdd(pfad, Ermittle); }

        public static string Herausgeber(string pfad)
        {
            try { return new System.Security.Cryptography.X509Certificates.X509Certificate2(System.Security.Cryptography.X509Certificates.X509Certificate.CreateFromSignedFile(pfad)).GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false); }
            catch { return "unbekannt"; }
        }

        static Signatur Ermittle(string pfad)
        {
            try
            {
                // Store-Apps sind als ganzes Paket signiert
                if (Orte.LiegtIn(pfad, Path.Combine(Orte.Programme, "WindowsApps"))) return Signatur.Gueltig;
                using (var fs = new FileStream(pfad, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    uint r = Eingebettet(pfad);
                    if (r == 0) return Signatur.Gueltig;
                    if (ImKatalog(fs, "SHA256") || ImKatalog(fs, "SHA1")) return Signatur.Gueltig;
                    return r == 0x800B0100 || r == 0x800B0003 || r == 0x800B0001 ? Signatur.Fehlt : Signatur.Ungueltig;
                }
            }
            catch { return Signatur.Unbekannt; }
        }

        static uint Eingebettet(string pfad)
        {
            var g = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            IntPtr s = Marshal.StringToHGlobalUni(pfad), f = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(FileInfoW)));
            try
            {
                var fi = new FileInfoW { pfad = s }; fi.cb = (uint)Marshal.SizeOf(fi); Marshal.StructureToPtr(fi, f, false);
                var d = new Daten { ui = 2, union = 1, file = f, flags = 0x1010 }; d.cb = (uint)Marshal.SizeOf(d);
                return WinVerifyTrust(new IntPtr(-1), ref g, ref d);
            }
            finally { Marshal.FreeHGlobal(f); Marshal.FreeHGlobal(s); }
        }

        static bool ImKatalog(FileStream fs, string alg)
        {
            IntPtr h; if (!CryptCATAdminAcquireContext2(out h, IntPtr.Zero, alg, IntPtr.Zero, 0)) return false;
            try
            {
                uint n = 64; var hash = new byte[64];
                fs.Position = 0;
                if (!CryptCATAdminCalcHashFromFileHandle2(h, fs.SafeFileHandle.DangerousGetHandle(), ref n, hash, 0)) return false;
                IntPtr c = CryptCATAdminEnumCatalogFromHash(h, hash, n, 0, IntPtr.Zero);
                if (c == IntPtr.Zero) return false;
                CryptCATAdminReleaseCatalogContext(h, c, 0); return true;
            }
            finally { CryptCATAdminReleaseContext(h, 0); }
        }
    }

    public static class Papierkorb
    {
        [StructLayout(LayoutKind.Sequential)] struct Info { public int cb; public long groesse, anzahl; }
        [DllImport("shell32", CharSet = CharSet.Unicode)] static extern int SHQueryRecycleBinW(string p, ref Info i);
        public static long Groesse(string laufwerk)
        {
            var i = new Info(); i.cb = Marshal.SizeOf(i);
            return SHQueryRecycleBinW(laufwerk, ref i) == 0 ? i.groesse : 0;
        }
    }
}
