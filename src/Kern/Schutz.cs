using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace PCPurge
{
    public static class Orte
    {
        static string F(Environment.SpecialFolder f) { return Environment.GetFolderPath(f); }
        public static readonly string Windows = F(Environment.SpecialFolder.Windows);
        public static readonly string SystemLaufwerk = Path.GetPathRoot(Windows);
        public static readonly string Profil = F(Environment.SpecialFolder.UserProfile);
        public static readonly string Local = F(Environment.SpecialFolder.LocalApplicationData);
        public static readonly string Roaming = F(Environment.SpecialFolder.ApplicationData);
        public static readonly string LocalLow = Path.Combine(Profil, @"AppData\LocalLow");
        public static readonly string ProgramData = F(Environment.SpecialFolder.CommonApplicationData);
        public static readonly string Programme = F(Environment.SpecialFolder.ProgramFiles);
        public static readonly string Programme86 = F(Environment.SpecialFolder.ProgramFilesX86);
        public static readonly string Temp = Path.Combine(Local, "Temp");
        public static string W(string rel) { return Path.Combine(Windows, rel); }
        public static string L(string rel) { return Path.Combine(Local, rel); }

        static string Ohne(string p) { return p.TrimEnd('\\'); }
        public static bool Gleich(string a, string b) { return string.Equals(Ohne(a), Ohne(b), StringComparison.OrdinalIgnoreCase); }
        /// <summary>Wahr, wenn p gleich "ordner" ist oder darunter liegt.</summary>
        public static bool LiegtIn(string p, string ordner)
        {
            return Gleich(p, ordner) || p.StartsWith(Ohne(ordner) + "\\", StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>Ordner mit eigenen Programmen: fehlende Signaturen sind dort normal.</summary>
    public static class Vertrauen
    {
        public static readonly string[] Ordner = { @"D:\Projekte" };
        public static bool Gilt(string pfad) { return pfad.IndexOf(@"\..") < 0 && Ordner.Any(o => Orte.LiegtIn(pfad, o)); }
    }

    /// <summary>Sperrliste: Was hier hängen bleibt, darf niemals zum Löschen angeboten werden.</summary>
    public static class Schutz
    {
        // Ausnahmen innerhalb von C:\Windows und ProgramData\Microsoft: reine Zwischenspeicher
        static readonly string[] erlaubtTief =
        {
            Orte.W("Temp"), Orte.W(@"SoftwareDistribution\Download"), Orte.W("Minidump"), Orte.W("LiveKernelReports"), Orte.W("MEMORY.DMP"),
            Orte.W(@"ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"),
            Path.Combine(Orte.ProgramData, @"Microsoft\Windows\WER\ReportArchive"), Path.Combine(Orte.ProgramData, @"Microsoft\Windows\WER\ReportQueue"),
        };
        // Alles darin ist tabu
        static readonly string[] tabu =
        {
            Orte.Windows, Path.Combine(Orte.ProgramData, "Microsoft"), Path.Combine(Orte.Programme, "WindowsApps"),
            Path.Combine(Orte.Programme, "Common Files"), Path.Combine(Orte.Programme86, "Common Files"),
            Path.Combine(Orte.Programme, "Windows Defender"), Path.Combine(Orte.ProgramData, "Package Cache"),
            Path.Combine(Orte.Profil, ".ssh"), Path.Combine(Orte.Profil, ".gnupg"), Path.Combine(Orte.Profil, "OneDrive"), Path.Combine(Orte.Profil, "Downloads"),
            Path.Combine(Orte.Roaming, @"Microsoft\Credentials"), Path.Combine(Orte.Roaming, @"Microsoft\Protect"), Path.Combine(Orte.Roaming, @"Microsoft\Crypto"),
            Path.Combine(Orte.Local, @"Microsoft\Credentials"),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), Environment.GetFolderPath(Environment.SpecialFolder.MyPictures),
            Environment.GetFolderPath(Environment.SpecialFolder.MyVideos), Environment.GetFolderPath(Environment.SpecialFolder.MyMusic),
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments),
        };
        // Der Ordner selbst ist tabu, einzelne Unterordner dürfen angeboten werden
        static readonly string[] wurzeln =
        {
            Orte.Profil, Orte.Local, Orte.Roaming, Orte.LocalLow, Orte.ProgramData, Orte.Programme, Orte.Programme86,
            Path.Combine(Orte.Profil, "AppData"), Path.Combine(Orte.Local, "Packages"), Path.Combine(Orte.Local, "Programs"), Path.Combine(Orte.Local, "Microsoft"), Path.Combine(Orte.Roaming, "Microsoft"),
        };
        static readonly string[] tabuNamen = { "PC-Purge_Backup", "System Volume Information", "Boot", "EFI", "Recovery", "bootmgr", "BOOTNXT", "pagefile.sys", "swapfile.sys", "hiberfil.sys" };
        static readonly string[] browserCache = { "Cache", "Code Cache", "GPUCache", "cache2" };

        /// <summary>Liefert den Sperrgrund oder null, wenn der Pfad angeboten werden darf.</summary>
        public static Txt SperrGrund(string roh)
        {
            if (string.IsNullOrWhiteSpace(roh)) return L.T("leerer Pfad", "empty path");
            if (roh.IndexOfAny(new[] { '*', '?', '/', '%', '"', '<', '>', '|' }) >= 0 || !Regex.IsMatch(roh, @"^[A-Za-z]:\\")) return L.T("kein eindeutiger Pfad", "ambiguous path");
            if (roh.IndexOf(':', 2) >= 0 || Regex.IsMatch(roh, @"~\d") || roh.Split('\\').Any(t => t == ".." || t == "." || (t.Length > 0 && (t.EndsWith(".") || t.EndsWith(" "))))) return L.T("kein eindeutiger Pfad", "ambiguous path");
            string p;
            try { p = Path.GetFullPath(roh).TrimEnd('\\'); } catch { return L.T("ungültiger Pfad", "invalid path"); }
            if (p.Length <= 3) return L.T("ganzes Laufwerk", "entire drive");
            foreach (var v in Vertrauen.Ordner) if (Orte.LiegtIn(p, v) || Orte.LiegtIn(v, p)) return L.T("eigener Projektordner", "your project folder");
            string ersterTeil = p.Substring(3).Split('\\')[0];
            if (tabuNamen.Any(n => n.Equals(ersterTeil, StringComparison.OrdinalIgnoreCase))) return L.T("Systemdatei", "system file");
            if (erlaubtTief.Any(e => Orte.LiegtIn(p, e))) return Umleitung(p);
            foreach (var t in tabu) if (!string.IsNullOrEmpty(t) && (Orte.LiegtIn(p, t) || Orte.LiegtIn(t, p))) return L.T("Windows- oder persönlicher Ordner", "Windows or personal folder");
            foreach (var w in wurzeln) if (Orte.LiegtIn(w, p)) return L.T("Sammelordner mit vielen Programmen", "shared folder of many programs");
            // Browser-Profile: nur reine Zwischenspeicher
            if ((Regex.IsMatch(p, @"\\User Data(\\|$)", RegexOptions.IgnoreCase) || Regex.IsMatch(p, @"\\(Firefox|Thunderbird)\\Profiles(\\|$)", RegexOptions.IgnoreCase))
                && !browserCache.Any(c => p.EndsWith("\\" + c, StringComparison.OrdinalIgnoreCase))) return L.T("Browser- oder Mail-Profil", "browser or mail profile");
            try
            {
                if (Directory.Exists(Path.Combine(p, ".git"))) return L.T("Projektordner", "project folder");
                for (var d = Directory.GetParent(p); d != null; d = d.Parent) if (Directory.Exists(Path.Combine(d.FullName, ".git"))) return L.T("Projektordner", "project folder");
            }
            catch { return L.T("nicht prüfbar", "cannot be checked"); }
            return Umleitung(p);
        }

        // Verknüpfte Ordner (Junctions) könnten woanders hin zeigen
        static Txt Umleitung(string p)
        {
            try
            {
                for (string t = p; t != null && t.Length > 3; t = Path.GetDirectoryName(t))
                    if (Directory.Exists(t) && (new DirectoryInfo(t).Attributes & FileAttributes.ReparsePoint) != 0) return L.T("verknüpfter Ordner", "linked folder");
            }
            catch { return L.T("nicht prüfbar", "cannot be checked"); }
            return null;
        }

        // Dienste, die nie zum Abschalten angeboten werden (Teil des Namens)
        static readonly string[] dienste = { "WinDefend", "wuauserv", "UsoSvc", "BITS", "Audio", "RtkAudio", "RtkBt", "NVDisplay", "nvcontainer", "Intel", "igfx", "cplspcon", "jhi_service", "WMIRegistration", "AMD External", "Dhcp", "Dnscache", "Tailscale", "WireGuard", "OpenVPN", "vpn", "hme", "Nord", "Mullvad", "Bluetooth", "bth", "wlan", "wscsvc", "mpssvc", "EventLog", "StorSvc", "sppsvc", "CoworkVM", "GameInput", "XboxService", "Proton" };
        public static bool DienstGeschuetzt(string name)
        {
            return dienste.Any(d => name.IndexOf(d, StringComparison.OrdinalIgnoreCase) >= 0);
        }
    }
}
