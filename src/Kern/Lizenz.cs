using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace PCPurge
{
    /// <summary>30 Tage Testzeitraum, danach Vollversion mit signiertem Lizenzschlüssel. Alles lokal, ohne Internet und ohne persönliche Daten.</summary>
    public static class Lizenz
    {
        public const int Testtage = 30;
        /// <summary>Adresse zum Kauf einer Lizenz. Solange sie leer ist, zeigt das Lizenzfenster keinen Kauf-Knopf.</summary>
        public static readonly string KaufLink = "";
        const string oeffentlich = "RUNTMSAAAACFDztl/42bliB9dfzuuOM3qNv8KMtaHuBYHrJlSFBD3/tWSmmjeLMJ7OUCXJOk3960UrWlWFyrdQvwCWTV2EUp";

        // Für Tests austauschbar
        public static string OrdnerLokal = Path.Combine(Orte.Local, "PC-Purge"), OrdnerRoaming = Path.Combine(Orte.Roaming, "PC-Purge");
        public static Func<DateTime> Jetzt = () => DateTime.UtcNow;
        public static string OeffentlicherSchluessel = oeffentlich;

        public static bool Vollversion { get; private set; }
        public static int Resttage { get; private set; }
        public static bool Aktiv { get { return Vollversion || Resttage > 0; } }

        /// <summary>Scannen, die Defender-Prüfung und das Löschen einfachen Datenmülls bleiben immer frei.</summary>
        public static bool Frei(Fund f) { return Aktiv || f.Art == Massnahme.DefenderPruefung || (f.Kategorie == Kategorie.A && f.Risiko == Risiko.Sicher && f.Art == Massnahme.Loeschen); }

        static string LizenzDatei { get { return Path.Combine(OrdnerLokal, "license.txt"); } }
        static string[] TestDateien { get { return new[] { Path.Combine(OrdnerLokal, "trial.txt"), Path.Combine(OrdnerRoaming, "trial.txt") }; } }

        public static void Laden()
        {
            string s = Lies(LizenzDatei);
            Vollversion = s != null && Gueltig(s);

            DateTime jetzt = Jetzt(), start = jetzt, zuletzt = jetzt;
            var staende = TestDateien.Select(Lies).Select(Entschluesseln).Where(t => t != null).ToList();
            if (staende.Count > 0)
            {
                start = new[] { staende.Min(t => t.Item1), jetzt }.Min();
                // Eine zurückgestellte Uhr verlängert nichts
                zuletzt = new[] { staende.Max(t => t.Item2), jetzt }.Max();
            }
            // Vorhanden, aber verändert: abgelaufen. Ein mitgewanderter Roaming-Stand eines anderen PCs zählt nicht.
            else if (Lies(TestDateien[0]) != null) start = jetzt.AddDays(-Testtage);
            Resttage = Math.Max(0, Testtage - (int)Math.Floor((zuletzt - start).TotalDays));
            string inhalt = Stand(start, zuletzt);
            foreach (var d in TestDateien) Schreib(d, inhalt);
        }

        /// <summary>Prüft einen eingegebenen Schlüssel und merkt ihn sich, wenn er echt ist.</summary>
        public static bool Aktiviere(string schluessel)
        {
            string s = new string((schluessel ?? "").Where(c => !char.IsWhiteSpace(c)).ToArray());
            if (!Gueltig(s)) return false;
            Schreib(LizenzDatei, s); Vollversion = true;
            return true;
        }

        public static bool Gueltig(string schluessel)
        {
            try
            {
                string s = schluessel.Trim(); if (!s.StartsWith("PCP-", StringComparison.Ordinal)) return false;
                s = s.Substring(4).Replace('-', '+').Replace('_', '/');
                byte[] b = Convert.FromBase64String(s + new string('=', (4 - s.Length % 4) % 4));
                if (b.Length != 73 || b[0] != 1) return false;
                using (var k = CngKey.Import(Convert.FromBase64String(OeffentlicherSchluessel), CngKeyBlobFormat.EccPublicBlob))
                using (var e = new ECDsaCng(k) { HashAlgorithm = CngAlgorithm.Sha256 }) return e.VerifyData(b, 0, 9, b.Skip(9).ToArray());
            }
            catch (FormatException) { return false; }
            catch (CryptographicException) { return false; }
        }

        // ---- Testzeitraum ----
        static string Stand(DateTime start, DateTime zuletzt) { string s = start.Ticks + "|" + zuletzt.Ticks; return s + "|" + Pruefsumme(s); }
        static Tuple<DateTime, DateTime> Entschluesseln(string s)
        {
            var t = (s ?? "").Split('|'); long a, b;
            if (t.Length != 3 || t[2] != Pruefsumme(t[0] + "|" + t[1]) || !long.TryParse(t[0], out a) || !long.TryParse(t[1], out b)) return null;
            return Tuple.Create(new DateTime(a, DateTimeKind.Utc), new DateTime(b, DateTimeKind.Utc));
        }
        static string Pruefsumme(string s)
        {
            string pc = ""; using (var k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(@"SOFTWARE\Microsoft\Cryptography")) if (k != null) pc = Convert.ToString(k.GetValue("MachineGuid"));
            using (var h = SHA256.Create()) return Convert.ToBase64String(h.ComputeHash(Encoding.UTF8.GetBytes("PC-Purge|" + pc + "|" + s)));
        }

        static string Lies(string d) { try { return File.Exists(d) ? File.ReadAllText(d).Trim() : null; } catch (IOException) { return null; } catch (UnauthorizedAccessException) { return null; } }
        static void Schreib(string d, string s) { try { Directory.CreateDirectory(Path.GetDirectoryName(d)); File.WriteAllText(d, s); } catch (IOException) { } catch (UnauthorizedAccessException) { } }
    }
}
