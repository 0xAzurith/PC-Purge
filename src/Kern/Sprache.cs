using System;
using System.Globalization;
using System.IO;
using System.Threading;

namespace PCPurge
{
    /// <summary>Ein Text in beiden Sprachen. Welche gilt, entscheidet sich erst beim Anzeigen; so wirkt die Umschaltung sofort.</summary>
    public sealed class Txt
    {
        public readonly string De, En;
        public Txt(string de, string en) { De = de; En = en; }
        public bool Leer { get { return De == ""; } }
        public Txt Trim() { return new Txt(De.Trim(), En.Trim()); }
        public Txt ErsteZeile() { return new Txt(De.Split('\n')[0].Trim(), En.Split('\n')[0].Trim()); }
        public override string ToString() { return Sprache.En ? En : De; }

        // Bewusst nur in diese Richtung: So meldet der Compiler jede Stelle, an der eine Übersetzung verloren ginge.
        public static implicit operator Txt(string s) { return s == null ? null : new Txt(s, s); }
        static Txt Von(object o) { return o as Txt ?? new Txt(Convert.ToString(o), Convert.ToString(o)); }
        static Txt Plus(object a, object b) { Txt x = Von(a), y = Von(b); return new Txt(x.De + y.De, x.En + y.En); }
        public static Txt operator +(Txt a, Txt b) { return Plus(a, b); }
        public static Txt operator +(Txt a, object b) { return Plus(a, b); }
        public static Txt operator +(object a, Txt b) { return Plus(a, b); }
    }

    public static class L
    {
        static readonly CultureInfo de = CultureInfo.GetCultureInfo("de-DE"), en = CultureInfo.GetCultureInfo("en-US");
        public static Txt T(string deutsch, string englisch) { return new Txt(deutsch, englisch); }
        /// <summary>"Deutsch#English" aus einer Liste; ohne # gilt der Text für beide Sprachen.</summary>
        public static Txt Paar(string s) { int i = s.IndexOf('#'); return i < 0 ? new Txt(s, s) : new Txt(s.Substring(0, i), s.Substring(i + 1)); }
        public static Txt Zahl(double d, string format) { return new Txt(d.ToString(format, de), d.ToString(format, en)); }
        public static Txt Datum(DateTime d) { return new Txt(d.ToString("dd.MM.yyyy", de), d.ToString("MMM d, yyyy", en)); }
    }

    public static class Sprache
    {
        public static string Datei = Path.Combine(Orte.Local, @"PC-Purge\language.txt");
        static readonly string windows = CultureInfo.CurrentUICulture.Name;
        public static bool En { get; private set; }

        public static bool IstDeutsch(string kultur) { return kultur == "de" || kultur.StartsWith("de-", StringComparison.OrdinalIgnoreCase); }

        /// <summary>Die gemerkte Wahl, sonst die Sprache von Windows.</summary>
        public static void Laden(string kultur = null)
        {
            string s = ""; try { s = File.ReadAllText(Datei).Trim(); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            Setze(s == "en" || (s != "de" && !IstDeutsch(kultur ?? windows)));
        }

        public static void Setze(bool englisch, bool merken = false)
        {
            En = englisch;
            var k = CultureInfo.GetCultureInfo(englisch ? "en-US" : "de-DE");
            Thread.CurrentThread.CurrentUICulture = k; CultureInfo.DefaultThreadCurrentUICulture = k;
            if (merken) try { Directory.CreateDirectory(Path.GetDirectoryName(Datei)); File.WriteAllText(Datei, englisch ? "en" : "de"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
