using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Linq;
using System.Threading;
using System.Windows.Media;

namespace PCPurge
{
    public enum Risiko { Sicher, Pruefen, Verdaechtig, Info }
    public enum Kategorie { A, B, C, D, E, F }
    public enum Massnahme { Keine, Loeschen, Registry, AppEntfernen, Dienst, Autostart, Einstellung, System, DefenderPruefung }

    /// <summary>Ein einzelnes Scan-Ergebnis. Ausgeführt wird "Tun" nur über die Klasse Bereinigung.</summary>
    public class Fund : INotifyPropertyChanged
    {
        public Kategorie Kategorie { get; set; }
        public string Gruppe { get; set; }
        public string Titel { get; set; }
        public string Pfad { get; set; }
        public string Details { get; set; }
        public string Aktion { get; set; }
        public Risiko Risiko { get; set; }
        public Massnahme Art { get; set; }
        public long Groesse { get; set; }
        public long Ram { get; set; }
        /// <summary>Betroffene Dateipfade; dienen dem Schutz und verhindern doppeltes Zählen.</summary>
        public List<string> Pfade { get; set; }

        /// <summary>Der Handgriff für die Bereinigung. Ohne ihn ist der Fund nicht auswählbar.</summary>
        public Action<Lauf> Tun { get; set; }
        public DateTime? AelterAls { get; set; }
        public bool NurInhalt { get; set; }
        public bool VorherSichern { get; set; }
        /// <summary>Muster von Programmen, die geschlossen sein müssen.</summary>
        public string[] Prozesse { get; set; }

        bool waehlbar = true, gewaehlt;
        public bool Waehlbar { get { return waehlbar && Risiko != Risiko.Info && Tun != null; } set { waehlbar = value; } }
        public bool Gewaehlt
        {
            get { return gewaehlt; }
            set { if (value && !Waehlbar) return; if (gewaehlt == value) return; gewaehlt = value; Melde("Gewaehlt"); }
        }

        public Fund() { Pfade = new List<string>(); Prozesse = new string[0]; Pfad = ""; Details = ""; Aktion = ""; }

        public event PropertyChangedEventHandler PropertyChanged;
        void Melde(string n) { var h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs(n)); }

        // Anzeige
        public string RisikoText { get { return Risiko == Risiko.Sicher ? "Sicher" : Risiko == Risiko.Pruefen ? "Prüfen" : Risiko == Risiko.Verdaechtig ? "Verdächtig" : "Info"; } }
        public Brush Farbe { get { return Farben.Fuer(Risiko); } }
        public Brush FarbeHell { get { return Farben.HellFuer(Risiko); } }
        public string GroesseText { get { return Groesse > 0 ? Format.Bytes(Groesse) : Ram > 0 ? Format.Bytes(Ram) + " RAM" : ""; } }
        public string GruppeAnzeige { get { return Kategorie + "  ·  " + Gruppe; } }
        public string DetailsAnzeige { get { return string.IsNullOrEmpty(Aktion) || !Waehlbar ? Details : (Details + "  →  " + Aktion).Trim(); } }
    }

    public static class Farben
    {
        static readonly Brush[] voll = { B("#34D399"), B("#FBBF24"), B("#F87171"), B("#94A3B8") };
        static readonly Brush[] hell = { B("#1F34D399"), B("#1FFBBF24"), B("#24F87171"), B("#1F94A3B8") };
        static Brush B(string s) { var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(s)); b.Freeze(); return b; }
        public static Brush Fuer(Risiko r) { return voll[(int)r]; }
        public static Brush HellFuer(Risiko r) { return hell[(int)r]; }
    }

    public static class Format
    {
        public static string Bytes(long b)
        {
            if (b >= 1L << 30) return (b / (double)(1L << 30)).ToString("N1") + " GB";
            if (b >= 1L << 20) return (b / (double)(1L << 20)).ToString("N0") + " MB";
            if (b >= 1024) return (b / 1024.0).ToString("N0") + " KB";
            return b + " B";
        }
        public static string KategorieName(Kategorie k)
        {
            switch (k)
            {
                case Kategorie.A: return "Datenmüll & Speicherfresser";
                case Kategorie.B: return "Programmreste & Registry";
                case Kategorie.C: return "Sicherheit";
                case Kategorie.D: return "Bloatware & Dienste";
                case Kategorie.E: return "Autostart";
                default: return "Windows-Optimierung";
            }
        }
    }

    public class Abgebrochen : OperationCanceledException { }

    /// <summary>Gemeinsamer Zustand eines Scan-Laufs.</summary>
    public class ScanKontext
    {
        public readonly HashSet<string> Laufwerke;
        public readonly CancellationToken Abbruch;
        public readonly bool IstAdmin = Rechte.IstAdmin;
        readonly Action<string> fortschritt;
        readonly List<Fund> funde = new List<Fund>();
        readonly Lazy<Inventar> inventar;

        public ScanKontext(IEnumerable<string> laufwerke, CancellationToken abbruch, Action<string> fortschritt)
        {
            Laufwerke = new HashSet<string>(laufwerke, StringComparer.OrdinalIgnoreCase);
            Abbruch = abbruch; this.fortschritt = fortschritt;
            inventar = new Lazy<Inventar>(() => new Inventar());
        }

        public Inventar Inventar { get { return inventar.Value; } }
        public bool SystemlaufwerkGewaehlt { get { return Laufwerke.Contains(Orte.SystemLaufwerk); } }
        public void Status(string s) { Abbruch.ThrowIfCancellationRequested(); if (fortschritt != null) fortschritt(s); }

        public bool LaufwerkGewaehlt(string pfad)
        {
            try { return Laufwerke.Contains(Path.GetPathRoot(pfad)); } catch { return false; }
        }

        /// <summary>Nimmt einen Fund auf. Löschziele im Schutzbereich werden gesperrt.</summary>
        public void Add(Fund f)
        {
            if (f.Art == Massnahme.Loeschen)
            {
                f.Tun = l => l.Loeschen(f);
                string grund = f.Pfade.Count == 0 ? "kein Ziel angegeben" : f.Pfade.Select(Schutz.SperrGrund).FirstOrDefault(g => g != null);
                if (grund != null) { f.Waehlbar = false; f.Details = "Geschützt: " + grund + ". " + f.Details; }
            }
            if (f.Pfad == "" && f.Pfade.Count > 0) f.Pfad = f.Pfade[0];
            lock (funde) funde.Add(f);
        }

        public void Hinweis(Kategorie k, string gruppe, string titel, string text)
        {
            Add(new Fund { Kategorie = k, Gruppe = gruppe, Titel = titel, Details = text, Risiko = Risiko.Info });
        }

        /// <summary>Führt einen Teilbereich aus; ein Fehler dort stoppt nicht den ganzen Scan.</summary>
        public void Bereich(Kategorie k, string name, Action aktion)
        {
            Status(name);
            try { aktion(); }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex) { Hinweis(k, "Nicht geprüft", name, "Dieser Bereich konnte nicht gelesen werden: " + ex.Message); }
        }

        public List<Fund> Ergebnis()
        {
            lock (funde) return funde.OrderBy(f => f.Kategorie).ThenBy(f => f.Gruppe, StringComparer.CurrentCulture)
                .ThenBy(f => f.Risiko == Risiko.Verdaechtig ? -1 : (int)f.Risiko).ThenByDescending(f => Math.Max(f.Groesse, f.Ram)).ToList();
        }
    }

    public static class Auswahl
    {
        /// <summary>Summe der Größen, ohne verschachtelte Pfade doppelt zu zählen.</summary>
        public static long Summe(IEnumerable<Fund> auswahl)
        {
            var liste = auswahl.Where(f => f.Groesse > 0).ToList();
            long summe = 0;
            for (int i = 0; i < liste.Count; i++)
            {
                var f = liste[i]; bool doppelt = false;
                for (int j = 0; j < liste.Count && !doppelt; j++)
                {
                    if (i == j || f.Pfade.Count == 0) continue;
                    var g = liste[j];
                    doppelt = f.Pfade.All(p => g.Pfade.Any(q => Orte.LiegtIn(p, q) && (!Orte.Gleich(p, q) || j < i)));
                }
                if (!doppelt) summe += f.Groesse;
            }
            return summe;
        }
    }
}
