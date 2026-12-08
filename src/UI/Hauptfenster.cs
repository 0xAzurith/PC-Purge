using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace PCPurge
{
    public class LaufwerkAnzeige
    {
        public string Wurzel { get; set; }
        public string Titel { get; set; }
        public string Text { get; set; }
        public double Balken { get; set; }
        public Brush Farbe { get; set; }
        public bool Gewaehlt { get; set; }

        public static List<LaufwerkAnzeige> Alle()
        {
            var l = new List<LaufwerkAnzeige>();
            foreach (var d in DriveInfo.GetDrives())
                try
                {
                    if (!d.IsReady || (d.DriveType != DriveType.Fixed && d.DriveType != DriveType.Removable)) continue;
                    double belegt = 1 - d.TotalFreeSpace / (double)d.TotalSize;
                    l.Add(new LaufwerkAnzeige
                    {
                        Wurzel = d.Name, Titel = d.Name.TrimEnd('\\') + "  " + (d.VolumeLabel == "" ? "Lokaler Datenträger" : d.VolumeLabel),
                        Text = Format.Bytes(d.TotalFreeSpace) + " frei von " + Format.Bytes(d.TotalSize), Balken = Math.Max(4, 232 * belegt),
                        Farbe = Farben.Fuer(belegt > 0.9 ? Risiko.Verdaechtig : belegt > 0.75 ? Risiko.Pruefen : Risiko.Sicher),
                        Gewaehlt = d.Name.Equals(Orte.SystemLaufwerk, StringComparison.OrdinalIgnoreCase)
                    });
                }
                catch (IOException) { }
            return l;
        }
    }

    public class Hauptfenster
    {
        public readonly Window Fenster;
        List<LaufwerkAnzeige> laufwerke;
        List<Fund> funde = new List<Fund>();
        ListCollectionView sicht;
        CancellationTokenSource abbruch; bool bereinigt;
        int seite; Risiko? filter; bool gescannt;

        static readonly string[] titel = { "", "Speicher & Reste", "Bloatware & Autostart", "Sicherheit & Optimierung" };
        static readonly string[] texte = { "", "Datenmüll, große Speicherfresser und Überbleibsel gelöschter Programme.", "Vorinstallierte Apps, Hintergrunddienste und alles, was mit Windows startet.", "Auffällige Programme, Virenschutz und Schalter für Privatsphäre und Leistung." };
        static readonly Kategorie[][] kategorien = { new Kategorie[0], new[] { Kategorie.A, Kategorie.B }, new[] { Kategorie.D, Kategorie.E }, new[] { Kategorie.C, Kategorie.F } };

        T E<T>(string n) where T : class { return (T)Fenster.FindName(n); }
        public static Stream Ressource(string n) { return Assembly.GetExecutingAssembly().GetManifestResourceStream(n); }
        public static string Version { get { return Assembly.GetExecutingAssembly().GetName().Version.ToString(3); } }

        [DllImport("dwmapi")] static extern int DwmSetWindowAttribute(IntPtr h, int a, ref int v, int n);
        public static void DunklerTitel(Window w)
        {
            w.SourceInitialized += (s, e) => { int an = 1; try { DwmSetWindowAttribute(new WindowInteropHelper(w).Handle, 20, ref an, 4); } catch { } };
        }

        public Hauptfenster()
        {
            using (var s = Ressource("Hauptfenster.xaml")) Fenster = (Window)XamlReader.Load(s);
            DunklerTitel(Fenster);
            Fenster.Icon = BitmapFrame.Create(Ressource("PC-Purge.ico"), BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
            E<Image>("Logo").Source = BitmapFrame.Create(Ressource("PC-Purge.png"), BitmapCreateOptions.None, BitmapCacheOption.OnLoad);
            E<TextBlock>("VersionText").Text = "Version " + Version;
            E<TextBlock>("AdminText").Text = Rechte.IstAdmin ? "Läuft mit Administratorrechten. Alle Prüfungen sind möglich." : "Ohne Administratorrechte. Einige Prüfungen (WinSxS, Defender-Ausnahmen) entfallen.";
            E<Button>("AdminKnopf").Visibility = Rechte.IstAdmin ? Visibility.Collapsed : Visibility.Visible;
            E<Button>("AdminKnopf").Click += (s, e) => AlsAdmin();

            laufwerke = LaufwerkAnzeige.Alle();
            E<ItemsControl>("Laufwerke").ItemsSource = laufwerke;
            for (int i = 0; i < 4; i++)
            {
                int n = i;
                E<RadioButton>("Nav" + i).Checked += (s, e) => ZeigeSeite(n);
                E<RadioButton>("F" + i).Checked += (s, e) => { filter = n == 0 ? (Risiko?)null : (Risiko)(n - 1); Filtere(); };
            }
            E<Button>("ScanKnopf").Click += (s, e) => { if (abbruch != null) abbruch.Cancel(); else Scannen(); };
            E<Button>("PurgeKnopf").Click += (s, e) => Bereinigen();
            E<Button>("DefenderKnopf").Click += (s, e) => DefenderPruefen();
            E<Button>("AlleSicheren").Click += (s, e) => { if (sicht != null) foreach (var f in sicht.Cast<Fund>().Where(f => f.Risiko == Risiko.Sicher).ToList()) f.Gewaehlt = true; };
            E<Button>("KeineWahl").Click += (s, e) => { if (sicht != null) foreach (var f in sicht.Cast<Fund>().ToList()) f.Gewaehlt = false; };
            Fenster.Closing += (s, e) =>
            {
                if (abbruch != null) abbruch.Cancel();
                if (bereinigt) { e.Cancel = true; Status("Der laufende Punkt wird noch sauber beendet. Danach kannst du das Fenster schließen."); }
            };
            ZeigeSeite(0);
        }

        public void ZeigeSeite(int n)
        {
            seite = n;
            E<ScrollViewer>("SeiteUebersicht").Visibility = n == 0 ? Visibility.Visible : Visibility.Collapsed;
            E<DockPanel>("SeiteFunde").Visibility = n == 0 ? Visibility.Collapsed : Visibility.Visible;
            E<Button>("DefenderKnopf").Visibility = n == 3 ? Visibility.Visible : Visibility.Collapsed;
            E<TextBlock>("SeitenTitel").Text = titel[n]; E<TextBlock>("SeitenText").Text = texte[n];
            Filtere();
        }

        void Filtere()
        {
            if (sicht != null)
            {
                sicht.Filter = o => { var f = (Fund)o; return kategorien[seite].Contains(f.Kategorie) && (filter == null || f.Risiko == filter); };
                var liste = E<ListBox>("Liste"); if (!sicht.IsEmpty) liste.ScrollIntoView(sicht.Cast<object>().First());
            }
            bool leer = sicht == null || sicht.IsEmpty;
            E<TextBlock>("Leer").Text = !leer ? "" : gescannt ? "Hier wurde nichts gefunden." : "Noch kein Scan durchgeführt.\nKlicke unten auf „System scannen“.";
        }

        public async void Scannen()
        {
            var wahl = laufwerke.Where(l => l.Gewaehlt).Select(l => l.Wurzel).ToList();
            if (wahl.Count == 0) { Status("Bitte zuerst mindestens ein Laufwerk auswählen."); E<RadioButton>("Nav0").IsChecked = true; return; }
            abbruch = new CancellationTokenSource(); Arbeitet(true);
            var melder = new Progress<string>(t => { if (abbruch != null) Status("Scan läuft: " + t + " …"); });
            var uhr = Stopwatch.StartNew();
            try
            {
                var token = abbruch.Token;
                var x = new ScanKontext(wahl, token, t => ((IProgress<string>)melder).Report(t));
                var neu = await Task.Run(() => Scanlauf.Alles(x));
                ZeigeFunde(neu);
                abbruch = null;
                Status(neu.Count(f => f.Waehlbar) + " Funde in " + (uhr.Elapsed.TotalSeconds < 60 ? (int)uhr.Elapsed.TotalSeconds + " Sekunden" : uhr.Elapsed.ToString(@"m\:ss") + " Minuten") + ". Es wurde nichts verändert.");
            }
            catch (OperationCanceledException) { abbruch = null; Status(gescannt ? "Scan abgebrochen. Die vorherigen Ergebnisse bleiben sichtbar." : "Scan abgebrochen."); }
            catch (Exception ex) { abbruch = null; Status("Scan fehlgeschlagen: " + ex.Message); }
            finally { Arbeitet(false); }
        }

        public void ZeigeFunde(List<Fund> neu)
        {
            funde = neu; gescannt = true;
            foreach (var f in funde) f.PropertyChanged += (s, e) => Summe();
            sicht = new ListCollectionView(funde);
            sicht.GroupDescriptions.Add(new PropertyGroupDescription("GruppeAnzeige"));
            E<ListBox>("Liste").ItemsSource = sicht;
            E<ItemsControl>("Ergebnis").ItemsSource = Enum.GetValues(typeof(Kategorie)).Cast<Kategorie>().Select(k =>
            {
                var q = funde.Where(f => f.Kategorie == k).ToList(); long g = Auswahl.Summe(q.Where(f => f.Waehlbar));
                return new { Buchstabe = k.ToString(), Name = Format.KategorieName(k), Sicher = Zahl(q, Risiko.Sicher, "sicher"), Pruefen = Zahl(q, Risiko.Pruefen, "prüfen"), Verdaechtig = Zahl(q, Risiko.Verdaechtig, "verdächtig"), Speicher = g > 0 ? Format.Bytes(g) : "" };
            }).ToList();
            E<TextBlock>("ErgebnisTitel").Visibility = Visibility.Visible;
            E<TextBlock>("ErgebnisHinweis").Text = "Rechts steht, wie viel höchstens frei würde. Details findest du links in den Bereichen. Es ist nichts vorausgewählt.";
            Filtere(); Summe();
        }
        static string Zahl(List<Fund> q, Risiko r, string wort) { int n = q.Count(f => f.Risiko == r); return n == 0 ? "" : n + " " + wort; }

        void Summe()
        {
            var w = funde.Where(f => f.Gewaehlt).ToList();
            E<TextBlock>("SummeText").Text = Format.Bytes(Auswahl.Summe(w)) + " freizugeben" + (w.Count > 0 ? "  ·  " + w.Count + " ausgewählt" : "");
            E<Button>("PurgeKnopf").IsEnabled = w.Count > 0 && abbruch == null;
        }

        void Status(string t) { E<TextBlock>("StatusText").Text = t; }
        void Arbeitet(bool ja)
        {
            E<ProgressBar>("Balken").Visibility = ja ? Visibility.Visible : Visibility.Hidden;
            E<Button>("ScanKnopf").Content = ja ? (bereinigt ? "Anhalten" : "Abbrechen") : "System scannen";
            E<DockPanel>("SeiteFunde").IsEnabled = !ja || !bereinigt;
            E<Button>("DefenderKnopf").IsEnabled = !ja; E<Button>("AdminKnopf").IsEnabled = !ja; E<ItemsControl>("Laufwerke").IsEnabled = !ja;
            Summe();
        }

        void AlsAdmin()
        {
            try { Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location) { UseShellExecute = true, Verb = "runas" }); Fenster.Close(); }
            catch (Win32Exception) { Status("Ohne Administratorrechte fortgesetzt."); }
        }

        async void DefenderPruefen()
        {
            string pfad;
            using (var d = new System.Windows.Forms.FolderBrowserDialog { Description = "Welcher Ordner soll mit Windows Defender geprüft werden?", ShowNewFolderButton = false })
            {
                if (d.ShowDialog() != System.Windows.Forms.DialogResult.OK) return;
                pfad = d.SelectedPath;
            }
            abbruch = new CancellationTokenSource(); Arbeitet(true); Status("Defender prüft " + pfad + " …");
            try { var t = abbruch.Token; string r = await Task.Run(() => SicherheitScanner.DefenderOrdner(pfad, t)); Status("Defender-Prüfung beendet: " + r.Split('\n')[0]); ZeigeText("Defender-Prüfung", pfad + "\n\n" + r, "Defender-Pruefung.txt"); }
            catch (OperationCanceledException) { Status("Defender-Prüfung abgebrochen."); }
            catch (Exception ex) { Status("Defender-Prüfung fehlgeschlagen: " + ex.Message); }
            finally { abbruch = null; Arbeitet(false); }
        }

        async void Bereinigen()
        {
            var wahl = funde.Where(f => f.Gewaehlt).ToList(); if (wahl.Count == 0 || abbruch != null) return;
            int heikel = wahl.Count(f => f.Risiko != Risiko.Sicher);
            string warnung = heikel == 0 ? null : heikel == 1 ? "Ich habe den mit „Prüfen“ oder „Verdächtig“ markierten Punkt geprüft." : "Ich habe die " + heikel + " mit „Prüfen“ oder „Verdächtig“ markierten Punkte geprüft.";
            if (!ZeigeText("Bereinigung bestätigen", Vorschau.Text(wahl), "PC-Purge-Aktionsplan.txt", "Jetzt bereinigen", warnung)) return;
            if (!Rechte.IstAdmin)
            {
                var a = MessageBox.Show(Fenster, "PC-Purge läuft ohne Administratorrechte. Deshalb ist kein Wiederherstellungspunkt möglich, und einige Punkte werden übersprungen.\n\nJetzt als Administrator neu starten? (empfohlen)\n\nJa = neu starten und danach noch einmal scannen\nNein = ohne Wiederherstellungspunkt bereinigen\nAbbrechen = nichts tun", "Administratorrechte empfohlen", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Yes);
                if (a == MessageBoxResult.Yes) { AlsAdmin(); return; }
                if (a != MessageBoxResult.No) return;
            }
            abbruch = new CancellationTokenSource(); bereinigt = true; Arbeitet(true);
            LaufErgebnis erg = null; string fehler = null;
            try
            {
                var t = abbruch.Token; IProgress<string> melder = new Progress<string>(s => { if (bereinigt) Status(s + " …"); });
                Func<string, bool> frage = grund => !Rechte.IstAdmin || (bool)Fenster.Dispatcher.Invoke(new Func<bool>(() => MessageBox.Show(Fenster, "Der Wiederherstellungspunkt konnte nicht erstellt werden:\n" + grund + "\n\nTrotzdem bereinigen? Die Registry wurde bereits gesichert.", "Kein Wiederherstellungspunkt", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) == MessageBoxResult.Yes));
                erg = await Task.Run(() => Bereinigung.Starte(wahl, t, melder.Report, frage));
            }
            catch (OperationCanceledException) { fehler = "Bereinigung abgebrochen. Es wurde nichts verändert."; }
            catch (SicherungFehlgeschlagen ex) { fehler = "Sicherung fehlgeschlagen, es wurde nichts verändert: " + ex.Message; MessageBox.Show(Fenster, ex.Message, "Bereinigung nicht gestartet", MessageBoxButton.OK, MessageBoxImage.Warning); }
            catch (Exception ex) { fehler = "Bereinigung unterbrochen: " + ex.Message; MessageBox.Show(Fenster, fehler, "PC-Purge", MessageBoxButton.OK, MessageBoxImage.Error); }
            finally { abbruch = null; bereinigt = false; Arbeitet(false); }
            if (erg == null) { Status(fehler); return; }
            var fertig = new HashSet<Fund>(erg.Posten.Where(p => p.Ausgang == Ausgang.Erledigt && p.Fund.Art != Massnahme.DefenderPruefung).Select(p => p.Fund));
            foreach (var f in wahl) f.Gewaehlt = false;
            ZeigeFunde(funde.Where(f => !fertig.Contains(f)).ToList());
            var gewaehlt = new HashSet<string>(laufwerke.Where(l => l.Gewaehlt).Select(l => l.Wurzel));
            laufwerke = LaufwerkAnzeige.Alle(); foreach (var l in laufwerke) l.Gewaehlt = gewaehlt.Contains(l.Wurzel);
            E<ItemsControl>("Laufwerke").ItemsSource = laufwerke;
            Status("Bereinigung beendet: " + erg.Anzahl(Ausgang.Erledigt) + " erledigt, " + erg.Anzahl(Ausgang.Teilweise) + " teilweise, " + erg.Anzahl(Ausgang.Uebersprungen) + " übersprungen.");
            ZeigeText("Ergebnis der Bereinigung", erg.Text(), "PC-Purge-Ergebnis.txt");
        }

        /// <param name="start">Beschriftung des Ausführen-Knopfs; ohne ihn ist das Fenster eine reine Anzeige.</param>
        /// <param name="warnung">Muss vor dem Ausführen angehakt werden.</param>
        bool ZeigeText(string ueberschrift, string text, string datei, string start = null, string warnung = null)
        {
            var kasten = new TextBox { Text = text, IsReadOnly = true, FontFamily = new FontFamily("Consolas"), FontSize = 13, Background = Brushes.Transparent, Foreground = Fenster.Foreground, BorderThickness = new Thickness(0), VerticalScrollBarVisibility = ScrollBarVisibility.Auto, TextWrapping = TextWrapping.Wrap };
            var speichern = new Button { Content = "Als Textdatei speichern…", Margin = new Thickness(0, 0, 10, 0) }; var zu = new Button { Content = start == null ? "Schließen" : "Abbrechen", IsCancel = true, IsDefault = true };
            var knoepfe = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
            knoepfe.Children.Add(speichern); knoepfe.Children.Add(zu); DockPanel.SetDock(knoepfe, Dock.Bottom);
            Button los = null; CheckBox ok = null;
            if (start != null)
            {
                los = new Button { Content = start, Margin = new Thickness(10, 0, 0, 0), Style = (Style)Fenster.FindResource("Haupt"), IsEnabled = warnung == null };
                knoepfe.Children.Add(los);
                if (warnung != null) { ok = new CheckBox { Content = warnung, Margin = new Thickness(0, 14, 0, 0) }; ok.Click += (s, e) => los.IsEnabled = ok.IsChecked == true; DockPanel.SetDock(ok, Dock.Bottom); }
            }
            var p = new DockPanel { Margin = new Thickness(24) }; p.Children.Add(knoepfe); if (ok != null) p.Children.Add(ok); p.Children.Add(kasten);
            var w = new Window { Title = ueberschrift, Owner = Fenster, Width = 860, Height = 600, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Fenster.Background, Foreground = Fenster.Foreground, FontFamily = Fenster.FontFamily, FontSize = 14, Icon = Fenster.Icon, Content = p, ShowInTaskbar = false };
            w.Resources.MergedDictionaries.Add(Fenster.Resources); DunklerTitel(w);
            speichern.Click += (s, e) =>
            {
                var d = new Microsoft.Win32.SaveFileDialog { FileName = datei, Filter = "Textdatei|*.txt" };
                if (d.ShowDialog(w) == true) try { File.WriteAllText(d.FileName, text, new UTF8Encoding(true)); } catch (Exception ex) { MessageBox.Show(w, "Speichern nicht möglich: " + ex.Message, "PC-Purge"); }
            };
            if (los != null) los.Click += (s, e) => w.DialogResult = true;
            return w.ShowDialog() == true;
        }
    }

    public static class Programmstart
    {
        [DllImport("shell32", CharSet = CharSet.Unicode)] static extern int SetCurrentProcessExplicitAppUserModelID(string id);

        [STAThread]
        public static void Main()
        {
            SetCurrentProcessExplicitAppUserModelID("PCPurge.App");
            var app = new Application();
            app.DispatcherUnhandledException += (s, e) => { MessageBox.Show("Unerwarteter Fehler: " + e.Exception.Message, "PC-Purge"); e.Handled = true; };
            app.Run(new Hauptfenster().Fenster);
        }
    }
}
