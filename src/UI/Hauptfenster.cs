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
        public Txt Titel { get; set; }
        public Txt Text { get; set; }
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
                        Wurzel = d.Name, Titel = d.Name.TrimEnd('\\') + "  " + (d.VolumeLabel == "" ? L.T("Lokaler Datenträger", "Local Disk") : d.VolumeLabel),
                        Text = Format.Bytes(d.TotalFreeSpace) + L.T(" frei von ", " free of ") + Format.Bytes(d.TotalSize), Balken = Math.Max(4, 232 * belegt),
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
        Txt status = L.T("Bereit. Noch kein Scan durchgeführt.", "Ready. No scan yet.");

        static readonly Txt[] titel = { L.T("Laufwerke & Übersicht", "Drives & overview"), L.T("Speicher & Reste", "Storage & leftovers"), L.T("Bloatware & Autostart", "Bloatware & startup"), L.T("Sicherheit & Optimierung", "Security & optimization") };
        static readonly Txt[] texte = { L.T("Wähle aus, welche Laufwerke untersucht werden sollen.", "Choose which drives to scan."), L.T("Datenmüll, große Speicherfresser und Überbleibsel gelöschter Programme.", "Junk files, large space hogs and leftovers of removed programs."), L.T("Vorinstallierte Apps, Hintergrunddienste und alles, was mit Windows startet.", "Preinstalled apps, background services and everything that starts with Windows."), L.T("Auffällige Programme, Virenschutz und Schalter für Privatsphäre und Leistung.", "Suspicious programs, antivirus, and privacy and performance switches.") };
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
            E<TextBlock>("VersionText").Text = "v" + Version; Fenster.Title = "PC-Purge v" + Version;
            E<Button>("AdminKnopf").Visibility = Rechte.IstAdmin ? Visibility.Collapsed : Visibility.Visible;
            E<Button>("AdminKnopf").Click += (s, e) => AlsAdmin();
            E<Button>("LizenzKnopf").Click += (s, e) => Aktivieren();

            laufwerke = LaufwerkAnzeige.Alle();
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
                if (bereinigt) { e.Cancel = true; Status(L.T("Der laufende Punkt wird noch sauber beendet. Danach kannst du das Fenster schließen.", "The current item is being finished cleanly. You can close the window afterwards.")); }
            };
            E<RadioButton>(Sprache.En ? "SpracheEn" : "SpracheDe").IsChecked = true;
            E<RadioButton>("SpracheDe").Checked += (s, e) => { Sprache.Setze(false, true); Beschrifte(); };
            E<RadioButton>("SpracheEn").Checked += (s, e) => { Sprache.Setze(true, true); Beschrifte(); };
            Beschrifte();
        }

        /// <summary>Setzt alle sichtbaren Texte in der aktuellen Sprache, auch die schon gezeigten Scan-Ergebnisse.</summary>
        public void Beschrifte()
        {
            for (int i = 0; i < 4; i++) E<RadioButton>("Nav" + i).Content = titel[i].ToString();
            Action<string, Txt> b = (n, t) => E<ContentControl>(n).Content = t.ToString();
            b("F0", L.T("Alle", "All")); b("F1", Fund.RisikoName(Risiko.Sicher)); b("F2", Fund.RisikoName(Risiko.Pruefen)); b("F3", Fund.RisikoName(Risiko.Verdaechtig));
            b("AdminKnopf", L.T("Als Administrator starten", "Start as administrator")); b("DefenderKnopf", L.T("Ordner mit Defender prüfen…", "Scan folder with Defender…"));
            b("AlleSicheren", L.T("Alle sicheren auswählen", "Select all safe")); b("KeineWahl", L.T("Auswahl aufheben", "Clear selection")); b("PurgeKnopf", L.T("Ausgewählte bereinigen", "Clean selected"));
            E<TextBlock>("AdminText").Text = (Rechte.IstAdmin ? L.T("Läuft mit Administratorrechten. Alle Prüfungen sind möglich.", "Running as administrator. All checks are available.") : L.T("Ohne Administratorrechte. Einige Prüfungen (WinSxS, Defender-Ausnahmen) entfallen.", "No administrator rights. Some checks (WinSxS, Defender exclusions) are skipped.")).ToString();
            E<System.Windows.Documents.Run>("HinweisKopf").Text = L.T("Sicher: ", "Safe: ").ToString();
            E<System.Windows.Documents.Run>("HinweisText").Text = L.T("Der Scan verändert nichts. Bereinigt wird nur, was du anhakst und bestätigst; vorher wird automatisch gesichert.", "The scan changes nothing. Only what you tick and confirm is cleaned, and a backup is made first.").ToString();
            E<TextBlock>("ErgebnisTitel").Text = L.T("Scan-Ergebnis", "Scan result").ToString();
            foreach (var n in new[] { "SpracheDe", "SpracheEn" }) E<RadioButton>(n).ToolTip = (n == "SpracheDe" ? "Deutsch" : "English");
            LizenzAnzeige(); ZeigeLaufwerke(laufwerke); ScanKnopfText(); Status(status);
            if (gescannt) BaueListe();
            ZeigeSeite(seite); Summe();
        }

        public void LizenzAnzeige()
        {
            var t = E<TextBlock>("LizenzText");
            t.Text = (Lizenz.Vollversion ? L.T("Vollversion", "Full version")
                : Lizenz.Aktiv ? L.T("Testversion: noch ", "Trial: ") + Lizenz.Resttage + (Lizenz.Resttage == 1 ? L.T(" Tag.", " day left.") : L.T(" Tage.", " days left.")) + L.T(" Danach einmalig 10 € für die Vollversion.", " Then €10 once for the full version.")
                : L.T("Testzeitraum abgelaufen. Erweiterte Funktionen sind gesperrt. Vollversion: einmalig 10 €.", "Trial expired. Advanced features are locked. Full version: €10 once.")).ToString();
            t.Foreground = Lizenz.Vollversion ? Farben.Fuer(Risiko.Sicher) : Lizenz.Aktiv ? Farben.Fuer(Risiko.Info) : Farben.Fuer(Risiko.Pruefen);
            E<Button>("LizenzKnopf").Content = L.T("Lizenz aktivieren", "Activate license").ToString();
            E<Button>("LizenzKnopf").Visibility = Lizenz.Vollversion ? Visibility.Collapsed : Visibility.Visible;
        }

        public void Aktivieren() { LizenzFenster().ShowDialog(); LizenzAnzeige(); }

        public Window LizenzFenster()
        {
            Func<Txt, double, TextBlock> z = (t, oben) => new TextBlock { Text = t.ToString(), TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, oben, 0, 0) };
            var p = new StackPanel { Margin = new Thickness(28) };
            var kopf = z(Lizenz.Aktiv ? L.T("PC-Purge dauerhaft freischalten", "Unlock PC-Purge for good") : L.T("Dein Testzeitraum ist abgelaufen", "Your trial has expired"), 0); kopf.FontSize = 20; kopf.FontWeight = FontWeights.SemiBold; p.Children.Add(kopf);
            p.Children.Add(z(Lizenz.Aktiv ? L.T("Noch verbleibende Testtage: ", "Trial days remaining: ") + Lizenz.Resttage + "." : L.T("Die erweiterten Bereinigungs- und Optimierungsfunktionen sind jetzt gesperrt.", "The advanced cleanup and optimization features are now locked."), 10));
            p.Children.Add(z(L.T("Die Vollversion kostet einmalig 10 €. Kein Abo. Du erwirbst sie über das Open-Collective-Projekt von PC-Purge und bekommst danach einen Lizenzschlüssel.", "The full version costs €10 once. No subscription. You get it through the PC-Purge project on Open Collective and then receive a license key."), 10));
            p.Children.Add(z(L.T("Immer kostenlos: Scannen, Defender-Prüfung und das Löschen von Datenmüll, der als „Sicher“ markiert ist.", "Always free: scanning, Defender checks and deleting junk files marked “Safe”."), 10));
            var kauf = new Button { Content = L.T("Lizenz für 10 € auf Open Collective", "Get a license for €10 on Open Collective").ToString(), Style = (Style)Fenster.FindResource("Haupt"), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 18, 0, 0) };
            kauf.Click += (s, e) => { try { Process.Start(new ProcessStartInfo(Lizenz.KaufLink) { UseShellExecute = true }); } catch (Win32Exception) { MessageBox.Show(Lizenz.KaufLink, "PC-Purge"); } };
            p.Children.Add(kauf);
            var frage = z(L.T("Du hast schon einen Lizenzschlüssel?", "Already have a license key?"), 24); frage.FontWeight = FontWeights.SemiBold; p.Children.Add(frage);
            var feld = new TextBox { FontFamily = new FontFamily("Consolas"), FontSize = 13, Background = (Brush)Fenster.FindResource("Flaeche"), Foreground = Fenster.Foreground, CaretBrush = Fenster.Foreground, BorderBrush = (Brush)Fenster.FindResource("Rand"), Padding = new Thickness(8), Margin = new Thickness(0, 8, 0, 0), TextWrapping = TextWrapping.Wrap, Height = 62 };
            System.Windows.Automation.AutomationProperties.SetAutomationId(feld, "LizenzFeld"); p.Children.Add(feld);
            var meldung = z("", 8); meldung.MinHeight = 20; p.Children.Add(meldung);
            var leiste = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 10, 0, 0) };
            var los = new Button { Content = L.T("Aktivieren", "Activate").ToString(), Margin = new Thickness(0, 0, 10, 0), IsDefault = true }; var zu = new Button { Content = L.T("Schließen", "Close").ToString(), IsCancel = true };
            leiste.Children.Add(los); leiste.Children.Add(zu); p.Children.Add(leiste);
            los.Click += (s, e) =>
            {
                bool ok = Lizenz.Aktiviere(feld.Text);
                meldung.Text = (ok ? L.T("Danke! PC-Purge ist jetzt dauerhaft freigeschaltet.", "Thank you! PC-Purge is now unlocked for good.") : L.T("Dieser Lizenzschlüssel ist ungültig. Bitte vollständig einfügen.", "This license key is not valid. Please paste it in full.")).ToString();
                meldung.Foreground = Farben.Fuer(ok ? Risiko.Sicher : Risiko.Verdaechtig);
                if (ok) { los.IsEnabled = false; LizenzAnzeige(); }
            };
            var w = new Window { Title = L.T("Lizenz", "License").ToString(), Owner = Fenster.IsVisible ? Fenster : null, Width = 600, SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Fenster.Background, Foreground = Fenster.Foreground, FontFamily = Fenster.FontFamily, FontSize = 14, Icon = Fenster.Icon, Content = p, ShowInTaskbar = false };
            w.Resources.MergedDictionaries.Add(Fenster.Resources); DunklerTitel(w);
            return w;
        }

        public void ZeigeLaufwerke(List<LaufwerkAnzeige> l) { laufwerke = l; E<ItemsControl>("Laufwerke").ItemsSource = null; E<ItemsControl>("Laufwerke").ItemsSource = l; }
        void ScanKnopfText() { E<Button>("ScanKnopf").Content = (abbruch == null ? L.T("System scannen", "Scan system") : bereinigt ? L.T("Anhalten", "Stop") : L.T("Abbrechen", "Cancel")).ToString(); }

        public void ZeigeSeite(int n)
        {
            seite = n;
            E<ScrollViewer>("SeiteUebersicht").Visibility = n == 0 ? Visibility.Visible : Visibility.Collapsed;
            E<DockPanel>("SeiteFunde").Visibility = n == 0 ? Visibility.Collapsed : Visibility.Visible;
            E<Button>("DefenderKnopf").Visibility = n == 3 ? Visibility.Visible : Visibility.Collapsed;
            E<TextBlock>("SeitenTitel").Text = titel[n].ToString(); E<TextBlock>("SeitenText").Text = texte[n].ToString();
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
            E<TextBlock>("Leer").Text = (!leer ? "" : gescannt ? L.T("Hier wurde nichts gefunden.", "Nothing found here.") : L.T("Noch kein Scan durchgeführt.\nKlicke unten auf „System scannen“.", "No scan yet.\nClick “Scan system” below.")).ToString();
        }

        public async void Scannen()
        {
            var wahl = laufwerke.Where(l => l.Gewaehlt).Select(l => l.Wurzel).ToList();
            if (wahl.Count == 0) { Status(L.T("Bitte zuerst mindestens ein Laufwerk auswählen.", "Please select at least one drive first.")); E<RadioButton>("Nav0").IsChecked = true; return; }
            abbruch = new CancellationTokenSource(); Arbeitet(true);
            var melder = new Progress<Txt>(t => { if (abbruch != null) Status(L.T("Scan läuft: ", "Scanning: ") + t + " …"); });
            var uhr = Stopwatch.StartNew();
            try
            {
                var token = abbruch.Token;
                var x = new ScanKontext(wahl, token, t => ((IProgress<Txt>)melder).Report(t));
                var neu = await Task.Run(() => Scanlauf.Alles(x));
                ZeigeFunde(neu);
                abbruch = null;
                Status(neu.Count(f => f.Waehlbar) + L.T(" Funde in ", " findings in ") + (uhr.Elapsed.TotalSeconds < 60 ? (int)uhr.Elapsed.TotalSeconds + L.T(" Sekunden", " seconds") : uhr.Elapsed.ToString(@"m\:ss") + L.T(" Minuten", " minutes")) + L.T(". Es wurde nichts verändert.", ". Nothing was changed."));
            }
            catch (OperationCanceledException) { abbruch = null; Status(gescannt ? L.T("Scan abgebrochen. Die vorherigen Ergebnisse bleiben sichtbar.", "Scan cancelled. The previous results remain visible.") : L.T("Scan abgebrochen.", "Scan cancelled.")); }
            catch (Exception ex) { abbruch = null; Status(L.T("Scan fehlgeschlagen: ", "Scan failed: ") + ex.Message); }
            finally { abbruch = null; Arbeitet(false); }
        }

        public void ZeigeFunde(List<Fund> neu)
        {
            funde = neu; gescannt = true;
            foreach (var f in funde) f.PropertyChanged += (s, e) => Summe();
            BaueListe(); Filtere(); Summe();
        }

        void BaueListe()
        {
            sicht = new ListCollectionView(funde);
            sicht.GroupDescriptions.Add(new PropertyGroupDescription("GruppeAnzeige"));
            E<ListBox>("Liste").ItemsSource = sicht;
            E<ItemsControl>("Ergebnis").ItemsSource = Enum.GetValues(typeof(Kategorie)).Cast<Kategorie>().Select(k =>
            {
                var q = funde.Where(f => f.Kategorie == k).ToList(); long g = Auswahl.Summe(q.Where(f => f.Waehlbar));
                return new { Buchstabe = k.ToString(), Name = Format.KategorieName(k).ToString(), Sicher = Zahl(q, Risiko.Sicher, L.T("sicher", "safe")), Pruefen = Zahl(q, Risiko.Pruefen, L.T("prüfen", "to review")), Verdaechtig = Zahl(q, Risiko.Verdaechtig, L.T("verdächtig", "suspicious")), Speicher = g > 0 ? Format.Bytes(g).ToString() : "" };
            }).ToList();
            E<TextBlock>("ErgebnisTitel").Visibility = Visibility.Visible;
            E<TextBlock>("ErgebnisHinweis").Text = L.T("Rechts steht, wie viel höchstens frei würde. Details findest du links in den Bereichen. Es ist nichts vorausgewählt.", "The right column shows how much could be freed at most. See the sections on the left for details. Nothing is preselected.").ToString();
        }
        static string Zahl(List<Fund> q, Risiko r, Txt wort) { int n = q.Count(f => f.Risiko == r); return n == 0 ? "" : n + " " + wort.ToString(); }

        void Summe()
        {
            var w = funde.Where(f => f.Gewaehlt).ToList();
            E<TextBlock>("SummeText").Text = (Format.Bytes(Auswahl.Summe(w)) + L.T(" freizugeben", " to be freed") + (w.Count > 0 ? "  ·  " + w.Count + L.T(" ausgewählt", " selected") : "")).ToString();
            E<Button>("PurgeKnopf").IsEnabled = w.Count > 0 && abbruch == null;
        }

        public void Melde(Txt t) { Status(t); }
        void Status(Txt t) { status = t; E<TextBlock>("StatusText").Text = t.ToString(); E<TextBlock>("StatusText").ToolTip = t.ToString(); }
        void Arbeitet(bool ja)
        {
            E<ProgressBar>("Balken").Visibility = ja ? Visibility.Visible : Visibility.Hidden;
            ScanKnopfText();
            E<DockPanel>("SeiteFunde").IsEnabled = !ja || !bereinigt;
            E<Button>("DefenderKnopf").IsEnabled = !ja; E<Button>("AdminKnopf").IsEnabled = !ja; E<ItemsControl>("Laufwerke").IsEnabled = !ja;
            Summe();
        }

        void AlsAdmin()
        {
            try { Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location) { UseShellExecute = true, Verb = "runas" }); Fenster.Close(); }
            catch (Win32Exception) { Status(L.T("Ohne Administratorrechte fortgesetzt.", "Continuing without administrator rights.")); }
        }

        async void DefenderPruefen()
        {
            string pfad;
            using (var d = new System.Windows.Forms.FolderBrowserDialog { Description = L.T("Welcher Ordner soll mit Windows Defender geprüft werden?", "Which folder should Windows Defender scan?").ToString(), ShowNewFolderButton = false })
            {
                if (d.ShowDialog() != System.Windows.Forms.DialogResult.OK) return;
                pfad = d.SelectedPath;
            }
            abbruch = new CancellationTokenSource(); Arbeitet(true); Status(L.T("Defender prüft ", "Defender is scanning ") + pfad + " …");
            try { var t = abbruch.Token; Txt r = await Task.Run(() => SicherheitScanner.DefenderOrdner(pfad, t)); Status(L.T("Defender-Prüfung beendet: ", "Defender scan finished: ") + r.ErsteZeile()); ZeigeText(L.T("Defender-Prüfung", "Defender scan"), pfad + "\n\n" + r, L.T("Defender-Pruefung.txt", "Defender-scan.txt")); }
            catch (OperationCanceledException) { Status(L.T("Defender-Prüfung abgebrochen.", "Defender scan cancelled.")); }
            catch (Exception ex) { Status(L.T("Defender-Prüfung fehlgeschlagen: ", "Defender scan failed: ") + ex.Message); }
            finally { abbruch = null; Arbeitet(false); }
        }

        async void Bereinigen()
        {
            var wahl = funde.Where(f => f.Gewaehlt).ToList(); if (wahl.Count == 0 || abbruch != null) return;
            Lizenz.Laden();
            if (wahl.Any(f => !Lizenz.Frei(f)))
            {
                Aktivieren();
                if (wahl.Any(f => !Lizenz.Frei(f))) { Status(L.T("Die Auswahl enthält Funktionen der Vollversion. Es wurde nichts verändert.", "Your selection includes full-version features. Nothing was changed.")); return; }
            }
            int heikel = wahl.Count(f => f.Risiko != Risiko.Sicher);
            Txt warnung = heikel == 0 ? null : heikel == 1 ? L.T("Ich habe den mit „Prüfen“ oder „Verdächtig“ markierten Punkt geprüft.", "I have checked the item marked “Review” or “Suspicious”.") : L.T("Ich habe die ", "I have checked the ") + heikel + L.T(" mit „Prüfen“ oder „Verdächtig“ markierten Punkte geprüft.", " items marked “Review” or “Suspicious”.");
            if (!ZeigeText(L.T("Bereinigung bestätigen", "Confirm cleanup"), Vorschau.Text(wahl), L.T("PC-Purge-Aktionsplan.txt", "PC-Purge-action-plan.txt"), L.T("Jetzt bereinigen", "Clean now"), warnung)) return;
            if (!Rechte.IstAdmin)
            {
                int a = Frage(L.T("Administratorrechte empfohlen", "Administrator rights recommended"), L.T("PC-Purge läuft ohne Administratorrechte. Deshalb ist kein Wiederherstellungspunkt möglich, und einige Punkte werden übersprungen.\n\nNach einem Neustart als Administrator ist ein neuer Scan nötig.", "PC-Purge is running without administrator rights. No restore point can be created and some items will be skipped.\n\nAfter restarting as administrator you need to scan again."),
                    0, L.T("Als Administrator neu starten", "Restart as administrator"), L.T("Ohne Wiederherstellungspunkt bereinigen", "Clean without restore point"), L.T("Abbrechen", "Cancel"));
                if (a == 0) { AlsAdmin(); return; }
                if (a != 1) return;
            }
            abbruch = new CancellationTokenSource(); bereinigt = true; Arbeitet(true);
            LaufErgebnis erg = null; Txt fehler = null;
            try
            {
                var t = abbruch.Token; IProgress<Txt> melder = new Progress<Txt>(s => { if (bereinigt) Status(s + " …"); });
                Func<string, bool> frage = grund => !Rechte.IstAdmin || (bool)Fenster.Dispatcher.Invoke(new Func<bool>(() => Frage(L.T("Kein Wiederherstellungspunkt", "No restore point"), L.T("Der Wiederherstellungspunkt konnte nicht erstellt werden:\n", "The restore point could not be created:\n") + grund + L.T("\n\nTrotzdem bereinigen? Die Registry wurde bereits gesichert.", "\n\nClean anyway? The registry has already been backed up."), 1, L.T("Trotzdem bereinigen", "Clean anyway"), L.T("Abbrechen", "Cancel")) == 0));
                erg = await Task.Run(() => Bereinigung.Starte(wahl, t, melder.Report, frage));
            }
            catch (OperationCanceledException) { fehler = L.T("Bereinigung abgebrochen. Es wurde nichts verändert.", "Cleanup cancelled. Nothing was changed."); }
            catch (SicherungFehlgeschlagen ex) { fehler = L.T("Sicherung fehlgeschlagen, es wurde nichts verändert: ", "Backup failed, nothing was changed: ") + ex.Message; MessageBox.Show(Fenster, ex.Message, L.T("Bereinigung nicht gestartet", "Cleanup not started").ToString(), MessageBoxButton.OK, MessageBoxImage.Warning); }
            catch (Exception ex) { fehler = L.T("Bereinigung unterbrochen: ", "Cleanup interrupted: ") + ex.Message; MessageBox.Show(Fenster, fehler.ToString(), "PC-Purge", MessageBoxButton.OK, MessageBoxImage.Error); }
            finally { abbruch = null; bereinigt = false; Arbeitet(false); }
            if (erg == null) { Status(fehler); return; }
            var fertig = new HashSet<Fund>(erg.Posten.Where(p => p.Ausgang == Ausgang.Erledigt && p.Fund.Art != Massnahme.DefenderPruefung).Select(p => p.Fund));
            foreach (var f in wahl) f.Gewaehlt = false;
            ZeigeFunde(funde.Where(f => !fertig.Contains(f)).ToList());
            var gewaehlt = new HashSet<string>(laufwerke.Where(l => l.Gewaehlt).Select(l => l.Wurzel));
            laufwerke = LaufwerkAnzeige.Alle(); foreach (var l in laufwerke) l.Gewaehlt = gewaehlt.Contains(l.Wurzel);
            ZeigeLaufwerke(laufwerke);
            Status(L.T("Bereinigung beendet: ", "Cleanup finished: ") + erg.Anzahl(Ausgang.Erledigt) + L.T(" erledigt, ", " done, ") + erg.Anzahl(Ausgang.Teilweise) + L.T(" teilweise, ", " partly done, ") + erg.Anzahl(Ausgang.Uebersprungen) + L.T(" übersprungen.", " skipped."));
            ZeigeText(L.T("Ergebnis der Bereinigung", "Cleanup result"), erg.Text(), L.T("PC-Purge-Ergebnis.txt", "PC-Purge-result.txt"));
        }

        /// <param name="start">Beschriftung des Ausführen-Knopfs; ohne ihn ist das Fenster eine reine Anzeige.</param>
        /// <param name="warnung">Muss vor dem Ausführen angehakt werden.</param>
        public Window TextFenster(Txt ueberschrift, Txt text, Txt datei, Txt start = null, Txt warnung = null)
        {
            var kasten = new TextBox { Text = text.ToString(), IsReadOnly = true, FontFamily = new FontFamily("Consolas"), FontSize = 13, Background = Brushes.Transparent, Foreground = Fenster.Foreground, BorderThickness = new Thickness(0), VerticalScrollBarVisibility = ScrollBarVisibility.Auto, TextWrapping = TextWrapping.Wrap };
            var speichern = new Button { Content = L.T("Als Textdatei speichern…", "Save as text file…").ToString(), Margin = new Thickness(0, 0, 10, 0) }; var zu = new Button { Content = (start == null ? L.T("Schließen", "Close") : L.T("Abbrechen", "Cancel")).ToString(), IsCancel = true, IsDefault = true };
            var knoepfe = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 16, 0, 0) };
            knoepfe.Children.Add(speichern); knoepfe.Children.Add(zu); DockPanel.SetDock(knoepfe, Dock.Bottom);
            Button los = null; CheckBox ok = null;
            if (start != null)
            {
                los = new Button { Content = start.ToString(), Margin = new Thickness(10, 0, 0, 0), Style = (Style)Fenster.FindResource("Haupt"), IsEnabled = warnung == null };
                knoepfe.Children.Add(los);
                if (warnung != null) { ok = new CheckBox { Content = new TextBlock { Text = warnung.ToString(), TextWrapping = TextWrapping.Wrap, MaxWidth = 760 }, Margin = new Thickness(0, 14, 0, 0) }; ok.Click += (s, e) => los.IsEnabled = ok.IsChecked == true; DockPanel.SetDock(ok, Dock.Bottom); }
            }
            var p = new DockPanel { Margin = new Thickness(24) }; p.Children.Add(knoepfe); if (ok != null) p.Children.Add(ok); p.Children.Add(kasten);
            var w = new Window { Title = ueberschrift.ToString(), Owner = Fenster.IsVisible ? Fenster : null, Width = 860, Height = 600, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Fenster.Background, Foreground = Fenster.Foreground, FontFamily = Fenster.FontFamily, FontSize = 14, Icon = Fenster.Icon, Content = p, ShowInTaskbar = false };
            w.Resources.MergedDictionaries.Add(Fenster.Resources); DunklerTitel(w);
            speichern.Click += (s, e) =>
            {
                var d = new Microsoft.Win32.SaveFileDialog { FileName = datei.ToString(), Filter = L.T("Textdatei|*.txt", "Text file|*.txt").ToString() };
                if (d.ShowDialog(w) == true) try { File.WriteAllText(d.FileName, text.ToString(), new UTF8Encoding(true)); } catch (Exception ex) { MessageBox.Show(w, (L.T("Speichern nicht möglich: ", "Could not save: ") + ex.Message).ToString(), "PC-Purge"); }
            };
            if (los != null) los.Click += (s, e) => w.DialogResult = true;
            return w;
        }
        bool ZeigeText(Txt ueberschrift, Txt text, Txt datei, Txt start = null, Txt warnung = null) { return TextFenster(ueberschrift, text, datei, start, warnung).ShowDialog() == true; }

        /// <summary>Eigene Abfrage statt MessageBox, weil deren Knöpfe immer die Windows-Sprache haben. Der letzte Knopf bricht ab.</summary>
        /// <returns>Nummer des Knopfs.</returns>
        int Frage(Txt ueberschrift, Txt text, int vorgabe, params Txt[] knoepfe)
        {
            int wahl = knoepfe.Length - 1;
            var w = FrageFenster(ueberschrift, text, vorgabe, knoepfe, i => wahl = i); w.ShowDialog();
            return wahl;
        }
        public Window FrageFenster(Txt ueberschrift, Txt text, int vorgabe, Txt[] knoepfe, Action<int> gewaehlt)
        {
            var leiste = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 22, 0, 0) };
            var p = new StackPanel { Margin = new Thickness(24) }; p.Children.Add(new TextBlock { Text = text.ToString(), TextWrapping = TextWrapping.Wrap }); p.Children.Add(leiste);
            var w = new Window { Title = ueberschrift.ToString(), Owner = Fenster.IsVisible ? Fenster : null, Width = 720, SizeToContent = SizeToContent.Height, ResizeMode = ResizeMode.NoResize, WindowStartupLocation = WindowStartupLocation.CenterOwner, Background = Fenster.Background, Foreground = Fenster.Foreground, FontFamily = Fenster.FontFamily, FontSize = 14, Icon = Fenster.Icon, Content = p, ShowInTaskbar = false };
            w.Resources.MergedDictionaries.Add(Fenster.Resources); DunklerTitel(w);
            for (int i = 0; i < knoepfe.Length; i++)
            {
                int n = i; var k = new Button { Content = knoepfe[i].ToString(), Margin = new Thickness(10, 0, 0, 0), IsDefault = i == vorgabe, IsCancel = i == knoepfe.Length - 1 };
                if (i == vorgabe) k.Style = (Style)Fenster.FindResource("Haupt");
                k.Click += (s, e) => { gewaehlt(n); w.Close(); }; leiste.Children.Add(k);
            }
            return w;
        }
    }

    public static class Programmstart
    {
        [DllImport("shell32", CharSet = CharSet.Unicode)] static extern int SetCurrentProcessExplicitAppUserModelID(string id);

        [STAThread]
        public static void Main()
        {
            SetCurrentProcessExplicitAppUserModelID("PCPurge.App");
            Sprache.Laden(); var app = new Application();
            app.DispatcherUnhandledException += (s, e) => { MessageBox.Show((L.T("Unerwarteter Fehler: ", "Unexpected error: ") + e.Exception.Message).ToString(), "PC-Purge"); e.Handled = true; };
            Lizenz.Laden(); var h = new Hauptfenster();
            if (!Lizenz.Aktiv) h.Fenster.ContentRendered += (s, e) => h.Aktivieren();
            app.Run(h.Fenster);
        }
    }
}
