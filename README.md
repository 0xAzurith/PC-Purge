# PC-Purge

Schlankes Windows-Programm zur PC-Bereinigung, Optimierung und Sicherheitsprüfung.

**Version 1.0.0.** Der Scan verändert nichts. Bereinigt wird nur, was angehakt und danach bestätigt wurde. Nichts ist vorausgewählt.

## Benutzen

1. `build\PC-Purge.exe` starten, am besten gleich über **Als Administrator starten**. Ohne diese Rechte gibt es keinen Wiederherstellungspunkt, und einige Prüfungen entfallen.
2. Laufwerke auswählen, dann **System scannen**.
3. Links die Bereiche durchsehen und Funde anhaken.
4. **Ausgewählte bereinigen** zeigt den Aktionsplan. Erst **Jetzt bereinigen** führt ihn aus.
5. Am Ende erscheint das Ergebnis: Speicher vorher/nachher, Erledigtes und Übersprungenes.

| Kennzeichen | Bedeutung |
|---|---|
| Sicher (grün) | Caches, temporäre Dateien, tote Einträge |
| Prüfen (gelb) | Kann persönliche Daten enthalten oder noch gebraucht werden |
| Verdächtig (rot) | Unsigniert an ungewöhnlichem Ort, riskante Ausnahmen, Adware |
| Info (grau) | Nur zur Orientierung, nicht auswählbar |

## Sicherung und Rückweg

- Als Administrator entsteht vor der Bereinigung der Wiederherstellungspunkt „Vor PC-Purge Bereinigung“. Zurück geht es über die Windows-Systemwiederherstellung (`rstrui.exe`).
- `Run`, `RunOnce`, `Uninstall` und `Services` werden vorher als `.reg`-Dateien nach `C:\PC-Purge_Backup\` exportiert.
- **Gelöschte Caches, temporäre Dateien und der Papierkorb lassen sich nicht zurückholen.**
- Gesperrte Dateien werden übersprungen und im Ergebnis genannt.

## Bauen

Nur Windows 10/11 nötig, keine weitere Software (C#/WPF, .NET Framework 4.8):

```powershell
powershell -ExecutionPolicy Bypass -File bauen.ps1 -Test
```

Das Bauskript bricht ab, sobald außerhalb von `src/Kern/Bereinigung.cs` einer der bekannten löschenden oder schreibenden Befehle steht.

## Aufbau

| Ordner | Inhalt |
|---|---|
| `src/Kern` | Datenmodell, Schutzliste, Bestandsaufnahme, Bereinigung, Werkzeuge |
| `src/Scanner` | A Speicher · B Reste · C Sicherheit · D Bloatware · E Autostart · F Optimierung |
| `src/UI` | Oberfläche |
| `tests` | Automatische Prüfungen |
| `tools` | Icon-Erzeugung |
