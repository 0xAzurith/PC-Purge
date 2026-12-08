# PC-Purge

Schlankes Windows-Programm zur PC-Bereinigung, Optimierung und Sicherheitsprüfung.

**Stand 0.1.0: Vorschau-Modus.** Das Programm sucht und zeigt, was möglich wäre. Es löscht, deinstalliert und verändert nichts.

## Benutzen

1. `build\PC-Purge.exe` starten.
2. Laufwerke auswählen, dann **System scannen**.
3. Links die Bereiche durchsehen und Funde anhaken.
4. **Ausgewählte bereinigen (Vorschau)** zeigt den Aktionsplan.

Einige Prüfungen (WinSxS, Wiederherstellungspunkte, Defender-Ausnahmen) brauchen **Als Administrator starten**.

| Kennzeichen | Bedeutung |
|---|---|
| Sicher (grün) | Caches, temporäre Dateien, tote Einträge |
| Prüfen (gelb) | Kann persönliche Daten enthalten oder noch gebraucht werden |
| Verdächtig (rot) | Unsigniert an ungewöhnlichem Ort, riskante Ausnahmen, Adware |
| Info (grau) | Nur zur Orientierung, nicht auswählbar |

## Bauen

Nur Windows 10/11 nötig, keine weitere Software (C#/WPF, .NET Framework 4.8):

```powershell
powershell -ExecutionPolicy Bypass -File bauen.ps1 -Test
```

Das Bauskript bricht ab, sobald im Quellcode einer der bekannten löschenden oder schreibenden Befehle steht.

## Aufbau

| Ordner | Inhalt |
|---|---|
| `src/Kern` | Datenmodell, Schutzliste, Bestandsaufnahme, Werkzeuge |
| `src/Scanner` | A Speicher · B Reste · C Sicherheit · D Bloatware · E Autostart · F Optimierung |
| `src/UI` | Oberfläche |
| `tests` | Automatische Prüfungen |
| `tools` | Icon-Erzeugung |
