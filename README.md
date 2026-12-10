<div align="center">
  <img src="assets/PC-Purge.png" width="96" alt="PC-Purge logo">
  <h1>PC-Purge</h1>
  <p><b>A small, careful Windows cleaner: it shows you everything first and only touches what you confirm.</b></p>
  <p>Windows 10/11 · English & German · single EXE under 1 MB · nothing to install</p>
  <p><a href="https://github.com/0xAzurith/PC-Purge/releases/latest/download/PC-Purge.exe"><b>Download PC-Purge.exe</b></a> · <a href="https://0xazurith.github.io/PC-Purge/">Website</a></p>
  <p>Free forever · no ads, no account, no locked features</p>
  <p>Part of a small family of practical IT tools · <a href="https://0xazurith.github.io/company-website/">Main site</a> <i>(placeholder link – not online yet)</i></p>
</div>

![Overview](docs/overview-en.png)

## Features

| Area | What PC-Purge looks for |
|---|---|
| **A – Junk & space hogs** | Temp files, Windows Update leftovers, browser, shader and developer caches, the largest folders per drive |
| **B – Leftovers & registry** | Dead uninstall and startup entries, orphaned program folders |
| **C – Security** | Unsigned programs in unusual places, risky Defender exclusions, known adware, forced browser extensions, proxy and hosts changes |
| **D – Bloatware & services** | Preinstalled Store apps, telemetry services and tasks |
| **E – Startup** | Programs, Store apps, services and tasks that start with Windows, including RAM usage |
| **F – Windows optimization** | Switches for ads, privacy and performance |

Any folder can also be scanned with Microsoft Defender right from the app.

Switch between **English and German** at any time with the toggle in the top right corner. On first start, PC-Purge follows your Windows display language.

## Safety first

- **Scanning changes nothing.** Nothing is preselected, and every cleanup shows an action plan you have to confirm.
- **Clear risk labels:** `Safe`, `Review` and `Suspicious`. Items marked `Review` or `Suspicious` need an extra confirmation.
- **Restore point** before each cleanup when running as administrator. If Windows cannot create one, PC-Purge asks before going on.
- **Registry backup** (`Run`, `RunOnce`, `Uninstall`, `Services` and more) to `C:\PC-Purge_Backup\`. If it fails, the cleanup does not start.
- **Protected locations:** Windows system folders, boot files, personal folders, SSH keys, browser profiles and Git projects are never deleted.
- **Protected services:** Defender, Windows Update, audio, graphics, network and VPN services are never disabled.
- **Links are not followed:** each path is verified right before deletion, so junctions cannot redirect it.
- **Locked files are skipped** and listed in the final report.

> [!WARNING]
> Deleted caches, temporary files and Recycle Bin contents cannot be restored, not even with a restore point. Read the action plan before you confirm. Use at your own risk.

## Screenshots

| Findings with risk labels | Security check |
|---|---|
| ![Storage](docs/storage-en.png) | ![Security](docs/security-en.png) |

| Action plan before anything happens | German interface |
|---|---|
| ![Action plan](docs/confirm-en.png) | ![German](docs/overview-de.png) |

*Screenshots show sample data.*

## How to use

1. [Download](https://github.com/0xAzurith/PC-Purge/releases/latest/download/PC-Purge.exe) and run `PC-Purge.exe` and click **Start as administrator** (recommended: needed for restore points and some checks).
2. Choose your drives and click **Scan system**.
3. Go through the sections on the left and tick what you want to clean.
4. Click **Clean selected**, read the action plan, then click **Clean now**.
5. The report shows free space before and after, what was done and what was skipped.

**To undo system changes,** open Windows System Restore (`rstrui.exe`) and choose the point “Before PC-Purge cleanup” (German interface: „Vor PC-Purge Bereinigung“).

The EXE is not code-signed, so Windows SmartScreen may show a warning.

## Free for good

PC-Purge is freeware. Every feature is free, permanently and without restrictions. There are no ads and no account, and the app sends no telemetry.

## More tools

PC-Purge is one of several pragmatic IT tools by the same developer. The main site lists all of them:
**[Main site](https://0xazurith.github.io/company-website/)** – ⚠️ *placeholder link, goes live later.*

## Build from source

No SDK required. PC-Purge is written in C#/WPF and builds with the compiler included in Windows (.NET Framework 4.8):

```powershell
powershell -ExecutionPolicy Bypass -File bauen.ps1 -Test
```

The result is `build\PC-Purge.exe`; `-Test` also runs the automated tests. The build fails if known deleting or modifying commands appear anywhere outside `src/Kern/Bereinigung.cs`.

| Folder | Contents |
|---|---|
| `src/Kern` | Core: data model, protection rules, languages, cleanup |
| `src/Scanner` | The scanners A–F |
| `src/UI` | User interface |
| `tests` | Automated tests and screenshot generator |
| `docs` | Project website (GitHub Pages) in English and German, same design as the main site. Texts are in `docs/translations.js` |

PC-Purge is freeware with public source code. See [LICENSE.md](LICENSE.md) for the terms.

Code and comments are in German. Folders you trust, such as your own unsigned builds, are listed in `Vertrauen` in `src/Kern/Schutz.cs`.
