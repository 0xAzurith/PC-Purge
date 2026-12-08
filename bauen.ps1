# Baut PC-Purge.exe nach build\ - braucht nur den in Windows enthaltenen Compiler.
# Mit -Test werden zusaetzlich die automatischen Tests gebaut und ausgefuehrt.
param([switch]$Test)
$ErrorActionPreference='Stop'
$w=$PSScriptRoot; $aus="$w\build"; New-Item -ItemType Directory -Force $aus | Out-Null
$v=[IO.File]::ReadAllText("$w\VERSION").Trim()

# Loeschende und veraendernde Befehle sind nur in src\Kern\Bereinigung.cs erlaubt.
$verboten='File\.Delete|Directory\.Delete|File\.Move|Directory\.Move|\.DeleteSubKey|\.DeleteValue|CreateSubKey|\bRegistryKey?\.SetValue|\bk\.SetValue|RemovePackage|InvokeMethod|\.Delete\('
$quellen=Get-ChildItem "$w\src" -Recurse -Filter *.cs
$treffer=$quellen | ? Name -ne 'Bereinigung.cs' | Select-String -Pattern $verboten
if($treffer){ $treffer | % { Write-Host $_ }; throw 'Veraendernde Befehle ausserhalb von Bereinigung.cs gefunden.' }

[IO.File]::WriteAllText("$aus\Version.g.cs","[assembly: System.Reflection.AssemblyVersion(`"$v.0`")][assembly: System.Reflection.AssemblyFileVersion(`"$v.0`")][assembly: System.Runtime.Versioning.TargetFramework(`".NETFramework,Version=v4.8`")][assembly: System.Reflection.AssemblyTitle(`"PC-Purge`")][assembly: System.Reflection.AssemblyProduct(`"PC-Purge`")]")
$fw="$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$param=@('/nologo','/codepage:65001','/platform:x64','/optimize','/warnaserror','/nowarn:649,169,1701,1702',
  "/resource:$w\src\UI\Hauptfenster.xaml,Hauptfenster.xaml","/resource:$w\assets\PC-Purge.ico,PC-Purge.ico","/resource:$w\assets\PC-Purge.png,PC-Purge.png",
  '/r:System.dll','/r:System.Core.dll','/r:Microsoft.CSharp.dll','/r:System.Management.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll',"/r:$fw\System.Xaml.dll","/r:$fw\WPF\WindowsBase.dll","/r:$fw\WPF\PresentationCore.dll","/r:$fw\WPF\PresentationFramework.dll")
$dateien=@($quellen.FullName)+"$aus\Version.g.cs"
& "$fw\csc.exe" @param /target:winexe "/win32icon:$w\assets\PC-Purge.ico" "/win32manifest:$w\src\app.manifest" /main:PCPurge.Programmstart "/out:$aus\PC-Purge.exe" @dateien
if($LASTEXITCODE){throw 'Der Compiler hat Fehler gemeldet.'}
"OK: $aus\PC-Purge.exe ($([math]::Round((Get-Item "$aus\PC-Purge.exe").Length/1KB)) KB)"
if($Test){
  & "$fw\csc.exe" @param /target:exe /main:PCPurge.Tests "/out:$aus\Tests.exe" @dateien "$w\tests\Tests.cs"
  if($LASTEXITCODE){throw 'Die Tests lassen sich nicht bauen.'}
  & "$aus\Tests.exe"
  if($LASTEXITCODE){throw 'Tests fehlgeschlagen.'}
}
