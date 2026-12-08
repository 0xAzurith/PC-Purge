# Zeichnet das App-Icon und schreibt assets\PC-Purge.png und assets\PC-Purge.ico
# Motiv: Datentraeger-Ring, der sauber gewischt wird, mit Glanzstern.
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
$ziel=Join-Path (Split-Path $PSScriptRoot) 'assets'

function New-IconBild([int]$n){
  $b=New-Object Drawing.Bitmap $n,$n; $g=[Drawing.Graphics]::FromImage($b)
  $g.SmoothingMode='AntiAlias'; $g.PixelOffsetMode='HighQuality'; $g.ScaleTransform($n/256.0,$n/256.0)
  $p=New-Object Drawing.Drawing2D.GraphicsPath; $r=116
  $p.AddArc(4,4,$r,$r,180,90); $p.AddArc(252-$r,4,$r,$r,270,90); $p.AddArc(252-$r,252-$r,$r,$r,0,90); $p.AddArc(4,252-$r,$r,$r,90,90); $p.CloseFigure()
  $f=New-Object Drawing.Drawing2D.LinearGradientBrush (New-Object Drawing.PointF 0,0),(New-Object Drawing.PointF 256,256),([Drawing.ColorTranslator]::FromHtml('#2DD4BF')),([Drawing.ColorTranslator]::FromHtml('#0B5C7A'))
  $g.FillPath($f,$p)
  $dick=if($n -le 24){32}else{26}
  $s=New-Object Drawing.Pen ([Drawing.Color]::White),$dick; $s.StartCap='Round'; $s.EndCap='Round'
  $g.DrawArc($s,54,62,140,140,0,270)
  $g.FillEllipse([Drawing.Brushes]::White,106,114,36,36)
  # Glanzstern oben rechts
  $x=186;$y=72;$a=if($n -le 24){56}else{48};$i=14
  $pkt=0..7|%{ $w=$_*[Math]::PI/4; $l=if($_%2){$i}else{$a}; New-Object Drawing.PointF ([single]($x+$l*[Math]::Sin($w))),([single]($y-$l*[Math]::Cos($w))) }
  $g.FillPolygon([Drawing.Brushes]::White,[Drawing.PointF[]]$pkt)
  $g.Dispose(); $b
}

$groessen=16,20,24,32,40,48,64,128,256; $bilder=@()
foreach($n in $groessen){ $b=New-IconBild $n; $m=New-Object IO.MemoryStream; $b.Save($m,[Drawing.Imaging.ImageFormat]::Png); $bilder+=,$m.ToArray(); $b.Dispose() }
[IO.File]::WriteAllBytes("$ziel\PC-Purge.png",$bilder[-1])
$o=New-Object IO.MemoryStream; $w=New-Object IO.BinaryWriter $o
$w.Write([uint16]0);$w.Write([uint16]1);$w.Write([uint16]$groessen.Count); $pos=6+16*$groessen.Count
for($k=0;$k -lt $groessen.Count;$k++){ $n=$groessen[$k]%256; $w.Write([byte]$n);$w.Write([byte]$n);$w.Write([uint16]0);$w.Write([uint16]1);$w.Write([uint16]32);$w.Write([uint32]$bilder[$k].Length);$w.Write([uint32]$pos); $pos+=$bilder[$k].Length }
foreach($d in $bilder){$w.Write([byte[]]$d)}
[IO.File]::WriteAllBytes("$ziel\PC-Purge.ico",$o.ToArray())
"Icon geschrieben: $ziel"
