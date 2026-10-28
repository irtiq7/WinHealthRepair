<#
.SYNOPSIS
    Draws the app icon and writes assets\icon.ico (used by Build-Exe.ps1) and docs\images\icon.png.

.DESCRIPTION
    A blue rounded square with a white heartbeat line: a health check for the PC.
    Drawn with WPF so it needs no image editor; run it again after changing the design.
#>
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, WindowsBase

$root = Split-Path -Parent $PSScriptRoot

function New-IconPng([int]$Size) {
    $visual = New-Object Windows.Media.DrawingVisual
    $dc = $visual.RenderOpen()
    $dc.PushTransform((New-Object Windows.Media.ScaleTransform ($Size / 256.0), ($Size / 256.0)))

    $fill = New-Object Windows.Media.LinearGradientBrush ([Windows.Media.Color]::FromRgb(0x3B, 0x82, 0xF6)), ([Windows.Media.Color]::FromRgb(0x1E, 0x3A, 0x8A)), 90
    $dc.DrawRoundedRectangle($fill, $null, (New-Object Windows.Rect 8, 8, 240, 240), 52, 52)

    $pen = New-Object Windows.Media.Pen ([Windows.Media.Brushes]::White), 20
    $pen.StartLineCap = 'Round'; $pen.EndLineCap = 'Round'; $pen.LineJoin = 'Round'
    $points = @(@(40, 136), @(88, 136), @(108, 84), @(136, 188), @(162, 112), @(178, 136), @(216, 136))
    $figure = New-Object Windows.Media.PathFigure
    $figure.StartPoint = [Windows.Point]::new($points[0][0], $points[0][1])
    foreach ($p in $points[1..($points.Count - 1)]) {
        $figure.Segments.Add((New-Object Windows.Media.LineSegment ([Windows.Point]::new($p[0], $p[1])), $true))
    }
    $geometry = New-Object Windows.Media.PathGeometry
    $geometry.Figures.Add($figure)
    $dc.DrawGeometry($null, $pen, $geometry)
    $dc.Pop()
    $dc.Close()

    $bitmap = New-Object Windows.Media.Imaging.RenderTargetBitmap $Size, $Size, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
    $bitmap.Render($visual)
    $encoder = New-Object Windows.Media.Imaging.PngBitmapEncoder
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $stream = New-Object IO.MemoryStream
    $encoder.Save($stream)
    , $stream.ToArray()
}

# An .ico file is a small directory followed by the images; PNG-compressed images work on Windows Vista and later
$sizes = 16, 24, 32, 48, 64, 128, 256
$images = foreach ($s in $sizes) { [pscustomobject]@{ Size = $s; Bytes = (New-IconPng $s) } }
$ms = New-Object IO.MemoryStream
$w = New-Object IO.BinaryWriter $ms
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($img in $images) {
    $dim = $img.Size
    if ($dim -ge 256) { $dim = 0 }
    $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$img.Bytes.Length); $w.Write([uint32]$offset)
    $offset += $img.Bytes.Length
}
foreach ($img in $images) { $w.Write([byte[]]$img.Bytes) }
$w.Flush()

$assets = Join-Path $root 'assets'
$docs = Join-Path $root 'docs\images'
New-Item -ItemType Directory -Path $assets, $docs -Force | Out-Null
[IO.File]::WriteAllBytes((Join-Path $assets 'icon.ico'), $ms.ToArray())
[IO.File]::WriteAllBytes((Join-Path $docs 'icon.png'), ($images | Where-Object { $_.Size -eq 128 }).Bytes)
Write-Host "Wrote $(Join-Path $assets 'icon.ico') and $(Join-Path $docs 'icon.png')"
