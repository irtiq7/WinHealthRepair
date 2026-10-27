<#
.SYNOPSIS
    Builds the two .exe files from src\WinHealthRepair.ps1 with PS2EXE.

.DESCRIPTION
    dist\WinHealthRepair.exe          the window (no console), opens straight into the GUI
    dist\WinHealthRepair-Console.exe  the console menu and command-line options

    Both are the same script wrapped in a small .NET host: 64-bit, single-threaded apartment
    (needed by the window) and asking for administrator rights when started.
    dist\SHA256SUMS.txt lets users verify their download.

.PARAMETER Version
    File version to stamp into the .exe files. Defaults to $AppVersion in the script.

.EXAMPLE
    .\build\Build-Exe.ps1
#>
param([string]$Version)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src  = Join-Path $root 'src\WinHealthRepair.ps1'
$dist = Join-Path $root 'dist'
$icon = Join-Path $root 'assets\icon.ico'

if (-not $Version) {
    $match = Select-String -LiteralPath $src -Pattern "^\`$AppVersion\s*=\s*'([0-9.]+)'" | Select-Object -First 1
    if (-not $match) { throw "Could not find `$AppVersion in $src" }
    $Version = $match.Matches[0].Groups[1].Value
}

if (-not (Get-Module -ListAvailable -Name ps2exe)) {
    Write-Host 'Installing the ps2exe module for the current user...'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if (-not (Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue)) {
        Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force | Out-Null
    }
    Install-Module -Name ps2exe -Scope CurrentUser -Force
}
Import-Module ps2exe
New-Item -ItemType Directory -Path $dist -Force | Out-Null

# The windowed build is the same script with two defaults switched: open the GUI, and
# know that there is no console to print to
$text = [IO.File]::ReadAllText($src)
$guiText = $text.Replace("[string]`$Mode = 'Menu'", "[string]`$Mode = 'Gui'").Replace('$GuiBuild = $false', '$GuiBuild = $true')
if ($guiText -eq $text -or $guiText.Replace("[string]`$Mode = 'Gui'", '') -eq $guiText -or -not $guiText.Contains('$GuiBuild = $true')) {
    throw 'Could not switch the defaults for the windowed build; check the $Mode and $GuiBuild lines in the script.'
}
$guiSrc = Join-Path $dist 'WinHealthRepair.gui.ps1'
[IO.File]::WriteAllText($guiSrc, $guiText, (New-Object Text.UTF8Encoding $true))

$common = @{
    x64          = $true
    STA          = $true
    requireAdmin = $true
    description  = 'Diagnose first, repair Windows safely'
    product      = 'WinHealthRepair'
    copyright    = 'MIT License'
    version      = $Version
}
if (Test-Path -LiteralPath $icon) { $common.iconFile = $icon }

try {
    Invoke-ps2exe @common -inputFile $guiSrc -outputFile (Join-Path $dist 'WinHealthRepair.exe') -title 'WinHealthRepair' -noConsole
    Invoke-ps2exe @common -inputFile $src -outputFile (Join-Path $dist 'WinHealthRepair-Console.exe') -title 'WinHealthRepair (console)'
} finally {
    Remove-Item -LiteralPath $guiSrc -Force -ErrorAction SilentlyContinue
}

$sums = foreach ($name in 'WinHealthRepair.exe', 'WinHealthRepair-Console.exe') {
    '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $dist $name) -Algorithm SHA256).Hash, $name
}
$sums | Set-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt') -Encoding ASCII
Remove-Item -LiteralPath (Join-Path $dist 'WinHealthRepair.exe.sha256') -ErrorAction SilentlyContinue
Write-Host "Built version $Version in $dist"
$sums | ForEach-Object { Write-Host "  $_" }
