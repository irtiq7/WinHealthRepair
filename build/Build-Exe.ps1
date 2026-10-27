<#
.SYNOPSIS
    Builds the release files from src\WinHealthRepair.ps1 with PS2EXE.

.DESCRIPTION
    dist\WinHealthRepair.exe          the window (no console), opens straight into the GUI
    dist\WinHealthRepair-Console.exe  the console menu and command-line options
    dist\WinHealthRepair.ps1          the script, stamped with the same version
    dist\SHA256SUMS.txt               checksums so users can verify their download

    Both .exe files are the same script wrapped in a small .NET host: 64-bit, single-threaded
    apartment (needed by the window) and asking for administrator rights when started.

.PARAMETER Version
    Version to build, e.g. 1.1.12. It is written into $AppVersion (shown in the window and
    reports) and into the .exe file version. Defaults to $AppVersion in the script.

.EXAMPLE
    .\build\Build-Exe.ps1

.EXAMPLE
    .\build\Build-Exe.ps1 -Version 1.1.12
#>
param([string]$Version)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$src  = Join-Path $root 'src\WinHealthRepair.ps1'
$dist = Join-Path $root 'dist'
$icon = Join-Path $root 'assets\icon.ico'

$text = [IO.File]::ReadAllText($src)
$versionPattern = "(?m)^\`$AppVersion\s*=\s*'([0-9.]+)'"
$current = [regex]::Match($text, $versionPattern)
if (-not $current.Success) { throw "Could not find the `$AppVersion line in $src" }
if (-not $Version) { $Version = $current.Groups[1].Value }
if ($Version -notmatch '^\d+(\.\d+){1,3}$') { throw "Version must look like 1.2.3, not '$Version'" }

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

# Stamp the version so the window, reports and file properties all match the release
$consoleText = [regex]::Replace($text, $versionPattern, "`$`$AppVersion = '$Version'")

# The windowed build is the same script with two defaults switched: open the GUI, and
# know that there is no console to print to
$guiText = $consoleText.Replace("[string]`$Mode = 'Menu'", "[string]`$Mode = 'Gui'").Replace('$GuiBuild = $false', '$GuiBuild = $true')
if (-not $guiText.Contains("[string]`$Mode = 'Gui'") -or -not $guiText.Contains('$GuiBuild = $true')) {
    throw 'Could not switch the defaults for the windowed build; check the $Mode and $GuiBuild lines in the script.'
}

$utf8Bom = New-Object Text.UTF8Encoding $true
$consoleSrc = Join-Path $dist 'WinHealthRepair.ps1'
$guiSrc = Join-Path $dist 'WinHealthRepair.gui.ps1'
[IO.File]::WriteAllText($consoleSrc, $consoleText, $utf8Bom)
[IO.File]::WriteAllText($guiSrc, $guiText, $utf8Bom)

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
    Invoke-ps2exe @common -inputFile $consoleSrc -outputFile (Join-Path $dist 'WinHealthRepair-Console.exe') -title 'WinHealthRepair (console)'
} finally {
    Remove-Item -LiteralPath $guiSrc -Force -ErrorAction SilentlyContinue
}

$sums = foreach ($name in 'WinHealthRepair.exe', 'WinHealthRepair-Console.exe', 'WinHealthRepair.ps1') {
    '{0}  {1}' -f (Get-FileHash -LiteralPath (Join-Path $dist $name) -Algorithm SHA256).Hash, $name
}
$sums | Set-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt') -Encoding ASCII
Write-Host "Built version $Version in $dist"
$sums | ForEach-Object { Write-Host "  $_" }
