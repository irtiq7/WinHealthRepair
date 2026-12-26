<#
.SYNOPSIS
    WinHealthRepair - diagnose first, then repair Windows safely.

.DESCRIPTION
    Finds out WHY a Windows PC is slow or unstable before changing anything:
      - Disk health: SMART values, storage error events and crashes caused by failed
        disk reads. Tells a failing drive apart from a bad cable or connection.
      - File system state and free space.
      - Performance: disk response times, CPU and memory use, startup programs, user
        folders on slow USB drives, Explorer add-ons and disk power settings.

    Then offers safe fixes, each one shown and confirmed first:
      Clean     removes well-known cache folders only (never documents or settings)
      Optimize  TRIM for SSDs and disk power settings (reversible)
      Startup   turns startup programs on/off the way Task Manager does (reversible)
      Declutter switches off safe background extras: Store apps in the background, news feed,
                suggestions, game recording, usage-data tasks, updater services (reversible)
      Watch     records the graphics card and display every few seconds, straight to disk, and
                flags the card dropping out, display crashes and hardware errors
      Repair    DISM /RestoreHealth + SFC /scannow, held back while the system disk is unsafe
      Undo      reverts every setting this tool changed

    It never runs chkdsk /r, never uninstalls software, never empties the Recycle Bin
    and never restarts the PC.

    -Mode Gui opens a window with the same functions plus a live GPU and power monitor.

.PARAMETER Mode
    Menu (default), Gui, Diagnose, Clean, Optimize, Startup, Declutter, Watch, Train, Repair or Undo.
    Train retrains the anomaly model from Watch's recordings now (Watch also does this on its own).

.PARAMETER Minutes
    Watch: stop after this many minutes (default: run until Ctrl+C or until stopped).

.PARAMETER Quiet
    Watch: print nothing; only write the log and incident files (used for background watching).

.PARAMETER Quick
    Diagnose without the read-only file system check and the 10-second activity sample.

.PARAMETER DryRun
    Show what Clean, Optimize, Startup, Repair or Undo would do without changing anything.

.PARAMETER IncludeCrashDumps
    Clean: also delete crash dump files (MEMORY.DMP, minidumps, app crash reports).

.PARAMETER Yes
    Answer yes to ordinary confirmations, for scripted use. Safety confirmations for an
    unhealthy system disk must still be typed, and crash dumps need -IncludeCrashDumps.

.EXAMPLE
    .\WinHealthRepair.ps1
    Opens the menu.

.EXAMPLE
    .\WinHealthRepair.ps1 -Mode Diagnose

.EXAMPLE
    .\WinHealthRepair.ps1 -Mode Clean -DryRun

.EXAMPLE
    .\WinHealthRepair.ps1 -Mode Gui

.PARAMETER SnapshotDir
    For development: with -Mode Gui, runs a quick check and a clean preview, saves a PNG of
    every tab into this folder and closes the window.

.NOTES
    Requires Windows 10 or 11, Windows PowerShell 5.1 and administrator rights.
    License: MIT.
#>
[CmdletBinding()]
param(
    [ValidateSet('Menu', 'Gui', 'Diagnose', 'Clean', 'Optimize', 'Startup', 'Declutter', 'Watch', 'Train', 'Repair', 'Undo')]
    [string]$Mode = 'Menu',
    [int]$Minutes = 0,
    [switch]$Quiet,
    [switch]$Quick,
    [switch]$DryRun,
    [switch]$IncludeCrashDumps,
    [switch]$Yes,
    [switch]$PauseAtEnd,
    [string]$SnapshotDir
)

# The build sets this to $true for the windowed .exe, which has no console
$GuiBuild = $false

# The engine: settings and every check and fix. The console runs it directly; the window runs
# it again inside background runspaces so the window stays responsive.
$EngineSource = {

$ErrorActionPreference = 'Continue'
$AppName    = 'WinHealthRepair'
$AppVersion = '1.5.0'
$DataDir    = Join-Path $env:ProgramData $AppName
$LogDir     = Join-Path $DataDir 'logs'
$StatePath  = Join-Path $DataDir 'state.json'
$LogPath    = Join-Path $LogDir ('{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))

# Power setting GUIDs are the same in every Windows language
$PwrSubDisk  = '0012ee47-9041-4b5d-9b77-535fba8b1442'   # "Hard disk" settings group
$PwrAhciLpm  = '0b2d69d7-a2a1-449c-9680-f91c70521c60'   # AHCI Link Power Management - HIPM/DIPM
$PwrDiskIdle = '6738e2c4-e8a5-4a42-b16a-e040e769756e'   # Turn off hard disk after (seconds)
$PwrSleepIdle   = '29f6c1db-86da-48c5-9fdb-f2b67b1f44da' # Sleep after (seconds)
$PwrDisplayIdle = '3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e' # Turn off display after (seconds)
$PwrSubPcie     = '501a4d13-42af-4429-9fd1-a8218c268e20' # "PCI Express" settings group
$PwrAspm        = 'ee12f906-d277-404b-b6da-e5fa1a576df5' # Link State Power Management: 0 off, 1 moderate, 2 maximum

# Watch: where it writes, how often, and its optional start-at-sign-in task
$WatchDir      = Join-Path $DataDir 'watch'
$WatchSeconds  = 3
$WatchFields   = 'pstate,power.draw,temperature.gpu,fan.speed,clocks.gr,clocks.mem,utilization.gpu,memory.used,pcie.link.gen.current'
$WatchTaskPath = '\WinHealthRepair\'
$WatchTaskName = 'WinHealthRepair Watch'

# nvidia-smi columns, in the order Get-GpuStatus reads them
$GpuFields = 'index', 'name', 'pstate', 'power.draw', 'power.limit', 'clocks.gr', 'clocks.mem', 'clocks.max.gr', 'clocks.max.mem', 'utilization.gpu', 'temperature.gpu', 'fan.speed', 'memory.used', 'memory.total'

# SMART raw values are 6 bytes; some makers pack extra data into the upper bytes
$SmartRawMask = @{ 9 = [long]4294967295; 188 = [long]65535; 190 = [long]255; 194 = [long]255 }

# Reported for information only - this tool never uninstalls software
$OptimizerPattern = 'Advanced SystemCare|CCleaner|Glary Utilities|Wise Care 365|Ashampoo WinOptimizer|Auslogics BoostSpeed|AVG TuneUp|Avast Cleanup|Restoro|Reimage Repair|Driver Booster|Driver Easy'

# Declutter never offers these: security software, hardware helpers and drivers
$DeclutterSecurity = 'antivirus|anti-virus|defender|security|malware|firewall|endpoint|threat|sentinel|crowdstrike|sophos|eset|kaspersky|norton|symantec|mcafee|bitdefender|avast|webroot|trend micro|vpn'
$DeclutterHardware = 'nvidia|advanced micro devices|\bamd\b|intel|realtek|displaylink|audio|sound|bluetooth|synaptics|logitech|corsair|razer|wacom|printer|scanner|touch|graphics|display|driver|chipset|raid|storage'

# Microsoft usage-data and compatibility tasks that Declutter can switch off
$DeclutterTasks = '\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser',
                  '\Microsoft\Windows\Application Experience\ProgramDataUpdater',
                  '\Microsoft\Windows\Customer Experience Improvement Program\Consolidator',
                  '\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip',
                  '\Microsoft\Windows\Autochk\Proxy',
                  '\Microsoft\Windows\Feedback\Siuf\DmClient',
                  '\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload'

$SyncApps = [ordered]@{ OneDrive = 'OneDrive'; Dropbox = 'Dropbox'; GoogleDriveFS = 'Google Drive'; iCloudDrive = 'iCloud Drive'; MEGAsync = 'MEGA'; pCloud = 'pCloud'; Box = 'Box' }

$Findings        = New-Object System.Collections.Generic.List[object]
$SeverityColor   = @{ OK = 'Green'; Info = 'Gray'; Warn = 'Yellow'; Critical = 'Red' }
$script:Capture  = $null
$script:BusCache = @{}
$script:GuiSync  = $null   # set when running behind the window: questions go to dialogs

#region Output, logging and prompts

function Write-Log([string]$Text) {
    try { Add-Content -LiteralPath $LogPath -Value ('[{0:HH:mm:ss}] {1}' -f (Get-Date), $Text) -Encoding UTF8 -ErrorAction Stop } catch { }
}

function Write-Line([string]$Text = '', [ConsoleColor]$Color = 'Gray') {
    Write-Host $Text -ForegroundColor $Color
    Write-Log $Text
    if ($null -ne $script:Capture) { $script:Capture.Add($Text) }
}

function Write-Section([string]$Title) {
    Write-Line ''
    Write-Line "=== $Title ===" Cyan
}

function Add-Finding {
    param(
        [ValidateSet('OK', 'Info', 'Warn', 'Critical')][string]$Severity,
        [string]$Area,
        [string]$Title,
        [string]$Detail = '',
        [string]$Advice = ''
    )
    $Findings.Add([pscustomobject]@{ Severity = $Severity; Area = $Area; Title = $Title; Detail = $Detail; Advice = $Advice })
    $color = $SeverityColor[$Severity]
    Write-Line ('  [{0,-8}] {1}' -f $Severity.ToUpper(), $Title) $color
    foreach ($line in ($Detail -split "`n")) { if ($line.Trim()) { Write-Line "             $line" DarkGray } }
    if ($Advice -and ($Severity -eq 'Warn' -or $Severity -eq 'Critical')) { Write-Line "             -> $Advice" $color }
}

function Request-GuiInput([string]$Kind, [string]$Text, [string]$Phrase = '') {
    # Behind the window: hand the question to the window's thread and wait for the answer
    $script:GuiSync.Answer = $null
    $script:GuiSync.Prompt = [pscustomobject]@{ Kind = $Kind; Text = $Text; Phrase = $Phrase }
    while ($null -eq $script:GuiSync.Answer) { Start-Sleep -Milliseconds 100 }
    $answer = "$($script:GuiSync.Answer)"
    $script:GuiSync.Answer = $null
    $answer
}

function Confirm-Step([string]$Question) {
    if ($Yes) { Write-Line "$Question [yes, -Yes given]"; return $true }
    if ($script:GuiSync) { $answer = Request-GuiInput 'YesNo' $Question }
    else { $answer = "$(Read-Host "$Question [y/N]")" }
    Write-Log "$Question -> '$answer'"
    return ($answer -match '^\s*y(es)?\s*$')
}

function Confirm-Typed([string]$Question, [string]$Phrase) {
    # For risky steps. -Yes deliberately does not answer this one.
    Write-Line $Question Yellow
    if ($script:GuiSync) { $answer = Request-GuiInput 'Typed' $Question $Phrase }
    else { $answer = "$(Read-Host "Type $Phrase to continue, or press Enter to cancel")" }
    Write-Log "Typed confirmation -> '$answer'"
    return ($answer.Trim() -eq $Phrase)
}

function Format-Size([double]$Bytes) {
    if ($Bytes -ge 1GB) { return '{0:N2} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N0} MB' -f ($Bytes / 1MB) }
    return '{0:N0} KB' -f ($Bytes / 1KB)
}

function Limit-Text([string]$Text, [int]$Max) {
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max - 3) + '...'
}

#endregion

#region System helpers

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SystemExe([string]$Name) {
    $path = Join-Path $env:windir "System32\$Name"
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $native = Join-Path $env:windir "Sysnative\$Name"
        if (Test-Path -LiteralPath $native) { $path = $native }
    }
    $path
}

function Invoke-Native([string]$FilePath, [string]$Arguments, [int]$TimeoutSeconds = 0) {
    # Runs a console program without showing a window (the windowed .exe has no console).
    # With a timeout, a program that hangs (e.g. nvidia-smi on a lost GPU) is killed instead of blocking.
    $psi = New-Object Diagnostics.ProcessStartInfo $FilePath, $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    $stdout = $p.StandardOutput.ReadToEndAsync()
    $stderr = $p.StandardError.ReadToEndAsync()
    if ($TimeoutSeconds -gt 0 -and -not $p.WaitForExit($TimeoutSeconds * 1000)) {
        try { $p.Kill() } catch { }
        return [pscustomobject]@{ ExitCode = -1; Output = ''; Error = ''; TimedOut = $true }
    }
    $p.WaitForExit()
    [pscustomobject]@{ ExitCode = $p.ExitCode; Output = $stdout.Result; Error = $stderr.Result; TimedOut = $false }
}

function Test-PendingReboot {
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Get-TargetUser {
    # When elevated with another account, per-user checks must still look at the signed-in user
    $sid = $null
    $session = (Get-Process -Id $PID).SessionId
    try {
        $explorer = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction Stop |
            Where-Object { $_.SessionId -eq $session } | Select-Object -First 1
        if ($explorer) { $sid = (Invoke-CimMethod -InputObject $explorer -MethodName GetOwnerSid -ErrorAction Stop).Sid }
    } catch { }
    $current = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $sid) { $sid = $current.User.Value }

    $hive = "Registry::HKEY_USERS\$sid"
    $profilePath = (Get-CimInstance Win32_UserProfile -Filter "SID='$sid'" -ErrorAction SilentlyContinue).LocalPath
    if (-not $profilePath) { $profilePath = $env:USERPROFILE }
    $folders = Get-ItemProperty -LiteralPath "$hive\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" -ErrorAction SilentlyContinue
    $pick = { param($Name, $Fallback) if ($folders -and $folders.$Name) { $folders.$Name } else { $Fallback } }

    $temp = $null
    try {
        $raw = (Get-Item -LiteralPath "$hive\Environment" -ErrorAction Stop).GetValue('TEMP', $null, 'DoNotExpandEnvironmentNames')
        if ($raw) { $temp = [Environment]::ExpandEnvironmentVariables(($raw -replace '%USERPROFILE%', $profilePath)) }
    } catch { }
    if (-not $temp) { $temp = Join-Path $profilePath 'AppData\Local\Temp' }

    $name = $sid
    try { $name = (New-Object Security.Principal.SecurityIdentifier $sid).Translate([Security.Principal.NTAccount]).Value } catch { }

    $localAppData = & $pick 'Local AppData' (Join-Path $profilePath 'AppData\Local')
    $appData      = & $pick 'AppData' (Join-Path $profilePath 'AppData\Roaming')
    $desktop      = & $pick 'Desktop' (Join-Path $profilePath 'Desktop')
    $documents    = & $pick 'Personal' (Join-Path $profilePath 'Documents')
    $startup      = & $pick 'Startup' (Join-Path $appData 'Microsoft\Windows\Start Menu\Programs\Startup')
    [pscustomobject]@{
        Sid = $sid; Name = $name; IsSelf = ($sid -eq $current.User.Value); Hive = $hive; Profile = $profilePath
        LocalAppData = $localAppData; AppData = $appData; Desktop = $desktop; Documents = $documents; Startup = $startup; Temp = $temp
    }
}

function Get-DriveBus([string]$Path) {
    # Which physical disk (bus and media type) holds a path, e.g. to spot folders on USB drives
    if ($Path -notmatch '^([A-Za-z]):') { return $null }
    $letter = $Matches[1].ToUpper()
    if ($script:BusCache.ContainsKey($letter)) { return $script:BusCache[$letter] }
    $info = $null
    try {
        $part = Get-Partition -DriveLetter $letter -ErrorAction Stop
        $pd = Get-PhysicalDisk -ErrorAction Stop | Where-Object { $_.DeviceId -eq "$($part.DiskNumber)" } | Select-Object -First 1
        if ($pd) { $info = [pscustomobject]@{ Bus = "$($pd.BusType)"; Media = "$($pd.MediaType)"; Model = "$($pd.FriendlyName)".Trim() } }
    } catch { }
    $script:BusCache[$letter] = $info
    $info
}

function Get-InstalledPrograms($User) {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
            "$($User.Hive)\Software\Microsoft\Windows\CurrentVersion\Uninstall"
    foreach ($k in $keys) {
        Get-ChildItem -LiteralPath $k -ErrorAction SilentlyContinue | ForEach-Object { $_.GetValue('DisplayName') } | Where-Object { $_ }
    }
}

function Open-RegKey([string]$Path) {
    # Writable key for 'HKLM:\...' or 'Registry::HKEY_USERS\...' paths, created if missing
    if ($Path -match '^HKLM:\\(.+)$') { return [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($Matches[1]) }
    if ($Path -match '^Registry::HKEY_USERS\\(.+)$') { return [Microsoft.Win32.Registry]::Users.CreateSubKey($Matches[1]) }
    throw "Unsupported registry path: $Path"
}

function Get-ActiveScheme {
    $out = ''
    try { $out = (Invoke-Native (Get-SystemExe 'powercfg.exe') '/getactivescheme').Output } catch { }
    if ("$out" -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { return $Matches[1].ToLower() }
    $null
}

function Get-PowerValue([string]$Scheme, [string]$Setting) {
    # AC value of a power setting, read through WMI so it works in any language
    $id = "Microsoft:PowerSettingDataIndex\{$Scheme}\AC\{$Setting}"
    $row = Get-CimInstance -Namespace 'root\cimv2\power' -ClassName Win32_PowerSettingDataIndex -Filter "InstanceID LIKE '%$Setting%'" -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceID -eq $id } | Select-Object -First 1
    if ($row) { return [int]$row.SettingIndexValue }
    $null
}

#endregion

#region State: undo history and SMART baselines

function Get-State {
    $loaded = $null
    if (Test-Path -LiteralPath $StatePath) {
        try { $loaded = Get-Content -LiteralPath $StatePath -Raw -ErrorAction Stop | ConvertFrom-Json }
        catch { Write-Line "  Could not read $StatePath - starting with an empty history." Yellow }
    }
    $baselines = @(); $changes = @()
    if ($loaded) {
        if ($loaded.PSObject.Properties['Baselines']) { $baselines = @($loaded.Baselines | Where-Object { $_ }) }
        if ($loaded.PSObject.Properties['Changes']) { $changes = @($loaded.Changes | Where-Object { $_ }) }
    }
    [pscustomobject]@{ Baselines = $baselines; Changes = $changes }
}

function Save-State {
    try { $script:AppState | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $StatePath -Encoding UTF8 -ErrorAction Stop }
    catch { Write-Line "  Could not save $StatePath : $($_.Exception.Message)" Yellow }
}

function Add-Change([hashtable]$Change) {
    # Reload first: the window and its background tasks may both have written changes
    $script:AppState = Get-State
    $Change['Date'] = (Get-Date).ToString('yyyy-MM-dd HH:mm')
    $script:AppState.Changes = @($script:AppState.Changes) + [pscustomobject]$Change
    Save-State
}

function Get-Baseline([string]$Serial) {
    if (-not $Serial) { return $null }
    @($script:AppState.Baselines) | Where-Object { $_.Serial -eq $Serial } | Select-Object -First 1
}

function Set-Baseline($Disk) {
    if (-not $Disk.HasSmart -or -not $Disk.Serial) { return }
    $r = $Disk.SmartRaw
    $entry = [pscustomobject]@{ Serial = $Disk.Serial; Model = $Disk.Model; Crc = $r[199]; Realloc = $r[5]; Pending = $r[197]; Date = (Get-Date).ToString('yyyy-MM-dd HH:mm') }
    $script:AppState.Baselines = @(@($script:AppState.Baselines) | Where-Object { $_.Serial -ne $Disk.Serial }) + $entry
}

#endregion

#region Disk health

function ConvertFrom-SmartBytes([byte[]]$Bytes) {
    # ATA SMART table: 2-byte header, then 30 entries of 12 bytes. Anything after is padding.
    $seen = @{}
    for ($n = 0; $n -lt 30; $n++) {
        $i = 2 + 12 * $n
        if ($i + 11 -ge $Bytes.Count) { break }
        $id = [int]$Bytes[$i]
        if ($id -eq 0 -or $seen.ContainsKey($id)) { continue }
        $seen[$id] = $true
        $raw = [long]0
        for ($b = 10; $b -ge 5; $b--) { $raw = $raw * 256 + [long]$Bytes[$i + $b] }
        [pscustomobject]@{ Id = $id; Current = [int]$Bytes[$i + 3]; Worst = [int]$Bytes[$i + 4]; Raw = $raw }
    }
}

function Get-SmartTable {
    # SMART data keyed by PNP device ID. Works for most SATA drives; USB and many NVMe drives are not exposed.
    $table = @{}
    $ns = 'root\wmi'
    try {
        foreach ($d in Get-CimInstance -Namespace $ns -ClassName MSStorageDriver_FailurePredictData -ErrorAction Stop) {
            $key = ($d.InstanceName -replace '_\d+$', '').ToUpper()
            $table[$key] = [pscustomobject]@{ Attributes = @(ConvertFrom-SmartBytes $d.VendorSpecific); Thresholds = @{}; PredictFailure = $false }
        }
        foreach ($t in Get-CimInstance -Namespace $ns -ClassName MSStorageDriver_FailurePredictThresholds -ErrorAction SilentlyContinue) {
            $key = ($t.InstanceName -replace '_\d+$', '').ToUpper()
            if (-not $table.ContainsKey($key)) { continue }
            $v = $t.VendorSpecific
            for ($n = 0; $n -lt 30; $n++) {
                $i = 2 + 12 * $n
                if ($i + 1 -ge $v.Count) { break }
                $id = [int]$v[$i]
                if ($id -and -not $table[$key].Thresholds.ContainsKey($id)) { $table[$key].Thresholds[$id] = [int]$v[$i + 1] }
            }
        }
        foreach ($s in Get-CimInstance -Namespace $ns -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue) {
            $key = ($s.InstanceName -replace '_\d+$', '').ToUpper()
            if ($table.ContainsKey($key)) { $table[$key].PredictFailure = [bool]$s.PredictFailure }
        }
    } catch { }
    $table
}

function Get-DiskInventory {
    $smart = Get-SmartTable
    $win32 = @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue)
    $list = @()
    foreach ($pd in @(Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
        $num = -1
        if (-not [int]::TryParse("$($pd.DeviceId)", [ref]$num)) { continue }
        $wd = $win32 | Where-Object { $_.Index -eq $num } | Select-Object -First 1
        $rel = $null
        try { $rel = $pd | Get-StorageReliabilityCounter -ErrorAction Stop } catch { }
        $s = $null
        if ($wd -and $wd.PNPDeviceID) { $s = $smart[$wd.PNPDeviceID.ToUpper()] }

        $raw = @{}; $tripped = @()
        if ($s) {
            foreach ($a in $s.Attributes) {
                $mask = [long]4294967295
                if ($SmartRawMask.ContainsKey($a.Id)) { $mask = $SmartRawMask[$a.Id] }
                $raw[$a.Id] = $a.Raw -band $mask
                $t = $s.Thresholds[$a.Id]
                if ($t -and $a.Current -gt 0 -and $a.Current -le $t) { $tripped += "attribute $($a.Id) ($($a.Current) <= $t)" }
            }
        }
        $serial = "$($pd.SerialNumber)".Trim()
        if (-not $serial -and $wd) { $serial = "$($wd.SerialNumber)".Trim() }
        $letters = @(Get-Partition -DiskNumber $num -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | ForEach-Object { "$($_.DriveLetter):" })
        $media = "$($pd.MediaType)"
        $bus = "$($pd.BusType)"
        $wear = $null; $temp = $null; $readUnc = $null
        if ($rel) { $wear = $rel.Wear; $temp = $rel.Temperature; $readUnc = $rel.ReadErrorsUncorrected }
        $list += [pscustomobject]@{
            Number = $num; Model = "$($pd.FriendlyName)".Trim(); Serial = $serial; Media = $media; Bus = $bus
            IsSsd = ($media -eq 'SSD' -or $bus -eq 'NVMe'); SizeGB = [math]::Round($pd.Size / 1GB)
            Health = "$($pd.HealthStatus)"; Letters = $letters; IsSystem = ($letters -contains $env:SystemDrive)
            HasSmart = [bool]$s; SmartRaw = $raw; Tripped = $tripped; PredictFailure = [bool]($s -and $s.PredictFailure)
            Wear = $wear; TempC = $temp; ReadErrorsUncorrected = $readUnc
        }
    }
    $list | Sort-Object Number
}

function Get-StorageEvents([int]$Days = 30) {
    # Event properties are used instead of message text so this works in any Windows language
    $since = (Get-Date).AddDays(-$Days)
    $dayAgo = (Get-Date).AddDays(-1)
    $perDisk = @{}
    $diskEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'disk'; Id = 7, 11, 51, 153; StartTime = $since } -MaxEvents 20000 -ErrorAction SilentlyContinue)
    foreach ($e in $diskEvents) {
        if ($e.Properties.Count -lt 1 -or "$($e.Properties[0].Value)" -notmatch 'Harddisk(\d+)') { continue }
        $num = [int]$Matches[1]
        if (-not $perDisk.ContainsKey($num)) {
            $perDisk[$num] = [pscustomobject]@{ Retries = 0; BadBlocks = 0; Paging = 0; Controller = 0; Last24h = 0; Lbas = @{}; Last = $e.TimeCreated }
        }
        $s = $perDisk[$num]
        if ($e.TimeCreated -gt $s.Last) { $s.Last = $e.TimeCreated }
        switch ($e.Id) {
            153 { $s.Retries++; if ($e.Properties.Count -ge 2) { $s.Lbas["$($e.Properties[1].Value)"] = $true } }
            7   { $s.BadBlocks++ }
            51  { $s.Paging++ }
            11  { $s.Controller++ }
        }
        if ($e.TimeCreated -gt $dayAgo) { $s.Last24h++ }
    }

    # Event 129: the storage driver had to reset a drive that stopped responding
    $resets = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 129; StartTime = $since } -MaxEvents 5000 -ErrorAction SilentlyContinue |
        Where-Object { $_.ProviderName -match '^(stor|iaStor|amd|nvme|secnvme|LSI|mega)' })

    $ntfs = @()
    foreach ($provider in 'Ntfs', 'Microsoft-Windows-Ntfs') {
        $ntfs += @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = $provider; Id = 55, 98, 137; Level = 1, 2, 3; StartTime = $since } -ErrorAction SilentlyContinue |
            ForEach-Object {
                $drive = ''
                try {
                    $field = ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -eq 'DriveName' } | Select-Object -First 1
                    if ($field) { $drive = "$($field.'#text')" }
                } catch { }
                if (-not $drive) { foreach ($p in $_.Properties) { if ("$($p.Value)" -match '^[A-Za-z]:$') { $drive = "$($p.Value)"; break } } }
                [pscustomobject]@{ Time = $_.TimeCreated; Drive = $drive.ToUpper(); Text = (($_.Message -split "`n")[0]).Trim() }
            })
    }

    # Bugchecks 0x7A/0x77/0xF4, or any bugcheck carrying an in-page / device I/O status, mean Windows
    # could not read its own files from disk
    $bugchecks = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001; StartTime = $since } -ErrorAction SilentlyContinue |
        ForEach-Object {
            $code = "$($_.Properties[0].Value)"
            $storage = ($code -match '^0x0000007[a7]|^0x000000f4') -or ($code -match 'c0000006|c000009c|c000009d|c000016a|c0000185|c000000e')
            [pscustomobject]@{ Time = $_.TimeCreated; Code = $code; Storage = $storage }
        })

    $unexpected = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'EventLog'; Id = 6008; StartTime = $since } -ErrorAction SilentlyContinue)

    [pscustomobject]@{
        Days = $Days; PerDisk = $perDisk; Resets = $resets.Count; ResetsLast24h = @($resets | Where-Object { $_.TimeCreated -gt $dayAgo }).Count
        Ntfs = $ntfs; Bugchecks = $bugchecks; Unexpected = $unexpected.Count
    }
}

function Get-DiskAssessment($Disk, $Events, $Baseline) {
    # Separates "the drive itself is failing" (Media) from "data is getting corrupted on the way" (Connection)
    $reasons = New-Object System.Collections.Generic.List[string]
    $media = 'OK'
    $link = $false
    $r = $Disk.SmartRaw
    $ev = $Events.PerDisk[$Disk.Number]

    if ($Disk.PredictFailure) { $media = 'Critical'; $reasons.Add('The drive predicts its own failure (SMART status).') }
    if ($Disk.Health -eq 'Unhealthy') { $media = 'Critical'; $reasons.Add('Windows reports this drive as Unhealthy.') }
    if ($Disk.Tripped.Count -gt 0) { $media = 'Critical'; $reasons.Add("SMART values below the maker's failure threshold: $($Disk.Tripped -join '; ').") }
    if ($r[197] -gt 0) { $media = 'Critical'; $reasons.Add("$($r[197]) unreadable sector(s) waiting to be replaced (SMART 197).") }
    if ($r[198] -gt 0) { $media = 'Critical'; $reasons.Add("$($r[198]) uncorrectable sector(s) found by the drive's own scan (SMART 198).") }
    if ($ev -and $ev.BadBlocks -gt 0) { $media = 'Critical'; $reasons.Add("Windows logged $($ev.BadBlocks) bad-block error(s) in the last $($Events.Days) days.") }
    if ($r[5] -gt 0) {
        if ($Baseline -and $r[5] -gt [long]$Baseline.Realloc) {
            $media = 'Critical'; $reasons.Add("Reallocated sectors grew from $($Baseline.Realloc) to $($r[5]) since $($Baseline.Date).")
        } else {
            if ($media -eq 'OK') { $media = 'Warn' }
            $reasons.Add("$($r[5]) reallocated sector(s): the drive has started using its spare area (SMART 5).")
        }
    }
    if ($r[187] -gt 0) { if ($media -eq 'OK') { $media = 'Warn' }; $reasons.Add("$($r[187]) read error(s) the drive could not correct (SMART 187).") }
    if ($Disk.ReadErrorsUncorrected -gt 0) { if ($media -eq 'OK') { $media = 'Warn' }; $reasons.Add("$($Disk.ReadErrorsUncorrected) uncorrected read error(s) reported by the drive.") }
    if ($Disk.Wear -ge 90) { if ($media -eq 'OK') { $media = 'Warn' }; $reasons.Add("$($Disk.Wear)% of the rated write endurance is used.") }

    $crc = $r[199]
    if ($Baseline -and $null -ne $crc -and $null -ne $Baseline.Crc -and $crc -lt [long]$Baseline.Crc) {
        $reasons.Add("Cable/connection error count (SMART 199) is lower than at the last check ($($Baseline.Crc) on $($Baseline.Date)): this drive resets it, so watch the retry count instead.")
    } elseif ($crc -gt 0) {
        if ($Baseline -and $null -ne $Baseline.Crc -and $crc -gt [long]$Baseline.Crc) {
            $link = $true
            $reasons.Add("Cable/connection errors (SMART 199) grew from $($Baseline.Crc) to $crc since $($Baseline.Date).")
        } elseif ($crc -ge 10) {
            $reasons.Add("$crc cable/connection error(s) over the drive's lifetime (SMART 199). If this number keeps growing, the cable or port is faulty.")
            if ($ev -and $ev.Retries -gt 0) { $link = $true }
        }
    }

    $pattern = ''
    if ($ev -and $ev.Retries -gt 0) {
        $distinct = $ev.Lbas.Count
        $scattered = ($distinct -ge 20 -and ($distinct / $ev.Retries) -ge 0.5)
        if ($scattered) { $pattern = 'spread across the whole disk, which points to the connection or controller' }
        else { $pattern = 'concentrated in a few places, which points to a damaged area of the disk' }
        $reasons.Add("Windows retried $($ev.Retries) disk operation(s) in the last $($Events.Days) days ($($ev.Last24h) in the last 24 h, latest $($ev.Last.ToString('yyyy-MM-dd HH:mm'))), at $distinct location(s) - $pattern.")
        if ($scattered -and $media -ne 'Critical') { $link = $true }
        elseif (-not $scattered -and $media -eq 'OK') { $media = 'Warn' }
    }
    if ($ev -and ($ev.Paging + $ev.Controller) -gt 0) {
        $reasons.Add("$($ev.Paging) paging error(s) and $($ev.Controller) controller error(s) logged.")
        if ($media -ne 'Critical') { $link = $true }
    }

    $level = 'OK'; $kind = 'None'; $advice = ''
    if ($media -eq 'Critical') {
        $level = 'Critical'; $kind = 'Media'
        $advice = 'Back up your files now and plan to replace this drive. Avoid chkdsk /r and other full-disk scans until the backup is done.'
    } elseif ($link) {
        $level = 'Warn'; $kind = 'Connection'
        $advice = switch ($Disk.Bus) {
            'NVMe'  { 'Reseat the NVMe drive in its slot and update the drive firmware and the chipset/storage drivers.' }
            'USB'   { 'Use a different USB cable and a rear USB port without a hub, and make sure the drive gets enough power.' }
            default { 'Shut down, replace the SATA data cable, plug it into a different SATA port and reseat the power connector. Run Diagnose again later: the error count should stop growing.' }
        }
        if ($Disk.IsSystem -and @($Events.Bugchecks | Where-Object { $_.Storage }).Count -gt 0) { $level = 'Critical' }
    } elseif ($media -eq 'Warn') {
        $level = 'Warn'; $kind = 'Media'
        $advice = 'Keep a current backup and run Diagnose again every month; replace the drive if these numbers grow.'
    }
    [pscustomobject]@{ Level = $level; Kind = $kind; Reasons = $reasons; Advice = $advice }
}

function Format-SmartFacts($Raw) {
    $pairs = @(@(5, 'reallocated'), @(197, 'pending'), @(198, 'offline uncorrectable'), @(187, 'reported uncorrectable'), @(199, 'CRC (cable) errors'), @(9, 'power-on hours'))
    $parts = foreach ($p in $pairs) { if ($Raw.ContainsKey($p[0])) { '{0} {1}' -f $p[1], $Raw[$p[0]] } }
    'SMART: ' + ($parts -join ', ')
}

function Test-FileSystem {
    # Read-only chkdsk. The exit code is used (0 or 2 = no errors) so this works in any language.
    $code = (Invoke-Native (Get-SystemExe 'chkdsk.exe') $env:SystemDrive).ExitCode
    $dirty = (Get-CimInstance Win32_Volume -Filter "DriveLetter='$env:SystemDrive'" -ErrorAction SilentlyContinue).DirtyBitSet
    (($code -eq 0 -or $code -eq 2) -and -not $dirty)
}

#endregion

#region Performance sampling

function Get-CounterDelta($Before, $After) {
    $d = [double]$After - [double]$Before
    if ($d -lt 0) { $d += 4294967296 }   # 32-bit counter wrapped around
    $d
}

function Measure-Activity([int]$Seconds = 10) {
    # Raw performance data instead of Get-Counter: counter names are translated on non-English Windows
    $cores = [Environment]::ProcessorCount
    $cpuBefore = @{}
    foreach ($p in Get-Process) { try { $cpuBefore[$p.Id] = $p.TotalProcessorTime.TotalMilliseconds } catch { } }
    $diskBefore = @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne '_Total' })
    Start-Sleep -Seconds $Seconds
    $diskAfter = @(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne '_Total' })

    $usage = @{}
    foreach ($p in Get-Process) {
        if ($p.Id -eq 0 -or -not $cpuBefore.ContainsKey($p.Id)) { continue }
        try { $ms = $p.TotalProcessorTime.TotalMilliseconds - $cpuBefore[$p.Id] } catch { continue }
        $usage[$p.ProcessName] = [double]$usage[$p.ProcessName] + $ms
    }
    $cpu = @($usage.GetEnumerator() | ForEach-Object {
        [pscustomobject]@{ Name = $_.Key; Percent = [math]::Round($_.Value / ($Seconds * 1000 * $cores) * 100, 1) }
    } | Sort-Object Percent -Descending)

    $disks = foreach ($b in $diskAfter) {
        $a = $diskBefore | Where-Object { $_.Name -eq $b.Name } | Select-Object -First 1
        $num = 0
        if (-not $a -or -not [int]::TryParse(($b.Name -split ' ')[0], [ref]$num)) { continue }
        $f = [double]$b.Frequency_PerfTime
        $reads = Get-CounterDelta $a.AvgDisksecPerRead_Base $b.AvgDisksecPerRead_Base
        $writes = Get-CounterDelta $a.AvgDisksecPerWrite_Base $b.AvgDisksecPerWrite_Base
        $readMs = 0; $writeMs = 0
        if ($reads -gt 0) { $readMs = (Get-CounterDelta $a.AvgDisksecPerRead $b.AvgDisksecPerRead) / $f / $reads * 1000 }
        if ($writes -gt 0) { $writeMs = (Get-CounterDelta $a.AvgDisksecPerWrite $b.AvgDisksecPerWrite) / $f / $writes * 1000 }
        $idleBase = [double]$b.PercentIdleTime_Base - [double]$a.PercentIdleTime_Base
        $busy = 0
        if ($idleBase -gt 0) { $busy = 100 - [math]::Min(100, ([double]$b.PercentIdleTime - [double]$a.PercentIdleTime) / $idleBase * 100) }
        [pscustomobject]@{ Number = $num; Reads = $reads; Writes = $writes; ReadMs = $readMs; WriteMs = $writeMs; BusyPct = [math]::Max(0, $busy) }
    }
    [pscustomobject]@{ Cpu = $cpu; Disks = @($disks) }
}

#endregion

#region GPU

function Get-NvidiaSmi {
    foreach ($p in @((Join-Path $env:windir 'System32\nvidia-smi.exe'), (Join-Path $env:ProgramFiles 'NVIDIA Corporation\NVSMI\nvidia-smi.exe'))) {
        if (Test-Path -LiteralPath $p) { return $p }
    }
    $null
}

function ConvertTo-Number([string]$Text) {
    $v = 0.0
    if ([double]::TryParse("$Text".Trim(), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$v)) { return $v }
    $null
}

function Get-GpuStatus {
    # One reading per NVIDIA GPU from nvidia-smi, which is installed with the NVIDIA driver.
    # Other GPUs return nothing here; their load still comes from Get-GpuProcessUsage.
    $smi = Get-NvidiaSmi
    if (-not $smi) { return }
    try { $out = (Invoke-Native $smi ('--query-gpu=' + ($GpuFields -join ',') + ' --format=csv,noheader,nounits')).Output } catch { return }
    foreach ($line in ($out -split "`r?`n")) {
        $c = @($line -split ',\s*')
        if ($c.Count -lt $GpuFields.Count) { continue }
        [pscustomobject]@{
            Index = [int](ConvertTo-Number $c[0]); Name = $c[1].Trim(); PState = $c[2].Trim()
            PowerW = ConvertTo-Number $c[3]; LimitW = ConvertTo-Number $c[4]
            CoreMHz = ConvertTo-Number $c[5]; MemMHz = ConvertTo-Number $c[6]
            MaxCoreMHz = ConvertTo-Number $c[7]; MaxMemMHz = ConvertTo-Number $c[8]
            Util = ConvertTo-Number $c[9]; TempC = ConvertTo-Number $c[10]; FanPct = ConvertTo-Number $c[11]
            VramUsedMB = ConvertTo-Number $c[12]; VramTotalMB = ConvertTo-Number $c[13]
        }
    }
}

function Get-GpuEngineSnapshot {
    # Windows' own per-process GPU counters (the same data Task Manager shows); any GPU vendor
    @(Get-CimInstance Win32_PerfRawData_GPUPerformanceCounters_GPUEngine -ErrorAction SilentlyContinue |
        Select-Object Name, UtilizationPercentage, Timestamp_Sys100NS)
}

function Get-GpuProcessUsage($Before, $After) {
    # Load per process between two snapshots; a process counts with its busiest engine (3D, video, copy...)
    $prev = @{}
    foreach ($a in $Before) { $prev[$a.Name] = $a }
    $perEngine = @{}
    $perType = @{}
    foreach ($b in $After) {
        $a = $prev[$b.Name]
        if (-not $a -or $b.Name -notmatch '^pid_(\d+)_.*_engtype_(.+)$') { continue }
        $dt = [double]$b.Timestamp_Sys100NS - [double]$a.Timestamp_Sys100NS
        if ($dt -le 0) { continue }
        $pct = ([double]$b.UtilizationPercentage - [double]$a.UtilizationPercentage) / $dt * 100
        if ($pct -le 0) { continue }
        $key = "$($Matches[1])|$($Matches[2])"
        $perEngine[$key] = [double]$perEngine[$key] + $pct
        $perType[$Matches[2]] = [double]$perType[$Matches[2]] + $pct
    }
    $byProcess = @{}
    foreach ($k in $perEngine.Keys) {
        $procId, $engine = $k -split '\|', 2
        $v = $perEngine[$k]
        if (-not $byProcess.ContainsKey($procId) -or $v -gt $byProcess[$procId].Percent) {
            $byProcess[$procId] = [pscustomobject]@{ Pid = [int]$procId; Engine = $engine; Percent = [math]::Round($v, 1); Name = $null }
        }
    }
    $names = @{}
    foreach ($p in Get-Process) { $names[$p.Id] = $p.ProcessName }
    $list = @($byProcess.Values | Sort-Object Percent -Descending | Select-Object -First 8)
    foreach ($item in $list) { $item.Name = $names[$item.Pid] }
    $overall = 0.0
    foreach ($v in $perType.Values) { if ($v -gt $overall) { $overall = $v } }
    [pscustomobject]@{ Overall = [math]::Min(100, [math]::Round($overall, 1)); Processes = $list }
}

function Get-GpuIdleVerdict($Readings) {
    # Is the card dropping to its low-power state when there is little to do?
    $s = @($Readings | Where-Object { $_ })
    if (-not $s.Count) { return $null }
    $name = $s[0].Name
    $avgW = ($s | Measure-Object PowerW -Average).Average
    $avgUtil = ($s | Measure-Object Util -Average).Average
    $highState = @($s | Where-Object { $_.PState -match '^P[0-3]$' }).Count
    $memHigh = @($s | Where-Object { $_.MaxMemMHz -and $_.MemMHz -ge 0.8 * $_.MaxMemMHz }).Count
    $states = ($s | Group-Object PState | Sort-Object Count -Descending | ForEach-Object { $_.Name }) -join '/'
    $detail = '{0:N1} W on average (limit {1:N0} W), {2:N0}% load, power state {3}, memory clock {4:N0} of {5:N0} MHz.' -f `
        $avgW, $s[0].LimitW, $avgUtil, $states, ($s | Measure-Object MemMHz -Average).Average, $s[0].MaxMemMHz
    if ($avgUtil -ge 20) {
        return [pscustomobject]@{ Severity = 'Info'; Title = "$name is busy ($([int]$avgUtil)% load)"; Advice = ''
            Detail = "$detail`nA program is using the graphics card; the GPU monitor in the window shows which one." }
    }
    if ($highState -gt $s.Count / 2 -or $memHigh -gt $s.Count / 2) {
        return [pscustomobject]@{ Severity = 'Warn'; Title = "$name does not drop to its idle power state"; Detail = $detail
            Advice = 'Common causes: several monitors with different refresh rates or resolutions keep the memory clock at maximum; NVIDIA Control Panel > Manage 3D settings > Power management mode is set to "Prefer maximum performance" (use "Normal"); or a program keeps the card awake (see the GPU monitor).' }
    }
    [pscustomobject]@{ Severity = 'OK'; Title = ('{0} idles correctly ({1:N1} W)' -f $name, $avgW); Advice = ''
        Detail = "$detail`nDesktop graphics cards typically draw about 10-30 W at idle; more screens need a little more." }
}

#endregion

#region Watch

function Test-DiscreteGpu {
    # An NVIDIA or AMD graphics card on the PCI Express bus
    [bool](@(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.PNPDeviceID -match '^PCI\\VEN_(10DE|1002)' }).Count)
}

function New-DurableWriter([string]$Path) {
    # Every line goes straight to disk (write-through), so it survives a freeze or a forced power-off
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite, 4096, [IO.FileOptions]::WriteThrough)
    [pscustomobject]@{ Stream = $fs; Writer = (New-Object IO.StreamWriter($fs)) }
}

function Write-Durable($Target, [string]$Line) {
    $Target.Writer.WriteLine($Line)
    $Target.Writer.Flush()
    $Target.Stream.Flush($true)
}

function Get-WatchIncidents([int]$Days = 30) {
    $file = Join-Path $WatchDir 'incidents.jsonl'
    if (-not (Test-Path -LiteralPath $file)) { return }
    $since = (Get-Date).AddDays(-$Days)
    foreach ($line in @(Get-Content -LiteralPath $file -ErrorAction SilentlyContinue)) {
        try {
            $i = $line | ConvertFrom-Json
            if ([datetime]$i.Time -gt $since) { $i }
        } catch { }
    }
}

function Get-WatchStatus {
    $status = [pscustomobject]@{ Running = $false; Pid = 0; Log = ''; Started = ''; AtLogon = $false; Incidents = @() }
    $pidFile = Join-Path $WatchDir 'watch.pid'
    $lines = @(Get-Content -LiteralPath $pidFile -ErrorAction SilentlyContinue)
    if ($lines.Count -ge 3) {
        $status.Pid = [int]$lines[0]; $status.Log = $lines[1]; $status.Started = $lines[2]
        $p = Get-Process -Id $status.Pid -ErrorAction SilentlyContinue
        $status.Running = [bool]($p -and $p.ProcessName -match 'powershell|WinHealthRepair')
    }
    $status.AtLogon = [bool](Get-ScheduledTask -TaskPath $WatchTaskPath -TaskName $WatchTaskName -ErrorAction SilentlyContinue)
    $status.Incidents = @(Get-WatchIncidents)
    $status
}

function Get-WatchEvents([datetime]$Since) {
    # Display and hardware trouble logged since $Since, as incidents
    $found = @()
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Dwminit'; StartTime = $Since } -ErrorAction SilentlyContinue)) {
        $found += [pscustomobject]@{ Key = "A$($e.RecordId)"; Type = 'DesktopCrash'; Detail = "Windows' desktop (dwm.exe) crashed and was restarted." }
    }
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Display'; Id = 4101; StartTime = $Since } -ErrorAction SilentlyContinue)) {
        $found += [pscustomobject]@{ Key = "S$($e.RecordId)"; Type = 'DriverReset'; Detail = 'The graphics driver stopped responding and was reset.' }
    }
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'nvlddmkm'; Level = 1, 2, 3; StartTime = $Since } -ErrorAction SilentlyContinue)) {
        $found += [pscustomobject]@{ Key = "S$($e.RecordId)"; Type = 'GpuDriverError'; Detail = "NVIDIA driver error (event $($e.Id))." }
    }
    foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WHEA-Logger'; StartTime = $Since } -ErrorAction SilentlyContinue)) {
        $found += [pscustomobject]@{ Key = "S$($e.RecordId)"; Type = 'HardwareError'; Detail = "Hardware error reported (WHEA event $($e.Id))." }
    }
    $found
}

function Invoke-Watch {
    # Records the graphics card, CPU and memory every few seconds. Each line goes straight to disk,
    # so the last seconds before a freeze or forced power-off survive. Flags incidents: the graphics
    # card disappearing or coming back, desktop and driver crashes, hardware errors, overheating.
    New-Item -ItemType Directory -Path $WatchDir -Force | Out-Null
    $logPath = Join-Path $WatchDir ('watch-{0:yyyyMMdd-HHmmss}.csv' -f (Get-Date))
    Set-Content -LiteralPath (Join-Path $WatchDir 'watch.pid') -Value @($PID, $logPath, (Get-Date).ToString('s'))
    Get-ChildItem -LiteralPath $WatchDir -Filter 'watch-*.csv' | Sort-Object LastWriteTime -Descending | Select-Object -Skip 10 | Remove-Item -Force -ErrorAction SilentlyContinue

    $log = New-DurableWriter $logPath
    $incidents = New-DurableWriter (Join-Path $WatchDir 'incidents.jsonl')
    Write-Durable $log 'time,gpu_state,power_w,temp_c,fan_pct,core_mhz,mem_mhz,gpu_load,vram_mb,pcie_gen,cpu_pct,ram_free_gb,dwm_mb,top_gpu'
    $recent = New-Object System.Collections.Generic.Queue[string]
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $smi = Get-NvidiaSmi
    $sawGpu = $false
    $gpuLost = $false
    $seen = @{}
    $lastOfType = @{}
    $eventsSince = Get-Date
    $engines = Get-GpuEngineSnapshot
    $tick = 0
    $dwm = ''
    $top = ''
    $end = [datetime]::MaxValue
    if ($Minutes -gt 0) { $end = (Get-Date).AddMinutes($Minutes) }
    # The anomaly model learns this PC's normal readings from earlier recordings
    $model = $null
    try { $model = Update-AnomalyModel } catch { Write-Log "Anomaly model: $_" }
    $unusualRun = 0
    $anomalyFile = Join-Path $WatchDir 'anomaly.json'

    $say = { param([string]$Text, [string]$Color = 'Gray') if (-not $Quiet) { Write-Line $Text $Color } }
    $incident = {
        param([string]$Type, [string]$Detail)
        # A storm of the same incident is recorded once per 5 minutes
        if ($lastOfType.ContainsKey($Type) -and ((Get-Date) - $lastOfType[$Type]).TotalMinutes -lt 5) { return }
        $lastOfType[$Type] = Get-Date
        $entry = [pscustomobject]@{ Time = (Get-Date).ToString('s'); Type = $Type; Detail = $Detail; Log = $logPath; Before = @($recent.ToArray()) }
        Write-Durable $incidents ($entry | ConvertTo-Json -Compress -Depth 3)
        Write-Log "Watch incident: $Type - $Detail"
        & $say ('  {0}  INCIDENT: {1}' -f (Get-Date -Format 'HH:mm:ss'), $Detail) 'Red'
    }

    & $say "Watching the graphics card and display every $WatchSeconds seconds." Cyan
    & $say "Log: $logPath" DarkGray
    if ($model) { & $say "Anomaly model: learned normal from $($model.Info.Samples) readings ($(([datetime]$model.Info.Trained).ToString('yyyy-MM-dd')))." DarkGray }
    else { & $say "Anomaly model: still learning (needs about 2 hours of Watch recordings)." DarkGray }
    if (-not $smi) { & $say 'No NVIDIA card found: recording CPU, memory, GPU load and display crashes only.' DarkGray }
    if ($Minutes -le 0) { & $say 'Press Ctrl+C to stop.' DarkGray }
    try {
        while ((Get-Date) -lt $end) {
            $gpu = 'n/a,,,,,,,,'
            if ($smi) {
                $r = Invoke-Native $smi "--query-gpu=$WatchFields --format=csv,noheader,nounits" -TimeoutSeconds 10
                $first = @("$($r.Output)" -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -First 1
                if (-not $r.TimedOut -and $r.ExitCode -eq 0 -and $first -and $first -notmatch 'No devices|lost|Unable') {
                    $gpu = $first -replace '\s', ''
                    if ($gpuLost) { & $incident 'GpuBack' 'The graphics card is answering again.' }
                    $sawGpu = $true
                    $gpuLost = $false
                    $temp = ConvertTo-Number (($gpu -split ',')[2])
                    if ($temp -ge 85) { & $incident 'GpuHot' "The graphics card reached $temp C." }
                } else {
                    $gpu = 'LOST,,,,,,,,'
                    if ($sawGpu -and -not $gpuLost) {
                        $gpuLost = $true
                        $why = (("$($r.Output) $($r.Error)" -replace '\s+', ' ').Trim())
                        if ($r.TimedOut) { $why = 'nvidia-smi did not answer within 10 seconds' }
                        & $incident 'GpuLost' "The graphics card stopped answering ($(Limit-Text $why 150)). Screens on it go black; usually only a restart brings it back."
                    }
                }
            }
            $cpu = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction SilentlyContinue).PercentProcessorTime
            $free = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).FreePhysicalMemory / 1MB
            if ($tick % 5 -eq 0) {
                $dwm = [math]::Round((Get-Process dwm -ErrorAction SilentlyContinue | Measure-Object PrivateMemorySize64 -Sum).Sum / 1MB)
                $now = Get-GpuEngineSnapshot
                $usage = Get-GpuProcessUsage $engines $now
                $engines = $now
                $top = (@($usage.Processes | Select-Object -First 3 | ForEach-Object { [string]::Format($culture, '{0}:{1:N0}%{2}', $_.Name, $_.Percent, $_.Engine) }) -join ' ')
            }
            $line = [string]::Format($culture, '{0:HH:mm:ss},{1},{2},{3:N1},{4},{5}', (Get-Date), $gpu, $cpu, $free, $dwm, $top)
            Write-Durable $log $line
            $recent.Enqueue($line)
            while ($recent.Count -gt 10) { [void]$recent.Dequeue() }

            # Once an hour: train the model as soon as there is enough data, retrain it weekly
            if ($tick % 1200 -eq 600) {
                try { $m = Update-AnomalyModel; if ($m) { $model = $m } } catch { Write-Log "Anomaly model: $_" }
            }
            if ($model) {
                $a = Measure-Anomaly $model (ConvertFrom-WatchLine $line)
                if ($a -and $a.Unusual) { $unusualRun++ } else { $unusualRun = 0 }
                if ($unusualRun -eq $AnomalyRun) {
                    $busy = ''
                    if ($top) { $busy = " Busiest on the graphics card: $top." }
                    & $incident 'Unusual' ('Unusual behaviour for this PC, for {0} seconds: {1}.{2}' -f ($AnomalyRun * $WatchSeconds), ($a.Top -join '; '), $busy)
                }
                if ($a -and ($tick % 10 -eq 0 -or $unusualRun -eq $AnomalyRun)) {
                    $state = [pscustomobject]@{ Time = (Get-Date).ToString('s'); Score = [math]::Round($a.Score, 4); Threshold = [math]::Round($model.Threshold, 4)
                        Unusual = ($unusualRun -ge $AnomalyRun); Top = $a.Top; Trained = $model.Info.Trained; Samples = $model.Info.Samples }
                    try { Set-Content -LiteralPath $anomalyFile -Value ($state | ConvertTo-Json -Compress) -Encoding UTF8 -ErrorAction Stop } catch { }
                }
            }

            # About every 10 minutes: can Windows still start programs?
            if ($tick % 200 -eq 199) {
                $launch = Test-ShellLaunch -TimeoutSeconds 10
                if ($launch.Hung) {
                    $text = Get-LaunchStuckText $launch
                    & $incident 'LaunchStuck' (($text.Detail -split "`n")[0] + ' ' + $text.Advice)
                }
            }
            if ($tick % 5 -eq 2) {
                foreach ($e in @(Get-WatchEvents $eventsSince)) {
                    if ($seen.ContainsKey($e.Key)) { continue }
                    $seen[$e.Key] = $true
                    & $incident $e.Type $e.Detail
                }
            }
            if ($tick % 10 -eq 0) {
                $c = $line -split ','
                & $say ('  {0}  GPU {1} {2} W {3} C fan {4}%  |  CPU {5}%  |  free RAM {6} GB' -f $c[0], $c[1], $c[2], $c[3], $c[4], $c[10], $c[11])
            }
            $tick++
            Start-Sleep -Seconds $WatchSeconds
        }
    } finally {
        $log.Writer.Close()
        $incidents.Writer.Close()
    }
}

#endregion

#region Anomaly model

# A tiny autoencoder: a neural network that learns to reproduce this PC's normal Watch readings.
# Readings it cannot reproduce well are unusual. It learns only from this PC's own logs, offline,
# and only warns: fixes stay with the rule-based tools, which ask first and can be undone.
$AnomalyFeatures = @(
    @{ Name = 'GPU power (W)'; Col = 2 }, @{ Name = 'GPU temperature (C)'; Col = 3 }, @{ Name = 'GPU fan (%)'; Col = 4 },
    @{ Name = 'GPU core clock (MHz)'; Col = 5 }, @{ Name = 'GPU memory clock (MHz)'; Col = 6 }, @{ Name = 'GPU load (%)'; Col = 7 },
    @{ Name = 'video memory (MB)'; Col = 8 }, @{ Name = 'PCIe link generation'; Col = 9 }, @{ Name = 'CPU (%)'; Col = 10 },
    @{ Name = 'free RAM (GB)'; Col = 11 }, @{ Name = 'desktop compositor memory (MB)'; Col = 12 })
$AnomalyMinRows = 2400   # about 2 hours of Watch readings
$AnomalyRun = 5          # this many unusual readings in a row (15 s) make an incident

$AnomalySource = @'
using System; using System.Collections.Generic;
public class WhrAutoencoder {
  public int N; public int H;
  public double[] W1; public double[] B1; public double[] W2; public double[] B2;
  public WhrAutoencoder() { }
  public WhrAutoencoder(int n, int h, int seed) {
    N = n; H = h; W1 = new double[h * n]; B1 = new double[h]; W2 = new double[n * h]; B2 = new double[n];
    var rnd = new Random(seed); double s1 = 1.0 / Math.Sqrt(n), s2 = 1.0 / Math.Sqrt(h);
    for (int i = 0; i < W1.Length; i++) W1[i] = (rnd.NextDouble() * 2 - 1) * s1;
    for (int i = 0; i < W2.Length; i++) W2[i] = (rnd.NextDouble() * 2 - 1) * s2;
  }
  void Forward(double[] x, double[] hid, double[] y) {
    for (int j = 0; j < H; j++) { double a = B1[j]; for (int i = 0; i < N; i++) a += W1[j * N + i] * x[i]; hid[j] = Math.Tanh(a); }
    for (int i = 0; i < N; i++) { double a = B2[i]; for (int j = 0; j < H; j++) a += W2[i * H + j] * hid[j]; y[i] = a; }
  }
  // Squared reconstruction error per input
  public double[] Errors(double[] x) {
    var hid = new double[H]; var y = new double[N]; Forward(x, hid, y);
    var e = new double[N]; for (int i = 0; i < N; i++) { double d = y[i] - x[i]; e[i] = d * d; } return e;
  }
  public double Score(double[] x) { var e = Errors(x); double s = 0; for (int i = 0; i < N; i++) s += e[i]; return s / N; }
  public double[] Scores(double[][] data) { var s = new double[data.Length]; for (int k = 0; k < data.Length; k++) s[k] = Score(data[k]); return s; }
  // Stochastic gradient descent on the mean squared reconstruction error
  public void Train(double[][] data, int epochs, double rate, int seed) {
    var rnd = new Random(seed); var hid = new double[H]; var y = new double[N]; var dy = new double[N]; var dh = new double[H];
    int[] order = new int[data.Length]; for (int k = 0; k < order.Length; k++) order[k] = k;
    for (int ep = 0; ep < epochs; ep++) {
      for (int k = order.Length - 1; k > 0; k--) { int r = rnd.Next(k + 1); int t = order[k]; order[k] = order[r]; order[r] = t; }
      double lr = rate / (1 + ep * 0.1);
      foreach (int idx in order) {
        double[] x = data[idx]; Forward(x, hid, y);
        for (int i = 0; i < N; i++) dy[i] = 2 * (y[i] - x[i]) / N;
        for (int j = 0; j < H; j++) { double g = 0; for (int i = 0; i < N; i++) g += dy[i] * W2[i * H + j]; dh[j] = g * (1 - hid[j] * hid[j]); }
        for (int i = 0; i < N; i++) { for (int j = 0; j < H; j++) W2[i * H + j] -= lr * dy[i] * hid[j]; B2[i] -= lr * dy[i]; }
        for (int j = 0; j < H; j++) { for (int i = 0; i < N; i++) W1[j * N + i] -= lr * dh[j] * x[i]; B1[j] -= lr * dh[j]; }
      }
    }
  }
  // { count, mean, standard deviation } of one column, ignoring missing values
  public static double[] ColumnStats(double[][] rows, int col) {
    double n = 0, sum = 0, sq = 0;
    foreach (var r in rows) { double v = r[col]; if (double.IsNaN(v)) continue; n++; sum += v; sq += v * v; }
    if (n == 0) return new double[] { 0, 0, 0 };
    double mean = sum / n; double variance = sq / n - mean * mean; if (variance < 0) variance = 0;
    return new double[] { n, mean, Math.Sqrt(variance) };
  }
  // Rows with every chosen column present, scaled to standard units and clipped to +-30
  public static double[][] Normalize(double[][] rows, int[] cols, double[] mean, double[] std) {
    var list = new List<double[]>();
    foreach (var r in rows) {
      var x = new double[cols.Length]; bool ok = true;
      for (int k = 0; k < cols.Length; k++) { double v = r[cols[k]]; if (double.IsNaN(v)) { ok = false; break; } x[k] = Math.Max(-30, Math.Min(30, (v - mean[k]) / std[k])); }
      if (ok) list.Add(x);
    }
    return list.ToArray();
  }
  public static double Percentile(double[] values, double p) {
    if (values.Length == 0) return 0;
    var c = (double[])values.Clone(); Array.Sort(c);
    int i = (int)Math.Ceiling(p / 100.0 * c.Length) - 1;
    return c[Math.Max(0, Math.Min(c.Length - 1, i))];
  }
}
'@

function Initialize-AnomalyType {
    if (-not ('WhrAutoencoder' -as [type])) { Add-Type -TypeDefinition $AnomalySource }
}

function ConvertFrom-WatchLine([string]$Line) {
    # One Watch CSV line as the model's raw inputs (NaN where a reading is missing)
    $c = $Line -split ','
    if ($c.Count -lt 13) { return $null }
    $row = New-Object 'double[]' $AnomalyFeatures.Count
    for ($f = 0; $f -lt $AnomalyFeatures.Count; $f++) {
        $v = ConvertTo-Number $c[$AnomalyFeatures[$f].Col]
        if ($null -eq $v) { $v = [double]::NaN }
        $row[$f] = $v
    }
    , $row
}

function Get-WatchRows([string]$Folder = $WatchDir, [int]$Max = 20000) {
    # The newest Watch readings from the recordings in $Folder
    $rows = New-Object 'System.Collections.Generic.List[double[]]'
    foreach ($file in @(Get-ChildItem -LiteralPath $Folder -Filter 'watch-*.csv' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)) {
        foreach ($line in @(Get-Content -LiteralPath $file.FullName -ErrorAction SilentlyContinue)) {
            if ($line -notmatch '^\d') { continue }
            $row = ConvertFrom-WatchLine $line
            if ($row) { $rows.Add($row) }
        }
        if ($rows.Count -ge $Max) { break }
    }
    , $rows.ToArray()
}

function Get-AnomalyModel([string]$Folder = $WatchDir) {
    $path = Join-Path $Folder 'model.json'
    if (-not (Test-Path -LiteralPath $path)) { return $null }
    try {
        $info = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        Initialize-AnomalyType
        $net = New-Object WhrAutoencoder
        $net.N = @($info.Columns).Count
        $net.H = [int]$info.Hidden
        $net.W1 = [double[]]$info.W1; $net.B1 = [double[]]$info.B1; $net.W2 = [double[]]$info.W2; $net.B2 = [double[]]$info.B2
        [pscustomobject]@{ Info = $info; Net = $net; Columns = [int[]]$info.Columns; Mean = [double[]]$info.Mean; Std = [double[]]$info.Std
            Threshold = [double]$info.Threshold; Features = @($info.Features) }
    } catch { $null }
}

function Update-AnomalyModel([switch]$Force, [string]$Folder = $WatchDir) {
    # Trains (or retrains once a week) from this PC's Watch recordings. Returns the model, or $null
    # while there is not enough data yet.
    $current = Get-AnomalyModel $Folder
    if ($current -and -not $Force -and ((Get-Date) - [datetime]$current.Info.Trained).TotalDays -lt 7) { return $current }
    $rows = Get-WatchRows $Folder
    if ($rows.Count -lt $AnomalyMinRows) { return $current }
    Initialize-AnomalyType

    # Inputs present in nearly every reading. A reading that never varies gets a minimum spread,
    # so a later change still stands out without being counted as infinitely unusual.
    $cols = @(); $mean = @(); $std = @(); $names = @()
    for ($f = 0; $f -lt $AnomalyFeatures.Count; $f++) {
        $s = [WhrAutoencoder]::ColumnStats($rows, $f)
        if ($s[0] -lt 0.95 * $rows.Count) { continue }
        $cols += $f
        $mean += $s[1]
        $std += [math]::Max([math]::Max($s[2], 0.05 * [math]::Abs($s[1])), 0.1)
        $names += $AnomalyFeatures[$f].Name
    }
    if ($cols.Count -lt 2) { return $current }
    $data = [WhrAutoencoder]::Normalize($rows, [int[]]$cols, [double[]]$mean, [double[]]$std)
    if ($data.Count -lt $AnomalyMinRows) { return $current }

    $hidden = [math]::Max(2, [int][math]::Ceiling($cols.Count / 3))
    # Two passes: the recordings may already contain faults, so the strangest 1% of readings are
    # dropped after a first pass and the network is trained again on the rest
    $net = New-Object WhrAutoencoder -ArgumentList $cols.Count, $hidden, 7
    $net.Train($data, 15, 0.01, 7)
    $scores = $net.Scores($data)
    $cut = [WhrAutoencoder]::Percentile($scores, 99)
    $clean = @(for ($k = 0; $k -lt $data.Count; $k++) { if ($scores[$k] -le $cut) { , $data[$k] } })
    $net = New-Object WhrAutoencoder -ArgumentList $cols.Count, $hidden, 7
    $net.Train([double[][]]$clean, 25, 0.01, 7)
    # The alarm level: what only the most unusual 0.5% of normal readings exceed
    $threshold = [WhrAutoencoder]::Percentile($net.Scores([double[][]]$clean), 99.5)

    $info = [ordered]@{ Version = 1; Trained = (Get-Date).ToString('s'); Samples = $data.Count; Features = $names; Columns = $cols
        Mean = $mean; Std = $std; Hidden = $hidden; Threshold = $threshold; W1 = $net.W1; B1 = $net.B1; W2 = $net.W2; B2 = $net.B2 }
    New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    ($info | ConvertTo-Json -Depth 4 -Compress) | Set-Content -LiteralPath (Join-Path $Folder 'model.json') -Encoding UTF8
    Write-Log "Anomaly model trained on $($data.Count) readings: $($names -join ', ')"
    Get-AnomalyModel $Folder
}

function Measure-Anomaly($Model, [double[]]$Row) {
    # How unusual one reading is for this PC, and the inputs that stand out the most
    if (-not $Row) { return $null }
    $x = New-Object 'double[]' $Model.Columns.Count
    for ($k = 0; $k -lt $x.Count; $k++) {
        $v = $Row[$Model.Columns[$k]]
        if ([double]::IsNaN($v)) { return $null }
        $x[$k] = [math]::Max(-30, [math]::Min(30, ($v - $Model.Mean[$k]) / $Model.Std[$k]))
    }
    $errors = $Model.Net.Errors($x)
    $score = ($errors | Measure-Object -Average).Average
    $top = @(0..($x.Count - 1) | Sort-Object { $errors[$_] } -Descending | Select-Object -First 3 | ForEach-Object {
        '{0} {1:N1} (normal about {2:N1})' -f $Model.Features[$_], $Row[$Model.Columns[$_]], $Model.Mean[$_] })
    [pscustomobject]@{ Score = $score; Unusual = ($score -gt $Model.Threshold); Top = $top }
}

function Invoke-Train {
    Write-Section 'Train the anomaly model'
    $rows = Get-WatchRows
    Write-Line "  Watch readings found: $($rows.Count) (needs $AnomalyMinRows, about 2 hours of Watch)."
    $model = Update-AnomalyModel -Force
    if (-not $model -or ((Get-Date) - [datetime]$model.Info.Trained).TotalMinutes -gt 1) {
        Write-Line '  Not enough data to train yet. Run Watch longer (Watch tab or -Mode Watch) and try again.' Yellow
        return
    }
    Write-Line "  Trained on $($model.Info.Samples) readings." Green
    Write-Line "  Inputs: $($model.Features -join ', ')."
    Write-Line ('  Network: {0} inputs, {1} hidden, {0} outputs; alarm level {2:N3} (the 99.5th percentile of normal).' -f $model.Columns.Count, $model.Info.Hidden, $model.Threshold)
    Write-Line "  Saved: $(Join-Path $WatchDir 'model.json')"
}

#endregion

#region Launch check

# Wait Chain Traversal (the API behind Resource Monitor's "Analyze wait chain"). One string per node:
# "T|pid|tid|waitMs" for a thread, "O|type|name" for the object it waits on.
$WaitChainSource = @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class WhrWaitChain {
  [DllImport("advapi32.dll", SetLastError = true)] static extern IntPtr OpenThreadWaitChainSession(int flags, IntPtr callback);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetThreadWaitChain(IntPtr session, IntPtr context, int flags, int threadId, ref int nodeCount, IntPtr nodes, out bool isCycle);
  [DllImport("advapi32.dll")] static extern void CloseThreadWaitChainSession(IntPtr session);
  const int NodeSize = 280, MaxNodes = 16;
  public static string[] Get(int threadId) {
    var nodes = new List<string>();
    IntPtr session = OpenThreadWaitChainSession(0, IntPtr.Zero);
    if (session == IntPtr.Zero) return nodes.ToArray();
    IntPtr buffer = Marshal.AllocHGlobal(NodeSize * MaxNodes);
    try {
      int count = MaxNodes; bool cycle;
      if (GetThreadWaitChain(session, IntPtr.Zero, 7, threadId, ref count, buffer, out cycle)) {
        for (int i = 0; i < count; i++) {
          IntPtr node = IntPtr.Add(buffer, i * NodeSize);
          int type = Marshal.ReadInt32(node, 0);
          if (type == 8) nodes.Add("T|" + Marshal.ReadInt32(node, 8) + "|" + Marshal.ReadInt32(node, 12) + "|" + Marshal.ReadInt32(node, 16));
          else nodes.Add("O|" + type + "|" + Marshal.PtrToStringUni(IntPtr.Add(node, 8)));
        }
      }
    } finally { Marshal.FreeHGlobal(buffer); CloseThreadWaitChainSession(session); }
    return nodes.ToArray();
  }
}
'@

function Get-WaitOwner($Process) {
    # Follows the waiting threads of $Process to the first object held by another process
    if (-not ('WhrWaitChain' -as [type])) { Add-Type -TypeDefinition $WaitChainSource }
    $kinds = @{ 1 = 'critical section'; 2 = 'window message'; 3 = 'lock (mutex)'; 4 = 'system call (ALPC)'; 5 = 'COM call'; 6 = 'thread'; 7 = 'process'; 9 = 'COM activation'; 11 = 'network socket'; 12 = 'network file' }
    $Process.Refresh()
    foreach ($thread in $Process.Threads) {
        $nodes = @([WhrWaitChain]::Get($thread.Id))
        for ($i = 0; $i -lt $nodes.Count; $i++) {
            if ($nodes[$i] -notlike 'O|*') { continue }
            $object = $nodes[$i] -split '\|', 3
            $holder = @($nodes | Select-Object -Skip ($i + 1) | Where-Object { $_ -like 'T|*' }) | Select-Object -First 1
            if (-not $holder) { continue }
            $holderPid = [int](($holder -split '\|')[1])
            if ($holderPid -eq 0 -or $holderPid -eq $Process.Id) { continue }
            $kind = $kinds[[int]$object[1]]
            if (-not $kind) { $kind = 'object' }
            return [pscustomobject]@{ Pid = $holderPid; Lock = $object[2]; Kind = $kind }
        }
    }
    $null
}

function Find-ProcessStarter([int]$ProcessId, [string]$Name, [string]$Path) {
    # Services, scheduled tasks and startup programs that run this program
    $found = @()
    if ($ProcessId -gt 0) {
        foreach ($svc in @(Get-CimInstance Win32_Service -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue)) { $found += "service '$($svc.DisplayName)'" }
    }
    if (-not $Name) { return $found }
    # The exact program: its full path when known, otherwise its file name as a whole word
    $pattern = '(^|[\\"\s])' + [regex]::Escape($Name) + '($|["\s])'
    if ($Path) { $pattern = [regex]::Escape($Path) }
    foreach ($task in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        foreach ($action in @($task.Actions)) {
            $exe = [Environment]::ExpandEnvironmentVariables("$($action.Execute)").Trim('"')
            if ($exe -and (($Path -and $exe -ieq $Path) -or (Split-Path $exe -Leaf) -ieq $Name)) {
                $found += "scheduled task '$($task.TaskPath)$($task.TaskName)' ($($task.State))"
                break
            }
        }
    }
    if ($script:TargetUser) {
        foreach ($entry in @(Get-StartupEntries $script:TargetUser)) {
            if ($entry.Command -match $pattern) { $found += "startup program '$($entry.Name)'" }
        }
    }
    $found | Select-Object -Unique
}

function Test-ShellLaunch([int]$TimeoutSeconds = 8, [string]$ProbeCode = '') {
    # Starts cmd.exe through the Windows shell - the way Explorer, file windows and "Run as administrator"
    # start programs - from a throw-away process. If that hangs, finds out what it waits for and who holds it.
    # $ProbeCode replaces the launch, for testing the hung path.
    $ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (-not $ProbeCode) {
        $ProbeCode = '$si = New-Object Diagnostics.ProcessStartInfo ''{0}'', ''/c exit 0''; $si.UseShellExecute = $true; $si.WindowStyle = ''Hidden''; [Diagnostics.Process]::Start($si).WaitForExit()' -f (Join-Path $env:windir 'System32\cmd.exe')
    }
    $psi = New-Object Diagnostics.ProcessStartInfo $ps, ('-NoProfile -NonInteractive -Command "{0}"' -f $ProbeCode)
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $probe = [Diagnostics.Process]::Start($psi)
    if ($probe.WaitForExit($TimeoutSeconds * 1000)) {
        return [pscustomobject]@{ Hung = $false; Seconds = [math]::Round($timer.Elapsed.TotalSeconds, 1) }
    }

    $result = [pscustomobject]@{ Hung = $true; Seconds = $TimeoutSeconds; OwnerPid = 0; OwnerName = ''; OwnerPath = ''; Lock = ''; Kind = ''; StartedBy = @() }
    try {
        $owner = Get-WaitOwner $probe
        if ($owner) {
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$($owner.Pid)" -ErrorAction SilentlyContinue
            $result.OwnerPid = $owner.Pid
            $result.Lock = $owner.Lock
            $result.Kind = $owner.Kind
            $result.OwnerName = "$($p.Name)"
            $result.OwnerPath = "$($p.ExecutablePath)"
            $result.StartedBy = @(Find-ProcessStarter $owner.Pid $result.OwnerName $result.OwnerPath)
        }
    } catch { Write-Log "Launch check: $($_.Exception.Message)" }
    foreach ($child in @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($probe.Id)" -ErrorAction SilentlyContinue)) {
        Stop-Process -Id $child.ProcessId -Force -ErrorAction SilentlyContinue
    }
    try { $probe.Kill() } catch { }
    $result
}

function Get-LaunchStuckText($Launch) {
    $effect = "While this lasts, file windows (browser uploads, Open and Save), 'Run as administrator' and apps that need admin rights do not open."
    if ($Launch.OwnerPid) {
        $who = '{0} (PID {1})' -f $Launch.OwnerName, $Launch.OwnerPid
        $detail = 'A test launch waited {0} s for a {1} named "{2}", held by {3}.' -f $Launch.Seconds, $Launch.Kind, $Launch.Lock, $who
        if ($Launch.OwnerPath) { $detail += "`nProgram: $($Launch.OwnerPath)" }
        if ($Launch.StartedBy.Count) { $detail += "`nStarted by: $($Launch.StartedBy -join ', ')" }
        $advice = 'End {0}: press Ctrl+Alt+Del, open Task Manager, go to Details, right-click it and choose End task.' -f $who
        if ($Launch.StartedBy.Count) { $advice += " Then stop it starting again: $($Launch.StartedBy -join ', ')." }
    } else {
        $detail = "A test launch did not finish within $($Launch.Seconds) s, and the program blocking it could not be identified."
        $advice = 'Restart Windows. If it happens again, run Diagnose right after signing in.'
    }
    [pscustomobject]@{ Title = 'Windows cannot start programs: launches are stuck'; Detail = "$detail`n$effect"; Advice = $advice }
}

#endregion

#region Startup entries

function New-StartupEntry([string]$Name, [string]$Command, [string]$Scope, [string]$ApprovedKey) {
    $flags = $null
    $key = Get-Item -LiteralPath $ApprovedKey -ErrorAction SilentlyContinue
    if ($key) { $flags = $key.GetValue($Name) }
    # Task Manager stores 02 (on) or 03 (off) in the first byte; odd means off
    $enabled = -not ($flags -is [byte[]] -and $flags.Length -gt 0 -and ($flags[0] % 2) -eq 1)
    $protected = ($Name -match '^(SecurityHealth|Windows ?Defender)') -or ($Command -match 'SecurityHealthSystray|\\Windows Defender\\')
    [pscustomobject]@{ Name = $Name; Command = $Command; Scope = $Scope; ApprovedKey = $ApprovedKey; Enabled = $enabled; Protected = $protected }
}

function Get-StartupEntries($User) {
    # The same entries Task Manager > Startup shows: Run keys and Startup folders
    $userApproved = "$($User.Hive)\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved"
    $machineApproved = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    $entries = @()
    $runKeys = @(
        @{ Key = "$($User.Hive)\Software\Microsoft\Windows\CurrentVersion\Run"; Approved = "$userApproved\Run"; Scope = 'this user' },
        @{ Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Approved = "$machineApproved\Run"; Scope = 'all users' },
        @{ Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Approved = "$machineApproved\Run32"; Scope = 'all users' }
    )
    foreach ($rk in $runKeys) {
        $key = Get-Item -LiteralPath $rk.Key -ErrorAction SilentlyContinue
        if (-not $key) { continue }
        foreach ($name in $key.GetValueNames()) {
            if ($name) { $entries += New-StartupEntry $name ([string]$key.GetValue($name)) $rk.Scope $rk.Approved }
        }
    }
    $folders = @(
        @{ Dir = $User.Startup; Approved = "$userApproved\StartupFolder"; Scope = 'this user' },
        @{ Dir = [Environment]::GetFolderPath('CommonStartup'); Approved = "$machineApproved\StartupFolder"; Scope = 'all users' }
    )
    foreach ($f in $folders) {
        if (-not $f.Dir -or -not (Test-Path -LiteralPath $f.Dir)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $f.Dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
            $entries += New-StartupEntry $file.Name $file.FullName $f.Scope $f.Approved
        }
    }
    $entries
}

function Set-StartupState($Entry, [bool]$Enable) {
    $key = Open-RegKey $Entry.ApprovedKey
    try {
        $old = $key.GetValue($Entry.Name)
        $bytes = New-Object byte[] 12
        if ($Enable) { $bytes[0] = 2 }
        else { $bytes[0] = 3; [BitConverter]::GetBytes((Get-Date).ToFileTimeUtc()).CopyTo($bytes, 4) }
        $key.SetValue($Entry.Name, $bytes, [Microsoft.Win32.RegistryValueKind]::Binary)
    } finally { $key.Close() }
    $oldText = $null
    if ($old -is [byte[]]) { $oldText = [Convert]::ToBase64String($old) }
    Add-Change @{ Type = 'Startup'; Key = $Entry.ApprovedKey; Name = $Entry.Name; Old = $oldText }
}

#endregion

#region Cleanup helpers

function Get-FolderSize([string]$Path, [int]$MinAgeDays = 0) {
    # Sums file sizes without following junctions or symbolic links
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item) { return [long]0 }
    if (-not $item.PSIsContainer) { return [long]$item.Length }
    $cutoff = (Get-Date).AddDays(-$MinAgeDays)
    $total = [long]0
    $stack = New-Object System.Collections.Stack
    $stack.Push((New-Object IO.DirectoryInfo $item.FullName))
    $top = $true
    while ($stack.Count) {
        $dir = $stack.Pop()
        try {
            foreach ($child in $dir.EnumerateFileSystemInfos()) {
                if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if ($top -and $MinAgeDays -gt 0 -and $child.LastWriteTime -gt $cutoff) { continue }
                if ($child -is [IO.DirectoryInfo]) { $stack.Push($child) } else { $total += $child.Length }
            }
        } catch { }
        $top = $false
    }
    $total
}

function Remove-FolderContents([string]$Path, [int]$MinAgeDays = 0) {
    # Empties a folder. Never follows or deletes junctions/symlinks; files in use are skipped.
    # Returns the number of files that could not be deleted.
    $cutoff = (Get-Date).AddDays(-$MinAgeDays)
    $failed = 0
    foreach ($item in @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        if ($MinAgeDays -gt 0 -and $item.LastWriteTime -gt $cutoff) { continue }
        if ($item.PSIsContainer) {
            $failed += Remove-FolderContents $item.FullName
            try { [IO.Directory]::Delete($item.FullName, $false) } catch { }
        } else {
            try {
                if ($item.IsReadOnly) { $item.IsReadOnly = $false }
                $item.Delete()
            } catch { $failed++ }
        }
    }
    $failed
}

function Get-FreeSpaceMap {
    $map = @{}
    foreach ($v in @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' })) {
        $map["$($v.DriveLetter)"] = [long]$v.SizeRemaining
    }
    $map
}

function Get-CacheTargets($User) {
    # Only folders whose contents the owning app rebuilds or re-downloads by itself.
    # Root: every resolved path must sit inside it. Paths: relative, wildcards allowed, '.' = Root itself.
    # Procs: if one of these is running the entry is skipped, so open apps are not disturbed.
    $L = $User.LocalAppData; $R = $User.AppData; $W = $env:windir; $P = $env:ProgramData
    $LL = Join-Path $User.Profile 'AppData\LocalLow'
    $list = New-Object System.Collections.Generic.List[object]
    $add = {
        param([string]$Name, [string]$Root, [string[]]$Paths, [string[]]$Procs = @(), [string]$Kind = 'Cache', [int]$MinAgeDays = 0)
        $list.Add([pscustomobject]@{ Name = $Name; Root = $Root; Paths = $Paths; Procs = $Procs; Kind = $Kind; MinAgeDays = $MinAgeDays })
    }
    $chromium = '*\Cache', '*\Code Cache', '*\GPUCache', '*\DawnCache', '*\DawnGraphiteCache', '*\DawnWebGPUCache', 'ShaderCache', 'GrShaderCache', 'GraphiteDawnCache', 'component_crx_cache'
    $electron = 'Cache', 'Code Cache', 'GPUCache', 'DawnCache', 'DawnGraphiteCache'

    & $add 'Google Chrome cache'          "$L\Google\Chrome\User Data"             $chromium 'chrome'
    & $add 'Microsoft Edge cache'         "$L\Microsoft\Edge\User Data"            $chromium 'msedge'
    & $add 'Brave cache'                  "$L\BraveSoftware\Brave-Browser\User Data" $chromium 'brave'
    & $add 'Vivaldi cache'                "$L\Vivaldi\User Data"                   $chromium 'vivaldi'
    & $add 'Opera cache'                  "$L\Opera Software"                      ('*\Cache', '*\Code Cache', '*\GPUCache') 'opera'
    & $add 'Firefox cache'                "$L\Mozilla\Firefox\Profiles"            ('*\cache2', '*\startupCache') 'firefox'
    & $add 'NVIDIA shader cache'          "$L\NVIDIA"                              ('DXCache', 'GLCache')
    & $add 'NVIDIA shader cache (new)'    "$LL\NVIDIA\PerDriverVersion"            ('DXCache', 'GLCache')
    & $add 'AMD shader cache'             "$L\AMD"                                 ('DxCache', 'DxcCache', 'GLCache', 'VkCache')
    & $add 'DirectX shader cache'         "$L\D3DSCache"                           '.'
    & $add 'Steam web cache'              "$L\Steam"                               'htmlcache' ('steam', 'steamwebhelper')
    & $add 'Spotify cache'                "$L\Spotify"                             'Data' 'Spotify'
    & $add 'Discord cache'                "$R\discord"                             $electron 'Discord'
    & $add 'Slack cache'                  "$R\Slack"                               $electron 'slack'
    & $add 'Microsoft Teams classic cache' "$R\Microsoft\Teams"                    $electron 'Teams'
    & $add 'VS Code cache'                "$R\Code"                                ($electron + 'CachedData', 'CachedExtensionVSIXs') 'Code'
    & $add 'App updater downloads'        $L                                       ('*-updater\pending', '*-updater\installer.exe')
    & $add 'pip cache'                    "$L\pip"                                 'cache'
    & $add 'npm cache'                    "$L\npm-cache"                           '_cacache'
    & $add 'Yarn cache'                   "$L\Yarn"                                'Cache'
    & $add 'NuGet HTTP cache'             "$L\NuGet"                               'v3-cache'
    & $add 'Unity cache'                  "$L\Unity"                               'cache' ('Unity', 'Unity Hub')
    & $add 'Arduino download staging'     "$L\Arduino15"                           'staging' ('Arduino IDE', 'arduino')
    & $add 'Windows web cache'            "$L\Microsoft\Windows\INetCache"         '.'
    & $add 'User temp files (2+ days old)' $User.Temp                              '.' -MinAgeDays 2
    & $add 'Windows temp files (2+ days old)' "$W\Temp"                            '.' -MinAgeDays 2
    & $add 'NVIDIA driver installer downloads' "$P\NVIDIA Corporation\Downloader"  '.'

    # Crash dumps: deleted only with -IncludeCrashDumps or a separate yes
    & $add 'System memory dump'           $W                                       'MEMORY.DMP' -Kind 'CrashDump'
    & $add 'System minidumps'             "$W\Minidump"                            '.' -Kind 'CrashDump'
    & $add 'Live kernel reports'          "$W\LiveKernelReports"                   '.' -Kind 'CrashDump'
    & $add 'Windows error reports'        "$P\Microsoft\Windows\WER"               ('ReportArchive', 'ReportQueue') -Kind 'CrashDump'
    & $add 'App crash dumps'              "$L\CrashDumps"                          '.' -Kind 'CrashDump'
    & $add 'App crash reports (Crashpad)' $L                                       '*\Crashpad' -Kind 'CrashDump'
    $list
}

function Get-CleanPlan($User) {
    $plan = @()
    foreach ($t in Get-CacheTargets $User) {
        if (-not $t.Root -or -not (Test-Path -LiteralPath $t.Root)) { continue }
        $rootFull = [IO.Path]::GetFullPath($t.Root).TrimEnd('\')
        $running = @($t.Procs | Where-Object { $_ -and (Get-Process -Name $_ -ErrorAction SilentlyContinue) })
        foreach ($p in $t.Paths) {
            if ($p -eq '.') { $items = @(Get-Item -LiteralPath $t.Root -Force -ErrorAction SilentlyContinue) }
            else { $items = @(Get-Item -Path (Join-Path $t.Root $p) -Force -ErrorAction SilentlyContinue) }
            foreach ($i in $items) {
                $full = [IO.Path]::GetFullPath($i.FullName)
                if ($p -ne '.' -and -not $full.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) { continue }
                if ($i.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                $size = Get-FolderSize $full $t.MinAgeDays
                if ($size -le 0) { continue }
                $plan += [pscustomobject]@{
                    Name = $t.Name; Path = $full; IsFile = -not $i.PSIsContainer; Size = $size
                    Kind = $t.Kind; MinAgeDays = $t.MinAgeDays; BlockedBy = ($running -join ', ')
                }
            }
        }
    }
    $plan
}

#endregion

#region Declutter

function Get-RegValue([string]$Path, [string]$Name) {
    $key = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($key) { return $key.GetValue($Name, $null) }
    $null
}

function Get-ServiceStart([string]$Name) {
    # Start type as sc.exe spells it; read from the registry because Get-Service in 5.1 cannot see delayed starts
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $start = Get-RegValue $key 'Start'
    if ($null -eq $start) { return '' }
    switch ([int]$start) {
        0 { 'boot' }
        1 { 'system' }
        2 { if ((Get-RegValue $key 'DelayedAutostart') -eq 1) { 'delayed-auto' } else { 'auto' } }
        3 { 'demand' }
        4 { 'disabled' }
        default { '' }
    }
}

function Get-ServiceExe([string]$PathName) {
    if ($PathName -match '^\s*"([^"]+)"') { return $Matches[1] }
    if ($PathName -match '^\s*(.+?\.exe)\b') { return $Matches[1] }
    $PathName.Trim()
}

function Get-TaskByPath([string]$FullPath) {
    $i = $FullPath.LastIndexOf('\')
    Get-ScheduledTask -TaskPath $FullPath.Substring(0, $i + 1) -TaskName $FullPath.Substring($i + 1) -ErrorAction SilentlyContinue
}

function Test-OrgManaged {
    # Intune / MDM-managed PCs: the organisation may rely on telemetry, so those items stay locked
    if (Get-Service IntuneManagementExtension -ErrorAction SilentlyContinue) { return $true }
    foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue)) {
        if ($k.GetValue('ProviderID') -eq 'MS DM Server') { return $true }
    }
    $false
}

function Get-BackgroundSummary {
    # Programs running without a window: services, tray apps and helpers
    $procs = @(Get-Process | Where-Object { $_.Id -gt 4 -and $_.MainWindowHandle -eq 0 })
    $top = $procs | Group-Object ProcessName | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; Bytes = [long]($_.Group | Measure-Object WorkingSet64 -Sum).Sum; Company = "$(($_.Group | Select-Object -First 1).Company)" }
    } | Sort-Object Bytes -Descending | Select-Object -First 8
    [pscustomobject]@{ Count = $procs.Count; Bytes = [long]($procs | Measure-Object WorkingSet64 -Sum).Sum; Top = @($top) }
}

function Get-DeclutterItems($User) {
    # Only things that are safe to switch off. Each item says what it does and what you give up.
    $items = New-Object System.Collections.Generic.List[object]
    $win10 = [Environment]::OSVersion.Version.Build -lt 22000
    $managed = Test-OrgManaged
    $managedNote = 'This PC is managed by an organisation (Intune), which may rely on it.'

    $addRegistry = {
        param([string]$Id, [string]$Title, [string]$Detail, [string]$Lose, [object[]]$Values)
        $on = $false
        $targets = foreach ($v in $Values) {
            $path = "HKLM:\$($v[1])"
            if ($v[0] -eq 'User') { $path = "$($User.Hive)\$($v[1])" }
            if ((Get-RegValue $path $v[2]) -ne $v[3]) { $on = $true }
            [pscustomobject]@{ Path = $path; Name = $v[2]; Off = [int]$v[3] }
        }
        $items.Add([pscustomobject]@{ Id = $Id; Group = 'Windows'; Kind = 'Registry'; Title = $Title; Detail = $Detail; Lose = $Lose; On = $on; Suggested = $true; Protected = ''; Targets = @($targets) })
    }
    $addService = {
        param([string]$Name, [string]$Title, [string]$Detail, [string]$Lose, [string]$OffStart, [string]$Protected = '', [bool]$Suggested = $true, [string]$Group = 'Windows')
        $start = Get-ServiceStart $Name
        if (-not $start) { return }
        $on = ($start -eq 'auto' -or $start -eq 'delayed-auto') -or ($OffStart -eq 'disabled' -and $start -eq 'demand')
        $items.Add([pscustomobject]@{ Id = "svc:$Name"; Group = $Group; Kind = 'Service'; Title = $Title; Detail = $Detail; Lose = $Lose; On = $on; Suggested = $Suggested; Protected = $Protected; Targets = @([pscustomobject]@{ Name = $Name; Off = $OffStart }) })
    }

    if ($win10) {
        & $addRegistry 'BackgroundApps' 'Store apps running in the background' `
            'Lets Microsoft Store apps such as Mail, Weather, Xbox and Your Phone run and refresh while they are closed.' `
            'Their live tiles and notifications only refresh while the app is open.' `
            @(@('User', 'Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications', 'GlobalUserDisabled', 1),
              @('User', 'Software\Microsoft\Windows\CurrentVersion\Search', 'BackgroundAppGlobalToggle', 0))
        & $addRegistry 'NewsFeed' 'News and interests on the taskbar' `
            'The weather and news button on the taskbar keeps a hidden web view running and downloads news all day.' `
            'The weather and news button, for all users of this PC. Takes effect after signing out.' `
            @(,@('Machine', 'SOFTWARE\Policies\Microsoft\Windows\Windows Feeds', 'EnableFeeds', 0))
    }
    $cdm = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
    & $addRegistry 'Suggestions' 'Tips, suggestions and automatically installed apps' `
        'Windows downloads suggested apps and games in the background, and shows tips and Start menu suggestions.' `
        'Windows tips and suggestions. Apps that are already installed stay.' `
        @(@('User', $cdm, 'SilentInstalledAppsEnabled', 0), @('User', $cdm, 'SystemPaneSuggestionsEnabled', 0), @('User', $cdm, 'SoftLandingEnabled', 0),
          @('User', $cdm, 'SubscribedContent-338388Enabled', 0), @('User', $cdm, 'SubscribedContent-338389Enabled', 0), @('User', $cdm, 'SubscribedContent-310093Enabled', 0))
    & $addRegistry 'GameDvr' 'Xbox Game Bar background recording' `
        'Keeps a recorder ready in the background to capture gameplay, which costs some performance in games.' `
        'Recording clips with Win+Alt+R and instant replay. The Game Bar itself still opens.' `
        @(@('User', 'System\GameConfigStore', 'GameDVR_Enabled', 0), @('User', 'Software\Microsoft\Windows\CurrentVersion\GameDVR', 'AppCaptureEnabled', 0))

    $tasks = @(foreach ($t in $DeclutterTasks) {
        $task = Get-TaskByPath $t
        if ($task) { [pscustomobject]@{ Path = $task.TaskPath; Name = $task.TaskName; Enabled = ($task.State -ne 'Disabled') } }
    })
    if ($tasks.Count) {
        $prot = ''
        if ($managed) { $prot = $managedNote }
        $items.Add([pscustomobject]@{
            Id = 'UsageTasks'; Group = 'Windows'; Kind = 'Tasks'; Title = 'Usage-data and compatibility tasks'
            Detail = 'Scheduled tasks that collect app-compatibility and usage data for Microsoft. The Compatibility Appraiser can use a lot of CPU and disk for minutes at a time.'
            Lose = 'Microsoft receives less usage data. Windows Setup still checks compatibility itself before a big upgrade.'
            On = (@($tasks | Where-Object { $_.Enabled }).Count -gt 0); Suggested = $true; Protected = $prot; Targets = $tasks
        })
    }

    & $addService 'MapsBroker' 'Offline maps updater' 'Downloaded Maps Manager keeps offline maps for the Maps app up to date in the background.' 'Offline maps update only when you open the Maps app.' 'demand'
    $prot = ''
    if ($managed) { $prot = $managedNote }
    & $addService 'DiagTrack' 'Telemetry service' 'Connected User Experiences and Telemetry sends diagnostic and usage data to Microsoft.' 'Microsoft receives less diagnostic data; Windows works the same.' 'disabled' $prot

    # Services from other companies that start with Windows. Windows' own services are never listed.
    foreach ($svc in @(Get-CimInstance Win32_Service -Filter "StartMode='Auto'" -ErrorAction SilentlyContinue | Sort-Object DisplayName)) {
        $exe = Get-ServiceExe "$($svc.PathName)"
        if (-not $exe -or $exe -match '^[A-Za-z]:\\Windows\\') { continue }
        $company = ''
        try { $company = "$((Get-Item -LiteralPath $exe -ErrorAction Stop).VersionInfo.CompanyName)".Trim() } catch { }
        $text = "$($svc.Name) $($svc.DisplayName) $company"
        $updater = $text -match 'update'
        if ($company -match 'Microsoft' -and -not $updater) { continue }
        $prot = ''
        if ($text -match $DeclutterSecurity) { $prot = 'Security software - leave it running.' }
        elseif ($text -match $DeclutterHardware) { $prot = 'Needed by hardware or its drivers.' }
        elseif ($managed -and $text -match 'intune|ccmexec|configuration manager') { $prot = $managedNote }
        if ($updater) { $lose = 'On manual it still updates through its scheduled task or when you open the app.' }
        elseif ($text -match 'remote|anydesk|teamviewer|rustdesk|splashtop') { $lose = 'Remote access: on manual nobody can connect to this PC until you start the program yourself.' }
        else { $lose = 'On manual it starts only when its program asks for it; some programs then lose background features such as sync or licence checks.' }
        $detail = 'Starts with Windows and runs in the background'
        if ($company) { $detail += " ($company)" }
        & $addService $svc.Name $svc.DisplayName "$detail." $lose 'demand' $prot ($updater -and -not $prot) 'Service'
    }
    $items
}

function Set-DeclutterOff($Item) {
    # Switches one item off and records each change so Undo can restore it exactly
    $failed = @()
    switch ($Item.Kind) {
        'Registry' {
            foreach ($t in $Item.Targets) {
                $key = Open-RegKey $t.Path
                try {
                    $old = $key.GetValue($t.Name, $null)
                    $key.SetValue($t.Name, [int]$t.Off, [Microsoft.Win32.RegistryValueKind]::DWord)
                } finally { $key.Close() }
                Add-Change @{ Type = 'Registry'; Key = $t.Path; Name = $t.Name; Old = $old }
            }
        }
        'Tasks' {
            foreach ($t in @($Item.Targets | Where-Object { $_.Enabled })) {
                try {
                    Disable-ScheduledTask -TaskPath $t.Path -TaskName $t.Name -ErrorAction Stop | Out-Null
                    Add-Change @{ Type = 'Task'; TaskPath = $t.Path; TaskName = $t.Name }
                } catch { $failed += "$($t.Name): $($_.Exception.Message)" }
            }
        }
        'Service' {
            # Manual, not disabled: the service still starts when a program needs it
            foreach ($t in $Item.Targets) {
                $old = Get-ServiceStart $t.Name
                $r = Invoke-Native (Get-SystemExe 'sc.exe') "config `"$($t.Name)`" start= $($t.Off)"
                if ($r.ExitCode -ne 0) { $failed += "$($t.Name): sc.exe exit code $($r.ExitCode)"; continue }
                Add-Change @{ Type = 'Service'; Name = $t.Name; Old = $old }
            }
        }
    }
    if ($failed.Count) { throw ($failed -join '; ') }
}

function Invoke-Declutter {
    Write-Section 'Declutter: things running in the background'
    $bg = Get-BackgroundSummary
    Write-Line ('  Right now {0} programs run without a window, using {1} of memory. Largest:' -f $bg.Count, (Format-Size $bg.Bytes))
    foreach ($p in $bg.Top) { Write-Line ('    {0,-28} {1,9}  {2}' -f (Limit-Text $p.Name 28), (Format-Size $p.Bytes), $p.Company) DarkGray }
    while ($true) {
        $items = @(Get-DeclutterItems $script:TargetUser)
        $group = ''
        for ($i = 0; $i -lt $items.Count; $i++) {
            $item = $items[$i]
            if ($item.Group -ne $group) {
                $group = $item.Group
                Write-Line ''
                if ($group -eq 'Windows') { Write-Line '  Windows extras' White } else { Write-Line '  Services from other companies that start with Windows' White }
            }
            $status = 'ON '; $color = 'White'
            if (-not $item.On) { $status = 'off'; $color = 'DarkGray' }
            elseif ($item.Protected) { $status = 'lck'; $color = 'DarkGray' }
            $mark = ' '
            if ($item.On -and $item.Suggested -and -not $item.Protected) { $mark = '*' }
            Write-Line ('  {0,3}  [{1}]{2} {3}' -f ($i + 1), $status, $mark, $item.Title) $color
            $note = "$($item.Detail) You give up: $($item.Lose)"
            if ($item.Protected -and $item.On) { $note = "Locked: $($item.Protected)" }
            Write-Line "              $note" DarkGray
        }
        Write-Line ''
        Write-Line '  * = suggested. [lck] = security, hardware or organisation-managed; left alone. Undo turns everything back on.' DarkGray
        if ($DryRun) { Write-Line '  Dry run: nothing was changed.' Cyan; return }
        $answer = "$(Read-Host '  Numbers to switch off (e.g. 1,4), S for all suggested, or Enter to finish')".Trim()
        if (-not $answer) { return }
        if ($answer -match '^[sS]$') { $chosen = @($items | Where-Object { $_.On -and $_.Suggested -and -not $_.Protected }) }
        else {
            $chosen = @(foreach ($n in @($answer -split '[,\s]+' | Where-Object { $_ -match '^\d+$' })) {
                $idx = [int]$n - 1
                if ($idx -ge 0 -and $idx -lt $items.Count) { $items[$idx] } else { Write-Line "  $n is not in the list." Yellow }
            })
        }
        foreach ($item in $chosen) {
            if (-not $item.On) { Write-Line "  $($item.Title) is already off." DarkGray; continue }
            if ($item.Protected) { Write-Line "  $($item.Title) is locked: $($item.Protected)" Yellow; continue }
            try { Set-DeclutterOff $item; Write-Line "  $($item.Title) -> off" Green }
            catch { Write-Line "  $($item.Title): $($_.Exception.Message)" Yellow }
        }
        Write-Line '  Most changes take effect after you sign out or restart.' Cyan
    }
}

#endregion

#region Diagnose

function Invoke-Diagnose {
    $Findings.Clear()
    $script:AppState = Get-State
    $script:Capture = New-Object System.Collections.Generic.List[string]
    $user = $script:TargetUser

    Write-Section 'System'
    $os  = Get-CimInstance Win32_OperatingSystem
    $cs  = Get-CimInstance Win32_ComputerSystem
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $uptime = (Get-Date) - $os.LastBootUpTime
    Write-Line ('  {0} {1}, build {2}' -f $os.Caption, $os.OSArchitecture, $os.BuildNumber)
    Write-Line ('  {0} {1}' -f $cs.Manufacturer, $cs.Model)
    Write-Line ('  {0}, {1:N1} GB RAM' -f "$($cpu.Name)".Trim(), ($cs.TotalPhysicalMemory / 1GB))
    Write-Line ('  Running for {0} day(s) {1} hour(s). Checking user: {2}' -f $uptime.Days, $uptime.Hours, $user.Name)
    if (-not $user.IsSelf) { Write-Line "  Note: elevated as a different account; per-user checks look at $($user.Name)." Yellow }
    if ($uptime.TotalDays -ge 7) { Add-Finding Info 'System' "Not restarted for $([int]$uptime.TotalDays) days" -Advice 'Restart now and then to finish updates and release memory.' }
    if (Test-PendingReboot) { Add-Finding Info 'System' 'A restart is pending to finish installing updates' -Advice 'Restart before running Repair.' }
    $launch = Test-ShellLaunch
    if ($launch.Hung) {
        $text = Get-LaunchStuckText $launch
        Add-Finding Critical 'System' $text.Title $text.Detail $text.Advice
    } else {
        Write-Line ('  Program launches respond ({0} s).' -f $launch.Seconds)
        $pastStuck = @(Get-WatchIncidents | Where-Object { $_.Type -eq 'LaunchStuck' })
        if ($pastStuck.Count) {
            Add-Finding Warn 'System' "Program launches were stuck $($pastStuck.Count) time(s) while Watch was recording" `
                "Latest, $(([datetime]$pastStuck[-1].Time).ToString('yyyy-MM-dd HH:mm')): $($pastStuck[-1].Detail)" `
                'If it happens again, run Diagnose at that moment: it names the program that blocks launches.'
        }
    }

    Write-Section 'Disk health'
    Write-Line '  Reading SMART data and the last 30 days of storage events...' DarkGray
    $disks = @(Get-DiskInventory)
    $events = Get-StorageEvents -Days 30
    if (-not $disks.Count) { Add-Finding Info 'Disk' 'Could not list physical disks (the Storage module is unavailable).' }
    $diskIssue = $false
    foreach ($d in $disks) {
        $verdict = Get-DiskAssessment $d $events (Get-Baseline $d.Serial)
        if ($verdict.Kind -ne 'None') { $diskIssue = $true }
        $where = ''
        if ($d.Letters.Count) { $where = ' - ' + ($d.Letters -join ' ') }
        $title = 'Disk {0}: {1} ({2} GB, {3} {4}){5}' -f $d.Number, $d.Model, $d.SizeGB, $d.Bus, $d.Media, $where
        if ($verdict.Level -eq 'OK') { $title += ' - healthy' }
        $facts = @()
        if ($d.HasSmart) { $facts += Format-SmartFacts $d.SmartRaw }
        elseif ($d.Bus -eq 'USB') { $facts += 'SMART details are usually not available over USB.' }
        else { $facts += 'SMART details are not available through Windows for this drive.' }
        $extra = @()
        if ($d.TempC) { $extra += "temperature $($d.TempC) C" }
        if ($d.Wear) { $extra += "wear $($d.Wear)%" }
        if ($extra.Count) { $facts += ($extra -join ', ') }
        Add-Finding $verdict.Level 'Disk' $title ((@($facts) + @($verdict.Reasons)) -join "`n") $verdict.Advice
        Set-Baseline $d
    }

    Write-Section 'Storage errors and crashes (last 30 days)'
    $storageCrashes = @($events.Bugchecks | Where-Object { $_.Storage })
    $otherCrashes = @($events.Bugchecks | Where-Object { -not $_.Storage })
    if ($events.Resets -gt 0) {
        # When a disk result above already explains the cause, its advice covers this too
        $advice = 'Usually a loose or faulty cable, a failing drive or an outdated storage driver.'
        if ($diskIssue) { $advice = '' }
        Add-Finding Warn 'Disk' "$($events.Resets) storage controller reset(s), $($events.ResetsLast24h) in the last 24 h" `
            'A drive stopped responding and Windows had to reset the controller (event 129). See the disk results above.' $advice
    }
    if ($storageCrashes.Count) {
        $list = ($storageCrashes | Select-Object -First 3 | ForEach-Object { "$($_.Time): bugcheck $($_.Code)" }) -join "`n"
        Add-Finding Critical 'Crash' "$($storageCrashes.Count) crash(es) caused by failed disk reads" $list `
            'Windows crashed because it could not read its own files from disk. Fix the disk problem before running repair tools - they can crash the same way.'
    }
    if ($otherCrashes.Count) {
        $list = ($otherCrashes | Select-Object -First 3 | ForEach-Object { "$($_.Time): bugcheck $($_.Code)" }) -join "`n"
        Add-Finding Warn 'Crash' "$($otherCrashes.Count) other crash(es) (blue screens)" $list 'Search for the bugcheck code; drivers and RAM are common causes.'
    }
    if ($events.Unexpected -gt 0) { Add-Finding Info 'Crash' "$($events.Unexpected) unexpected shutdown(s)" 'Power loss, holding the power button, or a crash.' }
    foreach ($g in @($events.Ntfs | Group-Object Drive)) {
        $latest = $g.Group | Sort-Object Time -Descending | Select-Object -First 1
        $drive = 'a volume'
        $advice = 'Check the drive named in the event with: chkdsk <drive>: /scan'
        if ($g.Name) { $drive = $g.Name; $advice = "Check it with: chkdsk $($g.Name) /scan  (online and safe - avoid /r on a drive with errors)" }
        if ($g.Name -eq $env:SystemDrive) { $advice = 'Run Repair; it checks the system drive and can schedule chkdsk /f for the next restart.' }
        Add-Finding Warn 'File system' "$($g.Count) file system warning(s) for $drive" "Latest, $($latest.Time): $($latest.Text)" $advice
    }
    if (-not ($events.Resets -or $events.Bugchecks.Count -or $events.Unexpected -or $events.Ntfs.Count)) { Add-Finding OK 'Disk' 'No storage resets, crashes or file system warnings' }

    Write-Section 'Graphics and display (last 30 days)'
    $since30 = (Get-Date).AddDays(-30)
    $desktopCrashes = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Dwminit'; StartTime = $since30 } -ErrorAction SilentlyContinue)
    $driverResets = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Display'; Id = 4101; StartTime = $since30 } -ErrorAction SilentlyContinue)
    $gpuLosses = @(Get-WatchIncidents | Where-Object { $_.Type -eq 'GpuLost' })
    if ($gpuLosses.Count) {
        $advice = 'Switch PCI Express link power saving off (Optimize). If it still happens, reseat the card and its power cables, and check the power supply.'
        $activeScheme = Get-ActiveScheme
        if ($activeScheme -and (Get-PowerValue $activeScheme $PwrAspm) -eq 0) {
            $advice = 'PCI Express link power saving is already off, so look at the hardware: reseat the card and its power cables (no adapters or splitters), and test with another power supply.'
        }
        Add-Finding Critical 'Display' "The graphics card dropped out $($gpuLosses.Count) time(s) while Watch was recording" `
            "Latest: $(([datetime]$gpuLosses[-1].Time).ToString('yyyy-MM-dd HH:mm')). The screens on it go black, sound keeps playing and its fans run at full speed; only a restart brings it back." $advice
    }
    if ($desktopCrashes.Count) {
        $days = ($desktopCrashes | Group-Object { $_.TimeCreated.ToString('yyyy-MM-dd') } | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ', '
        Add-Finding Warn 'Display' "Windows' desktop (dwm.exe) crashed $($desktopCrashes.Count) time(s)" "On: $days. The screens go black or flicker while sound keeps playing." `
            'Start Watch so the next black screen is recorded together with what the graphics card was doing.'
    }
    if ($driverResets.Count) {
        Add-Finding Warn 'Display' "The graphics driver stopped responding $($driverResets.Count) time(s)" 'Windows reset the graphics driver (event 4101).' `
            'Clean-install the graphics driver; if it keeps happening, check the card and its power.'
    }
    $displayTrouble = [bool]($gpuLosses.Count -or $desktopCrashes.Count -or $driverResets.Count)
    if (-not $displayTrouble) { Add-Finding OK 'Display' 'No graphics card dropouts, desktop crashes or driver resets recorded' }

    Write-Section 'Unusual behaviour (learned from this PC)'
    $model = Get-AnomalyModel
    if (-not $model) {
        Add-Finding Info 'Learned' 'The anomaly model has not learned this PC yet' -Advice "Run Watch for about 2 hours (Watch tab, or -Mode Watch). It learns this PC's normal readings and then warns about unusual ones."
    } else {
        Write-Line ('  Learned normal from {0} readings on {1}: {2}.' -f $model.Info.Samples, ([datetime]$model.Info.Trained).ToString('yyyy-MM-dd'), ($model.Features -join ', '))
        $unusual = @(Get-WatchIncidents | Where-Object { $_.Type -eq 'Unusual' })
        if ($unusual.Count) {
            Add-Finding Warn 'Learned' "Watch saw unusual behaviour $($unusual.Count) time(s) in the last 30 days" `
                "Latest, $(([datetime]$unusual[-1].Time).ToString('yyyy-MM-dd HH:mm')): $($unusual[-1].Detail)" `
                'The readings named first moved furthest from normal. High temperature or fan: clean the dust and check the case fans. Power or clocks stuck high at idle: see the GPU and power tab. Free RAM falling or desktop memory growing: a program is leaking memory; restart it. A new game or heavy work also looks unusual at first: if so, it is harmless.'
        } else { Add-Finding OK 'Learned' 'Nothing unusual recorded by Watch in the last 30 days' }
    }

    Write-Section 'File system and free space'
    foreach ($v in @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' -and $_.Size -gt 1GB } | Sort-Object DriveLetter)) {
        $pct = $v.SizeRemaining / $v.Size * 100
        $text = '{0}: {1} free of {2} ({3:N0}%)' -f $v.DriveLetter, (Format-Size $v.SizeRemaining), (Format-Size $v.Size), $pct
        if ("$($v.DriveLetter):" -eq $env:SystemDrive -and ($pct -lt 10 -or $v.SizeRemaining -lt 10GB)) {
            Add-Finding Warn 'Space' "System drive is nearly full: $text" -Advice 'Run Clean, then move large files elsewhere. Windows Update and repair tools need about 10 GB free.'
        } elseif ($pct -lt 5) { Add-Finding Info 'Space' "Nearly full: $text" }
        else { Write-Line "  $text" }
    }
    if (-not $Quick) {
        Write-Line "  Checking the $env:SystemDrive file system read-only (a few minutes, nothing is changed)..." DarkGray
        if (Test-FileSystem) { Add-Finding OK 'File system' "$env:SystemDrive file system: no errors found" }
        else { Add-Finding Warn 'File system' "$env:SystemDrive file system has errors or is marked for checking" -Advice 'Run Repair; it can schedule chkdsk /f (not /r) for the next restart.' }
    }
    if (@($disks | Where-Object { $_.IsSsd }).Count) {
        $dn = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -ErrorAction SilentlyContinue).DisableDeleteNotification
        if ($dn -eq 1) { Add-Finding Warn 'SSD' 'TRIM is turned off' -Advice 'Run Optimize to turn it back on; without TRIM, SSDs slow down over time.' }
        else { Add-Finding OK 'SSD' 'TRIM is enabled' }
        $task = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue
        if ($task -and $task.State -eq 'Disabled') { Add-Finding Warn 'SSD' 'Weekly drive optimization is disabled' -Advice 'Run Optimize to re-enable it.' }
    }

    Write-Section 'Performance'
    $freeMem = $os.FreePhysicalMemory / $os.TotalVisibleMemorySize * 100
    $memText = '{0:N1} GB RAM, {1:N1} GB free ({2:N0}%)' -f ($os.TotalVisibleMemorySize / 1MB), ($os.FreePhysicalMemory / 1MB), $freeMem
    if ($freeMem -lt 10) {
        $hogs = (Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 5 | ForEach-Object { '{0} {1:N0} MB' -f $_.ProcessName, ($_.WorkingSet64 / 1MB) }) -join ', '
        Add-Finding Warn 'Memory' "Memory is nearly full: $memText" "Largest: $hogs" 'Close programs you are not using, or add RAM.'
    } else { Add-Finding OK 'Memory' "Memory: $memText" }
    $sticks = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)
    $rated = ($sticks | Measure-Object Speed -Minimum).Minimum
    $actual = ($sticks | Measure-Object ConfiguredClockSpeed -Minimum).Minimum
    # Some systems report the configured speed as half the rated value (MHz vs MT/s); ignore that case
    if ($rated -and $actual -and $actual -lt $rated -and [math]::Abs($actual * 2 - $rated) -gt 50) {
        Add-Finding Info 'Memory' "RAM runs at $actual MHz but is rated for $rated MHz" -Advice 'Enabling XMP/DOCP/EXPO in the BIOS can help a little; mixed modules may not be stable at the rated speed.'
    }

    if (-not $Quick) {
        Write-Line '  Sampling disk and CPU activity for 10 seconds (leave the PC idle)...' DarkGray
        $act = Measure-Activity -Seconds 10
        foreach ($s in $act.Disks) {
            $d = $disks | Where-Object { $_.Number -eq $s.Number } | Select-Object -First 1
            $text = 'Disk {0}: {1:N0} reads / {2:N0} writes, average {3:N1} ms read / {4:N1} ms write, busy {5:N0}%' -f $s.Number, $s.Reads, $s.Writes, $s.ReadMs, $s.WriteMs, $s.BusyPct
            $ssd = [bool]($d -and $d.IsSsd)
            $limit = 60; $normal = 'A healthy hard disk answers in 5-20 ms.'
            if ($ssd) { $limit = 20; $normal = 'A healthy SSD answers in under 5 ms.' }
            if (($s.Reads + $s.Writes) -ge 20 -and [math]::Max($s.ReadMs, $s.WriteMs) -gt $limit) {
                Add-Finding Warn 'Performance' "Disk $($s.Number) is responding slowly" "$text`n$normal" 'See the disk results: connection errors, a nearly full SSD or a failing drive are the usual causes.'
            } else { Write-Line "  $text" }
        }
        $top = @($act.Cpu | Select-Object -First 5)
        if ($top.Count) { Write-Line ('  Top CPU: ' + (($top | ForEach-Object { '{0} {1:N0}%' -f $_.Name, $_.Percent }) -join ', ')) }
        foreach ($p in $top) {
            if ($p.Name -eq 'explorer' -and $p.Percent -ge 5) {
                Add-Finding Info 'Performance' "Windows Explorer is busy ($($p.Percent)% CPU while idle)" 'Usually an open folder that a sync app keeps changing, or a third-party Explorer add-on (listed below).'
            } elseif ($p.Percent -ge 25) { Add-Finding Info 'Performance' "$($p.Name) is using $($p.Percent)% of the CPU" }
        }
    }

    $pageFiles = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue)
    if (-not $pageFiles.Count) { Add-Finding Info 'Memory' 'No page file' -Advice 'Some programs fail without one; consider letting Windows manage it.' }
    foreach ($pf in $pageFiles) {
        $bus = Get-DriveBus $pf.Name
        if ($bus -and $bus.Bus -eq 'USB') { Add-Finding Warn 'Memory' "The page file is on a USB drive ($($pf.Name))" -Advice 'Move it to an internal drive: System > Advanced system settings > Performance > Virtual memory.' }
    }

    $sysSsd = @($disks | Where-Object { $_.IsSystem -and $_.IsSsd }).Count -gt 0
    $folders = [ordered]@{ 'Roaming AppData' = $user.AppData; 'Local AppData' = $user.LocalAppData; 'Temp folder' = $user.Temp; 'Desktop' = $user.Desktop; 'Documents' = $user.Documents }
    foreach ($k in $folders.Keys) {
        $bus = Get-DriveBus $folders[$k]
        if (-not $bus) { continue }
        if ($bus.Bus -eq 'USB') {
            Add-Finding Warn 'Performance' "$k is on a USB drive ($($folders[$k]))" "Drive: $($bus.Model) ($($bus.Media))." `
                'Apps read this folder all the time; a USB disk (especially one that goes to sleep) makes them slow to start. Move it back to the internal SSD when there is room.'
        } elseif ($sysSsd -and $bus.Media -eq 'HDD' -and $k -match 'AppData|Temp') {
            Add-Finding Info 'Performance' "$k is on a hard disk ($($folders[$k]))" 'Apps start faster when it is on the SSD.'
        }
    }

    $startup = @(Get-StartupEntries $user)
    $enabled = @($startup | Where-Object { $_.Enabled })
    if ($enabled.Count) {
        $sev = 'Info'
        if ($enabled.Count -ge 12) { $sev = 'Warn' }
        Add-Finding $sev 'Startup' "$($enabled.Count) programs start with Windows" (($enabled | ForEach-Object { $_.Name }) -join ', ') 'Use Startup to switch off the ones you do not need right after signing in.'
    }

    $optimizers = @(Get-InstalledPrograms $user | Where-Object { $_ -match $OptimizerPattern } | Sort-Object -Unique)
    if ($optimizers.Count) {
        Add-Finding Info 'Software' "PC 'optimizer' utilities installed: $($optimizers -join ', ')" `
            'They run background services and add Explorer extensions. Windows maintains itself; if you do not rely on them, consider removing them. This tool never uninstalls software.'
    }
    $extras = @(Get-DeclutterItems $user | Where-Object { $_.On -and $_.Suggested -and -not $_.Protected })
    if ($extras.Count) {
        Add-Finding Info 'Background' "$($extras.Count) background extra(s) could be switched off" (($extras | ForEach-Object { $_.Title }) -join ', ') `
            -Advice 'Use Declutter to switch off the ones you do not need; Undo turns them back on.'
    }
    $sync = @($SyncApps.Keys | Where-Object { Get-Process -Name $_ -ErrorAction SilentlyContinue } | ForEach-Object { $SyncApps[$_] })
    if ($sync.Count -ge 2) { Add-Finding Info 'Software' "$($sync.Count) cloud sync apps are running: $($sync -join ', ')" 'Each one watches your files and adds overlay icons to Explorer; quit the ones you do not need.' }

    $session = (Get-Process -Id $PID).SessionId
    $explorer = Get-Process explorer -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session } | Sort-Object WorkingSet64 -Descending | Select-Object -First 1
    if ($explorer) {
        $vendors = @($explorer.Modules | Where-Object { $_.Company -and $_.Company -notmatch 'Microsoft' } | ForEach-Object { $_.Company.Trim() } | Sort-Object -Unique)
        if ($vendors.Count) { Add-Finding Info 'Software' "Explorer add-ons loaded from: $($vendors -join ', ')" 'Third-party context-menu and overlay extensions run inside Explorer and can slow it down.' }
    }

    Write-Section 'Power use'
    $gpuReadings = @()
    if (Get-NvidiaSmi) {
        Write-Line '  Reading the graphics card for a few seconds...' DarkGray
        for ($i = 0; $i -lt 5; $i++) {
            $gpuReadings += @(Get-GpuStatus)
            if ($i -lt 4) { Start-Sleep -Milliseconds 800 }
        }
    }
    foreach ($g in @($gpuReadings | Group-Object Index)) {
        $verdict = Get-GpuIdleVerdict $g.Group
        if ($verdict) { Add-Finding $verdict.Severity 'Power' $verdict.Title $verdict.Detail $verdict.Advice }
    }
    if (-not $gpuReadings.Count) {
        $cards = (@(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ', ')
        Write-Line "  Graphics: $cards. Power readings need an NVIDIA card (nvidia-smi); the window's GPU monitor still shows load." DarkGray
    }
    $scheme = Get-ActiveScheme
    if ($scheme) {
        # Reported as facts only: whether a PC should sleep is the owner's choice
        $displayS = Get-PowerValue $scheme $PwrDisplayIdle
        $sleepS = Get-PowerValue $scheme $PwrSleepIdle
        $describe = { param($Seconds) if ($null -eq $Seconds) { 'unknown' } elseif ($Seconds -eq 0) { 'never' } else { "after $([int]($Seconds / 60)) min" } }
        Write-Line ('  On mains power: screens switch off {0}; the PC sleeps {1}.' -f (& $describe $displayS), (& $describe $sleepS))
        if ($displayS -eq 0) {
            Add-Finding Info 'Power' 'Screens never switch off' 'Monitors typically draw 10-30 W each. Switching them off after 5-15 minutes idle saves power without stopping anything that runs on the PC.'
        }

        # Deep PCI Express link power saving can stop a graphics card waking up on some PCs: it drops out at idle
        $aspm = Get-PowerValue $scheme $PwrAspm
        if ($aspm -gt 0 -and (Test-DiscreteGpu)) {
            $level = 'Moderate'
            if ($aspm -eq 2) { $level = 'Maximum' }
            if ($displayTrouble) {
                Add-Finding Warn 'Power' "PCI Express link power saving is on ($level) and the display has had problems" `
                    'In deep power saving, the link to the graphics card can fail to wake on some PCs. The card then drops out: black screens, sound still playing, fans at full speed.' `
                    'Run Optimize to switch PCI Express link power saving off on mains power (costs about 1-2 W).'
            } else {
                Add-Finding Info 'Power' "PCI Express link power saving: $level" 'If the screens ever go black while sound keeps playing, switching it off (Optimize) is the first thing to try.'
            }
        }

        $hasSata = @($disks | Where-Object { $_.Bus -in 'SATA', 'ATA', 'RAID' }).Count -gt 0
        $lpm = Get-PowerValue $scheme $PwrAhciLpm
        if ($hasSata -and $null -ne $lpm -and $lpm -ne 0 -and $events.Resets -gt 0) {
            Add-Finding Warn 'Power' 'SATA link power saving is on while storage resets are being logged' -Advice 'Run Optimize to set the link to Active on mains power.'
        }
        $hasHdd = @($disks | Where-Object { $_.Media -eq 'HDD' -and $_.Bus -ne 'USB' }).Count -gt 0
        $idle = Get-PowerValue $scheme $PwrDiskIdle
        if ($hasHdd -and $idle -gt 0) {
            Add-Finding Info 'Power' "Hard disks spin down after $([int]($idle / 60)) minutes on mains power" -Advice 'Run Optimize to keep them spinning; this removes multi-second pauses on desktops.'
        }
    }

    Save-State
    Show-Summary
    $report = Write-Report
    $script:Capture = $null
    if ($report) { Write-Line "  Report saved: $report" Cyan }
    if ($script:GuiSync) { $script:GuiSync.LastReport = $report }
}

function Show-Summary {
    Write-Section 'Summary'
    $crit = @($Findings | Where-Object { $_.Severity -eq 'Critical' })
    $warn = @($Findings | Where-Object { $_.Severity -eq 'Warn' })
    $info = @($Findings | Where-Object { $_.Severity -eq 'Info' })
    $color = 'Green'
    if ($warn.Count) { $color = 'Yellow' }
    if ($crit.Count) { $color = 'Red' }
    Write-Line ('  {0} critical, {1} warning(s), {2} note(s)' -f $crit.Count, $warn.Count, $info.Count) $color
    $steps = @(@($crit + $warn) | Where-Object { $_.Advice } | ForEach-Object { $_.Advice } | Select-Object -Unique)
    if ($steps.Count) {
        Write-Line ''
        Write-Line '  Recommended next steps, most important first:' White
        for ($i = 0; $i -lt $steps.Count; $i++) { Write-Line ('   {0}. {1}' -f ($i + 1), $steps[$i]) White }
    }
    Write-Line ''
    Write-Line '  Fixes in this tool: Clean (free space), Optimize (SSD, PCIe and power), Startup, Declutter (background extras), Repair (DISM + SFC), Undo. Watch records black screens.' DarkGray
}

function Write-Report {
    $name = '{0}-Report-{1:yyyyMMdd-HHmm}.txt' -f $AppName, (Get-Date)
    $header = @("$AppName $AppVersion report", "Computer: $env:COMPUTERNAME", "Date: $(Get-Date)", '')
    foreach ($dir in @($script:TargetUser.Desktop, $DataDir)) {
        if (-not $dir) { continue }
        $path = Join-Path $dir $name
        try { Set-Content -LiteralPath $path -Value ($header + $script:Capture) -Encoding UTF8 -ErrorAction Stop; return $path } catch { }
    }
    $null
}

#endregion

#region Clean

function Invoke-Clean {
    Write-Section 'Clean cache files'
    Write-Line '  Only well-known cache and temp folders are touched. Documents, settings, browser'
    Write-Line '  history, passwords and the Recycle Bin are never deleted. Files in use are skipped.'
    Write-Line '  Measuring...' DarkGray
    $plan = @(Get-CleanPlan $script:TargetUser)

    $wuPath = Join-Path $env:windir 'SoftwareDistribution\Download'
    $wuSize = Get-FolderSize $wuPath
    $wuBlock = ''
    if (Test-PendingReboot) { $wuBlock = 'restart first - updates are waiting' }
    elseif ((Get-Service TrustedInstaller -ErrorAction SilentlyContinue).Status -eq 'Running') { $wuBlock = 'Windows is installing updates' }
    $doPath = Join-Path $env:windir 'ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache'
    $doSize = [long]0
    if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) { $doSize = Get-FolderSize $doPath }

    foreach ($g in @($plan | Group-Object Name)) {
        $first = $g.Group[0]
        $sum = [long]($g.Group | Measure-Object Size -Sum).Sum
        if ($first.BlockedBy) { $status = "skipped - $($first.BlockedBy) is running"; $color = 'DarkGray' }
        elseif ($first.Kind -eq 'CrashDump') { $status = 'crash dumps (optional)'; $color = 'Gray' }
        else { $status = 'will be cleaned'; $color = 'White' }
        Write-Line ('  {0,-36} {1,10}  {2}' -f $g.Name, (Format-Size $sum), $status) $color
    }
    if ($wuSize -gt 0) {
        $status = 'will be cleaned'; $color = 'White'
        if ($wuBlock) { $status = "skipped - $wuBlock"; $color = 'DarkGray' }
        Write-Line ('  {0,-36} {1,10}  {2}' -f 'Windows Update downloads', (Format-Size $wuSize), $status) $color
    }
    if ($doSize -gt 0) { Write-Line ('  {0,-36} {1,10}  {2}' -f 'Delivery Optimization cache', (Format-Size $doSize), 'will be cleaned') White }

    # Recycle Bins are reported, never emptied. Each account has its own folder named after its SID;
    # folders of other or deleted accounts (e.g. an old Windows install) do not show in the user's Recycle Bin.
    $otherBins = $false
    foreach ($v in @(Get-Volume -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' } | Sort-Object DriveLetter)) {
        $mine = [long]0; $others = [long]0
        foreach ($sidDir in @(Get-ChildItem -LiteralPath ("{0}:\`$Recycle.Bin" -f $v.DriveLetter) -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($sidDir.Name -eq $script:TargetUser.Sid) { $mine += Get-FolderSize $sidDir.FullName }
            else { $others += Get-FolderSize $sidDir.FullName }
        }
        if ($mine -gt 100MB) { Write-Line ('  Recycle Bin on {0}: {1} - not touched; empty it yourself if you are sure.' -f $v.DriveLetter, (Format-Size $mine)) DarkGray }
        if ($others -gt 100MB) { Write-Line ('  Recycle Bin folders of other or old accounts on {0}: {1} - not touched.' -f $v.DriveLetter, (Format-Size $others)) DarkGray; $otherBins = $true }
    }
    if ($otherBins) { Write-Line '  (Those do not appear in your Recycle Bin - often left over from a previous Windows install. Remove them only if you are sure.)' DarkGray }
    if (Test-Path -LiteralPath (Join-Path $env:SystemDrive 'Windows.old')) {
        Write-Line '  Windows.old (the previous Windows version) is present - not touched. Remove it under Settings > System > Storage > Temporary files if you will not roll back.' DarkGray
    }

    $cleanItems = @($plan | Where-Object { $_.Kind -eq 'Cache' -and -not $_.BlockedBy })
    $dumpItems  = @($plan | Where-Object { $_.Kind -eq 'CrashDump' -and -not $_.BlockedBy })
    $total = [long]($cleanItems | Measure-Object Size -Sum).Sum + $doSize
    if (-not $wuBlock) { $total += $wuSize }
    $dumpTotal = [long]($dumpItems | Measure-Object Size -Sum).Sum
    Write-Line ''
    Write-Line ('  Cache that can be freed now: {0}' -f (Format-Size $total)) Cyan
    if ($dumpTotal -gt 0) { Write-Line ('  Crash dumps: {0} more (only needed to investigate past crashes)' -f (Format-Size $dumpTotal)) }
    if ($DryRun) { Write-Line '  Dry run: nothing was deleted.' Cyan; return }

    $doCache = ($total -gt 0) -and (Confirm-Step ('Delete the cache files listed above ({0})?' -f (Format-Size $total)))
    $doDumps = $false
    if ($dumpTotal -gt 0) {
        # In the window, the "Also crash dump files" checkbox has already answered this
        if ($IncludeCrashDumps) { $doDumps = $true }
        elseif (-not $Yes -and -not $script:GuiSync) { $doDumps = Confirm-Step ('Also delete the crash dump files ({0})?' -f (Format-Size $dumpTotal)) }
    }
    if (-not $doCache -and -not $doDumps) { Write-Line '  Nothing was deleted.'; return }

    $before = Get-FreeSpaceMap
    $items = @()
    if ($doCache) { $items += $cleanItems }
    if ($doDumps) { $items += $dumpItems }
    $skipped = 0
    foreach ($item in $items) {
        if ($item.IsFile) {
            try { Remove-Item -LiteralPath $item.Path -Force -ErrorAction Stop } catch { $skipped++ }
        } else { $skipped += Remove-FolderContents $item.Path $item.MinAgeDays }
        Write-Log "Cleaned $($item.Path)"
    }
    if ($doCache -and -not $wuBlock -and $wuSize -gt 0) {
        $svc = Get-Service wuauserv -ErrorAction SilentlyContinue
        $wasRunning = [bool]($svc -and $svc.Status -eq 'Running')
        Stop-Service wuauserv -Force -ErrorAction SilentlyContinue
        $skipped += Remove-FolderContents $wuPath
        if ($wasRunning) { Start-Service wuauserv -ErrorAction SilentlyContinue }
        Write-Log "Cleaned $wuPath"
    }
    if ($doCache -and $doSize -gt 0) {
        try { Delete-DeliveryOptimizationCache -Force -ErrorAction Stop } catch { Write-Line "  Delivery Optimization cache: $($_.Exception.Message)" Yellow }
    }

    $after = Get-FreeSpaceMap
    foreach ($k in $after.Keys) {
        $gain = $after[$k] - $before[$k]
        if ($gain -gt 10MB) { Write-Line ('  Freed {0} on {1}: ({2} free now)' -f (Format-Size $gain), $k, (Format-Size $after[$k])) Green }
    }
    if ($skipped) { Write-Line "  $skipped file(s) were in use and were left alone." DarkGray }
}

#endregion

#region Optimize

function Invoke-Optimize {
    Write-Section 'Optimize SSD and disk power settings'
    $physical = @(Get-PhysicalDisk -ErrorAction SilentlyContinue)
    $actions = New-Object System.Collections.Generic.List[object]

    $ssdLetters = @()
    foreach ($pd in @($physical | Where-Object { "$($_.MediaType)" -eq 'SSD' -or "$($_.BusType)" -eq 'NVMe' })) {
        $ssdLetters += @(Get-Partition -DiskNumber ([int]$pd.DeviceId) -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | ForEach-Object { "$($_.DriveLetter)" } |
            Where-Object { (Get-Volume -DriveLetter $_ -ErrorAction SilentlyContinue).FileSystem -in 'NTFS', 'ReFS' })
    }
    if ($ssdLetters.Count) {
        $dn = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -ErrorAction SilentlyContinue).DisableDeleteNotification
        if ($dn -eq 1) { $actions.Add([pscustomobject]@{ Type = 'Trim'; Text = 'Turn TRIM back on for SSDs' }) }
        foreach ($l in $ssdLetters) {
            $actions.Add([pscustomobject]@{ Type = 'Retrim'; Letter = $l; Text = "Send TRIM to ${l}: so the SSD knows which blocks are free (no data is touched)" })
        }
    }
    $task = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue
    if ($task -and $task.State -eq 'Disabled') { $actions.Add([pscustomobject]@{ Type = 'DefragTask'; Text = 'Re-enable the weekly drive optimization task' }) }

    $scheme = Get-ActiveScheme
    if ($scheme) {
        $hasSata = @($physical | Where-Object { "$($_.BusType)" -in 'SATA', 'ATA', 'RAID' }).Count -gt 0
        $lpm = Get-PowerValue $scheme $PwrAhciLpm
        if ($hasSata -and $null -ne $lpm -and $lpm -ne 0) {
            $actions.Add([pscustomobject]@{ Type = 'Power'; Sub = $PwrSubDisk; Setting = $PwrAhciLpm; Old = $lpm; New = 0; Text = 'SATA link power management -> Active on mains power (avoids link wake-up delays and resets)' })
        }
        $hasHdd = @($physical | Where-Object { "$($_.MediaType)" -eq 'HDD' -and "$($_.BusType)" -ne 'USB' }).Count -gt 0
        $idle = Get-PowerValue $scheme $PwrDiskIdle
        if ($hasHdd -and $null -ne $idle -and $idle -ne 0) {
            $actions.Add([pscustomobject]@{ Type = 'Power'; Sub = $PwrSubDisk; Setting = $PwrDiskIdle; Old = $idle; New = 0; Text = "Internal hard disks -> never spin down on mains power (now after $([int]($idle / 60)) min)" })
        }
        $aspm = Get-PowerValue $scheme $PwrAspm
        if ($null -ne $aspm -and $aspm -ne 0 -and (Test-DiscreteGpu)) {
            $actions.Add([pscustomobject]@{ Type = 'Power'; Sub = $PwrSubPcie; Setting = $PwrAspm; Old = $aspm; New = 0; Text = 'PCI Express link power saving -> Off on mains power (keeps the graphics card from dropping out when idle; about 1-2 W)' })
        }
    }

    if (-not $actions.Count) { Write-Line '  Nothing to change - already optimized.' Green; return }
    Write-Line '  Planned changes (settings can be reverted with Undo):'
    foreach ($a in $actions) { Write-Line "   - $($a.Text)" }
    if ($DryRun) { Write-Line '  Dry run: nothing was changed.' Cyan; return }
    if (-not (Confirm-Step 'Apply these changes?')) { Write-Line '  Cancelled.'; return }

    $powercfg = Get-SystemExe 'powercfg.exe'
    foreach ($a in $actions) {
        Write-Line "  $($a.Text)" White
        try {
            switch ($a.Type) {
                'Trim' {
                    [void](Invoke-Native (Get-SystemExe 'fsutil.exe') 'behavior set DisableDeleteNotify 0')
                    Add-Change @{ Type = 'Trim'; Old = 1 }
                }
                'Retrim' { Optimize-Volume -DriveLetter $a.Letter -ReTrim -ErrorAction Stop }
                'DefragTask' {
                    Enable-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction Stop | Out-Null
                    Add-Change @{ Type = 'DefragTask'; Old = 'Disabled' }
                }
                'Power' {
                    $r = Invoke-Native $powercfg "-setacvalueindex $scheme $($a.Sub) $($a.Setting) $($a.New)"
                    if ($r.ExitCode -ne 0) { throw "powercfg exit code $($r.ExitCode)" }
                    [void](Invoke-Native $powercfg "-setactive $scheme")
                    Add-Change @{ Type = 'Power'; Scheme = $scheme; Sub = $a.Sub; Setting = $a.Setting; Old = $a.Old }
                }
            }
            Write-Line '    done' Green
        } catch { Write-Line "    failed: $($_.Exception.Message)" Yellow }
    }
}

#endregion

#region Startup

function Invoke-Startup {
    Write-Section 'Startup programs'
    while ($true) {
        $entries = @(Get-StartupEntries $script:TargetUser)
        if (-not $entries.Count) { Write-Line '  No startup programs found.'; return }
        for ($i = 0; $i -lt $entries.Count; $i++) {
            $e = $entries[$i]
            $status = 'off'; $color = 'DarkGray'
            if ($e.Enabled) { $status = 'ON '; $color = 'White' }
            if ($e.Protected) { $status = 'win' }
            Write-Line ('  {0,3}  [{1}]  {2,-42} {3}' -f ($i + 1), $status, (Limit-Text $e.Name 42), $e.Scope) $color
        }
        Write-Line '  [win] = Windows security, always left on. Changes can be reverted with Undo or Task Manager.' DarkGray
        if ($DryRun) { return }
        $answer = "$(Read-Host '  Numbers to switch on/off (e.g. 2,5), or Enter to finish')".Trim()
        if (-not $answer) { return }
        foreach ($n in @($answer -split '[,\s]+' | Where-Object { $_ -match '^\d+$' })) {
            $idx = [int]$n - 1
            if ($idx -lt 0 -or $idx -ge $entries.Count) { Write-Line "  $n is not in the list." Yellow; continue }
            $e = $entries[$idx]
            if ($e.Protected) { Write-Line "  $($e.Name) is part of Windows security and stays on." Yellow; continue }
            try {
                Set-StartupState $e (-not $e.Enabled)
                $now = 'on'
                if ($e.Enabled) { $now = 'off' }
                Write-Line "  $($e.Name) -> $now" Green
            } catch { Write-Line "  Could not change $($e.Name): $($_.Exception.Message)" Yellow }
        }
    }
}

#endregion

#region Repair

function Invoke-Repair {
    Write-Section 'Repair Windows system files'
    Write-Line '  Checking the system drive first...' DarkGray
    $disks = @(Get-DiskInventory)
    $events = Get-StorageEvents -Days 30
    $sys = $disks | Where-Object { $_.IsSystem } | Select-Object -First 1
    $gate = 'OK'
    if ($sys) {
        $verdict = Get-DiskAssessment $sys $events (Get-Baseline $sys.Serial)
        $recent = $events.PerDisk[$sys.Number]
        $last24 = 0
        if ($recent) { $last24 = $recent.Last24h }
        if ($verdict.Kind -eq 'Media' -and $verdict.Level -eq 'Critical') {
            $gate = 'Failing'
            Write-Line '  The system drive shows signs of physical failure:' Red
            foreach ($r in $verdict.Reasons) { Write-Line "   - $r" Red }
            Write-Line '  DISM and SFC read and rewrite thousands of files; on a failing drive that can' Red
            Write-Line '  make things worse. Back up your files before going on.' Red
        } elseif ($verdict.Kind -eq 'Connection' -and $last24 -gt 0) {
            $gate = 'Unstable'
            Write-Line "  The system drive's connection produced $last24 error(s) in the last 24 hours." Yellow
            Write-Line '  Under heavy reads, PCs in this state often crash part-way through a repair.' Yellow
            Write-Line "  Fix the cause first: $($verdict.Advice)" Yellow
        } else { Write-Line '  System drive check passed.' Green }
    }
    $free = (Get-Volume -DriveLetter $env:SystemDrive[0] -ErrorAction SilentlyContinue).SizeRemaining

    if ($DryRun) {
        Write-Line '  Dry run: would run DISM /RestoreHealth, SFC /scannow and a read-only file system check.' Cyan
        return
    }
    if ($gate -eq 'Failing' -and -not (Confirm-Typed 'Continue anyway?' 'I HAVE A BACKUP')) { Write-Line '  Cancelled.'; return }
    if ($gate -eq 'Unstable' -and -not (Confirm-Typed 'Run the repair anyway?' 'CONTINUE')) { Write-Line '  Cancelled.'; return }
    if ($free -and $free -lt 5GB) {
        Write-Line ('  Only {0} free on {1}. DISM may fail without enough space - run Clean first.' -f (Format-Size $free), $env:SystemDrive) Yellow
        if (-not (Confirm-Step 'Continue anyway?')) { return }
    }
    if (Test-PendingReboot) {
        Write-Line '  Windows is waiting for a restart to finish updates. Restarting first gives better results.' Yellow
        if (-not (Confirm-Step 'Continue without restarting?')) { return }
    }
    if (-not (Confirm-Step 'Run DISM and SFC now? This takes 15-60 minutes.')) { Write-Line '  Cancelled.'; return }

    # The console shows DISM and SFC progress inline; behind the window they get their own console
    $inline = -not $script:GuiSync
    Write-Line ''
    Write-Line '  Step 1 of 3: DISM /Online /Cleanup-Image /RestoreHealth' Cyan
    if (-not $inline) { Write-Line '  Progress is shown in a separate window.' DarkGray }
    $dism = Start-Process -FilePath (Get-SystemExe 'dism.exe') -ArgumentList '/Online /Cleanup-Image /RestoreHealth' -NoNewWindow:$inline -Wait -PassThru
    if ($dism.ExitCode -eq 0) { Write-Line '  DISM finished: the Windows component store is healthy.' Green }
    else { Write-Line ('  DISM ended with code {0}. It needs internet access to download repair files; details in {1}\Logs\DISM\dism.log' -f $dism.ExitCode, $env:windir) Yellow }

    Write-Line ''
    Write-Line '  Step 2 of 3: SFC /scannow' Cyan
    $sfc = Start-Process -FilePath (Get-SystemExe 'sfc.exe') -ArgumentList '/scannow' -NoNewWindow:$inline -Wait -PassThru
    Write-Line ('  SFC finished (code {0}). Details: {1}\Logs\CBS\CBS.log' -f $sfc.ExitCode, $env:windir)

    Write-Line ''
    Write-Line "  Step 3 of 3: read-only file system check of $env:SystemDrive" Cyan
    if (Test-FileSystem) { Write-Line '  No file system errors.' Green }
    else {
        Write-Line '  File system errors were found.' Yellow
        if (Confirm-Step 'Schedule a repair (chkdsk /f) for the next restart?') {
            [void](Invoke-Native (Get-SystemExe 'fsutil.exe') "dirty set $env:SystemDrive")
            Write-Line '  Scheduled: the check runs before Windows starts next time.' Green
        }
    }
    Write-Line ''
    Write-Line '  Restart the PC to complete the repairs. This tool never restarts it for you.' Cyan
}

#endregion

#region Undo

function Get-ChangeText($Change) {
    switch ($Change.Type) {
        'Startup'    { "Startup program '$($Change.Name)' on/off state" }
        'Power'      {
            if ($Change.Setting -eq $PwrAhciLpm) { "SATA link power management (back to mode $($Change.Old))" }
            elseif ($Change.Setting -eq $PwrAspm) { "PCI Express link power saving (back to mode $($Change.Old))" }
            else { "Hard disk spin-down on mains power (back to $([int]($Change.Old / 60)) min)" }
        }
        'WatchTask'  { 'Watch starting with Windows (removed)' }
        'Trim'       { 'TRIM setting (back to off)' }
        'DefragTask' { 'Weekly drive optimization task (back to disabled)' }
        'Registry'   {
            $was = 'Windows default'
            if ($null -ne $Change.Old) { $was = $Change.Old }
            "Setting $($Change.Name) (back to $was)"
        }
        'Service'    { "Service $($Change.Name) (back to start type $($Change.Old))" }
        'Task'       { "Scheduled task $($Change.TaskName) (back to enabled)" }
        default      { $Change.Type }
    }
}

function Invoke-Undo {
    Write-Section 'Undo changes made by this tool'
    $script:AppState = Get-State
    $changes = @($script:AppState.Changes)
    if (-not $changes.Count) { Write-Line '  Nothing to undo.'; return }
    foreach ($c in $changes) { Write-Line ('  {0}  {1}' -f $c.Date, (Get-ChangeText $c)) }
    if ($DryRun) { Write-Line '  Dry run: nothing was changed.' Cyan; return }
    if (-not (Confirm-Step "Revert these $($changes.Count) change(s)?")) { Write-Line '  Cancelled.'; return }

    $powercfg = Get-SystemExe 'powercfg.exe'
    $remaining = @()
    for ($i = $changes.Count - 1; $i -ge 0; $i--) {
        $c = $changes[$i]
        try {
            switch ($c.Type) {
                'Startup' {
                    $key = Open-RegKey $c.Key
                    try {
                        if ($c.Old) { $key.SetValue($c.Name, [Convert]::FromBase64String($c.Old), [Microsoft.Win32.RegistryValueKind]::Binary) }
                        else { $key.DeleteValue($c.Name, $false) }
                    } finally { $key.Close() }
                }
                'Power' {
                    # Changes recorded before version 1.3 have no group: they were all hard disk settings
                    $sub = $PwrSubDisk
                    if ($c.PSObject.Properties['Sub'] -and $c.Sub) { $sub = $c.Sub }
                    $r = Invoke-Native $powercfg "-setacvalueindex $($c.Scheme) $sub $($c.Setting) $($c.Old)"
                    if ($r.ExitCode -ne 0) { throw "powercfg exit code $($r.ExitCode)" }
                    $active = Get-ActiveScheme
                    if ($active) { [void](Invoke-Native $powercfg "-setactive $active") }
                }
                'Trim' { [void](Invoke-Native (Get-SystemExe 'fsutil.exe') "behavior set DisableDeleteNotify $($c.Old)") }
                'DefragTask' { Disable-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction Stop | Out-Null }
                'Registry' {
                    $key = Open-RegKey $c.Key
                    try {
                        if ($null -eq $c.Old) { $key.DeleteValue($c.Name, $false) }
                        else { $key.SetValue($c.Name, [int]$c.Old, [Microsoft.Win32.RegistryValueKind]::DWord) }
                    } finally { $key.Close() }
                }
                'Service' {
                    $r = Invoke-Native (Get-SystemExe 'sc.exe') "config `"$($c.Name)`" start= $($c.Old)"
                    if ($r.ExitCode -ne 0) { throw "sc.exe exit code $($r.ExitCode)" }
                }
                'Task' { Enable-ScheduledTask -TaskPath $c.TaskPath -TaskName $c.TaskName -ErrorAction Stop | Out-Null }
                'WatchTask' { Unregister-ScheduledTask -TaskPath $WatchTaskPath -TaskName $WatchTaskName -Confirm:$false -ErrorAction SilentlyContinue }
            }
            Write-Line "  Reverted: $(Get-ChangeText $c)" Green
        } catch {
            Write-Line "  Could not revert $(Get-ChangeText $c): $($_.Exception.Message)" Yellow
            $remaining = @($c) + $remaining
        }
    }
    $script:AppState.Changes = $remaining
    Save-State
}

#endregion

#region Menu

function Show-Menu {
    while ($true) {
        Write-Line ''
        Write-Line "  $AppName $AppVersion - diagnose first, repair safely" Cyan
        Write-Line '   1  Diagnose   read-only health check (start here)'
        Write-Line '   2  Clean      remove cache files to free space'
        Write-Line '   3  Optimize   SSD TRIM and disk power settings'
        Write-Line '   4  Startup    turn startup programs on or off'
        Write-Line '   5  Repair     repair Windows files (DISM + SFC)'
        Write-Line '   6  Undo       revert changes made by this tool'
        Write-Line '   7  Declutter  switch off background extras you do not need'
        Write-Line '   8  Watch      record the graphics card and display; catch black screens'
        Write-Line '   G  Window     open the graphical version (with GPU monitor)'
        Write-Line '   Q  Quit'
        $choice = "$(Read-Host '  Choose')".Trim().ToUpper()
        switch ($choice) {
            '1' { Invoke-Diagnose }
            '2' { Invoke-Clean }
            '3' { Invoke-Optimize }
            '4' { Invoke-Startup }
            '5' { Invoke-Repair }
            '6' { Invoke-Undo }
            '7' { Invoke-Declutter }
            '8' { try { Invoke-Watch } catch { Write-Line "  Watch stopped: $($_.Exception.Message)" Yellow } }
            'G' { Show-Gui }
            'Q' { return }
            default { Write-Line '  Please choose 1-8, G or Q.' Yellow }
        }
    }
}

#endregion

}   # end of $EngineSource
. $EngineSource

#region Window

# Prepares a background runspace to run the engine for the window
$EngineBoot = @'
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
$script:GuiSync = $GuiSyncIn
$script:TargetUser = Get-TargetUser
$script:AppState = Get-State
'@

# Runs in its own runspace while the GPU tab is in use: a GPU reading every 2 s,
# per-program load every 6 s (that query is the expensive one)
$MonitorLoop = @'
$prev = Get-GpuEngineSnapshot
$tick = 1
while (-not $GuiSyncIn.StopMonitor) {
    $status = @(Get-GpuStatus) | Select-Object -First 1
    if ($tick % 3 -eq 0) {
        $now = Get-GpuEngineSnapshot
        $GuiSyncIn.GpuProcs = Get-GpuProcessUsage $prev $now
        $prev = $now
    }
    $GuiSyncIn.Gpu = [pscustomobject]@{ Time = Get-Date; Status = $status }
    $tick++
    Start-Sleep -Milliseconds 2000
}
'@

function Get-WatchLaunch {
    # How to start this tool silently in Watch mode: the windowed .exe if it is next to us (no console
    # window), otherwise the console .exe, or Windows PowerShell running this script
    if ($script:LauncherIsScript) {
        return [pscustomobject]@{ File = (Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe')
            Arguments = ('-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File "{0}" -Mode Watch -Quiet' -f $script:LauncherPath) }
    }
    $exe = $script:LauncherPath
    $windowed = Join-Path (Split-Path -Parent $exe) 'WinHealthRepair.exe'
    if (Test-Path -LiteralPath $windowed) { $exe = $windowed }
    [pscustomobject]@{ File = $exe; Arguments = '-Mode Watch -Quiet' }
}

function Start-BackgroundWatch {
    if ((Get-WatchStatus).Running) { return }
    $launch = Get-WatchLaunch
    Start-Process -FilePath $launch.File -ArgumentList $launch.Arguments -WindowStyle Hidden
}

function Stop-BackgroundWatch {
    $status = Get-WatchStatus
    if ($status.Running) { Stop-Process -Id $status.Pid -Force -ErrorAction SilentlyContinue }
}

function Set-WatchAtLogon([bool]$Enable) {
    # A scheduled task that starts Watch, hidden and elevated, when this user signs in. Undo removes it.
    if (-not $Enable) {
        Unregister-ScheduledTask -TaskPath $WatchTaskPath -TaskName $WatchTaskName -Confirm:$false -ErrorAction SilentlyContinue
        return
    }
    $launch = Get-WatchLaunch
    $action = New-ScheduledTaskAction -Execute $launch.File -Argument $launch.Arguments
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $script:TargetUser.Name
    $principal = New-ScheduledTaskPrincipal -UserId $script:TargetUser.Name -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskPath $WatchTaskPath -TaskName $WatchTaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force -ErrorAction Stop | Out-Null
    Add-Change @{ Type = 'WatchTask' }
}

function Show-Gui {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, Microsoft.VisualBasic
    $xamlText = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="WinHealthRepair" Width="1140" Height="780" MinWidth="960" MinHeight="640"
        WindowStartupLocation="CenterScreen" Background="#F3F4F6" FontFamily="Segoe UI" FontSize="13">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Padding" Value="14,6"/>
      <Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="MinWidth" Value="92"/>
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#CBD5E1"/>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="#2563EB"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="BorderBrush" Value="#1D4ED8"/>
    </Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#E5E7EB"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="6"/>
      <Setter Property="Padding" Value="12"/>
      <Setter Property="Margin" Value="0,0,10,10"/>
    </Style>
    <Style x:Key="Console" TargetType="RichTextBox">
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="FontFamily" Value="Consolas"/>
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="Background" Value="#111827"/>
      <Setter Property="Foreground" Value="#E5E7EB"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="8"/>
      <Setter Property="VerticalScrollBarVisibility" Value="Auto"/>
    </Style>
    <Style x:Key="CardTitle" TargetType="TextBlock">
      <Setter Property="FontSize" Value="15"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#111827"/>
    </Style>
    <Style x:Key="Hint" TargetType="TextBlock">
      <Setter Property="Foreground" Value="#4B5563"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
    </Style>
    <Style x:Key="TileLabel" TargetType="TextBlock">
      <Setter Property="Foreground" Value="#6B7280"/>
      <Setter Property="FontSize" Value="12"/>
    </Style>
    <Style x:Key="TileValue" TargetType="TextBlock">
      <Setter Property="FontSize" Value="22"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Foreground" Value="#111827"/>
      <Setter Property="Margin" Value="0,2,0,0"/>
    </Style>
    <Style x:Key="TileSub" TargetType="TextBlock">
      <Setter Property="Foreground" Value="#6B7280"/>
      <Setter Property="FontSize" Value="11"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
    </Style>
  </Window.Resources>
  <DockPanel>
    <Border DockPanel.Dock="Top" Background="#111827" Padding="18,12">
      <DockPanel>
        <TextBlock x:Name="TxtMachine" DockPanel.Dock="Right" Foreground="#9CA3AF" VerticalAlignment="Center"/>
        <StackPanel Orientation="Horizontal">
          <TextBlock Text="WinHealthRepair" Foreground="White" FontSize="20" FontWeight="SemiBold"/>
          <TextBlock x:Name="TxtVersion" Foreground="#9CA3AF" Margin="10,8,0,0"/>
          <TextBlock Text="diagnose first, repair safely" Foreground="#9CA3AF" Margin="18,8,0,0"/>
        </StackPanel>
      </DockPanel>
    </Border>
    <Border DockPanel.Dock="Bottom" Background="#E5E7EB" Padding="12,4">
      <DockPanel>
        <Button x:Name="BtnStop" DockPanel.Dock="Right" Content="Stop" Visibility="Hidden" Margin="8,0,0,0" Padding="10,2" MinWidth="60"/>
        <ProgressBar x:Name="Busy" DockPanel.Dock="Right" Width="160" Height="10" Visibility="Hidden"/>
        <TextBlock x:Name="TxtStatus" Text="Ready" Foreground="#374151" VerticalAlignment="Center"/>
      </DockPanel>
    </Border>
    <TabControl x:Name="Tabs" Margin="12" Padding="12" Background="Transparent">
      <TabItem Header="Health check" Padding="14,6">
        <DockPanel>
          <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
            <TextBlock DockPanel.Dock="Right" Text="Read-only: nothing on the PC is changed." Foreground="#6B7280" VerticalAlignment="Center"/>
            <StackPanel Orientation="Horizontal">
              <Button x:Name="BtnDiagnose" Content="Run full check" Style="{StaticResource Primary}"/>
              <Button x:Name="BtnQuick" Content="Quick check"/>
              <Button x:Name="BtnReport" Content="Open report" IsEnabled="False"/>
            </StackPanel>
          </DockPanel>
          <RichTextBox x:Name="OutDiag" Style="{StaticResource Console}"/>
        </DockPanel>
      </TabItem>
      <TabItem Header="Fix" Padding="14,6">
        <DockPanel>
          <UniformGrid DockPanel.Dock="Top" Columns="4" Margin="0,0,-10,0">
            <Border Style="{StaticResource Card}">
              <DockPanel>
                <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" Margin="0,8,0,0">
                  <Button x:Name="BtnCleanPreview" Content="Preview"/>
                  <Button x:Name="BtnClean" Content="Clean..." Style="{StaticResource Primary}"/>
                </StackPanel>
                <StackPanel>
                  <TextBlock Text="Clean" Style="{StaticResource CardTitle}"/>
                  <TextBlock Text="Remove cache files to free space. Shows the list first; caches of open apps are skipped." Style="{StaticResource Hint}" Margin="0,4,0,6"/>
                  <CheckBox x:Name="ChkDumps" Content="Also crash dump files"/>
                </StackPanel>
              </DockPanel>
            </Border>
            <Border Style="{StaticResource Card}">
              <DockPanel>
                <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" Margin="0,8,0,0">
                  <Button x:Name="BtnOptPreview" Content="Preview"/>
                  <Button x:Name="BtnOpt" Content="Apply..." Style="{StaticResource Primary}"/>
                </StackPanel>
                <StackPanel>
                  <TextBlock Text="Optimize" Style="{StaticResource CardTitle}"/>
                  <TextBlock Text="TRIM for SSDs and disk power settings. Every setting can be undone." Style="{StaticResource Hint}" Margin="0,4,0,0"/>
                </StackPanel>
              </DockPanel>
            </Border>
            <Border Style="{StaticResource Card}">
              <DockPanel>
                <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" Margin="0,8,0,0">
                  <Button x:Name="BtnRepairCheck" Content="Check"/>
                  <Button x:Name="BtnRepair" Content="Repair..." Style="{StaticResource Primary}"/>
                </StackPanel>
                <StackPanel>
                  <TextBlock Text="Repair" Style="{StaticResource CardTitle}"/>
                  <TextBlock Text="DISM and SFC repair Windows files. Held back while the system disk is unsafe." Style="{StaticResource Hint}" Margin="0,4,0,0"/>
                </StackPanel>
              </DockPanel>
            </Border>
            <Border Style="{StaticResource Card}">
              <DockPanel>
                <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" Margin="0,8,0,0">
                  <Button x:Name="BtnUndoShow" Content="Show"/>
                  <Button x:Name="BtnUndo" Content="Undo all..." Style="{StaticResource Primary}"/>
                </StackPanel>
                <StackPanel>
                  <TextBlock Text="Undo" Style="{StaticResource CardTitle}"/>
                  <TextBlock Text="Revert every setting this tool has changed, newest first." Style="{StaticResource Hint}" Margin="0,4,0,0"/>
                </StackPanel>
              </DockPanel>
            </Border>
          </UniformGrid>
          <RichTextBox x:Name="OutFix" Style="{StaticResource Console}"/>
        </DockPanel>
      </TabItem>
      <TabItem x:Name="TabStartup" Header="Startup" Padding="14,6">
        <DockPanel>
          <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
            <StackPanel DockPanel.Dock="Left" Orientation="Horizontal">
              <Button x:Name="BtnStartupApply" Content="Apply changes" Style="{StaticResource Primary}"/>
              <Button x:Name="BtnStartupReload" Content="Reload"/>
            </StackPanel>
            <TextBlock Text="Untick a program to stop it starting with Windows. Same as Task Manager; Undo on the Fix tab reverts it." Style="{StaticResource Hint}" VerticalAlignment="Center" Margin="8,0,0,0"/>
          </DockPanel>
          <Border Style="{StaticResource Card}" Margin="0" Padding="4">
            <ScrollViewer VerticalScrollBarVisibility="Auto">
              <StackPanel x:Name="StartupList" Margin="8"/>
            </ScrollViewer>
          </Border>
        </DockPanel>
      </TabItem>
      <TabItem x:Name="TabDeclutter" Header="Declutter" Padding="14,6">
        <DockPanel>
          <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
            <StackPanel DockPanel.Dock="Left" Orientation="Horizontal">
              <Button x:Name="BtnDeclutterApply" Content="Switch off selected" Style="{StaticResource Primary}"/>
              <Button x:Name="BtnDeclutterSuggested" Content="Select suggested"/>
              <Button x:Name="BtnDeclutterReload" Content="Reload"/>
            </StackPanel>
            <TextBlock Text="Only things that are safe to switch off are listed. Undo on the Fix tab turns them back on." Style="{StaticResource Hint}" VerticalAlignment="Center" Margin="8,0,0,0"/>
          </DockPanel>
          <Border DockPanel.Dock="Top" Style="{StaticResource Card}" Margin="0,0,0,10">
            <StackPanel>
              <TextBlock x:Name="BgSummary" Text="Programs running in the background" Style="{StaticResource CardTitle}"/>
              <TextBlock x:Name="BgTop" FontFamily="Consolas" Margin="0,6,0,0" Foreground="#374151"/>
            </StackPanel>
          </Border>
          <Border Style="{StaticResource Card}" Margin="0" Padding="4">
            <ScrollViewer VerticalScrollBarVisibility="Auto">
              <StackPanel x:Name="DeclutterList" Margin="8,0,8,8"/>
            </ScrollViewer>
          </Border>
        </DockPanel>
      </TabItem>
      <TabItem x:Name="TabGpu" Header="GPU and power" Padding="14,6">
        <ScrollViewer x:Name="GpuScroll" VerticalScrollBarVisibility="Auto">
          <StackPanel>
            <TextBlock x:Name="GpuName" Text="Starting the GPU monitor..." FontSize="16" FontWeight="SemiBold" Margin="0,0,0,8"/>
            <UniformGrid Columns="6" Margin="0,0,-10,0">
              <Border Style="{StaticResource Card}">
                <StackPanel>
                  <TextBlock Text="Power draw" Style="{StaticResource TileLabel}"/>
                  <TextBlock x:Name="TPowerV" Text="-" Style="{StaticResource TileValue}"/>
                  <TextBlock x:Name="TPowerS" Style="{StaticResource TileSub}"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}">
                <StackPanel>
                  <TextBlock Text="Power state" Style="{StaticResource TileLabel}"/>
                  <TextBlock x:Name="TStateV" Text="-" Style="{StaticResource TileValue}"/>
                  <TextBlock x:Name="TStateS" Style="{StaticResource TileSub}"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}">
                <StackPanel>
                  <TextBlock Text="GPU load" Style="{StaticResource TileLabel}"/>
                  <TextBlock x:Name="TLoadV" Text="-" Style="{StaticResource TileValue}"/>
                  <TextBlock x:Name="TLoadS" Text="busiest engine" Style="{StaticResource TileSub}"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}">
                <StackPanel>
                  <TextBlock Text="Temperature" Style="{StaticResource TileLabel}"/>
                  <TextBlock x:Name="TTempV" Text="-" Style="{StaticResource TileValue}"/>
                  <TextBlock x:Name="TTempS" Style="{StaticResource TileSub}"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}">
                <StackPanel>
                  <TextBlock Text="Clocks (MHz)" Style="{StaticResource TileLabel}"/>
                  <TextBlock x:Name="TClockV" Text="-" Style="{StaticResource TileValue}"/>
                  <TextBlock x:Name="TClockS" Style="{StaticResource TileSub}"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}">
                <StackPanel>
                  <TextBlock Text="Video memory" Style="{StaticResource TileLabel}"/>
                  <TextBlock x:Name="TVramV" Text="-" Style="{StaticResource TileValue}"/>
                  <TextBlock x:Name="TVramS" Style="{StaticResource TileSub}"/>
                </StackPanel>
              </Border>
            </UniformGrid>
            <Border Style="{StaticResource Card}" Margin="0,0,0,10">
              <StackPanel>
                <DockPanel>
                  <TextBlock x:Name="ChartPowerScale" DockPanel.Dock="Right" Foreground="#6B7280"/>
                  <TextBlock Text="Power draw (W), last 5 minutes" FontWeight="SemiBold"/>
                </DockPanel>
                <Canvas x:Name="ChartPower" Height="90" Margin="0,6,0,10" ClipToBounds="True" Background="#F9FAFB"/>
                <DockPanel>
                  <TextBlock DockPanel.Dock="Right" Text="scale 0-100%" Foreground="#6B7280"/>
                  <TextBlock Text="GPU load (%)" FontWeight="SemiBold"/>
                </DockPanel>
                <Canvas x:Name="ChartLoad" Height="56" Margin="0,6,0,0" ClipToBounds="True" Background="#F9FAFB"/>
              </StackPanel>
            </Border>
            <Grid Margin="0,0,-10,0">
              <Grid.ColumnDefinitions>
                <ColumnDefinition Width="3*"/>
                <ColumnDefinition Width="2*"/>
              </Grid.ColumnDefinitions>
              <Border Grid.Column="0" Style="{StaticResource Card}">
                <StackPanel>
                  <TextBlock Text="Idle check" Style="{StaticResource CardTitle}"/>
                  <TextBlock x:Name="GpuVerdict" Text="Collecting readings..." FontWeight="SemiBold" TextWrapping="Wrap" Margin="0,6,0,4"/>
                  <TextBlock x:Name="GpuVerdictText" Style="{StaticResource Hint}"/>
                  <Separator Margin="0,10"/>
                  <TextBlock Text="What the graphics card costs to run" FontWeight="SemiBold"/>
                  <StackPanel Orientation="Horizontal" Margin="0,6,0,6">
                    <TextBlock Text="Hours on per day" VerticalAlignment="Center"/>
                    <TextBox x:Name="CostHours" Width="48" Margin="6,0,16,0" Text="24"/>
                    <TextBlock Text="Price per kWh" VerticalAlignment="Center"/>
                    <TextBox x:Name="CostPrice" Width="60" Margin="6,0,0,0" Text="0.15"/>
                  </StackPanel>
                  <TextBlock x:Name="CostResult" Style="{StaticResource Hint}"/>
                </StackPanel>
              </Border>
              <StackPanel Grid.Column="1">
                <Border Style="{StaticResource Card}">
                  <StackPanel>
                    <TextBlock Text="Using the GPU now" Style="{StaticResource CardTitle}"/>
                    <TextBlock x:Name="GpuProcs" Text="Measuring..." FontFamily="Consolas" Margin="0,6,0,0"/>
                  </StackPanel>
                </Border>
                <Border Style="{StaticResource Card}">
                  <StackPanel>
                    <TextBlock Text="PC power settings" Style="{StaticResource CardTitle}"/>
                    <TextBlock x:Name="PowerSettings" Style="{StaticResource Hint}" Margin="0,6,0,0"/>
                  </StackPanel>
                </Border>
              </StackPanel>
            </Grid>
          </StackPanel>
        </ScrollViewer>
      </TabItem>
      <TabItem x:Name="TabWatch" Header="Watch" Padding="14,6">
        <DockPanel>
          <DockPanel DockPanel.Dock="Top" Margin="0,0,0,10">
            <StackPanel DockPanel.Dock="Left" Orientation="Horizontal">
              <Button x:Name="BtnWatchStart" Content="Start watching" Style="{StaticResource Primary}"/>
              <Button x:Name="BtnWatchStop" Content="Stop"/>
              <Button x:Name="BtnWatchFolder" Content="Open log folder"/>
              <CheckBox x:Name="ChkWatchLogon" Content="Start with Windows" VerticalAlignment="Center" Margin="8,0,0,0"/>
            </StackPanel>
          </DockPanel>
          <Border DockPanel.Dock="Top" Style="{StaticResource Card}" Margin="0,0,0,10">
            <StackPanel>
              <TextBlock x:Name="WatchState" Text="Not watching" Style="{StaticResource CardTitle}"/>
              <TextBlock x:Name="WatchInfo" Style="{StaticResource Hint}" Margin="0,4,0,0"/>
              <TextBlock x:Name="WatchModel" FontWeight="SemiBold" TextWrapping="Wrap" Margin="0,8,0,0"/>
            </StackPanel>
          </Border>
          <Border DockPanel.Dock="Top" Style="{StaticResource Card}" Margin="0,0,0,10">
            <StackPanel>
              <TextBlock Text="Incidents (last 30 days)" Style="{StaticResource CardTitle}"/>
              <TextBlock x:Name="WatchIncidents" Style="{StaticResource Hint}" Margin="0,6,0,0"/>
            </StackPanel>
          </Border>
          <Border Style="{StaticResource Card}" Margin="0">
            <DockPanel>
              <TextBlock DockPanel.Dock="Top" Text="Latest readings" Style="{StaticResource CardTitle}"/>
              <TextBlock x:Name="WatchTail" FontFamily="Consolas" FontSize="11" Margin="0,6,0,0" Foreground="#374151"/>
            </DockPanel>
          </Border>
        </DockPanel>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@
    $window = [Windows.Markup.XamlReader]::Parse($xamlText)
    $ui = @{}
    foreach ($m in [regex]::Matches($xamlText, 'x:Name="(\w+)"')) { $ui[$m.Groups[1].Value] = $window.FindName($m.Groups[1].Value) }

    # $sync is shared with the background runspaces; only plain data crosses threads
    $sync = [hashtable]::Synchronized(@{ Prompt = $null; Answer = $null; LastReport = $null; StopMonitor = $false; Gpu = $null; GpuProcs = $null })
    $S = @{
        Task = $null; Monitor = $null; InPrompt = $false; LastGpu = $null; StartupLoaded = $false; StartupRows = @(); Snap = $null; HistMax = 150
        DeclutterLoaded = $false; DeclutterRows = @(); GpuScrollTop = $false; Redact = @(); WatchNext = [datetime]::MinValue; WatchSyncing = $false
        Power = (New-Object System.Collections.Generic.List[double])
        Load = (New-Object System.Collections.Generic.List[double])
        Readings = (New-Object System.Collections.Generic.List[object])
    }
    $brush = New-Object Windows.Media.BrushConverter
    $consoleColors = @{ Green = '#34D399'; Yellow = '#FBBF24'; Red = '#F87171'; Cyan = '#67E8F9'; DarkGray = '#9CA3AF'; Gray = '#D1D5DB'; White = '#F9FAFB' }
    $verdictColors = @{ OK = '#047857'; Warn = '#B45309'; Info = '#1D4ED8'; Critical = '#B91C1C' }
    $actionButtons = 'BtnDiagnose', 'BtnQuick', 'BtnCleanPreview', 'BtnClean', 'BtnOptPreview', 'BtnOpt', 'BtnRepairCheck', 'BtnRepair', 'BtnUndoShow', 'BtnUndo',
                     'BtnStartupApply', 'BtnStartupReload', 'BtnDeclutterApply', 'BtnDeclutterSuggested', 'BtnDeclutterReload'
    $deg = [char]0x00B0

    function Reset-Output($Box) {
        $Box.Document.Blocks.Clear()
        $para = New-Object Windows.Documents.Paragraph
        $para.Margin = New-Object Windows.Thickness 0
        $Box.Document.Blocks.Add($para)
    }

    function Hide-Names([string]$Text) {
        # Screenshots (-SnapshotDir) replace the computer and user name
        foreach ($pair in $S.Redact) { $Text = [regex]::Replace($Text, [regex]::Escape($pair[0]), $pair[1], 'IgnoreCase') }
        $Text
    }

    function Add-Output($Box, [string]$Text, $Color) {
        $Text = Hide-Names $Text
        $hex = $consoleColors["$Color"]
        if (-not $hex) { $hex = $consoleColors['Gray'] }
        $run = New-Object Windows.Documents.Run $Text
        $run.Foreground = $brush.ConvertFromString($hex)
        $para = $Box.Document.Blocks.LastBlock
        $para.Inlines.Add($run)
        $para.Inlines.Add((New-Object Windows.Documents.LineBreak))
        $Box.ScrollToEnd()
    }

    function Set-Busy([bool]$On, [string]$Text) {
        foreach ($n in $actionButtons) { $ui[$n].IsEnabled = -not $On }
        $visibility = 'Hidden'
        if ($On) { $visibility = 'Visible' }
        $ui.Busy.Visibility = $visibility
        $ui.BtnStop.Visibility = $visibility
        $ui.Busy.IsIndeterminate = $On
        $ui.TxtStatus.Text = $Text
    }

    function New-EngineRunspace {
        $iss = [initialsessionstate]::CreateDefault()
        try { $iss.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } catch { }
        $rs = [runspacefactory]::CreateRunspace($iss)
        $rs.Open()
        $rs.SessionStateProxy.SetVariable('GuiSyncIn', $sync)
        $rs
    }

    function Start-EngineTask([string]$Title, [string]$Command, $Box, [hashtable]$Options = @{}) {
        if ($S.Task) { return }
        Reset-Output $Box
        $sync.Prompt = $null
        $sync.Answer = $null
        $rs = New-EngineRunspace
        foreach ($k in 'Quick', 'DryRun', 'IncludeCrashDumps', 'Yes') { $rs.SessionStateProxy.SetVariable($k, [bool]$Options[$k]) }
        $ps = [powershell]::Create()
        $ps.Runspace = $rs
        [void]$ps.AddScript($EngineSource.ToString() + "`n" + $EngineBoot + "`n" + $Command)
        $S.Task = @{ PS = $ps; RS = $rs; Handle = $ps.BeginInvoke(); Box = $Box; Title = $Title }
        Set-Busy $true "$Title..."
    }

    function Receive-TaskOutput {
        # Write-Host in the engine arrives here as information records, with its colour
        $t = $S.Task
        foreach ($rec in $t.PS.Streams.Information.ReadAll()) {
            $m = $rec.MessageData
            if ($m -is [System.Management.Automation.HostInformationMessage]) { Add-Output $t.Box $m.Message $m.ForegroundColor }
            else { Add-Output $t.Box "$m" 'Gray' }
        }
        foreach ($err in $t.PS.Streams.Error.ReadAll()) { Add-Output $t.Box "Error: $err" 'Red' }
    }

    function Complete-Task {
        $t = $S.Task
        try { [void]$t.PS.EndInvoke($t.Handle) } catch { Add-Output $t.Box "Stopped: $($_.Exception.Message)" 'Yellow' }
        Receive-TaskOutput
        $t.PS.Dispose()
        $t.RS.Dispose()
        $S.Task = $null
        Set-Busy $false "$($t.Title) finished"
        if ($sync.LastReport) { $ui.BtnReport.IsEnabled = $true }
        if ($S.StartupLoaded) { Update-StartupList }
        if ($S.DeclutterLoaded) { Update-DeclutterList }
    }

    function Show-Prompt {
        $p = $sync.Prompt
        $sync.Prompt = $null
        $S.InPrompt = $true
        $answer = ''
        try {
            if ($p.Kind -eq 'Typed') {
                $answer = [Microsoft.VisualBasic.Interaction]::InputBox("$($p.Text)`n`nType $($p.Phrase) to continue.", 'WinHealthRepair - safety check', '')
            } else {
                $r = [System.Windows.MessageBox]::Show($window, $p.Text, 'WinHealthRepair', 'YesNo', 'Question')
                $answer = 'no'
                if ("$r" -eq 'Yes') { $answer = 'yes' }
            }
        } finally {
            $sync.Answer = "$answer"
            $S.InPrompt = $false
        }
    }

    function Update-StartupList {
        $ui.StartupList.Children.Clear()
        $rows = @()
        foreach ($e in @(Get-StartupEntries $script:TargetUser)) {
            $row = New-Object Windows.Controls.Grid
            $row.Margin = New-Object Windows.Thickness 0, 3, 0, 3
            foreach ($width in 300, 90) {
                $col = New-Object Windows.Controls.ColumnDefinition
                $col.Width = New-Object Windows.GridLength $width
                $row.ColumnDefinitions.Add($col)
            }
            $col = New-Object Windows.Controls.ColumnDefinition
            $col.Width = New-Object Windows.GridLength 1, ([Windows.GridUnitType]::Star)
            $row.ColumnDefinitions.Add($col)

            # A TextBlock as content keeps underscores in names from turning into access keys
            $label = New-Object Windows.Controls.TextBlock
            $label.Text = Hide-Names $e.Name
            $label.TextTrimming = 'CharacterEllipsis'
            $label.ToolTip = $label.Text
            $box = New-Object Windows.Controls.CheckBox
            $box.Content = $label
            $box.IsChecked = $e.Enabled
            $box.VerticalAlignment = 'Center'
            if ($e.Protected) { $box.IsEnabled = $false; $box.ToolTip = 'Windows Security is always left on' }
            $scope = New-Object Windows.Controls.TextBlock
            $scope.Text = $e.Scope
            $scope.Foreground = $brush.ConvertFromString('#6B7280')
            [Windows.Controls.Grid]::SetColumn($scope, 1)
            $cmd = New-Object Windows.Controls.TextBlock
            $cmd.Text = Hide-Names $e.Command
            $cmd.ToolTip = $cmd.Text
            $cmd.TextTrimming = 'CharacterEllipsis'
            $cmd.Foreground = $brush.ConvertFromString('#9CA3AF')
            [Windows.Controls.Grid]::SetColumn($cmd, 2)
            foreach ($child in $box, $scope, $cmd) { [void]$row.Children.Add($child) }
            [void]$ui.StartupList.Children.Add($row)
            $rows += [pscustomobject]@{ Entry = $e; Box = $box }
        }
        $S.StartupRows = $rows
        $S.StartupLoaded = $true
    }


    function Save-StartupChanges {
        $done = @()
        foreach ($r in $S.StartupRows) {
            $want = [bool]$r.Box.IsChecked
            if ($r.Entry.Protected -or $want -eq $r.Entry.Enabled) { continue }
            try {
                Set-StartupState $r.Entry $want
                $now = 'off'
                if ($want) { $now = 'on' }
                $done += "$($r.Entry.Name): $now"
            } catch { $done += "$($r.Entry.Name): failed - $($_.Exception.Message)" }
        }
        Update-StartupList
        if ($done.Count) {
            $ui.TxtStatus.Text = "$($done.Count) startup change(s) applied"
            [void][System.Windows.MessageBox]::Show($window, ($done -join "`n"), 'Startup programs', 'OK', 'Information')
        } else { $ui.TxtStatus.Text = 'No startup changes to apply' }
    }

    function New-TextLine([string]$Text, [string]$Color = '#111827', [string]$Weight = 'Normal') {
        $t = New-Object Windows.Controls.TextBlock
        $t.Text = $Text
        $t.TextWrapping = 'Wrap'
        $t.Foreground = $brush.ConvertFromString($Color)
        $t.FontWeight = $Weight
        $t
    }

    function Update-DeclutterList {
        $ui.TxtStatus.Text = 'Reading background programs and settings...'
        $bg = Get-BackgroundSummary
        $ui.BgSummary.Text = 'Running without a window right now: {0} programs using {1} of memory' -f $bg.Count, (Format-Size $bg.Bytes)
        $ui.BgTop.Text = (@($bg.Top | ForEach-Object { '{0,-26} {1,9}  {2}' -f (Limit-Text $_.Name 26), (Format-Size $_.Bytes), (Limit-Text "$($_.Company)" 40) }) -join "`n")

        $ui.DeclutterList.Children.Clear()
        $rows = @()
        $group = ''
        foreach ($item in @(Get-DeclutterItems $script:TargetUser)) {
            if ($item.Group -ne $group) {
                $group = $item.Group
                $title = 'Services from other companies that start with Windows'
                if ($group -eq 'Windows') { $title = 'Windows extras' }
                $header = New-TextLine $title '#111827' 'SemiBold'
                $header.FontSize = 14
                $header.Margin = New-Object Windows.Thickness 0, 10, 0, 2
                [void]$ui.DeclutterList.Children.Add($header)
            }
            $row = New-Object Windows.Controls.DockPanel
            $row.Margin = New-Object Windows.Thickness 0, 6, 0, 4

            $status = 'on'
            $statusColor = '#374151'
            if (-not $item.On) { $status = 'already off'; $statusColor = '#047857' }
            elseif ($item.Protected) { $status = "locked: $($item.Protected)"; $statusColor = '#9CA3AF' }
            elseif ($item.Suggested) { $status = 'on - suggested to switch off'; $statusColor = '#B45309' }
            $state = New-TextLine $status $statusColor
            $state.Width = 220
            $state.Margin = New-Object Windows.Thickness 12, 0, 0, 0
            [Windows.Controls.DockPanel]::SetDock($state, 'Right')

            $box = New-Object Windows.Controls.CheckBox
            $box.VerticalAlignment = 'Top'
            $box.Margin = New-Object Windows.Thickness 0, 2, 8, 0
            $box.IsEnabled = ($item.On -and -not $item.Protected)
            [Windows.Controls.DockPanel]::SetDock($box, 'Left')

            $text = New-Object Windows.Controls.StackPanel
            [void]$text.Children.Add((New-TextLine $item.Title '#111827' 'SemiBold'))
            [void]$text.Children.Add((New-TextLine "$($item.Detail) You give up: $($item.Lose)" '#6B7280'))

            foreach ($child in $state, $box, $text) { [void]$row.Children.Add($child) }
            [void]$ui.DeclutterList.Children.Add($row)
            $rows += [pscustomobject]@{ Item = $item; Box = $box }
        }
        $S.DeclutterRows = $rows
        $S.DeclutterLoaded = $true
        $ui.TxtStatus.Text = 'Ready'
    }

    function Update-WatchView {
        $status = Get-WatchStatus
        if ($status.Running) {
            $ui.WatchState.Text = 'Watching since ' + $status.Started.Replace('T', ' ')
            $ui.WatchState.Foreground = $brush.ConvertFromString('#047857')
        } else {
            $ui.WatchState.Text = 'Not watching'
            $ui.WatchState.Foreground = $brush.ConvertFromString('#111827')
        }
        $ui.WatchInfo.Text = "Records the graphics card, CPU and memory every $WatchSeconds seconds, straight to disk, so the last seconds before a black screen or freeze survive a forced restart. It flags the graphics card dropping out, desktop and driver crashes, hardware errors and overheating. It keeps running when this window is closed; Stop ends it." +
            "`nLogs: $WatchDir"

        # The anomaly model: still learning, normal, or unusual right now
        $modelFile = Join-Path $WatchDir 'model.json'
        $live = $null
        try { $live = Get-Content -LiteralPath (Join-Path $WatchDir 'anomaly.json') -Raw -ErrorAction Stop | ConvertFrom-Json } catch { }
        if (-not (Test-Path -LiteralPath $modelFile)) {
            $ui.WatchModel.Text = 'Anomaly model: still learning what is normal for this PC (needs about 2 hours of Watch).'
            $ui.WatchModel.Foreground = $brush.ConvertFromString('#6B7280')
        } elseif ($status.Running -and $live -and ((Get-Date) - [datetime]$live.Time).TotalMinutes -lt 2 -and $live.Unusual) {
            $ui.WatchModel.Text = 'Anomaly model: UNUSUAL right now - ' + (@($live.Top) -join '; ')
            $ui.WatchModel.Foreground = $brush.ConvertFromString('#B91C1C')
        } else {
            $when = ''
            try { $when = ' on ' + ([datetime]((Get-Content -LiteralPath $modelFile -Raw | ConvertFrom-Json).Trained)).ToString('yyyy-MM-dd') } catch { }
            $ui.WatchModel.Text = "Anomaly model: learned normal$when. Readings look normal."
            if (-not $status.Running) { $ui.WatchModel.Text = "Anomaly model: learned normal$when. Start Watch to compare readings with it." }
            $ui.WatchModel.Foreground = $brush.ConvertFromString('#047857')
        }
        $ui.BtnWatchStart.IsEnabled = -not $status.Running
        $ui.BtnWatchStop.IsEnabled = $status.Running
        $S.WatchSyncing = $true
        $ui.ChkWatchLogon.IsChecked = $status.AtLogon
        $S.WatchSyncing = $false

        $list = @($status.Incidents | Select-Object -Last 12)
        if ($list.Count) {
            [array]::Reverse($list)
            $ui.WatchIncidents.Text = (@($list | ForEach-Object { '{0}   {1}' -f ([datetime]$_.Time).ToString('yyyy-MM-dd HH:mm:ss'), $_.Detail }) -join "`n")
        } else { $ui.WatchIncidents.Text = 'None recorded.' }

        $ui.WatchTail.Text = ''
        if ($status.Log -and (Test-Path -LiteralPath $status.Log)) {
            $tail = @(Get-Content -LiteralPath $status.Log -Tail 12 -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch '^time,' })
            $rows = foreach ($l in $tail) {
                $c = $l -split ','
                if ($c.Count -lt 13) { continue }
                '{0}  GPU {1,-4} {2,6} W {3,5} C fan {4,3}%  load {5,3}%  |  CPU {6,3}%  free RAM {7} GB  dwm {8} MB' -f $c[0], $c[1], $c[2], $c[3], $c[4], $c[7], $c[10], $c[11], $c[12]
            }
            $ui.WatchTail.Text = (@($rows) -join "`n")
        }
    }

    function Select-SuggestedDeclutter {
        foreach ($r in $S.DeclutterRows) {
            if ($r.Item.On -and $r.Item.Suggested -and -not $r.Item.Protected) { $r.Box.IsChecked = $true }
        }
    }

    function Save-DeclutterChanges {
        $chosen = @($S.DeclutterRows | Where-Object { $_.Box.IsChecked -and $_.Item.On -and -not $_.Item.Protected })
        if (-not $chosen.Count) { $ui.TxtStatus.Text = 'Nothing selected - tick the items to switch off'; return }
        $list = ($chosen | ForEach-Object { '- ' + $_.Item.Title }) -join "`n"
        $r = [System.Windows.MessageBox]::Show($window, "Switch off these $($chosen.Count) item(s)?`n`n$list`n`nUndo on the Fix tab turns them back on.", 'Declutter', 'YesNo', 'Question')
        if ("$r" -ne 'Yes') { return }
        $done = @()
        foreach ($row in $chosen) {
            try { Set-DeclutterOff $row.Item; $done += "$($row.Item.Title): off" }
            catch { $done += "$($row.Item.Title): failed - $($_.Exception.Message)" }
        }
        Update-DeclutterList
        $ui.TxtStatus.Text = "$($done.Count) item(s) processed"
        [void][System.Windows.MessageBox]::Show($window, (($done -join "`n") + "`n`nMost changes take effect after you sign out or restart."), 'Declutter', 'OK', 'Information')
    }

    function Update-PowerSettings {
        # Facts only: whether the PC sleeps is the owner's decision
        $scheme = Get-ActiveScheme
        if (-not $scheme) { $ui.PowerSettings.Text = 'Could not read the power plan.'; return }
        $describe = { param($Seconds) if ($null -eq $Seconds) { 'unknown' } elseif ($Seconds -eq 0) { 'never' } else { "after $([int]($Seconds / 60)) min" } }
        $ui.PowerSettings.Text = "On mains power`nScreens switch off: " + (& $describe (Get-PowerValue $scheme $PwrDisplayIdle)) +
            "`nPC sleeps: " + (& $describe (Get-PowerValue $scheme $PwrSleepIdle)) +
            "`n`nThe graphics card is one part of what the PC draws; the processor, drives and fans add to it, and each monitor draws its own 10-30 W while it is on."
    }

    function Start-GpuMonitor {
        if ($S.Monitor) { return }
        $sync.StopMonitor = $false
        $rs = New-EngineRunspace
        $ps = [powershell]::Create()
        $ps.Runspace = $rs
        [void]$ps.AddScript($EngineSource.ToString() + "`n" + $MonitorLoop)
        $S.Monitor = @{ PS = $ps; RS = $rs; Handle = $ps.BeginInvoke() }
        if (-not (Get-NvidiaSmi)) {
            $card = @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch 'DisplayLink|Basic|Remote|Virtual' } | Select-Object -First 1).Name
            $ui.GpuName.Text = "$card"
            $ui.GpuVerdict.Text = 'Power readings need an NVIDIA graphics card'
            $ui.GpuVerdictText.Text = 'nvidia-smi, which comes with the NVIDIA driver, reports power and clocks. For other cards this page shows the load and which programs use the GPU.'
        }
        Update-PowerSettings
    }

    function Format-Reading($Value, [string]$Format) {
        if ($null -eq $Value) { return 'n/a' }
        $Format -f $Value
    }

    function Get-PStateText([string]$State) {
        if ($State -notmatch '^P(\d+)$') { return '' }
        $n = [int]$Matches[1]
        if ($n -le 2) { return 'performance (high power)' }
        if ($n -ge 8) { return 'idle (lowest power)' }
        'in between'
    }

    function ConvertFrom-Input([string]$Text, [double]$Default) {
        $v = 0.0
        foreach ($culture in [Globalization.CultureInfo]::CurrentCulture, [Globalization.CultureInfo]::InvariantCulture) {
            if ([double]::TryParse($Text, [Globalization.NumberStyles]::Float, $culture, [ref]$v) -and $v -ge 0) { return $v }
        }
        $Default
    }

    function Push-History($List, [double]$Value) {
        $List.Add($Value)
        while ($List.Count -gt $S.HistMax) { $List.RemoveAt(0) }
    }

    function Update-Chart($Canvas, $Values, [double]$Max, [string]$Color) {
        $Canvas.Children.Clear()
        $w = $Canvas.ActualWidth
        $h = $Canvas.ActualHeight
        if ($w -le 0 -or $h -le 0) { return }
        foreach ($f in 0.25, 0.5, 0.75) {
            $gridLine = New-Object Windows.Shapes.Line
            $gridLine.X1 = 0; $gridLine.X2 = $w; $gridLine.Y1 = $h * $f; $gridLine.Y2 = $h * $f
            $gridLine.Stroke = $brush.ConvertFromString('#E5E7EB')
            $gridLine.StrokeThickness = 1
            [void]$Canvas.Children.Add($gridLine)
        }
        if ($Values.Count -lt 2) { return }
        # Newest reading on the right; the chart fills up from the right over 5 minutes
        $step = $w / ($S.HistMax - 1)
        $offset = $S.HistMax - $Values.Count
        $points = New-Object Windows.Media.PointCollection
        for ($i = 0; $i -lt $Values.Count; $i++) {
            $y = $h - [math]::Min([double]$Values[$i] / $Max, 1.0) * ($h - 4) - 2
            $points.Add([Windows.Point]::new(($offset + $i) * $step, $y))
        }
        $line = New-Object Windows.Shapes.Polyline
        $line.Points = $points
        $line.Stroke = $brush.ConvertFromString($Color)
        $line.StrokeThickness = 2
        [void]$Canvas.Children.Add($line)
    }

    function Update-GpuView {
        $st = $sync.Gpu.Status
        $procs = $sync.GpuProcs
        $load = $null
        if ($st) {
            $load = $st.Util
            $ui.GpuName.Text = $st.Name
            $ui.TPowerV.Text = Format-Reading $st.PowerW '{0:N1} W'
            $ui.TPowerS.Text = Format-Reading $st.LimitW 'limit {0:N0} W'
            $ui.TStateV.Text = $st.PState
            $ui.TStateS.Text = Get-PStateText $st.PState
            $ui.TTempV.Text = Format-Reading $st.TempC ('{0:N0} ' + $deg + 'C')
            $ui.TTempS.Text = Format-Reading $st.FanPct 'fan {0:N0}%'
            $ui.TClockV.Text = '{0} / {1}' -f (Format-Reading $st.CoreMHz '{0:N0}'), (Format-Reading $st.MemMHz '{0:N0}')
            $ui.TClockS.Text = 'core / memory, max {0} / {1}' -f (Format-Reading $st.MaxCoreMHz '{0:N0}'), (Format-Reading $st.MaxMemMHz '{0:N0}')
            if ($null -ne $st.VramUsedMB) { $ui.TVramV.Text = '{0:N1} GB' -f ($st.VramUsedMB / 1024) }
            if ($null -ne $st.VramTotalMB) { $ui.TVramS.Text = 'of {0:N0} GB' -f ($st.VramTotalMB / 1024) }
            if ($null -ne $st.PowerW) { Push-History $S.Power $st.PowerW }
            $S.Readings.Add($st)
            while ($S.Readings.Count -gt 30) { $S.Readings.RemoveAt(0) }
        } elseif ($procs) {
            $load = $procs.Overall
        }
        if ($null -ne $load) {
            $ui.TLoadV.Text = '{0:N0}%' -f $load
            Push-History $S.Load $load
        }

        $maxW = 40.0
        if ($S.Power.Count) { $maxW = [math]::Max(40, [math]::Ceiling(($S.Power | Measure-Object -Maximum).Maximum * 1.25 / 10) * 10) }
        $ui.ChartPowerScale.Text = "scale 0-$maxW W"
        Update-Chart $ui.ChartPower $S.Power $maxW '#2563EB'
        Update-Chart $ui.ChartLoad $S.Load 100 '#F59E0B'

        if ($S.Readings.Count -ge 5) {
            $verdict = Get-GpuIdleVerdict $S.Readings
            $ui.GpuVerdict.Text = $verdict.Title
            $ui.GpuVerdict.Foreground = $brush.ConvertFromString($verdictColors[$verdict.Severity])
            $text = $verdict.Detail
            if ($verdict.Advice) { $text += "`n`n" + $verdict.Advice }
            $ui.GpuVerdictText.Text = $text
        }
        if ($S.Power.Count) {
            $avg = ($S.Power | Measure-Object -Average).Average
            $hours = ConvertFrom-Input $ui.CostHours.Text 24
            $price = ConvertFrom-Input $ui.CostPrice.Text 0.15
            $kwh = $avg * $hours * 365 / 1000
            $ui.CostResult.Text = 'At {0:N1} W (average of the readings above) for {1:N0} h a day, the graphics card uses about {2:N0} kWh a year, roughly {3:N2} at {4} per kWh. This is the card only, not the whole PC.' -f $avg, $hours, $kwh, ($kwh * $price), $price
        }
        if ($procs) {
            $lines = @(foreach ($p in @($procs.Processes | Select-Object -First 6)) {
                $n = $p.Name
                if (-not $n) { $n = "pid $($p.Pid)" }
                '{0,-20} {1,5:N1}%  {2}' -f (Limit-Text $n 20), $p.Percent, $p.Engine
            })
            if (-not $lines.Count) { $lines = @('Nothing is using the GPU right now.') }
            $ui.GpuProcs.Text = ($lines -join "`n")
        }
    }

    function Save-Snapshot([string]$Name) {
        $root = $window.Content
        $window.UpdateLayout()
        $bitmap = New-Object Windows.Media.Imaging.RenderTargetBitmap ([int][math]::Ceiling($root.ActualWidth)), ([int][math]::Ceiling($root.ActualHeight)), 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
        $bitmap.Render($root)
        $encoder = New-Object Windows.Media.Imaging.PngBitmapEncoder
        $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
        $stream = [IO.File]::Create((Join-Path $SnapshotDir "$Name.png"))
        try { $encoder.Save($stream) } finally { $stream.Close() }
    }

    function Step-Snapshot {
        # -SnapshotDir: walk through the tabs, wait for each to fill, save a picture, then close
        $sn = $S.Snap
        if ((Get-Date) -lt $sn.Wait -or $S.Task) { return }
        switch ($sn.Stage) {
            0 { $ui.Tabs.SelectedIndex = 0; Start-EngineTask 'Quick health check' 'Invoke-Diagnose' $ui.OutDiag @{ Quick = $true } }
            1 { Save-Snapshot '1-health'; $ui.Tabs.SelectedIndex = 1; Start-EngineTask 'Clean preview' 'Invoke-Clean' $ui.OutFix @{ DryRun = $true } }
            2 { Save-Snapshot '2-fix'; $ui.Tabs.SelectedIndex = 2 }
            3 { Save-Snapshot '3-startup'; $ui.Tabs.SelectedIndex = 3 }
            4 { Save-Snapshot '4-declutter'; $ui.Tabs.SelectedIndex = 4; $sn.Wait = (Get-Date).AddSeconds(16); $sn.Stage++; return }
            5 { $ui.GpuScroll.ScrollToTop(); Save-Snapshot '5-gpu'; $ui.Tabs.SelectedIndex = 5 }
            6 { Save-Snapshot '6-watch'; $S.Snap = $null; $window.Close(); return }
        }
        $sn.Wait = (Get-Date).AddSeconds(2)
        $sn.Stage++
    }

    if ($SnapshotDir) {
        $S.Redact = New-Object System.Collections.Generic.List[object]
        $names = @($env:COMPUTERNAME, (Split-Path $script:TargetUser.Name -Leaf), $env:USERNAME) | Where-Object { $_ -and $_.Length -ge 3 } | Sort-Object -Unique
        foreach ($n in $names) {
            $replacement = 'user'
            if ($n -eq $env:COMPUTERNAME) { $replacement = 'MY-PC' }
            $S.Redact.Add(@($n, $replacement))
        }
    }
    $ui.TxtVersion.Text = "v$AppVersion"
    $ui.TxtMachine.Text = Hide-Names "$env:COMPUTERNAME  |  $($script:TargetUser.Name)"
    Reset-Output $ui.OutDiag
    Add-Output $ui.OutDiag 'Run full check: a read-only look at disks, crashes, file system, space, performance and power (about 5 minutes).' 'Gray'
    Add-Output $ui.OutDiag 'Quick check: the same without the file system scan and the activity sample (under a minute).' 'Gray'
    Reset-Output $ui.OutFix
    Add-Output $ui.OutFix 'Preview, Check and Show only report what would happen; nothing is changed until you confirm.' 'Gray'

    $ui.BtnDiagnose.add_Click({ Start-EngineTask 'Health check' 'Invoke-Diagnose' $ui.OutDiag })
    $ui.BtnQuick.add_Click({ Start-EngineTask 'Quick health check' 'Invoke-Diagnose' $ui.OutDiag @{ Quick = $true } })
    $ui.BtnReport.add_Click({
        if ($sync.LastReport -and (Test-Path -LiteralPath $sync.LastReport)) { Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$($sync.LastReport)`"" }
    })
    $ui.BtnCleanPreview.add_Click({ Start-EngineTask 'Clean preview' 'Invoke-Clean' $ui.OutFix @{ DryRun = $true } })
    $ui.BtnClean.add_Click({ Start-EngineTask 'Clean' 'Invoke-Clean' $ui.OutFix @{ IncludeCrashDumps = [bool]$ui.ChkDumps.IsChecked } })
    $ui.BtnOptPreview.add_Click({ Start-EngineTask 'Optimize preview' 'Invoke-Optimize' $ui.OutFix @{ DryRun = $true } })
    $ui.BtnOpt.add_Click({ Start-EngineTask 'Optimize' 'Invoke-Optimize' $ui.OutFix })
    $ui.BtnRepairCheck.add_Click({ Start-EngineTask 'Repair check' 'Invoke-Repair' $ui.OutFix @{ DryRun = $true } })
    $ui.BtnRepair.add_Click({ Start-EngineTask 'Repair' 'Invoke-Repair' $ui.OutFix })
    $ui.BtnUndoShow.add_Click({ Start-EngineTask 'Undo preview' 'Invoke-Undo' $ui.OutFix @{ DryRun = $true } })
    $ui.BtnUndo.add_Click({ Start-EngineTask 'Undo' 'Invoke-Undo' $ui.OutFix })
    $ui.BtnStartupReload.add_Click({ Update-StartupList })
    $ui.BtnStartupApply.add_Click({ Save-StartupChanges })
    $ui.BtnWatchStart.add_Click({
        try { Start-BackgroundWatch; $ui.TxtStatus.Text = 'Watch started' } catch { $ui.TxtStatus.Text = "Could not start Watch: $($_.Exception.Message)" }
        $S.WatchNext = (Get-Date).AddSeconds(2)
    })
    $ui.BtnWatchStop.add_Click({ Stop-BackgroundWatch; $ui.TxtStatus.Text = 'Watch stopped'; Update-WatchView })
    $ui.BtnWatchFolder.add_Click({
        New-Item -ItemType Directory -Path $WatchDir -Force | Out-Null
        Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$WatchDir`""
    })
    $onLogonToggle = {
        if ($S.WatchSyncing) { return }
        try { Set-WatchAtLogon ([bool]$ui.ChkWatchLogon.IsChecked) }
        catch { [void][System.Windows.MessageBox]::Show($window, "Could not change it: $($_.Exception.Message)", 'Watch', 'OK', 'Warning') }
        Update-WatchView
    }
    $ui.ChkWatchLogon.add_Checked($onLogonToggle)
    $ui.ChkWatchLogon.add_Unchecked($onLogonToggle)
    $ui.BtnDeclutterReload.add_Click({ Update-DeclutterList })
    $ui.BtnDeclutterSuggested.add_Click({ Select-SuggestedDeclutter })
    $ui.BtnDeclutterApply.add_Click({ Save-DeclutterChanges })
    $ui.BtnStop.add_Click({
        if ($S.Task) { [void]$S.Task.PS.BeginStop($null, $null); $ui.TxtStatus.Text = 'Stopping...' }
    })
    $ui.Tabs.add_SelectionChanged({
        if ($ui.Tabs.SelectedItem -eq $ui.TabGpu) {
            Start-GpuMonitor
            # Opening the tab focuses its first text box, which scrolls the page; scroll back on the next tick
            $S.GpuScrollTop = $true
        }
        elseif ($ui.Tabs.SelectedItem -eq $ui.TabStartup -and -not $S.StartupLoaded) { Update-StartupList }
        elseif ($ui.Tabs.SelectedItem -eq $ui.TabDeclutter -and -not $S.DeclutterLoaded) { Update-DeclutterList }
        elseif ($ui.Tabs.SelectedItem -eq $ui.TabWatch) { $S.WatchNext = Get-Date }
    })

    $timer = New-Object Windows.Threading.DispatcherTimer
    $timer.Interval = [TimeSpan]::FromMilliseconds(150)
    $timer.add_Tick({
        try {
            if ($S.Task) {
                $finished = $S.Task.Handle.IsCompleted
                Receive-TaskOutput
                if ($finished) { Complete-Task }
                elseif ($sync.Prompt -and -not $S.InPrompt) { Show-Prompt }
            }
            $g = $sync.Gpu
            if ($g -and -not [object]::ReferenceEquals($g, $S.LastGpu)) { $S.LastGpu = $g; Update-GpuView }
            if ($S.GpuScrollTop) { $ui.GpuScroll.ScrollToTop(); $S.GpuScrollTop = $false }
            if ($ui.Tabs.SelectedItem -eq $ui.TabWatch -and (Get-Date) -ge $S.WatchNext) {
                $S.WatchNext = (Get-Date).AddSeconds(3)
                Update-WatchView
            }
            if ($S.Snap) { Step-Snapshot }
        } catch {
            $ui.TxtStatus.Text = "Window error: $($_.Exception.Message)"
            Write-Log "GUI error: $($_ | Out-String)"
        }
    })
    $window.add_Closing({
        param($source, $e)
        if ($S.Task -and -not $S.Snap) {
            $r = [System.Windows.MessageBox]::Show($window, 'A task is still running. Stop it and close the window?', 'WinHealthRepair', 'YesNo', 'Warning')
            if ("$r" -ne 'Yes') { $e.Cancel = $true; return }
        }
        $timer.Stop()
    })

    if ($SnapshotDir) {
        New-Item -ItemType Directory -Path $SnapshotDir -Force | Out-Null
        $S.Snap = @{ Stage = 0; Wait = (Get-Date).AddSeconds(2) }
    }
    $timer.Start()
    [void]$window.ShowDialog()

    # Window closed: stop background work so the process can exit
    $sync.StopMonitor = $true
    foreach ($job in @($S.Task, $S.Monitor)) {
        if (-not $job) { continue }
        try { $job.PS.Stop() } catch { }
        try { $job.PS.Dispose(); $job.RS.Dispose() } catch { }
    }
}

#endregion

#region Entry point

# The windowed .exe only opens the window, or watches silently in the background
if ($GuiBuild -and $Mode -ne 'Gui' -and -not ($Mode -eq 'Watch' -and $Quiet)) {
    Add-Type -AssemblyName PresentationFramework
    [void][System.Windows.MessageBox]::Show('This is the windowed version. For command-line options use WinHealthRepair-Console.exe.', 'WinHealthRepair')
    exit 1
}

$needsAdmin = -not (Test-IsAdmin)
$needs64 = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
# WPF windows need a single-threaded apartment; Windows PowerShell 5.1 starts in one by default
$needsSta = ($Mode -eq 'Gui' -or $Mode -eq 'Menu') -and [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA'
if ($needsAdmin -or $needs64 -or $needsSta) {
    $passArgs = @()
    foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $passArgs += "-$k" } }
        else { $passArgs += "-$k"; $passArgs += "$v" }
    }
    # Keep the new elevated window open so the results can be read
    if ($needsAdmin -and $Mode -ne 'Menu' -and $Mode -ne 'Gui' -and -not $Quiet -and -not $PauseAtEnd) { $passArgs += '-PauseAtEnd' }
    # "Run as administrator" goes through the Windows shell. When program launches are stuck it would hang
    # without a word, so check first and say what is blocking it.
    if ($needsAdmin -and $PSCommandPath -and -not $Quiet) {
        $launch = Test-ShellLaunch -TimeoutSeconds 6
        if ($launch.Hung) {
            $text = Get-LaunchStuckText $launch
            Write-Host $text.Title -ForegroundColor Red
            Write-Host $text.Detail
            Write-Host "-> $($text.Advice)" -ForegroundColor Yellow
            exit 1
        }
    }
    try {
        if ($PSCommandPath) {
            $ps = Join-Path $env:windir 'System32\WindowsPowerShell\v1.0\powershell.exe'
            if ($needs64) { $ps = Join-Path $env:windir 'Sysnative\WindowsPowerShell\v1.0\powershell.exe' }
            if ($needsAdmin) {
                $all = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"") + $passArgs
                Start-Process -FilePath $ps -ArgumentList $all -Verb RunAs
            } else {
                & $ps -NoProfile -STA -ExecutionPolicy Bypass -File $PSCommandPath @passArgs
                exit $LASTEXITCODE
            }
        } else {
            # Compiled .exe: the build makes it 64-bit and STA, so only elevation can be missing
            if (-not $needsAdmin) { Write-Host 'This build cannot run here: it must be built as 64-bit with -STA.' -ForegroundColor Red; exit 1 }
            $exe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
            if ($passArgs.Count) { Start-Process -FilePath $exe -ArgumentList $passArgs -Verb RunAs }
            else { Start-Process -FilePath $exe -Verb RunAs }
        }
    } catch {
        Write-Host 'This tool needs administrator rights. Right-click it and choose "Run as administrator".' -ForegroundColor Red
        exit 1
    }
    exit 0
}

# Where this tool runs from, so the window can start Watch in the background or at sign-in
$script:LauncherIsScript = [bool]$PSCommandPath
$script:LauncherPath = $PSCommandPath
if (-not $script:LauncherIsScript) { $script:LauncherPath = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName }

try {
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    if ($Mode -ne 'Gui' -and -not $Quiet) { try { $Host.UI.RawUI.WindowTitle = "$AppName $AppVersion" } catch { } }
    $script:TargetUser = Get-TargetUser
    $script:AppState = Get-State
    Write-Log "$AppName $AppVersion started: mode $Mode, user $($script:TargetUser.Name)"
    switch ($Mode) {
        'Gui'      { Show-Gui }
        'Menu'     { Show-Menu }
        'Diagnose' { Invoke-Diagnose }
        'Clean'    { Invoke-Clean }
        'Optimize' { Invoke-Optimize }
        'Startup'  { Invoke-Startup }
        'Declutter' { Invoke-Declutter }
        'Watch'    { Invoke-Watch }
        'Train'    { Invoke-Train }
        'Repair'   { Invoke-Repair }
        'Undo'     { Invoke-Undo }
    }
} catch {
    Write-Log ($_ | Out-String)
    if ($Mode -eq 'Gui') {
        Add-Type -AssemblyName PresentationFramework
        [void][System.Windows.MessageBox]::Show("Unexpected error: $($_.Exception.Message)`n`nLog: $LogPath", 'WinHealthRepair')
    } elseif (-not $Quiet) { Write-Line "Unexpected error: $($_.Exception.Message)" Red }
}
if ($PauseAtEnd) { [void](Read-Host 'Finished. Press Enter to close') }

#endregion
