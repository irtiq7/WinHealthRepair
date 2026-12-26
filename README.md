# <img src="docs/images/icon.png" width="44" align="top" alt=""> WinHealthRepair

**Diagnose first, repair safely.** A free, open-source health check and repair tool for Windows 10 and 11, with background declutter, a live GPU and power monitor, and a tiny neural network that learns what is normal for your PC and warns when something is not. Use it as a window, from the command line, or as a single PowerShell script you can read end to end.

![The health check: disk, crash, space, performance and power findings with numbered next steps](docs/images/health-check.png)

Most "fix my PC" scripts run `sfc`, `DISM` and `chkdsk /r` back to back and hope for the best. That assumes the problem is corrupted files. Often it isn't.

> **The case that started this project:** a PC was slow and crashing, and the usual repair script made it worse. SFC "repaired corrupt files" and then the PC blue-screened twice in the middle of DISM (`0x3B` with `c0000006`: Windows could not read its own files from disk). The SSD itself was healthy. The real cause was a **faulty SATA cable**: more than 2,000 SMART CRC errors and 10,000 retried disk reads in the event log. `chkdsk /r` would have pushed every sector through that bad link. Software could not fix it; a new cable could.

WinHealthRepair looks at the hardware before it touches anything. It tells you **what** is wrong, **whether software can fix it**, and offers only the repairs that are safe for the state your PC is in.

## What it checks (Diagnose, read-only)

| Area | What it looks at |
|---|---|
| **Program launches** | Starts a harmless program the way Explorer, file windows and "Run as administrator" do. If that hangs, it names the program holding the lock and what starts it (scheduled task, startup program or service) |
| **Disk health** | SMART values (reallocated, pending and uncorrectable sectors, CRC/cable errors, wear), Windows' own health status, retried I/O, bad-block, paging and controller errors per disk |
| **Failing drive vs. bad connection** | Separates "the drive is wearing out" from "data is being corrupted on the cable/port", using CRC counts and whether errors are scattered across the disk or concentrated in one area. It remembers the last readings, so the next run shows whether CRC errors are **still growing** |
| **Crashes** | Blue screens caused by failed disk reads (`0x7A`, `0x77`, `0xF4`, or any bugcheck with `c0000006`, `c000009c`, `c0000185`, ...), other blue screens, unexpected shutdowns, storage controller resets (event 129) |
| **File system** | Read-only `chkdsk` of the system drive, the "needs checking" flag, NTFS warnings per drive |
| **Space** | Free space on every drive, with a warning when the system drive is too full for Windows Update and repairs |
| **Performance** | 10-second sample of disk response times and CPU use, memory pressure, RAM running below its rated speed, page file location |
| **Slow placements** | AppData, Temp, Desktop or Documents redirected to a USB drive, page file on USB |
| **Background load** | Startup programs, "PC optimizer" utilities, several cloud-sync apps at once, third-party Explorer add-ons |
| **Settings** | TRIM, the weekly drive optimization task, SATA link power saving while resets are happening, hard-disk spin-down |
| **Graphics and display** | Times the graphics card dropped out (recorded by Watch), Windows desktop (`dwm.exe`) crash storms, graphics driver resets (event 4101) |
| **Unusual behaviour** | What a small neural network, trained only on this PC's own Watch recordings, flagged as unusual for this PC, and which readings stood out (see [The anomaly model](#the-anomaly-model)) |
| **Power use** | Whether the graphics card drops to its idle power state (NVIDIA: power draw, P-state, clocks), PCI Express link power saving (a warning when the display has had problems), and the screen-off and sleep times. Sleep is reported as a fact, never pushed: whether a PC sleeps is its owner's choice |

Each Diagnose run ends with a summary and a numbered list of next steps, and saves a text report to your Desktop.

## The window

`WinHealthRepair.exe` opens a window with six tabs:

| Tab | What it shows |
|---|---|
| **Health check** | Full or quick read-only check, with the coloured results and a button to open the saved report |
| **Fix** | Clean, Optimize, Repair and Undo, each with a *Preview* button that changes nothing. Questions and safety confirmations appear as dialogs |
| **Startup** | Every startup program with a tick box; untick and apply. Windows Security cannot be switched off |
| **Declutter** | What runs without a window right now, and the background extras that are safe to switch off, each with what it does and what you give up |
| **GPU and power** | Live power draw, power state, load, temperature, clocks and video memory; 5-minute charts; which programs use the GPU right now; an idle check that tells you whether the card is wasting power; a yearly cost estimate from your hours and electricity price; the PC's screen-off and sleep settings |
| **Watch** | Starts and stops background recording, optionally at every sign-in, and lists the incidents it caught with the latest readings. Shows whether the anomaly model is still learning, sees normal readings, or sees something unusual right now |

### How to use it

1. **Health check**: click **Run full check** and read the numbered next steps at the bottom. Nothing is changed.
2. **Fix**: click **Preview** on Clean or Optimize to see exactly what would happen, then the blue button to do it.

   ![Fix tab: Clean, Optimize, Repair and Undo, with a clean preview listing every cache and its size](docs/images/fix.png)

3. **Startup**: untick programs you do not need right after signing in, then **Apply changes**.

   ![Startup tab: every startup program with a tick box](docs/images/startup.png)

4. **Declutter**: click **Select suggested** (or tick items yourself), then **Switch off selected**. Each item says what you give up. Undo on the Fix tab turns everything back on.

   ![Declutter tab: background programs by memory, and Windows extras with what each one does](docs/images/declutter.png)

5. **GPU and power**: leave it open for a minute. The idle check tells you whether the graphics card drops to its low-power state, and which programs keep it busy.

   ![GPU and power tab: live readings, charts, idle check, cost estimate and the programs using the GPU](docs/images/gpu-and-power.png)

6. **Watch**: if your screens sometimes go black or the PC freezes, click **Start watching** (and tick **Start with Windows** to catch it after every restart). After the next freeze, open the tab again: the incident list and the log show what the PC was doing in its last seconds.

   ![Watch tab: background recording, the incidents it caught and the latest readings](docs/images/watch.png)

The pictures were taken with `-SnapshotDir` (see Contributing), which replaces the computer and user name.

## File windows, programs or admin prompts will not open

If browser upload windows never appear, apps that need admin rights do not start, and "Run as administrator" shows no prompt, Windows' program launcher is usually waiting for a lock that another program holds and never releases. The health check (and Watch, every 10 minutes) tests a launch and, when it hangs, follows the wait chain (as Resource Monitor's "Analyze wait chain" does) to the program holding the lock:

```
[CRITICAL] Windows cannot start programs: launches are stuck
           A test launch waited 8 s for a lock (mutex) named "\BaseNamedObjects\SyncRootManager", held by Monitor.exe (PID 10784).
           Started by: scheduled task '\ASC_PerformanceMonitor' (Ready)
           -> End Monitor.exe (PID 10784): press Ctrl+Alt+Del, open Task Manager, go to Details, right-click it and choose End task.
```

Ending that program releases the lock at once. Then switch off whatever starts it. Run the script itself without admin rights while launches are stuck and it explains this instead of hanging on the admin prompt.

## Black screens with the sound still playing

If the screens go black while sound keeps playing, Caps Lock still lights up and the graphics card's fans spin up, Windows is still running but the **graphics card has dropped out** (it "fell off the bus"). Windows cannot record why, because the card simply disappears, so the event log shows only a forced restart afterwards.

**Watch** catches it. It asks the card for its state every 3 seconds and writes each answer straight to disk. When the card stops answering, Watch records an incident with the last readings before it happened. The health check then reports it, and Optimize offers the first fix:

1. **PCI Express link power saving off** (Optimize, reversible). In deep power saving, the link to the card can fail to wake on some PCs, so the card drops out while idle.
2. If it still happens, the cause is physical: reseat the card and its power cables (no adapters or splitters), and test with another power supply. A power supply going bad can also cause SATA link errors and whole-PC freezes, so look at the disk results too.

The GPU monitor reads NVIDIA cards through `nvidia-smi`, which is installed with the NVIDIA driver. For AMD and Intel graphics it shows load and the programs using the GPU (from Windows' own GPU counters, the same ones Task Manager uses), but not power draw. It runs only while the GPU tab is in use and costs about one short `nvidia-smi` call every 2 seconds.

**When is a graphics card wasting power?** At idle it should sit in its lowest power state (P8 on NVIDIA desktop cards) with the memory clock at minimum. Desktop cards then typically draw about 10-30 W, a little more with several screens. If it stays in P0-P2 or keeps the memory clock at maximum while nothing runs, the usual causes are monitors with different refresh rates or resolutions, *Power management mode: Prefer maximum performance* in the NVIDIA Control Panel, or a program keeping the card awake; the tab lists those programs.

## The anomaly model

Watch's fixed rules catch known faults: the card dropping out, overheating past 85 C, driver crashes. Some problems build up slowly or look different on every PC: a fan working harder than it used to, a card stuck at full power while idle, a memory leak eating free RAM. For those, Watch also uses a small neural network that learns what is **normal for this PC** and warns when readings move away from it.

- It **only warns and suggests.** It never changes anything. The fixes stay in Clean, Optimize, Declutter and Repair, which show their plan, ask first and can be undone.
- It **learns only from this PC**, offline. Nothing is downloaded or sent anywhere, and there is no pre-trained model.
- It is **tiny**: about 100 numbers, saved as a 3 KB JSON file. Training takes 10 to 40 seconds on the CPU once a week; checking a reading takes microseconds.

### How training works

The model is an **autoencoder**: a network that has to squeeze each reading through a narrow middle layer and rebuild it on the other side. It can only learn to do that well for the kind of readings it has seen many times. A reading it rebuilds badly is one it has not seen before, which makes it unusual.

1. **Data.** Every Watch reading (every 3 seconds) has 11 inputs: GPU power, temperature, fan, core clock, memory clock, load, video memory and PCI Express link generation; CPU use; free RAM; and the memory of Windows' desktop compositor (`dwm.exe`). Inputs that are missing on a PC (for example, no NVIDIA card) are left out automatically.
2. **When.** Watch trains the model on its own as soon as it has about **2 hours** of recordings (2,400 readings), and trains it again **once a week** from the newest recordings (up to 20,000 readings, about 17 hours). Run `-Mode Train` to train it now.
3. **Scaling.** Each input is converted to standard units (how many typical deviations it is from its average on this PC), so watts, MHz and GB weigh the same.
4. **Network.** 11 inputs, 4 hidden units (`tanh`), 11 outputs, trained by stochastic gradient descent on the squared rebuild error. It is written in C# inside the script and compiled by Windows when the tool runs.
5. **Two passes.** The recordings may already contain faults, so after a first pass the strangest 1% of readings are dropped and the network is trained again on the rest.
6. **Alarm level.** The rebuild error that only the most unusual 0.5% of normal readings exceed (the 99.5th percentile). Each PC gets its own level.
7. **Watching.** Every new reading is scored. When **5 readings in a row** (15 seconds) are over the alarm level, Watch records an `Unusual` incident. The incident names the three readings that moved furthest from normal and the programs busiest on the graphics card. A single spike is ignored.

The health check lists these incidents with advice, and the Watch tab shows the live state.

**It learns from what it sees.** If Watch has only seen the PC idle or playing video, the first gaming session looks unusual: the incident then names the game as the busiest program. After a few hours of Watch while gaming, run `-Mode Train` (or wait for the weekly retrain) and gaming becomes part of normal.

Tested on real recordings from a PC with a failing graphics link (3,685 readings for training, 593 unseen readings for checking): **no false alarms** on the unseen normal readings, a single 3-second CPU spike ignored. Each simulated fault was flagged as one incident: the card stuck at 180 W while idle, overheating with the fan at maximum, and a memory leak.

### How to train it

```powershell
.\WinHealthRepair.ps1 -Mode Watch -Minutes 120   # record at least 2 hours (or use the Watch tab)
.\WinHealthRepair.ps1 -Mode Train                # train now and show the inputs and alarm level
```

To start over, delete `%ProgramData%\WinHealthRepair\watch\model.json`; Watch trains a new one from the recordings it has. To teach it new normal behaviour, record Watch while doing it and run `-Mode Train`.

## What it can fix

| Mode | What it does | Reversible |
|---|---|---|
| **Clean** | Empties well-known cache folders (browser caches, GPU shader caches, app updater downloads, pip/npm/NuGet caches, Windows Update downloads, temp files older than 2 days). Shows the full list with sizes first. Skips the cache of any app that is open. Crash dumps only on request. | Caches rebuild themselves |
| **Optimize** | Sends TRIM to SSDs, turns TRIM and the weekly optimization task back on if disabled, sets SATA link power management to *Active*, stops internal hard disks from spinning down, and switches PCI Express link power saving off when there is a graphics card (all on mains power only). | Yes, with **Undo** |
| **Startup** | Lists startup programs and switches the ones you pick on or off, exactly the way Task Manager does. Windows Security is always left on. | Yes, with **Undo** or Task Manager |
| **Declutter** | Shows what runs without a window, then offers background extras that are safe to switch off: Store apps running in the background and the News and interests feed (Windows 10), tips and automatically installed suggested apps, Xbox Game Bar background recording, usage-data and compatibility tasks, the offline maps updater, the telemetry service, and other companies' updater services that run all the time. Services are set to *manual*, not *disabled*, so they still start when a program needs them. Security software, hardware and driver services, and items an organisation (Intune) may rely on are locked. | Yes, with **Undo** |
| **Repair** | `DISM /RestoreHealth`, then `SFC /scannow`, then a read-only file system check. If errors are found, offers to schedule `chkdsk /f` (not `/r`) for the next restart. **Held back while the system drive is failing or its connection is producing errors**: you have to type a confirmation to go ahead. | n/a |
| **Undo** | Reverts every setting this tool changed, newest first. | |

### What it never does

- Run `chkdsk /r` or any other full-surface scan
- Uninstall software or Windows apps (optimizer tools are only reported)
- Switch off Windows Update, Microsoft Defender, Windows Search, security software or hardware drivers
- Empty the Recycle Bin, or touch documents, settings, browser history or passwords
- Follow junctions or symbolic links while deleting
- Restart or shut down your PC
- Send data anywhere (the only network use is DISM downloading repair files from Windows Update)

## Quick start

### Option 1: the .exe

1. Download from the [Releases](../../releases) page:
   - `WinHealthRepair.exe`: the window (recommended)
   - `WinHealthRepair-Console.exe`: the text menu and command-line options
   - `SHA256SUMS.txt`: checksums of both
2. Optional but recommended: check the download.
   ```powershell
   Get-FileHash .\WinHealthRepair.exe -Algorithm SHA256
   ```
   The hash must match the line for that file in `SHA256SUMS.txt`.
3. Double-click it, approve the administrator prompt, and click **Run full check**.

> The .exe files are the same script wrapped with [PS2EXE](https://github.com/MScholtes/PS2EXE). Some antivirus products flag PS2EXE builds on principle. If yours does, use the script instead; it is the exact same code, and you can read every line of it.

### Option 2: the PowerShell script

```powershell
# In the folder where you saved it:
Unblock-File .\WinHealthRepair.ps1
powershell -ExecutionPolicy Bypass -File .\WinHealthRepair.ps1
```

It asks for administrator rights by itself.

## Command line

```powershell
.\WinHealthRepair.ps1                          # text menu (G opens the window)
.\WinHealthRepair.ps1 -Mode Gui                # the window
.\WinHealthRepair.ps1 -Mode Diagnose           # full read-only check (about 5 minutes)
.\WinHealthRepair.ps1 -Mode Diagnose -Quick    # skip the file system check and activity sample
.\WinHealthRepair.ps1 -Mode Clean -DryRun      # show what would be deleted, delete nothing
.\WinHealthRepair.ps1 -Mode Clean -IncludeCrashDumps
.\WinHealthRepair.ps1 -Mode Optimize
.\WinHealthRepair.ps1 -Mode Startup
.\WinHealthRepair.ps1 -Mode Repair
.\WinHealthRepair.ps1 -Mode Undo
.\WinHealthRepair.ps1 -Mode Watch              # record the graphics card and display; Ctrl+C to stop
.\WinHealthRepair.ps1 -Mode Watch -Minutes 30  # ... for 30 minutes
.\WinHealthRepair.ps1 -Mode Train              # train the anomaly model from Watch's recordings now
```

`WinHealthRepair-Console.exe` takes the same options, e.g. `WinHealthRepair-Console.exe -Mode Diagnose`. `WinHealthRepair.exe` always opens the window.

| Option | Effect |
|---|---|
| `-DryRun` | Clean, Optimize, Startup, Repair and Undo show their plan and change nothing |
| `-Yes` | Answers ordinary confirmations for scripted use. It does **not** answer the typed safety confirmation for an unhealthy system drive, and does not include crash dumps |
| `-IncludeCrashDumps` | Clean also removes `MEMORY.DMP`, minidumps and app crash reports |
| `-Quick` | Faster Diagnose |
| `-Minutes 30` | Watch: stop after 30 minutes |
| `-Quiet` | Watch: print nothing, only write the files (how the window and the sign-in task run it) |

## Reading the results

Each finding is marked `OK`, `INFO`, `WARN` or `CRITICAL`.

**Disk verdicts**

| Verdict | Typical evidence | What to do |
|---|---|---|
| **Drive failing** | SMART 197 pending or 198 uncorrectable sectors, reallocated sectors growing, bad-block events, SMART failure prediction | Back up now and replace the drive. Avoid full-disk scans until the backup is done |
| **Connection problem** | SMART 199 CRC errors growing, retried I/O spread all over the disk, controller resets, healthy SMART media values | Replace the SATA cable, use another port, reseat power. For NVMe: reseat and update firmware. For USB: another cable and port, no hub |
| **Keep an eye on it** | A few reallocated sectors, uncorrectable reads reported, more than 90% of rated wear used | Keep backups current and run Diagnose monthly |

SMART counters only go up, so a single reading cannot tell old damage from new. The tool saves each drive's readings (by serial number) and compares them on the next run: *"CRC errors grew from 2999 to 3099 since 23:37"* means the problem is happening right now.

SMART is read through Windows, which works for most SATA drives. Drives behind USB adapters and many NVMe drives expose less; for those the tool relies on Windows' health status, reliability counters and the event log.

## Files it writes

| Path | Contents |
|---|---|
| `%ProgramData%\WinHealthRepair\state.json` | Undo history and SMART readings for comparison |
| `%ProgramData%\WinHealthRepair\logs\` | One log per run |
| `%ProgramData%\WinHealthRepair\watch\` | Watch recordings (`watch-*.csv`, the newest 10 are kept), `incidents.jsonl`, the anomaly model `model.json` and its latest score `anomaly.json` |
| Your Desktop | `WinHealthRepair-Report-<date>.txt` after each Diagnose |

## Requirements

- Windows 10 or Windows 11 (64-bit)
- Windows PowerShell 5.1, which is built in
- Administrator rights

Windows 7 and 8.1 are not supported; they lack the storage cmdlets the disk checks rely on.

The tool works on any Windows display language. It never parses translated text; it reads event fields, exit codes, WMI data and power-setting GUIDs instead.

## How to build

You need Windows 10 or 11 with Windows PowerShell 5.1. Nothing else: the script runs as it is, and the anomaly model's C# code is compiled by Windows (`Add-Type`) the first time Watch or Train uses it.

```powershell
git clone https://github.com/irtiq7/WinHealthRepair.git
cd WinHealthRepair
Unblock-File .\src\WinHealthRepair.ps1, .\build\*.ps1

# Run from source
powershell -ExecutionPolicy Bypass -File .\src\WinHealthRepair.ps1 -Mode Gui

# Check the code the way the release workflow does
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-ScriptAnalyzer -Path src -Severity Error

# Build the .exe files
powershell -ExecutionPolicy Bypass -File .\build\Build-Exe.ps1
```

### The .exe files

`Build-Exe.ps1` installs the `ps2exe` module for the current user if needed and writes to `dist\`:

- `WinHealthRepair.exe`: the window. Built from the same script with the default mode switched to the window and no console.
- `WinHealthRepair-Console.exe`: the text menu and command line.
- `WinHealthRepair.ps1`: the script, stamped with the build's version.
- `SHA256SUMS.txt`

Both .exe files are 64-bit, run in a single-threaded apartment (required by the window) and ask for administrator rights. `-Version 1.2.3` sets the version shown in the window, the reports and the file properties. They use `assets\icon.ico`, which `.\build\New-Icon.ps1` draws (run it again after changing the design).

## Releases

Releases are automatic. Every push to `main` that changes `src/`, `build/` or the workflow runs [`.github/workflows/build.yml`](.github/workflows/build.yml) on GitHub's servers:

1. Works out the version: **MAJOR.MINOR** from `$AppVersion` in the script, plus the **number of commits** as the last part (e.g. `1.1.12`). Every release is therefore newer than the one before.
2. Checks the code with PSScriptAnalyzer.
3. Builds both .exe files and the stamped script.
4. Publishes a GitHub release `v1.1.12` with the files, the checksums, the list of commits since the previous release, and a note on which file to download.

To start a new line of versions (for example after a big feature), change `$AppVersion = '1.1.0'` to `'1.2.0'` in the script. Pushes that only change documentation do not create a release. Pull requests are built and checked, but not released.

Building from the tagged source on GitHub lets anyone verify that the .exe files match the code. Note that releases of a private repository are only visible to people with access to it.

## How it is built

One script holds everything. The engine (all checks and fixes) is a script block that the console runs directly. The window runs it again inside background runspaces so it never freezes. Output reaches the window as information records with their colours, and questions travel through a synchronized hashtable that the window answers with dialogs. Only plain data crosses between threads.

## Contributing

Issues and pull requests are welcome. A few rules keep the tool safe:

- **Diagnose stays read-only.** Anything that changes the system goes into a mode that shows its plan, supports `-DryRun` and asks first.
- **Every setting change is recorded** with `Add-Change` so Undo can revert it.
- **New Declutter items** (in `Get-DeclutterItems`) must be reversible through `Set-DeclutterOff` / Undo, must say what the user gives up, and must never touch updates, security, search or hardware drivers.
- **New cache folders** (in `Get-CacheTargets`) must be folders the owning app rebuilds or re-downloads by itself, never user data. List the app's process names so the folder is skipped while it runs, and test with `-Mode Clean -DryRun`.
- **No parsing of display text.** Use event properties, exit codes, WMI and GUIDs so the tool works in every Windows language.
- **Windows PowerShell 5.1 compatible and ASCII-only** source, so it runs on a stock Windows install.
- **The window must not block.** Long work goes through `Start-EngineTask`; questions from the engine go through `Confirm-Step` / `Confirm-Typed`, which already know how to ask the window.
- To check the window without clicking through it, run `.\src\WinHealthRepair.ps1 -Mode Gui -SnapshotDir .\snaps`. It runs a quick check and a clean preview, saves a picture of each tab and closes. (The pictures show the computer and user name.)
- **The anomaly model only warns.** Its code is in the *Anomaly model* region (`WhrAutoencoder`, `Update-AnomalyModel`, `Measure-Anomaly`). A new input goes into `$AnomalyFeatures` with its Watch CSV column. Test a change on real recordings with simulated faults (a few rows edited to show the fault), and on unseen normal recordings, which must stay free of false alarms.
- Run `Invoke-ScriptAnalyzer -Path src -Severity Error` before opening a pull request.

## Disclaimer

This tool is provided as is, without warranty. It is designed to be cautious, but no tool can make a failing drive safe. **If your data matters, back it up first.**

## License

[MIT](LICENSE)
