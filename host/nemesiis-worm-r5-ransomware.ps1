# CYFAR HUNTING NemesIIS worm R5 ransomware host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-worm-ransomware-intact-files-until-december-25th.md
# Read-only. Checks running script copies, the worm's scheduled tasks, Run values, Startup files and Defender
# exclusions, the ransomware key file (never printed), script copies in C:\Windows\Temp, a TCP 8090 listener, and
# every .xmr file under the web root and user folders. A 16-byte .xmr with its original beside it is a stub: the
# original was never encrypted. Keep every other .xmr and decrypt a copy into a new folder.
# Output: FOUND lines (exit 1), REVIEW lines (look at them; they do not change the exit code), COVERAGE ERROR lines
# (exit 2 when nothing was found). Run from an elevated Windows PowerShell 5.1 or PowerShell 7 session.
[CmdletBinding()]
param(
    [string[]]$ExtraFolders = @(),
    [string]$UsersRoot = (Join-Path $env:SystemDrive 'Users')
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:Found = 0
$script:Coverage = 0
function Found([string]$What) { $script:Found++; Write-Output "FOUND $What" }
function Review([string]$What) { Write-Output "REVIEW $What" }
function Coverage([string]$What, $Err) { $script:Coverage++; Write-Output "COVERAGE ERROR $What : $Err" }

# 32-bit PowerShell on 64-bit Windows sees another registry view and misses Run values.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Write-Output 'RESULT incomplete: this is 32-bit PowerShell. Start 64-bit PowerShell as administrator and run it again.'
    exit 2
}
$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Coverage 'administrator rights' 'not elevated, so files, tasks and other users'' settings can be missed'
}

$Temp = Join-Path $env:SystemRoot 'Temp'
$Payload = Join-Path $Temp 'payload'
$ScriptPattern = '(?i)\\(wmvault|ransom|wmsvc|wmserve|worm|wm-srv)\.ps1'
$TaskNames = @('WinDefendUpdate', 'WindowsModuleHost', 'MicrosoftEdgeUpdate')

# 1. Running copies of the worm's scripts and programs started from the payload folder.
try {
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process)) {
        $cmd = "$($p.CommandLine)"
        if ($cmd -match $ScriptPattern -or "$($p.ExecutablePath)" -like "$Payload\*") {
            Found "process $($p.ProcessId) $($p.Name) $cmd"
        }
    }
} catch { Coverage 'processes' $_.Exception.Message }

# 2. Scheduled tasks: the three names, or any task whose action runs a file from C:\Windows\Temp.
try {
    foreach ($t in @(Get-ScheduledTask)) {
        # COM-handler actions have no Execute or Arguments property.
        $actions = (@($t.Actions) | ForEach-Object {
            $a = $_; (@('Execute', 'Arguments') | ForEach-Object { if ($a.PSObject.Properties[$_]) { $a.$_ } }) -join ' '
        }) -join ' | '
        if ($TaskNames -contains $t.TaskName) { Found "task $($t.TaskPath)$($t.TaskName) -> $actions" }
        elseif ($actions -like "*$Temp\*") { Review "task runs a file from $Temp : $($t.TaskPath)$($t.TaskName) -> $actions" }
    }
} catch { Coverage 'scheduled tasks' $_.Exception.Message }

# 3. Run values in HKLM and in every loaded user hive (IIS application pool identities included when loaded).
$runKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
try {
    foreach ($sid in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -notlike '*_Classes' })) {
        $runKeys += "Registry::HKEY_USERS\$($sid.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
    }
} catch { Coverage 'HKEY_USERS' $_.Exception.Message }
foreach ($key in $runKeys) {
    try { $props = Get-ItemProperty -LiteralPath $key }
    catch [System.Management.Automation.ItemNotFoundException] { continue }
    catch { Coverage $key $_.Exception.Message; continue }
    foreach ($v in $props.PSObject.Properties) {
        if ($v.Name -like 'PS*') { continue }
        if ($v.Name -eq 'WinDefendUpdate' -or "$($v.Value)" -match '(?i)\\Windows\\Temp\\(wmmaint|heal)\.bat') {
            Found "Run value $key\$($v.Name) = $($v.Value)"
        }
    }
}

# 4. Startup copies of the maintenance batch file, in every profile and in the SYSTEM profile.
$profiles = @()
$Junction = [IO.FileAttributes]::ReparsePoint
try { $profiles = @(Get-ChildItem -LiteralPath $UsersRoot -Directory -Force | Where-Object { -not ($_.Attributes -band $Junction) } | ForEach-Object { $_.FullName }) }
catch { Coverage "profiles under $UsersRoot" $_.Exception.Message }
$profiles += Join-Path $env:SystemRoot 'System32\config\systemprofile'
$startupDirs = @($profiles | ForEach-Object { Join-Path $_ 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' })
$startupDirs += Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
foreach ($d in $startupDirs) {
    $f = Join-Path $d 'WinDefendUpdate.bat'
    try { if (Test-Path -LiteralPath $f -PathType Leaf) { Found "Startup file $f" } } catch { Coverage $f $_.Exception.Message }
}

# 5. Defender exclusions the worm adds.
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    try {
        $mp = Get-MpPreference
        foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess)) {
            if ("$x" -like 'N/A*') { Coverage 'Defender exclusions' 'run elevated to read them'; break }
            if ("$x" -like "$Payload*" -or "$x" -in @('xm.exe', 'conhost.exe')) { Found "Defender exclusion $x" }
        }
    } catch {
        $svc = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') { Coverage 'Defender exclusions' $_.Exception.Message }
        else { Write-Output 'CONTEXT Defender service not running; exclusions not checked' }
    }
} else { Write-Output 'CONTEXT Defender cmdlets not present; exclusions not checked' }

# 6. Key file and script copies. The key file is reported by size only.
$names = @('wmvault.ps1', 'ransom.ps1', 'wmsvc.ps1', 'wmserve.ps1', 'wmmaint.bat', 'worm.ps1', 'wm-srv.ps1', 'heal.bat',
    'locked.tsv', 'pid8.txt', 'pid8-restarted', 'xm.exe', 'xm.log')
foreach ($folder in @($Temp, $Payload)) {
    foreach ($n in $names) {
        $f = Join-Path $folder $n
        try { if (Test-Path -LiteralPath $f -PathType Leaf) { Found "file $f" } } catch { Coverage $f $_.Exception.Message }
    }
}
$keyFile = Join-Path $Payload 'ransom.key'
try {
    if (Test-Path -LiteralPath $keyFile -PathType Leaf) {
        Found "key file $keyFile ($((Get-Item -LiteralPath $keyFile -Force).Length) bytes): copy it off the server before any cleanup; contents not printed"
    }
} catch { Coverage $keyFile $_.Exception.Message }

# 7. Listener on TCP 8090 (wmserve.ps1 serves the payload folder, key file included, to anyone).
try {
    foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -eq 8090 })) {
        $proc = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($c.OwningProcess)"
        $line = "TCP 8090 listener on $($c.LocalAddress), process $($c.OwningProcess) $(if ($proc) { "$($proc.Name) $($proc.CommandLine)" })"
        if ($proc -and "$($proc.CommandLine)" -match $ScriptPattern) { Found $line } else { Review $line }
    }
} catch { Coverage 'TCP listeners' $_.Exception.Message }

# 8. .xmr files under the web root, each profile's user folders and any extra folders.
$scope = @((Join-Path $env:SystemDrive 'inetpub\wwwroot')) + $ExtraFolders
foreach ($p in $profiles) {
    foreach ($sub in @('Desktop', 'Documents', 'Downloads', 'Pictures', 'Videos', 'Music', 'Favorites')) { $scope += Join-Path $p $sub }
}
# Walk folder by folder and skip junctions (Documents\My Music and similar deny listing by design).
$stubs = 0; $keep = 0
$stack = New-Object System.Collections.Stack
foreach ($root in $scope) {
    try { if (Test-Path -LiteralPath $root -PathType Container) { $stack.Push($root) } } catch { Coverage $root $_.Exception.Message }
}
while ($stack.Count -gt 0) {
    $dir = $stack.Pop()
    try { $items = @(Get-ChildItem -LiteralPath $dir -Force) } catch { Coverage "listing $dir" $_.Exception.Message; continue }
    foreach ($f in $items) {
        if ($f.PSIsContainer) { if (-not ($f.Attributes -band $Junction)) { $stack.Push($f.FullName) }; continue }
        if ($f.Name -notlike '*.xmr') { continue }
        $original = $f.FullName.Substring(0, $f.FullName.Length - 4)
        if ($f.Length -eq 16 -and (Test-Path -LiteralPath $original -PathType Leaf)) {
            $stubs++; Found "xmr STUB (16 bytes, original beside it is intact) $($f.FullName)"
        } else {
            $keep++; Found "xmr KEEP ($($f.Length) bytes, may hold the only copy; decrypt a copy into a new folder) $($f.FullName)"
        }
    }
}
Write-Output "SUMMARY xmr stubs=$stubs keep=$keep"
if ($keep -gt 0) {
    $haveKey = $false
    try { $haveKey = Test-Path -LiteralPath $keyFile -PathType Leaf } catch { Coverage $keyFile $_.Exception.Message }
    if (-not $haveKey) {
        Review 'ransom.key was not found, and the KEEP files need it. If a ransomware process is still running, capture its memory before you end it. Also search proxy logs for a request that starts with /RKEY-'
    }
}

if ($script:Found -gt 0) { Write-Output "RESULT findings=$($script:Found) coverage_errors=$($script:Coverage)"; exit 1 }
if ($script:Coverage -gt 0) { Write-Output "RESULT incomplete coverage_errors=$($script:Coverage)"; exit 2 }
Write-Output 'RESULT clean'
exit 0
