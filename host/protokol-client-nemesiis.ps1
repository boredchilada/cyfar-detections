# CYFAR HUNTING protokol-client Windows host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-2-of-4-from-mips-to-iis-protokol-client-adds-a-monero-miner.md
# Read-only triage for the protokol-client Windows build delivered through NemesIIS: install, lock, state and
# miner files, stager-style downloads, the Defender read-back file dd1.txt, Run values in HKLM and in every user
# hive (including IIS application pool identities), services, the WinRing0 driver service XMRig registers, and
# running miner processes.
# Exit codes: 0 clean, 1 findings, 2 incomplete with no finding.
# Run it from an elevated Windows PowerShell 5.1 or PowerShell 7 session. Locations it cannot read are reported
# as COVERAGE ERROR lines; the run ends with exit 2 unless it also made a finding.
[CmdletBinding()]
param(
    [string[]]$Folders = @(
        $env:ProgramData,
        (Join-Path $env:SystemRoot 'Temp'),
        (Join-Path $env:SystemDrive 'inetpub\temp'),
        (Join-Path $env:SystemDrive 'Users\Public')
    ),
    [string]$UsersRoot = (Join-Path $env:SystemDrive 'Users'),
    [string[]]$MachineRunKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    ),
    [string[]]$UserSids
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$script:Found = 0
$script:CoverageErrors = 0

$FileNames = @('protokol-client.exe', 'protokol-client.old', 'protokol-client.update.tmp', 'protokol.lock',
    'pk-r.exe', 'pk-c.exe', 'pk-c.json', 'pk-c.log', 'WinRing0x64.sys', 'dd1.txt')
# State files in a protokol folder (controlled execution wrote ProgramData\protokol\protokol.lock) and, for the two
# distinctive names, directly in the scanned folder (controlled execution wrote ProgramData\peer_cache).
$StateNames = @('protokol.lock', 'device_id', 'device_sig.key', 'peer_cache', 'dht_seq')
$RootStateNames = @('device_sig.key', 'peer_cache')
$Wallet = '47o37bB2p9FPyHzRUPhMFiQ1XMwCGP4bLKNtm6AhtivdZfN1u6Ngqh9J9Vt5LwrjuJ6GhR3rt3KbneusHVyKN6eE25UgMAG'

function Report-Found([string]$What) { $script:Found++; Write-Output "FOUND $What" }
function Report-Coverage([string]$What, $Err) { $script:CoverageErrors++; Write-Output "COVERAGE ERROR $What : $Err" }

# 1. Files in the bot's install folder, the stagers' drop folders and every user temp folder.
$scan = New-Object System.Collections.Generic.List[string]
foreach ($f in $Folders) { if ($f) { $scan.Add($f) } }
$profiles = @()
try {
    $profiles = @(Get-ChildItem -LiteralPath $UsersRoot -Directory -Force)
    foreach ($u in $profiles) { $scan.Add((Join-Path $u.FullName 'AppData\Local\Temp')) }
} catch { Report-Coverage "user profiles under $UsersRoot" $_.Exception.Message }

foreach ($folder in $scan) {
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { continue }
    foreach ($name in $FileNames) {
        $path = Join-Path $folder $name
        try {
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                Report-Found "file $path"
                if ($name -eq 'pk-c.json' -and (Select-String -LiteralPath $path -SimpleMatch $Wallet -Quiet)) {
                    Report-Found "wallet in $path"
                }
            }
        } catch { Report-Coverage $path $_.Exception.Message }
    }
    # State folder (protokol\protokol.lock, device_id, device_sig.key, peer_cache, dht_seq) and root state files.
    $statePaths = @($StateNames | ForEach-Object { Join-Path (Join-Path $folder 'protokol') $_ }) +
        @($RootStateNames | ForEach-Object { Join-Path $folder $_ })
    foreach ($path in $statePaths) {
        try { if (Test-Path -LiteralPath $path -PathType Leaf) { Report-Found "state file $path" } }
        catch { Report-Coverage $path $_.Exception.Message }
    }
    # Stager drop names (8 hex digits + .exe) and the bot's <name>.exe.old copy left after it reinstalls itself.
    try {
        foreach ($item in @(Get-ChildItem -LiteralPath $folder -File -Force)) {
            if ($item.Name -match '^[0-9a-f]{8}\.exe$') { Report-Found "stager-style file $($item.FullName)" }
            elseif ($item.Name -like '*.exe.old') { Report-Found "self-copy backup $($item.FullName)" }
        }
    } catch { Report-Coverage "listing $folder" $_.Exception.Message }
}

# 2. Run values named protokol or pointing at protokol-client.exe: HKLM and every loaded user hive, which
#    includes IIS application pool identities whose profile is loaded.
if (-not $PSBoundParameters.ContainsKey('UserSids')) {
    try {
        $UserSids = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' | ForEach-Object { $_.PSChildName } | Where-Object { $_ -notlike '*_Classes' })
    } catch { Report-Coverage 'HKEY_USERS' $_.Exception.Message; $UserSids = @() }
}
$runKeys = @($MachineRunKeys) + @($UserSids | ForEach-Object { "Registry::HKEY_USERS\$_\Software\Microsoft\Windows\CurrentVersion\Run" })
foreach ($key in $runKeys) {
    try {
        $props = Get-ItemProperty -LiteralPath $key
    } catch [System.Management.Automation.ItemNotFoundException] {
        continue
    } catch { Report-Coverage $key $_.Exception.Message; continue }
    foreach ($p in $props.PSObject.Properties) {
        if ($p.Name -like 'PS*') { continue }
        if ($p.Name -eq 'protokol' -or "$($p.Value)" -like '*protokol-client.exe*') {
            Report-Found "Run value $key\$($p.Name) = $($p.Value)"
        }
    }
}

# 3. Hives that are not loaded: read NTUSER.DAT without loading it and look for the binary name. A loaded hive
#    is locked by the system and was covered through HKEY_USERS above.
foreach ($u in $profiles) {
    $hive = Join-Path $u.FullName 'NTUSER.DAT'
    if (-not (Test-Path -LiteralPath $hive -PathType Leaf)) { continue }
    try {
        $fs = [IO.File]::Open($hive, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $bytes = New-Object byte[] $fs.Length
            [void]$fs.Read($bytes, 0, $bytes.Length)
        } finally { $fs.Dispose() }
        $text = [Text.Encoding]::Unicode.GetString($bytes)
        if ($text.IndexOf('protokol-client.exe', [StringComparison]::OrdinalIgnoreCase) -ge 0) {
            Report-Found "protokol-client.exe named in unloaded hive $hive"
        }
    } catch [System.IO.IOException] {
        continue
    } catch { Report-Coverage $hive $_.Exception.Message }
}

# 4. Services named protokol or protokol service, or pointing at protokol-client.exe.
try {
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) {
        if ($s.Name -like 'protokol*' -or "$($s.PathName)" -like '*protokol-client.exe*') {
            Report-Found "service $($s.Name) -> $($s.PathName)"
        }
    }
} catch { Report-Coverage 'services' $_.Exception.Message }

# 4b. The WinRing0 MSR driver service XMRig registers (WinRing0_1_2_0, image WinRing0x64.sys next to the miner).
#     Other XMRig installs and some hardware-monitoring tools use the same driver, so it is a finding only when the
#     image sits in a temp or Public folder; elsewhere it is printed as CONTEXT and does not change the exit code.
try {
    foreach ($d in @(Get-CimInstance -ClassName Win32_SystemDriver)) {
        if ($d.Name -like 'WinRing0*' -or "$($d.PathName)" -like '*WinRing0x64.sys*') {
            $line = "driver service $($d.Name) -> $($d.PathName)"
            if ("$($d.PathName)" -match '\\(Temp|Users\\Public)\\') { Report-Found $line }
            else { Write-Output "CONTEXT $line" }
        }
    }
} catch { Report-Coverage 'driver services' $_.Exception.Message }

# 5. Running bot or miner processes.
try {
    foreach ($p in @(Get-CimInstance -ClassName Win32_Process)) {
        $line = "$($p.CommandLine)"
        if ($p.Name -in @('pk-r.exe', 'pk-c.exe', 'protokol-client.exe') -or $line -like '*pk-c.json*' -or $line -like "*$Wallet*") {
            Report-Found "process $($p.ProcessId) $($p.Name) $line"
        }
    }
} catch { Report-Coverage 'processes' $_.Exception.Message }

if ($script:Found -gt 0) { Write-Output "RESULT findings=$($script:Found) coverage_errors=$($script:CoverageErrors)"; exit 1 }
if ($script:CoverageErrors -gt 0) { Write-Output "RESULT incomplete coverage_errors=$($script:CoverageErrors)"; exit 2 }
Write-Output 'RESULT clean'
exit 0
