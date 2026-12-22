# CYFAR HUNTING Paladin Loader Windows host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base-contract.md
# Read-only triage for Paladin Loader (EXE build installed as VaultConnect VPN Client, DLL build installed as
# SecureLink) and its wdcore watchdog DLL. Prints FOUND and REVIEW lines.
# Exit codes: 0 clean, 1 findings, 2 incomplete with no finding.
# Run it from an elevated Windows PowerShell 5.1 or PowerShell 7 session. Locations it cannot read are reported as
# COVERAGE ERROR lines on stderr and end the run with exit 2 unless it also made a finding. INFO lines give the start
# and end time.
[CmdletBinding()]
param(
    [string[]]$UserProfileRoots = @((Join-Path $env:SystemDrive 'Users')),
    [string]$ProgramDataRoot = $env:ProgramData,
    [string]$ProgramFilesRoot = $env:ProgramFiles,
    [string[]]$RunKeys = @(),
    [string[]]$EnvironmentKeys = @(),
    [string]$UninstallKey = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\VaultConnectSvc',
    [switch]$SkipNetwork
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Found = 0
$script:Incomplete = 0
$script:Clock = [System.Diagnostics.Stopwatch]::StartNew()
Write-Output ('INFO start={0:yyyy-MM-ddTHH:mm:ssZ}' -f [DateTime]::UtcNow)
function Add-Finding([string]$Message) { $script:Found++; Write-Output "FOUND $Message" }
function Add-Review([string]$Message) { Write-Output "REVIEW $Message" }
function Add-CoverageError([string]$Message) { $script:Incomplete++; [Console]::Error.WriteLine("COVERAGE ERROR: $Message") }

$knownHashes = @{
    '6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1' = 'Paladin Loader EXE build (Svc.exe)'
    'ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf' = 'Paladin Loader DLL build (wdcore.dll)'
    'fa432b5a86561ba890ed919c8b59d2195af371a2af646b46a75abbad64f8d6ee' = 'Paladin Loader watchdog DLL'
}
$watchdogStart = '\\wd\\wdcore-[^\\"]*\.dll"?\s*,\s*Start'
$dllBuildStart = '\\(ProgramData\\wdcore|SecureLink\\SecureLink)\.dll"?\s*,\s*Start'
$anyStart = 'rundll32(\.exe)?"?\s+"?[^,]+\.dll"?\s*,\s*Start\b'
$installNames = @('VaultConnectVPNClient', 'SecureLink')
$runNames = @($installNames | ForEach-Object { $_ + 'M' })
$taskNames = '^(' + ($installNames -join '|') + ')UpdateCoreM?$'
$installDirs = '\\(' + ($installNames -join '|') + ')\\'
$hostProcesses = @('sihost', 'explorer', 'dllhost', 'regsvr32', 'rundll32', 'dwm')
$agentModule = '(^|\\)(wdcore-[0-9a-f]{8}\.dll|wdcore\.dll|SecureLink\.dll)$'
$c2Names = '^(192\.162\.199\.220\.sslip\.io|paladin-panel\.global\.ssl\.fastly\.net|xnetserv\.com)\.?$'

if ($RunKeys.Count -eq 0 -or $EnvironmentKeys.Count -eq 0) {
    $sids = @()
    # Loaded hives of local and domain users (S-1-5-21), IIS application pool identities (S-1-5-82) and the
    # SYSTEM, LOCAL SERVICE and NETWORK SERVICE accounts, which an IIS worker can also run as.
    try { $sids = @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' | ForEach-Object { $_.PSChildName } | Where-Object { $_ -match '^S-1-5-(18|19|20|21-[\d-]+|82-[\d-]+)$' }) }
    catch { Add-CoverageError ("user registry hives unavailable: {0}" -f $_.Exception.Message) }
    if ($RunKeys.Count -eq 0) {
        $RunKeys = @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Run') + @($sids | ForEach-Object { "Registry::HKEY_USERS\$_\Software\Microsoft\Windows\CurrentVersion\Run" })
    }
    if ($EnvironmentKeys.Count -eq 0) { $EnvironmentKeys = @($sids | ForEach-Object { "Registry::HKEY_USERS\$_\Environment" }) }
}

# Reads one property that a record may not have (CIM task actions differ by type; StrictMode throws on a missing one).
function Get-Prop($Object, [string]$Name) {
    if ($null -eq $Object) { return '' }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return '' }
    return [string]$p.Value
}
function Test-ReparsePoint($Item) { return [bool]($Item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) }
# Test-Path throws on a denied parent folder; report it as a coverage gap instead of ending the run.
function Test-PathSafe([string]$Path, [string]$Type = 'Any') {
    try { return (Test-Path -LiteralPath $Path -PathType $Type) }
    catch { Add-CoverageError ("path unreadable {0}: {1}" -f $Path, $_.Exception.Message); return $false }
}
# Returns the attributes of a file or folder, or nothing when it does not exist. A denied one throws; Exists() would
# answer that it does not exist.
function Get-Attributes([string]$Path) {
    try { return [System.IO.File]::GetAttributes($Path) }
    catch {
        $e = $_.Exception.GetBaseException()
        if ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException]) { return $null }
        throw
    }
}
# Checks one install folder, AppData\Local\<install name>, at fixed names only: <install name>\wd\ for watchdog files,
# .autostart for the persistence plan and <install name>.conf for the credential file. Nothing below it is walked.
function Test-InstallFolder([string]$Dir, [string]$UuidKey) {
    $wd = Join-Path $Dir 'wd'
    $attributes = Get-Attributes $wd
    if ($null -ne $attributes -and ($attributes -band [System.IO.FileAttributes]::Directory) -and -not ($attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        try { $names = @([System.IO.Directory]::GetFiles($wd)) }
        catch { Add-CoverageError ("watchdog folder unreadable {0}: {1}" -f $wd, $_.Exception.Message); $names = @() }
        foreach ($n in $names) {
            $leaf = [System.IO.Path]::GetFileName($n)
            if ($leaf -match '^wdcore-[0-9a-f]{8}\.(dll|b|wb|dat)$' -or $leaf -eq 'owner') { Report-File 'WATCHDOG-FILE' (New-Object System.IO.FileInfo $n) }
        }
    }
    $checks = @(
        @{ Path = (Join-Path $Dir '.autostart'); Tag = 'PERSISTENCE-PLAN-FILE'; Test = { param($t) $t -match 'wdmodule,wdrun,wdshell,watchdog' } },
        @{ Path = (Join-Path $Dir ((Split-Path -Leaf $Dir) + '.conf')); Tag = 'CREDENTIAL-CONF'; Test = { param($t) $t -match '(?m)^\s*\[Interface\]' -and $t -match $UuidKey } }
    )
    foreach ($c in $checks) {
        $attributes = Get-Attributes $c.Path
        if ($null -eq $attributes -or ($attributes -band [System.IO.FileAttributes]::Directory)) { continue }
        try { $text = [System.IO.File]::ReadAllText($c.Path) }
        catch { Add-CoverageError ("read failed {0}: {1}" -f $c.Path, $_.Exception.Message); continue }
        if (& $c.Test $text) { Add-Finding ('{0} path={1}' -f $c.Tag, $c.Path) }
    }
}

function Get-FileHashText([string]$Path) {
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
    catch { Add-CoverageError ("hash failed for {0}: {1}" -f $Path, $_.Exception.Message); return '' }
}
function Report-File([string]$Tag, $File) {
    $hash = Get-FileHashText $File.FullName
    $known = if ($hash -and $knownHashes.ContainsKey($hash)) { " known=" + $knownHashes[$hash] } else { '' }
    Add-Finding ('{0} path={1} size={2} sha256={3}{4}' -f $Tag, $File.FullName, $File.Length, $hash, $known)
}

# 1. Processes: rundll32 starting the watchdog or the DLL build, and the installed EXE build.
try { $procs = @(Get-CimInstance -ClassName Win32_Process) }
catch { Add-CoverageError ("process inventory unavailable: {0}" -f $_.Exception.Message); $procs = @() }
foreach ($p in $procs) {
    $cmd = [string]$p.CommandLine
    $path = [string]$p.ExecutablePath
    $label = ('pid={0} ppid={1} name={2} cmd={3}' -f $p.ProcessId, $p.ParentProcessId, $p.Name, $cmd)
    if ($p.Name -eq 'rundll32.exe' -and ($cmd -match $watchdogStart -or $cmd -match $dllBuildStart)) { Add-Finding "WATCHDOG-OR-DLL-PROCESS $label" }
    if ($path -match '\\VaultConnectVPNClient\\VaultConnectSvc\.exe$') { Add-Finding "EXE-BUILD-PROCESS $label" }
}

# 2. Modules: every process the watchdog can park in (its host list) hosting the watchdog or a DLL build.
try {
    foreach ($hp in @(Get-Process -Name $hostProcesses -ErrorAction SilentlyContinue)) {
        try {
            foreach ($m in @($hp.Modules)) {
                $moduleFile = Get-Prop $m 'FileName'
                if ((Get-Prop $m 'ModuleName') -match $agentModule -or $moduleFile -match '\\wd\\wdcore-[0-9a-f]{8}\.dll$') {
                    Add-Finding ('AGENT-MODULE pid={0} name={1} module={2}' -f $hp.Id, $hp.ProcessName, $moduleFile)
                }
            }
        } catch { Add-CoverageError ("modules unreadable for pid {0}: {1}" -f $hp.Id, $_.Exception.Message) }
    }
} catch { Add-CoverageError ("host process list unavailable: {0}" -f $_.Exception.Message) }

# 3. Service and scheduled tasks; tasks named <install name>UpdateCore[M] or starting the watchdog or a build.
try {
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) {
        if ($s.Name -eq 'VaultConnectSvc' -or [string]$s.PathName -match '\\VaultConnectVPNClient\\') { Add-Finding ('SERVICE name={0} path={1}' -f $s.Name, $s.PathName) }
    }
} catch { Add-CoverageError ("service inventory unavailable: {0}" -f $_.Exception.Message) }
try {
    # An error can come after part of the list, so the rows that were read are still checked.
    $errs = @()
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue -ErrorVariable errs)
    foreach ($e in $errs) { Add-CoverageError ("scheduled tasks unavailable: {0}" -f $e.Exception.Message) }
    foreach ($t in $tasks) {
        try {
            # Exec actions carry Execute and Arguments; COM handler actions carry ClassId and Data instead.
            $actions = (@($t.Actions) | ForEach-Object {
                if ((Get-Prop $_ 'Execute') -ne '') { '{0} {1}' -f (Get-Prop $_ 'Execute'), (Get-Prop $_ 'Arguments') }
                else { 'com={0} {1}' -f (Get-Prop $_ 'ClassId'), (Get-Prop $_ 'Data') }
            }) -join ' | '
            if ($t.TaskName -match $taskNames -or $actions -match $watchdogStart -or $actions -match $dllBuildStart -or $actions -match $installDirs) {
                Add-Finding ('TASK name={0}{1} action={2}' -f $t.TaskPath, $t.TaskName, $actions)
            } elseif ($t.TaskName -match '^[A-Za-z0-9]+UpdateCoreM?$') {
                Add-Review ('TASK-NAME-PATTERN name={0}{1} action={2}; builds name their tasks <install name>UpdateCore and UpdateCoreM' -f $t.TaskPath, $t.TaskName, $actions)
            }
        } catch { Add-CoverageError ("scheduled task unreadable {0}{1}: {2}" -f $t.TaskPath, $t.TaskName, $_.Exception.Message) }
    }
} catch { Add-CoverageError ("scheduled tasks unavailable: {0}" -f $_.Exception.Message) }

# 4. Registry: Run and Environment values, and the EXE build's uninstall entry.
function Read-Key([string]$Key) {
    try { return Get-Item -LiteralPath $Key }
    catch [System.Management.Automation.ItemNotFoundException] { return $null }
    catch { Add-CoverageError ("registry key unreadable {0}: {1}" -f $Key, $_.Exception.Message); return $null }
}
foreach ($key in $RunKeys) {
    $k = Read-Key $key
    if ($null -eq $k) { continue }
    foreach ($n in @($k.GetValueNames())) {
        $v = [string]$k.GetValue($n)
        if ($runNames -contains $n -or $v -match $watchdogStart -or $v -match $dllBuildStart) { Add-Finding ('RUN-VALUE key={0} name={1} data={2}' -f $key, $n, $v) }
        elseif ($v -match $anyStart) { Add-Review ('RUN-VALUE-START key={0} name={1} data={2}; rundll32 starting a DLL export named Start' -f $key, $n, $v) }
    }
}
# Environment values are matched by content as well as name: builds store their rundll32 ...,Start command there
# under a generated name, and ordinary environment variables never hold one.
foreach ($key in $EnvironmentKeys) {
    $k = Read-Key $key
    if ($null -eq $k) { continue }
    foreach ($n in @($k.GetValueNames())) {
        $v = [string]$k.GetValue($n)
        if ($runNames -contains $n -or $v -match $anyStart) { Add-Finding ('ENVIRONMENT-VALUE key={0} name={1} data={2}' -f $key, $n, $v) }
    }
}
if ($null -ne (Read-Key $UninstallKey)) { Add-Finding "UNINSTALL-ENTRY key=$UninstallKey" }

# 5. Files: watchdog, persistence-plan and credential files in each profile's install folders, and the dropped builds.
# Each AppData\Local is listed one level deep (folder names only) so builds under another generated install name are
# still checked; no folder below an install folder is listed and no other file is read or hashed.
$uuidKey = '(?m)^\s*PrivateKey\s*=\s*[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\s*$'
$profileDirs = @()
foreach ($root in $UserProfileRoots) {
    if (-not (Test-PathSafe $root)) { continue }
    $errs = @()
    $profiles = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable errs)
    foreach ($e in $errs) { Add-CoverageError ("profile list failed under {0}: {1}" -f $root, $e.Exception.Message) }
    # Default User and All Users are links to other folders.
    $profileDirs += @($profiles | Where-Object { -not (Test-ReparsePoint $_) } | ForEach-Object { $_.FullName })
}
if (-not $PSBoundParameters.ContainsKey('UserProfileRoots')) {
    # Profiles outside C:\Users: systemprofile, LocalService and NetworkService, and any relocated profile.
    try {
        foreach ($k in @(Get-ChildItem -LiteralPath 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')) {
            $path = [string]$k.GetValue('ProfileImagePath')
            if ($path) { $profileDirs += [Environment]::ExpandEnvironmentVariables($path) }
        }
    } catch { Add-CoverageError ("profile list unavailable: {0}" -f $_.Exception.Message) }
}
$seenProfiles = @{}
foreach ($profDir in $profileDirs) {
    if ($seenProfiles.ContainsKey($profDir.ToLowerInvariant())) { continue }
    $seenProfiles[$profDir.ToLowerInvariant()] = $true
    $local = Join-Path $profDir 'AppData\Local'
    if (-not (Test-PathSafe $local)) { continue }
    try { $children = @([System.IO.Directory]::GetDirectories($local)) }
    catch { Add-CoverageError ("profile folder unreadable {0}: {1}" -f $local, $_.Exception.Message); continue }
    foreach ($child in $children) {
        try {
            # Junctions such as Application Data, History and Temporary Internet Files are not followed.
            if ([System.IO.File]::GetAttributes($child) -band [System.IO.FileAttributes]::ReparsePoint) { continue }
            Test-InstallFolder $child $uuidKey
        } catch { Add-CoverageError ("folder unreadable {0}: {1}" -f $child, $_.Exception.Message) }
    }
}
foreach ($name in @('wdcore.dll', 'Svc.exe')) {
    $p = Join-Path $ProgramDataRoot $name
    if (Test-PathSafe $p 'Leaf') { Report-File 'PROGRAMDATA-DROP' ([System.IO.FileInfo]$p) }
}
foreach ($name in $installNames) {
    $installDir = Join-Path $ProgramFilesRoot $name
    if (-not (Test-PathSafe $installDir)) { continue }
    $errs = @()
    $files = @(Get-ChildItem -LiteralPath $installDir -File -Force -ErrorAction SilentlyContinue -ErrorVariable errs)
    foreach ($e in $errs) { Add-CoverageError ("scan failed under {0}: {1}" -f $installDir, $e.Exception.Message) }
    foreach ($f in $files) { Report-File 'BUILD-INSTALL' $f }
}

# 6. Network: C2 names in the DNS cache, connections to the C2 address, and public Base RPC lookups.
if (-not $SkipNetwork) {
    try {
        $errs = @()
        $names = @(Get-DnsClientCache -ErrorAction SilentlyContinue -ErrorVariable errs)
        foreach ($e in $errs) { Add-CoverageError ("DNS cache unavailable: {0}" -f $e.Exception.Message) }
        foreach ($d in $names) {
            $entry = [string]$d.Entry
            if ($entry -match $c2Names) { Add-Finding ('DNS-CACHE entry={0} data={1}' -f $entry, $d.Data) }
            elseif ($entry -match '^base-rpc\.publicnode\.com\.?$') { Add-Review ('BASE-RPC-LOOKUP entry={0}; check which process made it' -f $entry) }
        }
    } catch { Add-CoverageError ("DNS cache unavailable: {0}" -f $_.Exception.Message) }
    try {
        $errs = @()
        $connections = @(Get-NetTCPConnection -ErrorAction SilentlyContinue -ErrorVariable errs)
        foreach ($e in $errs) { Add-CoverageError ("TCP connections unavailable: {0}" -f $e.Exception.Message) }
        foreach ($c in $connections) {
            if ([string]$c.RemoteAddress -eq '192.162.199.220') { Add-Finding ('C2-CONNECTION remote={0}:{1} pid={2}' -f $c.RemoteAddress, $c.RemotePort, $c.OwningProcess) }
        }
    } catch { Add-CoverageError ("TCP connections unavailable: {0}" -f $_.Exception.Message) }
}

Write-Output ('INFO end={0:yyyy-MM-ddTHH:mm:ssZ} elapsed={1:N1}s' -f [DateTime]::UtcNow, $script:Clock.Elapsed.TotalSeconds)
if ($script:Found -gt 0) { exit 1 }
if ($script:Incomplete -gt 0) { exit 2 }
exit 0
