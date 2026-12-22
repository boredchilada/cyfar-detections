# CYFAR HUNTING TDGate Windows and IIS host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md
# Read-only triage for the TDGate Windows agent, its PowerShell and certutil loaders, the PHP edition in web roots,
# and the files, autostarts and connections seen in the December NemesIIS overlap.
# Exit codes: 0 clean, 1 findings, 2 incomplete with no finding.
# Run it from an elevated Windows PowerShell 5.1 or PowerShell 7 session. Without elevation some locations cannot
# be read: the run reports them as COVERAGE ERROR lines and ends with exit 2 unless it also made a finding.
[CmdletBinding()]
param(
    [string[]]$UserProfileRoots = @((Join-Path $env:SystemDrive 'Users')),
    [string]$WindowsTemp = (Join-Path $env:SystemRoot 'Temp'),
    [string]$ProgramDataRoot = $env:ProgramData,
    [string[]]$WebRoots = @(),
    [string[]]$RunKeys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    ),
    [int]$WebDays = 30,
    [switch]$SkipNetwork,
    [switch]$ScanEventLogs,
    [int]$MaxEvents = 5000
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Found = 0
$script:Incomplete = 0
function Add-Finding([string]$Message) { $script:Found++; Write-Output $Message }
function Add-Review([string]$Message) { Write-Output $Message }
function Add-CoverageError([string]$Message) { $script:Incomplete++; [Console]::Error.WriteLine("COVERAGE ERROR: $Message") }

$tempPathPattern = '\\AppData\\Local\\Temp\\|\\Windows\\Temp\\'
$agentFlagPattern = '(^|[\s"''])--(bypass|nosb)(\s|$|["''])'
$autostartPattern = '\\Temp\\(svchost|tdx)\.exe|--(bypass|nosb)(\s|$|["''])|nm-helper\.exe|\\wmca-[0-9a-f]{8}\\|\\tdx\.exe'
$iocAddresses = @('130.94.37.220', '149.104.111.71', '206.187.222.163', '38.76.169.180')
$iocDomainPattern = '(^|\.)(876553\.xyz|123872\.xyz|888317\.xyz|cloudfare\.agency)\.?$|^pub-(9f713b44098e49fc88246a955a24dd58|9156483da38d45109355f96a7ae12cc1)\.r2\.dev\.?$|^td-pool-01\.f1push-eino\.workers\.dev\.?$|^gcc-delivering-yet-silver\.trycloudflare\.com\.?$'
$logPattern = '(?s)r2\.cloudflarestorage\.com|\.r2\.dev|''-f\[char\]47|DownloadFile.*tdx\.exe|tdx\.exe.*DownloadFile|certutil.*-urlcache.*(svchost\.exe|tdx\.exe|\.aspx)|certutil.*-decode.*\.aspx|svchost\.exe.*--bypass|149\.104\.111\.71|130\.94\.37\.220|123872\.xyz|888317\.xyz|cloudfare\.agency'

# Test-Path can fail on a folder it may not read and end the run. This reports the folder and goes on.
function Test-Folder([string]$Path) {
    try {
        # .NET would look for a relative path in the folder where PowerShell started, not in the current one.
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        return [bool]([System.IO.File]::GetAttributes($full) -band [System.IO.FileAttributes]::Directory)
    } catch {
        $e = $_.Exception
        while ($null -ne $e.InnerException) { $e = $e.InnerException }
        if ($e -isnot [System.IO.FileNotFoundException] -and $e -isnot [System.IO.DirectoryNotFoundException] -and $e -isnot [System.Management.Automation.DriveNotFoundException]) { Add-CoverageError ("folder unreadable {0}: {1}" -f $Path, $e.Message) }
        return $false
    }
}
# Search a folder tree to a fixed depth. Read errors become coverage errors; matches are still returned.
function Find-Files([string]$Root, [scriptblock]$Predicate, [int]$Depth) {
    if (-not (Test-Folder $Root)) { return }
    $errs = @()
    $items = @(Get-ChildItem -LiteralPath $Root -Recurse -Depth $Depth -Force -File -ErrorAction SilentlyContinue -ErrorVariable errs)
    foreach ($e in $errs) { Add-CoverageError ("scan failed under {0}: {1}" -f $Root, $e.Exception.Message) }
    foreach ($item in $items) { if (& $Predicate $item) { $item } }
}

function Describe-File($File) {
    return ('path={0} size={1} modified={2:yyyy-MM-ddTHH:mm:ssZ}' -f $File.FullName, $File.Length, $File.LastWriteTimeUtc)
}

# 1. Running processes: agent names in temporary paths, --bypass and --nosb arguments, svchost.exe outside System32,
#    the XMRig helper, and command interpreters started by the IIS worker process.
try {
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
} catch {
    Add-CoverageError ("process inventory unavailable: {0}" -f $_.Exception.Message)
    $procs = @()
}
$byId = @{}
foreach ($p in $procs) { $byId[[int]$p.ProcessId] = $p }
foreach ($p in $procs) {
    $name = [string]$p.Name
    $path = [string]$p.ExecutablePath
    $cmd = [string]$p.CommandLine
    $label = ('pid={0} ppid={1} name={2} path={3} cmd={4}' -f $p.ProcessId, $p.ParentProcessId, $name, $path, $cmd)
    $inTemp = $path -match $tempPathPattern
    if (($name -eq 'svchost.exe' -or $name -eq 'tdx.exe') -and $inTemp) {
        Add-Finding "TEMP-AGENT-PROCESS $label"
    } elseif ($name -eq 'svchost.exe' -and $path -ne '' -and $path -notmatch '^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\svchost\.exe$') {
        Add-Finding "SVCHOST-OFF-PATH $label"
    }
    if ($cmd -match $agentFlagPattern) { Add-Finding "BYPASS-ARG $label" }
    if ($name -eq 'nm-helper.exe' -or $path -match '\\wmca-[0-9a-f]{8}\\') { Add-Finding "WMCA-MINER-PROCESS $label" }
    if ($name -in @('powershell.exe', 'pwsh.exe', 'cmd.exe', 'certutil.exe')) {
        $parent = $byId[[int]$p.ParentProcessId]
        if ($null -ne $parent -and ([string]$parent.Name) -eq 'w3wp.exe') { Add-Finding "W3WP-CHILD $label" }
    }
}

# 2. Files: agent copies, chunked Base64 writes, NemesIIS output, miner folders.
$namedFiles = {
    param($f)
    $f.Name -eq 'svchost.exe' -or $f.Name -eq 'tdx.exe' -or $f.Name -like 'svchost.exe_*.b64' -or $f.Name -eq 'nm-helper.exe'
}
foreach ($root in $UserProfileRoots) {
    if (-not (Test-Folder $root)) { continue }
    $errs = @()
    $profiles = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable errs)
    foreach ($e in $errs) { Add-CoverageError ("profile list failed under {0}: {1}" -f $root, $e.Exception.Message) }
    foreach ($prof in $profiles) {
        $tmp = Join-Path $prof.FullName 'AppData\Local\Temp'
        foreach ($f in @(Find-Files $tmp $namedFiles 2)) { Add-Finding ("TEMP-AGENT-FILE {0}" -f (Describe-File $f)) }
    }
}
foreach ($f in @(Find-Files $WindowsTemp $namedFiles 2)) { Add-Finding ("TEMP-AGENT-FILE {0}" -f (Describe-File $f)) }
foreach ($f in @(Find-Files $WindowsTemp { param($x) $x.Name -match '^o_[A-Za-z0-9]{6}\.txt$' } 1)) { Add-Finding ("NEMESIIS-OUTPUT-FILE {0}" -f (Describe-File $f)) }
if (Test-Folder $ProgramDataRoot) {
    $errs = @()
    $wmca = @(Get-ChildItem -LiteralPath $ProgramDataRoot -Directory -Force -ErrorAction SilentlyContinue -ErrorVariable errs | Where-Object { $_.Name -match '^wmca-[0-9a-f]{8}$' })
    foreach ($e in $errs) { Add-CoverageError ("folder list failed under {0}: {1}" -f $ProgramDataRoot, $e.Exception.Message) }
    foreach ($d in $wmca) {
        Add-Finding ("WMCA-FOLDER path={0} modified={1:yyyy-MM-ddTHH:mm:ssZ}" -f $d.FullName, $d.LastWriteTimeUtc)
        foreach ($f in @(Find-Files $d.FullName { param($x) $x.Name -eq 'nm-helper.exe' -or $x.Name -eq 'nm.conf' -or $x.Name -eq 'nm-dog.bat' } 1)) {
            Add-Finding ("WMCA-MINER-FILE {0}" -f (Describe-File $f))
        }
    }
}

# 3. Web roots: the PHP edition and its look-alikes, the JPEG/PHP polyglot, chunked Base64 files, and new .aspx files to review.
if ($WebRoots.Count -eq 0) {
    $WebRoots = @()
    $appHost = Join-Path $env:SystemRoot 'System32\inetsrv\config\applicationHost.config'
    try {
        if (Test-Path -LiteralPath $appHost -ErrorAction Stop) {
            [xml]$cfg = Get-Content -LiteralPath $appHost -ErrorAction Stop
            foreach ($vd in $cfg.SelectNodes('//site/application/virtualDirectory')) {
                $physical = [Environment]::ExpandEnvironmentVariables([string]$vd.physicalPath)
                if ($physical -and ($WebRoots -notcontains $physical)) { $WebRoots += $physical }
            }
        }
    } catch {
        Add-CoverageError ("IIS site configuration unreadable: {0}" -f $_.Exception.Message)
    }
    $defaultRoot = Join-Path $env:SystemDrive 'inetpub\wwwroot'
    if ((Test-Folder $defaultRoot) -and ($WebRoots -notcontains $defaultRoot)) { $WebRoots += $defaultRoot }
}
$cutoff = (Get-Date).ToUniversalTime().AddDays(-$WebDays)
foreach ($root in $WebRoots) {
    foreach ($f in @(Find-Files $root { param($x) $x.Name -in @('x.php', 'agent.php', 'yoo.jpg') -or $x.Name -like 'svchost.exe_*.b64' } 4)) {
        $head = ''
        try {
            $stream = [System.IO.File]::OpenRead($f.FullName)
            try {
                $buffer = New-Object byte[] ([Math]::Min(4096, [int]$f.Length))
                [void]$stream.Read($buffer, 0, $buffer.Length)
                $head = [System.Text.Encoding]::GetEncoding(28591).GetString($buffer)
            } finally { $stream.Dispose() }
        } catch {
            Add-CoverageError ("web file unreadable {0}: {1}" -f $f.FullName, $_.Exception.Message)
        }
        if ($f.Name -like 'svchost.exe_*.b64') {
            Add-Finding ("CHUNKED-BASE64-FILE {0}" -f (Describe-File $f))
        } elseif ($head -match "define\('AG_SELF'" ) {
            Add-Finding ("PHP-EDITION-STUB {0}" -f (Describe-File $f))
        } elseif ($f.Name -eq 'yoo.jpg' -and $head -match '<\?php') {
            Add-Finding ("JPEG-PHP-POLYGLOT {0}" -f (Describe-File $f))
        } else {
            Add-Review ("REVIEW-WEB-FILE-NAME {0}" -f (Describe-File $f))
        }
    }
    foreach ($f in @(Find-Files $root { param($x) $x.Extension -eq '.aspx' -and $x.LastWriteTimeUtc -ge $cutoff } 4)) {
        Add-Review ("REVIEW-RECENT-ASPX {0}" -f (Describe-File $f))
    }
}

# 4. Autostarts: Run keys, scheduled tasks and services that reference the agent, the miner or --bypass.
foreach ($key in $RunKeys) {
    try {
        $item = Get-Item -LiteralPath $key -ErrorAction Stop
        foreach ($valueName in $item.GetValueNames()) {
            $value = [string]$item.GetValue($valueName)
            if ($value -match $autostartPattern) { Add-Finding ("RUN-KEY key={0} name={1} value={2}" -f $key, $valueName, $value) }
        }
    } catch [System.Management.Automation.ItemNotFoundException] {
        continue
    } catch {
        Add-CoverageError ("Run key unreadable {0}: {1}" -f $key, $_.Exception.Message)
    }
}
try {
    foreach ($task in @(Get-ScheduledTask -ErrorAction Stop)) {
        foreach ($action in @($task.Actions)) {
            $execute = if ($null -ne $action.PSObject.Properties['Execute']) { [string]$action.Execute } else { '' }
            $arguments = if ($null -ne $action.PSObject.Properties['Arguments']) { [string]$action.Arguments } else { '' }
            $text = ('{0} {1}' -f $execute, $arguments)
            if ($text -match $autostartPattern) { Add-Finding ("SCHEDULED-TASK name={0}{1} action={2}" -f $task.TaskPath, $task.TaskName, $text) }
        }
    }
} catch {
    Add-CoverageError ("scheduled task inventory unavailable: {0}" -f $_.Exception.Message)
}
try {
    foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
        if ([string]$svc.PathName -match $autostartPattern) { Add-Finding ("SERVICE name={0} path={1}" -f $svc.Name, $svc.PathName) }
    }
} catch {
    Add-CoverageError ("service inventory unavailable: {0}" -f $_.Exception.Message)
}

# 5. Connections and DNS cache entries for the published indicators.
if (-not $SkipNetwork) {
    try {
        foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop)) {
            if ($iocAddresses -contains [string]$c.RemoteAddress) {
                $owner = $byId[[int]$c.OwningProcess]
                $ownerName = if ($null -ne $owner) { [string]$owner.Name } else { '' }
                Add-Finding ("IOC-CONNECTION remote={0}:{1} state={2} pid={3} name={4}" -f $c.RemoteAddress, $c.RemotePort, $c.State, $c.OwningProcess, $ownerName)
            }
        }
    } catch {
        Add-CoverageError ("TCP connection inventory unavailable: {0}" -f $_.Exception.Message)
    }
    try {
        foreach ($entry in @(Get-DnsClientCache -ErrorAction Stop)) {
            if ([string]$entry.Entry -match $iocDomainPattern) { Add-Finding ("IOC-DNS-CACHE name={0} type={1} data={2}" -f $entry.Entry, $entry.Type, $entry.Data) }
        }
    } catch {
        Add-CoverageError ("DNS client cache unavailable: {0}" -f $_.Exception.Message)
    }
}

# 6. Optional: recent PowerShell script blocks (4104) and process creation events (4688) with TDGate loader text.
if ($ScanEventLogs) {
    foreach ($spec in @(@{ Log = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 }, @{ Log = 'Security'; Id = 4688 })) {
        try {
            $events = @(Get-WinEvent -FilterHashtable @{ LogName = $spec.Log; Id = $spec.Id } -MaxEvents $MaxEvents -ErrorAction Stop)
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { continue }
            Add-CoverageError ("event log {0} id {1} unavailable: {2}" -f $spec.Log, $spec.Id, $_.Exception.Message)
            continue
        }
        foreach ($ev in $events) {
            if ($ev.Message -match $logPattern) {
                $snippet = ($ev.Message -replace '\s+', ' ')
                if ($snippet.Length -gt 300) { $snippet = $snippet.Substring(0, 300) }
                Add-Finding ("EVENT-LOG log={0} id={1} time={2:yyyy-MM-ddTHH:mm:ssZ} text={3}" -f $spec.Log, $spec.Id, $ev.TimeCreated.ToUniversalTime(), $snippet)
            }
        }
    }
}

if ($script:Found -gt 0) { exit 1 }
if ($script:Incomplete -gt 0) { exit 2 }
exit 0
