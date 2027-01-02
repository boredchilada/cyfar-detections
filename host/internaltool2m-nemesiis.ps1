# CYFAR HUNTING InternalTool2M NemesIIS host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/hacked-iis-servers-send-internaltool2m-ransomware-through-nemesiis.md
# Read-only. Looks for what the toolkit that carries the InternalTool2M ransomware leaves on an IIS server: the ransom
# note, its progress logs, dropped programs, test files, web shells, the saved key file, and its network connections.
# FOUND = a sign of this toolkit (exit 1). COVERAGE ERROR = could not be checked (exit 2 when nothing was found).
# REVIEW = look at it yourself (exit 3 when there is nothing else). RESULT no sign found = exit 0. It does not clear the
# server: one delivery runs only in memory, and the IIS and HTTPERR logs are not read here.
# Web folders come from the IIS configuration. Add more with -WebRoots D:\site1,D:\site2. Network shares are not searched.
# Run it from an elevated 64-bit Windows PowerShell 5.1 session, before you restart the server.
param([string]$Root = "$env:SystemDrive\", [string[]]$WebRoots = @())

$ErrorActionPreference = 'Stop'
$Root = $Root.TrimEnd('\') + '\'
$script:Found = 0
$script:Reviews = 0
$script:Errors = 0
$script:FolderErrors = @()
function Found([string]$What) { $script:Found++; Write-Output "FOUND $What" }
function Review([string]$What) { $script:Reviews++; Write-Output "REVIEW $What" }
function Uncovered([string]$What) { $script:Errors++; Write-Output "COVERAGE ERROR $What" }
function Coverage([string]$What, $Err) { Uncovered "$What : $($Err.Exception.Message)" }

# Lists files by name in a folder, and in its subfolders with -Recurse. Links to other folders are not followed.
# A folder that does not exist is an empty list; one that cannot be read is an error.
function Get-Files([string]$Folder, [string]$Name = '*', [switch]$Recurse) {
    $queue = New-Object 'Collections.Generic.Queue[string]'
    if (Test-Path -LiteralPath $Folder) { $queue.Enqueue($Folder) }
    while ($queue.Count) {
        $dir = New-Object IO.DirectoryInfo $queue.Dequeue()
        try {
            foreach ($f in $dir.GetFiles($Name)) { $f }
            if ($Recurse) {
                foreach ($d in $dir.GetDirectories()) { if (-not ($d.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $queue.Enqueue($d.FullName) } }
            }
        } catch { $script:Errors++; $script:FolderErrors += "COVERAGE ERROR folder $($dir.FullName) : $($_.Exception.Message)" }
    }
}
# Reads at most the first 10 MB of a file that another program may hold open. The loaders and potatoes are under 1 MB.
# Returns the bytes as text: UTF-8, and UTF-16 from byte 0 and from byte 1.
function Read-Text([string]$Path) {
    $in = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $b = New-Object byte[] ([int][Math]::Min($in.Length, 10MB)); $n = 0
        while ($n -lt $b.Length) { $r = $in.Read($b, $n, $b.Length - $n); if ($r -eq 0) { break }; $n += $r }
    } finally { $in.Dispose() }
    $odd = [Math]::Min(1, $n)
    [Text.Encoding]::UTF8.GetString($b, 0, $n) + "`n" + [Text.Encoding]::Unicode.GetString($b, 0, $n) + "`n" + [Text.Encoding]::Unicode.GetString($b, $odd, $n - $odd)
}

if ($env:OS -eq 'Windows_NT') {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        Write-Output 'RESULT incomplete: this is 32-bit PowerShell. Start 64-bit PowerShell as administrator and run it again.'; exit 2
    }
    $me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Uncovered 'administrator rights : not elevated, so files can be missed' }
}
$public = Join-Path $Root 'Users\Public'
$temp = Join-Path $Root 'Windows\Temp'
$inetpub = Join-Path $Root 'inetpub'
$program = '(m[0-9a-f]{7,8}|s[0-9a-f]{6}(_[a-z])?|(efs|pn)_u_[0-9a-f]{6}|pn_x|ef_x|p1m|p2m)\.exe$'

# 1. The ransom note, the ransomware's own progress log, and two places the scanners and the file server use.
foreach ($f in (Join-Path $Root 'LOCKBIT-README.md'), (Join-Path $inetpub 'it_dbg.txt'), (Join-Path $temp 'v2_ib_cur.txt'), (Join-Path $temp 'llsrv')) {
    try { if (Test-Path -LiteralPath $f) { Found "path $f" } } catch { Coverage $f $_ }
}

# 2. Logs of the loaders and potato tools. Inside IIS the log is sys.txt under Temporary ASP.NET Files.
$logs = @((Join-Path $public 'system.txt'), (Join-Path $temp 'system.txt'), (Join-Path $temp 'sys.txt'))
$programs = @()
foreach ($fw in 'Framework', 'Framework64') {
    foreach ($v in 'v2.0.50727', 'v4.0.30319') {
        $asp = Join-Path $Root "Windows\Microsoft.NET\$fw\$v\Temporary ASP.NET Files"
        $logs += @(Get-Files $asp 'sys.txt' -Recurse | ForEach-Object { $_.FullName })
        $programs += @(Get-Files $asp '*.exe' -Recurse | Where-Object { $_.Name -match $program })
    }
}
foreach ($f in $logs) {
    try {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
        $text = Read-Text $f
        if ($text -match '\[INJECT\]\[OK\]') { Found "log $f says that the injection worked" }
        elseif ($text -match '\[(INJECT|PRIVESC)\]\[|\[STUB_START\]') { Found "log $f of the toolkit, without a completed injection" }
        else { Review "file $f has a name the toolkit uses, without its messages" }
    } catch { Coverage $f $_ }
}

# 3. Dropped programs, scanner test files and the saved key file.
foreach ($folder in $public, $temp) {
    $programs += @(Get-Files $folder '*.exe' | Where-Object { $_.Name -match "^$program" })
    foreach ($f in @(Get-Files $folder '*.txt')) {
        try {
            if ($f.Name -match '^m8[0-9a-f]{6}\.txt$') { Found "scanner test file $($f.FullName)" }
            elseif ($folder -eq $public -and $f.Name -match '^[A-Za-z0-9]{6}\.txt$' -and $f.Length -ge 512 -and $f.Length -le 520 -and
                [IO.File]::ReadAllText($f.FullName) -match '^\s*[0-9A-Fa-f]{512}\s*$') {
                Found "encrypted ransomware key $($f.FullName): keep a copy, recovery needs it"
            }
        } catch { Coverage $f.FullName $_ }
    }
}
foreach ($f in $programs) {
    try {
        if ((Read-Text $f.FullName) -match 'encdat|\[INJECT\]\[OK\]') { Found "program $($f.FullName)" }
        else { Review "program $($f.FullName) has a name the toolkit uses" }
    } catch { Coverage $f.FullName $_ }
}

# 4. Web shells that the toolkit uploads to neighbouring servers.
# The site folders come from applicationHost.config, and from the shared configuration when IIS uses one.
function Read-Xml([string]$Path) { $x = New-Object Xml.XmlDocument; $x.XmlResolver = $null; $x.Load($Path); $x }
function Resolve-Folder([string]$Path) { [Environment]::ExpandEnvironmentVariables(($Path -replace '^%SystemDrive%\\', $Root.Replace('$', '$$') -replace '^%(SystemRoot|windir)%\\', ($Root + 'Windows\').Replace('$', '$$'))).TrimEnd('\') + '\' }
$roots = @((Join-Path $inetpub 'wwwroot\'))
$named = @($WebRoots)
$inetsrv = Join-Path $Root 'Windows\System32\inetsrv'
if (Test-Path -LiteralPath (Join-Path $inetsrv 'w3wp.exe')) {
    $config = Join-Path $inetsrv 'config\applicationHost.config'
    try {
        $redirect = Join-Path $inetsrv 'config\redirection.config'
        if (Test-Path -LiteralPath $redirect) {
            $r = (Read-Xml $redirect).SelectSingleNode("//*[local-name()='configurationRedirection'][@enabled='true']")
            if ($r) { $config = (Resolve-Folder $r.GetAttribute('path')) + 'applicationHost.config' }
        }
        foreach ($v in (Read-Xml $config).SelectNodes("//*[local-name()='virtualDirectory']/@physicalPath")) { if ($v.Value) { $named += $v.Value } }
    } catch { Coverage "IIS configuration $config" $_ }
}
foreach ($p in @($named | Sort-Object -Unique)) {
    try {
        $folder = Resolve-Folder $p
        if ($folder.StartsWith('\\')) { Uncovered "web folder $folder : on a network share, check it on the file server" }
        elseif (Test-Path -LiteralPath $folder) { $roots += $folder } else { Uncovered "web folder $folder : not found or not readable" }
    } catch { Coverage "web folder $p" $_ }
}
$done = @()
foreach ($w in @($roots | Sort-Object -Unique)) {
    if (@($done | Where-Object { $w.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }  # inside a folder already searched
    $done += $w
    foreach ($f in @(Get-Files $w 'lnt*.aspx' -Recurse | Where-Object { $_.Name -match '^lnt[0-9a-f]{6}\.aspx$' })) { Found "web shell $($f.FullName)" }
}

# 5. Connections to the three attacker servers, and the ports of the toolkit's file server. Only for the running system.
if ($Root -ne "$env:SystemDrive\") { Write-Output "INFO network connections not checked: $Root is not the running system" }
elseif (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
    try {
        $servers = '95.214.181.8', '167.148.88.195', '179.43.131.108'
        $all = @(Get-NetTCPConnection)
        $listening = @($all | Where-Object { $_.State -eq 'Listen' })
        foreach ($c in @($all | Where-Object { $servers -contains $_.RemoteAddress })) {
            # Requests from these servers reach every public web server, so an incoming one is no sign by itself.
            if (@($listening | ForEach-Object { $_.LocalPort }) -contains $c.LocalPort) { Review "incoming connection from $($c.RemoteAddress) to port $($c.LocalPort)" }
            else { Found "outgoing connection to $($c.RemoteAddress):$($c.RemotePort), process $($c.OwningProcess)" }
        }
        foreach ($c in @($listening | Where-Object { 18991, 18992, 18993, 19091 -contains $_.LocalPort })) { Review "process $($c.OwningProcess) listens on port $($c.LocalPort), which the toolkit's file server uses" }
    } catch { Coverage 'TCP connections' $_ }
} else { Uncovered 'TCP connections : Get-NetTCPConnection is not available' }

foreach ($e in $script:FolderErrors) { Write-Output $e }
$counts = "findings=$($script:Found) reviews=$($script:Reviews) coverage_errors=$($script:Errors)"
if ($script:Found) { Write-Output "RESULT $counts"; exit 1 }
if ($script:Errors) { Write-Output "RESULT incomplete $counts"; exit 2 }
if ($script:Reviews) { Write-Output "RESULT review $counts"; exit 3 }
Write-Output 'RESULT no sign found'
exit 0
