# CYFAR HUNTING StageRunner and PersistMod Windows host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-4-of-4-stagerunner-a-loader-for-an-iis-backdoor.md
# Read-only triage for the PersistMod IIS module, the StageRunner loader that fetches it and the PSf.exe installer.
# Prints FOUND lines for this toolkit and REVIEW lines for things to check by hand.
# Follows IIS shared configuration (redirection.config) and module lists kept in a separate file (configSource).
# Exit codes: 0 no finding, 1 findings, 2 incomplete with no finding. REVIEW lines do not change the exit code.
# Run it from an elevated 64-bit Windows PowerShell 5.1 or PowerShell 7 session on the IIS server. Locations it cannot
# read are reported as COVERAGE ERROR lines on stderr and end the run with exit 2 unless it also made a finding.
# That includes a path given as a parameter that does not exist, and a running process whose path cannot be read.
# StageRunner itself runs from memory: scan a dump of w3wp.exe with the YARA rule to look for it.
# Listing the DLLs of w3wp.exe does not show PersistMod: .NET 4 loads it without the Windows loader. The script looks for
# the copy ASP.NET makes when a site loads the module. That copy can stay after the module was removed.
[CmdletBinding()]
param(
    [string]$IisConfig = (Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'),
    [string[]]$WebRoots = @((Join-Path $env:SystemDrive 'inetpub\wwwroot')),
    [string]$FrameworkRoot = (Join-Path $env:windir 'Microsoft.NET'),
    [switch]$SkipLive
)

# A restricted language mode blocks the .NET calls below, and the run would end with exit 1, which means findings.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Output 'COVERAGE ERROR: PowerShell runs in a restricted language mode, nothing was checked'
    Write-Output 'RESULT findings=0 coverage_errors=1'
    exit 2
}
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$script:Found = 0
$script:Incomplete = 0
function Add-Finding([string]$Message) { $script:Found++; Write-Output "FOUND $Message" }
function Add-Review([string]$Message) { Write-Output "REVIEW $Message" }
function Add-CoverageError([string]$Message) { $script:Incomplete++; [Console]::Error.WriteLine("COVERAGE ERROR: $Message") }

$knownHashes = @{
    '993703dff874d689a2adfaa294c4ab7e210a5c7a7675004a1872e7f920c4da77' = 'StageRunner loader (s.exe)'
    'b12d5a1e29f21bbbf24b00b23e1e6877b23b0d4cf067ff05aaf7409a6d69d3d5' = 'modified PrintSpoofer (PSf.exe)'
    'a67d3ef1d1ffa4a0d1fc0973611299190acfbbaeac496d4b32accec24847dc1f' = 'PersistMod IIS module'
}
$maxDllBytes = 1MB
$maxXmlBytes = 32MB
# The module name as a whole word, so names such as SessionPersistModule do not match.
$moduleName = '(?<![A-Za-z])PersistMod(?![A-Za-z])'
# ASP.NET's compile folder in a program path, also in its short form (TEMPOR~1.NET).
$compileFolder = '\\(Temporary ASP\.NET Files|TE[^\\~]*~\d+\.NET)\\'

# True when an error means the file or folder does not exist. One general catch with this check is used instead of
# typed catch blocks: in Windows PowerShell 5.1 those can pick the wrong block once a function has run many times.
function Test-Missing($Exception) {
    $e = $Exception
    while ($null -ne $e.InnerException) { $e = $e.InnerException }
    return ($e -is [System.IO.FileNotFoundException] -or $e -is [System.IO.DirectoryNotFoundException])
}
# The call .NET itself uses to list processes. It also returns the program path of a protected process, which WMI hides,
# and needs no compiled helper. The name is internal to .NET: when it is missing, hidden paths stay a coverage error.
$script:KernelCall = $null
try {
    foreach ($typeName in 'Microsoft.Win32.NativeMethods', 'Interop+NtDll') {
        $type = [System.Diagnostics.Process].Assembly.GetType($typeName)
        if ($null -eq $type -or $null -ne $script:KernelCall) { continue }
        $script:KernelCall = $type.GetMethods([System.Reflection.BindingFlags]'Static, Public, NonPublic') |
            Where-Object { $_.Name -eq 'NtQuerySystemInformation' -and $_.GetParameters().Count -eq 4 } | Select-Object -First 1
    }
} catch { $script:KernelCall = $null }
# Asks Windows for the program path of a process. Returns State: 'read', 'ended' or 'failed', and Path, for example
# \Device\HarddiskVolume3\Windows\System32\csrss.exe. A process without a program file has a name or nothing as Path.
function Get-KernelPath([int]$Id) {
    $answer = @{ State = 'failed'; Path = '' }
    if ($null -eq $script:KernelCall) { return $answer }
    $m = [System.Runtime.InteropServices.Marshal]; $word = [IntPtr]::Size; $size = 32766
    $request = [IntPtr]::Zero; $text = [IntPtr]::Zero; $used = [IntPtr]::Zero
    try {
        # SYSTEM_PROCESS_ID_INFORMATION: the process ID, then a UNICODE_STRING (length, maximum length, buffer).
        $request = $m::AllocHGlobal(3 * $word); $text = $m::AllocHGlobal($size); $used = $m::AllocHGlobal(8)
        $m::WriteIntPtr($request, 0, [IntPtr]$Id); $m::WriteIntPtr($request, $word, [IntPtr]::Zero)
        $m::WriteInt16($request, $word + 2, [int16]$size); $m::WriteIntPtr($request, 2 * $word, $text)
        $types = @($script:KernelCall.GetParameters() | ForEach-Object { $_.ParameterType })
        $last = if ($types[3].IsByRef) { $null } else { $used }
        $status = '{0:x8}' -f $script:KernelCall.Invoke($null, [object[]]@(88, $request, [Convert]::ChangeType(3 * $word, $types[2]), $last))
        if ($status -eq 'c000000b') { $answer.State = 'ended' }   # no process has this ID any more
        elseif ($status -eq '00000000') {
            $answer.State = 'read'; $length = $m::ReadInt16($request, $word)
            if ($length -gt 0) { $answer.Path = $m::PtrToStringUni($text, $length / 2) }
        }
    } catch { $answer.State = 'failed' }
    finally { foreach ($p in $request, $text, $used) { if ($p -ne [IntPtr]::Zero) { $m::FreeHGlobal($p) } } }
    return $answer
}
# Reads a file into memory. A missing file returns $null; a file that cannot be read is a coverage error.
function Read-Bytes([string]$Path) {
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
        try {
            $buffer = New-Object System.IO.MemoryStream
            $stream.CopyTo($buffer)
            return ,$buffer.ToArray()
        } finally { $stream.Dispose() }
    }
    catch {
        if (-not (Test-Missing $_.Exception)) { Add-CoverageError ("read failed {0}: {1}" -f $Path, $_.Exception.Message) }
        return $null
    }
}
function Get-Sha256([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
# Lists a folder. A missing folder is an empty list; a folder that cannot be listed is a coverage error.
function Get-Entries([string]$Path, [string]$Filter) {
    try { return @([System.IO.Directory]::GetFileSystemEntries($Path, $Filter)) }
    catch {
        if (-not (Test-Missing $_.Exception)) { Add-CoverageError ("folder unreadable {0}: {1}" -f $Path, $_.Exception.Message) }
        return @()
    }
}
$script:BadXmlHit = $false
function Read-Xml([string]$Path) {
    $script:BadXmlHit = $false
    $info = [System.IO.FileInfo]$Path
    if ($info.Exists -and $info.Length -gt $maxXmlBytes) { Add-CoverageError "configuration file over 32 MB, not checked: $Path"; return $null }
    $bytes = Read-Bytes $Path
    if ($null -eq $bytes) { return $null }
    $doc = New-Object System.Xml.XmlDocument
    $doc.XmlResolver = $null
    try { $doc.Load((New-Object System.IO.MemoryStream(,$bytes))); return $doc }
    catch {
        # A config file that does not parse is still searched as text.
        $text = [System.Text.Encoding]::UTF8.GetString($bytes) + [System.Text.Encoding]::Unicode.GetString($bytes)
        $script:BadXmlHit = $text -match $moduleName
        # The parser message can quote the file, such as part of a password, so only the position is printed.
        $x = $_.Exception.GetBaseException(); $at = ''
        if ($x -is [System.Xml.XmlException]) { $at = " (line $($x.LineNumber), position $($x.LinePosition))" }
        Add-CoverageError "not valid XML ${Path}$at"
        return $null
    }
}
# Reports PersistMod entries in one configuration file, remembers a compile folder it sets (tempDirectory) and returns
# nothing. SectionOf names the file that points to this one.
$script:TempFolders = New-Object System.Collections.Generic.List[string]
function Test-ModuleConfig([string]$Path, [string]$SectionOf) {
    $doc = Read-Xml $Path
    if ($script:BadXmlHit) { Add-Finding "MODULE-TEXT path=$Path; the file does not parse as XML and names PersistMod" }
    if ($null -eq $doc) { return }
    $sections = @($doc.SelectNodes("//*[local-name()='modules' or local-name()='httpModules' or local-name()='compilation']"))
    $entries = @($doc.SelectNodes("//*[local-name()='modules' or local-name()='httpModules']/*[local-name()='add']"))
    foreach ($e in $entries) {
        $name = $e.GetAttribute('name'); $type = $e.GetAttribute('type')
        if ($name -match $moduleName -or $type -match $moduleName) { Add-Finding "MODULE-ENTRY path=$Path name=$name type=$type" }
    }
    # A section can sit in a separate file, named relative to the folder of this one.
    foreach ($section in $sections) {
        if ($section.GetAttribute('tempDirectory')) { $script:TempFolders.Add($section.GetAttribute('tempDirectory')) }
        if ($section.GetAttribute('configProtectionProvider')) { Add-CoverageError "encrypted $($section.LocalName) section not checked: $Path"; continue }
        $source = [Environment]::ExpandEnvironmentVariables($section.GetAttribute('configSource'))
        if (-not $source) { continue }
        if ($SectionOf) { Add-CoverageError "$($section.LocalName) section not checked, $Path points to another file: $source"; continue }
        if ($source -notmatch '^([A-Za-z]:|[\\/])') { $source = [System.IO.Path]::GetDirectoryName($Path) + '\' + $source }
        if (-not (Test-Drive $source)) { continue }
        if ([System.IO.File]::Exists($source)) { Test-ModuleConfig $source $Path }
        else { Add-CoverageError "$($section.LocalName) section not found or not readable, not checked: $source (named in $Path)" }
    }
    # The installer replaces web.config with a file that holds nothing except one module entry.
    $root = $doc.DocumentElement
    if ($root.LocalName -ne 'configuration' -or $entries.Count -eq 0) { return }
    $children = @($root.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
    if ($children.Count -eq 1 -and $children[0].LocalName -eq 'system.webServer') {
        $inner = @($children[0].ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
        if ($inner.Count -eq 1 -and $inner[0].LocalName -eq 'modules') { Add-Review "MODULE-ONLY-CONFIG path=$Path; holds only a modules section, compare it with the deployed copy" }
    }
}
$script:LargeDlls = 0
function Test-Dll([string]$Path, [string]$Label = 'MODULE-DLL') {
    # The name alone is a finding, so a PersistMod.dll that is locked, unreadable or very large is still reported.
    $byName = [System.IO.Path]::GetFileName($Path) -match '^PersistMod\.dll$'
    $size = 'unknown'; $bytes = $null
    try {
        $size = (New-Object System.IO.FileInfo $Path).Length
        if ($size -le $maxDllBytes) { $bytes = Read-Bytes $Path }
    }
    catch { Add-CoverageError ("file unreadable {0}: {1}" -f $Path, $_.Exception.Message) }
    if ($null -eq $bytes) {
        if ($byName) { Add-Finding "$Label path=$Path size=$size; matched by name, content not read" }
        elseif ($size -is [long]) { if ($size -gt $maxDllBytes) { $script:LargeDlls++ } }
        return
    }
    $hash = Get-Sha256 $bytes
    # .NET stores string literals as UTF-16. They can start at an odd offset, so both alignments are read.
    $text = [System.Text.Encoding]::Unicode.GetString($bytes)
    if ($bytes.Length -gt 1) { $text += [System.Text.Encoding]::Unicode.GetString($bytes, 1, $bytes.Length - 1) }
    $byText = $text.Contains('X-Persist-Key') -or $text.Contains('X-Persist-Cmd')
    if ($knownHashes.ContainsKey($hash)) { Add-Finding ("$Label path=$Path size=$size sha256=$hash known=" + $knownHashes[$hash]) }
    elseif ($byName -or $byText) { Add-Finding "$Label path=$Path size=$size sha256=$hash" }
}
# Searches one ASP.NET compile folder for the copy of PersistMod.dll that ASP.NET makes when a site loads the module, and
# for PSf.exe. The caller reports files directly in $Except. A subfolder that cannot be listed is a coverage error and does
# not stop the search.
function Find-LoadedCopy([string]$Folder, [string]$Except) {
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Folder)
    while ($stack.Count -gt 0) {
        $current = $stack.Pop()
        if ($current -ne $Except) {
            foreach ($copy in @(Get-Entries $current 'PersistMod.dll')) { Test-Dll $copy 'MODULE-COPY' }
            foreach ($tool in @(Get-Entries $current 'PSf.exe')) { Add-Finding "TOOL-FILE path=$tool; matched by name" }
        }
        try {
            foreach ($sub in [System.IO.Directory]::GetDirectories($current)) {
                if ([System.IO.File]::GetAttributes($sub) -band [System.IO.FileAttributes]::ReparsePoint) { Add-CoverageError "linked folder not searched: $sub" }
                else { $stack.Push($sub) }
            }
        }
        catch { if (-not (Test-Missing $_.Exception)) { Add-CoverageError ("compile folder not fully searched {0}: {1}" -f $current, $_.Exception.Message) } }
    }
}

$fullPath = '^([A-Za-z]:|[\\/]{2})'
# Paths are joined as text in this script: Join-Path stops with an error when the drive does not exist.
# A folder on a drive this session cannot see was not checked, so it is a coverage error.
function Test-Drive([string]$Path) {
    if ($Path -match '^([A-Za-z]:)' -and -not [System.IO.Directory]::Exists($Matches[1] + '\')) {
        Add-CoverageError "drive not available, folder not checked: $Path"
        return $false
    }
    return $true
}

# Last resort for an unexpected error. Without it PowerShell ends with exit 1, which means findings.
trap {
    Add-CoverageError ("script stopped early: {0}" -f $_.Exception.Message)
    Write-Output "RESULT findings=$($script:Found) coverage_errors=$($script:Incomplete)"
    if ($script:Found -gt 0) { exit 1 }
    exit 2
}

if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Add-CoverageError 'this is a 32-bit PowerShell; Windows hides the IIS configuration from it, use the 64-bit one'
}

# A path given by the user that does not exist was not checked.
if ($PSBoundParameters.ContainsKey('IisConfig') -and -not [System.IO.File]::Exists($IisConfig)) { Add-CoverageError "IisConfig not found or not readable: $IisConfig" }
if ($PSBoundParameters.ContainsKey('WebRoots')) {
    foreach ($root in $WebRoots) { if (-not [System.IO.Directory]::Exists($root)) { Add-CoverageError "WebRoots folder not found or not readable: $root" } }
}
if ($PSBoundParameters.ContainsKey('FrameworkRoot') -and -not [System.IO.Directory]::Exists($FrameworkRoot)) { Add-CoverageError "FrameworkRoot not found or not readable: $FrameworkRoot" }

# 1. Web roots: every physical path in the IIS configuration, plus the default site folder.
$IisConfig = [System.IO.Path]::GetFullPath($IisConfig)
$roots = @($WebRoots)
$siteFolders = @{}
$configs = @($IisConfig)
# With shared configuration IIS reads applicationHost.config from the folder that redirection.config names.
$redirect = Read-Xml ($IisConfig.Substring(0, $IisConfig.LastIndexOfAny([char[]]'\/') + 1) + 'redirection.config')
if ($null -ne $redirect) {
    foreach ($node in @($redirect.SelectNodes("//*[local-name()='configurationRedirection']"))) {
        if ($node.GetAttribute('enabled') -ne 'true') { continue }
        $shared = [Environment]::ExpandEnvironmentVariables($node.GetAttribute('path')).TrimEnd('\', '/') + '\applicationHost.config'
        Write-Output "INFO IIS shared configuration: $shared"
        if ([System.IO.File]::Exists($shared)) { $configs += $shared }
        else { Add-CoverageError "IIS shared configuration not found or not readable, not checked: $shared" }
    }
}
foreach ($config in $configs) {
    $iis = Read-Xml $config
    if ($null -eq $iis) { Write-Output "INFO IIS configuration not read: $config; checking $($WebRoots -join ', ')"; continue }
    foreach ($v in @($iis.SelectNodes("//*[local-name()='virtualDirectory']/@physicalPath"))) {
        if (-not $v.Value) { continue }
        $folder = [Environment]::ExpandEnvironmentVariables($v.Value)
        $roots += $folder; $siteFolders[$folder.TrimEnd('\').ToLowerInvariant()] = $true
    }
    Test-ModuleConfig $config
}

# 2. Each web root: web.config module entries, and the DLLs in bin.
$seen = @{}
foreach ($root in $roots) {
    $base = $root.TrimEnd('\')
    $key = $base.ToLowerInvariant()
    if ($seen.ContainsKey($key)) { continue }
    $seen[$key] = $true
    if (-not (Test-Drive $base)) { continue }
    # A folder that IIS names and this session cannot find was not checked: it is missing, relative or has an unset variable.
    if ($siteFolders.ContainsKey($key) -and ($base -notmatch $fullPath -or -not [System.IO.Directory]::Exists($base + '\'))) {
        Add-CoverageError "site folder not found or not readable, not checked: $base"
        if ($base -notmatch $fullPath) { continue }
    }
    # An error in one site must not stop the check of the next one.
    try {
        Test-ModuleConfig ($base + '\web.config')
        foreach ($dll in @(Get-Entries ($base + '\bin') '*.dll')) { Test-Dll $dll }
    }
    catch { Add-CoverageError ("site not fully checked {0}: {1}" -f $base, $_.Exception.Message) }
}

# 3. .NET Framework folders: machine-wide web.config, and the stage folder StageRunner creates.
$framework = $FrameworkRoot.TrimEnd('\')
$versions = @()
if (Test-Drive $framework) { foreach ($bits in @('Framework', 'Framework64', 'FrameworkArm64')) { $versions += @(Get-Entries ($framework + '\' + $bits) 'v*') } }
foreach ($version in $versions) {
    Test-ModuleConfig ($version + '\Config\web.config')
    Test-ModuleConfig ($version + '\Config\machine.config')
    $stage = $version + '\Temporary ASP.NET Files\stage'
    Find-LoadedCopy ($version + '\Temporary ASP.NET Files') $stage
    $errorsBefore = $script:Incomplete
    $entries = @(Get-Entries $stage '*')
    if ($entries.Count -eq 0 -and $script:Incomplete -eq $errorsBefore -and [System.IO.Directory]::Exists($stage)) {
        Add-Finding "TOOL-FOLDER path=$stage; empty folder; StageRunner creates it and does not delete it, an IIS application named stage uses the same name"
    }
    foreach ($entry in $entries) {
        $leaf = [System.IO.Path]::GetFileName($entry)
        $isFolder = [System.IO.Directory]::Exists($entry)
        if ($leaf -match '^(PSf\.exe|PersistMod\.dll|loot)$') {
            $detail = ''
            if (-not $isFolder) {
                $bytes = Read-Bytes $entry
                if ($null -ne $bytes) { $detail = " size=$($bytes.Length) sha256=$(Get-Sha256 $bytes)" }
            }
            Add-Finding "TOOL-FOLDER path=$entry$detail"
        }
        # An IIS application named stage gets this folder too. ASP.NET puts only folders named with a hex number in it.
        elseif (-not ($isFolder -and $leaf -match '^[0-9a-f]{1,8}$')) {
            Add-Review "TOOL-FOLDER-OTHER path=$entry; not a known StageRunner file and not a folder ASP.NET creates for an application named stage"
        }
    }
}

# Compile folders that a configuration file moved to another place.
foreach ($folder in @($script:TempFolders | Sort-Object -Unique)) {
    if (-not (Test-Drive $folder)) { continue }
    if ($folder -match $fullPath -and [System.IO.Directory]::Exists($folder)) { Find-LoadedCopy $folder.TrimEnd('\') '' }
    else { Add-CoverageError "compile folder (tempDirectory) not found or not readable, not checked: $folder" }
}

# 4. Live state: the installer running, cleared event logs.
if ($SkipLive) { Write-Output 'INFO running programs and the event log not checked (-SkipLive)' }
else {
    try {
        $hidden = @(); $noFile = @(); $recovered = 0
        $processes = @(Get-CimInstance -ClassName Win32_Process)
        if ($processes.Count -eq 0) { Add-CoverageError 'process list is empty' }
        # Windows returns device paths. One readable process per drive shows which drive letter belongs to which device.
        $drives = @{}
        foreach ($p in $processes) {
            $image = [string]$p.ExecutablePath
            if ($image -notmatch '^[A-Za-z]:\\' -or $drives.Values -contains $image.Substring(0, 2)) { continue }
            $device = (Get-KernelPath $p.ProcessId).Path
            if ($device.EndsWith($image.Substring(2), [StringComparison]::OrdinalIgnoreCase)) { $drives[$device.Substring(0, $device.Length - $image.Length + 2)] = $image.Substring(0, 2) }
        }
        foreach ($p in $processes) {
            $image = [string]$p.ExecutablePath
            $line = 'pid={0} ppid={1} name={2}' -f $p.ProcessId, $p.ParentProcessId, $p.Name
            if (-not $image) {
                # The name of a process proves nothing, so a hidden path is looked up and then judged like any other.
                $label = "$($p.Name)($($p.ProcessId))"
                $answer = Get-KernelPath $p.ProcessId
                if ($answer.State -eq 'read' -and $answer.Path -match '^(\\Device\\[^\\]+)(\\.+)$') {
                    $recovered++; $image = $answer.Path
                    if ($drives.ContainsKey($Matches[1])) { $image = $drives[$Matches[1]] + $Matches[2] }
                } else {
                    if ($p.Name -eq 'PSf.exe') { Add-Finding "PROCESS $line; matched by name, path hidden" }
                    # Processes of the Windows kernel have no program file: 0 and 4, children of 4, and those Windows returns by name only.
                    if ($p.ProcessId -in 0, 4 -or ($answer.State -eq 'read' -and -not $answer.Path.Contains('\') -and ($p.ParentProcessId -eq 4 -or $answer.Path -eq $p.Name))) { $noFile += $label }
                    elseif ($answer.State -ne 'ended') { $hidden += $label }
                    continue
                }
            }
            $inCompile = $image -match $compileFolder
            $toolArguments = [string]$p.CommandLine -match '\s-i\s+-c\s+x\s*$'
            if (-not $inCompile -and -not $toolArguments -and $p.Name -ne 'PSf.exe') { continue }
            # The location alone is not proof: a web application can run its own helper from there.
            $known = ''
            if ([System.IO.File]::Exists($image)) {
                $bytes = Read-Bytes $image
                if ($null -ne $bytes) { $known = [string]$knownHashes[(Get-Sha256 $bytes)] }
            }
            if ($known -or $image -match '\\PSf\.exe$' -or ($inCompile -and ($toolArguments -or $image -match '\\stage\\[^\\]+$'))) {
                Add-Finding "PROCESS $line path=$image known=$known"
            } elseif ($toolArguments) {
                Add-Review "PROCESS-ARGUMENTS $line path=$image; started with the arguments StageRunner gives its installer"
            } else {
                Add-Review "PROCESS-OTHER $line path=$image; a program runs from ASP.NET's compile folder, check which application it belongs to"
                if (-not [string]$p.CommandLine) { Add-CoverageError "command line not readable, not checked for the installer's arguments: $line" }
            }
        }
        if ($noFile.Count -gt 0) { Write-Output "INFO kernel processes without a program file: $($noFile -join ', ')" }
        if ($recovered -gt 0) { Write-Output "INFO $recovered programs with a path that WMI hides were checked by the path Windows returned" }
        if ($hidden.Count -gt 0) {
            $isAdmin = ([System.Security.Principal.WindowsPrincipal][System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
            Add-CoverageError "path not readable for $($hidden.Count) processes$(if (-not $isAdmin) { ', use an elevated session' }): $($hidden -join ', ')"
        }
    } catch { Add-CoverageError ("process list unavailable: {0}" -f $_.Exception.Message) }
    try {
        # Event 104 in the System log records a cleared event log.
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 104 } -MaxEvents 50)) {
            if ([string]$e.Message -match 'PowerShell|TaskScheduler') { Add-Review ('LOG-CLEARED time={0:yyyy-MM-ddTHH:mm:ssZ} {1}' -f $e.TimeCreated.ToUniversalTime(), ([string]$e.Message -replace '\s+', ' ')) }
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notmatch '^NoMatchingEventsFound') { Add-CoverageError ("System event log unavailable: {0}" -f $_.Exception.Message) }
    }
}

if ($script:LargeDlls -gt 0) { Write-Output "INFO content of $($script:LargeDlls) DLLs over 1 MB not read" }
Write-Output 'INFO NOT CHECKED: the memory and loaded DLLs of w3wp.exe, renamed copies of PersistMod.dll in the ASP.NET compile folders, DLLs in subfolders of bin, IIS logs, the Global Assembly Cache'
Write-Output "RESULT findings=$($script:Found) coverage_errors=$($script:Incomplete)"
if ($script:Found -gt 0) { exit 1 }
if ($script:Incomplete -gt 0) { exit 2 }
exit 0
