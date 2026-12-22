# CYFAR HUNTING Nebula.Implant Windows host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-3-of-4-nebulaimplant-a-side-loaded-net-rat.md
# Read-only triage for Nebula.Implant delivered through NemesIIS: dropper scripts, the staging folder, the two
# identity files, running loader processes, Startup shortcuts and connections to the operator's two servers.
# Exit codes: 0 no markers found, 1 findings, 2 incomplete with no finding. Exit 0 does not prove a clean server:
# the NOT CHECKED line lists what this script leaves out.
# Run it from an elevated 64-bit Windows PowerShell 5.1 or PowerShell 7 session. A folder, process, script or other
# marker file that it cannot read is printed as a COVERAGE ERROR line; the run then ends with exit 2 unless it also made
# a finding. Large files without the .ps1 extension are counted as CONTEXT instead, and so are protected processes, when
# Windows reports that their program is in a Windows or Defender folder and the file has a valid Microsoft signature.
# A restricted PowerShell language mode also ends with exit 2, and nothing is checked then.
# PowerShell itself also ends with exit 1 when it refuses a parameter. A path given as a parameter must exist.
# Windows PowerShell 5.1 cannot list the DLLs of 32-bit processes, so the script starts the 32-bit Windows PowerShell
# once to read those lists, and stops it when it gives no answer in 60 seconds.
[CmdletBinding()]
param(
    [string]$PublicRoot = $(if ($env:PUBLIC) { $env:PUBLIC } else { Join-Path $env:SystemDrive 'Users\Public' }),
    [string[]]$Folders = @(
        "$PublicRoot\Documents",
        "$PublicRoot\Documents\Temp",
        "$PublicRoot\Temp",
        (Join-Path $env:SystemRoot 'Temp'),
        $env:ProgramData,
        (Join-Path $env:SystemDrive 'inetpub\wwwroot'),
        (Join-Path $env:SystemDrive 'inetpub\temp\appPools'),
        'D:\Websites',
        'D:\inetpub\wwwroot',
        (Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files'),
        (Join-Path $env:SystemRoot 'Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files')
    ),
    [string]$StageFolder = "$PublicRoot\Documents\Temp\rb",
    [string]$ServerIdPath = "$PublicRoot\Documents\ServerId",
    [string]$SettingsPath = (Join-Path $env:ProgramData 'Intel\settings.dat'),
    [string]$UsersRoot = (Join-Path $env:SystemDrive 'Users'),
    [string]$CommonStartup = (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup'),
    [string]$WindowsRoot = $env:SystemRoot,
    # Where Windows Setup keeps its own rollback.exe and unbcl.dll: the upgrade folders and the root of mounted media.
    [string[]]$SetupFolders = @('?:\$WINDOWS.~BT\Sources', '?:\$WINDOWS.~WS\Sources', '?:\Sources'),
    [string[]]$DefenderFolders = @(
        (Join-Path $env:ProgramData 'Microsoft\Windows Defender\Platform'),
        (Join-Path $env:ProgramData 'Microsoft\Windows Defender Advanced Threat Protection\Platform'),
        (Join-Path $env:ProgramFiles 'Windows Defender'),
        (Join-Path $env:ProgramFiles 'Windows Defender Advanced Threat Protection')
    ),
    [string]$PowerShell32 = (Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'),
    [int]$ChildSeconds = 60,
    # Found out below when not given: a restricted language mode allows no .NET call here.
    $Elevated = $null,
    $ReadsAllProcesses = $null
)

# A restricted language mode blocks the .NET calls below, and the run would end with exit 1, which means findings.
if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    Write-Output 'COVERAGE ERROR session : PowerShell runs in a restricted language mode; nothing was checked'
    Write-Output 'RESULT incomplete coverage_errors=1'
    exit 2
}
if ($null -eq $Elevated) { $Elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
if ($null -eq $ReadsAllProcesses) { $ReadsAllProcesses = [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem }

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
# Do not combine two typed catch blocks with a general one in this script: after about 30 runs of such a block, Windows
# PowerShell 5.1 can send every error to the wrong catch, and a read error is lost.
$script:Found = 0
$script:CoverageErrors = 0

$ScriptName = '^u[0-9a-f]{6}\.ps1$'
$ArchiveHash = '81CBE2FFBC6096C0AA689E98799BBAF1ABE813103110EBF94042E27420941AAA'
$Guid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
$Servers = @('45.192.105.149', '64.120.92.37')
$MaxScriptBytes = 1MB
# No quotes allowed: a certificate name such as "x, O=Microsoft Corporation" is printed in quotes.
$MicrosoftSubject = '^CN=Microsoft [^",=]+, (OU=[^",=]+, )?O=Microsoft Corporation, L=Redmond, S=Washington, C=US$'

function Report-Found([string]$What) { $script:Found++; Write-Output "FOUND $What" }
function Report-Coverage([string]$What, $Err) { $script:CoverageErrors++; Write-Output "COVERAGE ERROR $What : $Err" }

# True for Windows error 2 or 3, no such file, folder or drive, and for error 21, a drive without a disc.
function Test-MissingError($Record) { return ($Record.Exception.GetBaseException().HResult -band 0xFFFF) -in 2, 3, 21 }
# Returns the files of one folder, nothing when the folder or drive does not exist, and throws when it cannot be read.
function Get-FolderFiles([string]$Folder) {
    try { return (New-Object IO.DirectoryInfo($Folder)).GetFiles() }
    catch { if (Test-MissingError $_) { return @() }; throw }
}
# Returns the first 4 KB of a file as text, or $null when the file does not exist.
function Get-SmallText([string]$Path) {
    if ([IO.Directory]::Exists($Path)) { return $null }
    try { $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite) }
    catch { if (Test-MissingError $_) { return $null }; throw }
    try {
        $buffer = New-Object byte[] 4096
        $n = $fs.Read($buffer, 0, $buffer.Length)
        return [Text.Encoding]::UTF8.GetString($buffer, 0, $n)
    } finally { $fs.Dispose() }
}
# True when a file holds the dropper script. The two file names alone are enough in a .ps1 file; in any other file,
# such as a log, the download call must be there too.
function Test-DropperContent([string]$Path, [bool]$IsScript) {
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try { $text = (New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)).ReadToEnd() } finally { $fs.Dispose() }
    # Without zero bytes, UTF-16 text that has no byte order mark reads like ASCII.
    $text = $text.Replace([string][char]0, '').Replace('/', '\')
    return ($text.IndexOf($ArchiveHash, [StringComparison]::OrdinalIgnoreCase) -ge 0 -or
        ($text -like '*\unbcl.dll*' -and $text -like '*\rollback.exe*' -and ($IsScript -or $text -like '*DownloadFile*')))
}
# True when the file has a valid Microsoft signature. An error counts as unsigned, so it never hides a finding.
function Test-MicrosoftSigned([string]$Path) {
    try {
        # Loaded by path: Windows PowerShell started from PowerShell 7 can find the wrong copy of this module.
        Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security')
        $sig = Get-AuthenticodeSignature -LiteralPath $Path
        return ("$($sig.Status)" -eq 'Valid' -and $sig.SignerCertificate.Subject -match $MicrosoftSubject)
    } catch { return $false }
}
# True when the file is Microsoft-signed and also sits below the Windows folder, outside the parts of it in which other
# accounts can create files.
function Test-WindowsFile([string]$Path) { return $Path -like "$windowsPrefix*" -and $Path -notmatch $writable -and (Test-MicrosoftSigned $Path) }
# True when the file is Microsoft-signed and also sits directly in a Windows Setup folder.
function Test-SetupCopy([string]$Path) {
    $parent = [IO.Path]::GetDirectoryName($Path)
    return [bool]@($SetupFolders | Where-Object { $parent -like $_ }) -and (Test-MicrosoftSigned $Path)
}
# A list without kernel32.dll from a Windows system folder is incomplete: every normal Windows program loads that DLL.
# The exceptions are the system programs smss.exe and csrss.exe, which can run with ntdll.dll and no kernel32.dll.
# A 32-bit process always shows wow64.dll, so its short list never passes as one of them.
function Test-CompleteModules([string[]]$Modules) {
    if ($Modules -match ('^' + [regex]::Escape($windowsPrefix) + '(System32|SysWOW64|SysArm32|SyChpe32)\\kernel32\.dll$')) { return $true }
    $native = '^(\\SystemRoot\\|(\\\?\?\\)?' + [regex]::Escape($windowsPrefix) + ')System32\\(smss|csrss)\.exe$'
    return "$($Modules | Select-Object -First 1)" -match $native -and [bool]@($Modules -like "${windowsPrefix}System32\ntdll.dll") -and -not @($Modules -like '*\wow64.dll')
}
# Reports each unbcl.dll in a module list, except a Microsoft-signed one in its normal place below the Windows folder.
function Write-LoadedDll([int]$Id, [string]$Name, [string[]]$Modules) {
    foreach ($m in $Modules) {
        if ($m -notlike '*\unbcl.dll' -or (Test-WindowsFile $m)) { continue }
        if (Test-SetupCopy $m) { Write-Output "CONTEXT process $Id $Name loaded $m, Microsoft-signed, in a Windows Setup folder" }
        elseif (Test-MicrosoftSigned $m) { Report-Found "process $Id $Name loaded $m (Microsoft-signed)" }
        else { Report-Found "process $Id $Name loaded $m" }
    }
}
# Reads module lists through the 32-bit Windows PowerShell. Returns a table of process ID to module paths, and throws
# unless the child process ran to its last line. Paths come back in Base64 so that no character is changed on the way.
function Get-Modules32([int[]]$Ids) {
    $command = 'foreach ($id in ' + ($Ids -join ',') + ') { try { $m = @([Diagnostics.Process]::GetProcessById($id).Modules | ' +
        'ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($_.FileName)) }) } catch { $m = @() }; ' +
        "('P' + `$id + ' ' + (`$m -join ' ')) }; 'END'"
    $info = New-Object Diagnostics.ProcessStartInfo($PowerShell32, "-NoProfile -NonInteractive -Command `"$command`"")
    $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true; $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true
    $child = [Diagnostics.Process]::Start($info)
    try {
        # Both outputs are read at the same time; a full pipe would block the child otherwise.
        $output = $child.StandardOutput.ReadToEndAsync(); $errors = $child.StandardError.ReadToEndAsync()
        $child.StandardInput.Close()
        if (-not $child.WaitForExit($ChildSeconds * 1000) -or -not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($output, $errors), 5000)) {
            throw "the 32-bit PowerShell did not answer in $ChildSeconds seconds"
        }
        $exitCode = $child.ExitCode
        $lines = @($output.Result.Trim() -split '\r?\n')
    } finally {
        try { if (-not $child.HasExited) { $child.Kill(); [void]$child.WaitForExit(5000) } } catch { }
        $child.Dispose()
    }
    if ($exitCode -ne 0 -or $lines.Count -ne $Ids.Count + 1 -or $lines[-1] -ne 'END') { throw 'the 32-bit PowerShell did not return a full answer' }
    $table = @{}
    foreach ($line in $lines[0..($Ids.Count - 1)]) {
        $fields = $line.Trim().Split(' ')
        $table[[int]$fields[0].Substring(1)] = @($fields | Select-Object -Skip 1 | ForEach-Object { [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($_)) })
    }
    return $table
}
# The call .NET itself uses to list processes. It also returns the program path of a protected process and needs no
# compiled helper. The name is internal to .NET: when it is missing, such a process stays a coverage error.
$script:KernelCall = $null
foreach ($typeName in 'Microsoft.Win32.NativeMethods', 'Interop+NtDll') {
    $type = [Diagnostics.Process].Assembly.GetType($typeName)
    if ($null -eq $type -or $null -ne $script:KernelCall) { continue }
    $script:KernelCall = $type.GetMethods([Reflection.BindingFlags]'Static, Public, NonPublic') |
        Where-Object { $_.Name -eq 'NtQuerySystemInformation' -and $_.GetParameters().Count -eq 4 } | Select-Object -First 1
}
# Asks Windows for the program path of a process. Returns State: 'read', 'ended' or 'failed', and Path, for example
# \Device\HarddiskVolume3\Windows\System32\csrss.exe. A process without a program file has a name or nothing as Path.
function Get-KernelPath([int]$Id) {
    $answer = @{ State = 'failed'; Path = '' }
    if ($null -eq $script:KernelCall) { return $answer }
    $m = [Runtime.InteropServices.Marshal]; $word = [IntPtr]::Size; $size = 32766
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
# Turns \Device\HarddiskVolume3\x.exe into C:\x.exe. The drive letter comes from a readable program on the same device,
# where the two paths differ only in the first part. Without such a program the path stays as it is.
$script:Drives = @{}
function Resolve-DevicePath([string]$Path) {
    if ($Path -notmatch '^(\\Device\\[^\\]+)(\\.+)$') { return $Path }
    $device = $Matches[1]; $rest = $Matches[2]
    if (-not $script:Drives.ContainsKey($device)) {
        $script:Drives[$device] = $device
        foreach ($p in [Diagnostics.Process]::GetProcesses()) {
            try { $file = [string]$p.MainModule.FileName } catch { continue }
            if ($file -match '^[A-Za-z]:\\' -and (Get-KernelPath $p.Id).Path -eq $device + $file.Substring(2)) { $script:Drives[$device] = $file.Substring(0, 2); break }
        }
    }
    return $script:Drives[$device] + $rest
}
# True for a kernel process, which has no program file, and for a program that is Microsoft-signed and also sits in a
# Windows or Defender folder. The signature alone proves nothing: this attack runs inside a Microsoft-signed program.
function Test-ProtectedProgram([string]$Name, $Kernel, [string]$Path) {
    if ($Kernel.State -ne 'read') { return $false }
    if (-not $Kernel.Path) { return $Name -in 'System', 'Secure System' }
    if ($Kernel.Path -notlike '*\*') { return $true }
    $inDefender = [bool]@($DefenderFolders | Where-Object { $_ -and $Path.StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) })
    return (Test-WindowsFile $Path) -or ($inDefender -and (Test-MicrosoftSigned $Path))
}
# Makes a path absolute from the PowerShell location; .NET would use the folder in which the process started.
function Resolve-PathValue([string]$Path) {
    if (-not $Path) { return $Path }
    try { return $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path) } catch { return $Path }
}

$windowsPrefix = $WindowsRoot.TrimEnd('\') + '\'
# Folders, also below the Windows folder, in which accounts other than administrators can create files.
$writable = '\\(Temp|Tasks|Tracing|spool|ServiceProfiles|CRMLog|FxsTmp|MachineKeys|Temporary ASP\.NET Files|Users|ProgramData|inetpub|Websites)\\'

# A default folder can be missing on a clean server. A path that the operator typed must exist.
$Folders = @($Folders | ForEach-Object { Resolve-PathValue $_ })
foreach ($name in 'PublicRoot', 'StageFolder', 'ServerIdPath', 'SettingsPath', 'CommonStartup', 'UsersRoot') {
    Set-Variable -Name $name -Value (Resolve-PathValue (Get-Variable -Name $name -ValueOnly))
}
$typed = @()
if ($PSBoundParameters.ContainsKey('Folders')) { $typed += $(if ($Folders.Count) { $Folders } else { '' }) }
foreach ($name in 'PublicRoot', 'StageFolder', 'CommonStartup', 'WindowsRoot') { if ($PSBoundParameters.ContainsKey($name)) { $typed += Get-Variable -Name $name -ValueOnly } }
foreach ($name in 'ServerIdPath', 'SettingsPath') { if ($PSBoundParameters.ContainsKey($name)) {
    # Windows PowerShell 5.1 throws here for an empty path or a character that a path cannot hold.
    try { $typed += "$([IO.Path]::GetDirectoryName((Get-Variable -Name $name -ValueOnly)))" } catch { $typed += Get-Variable -Name $name -ValueOnly }
} }
foreach ($path in $typed) { if (-not [IO.Directory]::Exists($path)) { Report-Coverage "folder '$path'" 'given as a parameter, but not found or not readable' } }

if (-not $Elevated) { Report-Coverage 'session' 'not elevated; run it as administrator' }
if (-not $ReadsAllProcesses) { Report-Coverage 'session' '32-bit PowerShell cannot read 64-bit processes; run the 64-bit version' }

# 1. The dropper script in the folders the write requests named: by name, and by content for a renamed copy.
$largeOther = 0
foreach ($folder in $Folders) {
    if (-not $folder) { continue }
    try { $files = @(Get-FolderFiles $folder) } catch { Report-Coverage $folder $_.Exception.Message; continue }
    foreach ($file in $files) {
        if ($file.FullName -eq $PSCommandPath) { continue }
        $isScript = $file.Extension -eq '.ps1'
        $byName = $file.Name -match $ScriptName
        if ($byName) { Report-Found "dropper script name $($file.FullName)" }
        if ($file.Length -gt $MaxScriptBytes) {
            if (-not $isScript) { $largeOther++ }
            elseif (-not $byName) { Report-Coverage $file.FullName 'larger than 1 MB, content not read' }
            continue
        }
        try {
            if (Test-DropperContent $file.FullName $isScript) { Report-Found "dropper script content $($file.FullName)" }
        } catch { Report-Coverage $file.FullName $_.Exception.Message }
    }
}
if ($largeOther -gt 0) { Write-Output "CONTEXT content of $largeOther files larger than 1 MB without the .ps1 extension not read" }

# 2. The staging folder and its files. The script creates the folder before the download, so an empty one is a finding.
try {
    if ([IO.Directory]::Exists($StageFolder)) {
        Report-Found "staging folder $StageFolder"
        foreach ($file in @(Get-FolderFiles $StageFolder)) {
            if ($file.Name -in @('rollback.exe', 'unbcl.dll', 'config.dat', 'rb.zip')) { Report-Found "staged file $($file.FullName)" }
        }
    }
} catch { Report-Coverage $StageFolder $_.Exception.Message }

# 3. The identity files. Both hold the same UUID: settings.dat as <number>|<UUID>|<Unix time>, ServerId as the bare UUID.
$serverUuid = $null; $settingsUuid = $null
try {
    $text = Get-SmallText $ServerIdPath
    if ($null -ne $text) {
        if ($text.Trim() -match "^$Guid$") { $serverUuid = $text.Trim(); Report-Found "identity file $ServerIdPath ($serverUuid)" }
        else { Write-Output "CONTEXT $ServerIdPath exists in another format" }
    }
} catch { Report-Coverage $ServerIdPath $_.Exception.Message }
try {
    $text = Get-SmallText $SettingsPath
    if ($null -ne $text) {
        if ($text.Trim() -match "^\d+\|($Guid)\|\d+$") { $settingsUuid = $Matches[1]; Report-Found "identity file $SettingsPath ($settingsUuid)" }
        else { Write-Output "CONTEXT $SettingsPath exists in another format" }
    }
} catch { Report-Coverage $SettingsPath $_.Exception.Message }
if ($serverUuid -and $serverUuid -eq $settingsUuid) { Write-Output "CONTEXT both identity files hold the same UUID $serverUuid" }

# 4. Running rollback.exe and loaded copies of unbcl.dll. Only Microsoft-signed files in their normal place below the
# Windows folder are skipped.
# Windows Setup runs signed copies of both files from its own folder; those are printed as context.
$protected = 0
$unreadable = @()
$incomplete = @()
try {
    foreach ($p in @(Get-Process)) {
        $path = $null
        try { $path = $p.Path } catch { $path = $null }
        if ($p.ProcessName -eq 'rollback') {
            if (-not $path) { Report-Coverage "path of process $($p.Id) rollback.exe" 'not readable' }
            elseif (-not (Test-WindowsFile $path)) {
                if ((Test-SetupCopy $path) -and (Test-SetupCopy ([IO.Path]::GetDirectoryName($path) + '\unbcl.dll'))) {
                    Write-Output "CONTEXT process $($p.Id) $path is Microsoft-signed, in a Windows Setup folder"
                } elseif (Test-MicrosoftSigned ([IO.Path]::GetDirectoryName($path) + '\unbcl.dll')) {
                    Report-Found "process $($p.Id) $path (next to a Microsoft-signed unbcl.dll)"
                } else { Report-Found "process $($p.Id) $path" }
            }
        }
        try { $modules = @($p.Modules | ForEach-Object { $_.FileName }) } catch { $modules = @() }
        if ($modules.Count -eq 0) {
            try { if ($p.HasExited) { continue } } catch { }
            # A name proves nothing, so the process is judged by the program path that Windows reports.
            $kernel = Get-KernelPath $p.Id
            if ($p.Id -eq 0 -or $kernel.State -eq 'ended') { continue }
            $program = Resolve-DevicePath $kernel.Path
            if (Test-ProtectedProgram $p.ProcessName $kernel $program) { $protected++ }
            else { $unreadable += $p.ProcessName + $(if ($program) { " ($program)" }) }
            continue
        }
        Write-LoadedDll $p.Id $p.ProcessName $modules
        if (-not (Test-CompleteModules $modules)) { $incomplete += $p }
    }
} catch { Report-Coverage 'processes' $_.Exception.Message }
if ($incomplete.Count -gt 0) {
    try {
        $table = Get-Modules32 @($incomplete | ForEach-Object { $_.Id })
        foreach ($p in $incomplete) {
            $modules = @($table[[int]$p.Id])
            if (Test-CompleteModules $modules) { Write-LoadedDll $p.Id $p.ProcessName $modules; continue }
            try { if ($p.HasExited) { continue } } catch { }
            $unreadable += $p.ProcessName
        }
    } catch { Report-Coverage "DLLs of $($incomplete.Count) 32-bit processes ($(($incomplete | ForEach-Object { $_.ProcessName } | Sort-Object -Unique) -join ', '))" $_.Exception.Message }
}
if ($protected -gt 0) { Write-Output "CONTEXT modules of $protected protected Windows processes could not be read" }
if ($unreadable.Count -gt 0) { Report-Coverage "modules of $($unreadable.Count) processes" "not readable: $(($unreadable | Sort-Object -Unique) -join ', ')" }

# 5. Startup shortcuts that point at the signed program.
$startup = New-Object System.Collections.Generic.List[string]
$startup.Add($CommonStartup)
try {
    foreach ($u in @(Get-ChildItem -LiteralPath $UsersRoot -Directory -Force)) {
        $startup.Add((Join-Path $u.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'))
    }
} catch { Report-Coverage "user profiles under $UsersRoot" $_.Exception.Message }
foreach ($folder in $startup) {
    try { $files = @(Get-FolderFiles $folder) } catch { Report-Coverage $folder $_.Exception.Message; continue }
    foreach ($file in $files) {
        if ($file.Extension -ne '.lnk') { continue }
        if ($file.Length -gt $MaxScriptBytes) { Report-Coverage $file.FullName 'larger than 1 MB, content not read'; continue }
        try {
            $bytes = [IO.File]::ReadAllBytes($file.FullName)
            $ascii = [Text.Encoding]::ASCII.GetString($bytes)
            # UTF-16 text can start at an odd offset inside a shortcut, so drop the zero bytes instead of decoding it.
            $flat = $ascii.Replace([string][char]0, '')
            if ($flat.IndexOf('\rollback.exe', [StringComparison]::OrdinalIgnoreCase) -ge 0) { Report-Found "Startup shortcut $($file.FullName)" }
        } catch { Report-Coverage $file.FullName $_.Exception.Message }
    }
}

# 6. Current connections to the C2 host and the fallback download host.
try {
    # An error can come after part of the list, so the rows that were read are still checked.
    $errs = @()
    $connections = @(Get-NetTCPConnection -ErrorAction SilentlyContinue -ErrorVariable errs)
    foreach ($e in $errs) { Report-Coverage 'TCP connections' $e.Exception.Message }
    foreach ($c in $connections) {
        if ("$($c.RemoteAddress)" -in $Servers) {
            Report-Found "connection to $($c.RemoteAddress):$($c.RemotePort) state $($c.State) process $($c.OwningProcess)"
        }
    }
} catch { Report-Coverage 'TCP connections' $_.Exception.Message }

Write-Output 'NOT CHECKED Run keys, scheduled tasks, services, WMI event subscriptions, the implant in memory, subfolders of the target folders, content of files over 1 MB without the .ps1 extension, DLLs of protected Windows processes, Startup files other than shortcuts, IIS and event logs, past connections'
if ($script:Found -gt 0) { Write-Output "RESULT findings=$($script:Found) coverage_errors=$($script:CoverageErrors)"; exit 1 }
if ($script:CoverageErrors -gt 0) { Write-Output "RESULT incomplete coverage_errors=$($script:CoverageErrors)"; exit 2 }
Write-Output 'RESULT no markers found'
exit 0
