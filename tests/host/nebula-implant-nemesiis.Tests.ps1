# Tests for host/nebula-implant-nemesiis.ps1. Runs the triage script in this process with Get-Process and
# Get-NetTCPConnection replaced by functions that return synthetic records. File checks use a short-lived fixture
# folder under tests/host/_work-<guid>/. Planted files are plain text or copies of Microsoft's own signed unbcl.dll.
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\host\nebula-implant-nemesiis.Tests.ps1
#   pwsh -NoProfile -File tests\host\nebula-implant-nemesiis.Tests.ps1
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Script = Join-Path $PSScriptRoot '..\..\host\nebula-implant-nemesiis.ps1'
$SignedDll = Join-Path $env:SystemRoot 'System32\oobe\unbcl.dll'
$MicrosoftSubject = 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
# Windows lets only the SYSTEM account list this folder, so it gives a real read error, elevated or not.
$Unlistable = Join-Path $env:SystemDrive 'System Volume Information'
$FreeDrive = [char[]](68..90) | Where-Object { -not (Test-Path "${_}:\") -and [IO.DriveInfo]::new("$_").DriveType -eq 'NoRootDirectory' } | Select-Object -Last 1
$Uuid = '11111111-2222-3333-4444-555555555555'
$script:Pass = 0; $script:Fail = 0
$global:MockProcesses = @(); $global:MockConnections = @(); $global:ProcessThrows = $false; $global:NetThrows = $false; $global:Locks = @()

function global:Get-Process { if ($global:ProcessThrows) { throw 'Access denied (synthetic)' }; return $global:MockProcesses }
# Windows' own command lives in a module: it ignores the error setting of the calling script and stops it only with
# -ErrorAction Stop. This stand-in fails in the same way.
New-Module -ScriptBlock { function Write-DeniedFromModule { [CmdletBinding()] param() Write-Error 'Access denied (synthetic)' } } | Import-Module
$global:NetDenied = $false; $global:NetPartial = $false
function global:Get-NetTCPConnection { [CmdletBinding()] param() if ($global:NetDenied) { return Write-DeniedFromModule @PSBoundParameters }; if ($global:NetThrows) { throw 'Access denied (synthetic)' }; $global:MockConnections; if ($global:NetPartial) { Write-DeniedFromModule @PSBoundParameters } }

function New-MockProcess([int]$Id, [string]$Name, $Path, [string[]]$Modules, [switch]$ModulesDenied) {
    $p = [pscustomobject]@{ Id = $Id; ProcessName = $Name; Path = $Path }
    if ($ModulesDenied) { $p | Add-Member ScriptProperty Modules { throw 'Access denied (synthetic)' } }
    else { $p | Add-Member NoteProperty Modules @($(if ($Modules) { $Modules + 'C:\Windows\System32\kernel32.dll' }) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ FileName = $_ } }) }
    return $p
}
function Reset-Mocks {
    $global:MockProcesses = @((New-MockProcess 4242 'w3wp' 'C:\Windows\System32\inetsrv\w3wp.exe' @('C:\Windows\System32\ntdll.dll')))
    $global:MockConnections = @([pscustomobject]@{ RemoteAddress = '203.0.113.5'; RemotePort = 443; State = 'Established'; OwningProcess = 4242 })
    $global:ProcessThrows = $false; $global:NetThrows = $false; $global:Locks = @(); $global:Children = @()
}
function New-Work {
    $w = Join-Path $PSScriptRoot ('_work-' + [guid]::NewGuid().ToString('N'))
    foreach ($d in 'Documents\Temp', 'WinTemp', 'ProgramData\Intel', 'wwwroot', 'Common', 'Users\svc\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup') {
        New-Item -ItemType Directory -Path (Join-Path $w $d) -Force | Out-Null
    }
    return $w
}
function Add-Staged([string]$Work, [string]$Name) {
    $d = Join-Path $Work 'Documents\Temp\rb'
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    if ($Name) { Set-Content (Join-Path $d $Name) 'text' }
}
# Creates the Windows Setup folder with signed copies of Microsoft's own unbcl.dll under the given names.
function Add-SetupFolder([string]$Work, [string[]]$Names) {
    $d = Join-Path $Work '$WINDOWS.~BT\Sources'
    New-Item -ItemType Directory -Path $d -Force | Out-Null
    foreach ($n in $Names) { Copy-Item -LiteralPath $SignedDll -Destination (Join-Path $d $n) }
    return $d
}
function Set-MockSignature([string]$Status, [string]$Subject) {
    $global:MockSignature = [pscustomobject]@{ Status = $Status; SignerCertificate = [pscustomobject]@{ Subject = $Subject } }
    function global:Get-AuthenticodeSignature { return $global:MockSignature }
}
# Starts a real 32-bit process. With -Dll it loads a 32-bit Microsoft DLL that was copied to that path.
function Start-Process32([string]$Work, [string]$Dll) {
    $ready = Join-Path $Work 'ready'
    $load = ''
    if ($Dll) {
        Copy-Item (Join-Path $env:SystemRoot 'SysWOW64\version.dll') $Dll
        $load = "Add-Type -Namespace W -Name N -MemberDefinition '[DllImport(\""kernel32.dll\"", CharSet = CharSet.Unicode)] public static extern IntPtr LoadLibraryW(string n);'; if ([W.N]::LoadLibraryW('$Dll') -eq [IntPtr]::Zero) { exit 9 }; "
    }
    $c = Start-Process (Join-Path $env:SystemRoot 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe') -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-NonInteractive', '-Command', ($load + "[IO.File]::WriteAllText('$ready', 'x'); Start-Sleep 60")
    $global:Children += $c
    for ($i = 0; $i -lt 150 -and -not (Test-Path $ready); $i++) { if ($c.HasExited) { break }; Start-Sleep -Milliseconds 200 }
    if (-not (Test-Path $ready)) { throw 'the 32-bit test process did not start' }
    return [Diagnostics.Process]::GetProcessById($c.Id)
}
# The list that Windows PowerShell 5.1 gives for a 32-bit process, so that PowerShell 7 takes the same path.
function New-ShortList([int]$Id, [string]$Name, [string]$First = 'C:\x\app.exe') {
    $p = New-MockProcess $Id $Name $First @()
    $p.Modules = @($First, 'C:\Windows\System32\ntdll.dll', 'C:\Windows\System32\wow64.dll' | ForEach-Object { [pscustomobject]@{ FileName = $_ } })
    return $p
}
# Starts a copy of ping.exe, or the original without -Folder, and returns a record of it whose DLLs cannot be read.
function New-HiddenProcess([string]$Name, [string]$Folder, [string]$Claim = $Name) {
    $file = Join-Path $env:SystemRoot 'System32\PING.EXE'
    if ($Folder) { New-Item -ItemType Directory $Folder -Force | Out-Null; Copy-Item $file "$Folder\$Name.exe"; $file = "$Folder\$Name.exe" }
    $c = Start-Process $file '-n 60 127.0.0.1' -PassThru -WindowStyle Hidden
    $global:Children += $c
    return New-MockProcess $c.Id $Claim $null @() -ModulesDenied
}
function Lock-File([string]$Path) { $global:Locks += [IO.File]::Open($Path, 'Open', 'Read', 'None') }
function Invoke-Case([string]$Name, [int]$Expect, [string[]]$MustContain, [string[]]$MustNotContain, [scriptblock]$Setup) {
    $w = New-Work; Reset-Mocks
    # A case changes $global:Options to replace or drop a script parameter, and $global:Target to run a copy of the script.
    $global:Target = $Script
    # StageFolder and ServerIdPath keep their defaults below PublicRoot.
    $global:Options = @{
        PublicRoot = $w; Folders = @((Join-Path $w 'Documents'), (Join-Path $w 'Documents\Temp'), (Join-Path $w 'WinTemp'), (Join-Path $w 'ProgramData'), (Join-Path $w 'wwwroot'))
        SettingsPath = (Join-Path $w 'ProgramData\Intel\settings.dat'); UsersRoot = (Join-Path $w 'Users'); CommonStartup = (Join-Path $w 'Common'); WindowsRoot = 'C:\Windows'
        SetupFolders = @((Join-Path $w '$WINDOWS.~BT\Sources')); Elevated = $true; ReadsAllProcesses = $true
    }
    $public = $env:PUBLIC; $saved = @{ SystemRoot = $env:SystemRoot; SystemDrive = $env:SystemDrive; ProgramData = $env:ProgramData }; $location = Get-Location
    try {
        & $Setup $w
        $options = $global:Options
        $out = & $global:Target @options 2>&1
        $code = $LASTEXITCODE
        $text = ($out | Out-String -Width 400)
        $ok = $code -eq $Expect
        foreach ($m in $MustContain) { if ($text.IndexOf($m) -lt 0) { $ok = $false } }
        foreach ($m in $MustNotContain) { if ($text.IndexOf($m) -ge 0) { $ok = $false } }
        if ($ok) { $script:Pass++; Write-Output "  [PASS] $Name (exit $code)" }
        else { $script:Fail++; Write-Output "  [FAIL] $Name (exit $code, expected $Expect)"; Write-Output $text }
    } finally {
        $env:PUBLIC = $public; foreach ($k in $saved.Keys) { Set-Item "env:$k" $saved[$k] }
        Set-Location $location
        foreach ($c in $global:Children) { if (-not $c.HasExited) { $c.Kill() }; $c.WaitForExit() }
        if (Test-Path Function:\Get-AuthenticodeSignature) { Remove-Item Function:\Get-AuthenticodeSignature }
        foreach ($l in $global:Locks) { $l.Dispose() }
        Remove-Item -LiteralPath $w -Recurse -Force
    }
}
$Startup = 'Users\svc\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'

# Malicious
Invoke-Case 'dropper name in Public Documents' 1 @('dropper script name', 'u1a2b3c.ps1') @() { param($w) Set-Content (Join-Path $w 'Documents\u1a2b3c.ps1') 'text' }
Invoke-Case 'dropper name in the web root' 1 @('dropper script name') @() { param($w) Set-Content (Join-Path $w 'wwwroot\u4d5e6f.ps1') 'text' }
Invoke-Case 'staged DLL' 1 @('staged file') @() { param($w) Add-Staged $w 'unbcl.dll' }
Invoke-Case 'both identity files with one UUID' 1 @('ServerId', 'settings.dat', 'same UUID') @() { param($w) [IO.File]::WriteAllText((Join-Path $w 'Documents\ServerId'), $Uuid); [IO.File]::WriteAllText((Join-Path $w 'ProgramData\Intel\settings.dat'), "1|$Uuid|1700000000") }
Invoke-Case 'running rollback.exe in the staging folder' 1 @('FOUND process 77', 'loaded') @() { param($w) $global:MockProcesses += New-MockProcess 77 'rollback' 'C:\Users\Public\Documents\Temp\rb\rollback.exe' @('C:\Users\Public\Documents\Temp\rb\unbcl.dll') }
Invoke-Case 'connection to the C2 host' 1 @('connection to 45.192.105.149:443') @() { param($w) $global:MockConnections += [pscustomobject]@{ RemoteAddress = '45.192.105.149'; RemotePort = 443; State = 'SynSent'; OwningProcess = 77 } }
# Edge and evasion
Invoke-Case 'renamed dropper found by the archive hash' 1 @('dropper script content') @('script name') { param($w) Set-Content (Join-Path $w 'WinTemp\update.ps1') "x -ne '81cbe2ffbc6096c0aa689e98799bbaf1abe813103110ebf94042e27420941aaa'" }
Invoke-Case 'renamed dropper found by its two file names' 1 @('dropper script content') @() { param($w) Set-Content (Join-Path $w 'WinTemp\update.ps1') '$e=$d+"\rollback.exe"; Test-Path ($d+"\unbcl.dll")' }
Invoke-Case 'dropper name in upper case' 1 @('dropper script name') @() { param($w) Set-Content (Join-Path $w 'Documents\U1A2B3C.PS1') 'text' }
Invoke-Case 'UTF-16 copy of the script' 1 @('dropper script content') @() { param($w) [IO.File]::WriteAllText((Join-Path $w 'WinTemp\a.ps1'), 'a\rollback.exe b\unbcl.dll', [Text.Encoding]::Unicode) }
Invoke-Case 'renamed signed program with the DLL loaded' 1 @('update loaded') @() { param($w) $global:MockProcesses += New-MockProcess 78 'update' 'C:\ProgramData\svc\update.exe' @('C:\ProgramData\svc\UNBCL.dll') }
Invoke-Case 'DLL loaded from the Windows Temp folder' 1 @('loaded C:\Windows\Temp\unbcl.dll') @() { param($w) $global:MockProcesses += New-MockProcess 79 'rollback' 'C:\Windows\Temp\rollback.exe' @('C:\Windows\Temp\unbcl.dll') }
Invoke-Case 'only one identity file' 1 @('identity file') @('same UUID') { param($w) [IO.File]::WriteAllText((Join-Path $w 'ProgramData\Intel\settings.dat'), "1|$Uuid|1700000000`r`n") }
Invoke-Case 'Startup shortcut with UTF-16 text at an odd offset' 1 @('Startup shortcut') @() { param($w) [IO.File]::WriteAllBytes((Join-Path $w "$Startup\a.lnk"), ([byte[]](76, 0, 1) + [Text.Encoding]::Unicode.GetBytes('C:\ProgramData\x\Rollback.exe'))) }
Invoke-Case 'Startup shortcut in the common folder' 1 @('Startup shortcut') @() { param($w) [IO.File]::WriteAllText((Join-Path $w 'Common\a.lnk'), 'C:\x\rollback.exe') }
# A read error never hides a finding
Invoke-Case 'locked script plus a finding' 1 @('COVERAGE ERROR', 'staged file', 'coverage_errors=1') @() { param($w) $f = Join-Path $w 'Documents\a.ps1'; Set-Content $f 'x'; Lock-File $f; Add-Staged $w 'config.dat' }
Invoke-Case 'locked dropper is still found by name' 1 @('dropper script name', 'COVERAGE ERROR') @() { param($w) $f = Join-Path $w 'Documents\u1a2b3c.ps1'; Set-Content $f 'x'; Lock-File $f }
Invoke-Case 'process list denied plus a finding' 1 @('COVERAGE ERROR processes', 'staged file') @() { param($w) $global:ProcessThrows = $true; Add-Staged $w 'rb.zip' }
# Incomplete
Invoke-Case 'locked script only' 2 @('RESULT incomplete') @('FOUND') { param($w) $f = Join-Path $w 'Documents\a.ps1'; Set-Content $f 'x'; Lock-File $f }
Invoke-Case 'process list denied' 2 @('COVERAGE ERROR processes') @('FOUND') { param($w) $global:ProcessThrows = $true }
$global:NetDenied = $true; $setting = $global:ErrorActionPreference; $global:ErrorActionPreference = 'Continue'
Invoke-Case 'connection list denied, started from a prompt' 2 @('COVERAGE ERROR TCP connections') @('FOUND') { param($w) }
$global:NetDenied = $false; $global:NetPartial = $true
Invoke-Case 'connection list ends with an error, finding kept' 1 @('connection to 45.192.105.149:443', 'COVERAGE ERROR TCP connections') @() { param($w) $global:MockConnections += [pscustomobject]@{ RemoteAddress = '45.192.105.149'; RemotePort = 443; State = 'SynSent'; OwningProcess = 77 } }
$global:NetPartial = $false; $global:ErrorActionPreference = $setting
Invoke-Case 'connection list denied' 2 @('COVERAGE ERROR TCP connections') @('FOUND') { param($w) $global:NetThrows = $true }
Invoke-Case 'rollback.exe with an unreadable path' 2 @('COVERAGE ERROR path of process 80') @('FOUND') { param($w) $global:MockProcesses += New-MockProcess 80 'rollback' $null @() -ModulesDenied }
Invoke-Case 'locked identity file' 2 @('COVERAGE ERROR') @('FOUND') { param($w) $f = Join-Path $w 'Documents\ServerId'; Set-Content $f $Uuid; Lock-File $f }
Invoke-Case 'user profile root missing' 2 @('COVERAGE ERROR user profiles') @('FOUND') { param($w) Remove-Item (Join-Path $w 'Users') -Recurse -Force }
# Benign and near-miss
Invoke-Case 'clean host' 0 @('RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) }
Invoke-Case 'ordinary deployment script' 0 @('RESULT no markers found') @('FOUND') { param($w) Set-Content (Join-Path $w 'wwwroot\update1.ps1') 'Copy-Item a b' }
Invoke-Case 'near-miss script names' 0 @('RESULT no markers found') @('FOUND') { param($w) foreach ($n in 'u1a2b3.ps1', 'u1a2b3cc.ps1', 'x1a2b3c.ps1', 'u1a2bgc.ps1', 'u1a2b3c.ps1.bak', 'u1a2b3c.txt') { Set-Content (Join-Path $w "Documents\$n") 'x' } }
Invoke-Case 'admin script that names one of the two files' 0 @('RESULT no markers found') @('FOUND') { param($w) Set-Content (Join-Path $w 'WinTemp\media.ps1') 'Get-Item D:\sources\unbcl.dll' }
Invoke-Case 'unrelated Intel settings file' 0 @('another format', 'RESULT no markers found') @('FOUND') { param($w) Set-Content (Join-Path $w 'ProgramData\Intel\settings.dat') 'telemetry=off' }
Invoke-Case 'ServerId of another product' 0 @('another format', 'RESULT no markers found') @('FOUND') { param($w) Set-Content (Join-Path $w 'Documents\ServerId') 'SRV-01' }
Invoke-Case 'empty identity files' 0 @('RESULT no markers found') @('FOUND') { param($w) [IO.File]::WriteAllText((Join-Path $w 'Documents\ServerId'), ''); [IO.File]::WriteAllText((Join-Path $w 'ProgramData\Intel\settings.dat'), '') }
Invoke-Case 'binary identity file' 0 @('RESULT no markers found') @('FOUND') { param($w) [IO.File]::WriteAllBytes((Join-Path $w 'Documents\ServerId'), [byte[]](0..255)) }
foreach ($d in 'System32\oobe', 'System32\migwiz') {
    Invoke-Case "Windows copy of unbcl.dll in $d" 0 @('RESULT no markers found') @('FOUND') { param($w) $global:MockProcesses += New-MockProcess 90 'Setup' "C:\Windows\$d\Setup.exe" @("C:\Windows\$d\unbcl.dll") }
}
# Below the Windows folder a file is skipped only when it is Microsoft-signed and not in a folder other accounts can write to.
foreach ($d in 'Tasks', 'tracing', 'System32\Tasks', 'System32\spool\drivers\color', 'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root', 'ServiceProfiles\NetworkService') {
    Invoke-Case "unsigned DLL and program in Windows\$d" 1 @("FOUND process 79 C:\Windows\$d\rollback.exe", "loaded C:\Windows\$d\unbcl.dll") @() { param($w) $global:MockProcesses += New-MockProcess 79 'rollback' "C:\Windows\$d\rollback.exe" @("C:\Windows\$d\unbcl.dll") }
    Invoke-Case "signed DLL and program in Windows\$d" 1 @("FOUND process 79 C:\Windows\$d\rollback.exe", 'unbcl.dll (Microsoft-signed)') @() { param($w) Set-MockSignature 'Valid' $MicrosoftSubject; $global:MockProcesses += New-MockProcess 79 'rollback' "C:\Windows\$d\rollback.exe" @("C:\Windows\$d\unbcl.dll") }
}
Invoke-Case 'unsigned DLL in another part of the Windows folder' 1 @('FOUND process 79 update loaded C:\Windows\Fonts\unbcl.dll') @() { param($w) $global:MockProcesses += New-MockProcess 79 'update' 'C:\Windows\Fonts\update.exe' @('C:\Windows\Fonts\unbcl.dll') }
Invoke-Case 'unsigned rollback.exe in the Windows folder, DLL not seen' 1 @('FOUND process 79 C:\Windows\Fonts\rollback.exe') @('loaded') { param($w) $global:MockProcesses += New-MockProcess 79 'rollback' 'C:\Windows\Fonts\rollback.exe' @('C:\Windows\System32\ntdll.dll') }
Invoke-Case 'signed copies in the component store' 0 @('RESULT no markers found') @('FOUND') { param($w) Set-MockSignature 'Valid' $MicrosoftSubject; $global:MockProcesses += New-MockProcess 79 'rollback' 'C:\Windows\WinSxS\amd64_x\rollback.exe' @('C:\Windows\WinSxS\amd64_x\unbcl.dll') }
Invoke-Case 'protected program in the Windows folder' 0 @('modules of 1 protected Windows processes could not be read', 'RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) $global:MockProcesses += New-HiddenProcess 'svchost' }
Invoke-Case 'protected program with a new name in a Defender folder' 0 @('modules of 1 protected Windows processes could not be read') @('FOUND', 'COVERAGE') { param($w) $global:Options.DefenderFolders = @("$w\Platform"); $global:MockProcesses += New-HiddenProcess 'DefenderNewHelper' "$w\Platform\4.18.1-0" }
Invoke-Case 'protected name outside its folder' 2 @('COVERAGE ERROR modules of 1 processes : not readable: MsMpEng (', '\WinTemp\MsMpEng.exe)') @('FOUND', 'protected Windows processes could') { param($w) $global:MockProcesses += New-HiddenProcess 'MsMpEng' "$w\WinTemp" }
Invoke-Case 'folder whose name only starts like a Defender folder' 2 @('COVERAGE ERROR modules of 1 processes') @('FOUND', 'protected Windows processes could') { param($w) $global:Options.DefenderFolders = @("$w\Platform"); $global:MockProcesses += New-HiddenProcess 'MsMpEng' "$w\Platform2" }
Invoke-Case 'program in the Windows folder without a Microsoft signature' 2 @('COVERAGE ERROR modules of 1 processes : not readable: svchost') @('FOUND', 'protected Windows processes could') { param($w) Set-MockSignature 'NotSigned' $MicrosoftSubject; $global:MockProcesses += New-HiddenProcess 'svchost' }
Invoke-Case 'program below a user-writable part of the Windows folder' 2 @('COVERAGE ERROR modules of 1 processes') @('FOUND', 'protected Windows processes could') { param($w) $global:Options.WindowsRoot = "$w\Win"; $global:MockProcesses = @(New-HiddenProcess 'svchost' "$w\Win\Temp") }
# The path that Windows would report is put into a copy of the script, so that nothing runs from these folders.
function Set-ReportedPath([string]$Work, [string]$Path) {
    $text = [IO.File]::ReadAllText($Script); $call = '$kernel = Get-KernelPath $p.Id'
    if (-not $text.Contains($call)) { throw 'the call to replace is missing' }
    [IO.File]::WriteAllText("$Work\changed.ps1", $text.Replace($call, "`$kernel = @{ State = 'read'; Path = '$Path' }"))
    $global:Target = "$Work\changed.ps1"; Set-MockSignature 'Valid' $MicrosoftSubject
    $global:MockProcesses += New-MockProcess $PID 'svchost' $null @() -ModulesDenied
}
foreach ($d in 'Tasks', 'tracing', 'System32\Tasks', 'System32\spool\drivers\color', 'Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root') {
    Invoke-Case "protected program, Microsoft-signed, in Windows\$d" 2 @("COVERAGE ERROR modules of 1 processes : not readable: svchost (C:\Windows\$d\x.exe)") @('FOUND', 'protected Windows processes could') { param($w) Set-ReportedPath $w "C:\Windows\$d\x.exe" }
}
Invoke-Case 'protected program, Microsoft-signed, in Windows\System32' 0 @('modules of 1 protected Windows processes could not be read') @('FOUND', 'COVERAGE') { param($w) Set-ReportedPath $w 'C:\Windows\System32\x.exe' }
Invoke-Case 'Defender for Endpoint sensor in its platform folder' 0 @('modules of 1 protected Windows processes could not be read') @('FOUND', 'COVERAGE') { param($w) $env:ProgramData = "$w\ProgramData"; $global:MockProcesses += New-HiddenProcess 'MsSense' "$w\ProgramData\Microsoft\Windows Defender Advanced Threat Protection\Platform\Versions\10.1.0-0" }
Invoke-Case 'restricted language mode' 2 @('COVERAGE ERROR session : PowerShell runs in a restricted language mode', 'RESULT incomplete coverage_errors=1') @('FOUND') { param($w) $exe = Join-Path $PSHOME $(if ($PSVersionTable.PSVersion.Major -gt 5) { 'pwsh.exe' } else { 'powershell.exe' }); [IO.File]::WriteAllText("$w\inner.ps1", "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$Script'; exit `$LASTEXITCODE"); [IO.File]::WriteAllText("$w\restricted.ps1", "& '$exe' -NoProfile -ExecutionPolicy Bypass -File '$w\inner.ps1'; exit `$LASTEXITCODE"); $global:Target = "$w\restricted.ps1" }
Invoke-Case 'kernel process without a program file' 0 @('modules of 1 protected Windows processes could not be read') @('FOUND', 'COVERAGE') { param($w) $global:MockProcesses += New-MockProcess 4 'System' $null @() -ModulesDenied }
Invoke-Case 'idle process' 0 @('RESULT no markers found') @('FOUND', 'COVERAGE', 'protected Windows processes could') { param($w) $global:MockProcesses += New-MockProcess 0 'Idle' $null @() -ModulesDenied }
Invoke-Case 'program path not available from .NET' 2 @('COVERAGE ERROR modules of 1 processes : not readable: svchost') @('FOUND', 'protected Windows processes could') { param($w) [IO.File]::WriteAllText("$w\changed.ps1", [IO.File]::ReadAllText($Script).Replace("'NtQuerySystemInformation'", "'Renamed'")); $global:Target = "$w\changed.ps1"; $global:MockProcesses += New-HiddenProcess 'svchost' }
Invoke-Case 'ordinary Startup shortcut' 0 @('RESULT no markers found') @('FOUND') { param($w) [IO.File]::WriteAllText((Join-Path $w 'Common\a.lnk'), 'C:\Program Files\App\app.exe') }
# Suspicious look-alikes that fire
Invoke-Case 'admin script with a matching name' 1 @('dropper script name') @('script content') { param($w) Set-Content (Join-Path $w 'WinTemp\u123456.ps1') 'Get-Date' }
# Windows Setup: a valid Microsoft signature and the Setup folder are both needed
$Setup1 = @('CONTEXT process 92', 'RESULT no markers found')
Invoke-Case 'Setup loads its own signed DLL' 0 $Setup1 @('FOUND', 'COVERAGE') { param($w) $d = Add-SetupFolder $w 'unbcl.dll'; $global:MockProcesses += New-MockProcess 92 'SetupHost' "$d\SetupHost.exe" @("$d\unbcl.dll") }
Invoke-Case 'Setup runs its own signed rollback.exe' 0 $Setup1 @('FOUND', 'COVERAGE') { param($w) $d = Add-SetupFolder $w 'unbcl.dll', 'rollback.exe'; $global:MockProcesses += New-MockProcess 92 'rollback' "$d\rollback.exe" @("$d\unbcl.dll") }
Invoke-Case 'unsigned DLL in the Setup folder' 1 @('FOUND process 92 rollback loaded', 'rollback.exe') @('CONTEXT process') { param($w) $d = Add-SetupFolder $w 'rollback.exe'; Set-Content "$d\unbcl.dll" 'text'; $global:MockProcesses += New-MockProcess 92 'rollback' "$d\rollback.exe" @("$d\unbcl.dll") }
Invoke-Case 'Microsoft DLL with one changed byte in the Setup folder' 1 @('FOUND process 92 SetupHost loaded') @('CONTEXT process') { param($w) $d = Add-SetupFolder $w 'unbcl.dll'; $b = [IO.File]::ReadAllBytes("$d\unbcl.dll"); $b[4096] = $b[4096] -bxor 255; [IO.File]::WriteAllBytes("$d\unbcl.dll", $b); $global:MockProcesses += New-MockProcess 92 'SetupHost' "$d\SetupHost.exe" @("$d\unbcl.dll") }
Invoke-Case 'DLL deleted from the Setup folder after the load' 1 @('FOUND process 92 SetupHost loaded') @() { param($w) $d = Add-SetupFolder $w @(); $global:MockProcesses += New-MockProcess 92 'SetupHost' "$d\SetupHost.exe" @("$d\unbcl.dll") }
Invoke-Case 'signed DLL outside the Setup folder' 1 @('FOUND process 92 rollback loaded') @() { param($w) Copy-Item $SignedDll "$w\Documents\unbcl.dll"; $global:MockProcesses += New-MockProcess 92 'rollback' "$w\Documents\rollback.exe" @("$w\Documents\unbcl.dll") }
Invoke-Case 'signed DLL in a subfolder of the Setup folder' 1 @('FOUND process 92 rollback loaded') @() { param($w) $d = Add-SetupFolder $w @(); New-Item -ItemType Directory "$d\x" | Out-Null; Copy-Item $SignedDll "$d\x\unbcl.dll"; $global:MockProcesses += New-MockProcess 92 'rollback' "$d\x\rollback.exe" @("$d\x\unbcl.dll") }
foreach ($f in 'C:\$WINDOWS.~BT\Sources', 'C:\$Windows.~WS\Sources', 'E:\sources') {
    Invoke-Case "default Setup folder $f" 0 $Setup1 @('FOUND') { param($w) $global:Options.Remove('SetupFolders'); Set-MockSignature 'Valid' $MicrosoftSubject; $global:MockProcesses += New-MockProcess 92 'rollback' "$f\rollback.exe" @("$f\unbcl.dll") }
}
Invoke-Case 'Setup folder name below a user folder' 1 @('FOUND process 92') @('CONTEXT process') { param($w) $global:Options.Remove('SetupFolders'); Set-MockSignature 'Valid' $MicrosoftSubject; $f = 'C:\Users\Public\$WINDOWS.~BT\Sources'; $global:MockProcesses += New-MockProcess 92 'rollback' "$f\rollback.exe" @("$f\unbcl.dll") }
foreach ($s in 'CN=Example Ltd, O=Example Ltd, C=CA', 'CN="Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US", O=Example Ltd, C=CA') {
    Invoke-Case "Setup folder, signer $s" 1 @('FOUND process 92') @('CONTEXT process') { param($w) $global:Options.Remove('SetupFolders'); Set-MockSignature 'Valid' $s; $global:MockProcesses += New-MockProcess 92 'x' 'C:\$WINDOWS.~BT\Sources\x.exe' @('C:\$WINDOWS.~BT\Sources\unbcl.dll') }
}
# Files over 1 MB
$Pad = ' ' * 1100000
Invoke-Case 'renamed dropper padded past 1 MB' 2 @('COVERAGE ERROR', 'a.ps1 : larger than 1 MB') @('FOUND') { param($w) [IO.File]::WriteAllText("$w\WinTemp\a.ps1", '\unbcl.dll \rollback.exe' + $Pad) }
Invoke-Case 'padded dropper with its own name' 1 @('dropper script name') @() { param($w) [IO.File]::WriteAllText("$w\WinTemp\u1a2b3c.ps1", $Pad) }
Invoke-Case 'padded Startup shortcut' 2 @('a.lnk : larger than 1 MB') @('FOUND') { param($w) [IO.File]::WriteAllText("$w\Common\a.lnk", '\rollback.exe' + $Pad) }
Invoke-Case 'large log is counted' 0 @('CONTEXT content of 1 files larger than 1 MB') @('FOUND', 'COVERAGE') { param($w) [IO.File]::WriteAllText("$w\WinTemp\msi.log", $Pad) }
# Renamed droppers without the .ps1 extension
Invoke-Case 'dropper saved as .txt, by archive hash' 1 @('dropper script content') @() { param($w) Set-Content "$w\WinTemp\a.txt" "x -ne '81CBE2FFBC6096C0AA689E98799BBAF1ABE813103110EBF94042E27420941AAA'" }
Invoke-Case 'dropper saved without extension, forward slashes' 1 @('dropper script content') @() { param($w) Set-Content "$w\WinTemp\a" '(New-Object Net.WebClient).DownloadFile($u,$z);$d+"/rollback.exe";$d+"/unbcl.dll"' }
Invoke-Case 'dropper saved as .tmp, UTF-16 without a byte order mark' 1 @('dropper script content') @() { param($w) [IO.File]::WriteAllBytes("$w\WinTemp\a.tmp", [Text.Encoding]::Unicode.GetBytes('$w.DownloadFile($u,$z);"\rollback.exe";"\unbcl.dll"')) }
Invoke-Case 'renamed .ps1 with forward slashes' 1 @('dropper script content') @() { param($w) Set-Content "$w\WinTemp\a.ps1" '"/rollback.exe";"/unbcl.dll"' }
Invoke-Case 'log that names both files' 0 @('RESULT no markers found') @('FOUND') { param($w) Set-Content "$w\WinTemp\setupact.log" 'Copied E:\sources\unbcl.dll, E:\sources\rollback.exe' }
Invoke-Case 'log held open by a service' 0 @('RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) $global:Locks += [IO.File]::Open("$w\WinTemp\svc.log", 'Create', 'Write', 'Read') }
Invoke-Case 'triage script saved in a target folder' 0 @('RESULT no markers found') @('FOUND') { param($w) Copy-Item $Script "$w\Documents\triage.ps1"; $global:Target = "$w\Documents\triage.ps1" }
# Session and process rights
Invoke-Case '32-bit PowerShell' 2 @('COVERAGE ERROR session : 32-bit') @('FOUND') { param($w) $global:Options.ReadsAllProcesses = $false }
Invoke-Case 'session not elevated' 2 @('COVERAGE ERROR session : not elevated') @('FOUND') { param($w) $global:Options.Elevated = $false }
Invoke-Case 'session not elevated plus a finding' 1 @('COVERAGE ERROR session', 'staged file') @() { param($w) $global:Options.Elevated = $false; Add-Staged $w 'config.dat' }
Invoke-Case 'unreadable ordinary process' 2 @('COVERAGE ERROR modules of 1 processes : not readable: agent') @('FOUND') { param($w) $global:MockProcesses += New-HiddenProcess 'agent' "$w\x" }
Invoke-Case 'unreadable process plus a loaded DLL elsewhere' 1 @('COVERAGE ERROR modules', 'FOUND process 77') @() { param($w) $global:MockProcesses += New-HiddenProcess 'agent' "$w\x"; $global:MockProcesses += New-MockProcess 77 'x' 'C:\x\x.exe' @('C:\x\unbcl.dll') }
Invoke-Case 'process with an empty module list' 2 @('COVERAGE ERROR modules of 1 processes') @('FOUND') { param($w) $global:MockProcesses += New-HiddenProcess 'agent' "$w\x" }
Invoke-Case 'process that exited during the run' 0 @('RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) $p = New-MockProcess 93 'agent' $null @() -ModulesDenied; $p | Add-Member NoteProperty HasExited $true; $global:MockProcesses += $p }
Invoke-Case 'loader DLL in a process with a protected name' 1 @('FOUND process 94 MsMpEng loaded') @() { param($w) $global:MockProcesses += New-MockProcess 94 'MsMpEng' 'C:\x\MsMpEng.exe' @('C:\x\unbcl.dll') }
# Staging folder
Invoke-Case 'empty staging folder' 1 @('FOUND staging folder', 'findings=1') @('staged file') { param($w) Add-Staged $w }
Invoke-Case 'staging folder with other files' 1 @('FOUND staging folder', 'findings=1') @('staged file') { param($w) Add-Staged $w 'other.txt' }
Invoke-Case 'staging folder that cannot be listed' 1 @('FOUND staging folder', 'COVERAGE ERROR') @() { param($w) $global:Options.StageFolder = $Unlistable }
Invoke-Case 'target folder that cannot be listed' 2 @('COVERAGE ERROR', 'System Volume Information') @('FOUND') { param($w) $global:Options.Folders += $Unlistable }
Invoke-Case 'plain file named rb' 0 @('RESULT no markers found') @('FOUND') { param($w) Set-Content "$w\Documents\Temp\rb" 'x' }
# What the output tells the operator
Invoke-Case 'limits printed on exit 0' 0 @('NOT CHECKED Run keys, scheduled tasks, services, WMI', 'the implant in memory') @('clean') { param($w) }
Invoke-Case 'limits printed on exit 1' 1 @('NOT CHECKED') @() { param($w) Add-Staged $w }
Invoke-Case 'limits printed on exit 2' 2 @('NOT CHECKED') @() { param($w) $global:NetThrows = $true }
Invoke-Case 'PUBLIC variable missing' 0 @('RESULT no markers found') @('FOUND') { param($w) $env:PUBLIC = $null; $global:Options.Remove('PublicRoot') }

# 32-bit processes. Windows PowerShell 5.1 lists only the first DLLs of such a process.
Invoke-Case 'real 32-bit process that loaded unbcl.dll' 1 @('loaded', '\WinTemp\unbcl.dll') @('COVERAGE') { param($w) $global:MockProcesses += Start-Process32 $w "$w\WinTemp\unbcl.dll" }
Invoke-Case 'real 32-bit process without the DLL' 0 @('RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) $global:MockProcesses += Start-Process32 $w }
Invoke-Case 'short list, DLL found through the 32-bit PowerShell' 1 @(' app loaded', '\WinTemp\unbcl.dll') @('COVERAGE') { param($w) $p = Start-Process32 $w "$w\WinTemp\unbcl.dll"; $global:MockProcesses += New-ShortList $p.Id 'app' }
Invoke-Case 'short list under a protected name' 1 @(' svchost loaded') @('COVERAGE') { param($w) $p = Start-Process32 $w "$w\WinTemp\unbcl.dll"; $global:MockProcesses += New-ShortList $p.Id 'svchost' }
Invoke-Case 'DLL path with other scripts and a space' 1 @(' app loaded', ([string][char]0x65E5 + ' ' + [char]0xE9 + '\unbcl.dll')) @('COVERAGE') { param($w) $d = "$w\" + [char]0x65E5 + ' ' + [char]0xE9; New-Item -ItemType Directory $d | Out-Null; $p = Start-Process32 $w "$d\unbcl.dll"; $global:MockProcesses += New-ShortList $p.Id 'app' }
Invoke-Case 'short list of a 64-bit process' 2 @('COVERAGE ERROR modules of 1 processes : not readable: app') @('FOUND') { param($w) $global:MockProcesses += New-ShortList $PID 'app' }
Invoke-Case 'program named kernel32.dll does not complete a list' 2 @('COVERAGE ERROR modules of 1 processes') @('FOUND') { param($w) $global:MockProcesses += New-ShortList $PID 'app' 'C:\x\kernel32.dll' }
Invoke-Case 'kernel32.dll in a writable Windows folder does not complete a list' 2 @('COVERAGE ERROR modules of 1 processes') @('FOUND') { param($w) $global:MockProcesses += New-ShortList $PID 'app' 'C:\Windows\Tasks\kernel32.dll' }
Invoke-Case 'short list of a process that exited' 0 @('RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) $p = New-ShortList 999999 'app'; $p | Add-Member NoteProperty HasExited $true; $global:MockProcesses += $p }
Invoke-Case '32-bit PowerShell missing' 2 @('COVERAGE ERROR DLLs of 1 32-bit processes (app)') @('FOUND') { param($w) $global:Options.PowerShell32 = "$w\none.exe"; $global:MockProcesses += New-ShortList $PID 'app' }
Invoke-Case '32-bit PowerShell is another program' 2 @('COVERAGE ERROR DLLs of 1 32-bit processes') @('FOUND') { param($w) $global:Options.PowerShell32 = 'C:\Windows\System32\hostname.exe'; $global:MockProcesses += New-ShortList $PID 'app' }
Invoke-Case '32-bit PowerShell answers only in part' 2 @('COVERAGE ERROR DLLs of 1 32-bit processes', 'full answer') @('FOUND') { param($w) Set-Content "$w\part.cmd" '@echo END'; $global:Options.PowerShell32 = "$w\part.cmd"; $global:MockProcesses += New-ShortList $PID 'app' }
Invoke-Case '32-bit PowerShell missing plus a finding' 1 @('COVERAGE ERROR DLLs', 'staged file') @() { param($w) $global:Options.PowerShell32 = "$w\none.exe"; $global:MockProcesses += New-ShortList $PID 'app'; Add-Staged $w 'config.dat' }
# Time limit and output of the 32-bit PowerShell. The fake programs run inside cmd.exe and start nothing else.
$ChildCount = { @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $PID AND Name = 'cmd.exe'").Count }
$watch = [Diagnostics.Stopwatch]::StartNew()
Invoke-Case '32-bit PowerShell hangs' 2 @('COVERAGE ERROR DLLs of 1 32-bit processes (app)', 'did not answer in 2 seconds', 'RESULT incomplete') @('FOUND') { param($w) [IO.File]::WriteAllText("$w\hang.cmd", "@echo off`r`n:a`r`ngoto a`r`n"); $global:Options.PowerShell32 = "$w\hang.cmd"; $global:Options.ChildSeconds = 2; $global:MockProcesses += New-ShortList $PID 'app' }
if ($watch.Elapsed.TotalSeconds -lt 20 -and (& $ChildCount) -eq 0) { $script:Pass++; Write-Output '  [PASS] the hanging child is stopped at the limit' }
else { $script:Fail++; Write-Output "  [FAIL] the hanging child is stopped at the limit ($([int]$watch.Elapsed.TotalSeconds) s, $(& $ChildCount) left)" }
Invoke-Case 'later checks run after a hang' 1 @('did not answer in 2 seconds', 'Startup shortcut', 'connection to 45.192.105.149') @() { param($w) [IO.File]::WriteAllText("$w\hang.cmd", "@echo off`r`n:a`r`ngoto a`r`n"); $global:Options.PowerShell32 = "$w\hang.cmd"; $global:Options.ChildSeconds = 2; $global:MockProcesses += New-ShortList $PID 'app'; [IO.File]::WriteAllText("$w\Common\a.lnk", 'C:\x\rollback.exe'); $global:MockConnections += [pscustomobject]@{ RemoteAddress = '45.192.105.149'; RemotePort = 443; State = 'SynSent'; OwningProcess = 77 } }
foreach ($stream in '', '1>&2') {
    # 400 KB, far above the size of a pipe; a reader that waits for the exit first would stop at the time limit.
    Invoke-Case "32-bit PowerShell writes 400 KB $stream" 2 @('COVERAGE ERROR DLLs of 1 32-bit processes', 'full answer') @('FOUND', 'did not answer') { param($w) [IO.File]::WriteAllText("$w\big.cmd", "@echo off`r`nfor /l %%i in (1,1,4000) do echo $('x' * 100) $stream`r`n"); $global:Options.PowerShell32 = "$w\big.cmd"; $global:MockProcesses += New-ShortList $PID 'app' }
}
Invoke-Case 'real 32-bit PowerShell returns a long answer' 0 @('RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) $p = Start-Process32 $w; $global:MockProcesses += @(1..100 | ForEach-Object { New-ShortList $p.Id 'app' }) }
Invoke-Case 'time limit of zero' 2 @('COVERAGE ERROR DLLs of 1 32-bit processes') @('FOUND') { param($w) $global:Options.ChildSeconds = 0; $global:MockProcesses += New-ShortList $PID 'app' }
# Windows system programs that load no kernel32.dll
function New-NativeProcess([string]$Name, [string[]]$Paths) { $p = New-MockProcess $PID $Name $Paths[0] @(); $p.Modules = @($Paths | ForEach-Object { [pscustomobject]@{ FileName = $_ } }); return $p }
foreach ($f in 'C:\Windows\System32\smss.exe', '\SystemRoot\System32\smss.exe', '\??\C:\WINDOWS\system32\csrss.exe') {
    Invoke-Case "native process $f" 0 @('RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) $global:MockProcesses += New-NativeProcess 'x' @($f, 'C:\Windows\SYSTEM32\ntdll.dll') }
}
Invoke-Case 'native process that loaded unbcl.dll' 1 @('FOUND process') @() { param($w) $global:MockProcesses += New-NativeProcess 'smss' @('C:\Windows\System32\smss.exe', 'C:\Windows\SYSTEM32\ntdll.dll', 'C:\x\unbcl.dll') }
foreach ($l in @('C:\x\smss.exe', 'C:\Windows\System32\ntdll.dll'), @('C:\Windows\Temp\smss.exe', 'C:\Windows\System32\ntdll.dll'), @('C:\Windows\System32\smss.exe'), @('C:\Windows\System32\smss.exe', 'C:\Windows\System32\ntdll.dll', 'C:\Windows\System32\wow64.dll'), @('C:\Windows\System32\notepad.exe', 'C:\Windows\System32\ntdll.dll')) {
    Invoke-Case "not a complete native list: $($l -join ', ')" 2 @('COVERAGE ERROR modules of 1 processes') @('FOUND') { param($w) $global:MockProcesses += New-NativeProcess 'smss' $l }
}
# Paths given as parameters
foreach ($pathName in 'PublicRoot', 'StageFolder', 'ServerIdPath', 'SettingsPath', 'UsersRoot', 'CommonStartup', 'WindowsRoot') {
    foreach ($pathValue in '', 'C:\a|b\c') { Invoke-Case "-$pathName '$pathValue'" 2 @('COVERAGE ERROR', 'RESULT incomplete') @('FOUND') { param($w) $global:Options[$pathName] = $pathValue } }
}
Invoke-Case 'empty list of target folders' 2 @('COVERAGE ERROR folder') @('FOUND') { param($w) $global:Options.Folders = @() }
Invoke-Case 'misspelled target folder' 2 @('COVERAGE ERROR folder', 'wwwrot') @('FOUND') { param($w) $global:Options.Folders = @("$w\wwwrot") }
Invoke-Case 'target folder on a drive that does not exist' 2 @('COVERAGE ERROR folder') @('FOUND') { param($w) $global:Options.Folders += "${FreeDrive}:\absent" }
Invoke-Case 'empty target folder value' 2 @('COVERAGE ERROR folder') @('FOUND') { param($w) $global:Options.Folders += '' }
Invoke-Case 'misspelled staging folder' 2 @('COVERAGE ERROR folder', 'Tmp\rb') @('FOUND') { param($w) $global:Options.StageFolder = "$w\Documents\Tmp\rb" }
Invoke-Case 'staging folder below an unreadable folder' 2 @('COVERAGE ERROR folder') @('FOUND') { param($w) $global:Options.StageFolder = "$Unlistable\x\rb" }
Invoke-Case 'misspelled public folder' 2 @('COVERAGE ERROR folder') @('FOUND') { param($w) $global:Options.PublicRoot = "$w\Pubic" }
Invoke-Case 'misspelled folder of an identity file' 2 @('COVERAGE ERROR folder') @('FOUND') { param($w) $global:Options.SettingsPath = "$w\ProgramData\Intle\settings.dat" }
Invoke-Case 'relative target folder with a dropper' 1 @('dropper script name') @('COVERAGE') { param($w) Set-Content "$w\wwwroot\u1a2b3c.ps1" 'x'; Set-Location $w; $global:Options.Folders = @('.\wwwroot') }
Invoke-Case 'missing default folders' 0 @('RESULT no markers found') @('FOUND', 'COVERAGE') { param($w) $env:SystemDrive = $w; $env:SystemRoot = "$w\none"; $env:ProgramData = "$w\none"; $global:Options.Remove('Folders') }
# Signed copies outside the expected Setup folders stay findings and say so
foreach ($f in 'C:\ESD\Windows\sources', 'D:\Win11\sources', 'C:\USMT\amd64') {
    Invoke-Case "signed copies in $f" 1 @('unbcl.dll (Microsoft-signed)', 'next to a Microsoft-signed unbcl.dll') @('CONTEXT process') { param($w) $global:Options.Remove('SetupFolders'); Set-MockSignature 'Valid' $MicrosoftSubject; $global:MockProcesses += New-MockProcess 92 'rollback' "$f\rollback.exe" @("$f\unbcl.dll") }
}
Invoke-Case 'limits of the file and process checks' 0 @('files over 1 MB without the .ps1 extension', 'DLLs of protected Windows processes', 'Startup files other than shortcuts') @() { param($w) }

Write-Output "`nRESULT: $($script:Pass) passed, $($script:Fail) failed"
if ($script:Fail -gt 0) { exit 1 }
exit 0
