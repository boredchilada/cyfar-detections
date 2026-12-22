# Tests for host/protokol-client-nemesiis.ps1. Runs the triage script in this process with Get-CimInstance and
# Get-ItemProperty replaced by functions that return synthetic records, so no process, service or registry value
# is created. File and hive checks use a short-lived fixture folder under tests/host/_work-<guid>/.
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\host\protokol-client-nemesiis.Tests.ps1
#   pwsh -NoProfile -File tests\host\protokol-client-nemesiis.Tests.ps1
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Script = Join-Path $PSScriptRoot '..\..\host\protokol-client-nemesiis.ps1'
$Wallet = '47o37bB2p9FPyHzRUPhMFiQ1XMwCGP4bLKNtm6AhtivdZfN1u6Ngqh9J9Vt5LwrjuJ6GhR3rt3KbneusHVyKN6eE25UgMAG'
$PoolSid = 'S-1-5-82-1036420768-1044797643-1061213386-2937092688-4282445334'
$PoolRun = "Registry::HKEY_USERS\$PoolSid\Software\Microsoft\Windows\CurrentVersion\Run"
$script:Pass = 0; $script:Fail = 0

$global:MockServices = @(); $global:MockDrivers = @(); $global:MockProcesses = @(); $global:MockRun = @{}; $global:CimThrows = $false; $global:HiveLock = $null
function global:Get-CimInstance {
    param([string]$ClassName)
    if ($global:CimThrows) { throw 'Access denied (synthetic)' }
    if ($ClassName -eq 'Win32_Service') { return $global:MockServices }
    if ($ClassName -eq 'Win32_SystemDriver') { return $global:MockDrivers }
    return $global:MockProcesses
}
function global:Get-ItemProperty {
    param([string]$LiteralPath)
    if ($global:MockRun.ContainsKey($LiteralPath)) { return $global:MockRun[$LiteralPath] }
    throw (New-Object System.Management.Automation.ItemNotFoundException "missing $LiteralPath")
}

function New-Work {
    $w = Join-Path $PSScriptRoot ('_work-' + [guid]::NewGuid().ToString('N'))
    foreach ($d in 'ProgramData', 'WinTemp', 'Users\svc\AppData\Local\Temp', 'Users\DefaultAppPool\AppData\Local\Temp', 'Users\Public') {
        New-Item -ItemType Directory -Path (Join-Path $w $d) -Force | Out-Null
    }
    return $w
}
function Reset-Mocks {
    $global:MockServices = @([pscustomobject]@{ Name = 'W3SVC'; PathName = 'C:\Windows\system32\svchost.exe -k iissvcs' })
    $global:MockDrivers = @([pscustomobject]@{ Name = 'HTTP'; PathName = 'C:\Windows\system32\drivers\HTTP.sys' })
    $global:MockProcesses = @([pscustomobject]@{ ProcessId = 4242; Name = 'w3wp.exe'; CommandLine = 'c:\windows\system32\inetsrv\w3wp.exe -ap "DefaultAppPool"' })
    $global:MockRun = @{ 'HKLM:\Run' = [pscustomobject]@{ SecurityHealth = 'C:\Windows\system32\SecurityHealthSystray.exe'; PSPath = 'x' } }
    $global:CimThrows = $false
}
function Write-Hive([string]$Path, [string]$Text) {
    [IO.File]::WriteAllBytes($Path, ([byte[]](0x72, 0x65, 0x67, 0x66) + [Text.Encoding]::Unicode.GetBytes($Text)))
}
function Invoke-Case([string]$Name, [int]$Expect, [string]$MustContain, [scriptblock]$Setup) {
    $w = New-Work; Reset-Mocks
    try {
        & $Setup $w
        $out = & $Script -Folders @((Join-Path $w 'ProgramData'), (Join-Path $w 'WinTemp'), (Join-Path $w 'Users\Public')) -UsersRoot (Join-Path $w 'Users') -MachineRunKeys @('HKLM:\Run') -UserSids @($PoolSid) 2>&1
        $code = $LASTEXITCODE
        $text = ($out | Out-String)
        $ok = ($code -eq $Expect) -and (-not $MustContain -or $text -like "*$MustContain*")
        if ($ok) { $script:Pass++; Write-Output "  [PASS] $Name (exit $code)" }
        else { $script:Fail++; Write-Output "  [FAIL] $Name (exit $code, expected $Expect)"; Write-Output $text }
    } finally {
        if ($global:HiveLock) { $global:HiveLock.Dispose(); $global:HiveLock = $null }
        Remove-Item -LiteralPath $w -Recurse -Force
    }
}

Invoke-Case 'clean host' 0 'RESULT clean' { param($w) }
Invoke-Case 'installed copy in ProgramData' 1 'protokol-client.exe' { param($w) Set-Content (Join-Path $w 'ProgramData\protokol-client.exe') 'x' }
Invoke-Case 'miner config with the wallet in a user temp folder' 1 'FOUND wallet' { param($w) Set-Content (Join-Path $w 'Users\svc\AppData\Local\Temp\pk-c.json') ('{"user":"' + $Wallet + '"}') }
Invoke-Case 'Defender read-back file in Windows Temp' 1 'dd1.txt' { param($w) Set-Content (Join-Path $w 'WinTemp\dd1.txt') 'RTP=True' }
Invoke-Case 'lock file in the Public folder' 1 'protokol.lock' { param($w) Set-Content (Join-Path $w 'Users\Public\protokol.lock') '' }
Invoke-Case 'lock file in the ProgramData\protokol folder' 1 'state file' { param($w) New-Item -ItemType Directory (Join-Path $w 'ProgramData\protokol') | Out-Null; Set-Content (Join-Path $w 'ProgramData\protokol\protokol.lock') 'x' }
Invoke-Case 'peer_cache directly in ProgramData' 1 'state file' { param($w) Set-Content (Join-Path $w 'ProgramData\peer_cache') 'x' }
Invoke-Case 'WinRing0x64.sys in a user temp folder' 1 'WinRing0x64.sys' { param($w) Set-Content (Join-Path $w 'Users\svc\AppData\Local\Temp\WinRing0x64.sys') 'x' }
Invoke-Case 'WinRing0 driver service registered by the miner' 1 'FOUND driver service WinRing0_1_2_0' { param($w) $global:MockDrivers += [pscustomobject]@{ Name = 'WinRing0_1_2_0'; PathName = 'C:\Users\svc\AppData\Local\Temp\WinRing0x64.sys' } }
Invoke-Case 'WinRing0 driver from a hardware monitor is context only' 0 'CONTEXT driver service WinRing0_1_2_0' { param($w) $global:MockDrivers += [pscustomobject]@{ Name = 'WinRing0_1_2_0'; PathName = '\??\C:\Program Files\HWMonitor\WinRing0x64.sys' } }
Invoke-Case 'state folder ProgramData\protokol with peer_cache' 1 'state file' { param($w) New-Item -ItemType Directory (Join-Path $w 'ProgramData\protokol') | Out-Null; Set-Content (Join-Path $w 'ProgramData\protokol\peer_cache') 'x' }
Invoke-Case 'device_sig.key in the state folder' 1 'device_sig.key' { param($w) New-Item -ItemType Directory (Join-Path $w 'ProgramData\protokol') | Out-Null; Set-Content (Join-Path $w 'ProgramData\protokol\device_sig.key') 'x' }
Invoke-Case 'stager drop name (8 hex digits) in Windows Temp' 1 'stager-style file' { param($w) Set-Content (Join-Path $w 'WinTemp\5e6f7a8b.exe') 'x' }
Invoke-Case 'stager drop name in the app pool temp folder' 1 '1a2b3c4d.exe' { param($w) Set-Content (Join-Path $w 'Users\DefaultAppPool\AppData\Local\Temp\1a2b3c4d.exe') 'x' }
Invoke-Case 'self-copy backup <name>.exe.old' 1 'self-copy backup' { param($w) Set-Content (Join-Path $w 'Users\svc\AppData\Local\Temp\6af3f4e1.exe.old') 'x' }
Invoke-Case 'Run value named protokol in the app pool identity hive' 1 'Run value Registry::HKEY_USERS' { param($w) $global:MockRun[$PoolRun] = [pscustomobject]@{ protokol = 'C:\ProgramData\protokol-client.exe' } }
Invoke-Case 'HKLM Run value with another name pointing at the binary' 1 'Run value HKLM:\Run\upd' { param($w) $global:MockRun['HKLM:\Run'] = [pscustomobject]@{ upd = '"C:\Windows\Temp\protokol-client.exe" --daemon' } }
Invoke-Case 'unloaded hive naming the binary' 1 'unloaded hive' { param($w) Write-Hive (Join-Path $w 'Users\DefaultAppPool\NTUSER.DAT') 'protokol C:\ProgramData\protokol-client.exe --daemon' }
Invoke-Case 'loaded (locked) hive is skipped; HKEY_USERS covers it' 0 'RESULT clean' { param($w) $h = Join-Path $w 'Users\svc\NTUSER.DAT'; Write-Hive $h 'protokol-client.exe'; $global:HiveLock = [IO.File]::Open($h, 'Open', 'Read', 'None') }
Invoke-Case 'service named protokol service' 1 'service protokol service' { param($w) $global:MockServices += [pscustomobject]@{ Name = 'protokol service'; PathName = 'C:\ProgramData\protokol-client.exe --run-service' } }
Invoke-Case 'running pk-r.exe miner' 1 'process 77 pk-r.exe' { param($w) $global:MockProcesses += [pscustomobject]@{ ProcessId = 77; Name = 'pk-r.exe'; CommandLine = 'C:\Windows\Temp\/pk-r.exe --config C:\Windows\Temp\/pk-c.json --threads=4' } }
Invoke-Case 'service, driver and process lists unreadable, nothing found' 2 'COVERAGE ERROR driver services' { param($w) $global:CimThrows = $true }
Invoke-Case 'unreadable lists do not hide a file finding' 1 'coverage_errors=3' { param($w) $global:CimThrows = $true; Set-Content (Join-Path $w 'ProgramData\pk-r.exe') 'x' }
Invoke-Case 'look-alike names stay quiet' 0 'RESULT clean' {
    param($w)
    Set-Content (Join-Path $w 'ProgramData\protokol-de.json') 'x'
    Set-Content (Join-Path $w 'WinTemp\pk-c.json.bak') 'x'
    Set-Content (Join-Path $w 'WinTemp\abcdefgh.exe') 'x'
    Set-Content (Join-Path $w 'WinTemp\5e6f7a8ba.exe') 'x'
    Set-Content (Join-Path $w 'WinTemp\device_id') 'x'
    Set-Content (Join-Path $w 'WinTemp\protokol.single') 'x'
    Write-Hive (Join-Path $w 'Users\svc\NTUSER.DAT') 'C:\Program Files\App\app.exe'
}

Remove-Item Function:\global:Get-CimInstance, Function:\global:Get-ItemProperty
Write-Output "`nRESULT: $($script:Pass) passed, $($script:Fail) failed"
if ($script:Fail) { exit 1 } else { exit 0 }
