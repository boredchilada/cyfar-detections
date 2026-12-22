# Tests for host/paladin-loader-nemesiis.ps1.
# Usage: powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\host\paladin-loader-nemesiis.Tests.ps1
#
# The triage script runs in this process. Live-state cmdlets (Get-CimInstance, Get-Process, Get-ScheduledTask, Get-Item
# for registry keys, Get-DnsClientCache and Get-NetTCPConnection) are replaced with functions that return synthetic
# records, so the test starts no process and creates no registry key, task or service. File checks use a fixture
# folder under this tests\host folder (removed at the end). No malware is used: fixture files hold plain text.
# Exit: 0 when every check passes, 1 otherwise.
param([string]$Script = (Join-Path $PSScriptRoot '..\..\host\paladin-loader-nemesiis.ps1'))
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Script = (Resolve-Path -LiteralPath $Script).Path

$script:Checks = 0
$script:Failed = 0
function Expect([string]$Name, [bool]$Condition, [string]$Detail) {
    $script:Checks++
    if ($Condition) { Write-Output ("{0}=PASS" -f $Name) }
    else { $script:Failed++; Write-Output ("{0}=FAIL {1}" -f $Name, $Detail) }
}

$global:MockProcesses = @(); $global:MockProcessError = $false
$global:MockServices = @(); $global:MockTasks = @(); $global:MockTaskError = $false
$global:MockHosts = @(); $global:MockRegistry = @{}; $global:MockDns = @(); $global:MockConnections = @(); $global:MockNetworkError = $false

function New-Proc([int]$Id, [int]$ParentId, [string]$Name, $Path, $Cmd) {
    [pscustomobject]@{ ProcessId = $Id; ParentProcessId = $ParentId; Name = $Name; ExecutablePath = $Path; CommandLine = $Cmd }
}
function Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName)
    switch ($ClassName) {
        'Win32_Process' { if ($global:MockProcessError) { throw 'Win32_Process query failed' }; $global:MockProcesses }
        'Win32_Service' { $global:MockServices }
        default { throw "unexpected class $ClassName" }
    }
}
function Get-Process {
    [CmdletBinding()] param([string[]]$Name)
    $global:MockHosts
}
# Windows' own task, DNS and connection commands live in modules: they ignore the error setting of the calling script and
# stop it only with -ErrorAction Stop. This stand-in fails in the same way.
New-Module -ScriptBlock { function Write-DeniedFromModule { [CmdletBinding()] param() Write-Error 'Access denied (synthetic)' } } | Import-Module
function Get-ScheduledTask {
    [CmdletBinding()] param()
    if ($global:MockModuleError -eq 'Get-ScheduledTask') { return Write-DeniedFromModule @PSBoundParameters }
    if ($global:MockTaskError) { throw 'Get-ScheduledTask is unavailable' }
    $global:MockTasks
}
function Get-Item {
    [CmdletBinding()] param([string]$LiteralPath)
    if (-not $global:MockRegistry.ContainsKey($LiteralPath)) {
        throw (New-Object System.Management.Automation.ItemNotFoundException ("Cannot find path '{0}' because it does not exist." -f $LiteralPath))
    }
    $values = $global:MockRegistry[$LiteralPath]
    if ($values -is [string]) { throw (New-Object System.UnauthorizedAccessException $values) }
    $o = New-Object psobject
    Add-Member -InputObject $o -MemberType NoteProperty -Name Values -Value $values
    Add-Member -InputObject $o -MemberType ScriptMethod -Name GetValueNames -Value { @($this.Values.Keys) }
    Add-Member -InputObject $o -MemberType ScriptMethod -Name GetValue -Value { param($n) $this.Values[$n] }
    $o
}
function Get-DnsClientCache { [CmdletBinding()] param() if ($global:MockModuleError -eq 'Get-DnsClientCache') { return Write-DeniedFromModule @PSBoundParameters }; if ($global:MockNetworkError) { throw 'DNS client unavailable' }; $global:MockDns }
function Get-NetTCPConnection { [CmdletBinding()] param() if ($global:MockModuleError -eq 'Get-NetTCPConnection') { return Write-DeniedFromModule @PSBoundParameters }; if ($global:MockNetworkError) { throw 'TCP table unavailable' }; $global:MockConnections; if ($global:MockModuleError -eq 'partial') { Write-DeniedFromModule @PSBoundParameters } }

function Reset-Mocks {
    $global:MockProcesses = @(); $global:MockProcessError = $false; $global:MockServices = @(); $global:MockTasks = @()
    $global:MockTaskError = $false; $global:MockHosts = @(); $global:MockRegistry = @{}; $global:MockDns = @()
    $global:MockConnections = @(); $global:MockNetworkError = $false; $global:MockModuleError = ''
}
function Invoke-Triage([hashtable]$Parameters) {
    $writer = New-Object System.IO.StringWriter
    $previous = [Console]::Error
    [Console]::SetError($writer)
    try { $lines = @(& $Script @Parameters); $code = $LASTEXITCODE }
    finally { [Console]::SetError($previous) }
    # INFO lines carry the start and end time; checks below read the FOUND and REVIEW lines.
    $info = @($lines | Where-Object { [string]$_ -like 'INFO *' })
    $out = (@($lines | Where-Object { [string]$_ -notlike 'INFO *' }) | Out-String)
    [pscustomobject]@{ Code = $code; Out = $out; Err = $writer.ToString(); Info = ($info -join "`n") }
}

$work = Join-Path $PSScriptRoot ('_work-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$junctions = @()
try {
    $profiles = Join-Path $work 'Users'
    $progData = Join-Path $work 'ProgramData'
    $progFiles = Join-Path $work 'ProgramFiles'
    $benignLocal = Join-Path $profiles 'clean\AppData\Local'
    New-Item -ItemType Directory -Path (Join-Path $benignLocal 'Vendor\wd'), (Join-Path $benignLocal 'WireGuard'), $progData, $progFiles | Out-Null
    $runKey = 'Registry::HKEY_USERS\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\Run'
    $envKey = 'Registry::HKEY_USERS\S-1-5-21-1-2-3-1001\Environment'
    $uninst = 'HKLM:\Software\Fixture\Uninstall\VaultConnectSvc'
    $base = @{ UserProfileRoots = @($profiles); ProgramDataRoot = $progData; ProgramFilesRoot = $progFiles; RunKeys = @($runKey); EnvironmentKeys = @($envKey); UninstallKey = $uninst }

    # ===== clean run with look-alikes =====
    Set-Content -Path (Join-Path $benignLocal 'Vendor\wd\core.dll') -Value 'x'
    Set-Content -Path (Join-Path $benignLocal 'Vendor\wd\settings.dat') -Value 'x'
    Set-Content -Path (Join-Path $benignLocal 'WireGuard\home.conf') -Value "[Interface]`r`nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=`r`nAddress = 10.0.0.2/32"
    Set-Content -Path (Join-Path $benignLocal 'Vendor\.autostart') -Value 'enabled'
    Reset-Mocks
    $global:MockProcesses = @(
        (New-Proc 300 1 'explorer.exe' 'C:\Windows\explorer.exe' 'C:\Windows\Explorer.EXE'),
        (New-Proc 301 300 'rundll32.exe' 'C:\Windows\System32\rundll32.exe' 'rundll32.exe shell32.dll,Control_RunDLL desk.cpl'),
        (New-Proc 302 300 'rundll32.exe' 'C:\Windows\System32\rundll32.exe' 'rundll32.exe "C:\Program Files\Vendor\wd\helper.dll",Start')
    )
    $global:MockServices = @([pscustomobject]@{ Name = 'Schedule'; PathName = 'C:\Windows\system32\svchost.exe -k netsvcs -p' })
    $global:MockTasks = @([pscustomobject]@{ TaskName = 'GoogleUpdateTaskMachineCore'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\Program Files (x86)\Google\Update\GoogleUpdate.exe'; Arguments = '/c' }) })
    $global:MockHosts = @([pscustomobject]@{ Id = 300; ProcessName = 'explorer'; Modules = @([pscustomobject]@{ ModuleName = 'shell32.dll'; FileName = 'C:\Windows\System32\shell32.dll' }) })
    $global:MockRegistry = @{ $runKey = @{ OneDrive = '"C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background' }; $envKey = @{ TEMP = 'C:\Temp' } }
    $global:MockDns = @([pscustomobject]@{ Entry = 'www.example.com'; Data = '203.0.113.5' }, [pscustomobject]@{ Entry = 'sslip.io'; Data = '203.0.113.6' })
    $global:MockConnections = @([pscustomobject]@{ RemoteAddress = '203.0.113.5'; RemotePort = 443; OwningProcess = 300 })
    $r = Invoke-Triage $base
    Expect 'clean_run' (($r.Code -eq 0) -and ($r.Out.Trim() -eq '') -and ($r.Err.Trim() -eq '')) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)
    Expect 'timing_lines' (($r.Info -match '(?m)^INFO start=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') -and ($r.Info -match '(?m)^INFO end=\S+ elapsed=[\d.]+s$')) $r.Info

    # ===== no recursive AppData walk: only <install folder>\wd, .autostart and <install name>.conf are read =====
    # Markers one level deeper than an install folder are out of scope by design (the walk made real-host runs too
    # slow); finding them here would mean the script is walking AppData again.
    $deep = Join-Path $benignLocal 'Vendor\cache'
    New-Item -ItemType Directory -Path (Join-Path $deep 'wd') | Out-Null
    Set-Content -Path (Join-Path $deep 'wd\wdcore-fa432b5a.dll') -Value 'fixture'
    Set-Content -Path (Join-Path $deep 'cache.conf') -Value "[Interface]`r`nPrivateKey = 00000000-1111-4222-8333-444444444444"
    Set-Content -Path (Join-Path $deep '.autostart') -Value 'wdmodule,wdrun,wdshell,watchdog'
    Reset-Mocks
    $r = Invoke-Triage $base
    Expect 'no_recursive_appdata_walk' (($r.Code -eq 0) -and ($r.Out.Trim() -eq '') -and ($r.Err.Trim() -eq '')) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)
    Remove-Item -LiteralPath $deep -Recurse -Force

    # ===== real-host layout: legacy profile junctions and COM handler task actions (first real-host run) =====
    # AppData\Local\Application Data, History and Temporary Internet Files are junctions that deny listing, and
    # "Default User" is a junction to another profile. Dangling junctions reproduce the listing error; the script must
    # not follow any of them and must not report a coverage error.
    foreach ($name in @('Application Data', 'History', 'Temporary Internet Files')) {
        $target = Join-Path $work ('gone-' + $name.Replace(' ', ''))
        New-Item -ItemType Directory -Path $target | Out-Null
        New-Item -ItemType Junction -Path (Join-Path $benignLocal $name) -Target $target | Out-Null
        Remove-Item -LiteralPath $target -Recurse -Force
        $junctions += (Join-Path $benignLocal $name)
    }
    New-Item -ItemType Junction -Path (Join-Path $profiles 'Default User') -Target (Join-Path $profiles 'clean') | Out-Null
    $junctions += (Join-Path $profiles 'Default User')
    Reset-Mocks
    $comAction = [pscustomobject]@{ Id = $null; ClassId = '{A6BA00FE-40E8-477C-B713-C64A14F18ADB}'; Data = '' }
    $global:MockTasks = @(
        [pscustomobject]@{ TaskName = 'MsCtfMonitor'; TaskPath = '\Microsoft\Windows\TextServicesFramework\'; Actions = @($comAction) },
        [pscustomobject]@{ TaskName = 'GoogleUpdateTaskMachineCore'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\Program Files (x86)\Google\Update\GoogleUpdate.exe'; Arguments = '/c' }) }
    )
    $r = Invoke-Triage $base
    Expect 'real_host_junctions_and_com_tasks_clean' (($r.Code -eq 0) -and ($r.Out.Trim() -eq '') -and ($r.Err.Trim() -eq '')) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)
    $global:MockTasks = @([pscustomobject]@{ TaskName = 'SecureLinkUpdateCoreM'; TaskPath = '\'; Actions = @($comAction) })
    $r = Invoke-Triage $base
    Expect 'com_handler_task_named_like_build' (($r.Code -eq 1) -and ($r.Out -match 'FOUND TASK name=\\SecureLinkUpdateCoreM action=com=\{A6BA00FE') -and ($r.Err.Trim() -eq '')) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)
    foreach ($j in $junctions) { [System.IO.Directory]::Delete($j) }
    $junctions = @()

    # ===== EXE build installed (VaultConnect) =====
    $vlocal = Join-Path $profiles 'svc_web\AppData\Local\VaultConnectVPNClient'
    New-Item -ItemType Directory -Path (Join-Path $vlocal 'wd'), (Join-Path $progFiles 'VaultConnectVPNClient') | Out-Null
    Set-Content -Path (Join-Path $vlocal 'wd\wdcore-fa432b5a.dll') -Value 'fixture'
    Set-Content -Path (Join-Path $vlocal 'wd\wdcore-fa432b5a.dat') -Value '"C:\Program Files\VaultConnectVPNClient\VaultConnectSvc.exe"'
    Set-Content -Path (Join-Path $vlocal 'wd\owner') -Value 'wdcore-fa432b5a'
    Set-Content -Path (Join-Path $vlocal '.autostart') -Value 'wdmodule,wdrun,wdshell,watchdog|e00127860c1142e420388eb8'
    Set-Content -Path (Join-Path $vlocal 'VaultConnectVPNClient.conf') -Value "# BuildID = e00127860c1142e420388eb8`r`n[Interface]`r`nPrivateKey = 00000000-1111-4222-8333-444444444444`r`n[Peer]`r`nPublicKey = 0000"
    Set-Content -Path (Join-Path $progFiles 'VaultConnectVPNClient\VaultConnectSvc.exe') -Value 'fixture'
    Reset-Mocks
    $global:MockProcesses = @(
        (New-Proc 4100 600 'VaultConnectSvc.exe' 'C:\Program Files\VaultConnectVPNClient\VaultConnectSvc.exe' '"C:\Program Files\VaultConnectVPNClient\VaultConnectSvc.exe"'),
        (New-Proc 4200 4100 'rundll32.exe' 'C:\Windows\System32\rundll32.exe' 'C:\Windows\System32\rundll32.exe C:\Users\svc_web\AppData\Local\VaultConnectVPNClient\wd\wdcore-fa432b5a.dll,Start')
    )
    $global:MockServices = @([pscustomobject]@{ Name = 'VaultConnectSvc'; PathName = '"C:\Program Files\VaultConnectVPNClient\VaultConnectSvc.exe"' })
    $global:MockTasks = @(
        [pscustomobject]@{ TaskName = 'VaultConnectVPNClientUpdateCore'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\Program Files\VaultConnectVPNClient\VaultConnectSvc.exe'; Arguments = '' }) },
        [pscustomobject]@{ TaskName = 'VaultConnectVPNClientUpdateCoreM'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'rundll32.exe'; Arguments = '"C:\Users\svc_web\AppData\Local\VaultConnectVPNClient\wd\wdcore-fa432b5a.dll",Start' }) }
    )
    $global:MockHosts = @([pscustomobject]@{ Id = 4300; ProcessName = 'sihost'; Modules = @([pscustomobject]@{ ModuleName = 'wdcore-fa432b5a.dll'; FileName = 'C:\Users\svc_web\AppData\Local\VaultConnectVPNClient\wd\wdcore-fa432b5a.dll' }) })
    $global:MockRegistry = @{ $runKey = @{ VaultConnectVPNClientM = 'rundll32.exe "C:\Users\svc_web\AppData\Local\VaultConnectVPNClient\wd\wdcore-fa432b5a.dll",Start' }; $envKey = @{ VaultConnectVPNClientM = '1' }; $uninst = @{ DisplayName = 'VaultConnect VPN Client' } }
    $global:MockDns = @([pscustomobject]@{ Entry = 'paladin-panel.global.ssl.fastly.net'; Data = '151.101.1.194' }, [pscustomobject]@{ Entry = 'base-rpc.publicnode.com'; Data = '104.20.24.117' })
    $global:MockConnections = @([pscustomobject]@{ RemoteAddress = '192.162.199.220'; RemotePort = 3011; OwningProcess = 4100 })
    $r = Invoke-Triage $base
    $expectTags = @('WATCHDOG-OR-DLL-PROCESS', 'EXE-BUILD-PROCESS', 'AGENT-MODULE', 'SERVICE', 'TASK name=\VaultConnectVPNClientUpdateCore ', 'TASK name=\VaultConnectVPNClientUpdateCoreM', 'RUN-VALUE', 'ENVIRONMENT-VALUE', 'UNINSTALL-ENTRY', 'WATCHDOG-FILE', 'PERSISTENCE-PLAN-FILE', 'CREDENTIAL-CONF', 'BUILD-INSTALL', 'DNS-CACHE', 'C2-CONNECTION')
    $missing = @($expectTags | Where-Object { -not $r.Out.Contains($_) })
    Expect 'exe_build_findings' (($r.Code -eq 1) -and ($missing.Count -eq 0)) ("exit={0} missing={1}`nout={2}" -f $r.Code, ($missing -join ','), $r.Out)
    Expect 'exe_build_watchdog_files' (([regex]::Matches($r.Out, 'FOUND WATCHDOG-FILE')).Count -eq 3) $r.Out
    Expect 'base_rpc_is_review_not_finding' ($r.Out -match 'REVIEW BASE-RPC-LOOKUP' -and $r.Out -notmatch 'FOUND DNS-CACHE entry=base-rpc') $r.Out

    # ===== DLL build (SecureLink) started through WMI =====
    Remove-Item -LiteralPath (Join-Path $profiles 'svc_web') -Recurse -Force
    Remove-Item -LiteralPath (Join-Path $progFiles 'VaultConnectVPNClient') -Recurse -Force
    $slocal = Join-Path $profiles 'app_pool\AppData\Local\SecureLink\wd'
    New-Item -ItemType Directory -Path $slocal | Out-Null
    Set-Content -Path (Join-Path $slocal 'wdcore-fa432b5a.dll') -Value 'fixture'
    Set-Content -Path (Join-Path $progData 'wdcore.dll') -Value 'fixture'
    Reset-Mocks
    $global:MockProcesses = @((New-Proc 1932 880 'rundll32.exe' 'C:\Windows\System32\rundll32.exe' 'rundll32 C:\ProgramData\wdcore.dll,Start'))
    $global:MockRegistry = @{ $runKey = @{ SecureLinkM = 'rundll32.exe "C:\Users\app_pool\AppData\Local\SecureLink\wd\wdcore-fa432b5a.dll",Start' } }
    $global:MockDns = @([pscustomobject]@{ Entry = '192.162.199.220.sslip.io'; Data = '192.162.199.220' })
    $r = Invoke-Triage $base
    $expectTags = @('WATCHDOG-OR-DLL-PROCESS', 'RUN-VALUE', 'name=SecureLinkM', 'WATCHDOG-FILE', 'PROGRAMDATA-DROP', 'DNS-CACHE entry=192.162.199.220.sslip.io')
    $missing = @($expectTags | Where-Object { -not $r.Out.Contains($_) })
    Expect 'dll_build_findings' (($r.Code -eq 1) -and ($missing.Count -eq 0)) ("exit={0} missing={1}`nout={2}" -f $r.Code, ($missing -join ','), $r.Out)

    # ===== DLL build installed under Program Files\SecureLink (recorded layout), hosted in explorer.exe =====
    Remove-Item -LiteralPath (Join-Path $profiles 'app_pool') -Recurse -Force
    Remove-Item -LiteralPath (Join-Path $progData 'wdcore.dll') -Force
    New-Item -ItemType Directory -Path (Join-Path $progFiles 'SecureLink') | Out-Null
    Set-Content -Path (Join-Path $progFiles 'SecureLink\SecureLink.dll') -Value 'fixture'
    Reset-Mocks
    $slCmd = 'rundll32.exe "C:\Program Files\SecureLink\SecureLink.dll",Start'
    $global:MockTasks = @(
        [pscustomobject]@{ TaskName = 'SecureLinkUpdateCore'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'rundll32.exe'; Arguments = '"C:\Program Files\SecureLink\SecureLink.dll",Start' }) },
        [pscustomobject]@{ TaskName = 'SecureLinkUpdateCoreM'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\Windows\System32\cmd.exe'; Arguments = '/c exit' }) }
    )
    $global:MockHosts = @(
        [pscustomobject]@{ Id = 4100; ProcessName = 'explorer'; Modules = @([pscustomobject]@{ ModuleName = 'SecureLink.dll'; FileName = 'C:\Program Files\SecureLink\SecureLink.dll' }) },
        [pscustomobject]@{ Id = 4200; ProcessName = 'dllhost'; Modules = @([pscustomobject]@{ ModuleName = 'wdcore-1a2b3c4d.dll'; FileName = 'C:\Users\app_pool\AppData\Local\SecureLink\wd\wdcore-1a2b3c4d.dll' }) }
    )
    $global:MockRegistry = @{ $runKey = @{ SecureLinkM = $slCmd }; $envKey = @{ SecureLinkM = $slCmd } }
    $r = Invoke-Triage $base
    $expectTags = @('TASK name=\SecureLinkUpdateCore ', 'TASK name=\SecureLinkUpdateCoreM', 'AGENT-MODULE pid=4100 name=explorer', 'AGENT-MODULE pid=4200 name=dllhost', 'RUN-VALUE', 'ENVIRONMENT-VALUE', 'BUILD-INSTALL path=')
    $missing = @($expectTags | Where-Object { -not $r.Out.Contains($_) })
    Expect 'dll_build_program_files_install' (($r.Code -eq 1) -and ($missing.Count -eq 0) -and ($r.Out -match 'SecureLink\\SecureLink\.dll')) ("exit={0} missing={1}`nout={2}" -f $r.Code, ($missing -join ','), $r.Out)

    # ===== a third build under another install name: content match on Environment, review lines elsewhere =====
    Remove-Item -LiteralPath (Join-Path $progFiles 'SecureLink') -Recurse -Force
    Reset-Mocks
    $nbCmd = 'rundll32.exe "C:\Users\x\AppData\Local\NovaRoute\wd\core.dll",Start'
    $global:MockTasks = @([pscustomobject]@{ TaskName = 'NovaRouteUpdateCoreM'; TaskPath = '\'; Actions = @([pscustomobject]@{ Execute = 'C:\Users\x\AppData\Local\NovaRoute\nr.exe'; Arguments = '' }) })
    $global:MockRegistry = @{ $runKey = @{ NovaRouteM = $nbCmd }; $envKey = @{ NovaRouteM = $nbCmd; Path = 'C:\Windows\system32;C:\Windows' } }
    $r = Invoke-Triage $base
    Expect 'renamed_build_environment_by_content' (($r.Code -eq 1) -and ($r.Out -match 'FOUND ENVIRONMENT-VALUE .*name=NovaRouteM') -and ($r.Out -match 'REVIEW RUN-VALUE-START .*name=NovaRouteM') -and ($r.Out -match 'REVIEW TASK-NAME-PATTERN name=\\NovaRouteUpdateCoreM') -and ($r.Out -notmatch 'name=Path')) ("exit={0}`nout={1}" -f $r.Code, $r.Out)

    # ===== coverage errors: exit 2 without findings, and never hide a finding =====
    Reset-Mocks
    $global:MockProcessError = $true; $global:MockTaskError = $true; $global:MockNetworkError = $true
    $global:MockRegistry = @{ $runKey = 'Access is denied.' }
    $r = Invoke-Triage $base
    Expect 'incomplete_exit_2' (($r.Code -eq 2) -and ($r.Out.Trim() -eq '') -and ($r.Err -match 'process inventory unavailable') -and ($r.Err -match 'scheduled tasks unavailable') -and ($r.Err -match 'registry key unreadable') -and ($r.Err -match 'DNS cache unavailable')) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)
    Reset-Mocks
    $global:MockProcessError = $true
    $global:MockRegistry = @{ $runKey = @{ SecureLinkM = 'rundll32.exe "C:\x\SecureLink\wd\wdcore-fa432b5a.dll",Start' } }
    $r = Invoke-Triage $base
    Expect 'finding_wins_over_error' (($r.Code -eq 1) -and ($r.Out -match 'FOUND RUN-VALUE') -and ($r.Err -match 'process inventory unavailable')) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)

    # ===== a Windows command that fails is a coverage error, also when the script is started from a prompt =====
    $setting = $global:ErrorActionPreference
    foreach ($c in @(@('Get-ScheduledTask', 'scheduled tasks unavailable'), @('Get-DnsClientCache', 'DNS cache unavailable'), @('Get-NetTCPConnection', 'TCP connections unavailable'))) {
        Reset-Mocks
        $global:MockModuleError = $c[0]; $global:ErrorActionPreference = 'Continue'
        try { $r = Invoke-Triage $base 2>$null } finally { $global:ErrorActionPreference = $setting }
        Expect "denied_$($c[0])" (($r.Code -eq 2) -and ($r.Err -match $c[1])) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)
    }

    # ===== an error after part of a list keeps the rows that were read =====
    Reset-Mocks
    $global:MockConnections = @([pscustomobject]@{ RemoteAddress = '192.162.199.220'; RemotePort = 443; OwningProcess = 77 })
    $global:MockModuleError = 'partial'
    $r = Invoke-Triage $base 2>$null
    Expect 'partial_list_keeps_finding' (($r.Code -eq 1) -and ($r.Out -match 'FOUND C2-CONNECTION') -and ($r.Err -match 'TCP connections unavailable')) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)

    # ===== a denied install folder is a coverage error =====
    Reset-Mocks
    $deniedUsers = Join-Path $work 'DeniedUsers'
    $install = Join-Path $deniedUsers 'a\AppData\Local\SecureLink'
    New-Item -ItemType Directory -Path (Join-Path $install 'wd') | Out-Null
    $p = $base.Clone(); $p.UserProfileRoots = @($deniedUsers)
    $r = Invoke-Triage $p
    Expect 'empty_install_folder_is_quiet' (($r.Code -eq 0) -and ($r.Err.Trim() -eq '')) ("exit={0}`nerr={1}" -f $r.Code, $r.Err)
    # Loaded by path: Windows PowerShell started from PowerShell 7 can find the wrong copy of this module.
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Security" -ErrorAction SilentlyContinue
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, 'ReadAndExecute', 'ContainerInherit, ObjectInherit', 'None', 'Deny')
    $acl = Get-Acl -LiteralPath $install; $acl.AddAccessRule($rule); Set-Acl -LiteralPath $install -AclObject $acl
    try { $r = Invoke-Triage $p } finally { [void]$acl.RemoveAccessRule($rule); Set-Acl -LiteralPath $install -AclObject $acl }
    Expect 'denied_install_folder' (($r.Code -eq 2) -and ($r.Err -match 'folder unreadable .*SecureLink')) ("exit={0}`nout={1}`nerr={2}" -f $r.Code, $r.Out, $r.Err)

    # ===== -SkipNetwork leaves the network checks out =====
    Reset-Mocks
    $global:MockNetworkError = $true
    $p = $base.Clone(); $p.SkipNetwork = $true
    $r = Invoke-Triage $p
    Expect 'skip_network_clean' (($r.Code -eq 0) -and ($r.Err.Trim() -eq '')) ("exit={0}`nerr={1}" -f $r.Code, $r.Err)
} finally {
    foreach ($j in $junctions) { try { [System.IO.Directory]::Delete($j) } catch { } }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}

Write-Output ("RESULT: {0} checks, {1} failed" -f $script:Checks, $script:Failed)
if ($script:Failed -gt 0) { exit 1 }
exit 0
