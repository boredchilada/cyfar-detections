# Tests for host/stagerunner-nemesiis.ps1.
# Usage: powershell.exe -NoProfile -ExecutionPolicy Bypass -File tests\host\stagerunner-nemesiis.Tests.ps1
#
# The triage script runs in this process. Get-CimInstance and Get-WinEvent are replaced with functions
# that return synthetic records, so most tests read no live state. File checks use a fixture
# folder under this tests\host folder (removed at the end). No malware is used: fixture files hold plain text.
# One test runs the real ASP.NET runtime: it compiles an empty IHttpModule named PersistMod and serves a page with it.
# Exit: 0 when every check passes, 1 otherwise.
param([string]$Script = (Join-Path $PSScriptRoot '..\..\host\stagerunner-nemesiis.ps1'))
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$Script = (Resolve-Path -LiteralPath $Script).Path
$script:Checks = 0; $script:Failed = 0
function Expect([string]$Name, [bool]$Condition, $Run) {
    $script:Checks++
    if ($Condition) { Write-Output "$Name=PASS" }
    else { $script:Failed++; Write-Output ("{0}=FAIL exit={1}`nout={2}`nerr={3}" -f $Name, $Run.Code, $Run.Out, $Run.Err) }
}
$global:MockProcs = @(); $global:MockEvents = @(); $global:MockFail = ''
function Get-CimInstance { [CmdletBinding()] param([string]$ClassName) if ($global:MockFail -eq 'cim') { throw 'query failed' }; $global:MockProcs }
function Get-WinEvent {
    [CmdletBinding()] param([hashtable]$FilterHashtable, [int]$MaxEvents)
    if ($global:MockFail -eq 'log') { throw 'access denied' }
    if ($global:MockEvents.Count -eq 0) { Write-Error -Message 'No events were found' -ErrorId 'NoMatchingEventsFound' -ErrorAction Stop }
    $global:MockEvents
}
# Fails the call numbered MockFailXml that creates an XML document, to raise an error the script does not expect.
$global:MockFailXml = 0; $global:MockXmlCalls = 0
function New-Object {
    [CmdletBinding()] param([Parameter(Position = 0)][string]$TypeName, [Parameter(Position = 1)][object[]]$ArgumentList)
    if ($TypeName -eq 'System.Xml.XmlDocument') { $global:MockXmlCalls++; if ($global:MockXmlCalls -eq $global:MockFailXml) { throw 'unexpected test error' } }
    if ($null -eq $ArgumentList) { Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName }
    else { Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName -ArgumentList $ArgumentList }
}
function Reset-Mocks { $global:MockFailXml = 0; $global:MockXmlCalls = 0; $global:MockProcs = @((Proc 4 'System' $null)); $global:MockEvents = @(); $global:MockFail = '' }
function Proc([int]$Id, [string]$Name, $Path, [string]$CommandLine = '') { [pscustomobject]@{ ProcessId = $Id; ParentProcessId = 1; Name = $Name; ExecutablePath = $Path; CommandLine = $CommandLine } }
function Run([hashtable]$P) {
    $writer = New-Object System.IO.StringWriter; $previous = [Console]::Error
    [Console]::SetError($writer)
    $lines = @()
    try { & $Script @P | ForEach-Object { $lines += $_ }; $code = $LASTEXITCODE }
    catch { $code = 1; $writer.WriteLine("UNHANDLED: $($_.Exception.Message)") }   # powershell.exe -File also ends with 1
    finally { [Console]::SetError($previous) }
    [pscustomobject]@{ Code = $code; Out = ($lines -join "`n"); Err = $writer.ToString() }
}
# Runs the script while listing $Folder is denied to this user. This uses .NET, not icacls.exe: a security product can stop
# icacls.exe when PowerShell starts it, and the deny rule then stays.
function Run-WithoutListing([string]$Folder, [hashtable]$P) {
    $info = New-Object System.IO.DirectoryInfo $Folder
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule @([System.Security.Principal.WindowsIdentity]::GetCurrent().User, 'ListDirectory', 'Deny')
    $core = $null -eq $info.GetType().GetMethod('GetAccessControl', [Type[]]@())   # PowerShell 7 has these as extension methods
    $acl = if ($core) { [System.IO.FileSystemAclExtensions]::GetAccessControl($info) } else { $info.GetAccessControl() }
    $acl.AddAccessRule($rule)
    if ($core) { [System.IO.FileSystemAclExtensions]::SetAccessControl($info, $acl) } else { $info.SetAccessControl($acl) }
    try { Run $P }
    finally {
        [void]$acl.RemoveAccessRule($rule)
        if ($core) { [System.IO.FileSystemAclExtensions]::SetAccessControl($info, $acl) } else { $info.SetAccessControl($acl) }
    }
}
function Put([string]$Path, $Content) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Path) | Out-Null
    if ($Content -is [byte[]]) { [System.IO.File]::WriteAllBytes($Path, $Content) } else { [System.IO.File]::WriteAllText($Path, $Content) }
}
$installed = "<?xml version=`"1.0`" encoding=`"UTF-8`"?>`r`n<configuration>`r`n  <system.webServer>`r`n    <modules><add name=`"PersistMod`" type=`"PersistMod, PersistMod`" /></modules>`r`n  </system.webServer>`r`n</configuration>`r`n"
$normal = '<configuration><connectionStrings><add name="db" connectionString="x" /></connectionStrings><system.webServer><modules><add name="UrlRewriter" type="Vendor.Rewriter, Vendor" /></modules></system.webServer></configuration>'
$u = [System.Text.Encoding]::Unicode
$work = Join-Path $PSScriptRoot ('_work-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
$locks = @()
try {
    $site1 = Join-Path $work 'wwwroot'; $site2 = Join-Path $work 'sites\shop'; $fw = Join-Path $work 'Microsoft.NET'
    $iis = Join-Path $work 'applicationHost.config'
    $v4 = Join-Path $fw 'Framework64\v4.0.30319'; $stage = Join-Path $v4 'Temporary ASP.NET Files\stage'
    $env:P4TEST = $work
    $iisText = '<configuration><system.applicationHost><sites><site name="Default"><application path="/"><virtualDirectory path="/" physicalPath="%P4TEST%\wwwroot" /></application></site><site name="Shop"><application path="/"><virtualDirectory path="/" physicalPath="' + $site2 + '" /></application></site></sites></system.applicationHost></configuration>'
    Put $iis $iisText
    Put (Join-Path $site1 'web.config') $normal
    Put (Join-Path $site2 'web.config') $normal
    Put (Join-Path $site2 'bin\Vendor.dll') 'IHttpModule X-Forwarded-For'
    Put (Join-Path $v4 'Config\web.config') '<configuration><system.web><httpModules><add name="Session" type="System.Web.SessionState.SessionStateModule" /></httpModules></system.web></configuration>'
    Put (Join-Path $v4 'Temporary ASP.NET Files\root\5f3a\App_Web_x1.dll') 'x'
    $base = @{ IisConfig = $iis; WebRoots = @($site1); FrameworkRoot = $fw }

    # ===== exit 0 =====
    $global:MockProcs = @((Proc 10 'csc.exe' 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'), (Proc 4 'System' $null), (Proc 600 'SgrmBroker.exe' $null))
    $global:MockEvents = @([pscustomobject]@{ TimeCreated = (Get-Date); Message = 'The Setup log file was cleared.' })
    $r = Run $base
    Expect 'clean_server_exit0' ($r.Code -eq 0 -and $r.Err -eq '' -and $r.Out -notmatch 'FOUND|REVIEW' -and $r.Out -match 'RESULT findings=0 coverage_errors=0') $r
    Reset-Mocks
    $oldWindir = $env:windir; $oldDrive = $env:SystemDrive
    try { $env:windir = Join-Path $work 'nowin'; $env:SystemDrive = Join-Path $work 'nodrive'; $r = Run @{} } finally { $env:windir = $oldWindir; $env:SystemDrive = $oldDrive }
    Expect 'no_iis_defaults_exit0_with_info' ($r.Code -eq 0 -and $r.Out -match 'INFO IIS configuration not read') $r
    Put (Join-Path $site2 'web.config') '<configuration><!-- <add name="PersistMod" type="PersistMod" /> --><system.webServer><modules><add name="PersistentSession" type="V.S, V" /></modules><rewrite /></system.webServer></configuration>'
    $r = Run $base
    Expect 'commented_entry_and_similar_name_quiet' ($r.Code -eq 0 -and $r.Out -notmatch 'FOUND|REVIEW') $r

    # ===== review only, exit 0 =====
    Put (Join-Path $site2 'web.config') '<configuration><system.webServer><modules><add name="Other" type="Other, Other" /></modules></system.webServer></configuration>'
    $global:MockEvents = @([pscustomobject]@{ TimeCreated = (Get-Date); Message = 'The Windows PowerShell log file was cleared.' })
    New-Item -ItemType Directory -Force -Path $stage | Out-Null; Put (Join-Path $stage 'note.txt') 'x'
    $r = Run $base
    Expect 'review_lines_keep_exit0' ($r.Code -eq 0 -and $r.Out -match 'REVIEW MODULE-ONLY-CONFIG' -and $r.Out -match 'REVIEW LOG-CLEARED' -and $r.Out -match 'REVIEW TOOL-FOLDER-OTHER') $r
    Remove-Item -Recurse -Force $stage; Put (Join-Path $site2 'web.config') $normal; Reset-Mocks

    # ===== exit 1, one marker at a time =====
    Put (Join-Path $site1 'web.config') $installed
    $r = Run $base
    Expect 'installed_web_config' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-ENTRY path=.*wwwroot\\web\.config name=PersistMod' -and $r.Out -match 'REVIEW MODULE-ONLY-CONFIG') $r
    Put (Join-Path $site1 'web.config') $normal
    Put (Join-Path $site2 'web.config') '<configuration><appSettings /><system.webServer><modules><add name="Cache" type="persistmod, persistmod" /></modules></system.webServer></configuration>'
    $r = Run $base
    Expect 'entry_in_second_site_renamed_and_lower_case' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-ENTRY path=.*shop') $r
    Put (Join-Path $site2 'web.config') $normal
    Put $iis $iisText.Replace('</configuration>', '<system.webServer><modules><add name="PersistMod" type="PersistMod, PersistMod" /></modules></system.webServer></configuration>')
    $r = Run $base
    Expect 'entry_in_applicationhost' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-ENTRY path=.*applicationHost') $r
    Put $iis $iisText
    Put (Join-Path $site1 'bin\PersistMod.dll') 'placeholder'
    $r = Run $base
    Expect 'dll_by_name' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-DLL path=.*PersistMod\.dll') $r
    Remove-Item (Join-Path $site1 'bin\PersistMod.dll')
    Put (Join-Path $site2 'bin\Cache.dll') ([byte[]]($u.GetBytes('aaX-Persist-Cmdbb')))
    $r = Run $base
    Expect 'renamed_dll_even_offset' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-DLL path=.*Cache\.dll') $r
    Put (Join-Path $site2 'bin\Cache.dll') ([byte[]](@(1) + $u.GetBytes('aaX-Persist-Keybb')))
    $r = Run $base
    Expect 'renamed_dll_odd_offset' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-DLL path=.*Cache\.dll') $r
    Put (Join-Path $site2 'bin\Cache.dll') ([byte[]]((New-Object byte[] (1MB + 2)) + $u.GetBytes('X-Persist-Key')))
    $r = Run $base
    Expect 'large_dll_content_not_read' ($r.Code -eq 0) $r
    Remove-Item (Join-Path $site2 'bin\Cache.dll')
    Put (Join-Path $stage 'PSf.exe') 'x'; New-Item -ItemType Directory -Force -Path (Join-Path $stage 'loot') | Out-Null
    $r = Run $base
    Expect 'tool_folder' ($r.Code -eq 1 -and $r.Out -match 'FOUND TOOL-FOLDER path=.*PSf\.exe size=1 sha256=' -and $r.Out -match 'FOUND TOOL-FOLDER path=.*loot') $r
    Remove-Item -Recurse -Force $stage
    $global:MockProcs = @((Proc 11 'PSf.exe' 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\stage\PSf.exe'))
    $r = Run $base
    Expect 'running_tool' ($r.Code -eq 1 -and $r.Out -match 'FOUND PROCESS pid=11') $r
    $r = Run ($base + @{ SkipLive = $true })
    Expect 'skiplive_ignores_processes' ($r.Code -eq 0) $r
    Reset-Mocks

    # Windows PowerShell 5.1 regression: read errors must still be reported after many files have been read.
    1..30 | ForEach-Object { Put (Join-Path $site1 "bin\many$_.dll") 'x' }
    Put (Join-Path $site1 'bin\zz.dll') 'x'
    $locks += [System.IO.File]::Open((Join-Path $site1 'bin\zz.dll'), 'Open', 'Read', 'None')
    $r = Run $base
    Expect 'read_error_after_many_files_exit2' ($r.Code -eq 2 -and $r.Err -match 'read failed .*zz\.dll') $r
    $locks[0].Dispose(); $locks = @(); Remove-Item (Join-Path $site1 'bin') -Recurse

    # ===== exit 2, and a coverage error never hides a finding =====
    foreach ($f in 'cim', 'log') { $global:MockFail = $f; $r = Run $base; Expect "live_state_error_${f}_exit2" ($r.Code -eq 2 -and $r.Err -match 'COVERAGE ERROR' -and $r.Out -match 'coverage_errors=1') $r }
    Reset-Mocks
    Put (Join-Path $site2 'web.config') '<configuration><system.webServer>'
    $r = Run $base
    Expect 'broken_xml_exit2' ($r.Code -eq 2 -and $r.Err -match 'not valid XML') $r
    Put (Join-Path $site2 'web.config') '<configuration><modules><add name="PersistMod" '
    $r = Run $base
    Expect 'broken_xml_naming_module_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-TEXT' -and $r.Err -match 'not valid XML') $r
    Put (Join-Path $site2 'web.config') ''
    $r = Run $base
    Expect 'empty_web_config_exit2' ($r.Code -eq 2) $r
    Put (Join-Path $site2 'web.config') $normal
    $locked = Join-Path $site2 'bin\Vendor.dll'
    $locks += [System.IO.File]::Open($locked, 'Open', 'Read', 'None')
    $r = Run $base
    Expect 'locked_dll_exit2' ($r.Code -eq 2 -and $r.Err -match 'read failed') $r
    Put (Join-Path $site1 'web.config') $installed
    $r = Run $base
    Expect 'finding_wins_over_coverage_error' ($r.Code -eq 1 -and $r.Err -match 'read failed' -and $r.Out -match 'FOUND MODULE-ENTRY') $r
    foreach ($l in $locks) { $l.Dispose() }; $locks = @()
    Put (Join-Path $site1 'web.config') $normal

    # ===== a site on a drive that does not exist =====
    $dead = [string](@([char[]](90..68) | Where-Object { -not [System.IO.Directory]::Exists("${_}:\") -and -not (Get-PSDrive -Name $_ -ErrorAction SilentlyContinue) })[0]) + ':'
    $iisDead = $iisText.Replace('<sites>', '<sites><site name="Old"><application path="/"><virtualDirectory path="/" physicalPath="' + $dead + '\oldsite" /></application></site>')
    Put $iis $iisDead
    $r = Run $base
    Expect 'missing_drive_clean_server_exit2' ($r.Code -eq 2 -and $r.Err -match 'drive not available.*oldsite' -and $r.Out -match 'RESULT findings=0 coverage_errors=1') $r
    Put (Join-Path $site2 'web.config') $installed
    $r = Run $base
    Expect 'missing_drive_does_not_stop_later_site' ($r.Code -eq 1 -and $r.Err -match 'drive not available' -and $r.Out -match 'FOUND MODULE-ENTRY path=.*shop' -and $r.Out -match 'RESULT findings=1') $r
    Put (Join-Path $site2 'web.config') $normal; Put $iis $iisText
    $r = Run (@{ IisConfig = ($dead + '\none.config'); WebRoots = @($site1); FrameworkRoot = ($dead + '\nofw') })
    Expect 'missing_framework_drive_exit2' ($r.Code -eq 2 -and $r.Err -match 'drive not available.*nofw' -and $r.Out -match 'RESULT findings=0') $r

    # ===== an unexpected error never looks like a finding and never stops the other sites =====
    Put (Join-Path $site2 'web.config') $installed
    Reset-Mocks; $global:MockFailXml = 3   # 1 and 2 read the IIS configuration, 3 is the first site
    $r = Run $base
    Expect 'unexpected_error_in_one_site_checks_the_next' ($r.Code -eq 1 -and $r.Err -match 'site not fully checked .*wwwroot' -and $r.Out -match 'FOUND MODULE-ENTRY path=.*shop') $r
    Reset-Mocks; $global:MockFailXml = 1
    $r = Run $base
    Expect 'unexpected_error_elsewhere_exit2_with_result' ($r.Code -eq 2 -and $r.Err -match 'script stopped early' -and $r.Out -match 'RESULT findings=0 coverage_errors=1') $r
    Reset-Mocks; Put (Join-Path $site2 'web.config') $normal

    # ===== PersistMod.dll that cannot be read is still a finding =====
    $module = Join-Path $site1 'bin\PersistMod.dll'
    Put $module 'x'
    $locks += [System.IO.File]::Open($module, 'Open', 'Read', 'None')
    $r = Run $base
    Expect 'locked_persistmod_dll_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-DLL path=.*PersistMod\.dll size=1; matched by name' -and $r.Err -match 'read failed') $r
    foreach ($l in $locks) { $l.Dispose() }; $locks = @()
    $big = [System.IO.File]::Create($module); $big.SetLength(1200MB); $big.Dispose()
    $r = Run $base
    Expect 'very_large_persistmod_dll_exit1' ($r.Code -eq 1 -and $r.Err -eq '' -and $r.Out -match 'FOUND MODULE-DLL path=.*PersistMod\.dll size=1258291200; matched by name') $r
    Remove-Item (Join-Path $site1 'bin') -Recurse

    # ===== other vendors' names that contain the text PersistMod =====
    Put (Join-Path $site2 'web.config') '<configuration><appSettings /><system.webServer><modules><add name="SessionPersistModule" type="Contoso.Web.SessionPersistModule, Contoso.Web" /><add name="Audit" type="Contoso.PersistModels.AuditModule, Contoso.PersistModels" /></modules></system.webServer></configuration>'
    Put (Join-Path $site2 'bin\PersistModule.dll') 'x'
    $r = Run $base
    Expect 'legitimate_longer_names_quiet' ($r.Code -eq 0 -and $r.Out -notmatch 'FOUND|REVIEW') $r
    Remove-Item (Join-Path $site2 'bin\PersistModule.dll')
    Put (Join-Path $site2 'web.config') '<configuration><modules><add name="SessionPersistModule" '
    $r = Run $base
    Expect 'broken_xml_with_longer_name_exit2' ($r.Code -eq 2 -and $r.Out -notmatch 'FOUND') $r
    Put (Join-Path $site2 'web.config') '<configuration><appSettings /><system.webServer><modules><add name="Cache" type="Web.PersistMod, Cache" /></modules></system.webServer></configuration>'
    $r = Run $base
    Expect 'module_name_after_namespace_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-ENTRY path=.*shop') $r
    Put (Join-Path $site2 'web.config') $normal

    # ===== stage folder: empty, unreadable, and shared with an IIS application named stage =====
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    $r = Run $base
    Expect 'empty_stage_folder_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND TOOL-FOLDER path=.*stage; empty folder') $r
    $r = Run-WithoutListing $stage $base
    Expect 'unreadable_stage_folder_exit2_not_empty' ($r.Code -eq 2 -and $r.Out -notmatch 'FOUND' -and $r.Err -match 'folder unreadable .*stage') $r
    Put (Join-Path $stage '5f3a21bc\9d01\App_Web_x1.dll') 'x'
    $r = Run $base
    Expect 'application_named_stage_quiet' ($r.Code -eq 0 -and $r.Out -notmatch 'FOUND|REVIEW') $r
    Put (Join-Path $stage 'PSf.exe') 'x'
    $r = Run $base
    Expect 'application_named_stage_with_tool_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND TOOL-FOLDER path=.*PSf\.exe' -and $r.Out -notmatch 'REVIEW|5f3a21bc') $r
    Remove-Item (Join-Path $stage 'PSf.exe')
    $nested = Join-Path $stage '5f3a21bc\PSf.exe'; Put $nested 'x'
    $r = Run $base
    Expect 'tool_in_folder_named_like_aspnet_exit1' ($r.Code -eq 1 -and $r.Out.Contains("FOUND TOOL-FILE path=$nested")) $r
    Remove-Item $nested
    $arm = Join-Path $fw 'FrameworkArm64\v4.0.30319\Temporary ASP.NET Files\stage\PSf.exe'; Put $arm 'x'
    $r = Run $base
    Expect 'tool_folder_of_arm64_framework_exit1' ($r.Code -eq 1 -and $r.Out.Contains("FOUND TOOL-FOLDER path=$arm")) $r
    Remove-Item $arm; Remove-Item (Split-Path $arm)
    Put (Join-Path $stage 'abc123') 'x'
    $r = Run $base
    Expect 'other_file_in_stage_review' ($r.Code -eq 0 -and $r.Out -match 'REVIEW TOOL-FOLDER-OTHER path=.*abc123; not a known StageRunner file' -and $r.Out -notmatch 'does not create|5f3a21bc') $r
    Remove-Item -Recurse -Force $stage

    # ===== a path given as a parameter that does not exist =====
    foreach ($name in 'IisConfig', 'WebRoots', 'FrameworkRoot') {
        $typo = $base.Clone(); $typo[$name] = Join-Path $work 'typo'
        $r = Run $typo
        Expect "mistyped_${name}_exit2" ($r.Code -eq 2 -and $r.Err -match "$name .*not found.*typo" -and $r.Out -match 'RESULT findings=0') $r
    }

    # ===== processes: hidden path, and a program in the compile folder that is not this toolkit =====
    $temp = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files'
    # The process list is mocked, but the lookup of a hidden path asks Windows about real processes. Two inert copies of
    # ping.exe run here: one in the tool folder and one outside it, both under the names of protected Windows programs.
    $ping = Join-Path $env:windir 'System32\PING.EXE'
    $inTool = Join-Path $stage 'SgrmBroker.exe'; $outside = Join-Path $work 'tools\NisSrv.exe'
    Put $inTool ([System.IO.File]::ReadAllBytes($ping)); Put $outside ([System.IO.File]::ReadAllBytes($ping))
    $running = @($inTool, $outside | ForEach-Object { Start-Process $_ '-n 120 127.0.0.1' -PassThru -WindowStyle Hidden })
    $self = (Get-Process -Id $PID).Path
    try {
        $global:MockProcs = @((Proc $PID 'shell.exe' $self), (Proc $running[0].Id 'SgrmBroker.exe' $null))
        $r = Run $base
        Expect 'borrowed_system_name_in_tool_folder_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND PROCESS pid=\d+ .*name=SgrmBroker\.exe path=.*Temporary ASP\.NET Files\\stage\\SgrmBroker\.exe') $r
        $global:MockProcs = @((Proc $PID 'shell.exe' $self), (Proc $running[1].Id 'NisSrv.exe' $null))
        $r = Run $base
        Expect 'borrowed_system_name_is_not_a_kernel_process' ($r.Code -eq 0 -and $r.Out -match 'INFO 1 programs with a path that WMI hides' -and $r.Out -notmatch 'NisSrv') $r
        # A readable process on the same drive turns the device path into a normal one.
        $global:MockProcs = @((Proc $running[1].Id 'NisSrv.exe' $outside), (Proc $running[0].Id 'SgrmBroker.exe' $null))
        $r = Run $base
        Expect 'device_path_becomes_drive_letter' ($r.Code -eq 1 -and $r.Out.Contains("path=$inTool")) $r
        $global:MockProcs = @((Proc $running[0].Id 'SgrmBroker.exe' $null))
        $r = Run $base
        Expect 'unknown_drive_still_judged_by_path' ($r.Code -eq 1 -and $r.Out -match 'path=\\Device\\[^\\]+\\.*stage\\SgrmBroker\.exe') $r
        # The same with a copy of the script that cannot find the call inside .NET: no name is excused.
        $blind = Join-Path $work 'blind.ps1'; Put $blind ([System.IO.File]::ReadAllText($Script).Replace("'NtQuerySystemInformation'", "'NoSuchCall'"))
        $original = $Script; $Script = $blind
        $global:MockProcs = @((Proc 4 'System' $null), (Proc $running[0].Id 'SgrmBroker.exe' $null), (Proc $running[1].Id 'NisSrv.exe' $null))
        $r = Run $base
        $admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        Expect 'lookup_not_available_exit2' ($r.Code -eq 2 -and $r.Err -match 'path not readable for 2 processes.*SgrmBroker\.exe\(\d+\), NisSrv\.exe\(\d+\)' -and ($r.Err -match 'use an elevated session') -ne $admin -and $r.Out -match 'kernel processes without a program file: System\(4\)\r?\n') $r
    } finally { $Script = if ($original) { $original } else { $Script }; $running | Stop-Process -Force -ErrorAction SilentlyContinue; $running | ForEach-Object { [void]$_.WaitForExit(5000) } }
    # A security product can hold the files for a moment after the programs end.
    foreach ($i in 1..20) { try { Remove-Item -LiteralPath $stage, (Split-Path $outside) -Recurse -Force; break } catch { Start-Sleep -Milliseconds 500 } }
    # A child of process 4 is a kernel process only when Windows returns no path at all.
    $odd = Join-Path $work 'odd.ps1'
    Put $odd ([System.IO.File]::ReadAllText($Script).Replace('$answer.Path = $m::PtrToStringUni($text, $length / 2)', '$answer.Path = ''\??\C:\x.exe'''))
    $original = $Script; $Script = $odd
    $child = Proc $PID 'x.exe' $null; $child.ParentProcessId = 4; $global:MockProcs = @($child)
    try { $r = Run $base } finally { $Script = $original }
    Expect 'child_of_system_with_unknown_path_form_exit2' ($r.Code -eq 2 -and $r.Err -match 'path not readable for 1 processes.*x\.exe') $r
    # Process IDs are multiples of 4 and far below this one, so no process has it.
    $global:MockProcs = @((Proc 4 'System' $null), (Proc 1999999996 'helper.exe' $null))
    $r = Run $base
    Expect 'process_that_ended_exit0' ($r.Code -eq 0 -and $r.Out -notmatch 'helper') $r
    # The real process list of this computer: every program path is found, also in a session without administrator rights.
    $global:MockProcs = @(CimCmdlets\Get-CimInstance -ClassName Win32_Process)
    $r = Run $base
    Expect 'real_process_list_has_no_hidden_path' ($r.Err -notmatch 'path not readable' -and $r.Out -match 'INFO \d+ programs with a path that WMI hides' -and $r.Out -match 'without a program file: System Idle Process\(0\), System\(4\)') $r
    $global:MockProcs = @((Proc 1999999996 'PSf.exe' $null))
    $r = Run $base
    Expect 'hidden_path_named_psf_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND PROCESS pid=1999999996') $r
    $global:MockProcs = @((Proc 32 'convert.exe' "$temp\root\1a\2b\assembly\dl3\3c\convert.exe" 'convert.exe -i a.png -c xml'))
    $r = Run $base
    Expect 'other_program_in_compile_folder_review' ($r.Code -eq 0 -and $r.Out -match 'REVIEW PROCESS-OTHER pid=32' -and $r.Out -notmatch 'FOUND') $r
    $global:MockProcs = @((Proc 35 'convert.exe' "$temp\root\1a\2b\assembly\dl3\3c\convert.exe"))
    $r = Run $base
    Expect 'other_program_with_hidden_command_line_exit2' ($r.Code -eq 2 -and $r.Out -match 'REVIEW PROCESS-OTHER pid=35' -and $r.Err -match 'command line not readable.*pid=35') $r
    $global:MockProcs = @((Proc 36 'a.exe' 'C:\Windows\MICROS~1.NET\FRAMEW~2\V40~1.303\TEMPOR~1.NET\stage\a.exe' 'a.exe'))
    $r = Run $base
    Expect 'short_path_of_tool_folder_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND PROCESS pid=36') $r
    $global:MockProcs = @((Proc 37 'a.exe' 'C:\Windows\Temp\a.exe' '"C:\Windows\Temp\a.exe" -i -c x'), (Proc 38 'b.exe' 'C:\Windows\Temp\b.exe' 'b.exe -i -c xml'))
    $r = Run $base
    Expect 'tool_arguments_outside_compile_folder_review' ($r.Code -eq 0 -and $r.Out -match 'REVIEW PROCESS-ARGUMENTS pid=37' -and $r.Out -notmatch 'pid=38') $r
    $global:MockProcs = @((Proc 33 'a.exe' "$temp\root\a.exe" '"a.exe" -i -c x'))
    $r = Run $base
    Expect 'renamed_tool_same_arguments_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND PROCESS pid=33') $r
    $global:MockProcs = @((Proc 34 'a.exe' "$temp\stage\a.exe"))
    $r = Run $base
    Expect 'renamed_tool_in_tool_folder_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND PROCESS pid=34') $r
    Reset-Mocks

    # ===== module list in a separate file =====
    $list = Join-Path $site2 'cfg\modules.config'
    Put (Join-Path $site2 'web.config') '<configuration><appSettings /><system.webServer><modules configSource="cfg\modules.config" /></system.webServer></configuration>'
    Put $list '<modules><add name="PersistMod" type="PersistMod, PersistMod" /></modules>'
    $r = Run $base
    Expect 'configsource_entry_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-ENTRY path=.*cfg\\modules\.config') $r
    Put $list '<modules><add name="UrlRewriter" type="Vendor.Rewriter, Vendor" /></modules>'
    $r = Run $base
    Expect 'configsource_clean_exit0' ($r.Code -eq 0 -and $r.Err -eq '' -and $r.Out -notmatch 'FOUND|REVIEW') $r
    Put $list '<modules configSource="modules.config" />'
    $r = Run $base
    Expect 'configsource_loop_exit2' ($r.Code -eq 2 -and $r.Err -match 'points to another file') $r
    Remove-Item $list
    $r = Run $base
    Expect 'configsource_missing_exit2' ($r.Code -eq 2 -and $r.Err -match 'modules section not found') $r
    Put (Join-Path $site2 'web.config') $normal

    # ===== IIS shared configuration =====
    $shared = Join-Path $work 'shared'; $site3 = Join-Path $work 'sites\third'; $redirect = Join-Path $work 'redirection.config'
    Put (Join-Path $shared 'applicationHost.config') $iisText.Replace($site2, $site3)
    Put (Join-Path $site3 'web.config') $installed
    $on = '<configuration><configurationRedirection enabled="true" path="' + $shared + '" userName="u1" password="secret1" /></configuration>'
    Put $redirect $on
    $r = Run $base
    Expect 'shared_config_site_checked_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-ENTRY path=.*third' -and ($r.Out + $r.Err) -notmatch 'secret1') $r
    Put $redirect $on.Replace('"true"', '"false"')
    $r = Run $base
    Expect 'shared_config_disabled_exit0' ($r.Code -eq 0 -and $r.Out -notmatch 'third') $r
    Remove-Item (Join-Path $shared 'applicationHost.config'); Put $redirect $on
    $r = Run $base
    Expect 'shared_config_unreadable_exit2' ($r.Code -eq 2 -and $r.Err -match 'shared configuration not found') $r
    Remove-Item $redirect

    # ===== a configuration file too large to parse in reasonable time =====
    $big = [System.IO.File]::Create((Join-Path $site2 'web.config')); $big.SetLength(33MB); $big.Dispose()
    $r = Run $base
    Expect 'oversized_config_exit2' ($r.Code -eq 2 -and $r.Err -match 'over 32 MB') $r
    Put (Join-Path $site2 'web.config') $normal

    # ===== the module loaded by the real ASP.NET runtime, then removed from the site =====
    $csc = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $hostCode = 'using System; using System.IO; using System.Web; using System.Web.Hosting;
public class PageHost : MarshalByRefObject {
  public string Go() { var w = new StringWriter(); HttpRuntime.ProcessRequest(new SimpleWorkerRequest("t.aspx", "", w)); return w.ToString().Trim(); }
  static void Main(string[] a) { Console.WriteLine(((PageHost)ApplicationHost.CreateApplicationHost(typeof(PageHost), a[1], a[0])).Go()); } }'
    Put (Join-Path $work 'host.cs') $hostCode
    Put (Join-Path $work 'module.cs') 'public class PersistMod : System.Web.IHttpModule { public void Init(System.Web.HttpApplication a) { } public void Dispose() { } }'
    # Serves one page of a site that has the module installed and returns the page. The compile folder is $Compile.
    function Invoke-RealSite([string]$Site, [string]$Compile, [string]$App = '/') {
        New-Item -ItemType Directory -Force -Path (Join-Path $Site 'bin'), $Compile | Out-Null
        & $csc /nologo /target:library /r:System.Web.dll "/out:$Site\bin\PersistMod.dll" (Join-Path $work 'module.cs') | Out-Null
        & $csc /nologo /r:System.Web.dll "/out:$Site\bin\host.exe" (Join-Path $work 'host.cs') | Out-Null
        Put (Join-Path $Site 't.aspx') '<%@ Page Language="C#" %>modules=<%= string.Join(",", Context.ApplicationInstance.Modules.AllKeys) %>'
        Put (Join-Path $Site 'web.config') ('<configuration><system.web><compilation tempDirectory="' + $Compile + '" /><httpModules><add name="PersistMod" type="PersistMod, PersistMod" /></httpModules></system.web></configuration>')
        $page = & (Join-Path $Site 'bin\host.exe') $Site $App 2>&1
        Remove-Item -Recurse -Force (Join-Path $Site 'bin')
        return "$page"
    }
    foreach ($bits in 'Framework', 'Framework64') {
        $compile = Join-Path $fw "$bits\v4.0.30319\Temporary ASP.NET Files"
        New-Item -ItemType Directory -Force -Path $compile | Out-Null
        $site = Join-Path $work "real-$bits"
        $page = Invoke-RealSite $site $compile
        $r = Run $base   # this site is not in the IIS configuration, so the copy is the only trace
        Expect "real_aspnet_copy_${bits}_exit1" ($page -match 'PersistMod' -and $r.Code -eq 1 -and $r.Out -match "FOUND MODULE-COPY path=.*\\$bits\\.*\\root\\.*\\assembly\\dl3\\.*PersistMod\.dll" -and $r.Out -notmatch 'MODULE-ENTRY|MODULE-DLL') $r
        Remove-Item -Recurse -Force (Join-Path $compile 'root')
    }
    # The same with a compile folder that only the site's own web.config names.
    $compile = Join-Path $work 'compile'
    $page = Invoke-RealSite $site2 $compile
    Put (Join-Path $site2 'web.config') ('<configuration><appSettings /><system.web><compilation tempDirectory="' + $compile + '" /></system.web></configuration>')
    $r = Run $base
    Expect 'real_aspnet_copy_custom_tempdirectory_exit1' ($page -match 'PersistMod' -and $r.Code -eq 1 -and $r.Out -match 'FOUND MODULE-COPY path=.*\\compile\\root\\.*PersistMod\.dll') $r
    $inner = @([System.IO.Directory]::GetFiles($compile, 'PersistMod.dll', 'AllDirectories'))[0]
    $locked = Join-Path $compile 'aaa'; New-Item -ItemType Directory -Path $locked | Out-Null
    $r = Run-WithoutListing $locked $base
    Expect 'unreadable_compile_subfolder_does_not_hide_copy' ($r.Code -eq 1 -and $r.Err -match 'unreadable|not fully searched' -and $r.Out -match 'FOUND MODULE-COPY') $r
    Remove-Item -Force $inner
    $r = Run $base
    Expect 'compile_folder_without_module_quiet' ($r.Code -eq 0 -and $r.Err -eq '' -and $r.Out -notmatch 'FOUND|REVIEW') $r
    Put (Join-Path $site2 'web.config') '<configuration><appSettings /><system.web><compilation tempDirectory="gone\x" /></system.web></configuration>'
    $r = Run $base
    Expect 'tempdirectory_not_found_exit2' ($r.Code -eq 2 -and $r.Err -match 'compile folder \(tempDirectory\) not found') $r
    Put (Join-Path $site2 'web.config') $normal

    # ===== a site folder that IIS names and the script cannot find =====
    foreach ($c in @(@('unset_variable', '%P4NOPE%\site'), @('relative_path', 'sites\x'), @('missing_folder', (Join-Path $work 'gone')))) {
        Put $iis $iisText.Replace($site2, $c[1])
        $r = Run $base
        Expect "site_folder_$($c[0])_exit2" ($r.Code -eq 2 -and $r.Err -match 'site folder not found' -and $r.Out -match 'RESULT findings=0') $r
    }
    Put $iis $iisText

    # ===== no part of a password is printed when the XML is broken inside it =====
    foreach ($pw in 'ab"Secr3tPw', 'ab&Secr3tPw;') {
        Put $redirect ('<configuration><configurationRedirection enabled="true" path="x" userName="u" password="' + $pw + '" /></configuration>')
        $r = Run $base
        Expect "broken_xml_hides_password_$($pw.Substring(2, 1) -replace '"', 'quote' -replace '&', 'ampersand')" ($r.Code -eq 2 -and $r.Err -match 'not valid XML .*line 1, position' -and ($r.Out + $r.Err) -notmatch 'Secr3t') $r
    }
    Remove-Item $redirect

    # ===== small gaps =====
    Put (Join-Path $site2 'web.config') '<configuration><appSettings /><system.web><httpModules configProtectionProvider="RsaProtectedConfigurationProvider"><EncryptedData /></httpModules></system.web></configuration>'
    $r = Run $base
    Expect 'encrypted_module_list_exit2' ($r.Code -eq 2 -and $r.Err -match 'encrypted httpModules section') $r
    Put (Join-Path $site2 'web.config') $normal
    $global:MockProcs = @()
    $r = Run $base
    Expect 'empty_process_list_exit2' ($r.Code -eq 2 -and $r.Err -match 'process list is empty') $r
    $global:MockProcs = @((Proc 42 'PSf.exe' 'C:\Windows\Temp\PSf.exe'))
    $r = Run $base
    Expect 'installer_running_elsewhere_exit1' ($r.Code -eq 1 -and $r.Out -match 'FOUND PROCESS pid=42') $r
    Reset-Mocks
    $r = Run $base
    Expect 'limits_are_printed' ($r.Code -eq 0 -and $r.Out -match 'INFO NOT CHECKED: the memory and loaded DLLs of w3wp\.exe') $r
    # The restricted language mode cannot be left again, so this runs in its own process.
    $shell = (Get-Process -Id $PID).Path
    $text = & $shell -NoProfile -ExecutionPolicy Bypass -Command "`$ExecutionContext.SessionState.LanguageMode = 'ConstrainedLanguage'; & '$Script' -SkipLive; exit `$LASTEXITCODE" 2>&1
    Expect 'restricted_language_mode_exit2' ($LASTEXITCODE -eq 2 -and "$text" -match 'nothing was checked' -and "$text" -match 'RESULT findings=0') ([pscustomobject]@{ Code = $LASTEXITCODE; Out = "$text"; Err = '' })
}
finally {
    foreach ($l in $locks) { $l.Dispose() }
    Remove-Item Env:\P4TEST -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
Write-Output ("checks={0} failed={1} ps={2}" -f $script:Checks, $script:Failed, $PSVersionTable.PSVersion)
if ($script:Failed -gt 0) { exit 1 }
exit 0
