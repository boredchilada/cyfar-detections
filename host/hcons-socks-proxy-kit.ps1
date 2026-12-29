# CYFAR HUNTING hcons Windows host triage
# https://github.com/boredchilada/cyfar-detections/blob/main/actors/hcons-a-socks-proxy-kit-for-windows-linux-and-netscaler.md
# Read-only. Prints FOUND, REVIEW and NOT CHECKED lines. Run it from an elevated PowerShell session.
# Exit codes: 0 nothing found, 1 findings, 2 nothing found but something could not be checked.
# hcons may exist only in memory. Run this before a restart: the network check can still show it.
param(
    [string]$Drive = $env:SystemDrive,
    [string]$ServicesKey = 'HKLM:\SYSTEM\CurrentControlSet\Services'
)
$found = 0; $missed = 0
function Found($m) { $script:found++; "FOUND $m" }
function Missed($m) { $script:missed++; "NOT CHECKED $m" }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Missed 'files, tasks and processes of other accounts: this session is not elevated' }

# Says what a file is: the loader (HX01 at the end), an agent (X-Hcons headers) or neither.
function Get-HconsType([string]$Path) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -gt 44 -and [Text.Encoding]::ASCII.GetString($bytes, $bytes.Length - 4, 4) -eq 'HX01') { return 'hcons loader' }
    if ([Text.Encoding]::ASCII.GetString($bytes).Contains('X-Hcons-Name')) { return 'hcons agent' }
    return ''
}

# 1. Downloaded loader and agent in every temp folder.
$temp = @("$Drive\Windows\Temp", "$Drive\Windows\System32\config\systemprofile\AppData\Local\Temp", "$Drive\Windows\SysWOW64\config\systemprofile\AppData\Local\Temp")
foreach ($base in "$Drive\Users", "$Drive\Windows\ServiceProfiles") {
    foreach ($user in @(Get-ChildItem -LiteralPath $base -Directory -Force -ErrorAction SilentlyContinue)) { $temp += "$($user.FullName)\AppData\Local\Temp" }
}
foreach ($folder in $temp) {
    if (-not (Test-Path -LiteralPath $folder)) { continue }
    try { $files = @(Get-ChildItem -LiteralPath $folder -File -Force -ErrorAction Stop | Where-Object { $_.Name -match '^(v|hx_[0-9a-z]+)\.exe$' }) }
    catch { Missed "$folder : $($_.Exception.Message)"; continue }
    foreach ($file in $files) {
        try { $type = Get-HconsType $file.FullName } catch { Missed "$($file.FullName) : $($_.Exception.Message)"; $type = '' }
        if ($type) { Found "$type : $($file.FullName)" } else { "REVIEW file name used by hcons: $($file.FullName)" }
    }
}

# 2. The agent installed as a fake Windows component, and the web shell the stager writes.
foreach ($path in "$Drive\ProgramData\Microsoft\NetFramework\Framework\FrameworkHost.exe", "$Drive\ProgramData\Microsoft\NetFramework\Framework\FrameworkHost.log", "$Drive\ProgramData\Microsoft\NetFramework\Framework\d.conf", "$Drive\ProgramData\Microsoft\NetFramework\WinDiag.exe") {
    if (Test-Path -LiteralPath $path) { Found "installed agent file: $path" }
}
$shell = "$Drive\inetpub\wwwroot\aspnet_client\shell.aspx"
if (Test-Path -LiteralPath $shell) { Found "web shell path used by the stager: $shell" }

# 3. Services.
foreach ($name in 'WdiDiagHost', 'WinDiag') {
    $key = "$ServicesKey\$name"
    if (-not (Test-Path -LiteralPath $key)) { continue }
    $image = "$((Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).ImagePath)"
    # Other software can use the name WinDiag, so its program path decides.
    if ($name -eq 'WdiDiagHost' -or $image -match '\\Microsoft\\NetFramework\\') { Found "service $name : $image" }
    else { "REVIEW service $name : $image" }
}

# 4. Scheduled tasks and running programs.
$marker = 'NetFramework\\(Framework\\FrameworkHost|WinDiag)\.exe|WdiDiagHost|--hx-init|[\\/]hx_[0-9a-z]+\.exe|[\\/]Temp[\\/]v\.exe|Windows_(http|service)ag|telemetrys\.app|telemetrie\.live|windowsping\.com|twtelemetrys\.com'
try {
    foreach ($task in @(Get-ScheduledTask -ErrorAction Stop)) {
        foreach ($action in $task.Actions) {
            if ("$($action.Execute) $($action.Arguments)" -match $marker) { "REVIEW scheduled task $($task.TaskPath)$($task.TaskName): $($action.Execute) $($action.Arguments)" }
        }
    }
} catch { Missed "scheduled tasks: $($_.Exception.Message)" }
try {
    foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction Stop)) {
        if ($p.ProcessId -ne $PID -and "$($p.ExecutablePath) $($p.CommandLine)" -match $marker) { "REVIEW process $($p.ProcessId) $($p.ExecutablePath): $($p.CommandLine)" }
    }
} catch { Missed "processes: $($_.Exception.Message)" }

# 5. Live connections and recent lookups. These can show an agent that exists only in memory.
$addresses = '143.246.211.95', '51.146.240.30', '132.243.166.7', '64.204.80.111', '130.94.36.117', '37.1.223.155'
try {
    foreach ($c in @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $addresses -contains $_.RemoteAddress })) {
        Found "connection to $($c.RemoteAddress):$($c.RemotePort) from process $($c.OwningProcess) $((Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName)"
    }
} catch { Missed "network connections: $($_.Exception.Message)" }
try {
    foreach ($d in @(Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Entry -match '(^|\.)(telemetrys\.app|telemetrie\.live|windowsping\.com|twtelemetrys\.com)$' })) { Found "recent lookup of $($d.Entry)" }
} catch { Missed "DNS cache: $($_.Exception.Message)" }

"RESULT findings=$found not_checked=$missed"
if ($found) { exit 1 }
if ($missed) { exit 2 }
exit 0
