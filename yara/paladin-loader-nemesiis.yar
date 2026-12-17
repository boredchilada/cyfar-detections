// Paladin Loader (NemesIIS Part 1). Three tiers:
//   exact    - one build only (VaultConnect EXE, SecureLink DLL, watchdog fa432b5a)
//   family   - traits shared by Paladin Loader builds (Go agent, contract lookup, watchdog)
//   behavior - the servd.ps1-style stager that downloads a DLL and starts its Start export through WMI

rule CYFAR_MALWARE_Paladin_Loader_VaultConnect_Build
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-16"
        description = "Exact tier: the Paladin Loader EXE build that installs as VaultConnectSvc (build ID e00127860c1142e420388eb8). A rebuild changes the build ID; use the family rules for other builds"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base-contract.md"
        hash1 = "6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1"

    strings:
        $id = "e00127860c1142e420388eb8" ascii
        $ini = "name=VaultConnectVPNClient" ascii
        $svc = "VaultConnect Secure Tunnel Service." ascii

    condition:
        uint16(0) == 0x5A4D and $id and ($ini or $svc)
}

rule CYFAR_MALWARE_Paladin_Loader_SecureLink_DLL_Build
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-16"
        description = "Exact tier: the Paladin Loader DLL build served as wdcore.dll (build ID 16626886bdcc83e2d2b60833, export module name wdcore-windows-amd64-9e608054.dll)"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base-contract.md"
        hash1 = "ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf"

    strings:
        $id = "16626886bdcc83e2d2b60833" ascii
        $exp = "wdcore-windows-amd64-9e608054.dll" ascii
        $ini = "name=SecureLink" ascii

    condition:
        uint16(0) == 0x5A4D and $id and ($exp or $ini)
}

rule CYFAR_MALWARE_Paladin_Loader_Watchdog_fa432b5a
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-16"
        description = "Exact tier: watchdog DLL build fa432b5a (wd2.dll export table with the fake Cisco AnyConnect version resource), standalone or embedded in a Paladin Loader build"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base-contract.md"
        hash1 = "fa432b5a86561ba890ed919c8b59d2195af371a2af646b46a75abbad64f8d6ee"

    strings:
        $exp = { 77 64 32 2E 64 6C 6C 00 44 6C 6C 43 61 6E 55 6E 6C 6F 61 64 4E 6F 77 00 }
        $vi1 = "AnyConnect Diagnostics Module" wide
        $vi2 = "Diagnostics helper" wide
        $vi3 = "4.3.9.214" wide

    condition:
        uint16(0) == 0x5A4D and $exp and 2 of ($vi*)
}

rule CYFAR_MALWARE_Paladin_Loader_Go_Agent
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-16"
        description = "Family tier: Paladin Loader Go agent, EXE or DLL build. runtimesvc package paths with protocol strings, or the protocol and SL_* override strings alone so a renamed Go module still matches"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base-contract.md"
        hash1 = "6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1"
        hash2 = "ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf"

    strings:
        $pkg_chain = "runtimesvc/internal/blockchain." ascii
        $pkg_comms = "runtimesvc/internal/comms." ascii
        $pkg_wd = "runtimesvc/internal/watchdog." ascii
        $pkg_wdmod = "runtimesvc/internal/wdmod." ascii
        $pkg_plan = "runtimesvc/internal/persistplan." ascii
        $pkg_pwatch = "runtimesvc/internal/persistwatch." ascii
        $pkg_poly = "runtimesvc/internal/poly." ascii
        $pkg_vpn = "runtimesvc/internal/vpn." ascii
        $pkg_beacon = "runtimesvc/internal/beacon." ascii
        $pkg_hostproc = "runtimesvc/internal/hostproc." ascii

        $p_empty = "contract returned empty address" ascii
        $p_rej = "enrollment_rejected" ascii
        $p_pend = "enrollment_pending" ascii
        $p_geo = "geo_blocked" ascii
        $p_rpc = "SL_BLOCKCHAIN_RPC" ascii
        $p_contract = "SL_BLOCKCHAIN_CONTRACT" ascii
        $p_disc = "SL_DISCOVERY" ascii
        $p_proxybin = "/api/proxy/agent-bin" ascii
        $p_svcnet = "svchost_net.exe" ascii
        $p_shot = "pl_shot_" ascii
        $p_bc = "proxy_backconnect" ascii
        $p_replace = "replace_bot" ascii

    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550 and
        ((4 of ($pkg_*) and 3 of ($p_*)) or 8 of ($p_*))
}

rule CYFAR_MALWARE_Paladin_Loader_Contract_Lookup
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-16"
        description = "Family tier: Go PE that builds the Solidity call panelAddress() from two 8-byte immediates and sends it with eth_call, the on-chain C2 lookup Paladin Loader builds use. Independent of package names and protocol strings"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base-contract.md"
        hash1 = "6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1"
        hash2 = "ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf"

    strings:
        $go = "Go build ID: \"" ascii
        $sel_a = { 48 B? 70 61 6E 65 6C 41 64 64 }
        $sel_b = { 48 B? 64 64 72 65 73 73 28 29 }
        $call = "eth_call" ascii

    condition:
        uint16(0) == 0x5A4D and $go and $sel_a and $sel_b and $call
}

rule CYFAR_MALWARE_Paladin_Loader_Watchdog_DLL
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-16"
        description = "Family tier: Paladin Loader watchdog DLL (wdcore-<id>.dll), standalone or embedded in a Paladin Loader build. Host-parking log strings or the SL_WD_DEBUG, WdKick and WdResume names, plus the XOR-encoded host process list under any one-byte key"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base-contract.md"
        hash1 = "fa432b5a86561ba890ed919c8b59d2195af371a2af646b46a75abbad64f8d6ee"

    strings:
        $log1 = "launcher host -> park" ascii
        $log2 = "park failed -> running loop in launcher" ascii
        $log3 = "hosted -> loop stays" ascii
        $log4 = "peer lost -> re-park into %s pid=%lu" ascii
        $log5 = "park: injected into %s pid=%lu" ascii
        $log6 = "agent revived in-process pid=%lu" ascii
        $log7 = "local WdResume called pid=%lu" ascii
        $log8 = "deferred_start: launcher, Start() handles it" ascii
        $dbg = "SL_WD_DEBUG" ascii
        $kick = "WdKick" ascii
        $resume = "WdResume" ascii
        $host1 = "sihost.exe" xor(0x01-0xff)
        $host2 = "explorer.exe" xor(0x01-0xff)
        $host3 = "regsvr32.exe" xor(0x01-0xff)

    condition:
        uint16(0) == 0x5A4D and 2 of ($host*) and (3 of ($log*) or ($dbg and $kick and $resume))
}

rule CYFAR_MALWARE_Paladin_Loader_Stager_Script
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-16"
        description = "Behavior tier: PowerShell stager like servd.ps1 that downloads a DLL with Invoke-WebRequest or certutil and starts its Start export through rundll32 using WMI Win32_Process Create (.Create() or Invoke-CimMethod -MethodName Create)"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-1-of-4-paladin-loader-a-go-rat-that-takes-its-c2-from-a-base-contract.md"
        hash1 = "d2a442be9df41be25b2b471719568e22043d91c04720d1f2de8b7e2747743e80"

    strings:
        $wmi = "Win32_Process" nocase ascii wide
        $create1 = ".Create(" nocase ascii wide
        $create2 = "-MethodName Create" nocase ascii wide
        $rundll = "rundll32 " nocase ascii wide
        $start = ",Start" nocase ascii wide
        $dl1 = "certutil -urlcache" nocase ascii wide
        $dl2 = "iwr " nocase ascii wide
        $dl3 = "Invoke-WebRequest" nocase ascii wide

    condition:
        filesize < 100KB and $wmi and any of ($create*) and $rundll and $start and any of ($dl*)
}
