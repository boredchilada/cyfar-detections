// StageRunner, its PrintSpoofer-based installer and the PersistMod IIS module (NemesIIS Part 4)

rule CYFAR_MALWARE_StageRunner_Loader
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-21"
        description = "StageRunner, a .NET loader that NemesIIS requests start inside the IIS worker process. Matches the file by its method names or status messages, and a memory dump of w3wp.exe by its UTF-16 status messages"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-4-of-4-stagerunner-a-loader-for-an-iis-backdoor.md"
        sha256 = "993703dff874d689a2adfaa294c4ab7e210a5c7a7675004a1872e7f920c4da77"

    strings:
        $s1 = "[*] in-process identity: " wide
        $s2 = "[+] privesc(PSf): " wide
        $s3 = "[+] in-process recon done" wide
        $s4 = "[+] creds grep + key hunt done" wide
        $s5 = "[+] packaged in-memory: " wide
        $s6 = "[+] exfil POST https OK" wide
        $s7 = "[+] cleanup done (compile artifacts + loot + W3C attack lines)" wide
        $s8 = "SYSTEM impersonation OK" wide
        $s9 = "env_SECRETS.txt" wide
        $s10 = "/up/loot_" wide
        $m1 = "InProcRecon" ascii fullword
        $m2 = "CredsGrep" ascii fullword
        $m3 = "ZipLootInMemory" ascii fullword
        $m4 = "PostExfil" ascii fullword
        $m5 = "CleanSelfTraces" ascii fullword
        $m6 = "CleanW3C" ascii fullword
        $m7 = "ClearOneEventLog" ascii fullword
        $clr = "_CorExeMain" ascii

    condition:
        4 of ($s*) or (uint16(0) == 0x5A4D and filesize < 2MB and $clr and 4 of ($m*))
}

rule CYFAR_MALWARE_PersistMod_IIS_Module
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-21"
        description = "PersistMod, a .NET IIS module that runs the command in an HTTP request header. Matches the X-Persist header names, or a very small IHttpModule DLL that reads a header, starts cmd.exe and reads its output through StandardOutput, so a rebuild that changes only the header names still matches. A rebuild that also reads the output with BeginOutputReadLine does not"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-4-of-4-stagerunner-a-loader-for-an-iis-backdoor.md"
        sha256 = "a67d3ef1d1ffa4a0d1fc0973611299190acfbbaeac496d4b32accec24847dc1f"

    strings:
        $h1 = "X-Persist-Key" wide
        $h2 = "X-Persist-Cmd" wide
        $i1 = "IHttpModule" ascii fullword
        $i2 = "add_BeginRequest" ascii fullword
        $i3 = "get_Headers" ascii fullword
        $i4 = "ProcessStartInfo" ascii fullword
        $i5 = "set_RedirectStandardOutput" ascii fullword
        $i6 = "get_StandardOutput" ascii fullword
        $cmd = "cmd.exe" wide nocase
        $clr = "_CorDllMain" ascii

    condition:
        uint16(0) == 0x5A4D and filesize < 200KB and $clr and $i1 and
        (all of ($h*) or (filesize < 16KB and all of ($i*) and $cmd))
}

rule CYFAR_MALWARE_PrintSpoofer_IIS_Module_Installer
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-21"
        description = "Modified PrintSpoofer (served as PS_fileops.exe, saved as PSf.exe) that impersonates SYSTEM in its own thread, copies a DLL into the IIS web root and overwrites web.config to register it. Stock PrintSpoofer builds do not match"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-4-of-4-stagerunner-a-loader-for-an-iis-backdoor.md"
        sha256 = "b12d5a1e29f21bbbf24b00b23e1e6877b23b0d4cf067ff05aaf7409a6d69d3d5"

    strings:
        $pipe = "\\\\.\\pipe\\%ws\\pipe\\spoolss" wide
        $a1 = "In-thread SYSTEM impersonation OK" wide
        $a2 = "[*] copy module dll: " wide
        $a3 = "[+] web.config written (" wide
        $a4 = "\\registry_secrets.txt" wide
        $a5 = "[*] dpapi master keys copied" wide
        $a6 = "<modules><add name=\"" ascii wide
        $a7 = "exchange_owa_web.config" wide

    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and $pipe and 2 of ($a*)
}
