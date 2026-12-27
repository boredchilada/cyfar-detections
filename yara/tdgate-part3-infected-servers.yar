rule CYFAR_MALWARE_TDGate_Linux_Miner_Loader {
    meta:
        description = "Linux loader that TDGate control servers send to run an encrypted miner from memory as /usr/lib/nm-helper"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-27"
        modified = "2026-12-27"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgate-part-3-infected-servers-mine-monero-and-attack-nextjs-sites.md"
        severity = "critical"
        tlp = "clear"
    strings:
        $marker = "PMENC001" ascii
        $p_name = "/usr/lib/nm-helper" ascii fullword
        $p_temp = "/tmp/.ldfXXXXXX" ascii fullword
        $p_conf = "%s/.nm.conf" ascii fullword
        $p_drop = "/var/tmp/.ld" ascii fullword
        $p_link = "/proc/%d/fd/%d" ascii fullword
    condition:
        uint32(0) == 0x464C457F and
        filesize < 30MB and
        (
            ($marker and 2 of ($p_*)) or
            4 of ($p_*)
        )
}

rule CYFAR_MALWARE_TDGate_PowerShell_Service_Installer {
    meta:
        description = "TDGate PowerShell installer that saves the Windows agent as tdsvc.exe, adds the TdSvcM task and reports each step to /hit?t=ps"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-27"
        modified = "2026-12-27"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgate-part-3-infected-servers-mine-monero-and-attack-nextjs-sites.md"
        sha256 = "e754efa92818bf9c0760272cea7d168e6b0ed280edc84081bb65001acc99575c"
        severity = "high"
        tlp = "clear"
    strings:
        $report = "/hit?t=ps" ascii wide nocase
        $proj = "TD_PROJ" ascii wide
        $bypass = "--bypass" ascii wide
        $n_exe = "tdsvc.exe" ascii wide nocase
        $n_cmd = "tdsvc.cmd" ascii wide nocase
        $n_task = "TdSvcM" ascii wide nocase
        $n_dl = "tdx.exe?r=" ascii wide nocase
    condition:
        filesize < 50KB and
        (
            ($report and $bypass and 1 of ($n_*)) or
            ($proj and $bypass and 2 of ($n_*))
        )
}
