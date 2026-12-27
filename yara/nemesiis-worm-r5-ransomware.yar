rule CYFAR_MALWARE_NemesIIS_Worm_R5_Ransomware_Script
{
    meta:
        author = "Cyfar"
        description = "PowerShell ransomware script (ransom.ps1, later wmvault.ps1) carried by the GUNLIB NemesIIS worm from December 22nd, 2026: mutex Global\\RansomV1, .xmr extension, and the RKEY- key beacon or the !RANSOM!.txt note name"
        category = "malware"
        date = "2026-12-26"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-worm-ransomware-intact-files-until-december-25th.md"
    strings:
        $mutex = "Global\\RansomV1" ascii wide nocase
        $ext = ".xmr" ascii wide nocase
        $rkey = "RKEY-" ascii wide
        $note = "!RANSOM!.txt" ascii wide nocase
    condition:
        filesize < 256KB and $mutex and $ext and ($rkey or $note)
}
