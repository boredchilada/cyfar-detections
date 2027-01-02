// Loaders and modified potato tools that carry the InternalTool2M ransomware (delivered through NemesIIS)

rule CYFAR_MALWARE_InternalTool2M_Loader
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2027-01-01"
        description = ".NET loader that decrypts the resource encdat and runs it in memory with the argument nopause. Each delivery can have a new key, class names and hash; these status messages stay the same"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/hacked-iis-servers-send-internaltool2m-ransomware-through-nemesiis.md"
        sha256 = "1017a82949959244c05870ef5ea112cf88d1d49e25a2b6cd27ceea36761ec16b"

    strings:
        $clr = "BSJB" ascii
        $res = "encdat" ascii wide
        $arg = "nopause" wide
        $m1 = "[STUB_START]" wide
        $m2 = "[STUB_DECRYPTED] len=" wide
        $m3 = "[STUB_LOADED]" wide
        $m4 = "[AMSI_PATCH_OK]" wide
        $m5 = "[STUB_ENTRY_RETURNED]" wide

    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and $clr and $arg and (($res and 2 of ($m*)) or 4 of ($m*))
}

rule CYFAR_MALWARE_InternalTool2M_Modified_Potato
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2027-01-01"
        description = "EfsPotato, PrintNotifyPotato or GodPotato changed to carry the InternalTool2M ransomware as shellcode, on disk or in a memory dump. The public versions of these tools do not have these messages"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/hacked-iis-servers-send-internaltool2m-ransomware-through-nemesiis.md"
        sha256 = "3019ac4845927007851193d340c107c13daa9d228aec2e1eb1de07e034bad8bc"

    strings:
        $log1 = "[INJECT][OK]" wide
        $log2 = "[PRIVESC][OK]" wide
        $sc64 = "Windows64.bin" wide nocase
        $sc86 = "windows86.bin" wide nocase
        $emb = "embedded" wide nocase
        $arg = "nopause" wide

    condition:
        $log1 and $log2 and $emb and $arg and any of ($sc*)
}

rule CYFAR_MALWARE_InternalTool2M_Memory_Tools
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2027-01-02"
        description = "Scanner, in-memory runner and two relay programs of the InternalTool2M toolkit, by their reply texts. They run only inside w3wp.exe, so scan a memory dump of that process"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/hacked-iis-servers-send-internaltool2m-ransomware-through-nemesiis.md"
        sha256 = "208ee5fb3f360ebc9f09e158c855955bc1c4b615021aec9976ee11a960798b54"

    strings:
        $relay1 = "P21R_PONG" wide
        $relay2 = "R2_PONG" wide
        $scan = "M8PONG|" wide
        $run = "P2PID_FAIL " wide

    condition:
        any of them
}
