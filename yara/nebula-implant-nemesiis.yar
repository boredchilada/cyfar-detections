rule CYFAR_MALWARE_NebulaImplant_Unbcl_Loader
{
    meta:
        author = "Cyfar"
        category = "malware"
        description = "Patched Microsoft unbcl.dll that decrypts config.dat and starts Nebula.Implant in memory. Matches the redirected DllMain, the 12-byte jump written over the host program's entry point, and the AMSI pointer swap in clr.dll. Any two of the four markers are enough, so a build with a new key still matches."
        date = "2026-12-21"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-3-of-4-nebulaimplant-a-side-loaded-net-rat.md"
        sha256 = "b82b727955851ff500ce6e72ee1aff32fdd6566248bf3ce6c4b0eff636b03f7f"

    strings:
        // DllMain: call <added code>; ret; then the leftover original body
        $dllmain_patch = { E8 ?? ?? ?? ?? C3 74 18 83 FA 01 75 2B 8B CA E8 ?? ?? ?? ?? B9 01 00 00 00 E8 }
        // builds "mov rax, <address>; jmp rax" on the stack and copies 12 bytes over the entry point
        $entry_jump = { 66 C7 47 FE 48 B8 48 89 F9 48 89 C2 41 B8 08 00 00 00 E8 ?? ?? ?? ?? 66 C7 47 08 FF E0 }
        // stack strings "clr" and ".data" before the pointer search
        $amsi_swap = { C7 01 63 6C 72 00 66 C7 44 24 ?? 61 00 C7 44 24 ?? 2E 64 61 74 }
        // ChaCha20 constant of the December 2026 build, replaces "expand 32-byte k"
        $build_constant = { 2E 00 10 11 A7 BD AB EC E2 6E 5D 76 A4 26 23 26 }

    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and 2 of them
}

rule CYFAR_MALWARE_NebulaImplant_Memory
{
    meta:
        author = "Cyfar"
        category = "malware"
        description = "Nebula.Implant, a plugin-based .NET remote access trojan, in a process dump, a memory image or a carved assembly. The implant is encrypted on disk, so scan memory. Text that quotes the full resource names also matches."
        date = "2026-12-21"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-3-of-4-nebulaimplant-a-side-loaded-net-rat.md"
        sha256 = "e971e0f74c6bbafa5f55129198c2ea151c7f34be0ff83920204db9c609774244"

    strings:
        $slot = "Nebula.Implant.ConfigSlot.bin" ascii wide
        $embedded = "Nebula.Implant.Nebula.PluginContract.dll" ascii wide
        $config = "NEBULA_CFG_V1" ascii wide
        $contract = "Nebula.PluginContract" ascii wide
        $protocol = "Nebula.Protocol" ascii
        $pdb = "\\nebula\\packages\\plugin-contract\\obj\\" ascii
        $s1 = "contract embed missing" wide
        $s2 = "cross-domain primitives missing" wide
        $s3 = "auto_hibernate_fail_min" wide
        $s4 = "relay_addrs empty" wide
        $s5 = "implant_secret" wide
        $s6 = "downlink window exceeded" wide

    condition:
        // no filesize check: it is undefined when YARA scans a live process
        ($config and ($slot or 2 of ($s*))) or
        ($embedded and 2 of ($s*)) or
        ($pdb and $contract) or
        ($protocol and 3 of ($s*)) or
        5 of ($s*)
}
