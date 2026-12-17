rule CYFAR_MALWARE_ProtokolClient_Masked_ChaCha20
{
    meta:
        author = "Cyfar"
        category = "malware"
        description = "protokol-client builds that store the ChaCha20 constant 'expand 32-byte k' XORed with 0xA5 and unmask it at first use. Seen byte-identical in the October 2026 MIPS ELF build, the November 2026 x86-64, i686 and AArch64 ELF builds, and the December 2026 Windows PE32 build."
        date = "2026-12-16"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-2-of-4-from-mips-to-iis-protokol-client-adds-a-monero-miner.md"

    strings:
        // "expand 32-byte k" XOR 0xA5
        $masked_sigma = { C0 DD D5 C4 CB C1 85 96 97 88 C7 DC D1 C0 85 CE }

    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and filesize < 4MB and $masked_sigma
}

rule CYFAR_MALWARE_ProtokolClient_W32_December_2026_Build
{
    meta:
        author = "Cyfar"
        category = "malware"
        description = "The December 2026 Windows PE32 protokol-client build, as delivered and after it rewrites its own copy at runtime. The delivered file carries its encrypted domain list, XOR mask and string-table key; the rewritten copy re-encrypts those but keeps the two unmasking routines and their fixed addresses. For file scans and process dumps: filesize is undefined in a live process scan, so the rule cannot match there."
        date = "2026-12-16"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-2-of-4-from-mips-to-iis-protokol-client-adds-a-monero-miner.md"
        sha256 = "197d8ac30ee42dc19a2bb0966dae0206266f1041151140c291e0bb86ac498d2b"

    strings:
        // xor byte [eax+0x4232B0], 0xA5 over 16 bytes, then set the done flag at 0x423304
        $code_sigma_unmask = { 31 C0 80 B0 B0 32 42 00 A5 40 83 F8 10 75 F3 C6 05 04 33 42 00 01 C3 }
        // 77-byte domain blob at 0x4244C0 XORed with the 32-byte mask at 0x424600
        $code_domain_unmask = { 8A 8A C0 44 42 00 42 83 E6 1F 0F B6 B6 00 46 42 00 31 F1 88 4C 1A FF 83 FA 4D 75 E2 }
        // delivered-file data (re-encrypted in the rewritten copy)
        $data_mask = { DD 34 E8 79 D8 66 11 54 28 E7 DC B4 3F B8 BF 11 4B 48 6B F2 7B 19 EA 88 06 4B B1 7B D1 03 57 39 }
        $data_domain_ct = { 27 2D 27 95 82 22 82 16 06 DE D2 B9 E7 E3 30 B5 DB D4 97 8D 76 D3 0A C5 0D 7C 3C 16 BB 09 AC 14 }
        $data_domain_key = { A0 3A 02 45 81 3A 0B 49 CA 92 02 E5 7A 2E AC F8 5B 6A D2 5C 0E E3 A4 72 71 90 A9 99 13 28 D9 F7 }
        $data_strtab_key = { 34 EB 82 4C 10 6E FC 30 3B A8 09 E2 AD D5 62 27 FE 83 C8 4E 97 21 11 56 4D 04 F7 F8 FB 54 F9 D6 }

    condition:
        uint16(0) == 0x5A4D and uint16(uint32(0x3C) + 4) == 0x014C and filesize < 1MB and
        (all of ($code_*) or 3 of ($data_*))
}

rule CYFAR_MALWARE_ProtokolClient_Decrypted_Strings
{
    meta:
        author = "Cyfar"
        category = "malware"
        description = "Decrypted protokol-client string table in a process memory dump or an unpacked copy: six or more NUL-terminated protokol names (state files, install names, protocol labels). The binaries on disk keep these strings ChaCha20-encrypted, so this rule is for memory and decrypted dumps."
        date = "2026-12-16"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-2-of-4-from-mips-to-iis-protokol-client-adds-a-monero-miner.md"

    strings:
        $s01 = ".protokol-instances\x00"
        $s02 = "/protokol-client.installed\x00"
        $s03 = "/protokol-client.pid\x00"
        $s04 = "/protokol-client.prev\x00"
        $s05 = "/protokol-client.update.tmp\x00"
        $s06 = "PROTOKOL/BLOB/V2\x00"
        $s07 = "PROTOKOL_LINKS_CAP\x00"
        $s08 = "PROTOKOL_LINK_IDX\x00"
        $s09 = "PROTOKOL_SESS_GEN\x00"
        $s10 = "protokol service\x00"
        $s11 = "protokol-bc-deleg-v1\x00"
        $s12 = "protokol-client.exe\x00"
        $s13 = "protokol-client.old\x00"
        $s14 = "protokol-v1-bc-nk\x00"
        $s15 = "protokol-v1-bc-nk-conf\x00"
        $s16 = "protokol-v1-bc-nk-deleg\x00"
        $s17 = "protokol-v1-bc-nk-deleg-conf\x00"
        $s18 = "protokol-v1-nk\x00"
        $s19 = "protokol-v1-nk-conf\x00"
        $s20 = "protokol-v1-resume\x00"
        $s21 = "protokol-v1-resume-proof\x00"
        $s22 = "protokol.lock\x00"
        $s23 = "protokol.single\x00"
        $s24 = "protokol-client\x00"
        $s25 = "\x00protokol-client.update.tmp\x00"  // leading NUL so it does not also count inside $s05

    condition:
        6 of them
}

rule CYFAR_HUNTING_ProtokolClient_XOR_Masked_Crypto_Constants
{
    meta:
        author = "Cyfar"
        category = "info"
        description = "Hunting: a PE or ELF that stores the ChaCha20 constant or the Ed25519 signature domain string XORed with a single byte, the masking protokol-client uses (0xA5 in the known builds). Catches a build that changes the mask byte; also catches unrelated software that masks the same constants, so review each hit."
        date = "2026-12-16"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-2-of-4-from-mips-to-iis-protokol-client-adds-a-monero-miner.md"

    strings:
        $sigma = "expand 32-byte k" xor(0x01-0xff)
        $ed25519_dom = "SigEd25519 no Ed25519 collisions" xor(0x01-0xff)

    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and filesize < 8MB and any of them
}

rule CYFAR_MALWARE_ProtokolClient_PowerShell_Stager
{
    meta:
        author = "Cyfar"
        category = "malware"
        description = "PowerShell stager sent as -EncodedCommand through NemesIIS in December 2026: picks w64 or w32 from the processor architecture, downloads it from an IP-literal host under a 20-character path token with the proxy disabled, writes an 8-hex-digit .exe into the first writable temp folder, and starts it hidden or through WMI."
        date = "2026-12-16"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/nemesiis-part-2-of-4-from-mips-to-iis-protokol-client-adds-a-monero-miner.md"
        sha256 = "262c4c7d2b7b2b02df46203caa83289c421b2182f59e74f1d8f009bc2757249b"

    strings:
        $url = /https?:\/\/\d{1,3}(\.\d{1,3}){3}(:\d{1,5})?\/[A-Za-z0-9]{20}\/'/ ascii wide
        $a1 = "PROCESSOR_ARCHITEW6432" ascii wide nocase
        $a2 = "+='w64'" ascii wide
        $a3 = "+='w32'" ascii wide
        $a4 = "GetEmptyWebProxy" ascii wide nocase
        $a5 = "C:\\inetpub\\temp" ascii wide nocase
        $a6 = "[wmiclass]'Win32_Process'" ascii wide nocase
        $a7 = /Join-Path \$d '[0-9a-f]{8}\.exe'/ ascii wide
        $a8 = /Write-Output 'OK[0-9a-f]{6}'/ ascii wide

    condition:
        filesize < 64KB and $url and 5 of ($a*)
}
