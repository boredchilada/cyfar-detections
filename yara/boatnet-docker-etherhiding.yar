// boatnet-docker-etherhiding.yar
// Get Boated: Docker-Delivered Mirai-Linked Malware With EtherHiding C2
// https://github.com/boredchilada/cyfar-detections

rule CYFAR_MALWARE_Boatnet_Packed_Suffix
{
    meta:
        description = "Boatnet UPX-packed ELF carrying the shared 16-byte suffix at or near the end of the file, the suffix that breaks stock UPX unpacking"
        author = "Cyfar"
        category = "malware"
        date = "2026-09-25"
        modified = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/get-boated-docker-delivered-mirai-linked-malware-with-etherhiding-c2.md"
        sha256 = "132ce4e05bfb237b59417ef958ad0a4eb753a0084dc827f8d36eb57971b7707f"

    strings:
        $upx = "UPX!" ascii
        $suffix = "BN4/mG7otq7uVCjF" ascii

    condition:
        uint32(0) == 0x464c457f and
        filesize < 1MB and
        #upx >= 2 and
        // The sample ends with the suffix; allow bytes appended after it, which change the hash but not the family
        $suffix in (filesize - 65536 .. filesize)
}

rule CYFAR_MALWARE_Boatnet_Unpacked_EtherHiding
{
    meta:
        description = "Unpacked Boatnet ELF: family marker or embedded Polygon EtherHiding contract, selector, and RPC providers"
        author = "Cyfar"
        category = "malware"
        date = "2026-09-25"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/get-boated-docker-delivered-mirai-linked-malware-with-etherhiding-c2.md"
        sha256 = "9c47bda7b9ad9aaff10af520fbd2a6a0daa35368d5748d9a1fc3e02cf4efc300"

    strings:
        $family = "boatnet-unit-v2" ascii
        $contract = "0x5D5abC33a4e5C602a002815d93806b204324D1a1" ascii nocase
        $selector = "6d4ce63c" ascii
        $rpc1 = "polygon.drpc.org" ascii
        $rpc2 = "polygon-bor.publicnode.com" ascii
        $rpc3 = "polygon.gateway.tenderly.co" ascii

    condition:
        uint32(0) == 0x464c457f and
        filesize < 4MB and
        ($family or ($contract and $selector and 2 of ($rpc*)))
}
