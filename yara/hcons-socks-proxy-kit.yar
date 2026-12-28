// hcons agents, the wincomp loader and the Linux and FreeBSD installers

rule CYFAR_MALWARE_Hcons_Wincomp_Loader
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-28"
        description = "Windows loader that carries an encrypted hcons agent at the end of the file. The last 12 bytes are the payload size and the marker HX01"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/hcons-a-socks-proxy-kit-for-windows-linux-and-netscaler.md"
        sha256 = "1adfff16b115bd0a57e9d90d823816d963c7f249877b43cd21ae151a43fda413"

    strings:
        $w1 = "--hx-init" wide
        $w2 = "hollow failed" ascii wide
        $w3 = "hx_%lx.exe" wide

    condition:
        uint16(0) == 0x5A4D and filesize > 1KB and filesize < 40MB and
        uint32(filesize - 4) == 0x31305848 and
        uint32(filesize - 8) == 0 and uint32(filesize - 12) < filesize and
        1 of ($w*)
}

rule CYFAR_MALWARE_Hcons_Agent
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-28"
        description = "hcons agent for Windows, Linux, FreeBSD or ARM, on disk or in a memory dump, by the X-Hcons headers it sends to its panel. Packed copies match only in memory"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/hcons-a-socks-proxy-kit-for-windows-linux-and-netscaler.md"
        sha256 = "c49feb4ecab81232ea827d34ebc16723db3d3717542393d7e91bfed256628045"

    strings:
        $h1 = "X-Hcons-Name" ascii
        $h2 = "X-Hcons-Host" ascii
        $h3 = "X-Hcons-Domain" ascii
        $h4 = "X-Hcons-OS" ascii
        $ws = "Sec-WebSocket-Key" ascii

    condition:
        3 of ($h*) and $ws
}

rule CYFAR_MALWARE_Hcons_Unix_Installer
{
    meta:
        author = "Cyfar"
        category = "malware"
        date = "2026-12-28"
        description = "hcons installer for Linux or FreeBSD and NetScaler, or a file it writes: the watchdog script, the cron file, or the block in rc.netscaler or crontab"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/hcons-a-socks-proxy-kit-for-windows-linux-and-netscaler.md"
        sha256 = "4680caa2cb855f1630ec18ab1516f5b9fa5ec3a771399ea09e936ed7d2924bd6"

    strings:
        $payload = "__HCONS_PAYLOAD_BELOW__" ascii
        $begin = "# >>> hcons agent >>>" ascii
        $end = "# <<< hcons agent <<<" ascii
        $wd1 = "# hcons: agent recovery (binary and process)" ascii
        $wd2 = "# hcons agent keepalive" ascii
        $wd3 = "/usr/share/.hcons/" ascii
        $wd4 = "/usr/lib/hcons/wd" ascii
        $wd5 = ".hagent" ascii
        $own = "CYFAR HUNTING" ascii

    condition:
        filesize < 30MB and not $own and
        ($payload or ($begin and $end) or $wd1 or ($wd2 and 1 of ($wd3, $wd4, $wd5)))
}
