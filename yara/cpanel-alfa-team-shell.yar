// cpanel-alfa-team-shell.yar
// cPanel Exploit Attempt Uncovers Alfa Team Shell and AnonSec LPE Chain
// https://github.com/boredchilada/cyfar-detections

rule CYFAR_MALWARE_Alfa_Team_Shell_4_1_Tesla
{
    meta:
        description = "Detects Alfa Team Shell 4.1 Tesla source code or single Base64 wrapper"
        author = "Cyfar"
        category = "malware"
        date = "2026-09-20"
        modified = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cpanel-exploit-attempt-uncovers-alfa-team-shell-and-anonsec-lpe-chain.md"
        sha256 = "2f1f63b7d2fe56fdad569712ecb92e4ffd6099f2f2a6cf7fbdbe76349490a45f"

    strings:
        $pw_plain = "function alfapwchanger()" ascii
        $pw_b64 = "function alfapwchanger()" base64
        $mysql_plain = "function alfaMysqlApi(e,t)" ascii
        $mysql_b64 = "function alfaMysqlApi(e,t)" base64

    condition:
        filesize < 8MB and
        ($pw_plain or $pw_b64) and
        ($mysql_plain or $mysql_b64)
}
