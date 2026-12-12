rule CYFAR_MALWARE_TDGate_HTTPS_Gate_Fallback {
    meta:
        description = "TDGate Rust builds with the /httpsGate?op= HTTPS fallback and /poolGate routes (Linux ELF and Windows PE)"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-11"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md"
        sha256 = "6324a862350dda09217a62f19f42fdbcd727d7638c2ddaab42d35b79c74a2be5"
        severity = "critical"
        tlp = "clear"
    strings:
        $r_open = "/Q1fc8a9OCb7AsC6f/httpsGate?op=open&token=" ascii
        $r_poll = "/Q1fc8a9OCb7AsC6f/httpsGate?op=poll&id=" ascii
        $r_stream = "/Q1fc8a9OCb7AsC6f/httpsGate?op=stream&id=" ascii
        $r_data = "/Q1fc8a9OCb7AsC6f/httpsGate?op=data&id=" ascii
        $r_pool = "/Q1fc8a9OCb7AsC6f/poolGate" ascii
        $r_tunnel = "/Q1fc8a9OCb7AsC6f/wsTunnel" ascii
    condition:
        (uint32(0) == 0x464C457F or uint16(0) == 0x5A4D) and
        filesize > 500000 and filesize < 10000000 and
        2 of ($r_open, $r_poll, $r_stream, $r_data) and
        $r_pool and $r_tunnel
}

rule CYFAR_MALWARE_TDGate_Pool_Bootstrap_Slots {
    meta:
        description = "TDGate Rust builds with the poolGate route or a configured bootstrap-URL slot (Linux ELF and Windows PE)"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-11"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md"
        sha256 = "6324a862350dda09217a62f19f42fdbcd727d7638c2ddaab42d35b79c74a2be5"
        severity = "critical"
        tlp = "clear"
    strings:
        $path_token = "Q1fc8a9OCb7AsC6f" ascii
        $gate_token = "ChangeMe_GateToken_9f3K" ascii
        $enc_proto = "td-enc-v1" ascii
        $r_pool = "/Q1fc8a9OCb7AsC6f/poolGate" ascii
        $r_tunnel = "/Q1fc8a9OCb7AsC6f/wsTunnel" ascii
        $s_boot = "@@TDBOOT@@" ascii
        $s_host = "@@TDHOST@@" ascii
        $s_tunp = "@@TDTUNP@@" ascii
        $e_repool = "TD_REPOOL" ascii
    condition:
        (uint32(0) == 0x464C457F or uint16(0) == 0x5A4D) and
        filesize > 500000 and filesize < 10000000 and
        $path_token and
        (
            ($r_pool and $r_tunnel and ($enc_proto or $gate_token)) or
            ($s_boot and $s_host and $s_tunp and $e_repool)
        )
}

rule CYFAR_MALWARE_TDGate_Windows_PE {
    meta:
        description = "TDGate Rust agent built for Windows x86-64 (win_stager.exe, agent-windows.exe and the same strings reported for nw.exe)"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-11"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md"
        sha256 = "5b01f8b2cbf5446008e41ad27686fde875126b4ca9a65acf7a372727f2226015"
        severity = "critical"
        tlp = "clear"
    strings:
        $drives = "__TD_DRIVES__" ascii
        $path_token = "Q1fc8a9OCb7AsC6f" ascii
        $gate_token = "ChangeMe_GateToken_9f3K" ascii
        $enc_proto = "td-enc-v1" ascii
        $tun_local = "td-tun.local" ascii
        $gate_local = "td-gate.local" ascii
        $tunhello = "TUNHELLO" ascii
        $builder = "/Users/hackma/.cargo/registry" ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize > 500000 and filesize < 10000000 and
        $drives and $path_token and $enc_proto and
        2 of ($gate_token, $tun_local, $gate_local, $tunhello, $builder)
}

rule CYFAR_MALWARE_TDGate_PHP_Edition_Stub {
    meta:
        description = "TDGate PHP edition stub: a Base64 blob XORed with a constant byte and passed to eval, or the same blob carrying the TDGate config and token"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-11"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md"
        sha256 = "44babfec79942717b196435376d782823493ab4571adb0b9c606812cc6f0d1e7"
        severity = "critical"
        tlp = "clear"
    strings:
        $head = "<?php define('AG_SELF',__FILE__);" ascii
        $b64 = "base64_decode('" ascii
        $xor_loop = /chr\(ord\(\$[A-Za-z_][A-Za-z0-9_]*\[\$[A-Za-z_][A-Za-z0-9_]*\]\)\^0x[0-9A-Fa-f]{2}\)/ ascii
        $eval = /eval\(\$[A-Za-z_][A-Za-z0-9_]*\);/ ascii
        // Base64 of the decoded token and config line after the 0x5A XOR, at the three Base64 alignments.
        $x_tok0 = "GTI7ND0/Fz8FHTsuPw41MT80BWM8aR" ascii
        $x_tok1 = "kyOzQ9Pxc/BR07Lj8ONTE/NAVjPGkR" ascii
        $x_tok2 = "ZMjs0PT8XPwUdOy4/DjUxPzQFYzxpE" ascii
        $x_cfg0 = "Pj88MzQ/cn0bHQUSFQkOfXZ6fRoaDh4SFQkOGh" ascii
        $x_cfg1 = "4/PDM0P3J9Gx0FEhUJDn12en0aGg4eEhUJDhoa" ascii
        $x_cfg2 = "+PzwzND9yfRsdBRIVCQ59dnp9GhoOHhIVCQ4aG" ascii
    condition:
        filesize > 5000 and filesize < 5000000 and
        (
            ($head at 0 and $b64 and $xor_loop and $eval) or
            (1 of ($x_tok*) and 1 of ($x_cfg*))
        )
}

rule CYFAR_MALWARE_TDGate_PHP_Edition_Decoded {
    meta:
        description = "TDGate PHP edition after decoding: AG_HOST, AG_PORT, AG_TUNPORT and AG_TOKEN configuration with the agent handlers"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-11"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md"
        sha256 = "44babfec79942717b196435376d782823493ab4571adb0b9c606812cc6f0d1e7"
        severity = "critical"
        tlp = "clear"
    strings:
        $c_host = "define('AG_HOST', '@@TDHOST@@" ascii
        $c_port = "define('AG_PORT', '@@TDPORT@@" ascii
        $c_tun = "define('AG_TUNPORT', '@@TDTUNP@@" ascii
        $c_token = "define('AG_TOKEN', 'ChangeMe_GateToken_9f3K')" ascii
        $f_host = "function ag_host()" ascii
        $f_id = "function ag_id(" ascii
        $e_salt = "getenv('TD_IDSALT')" ascii
        $e_via = "getenv('TD_HOST')" ascii
    condition:
        filesize > 5000 and filesize < 5000000 and
        3 of ($c_*) and 2 of ($f_*, $e_*)
}

rule CYFAR_MALWARE_TDGate_Linux_Loader_Script {
    meta:
        description = "TDGate Linux shell loaders (stg.sh, stg2.sh, diag.sh, .tdins.sh, the November 26th Docker loader, the October direct dropper and the December 11th base64-wrapped loader) that start .td-agent or a hidden stage with --bypass"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-11"
        modified = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md"
        sha256 = "d395353ef0e2dbf8ac99e1ff15bba6fad334f45d83899e1836a865574a76bc48"
        severity = "high"
        tlp = "clear"
    strings:
        $agent = ".td-agent" ascii
        $bypass = "--bypass" ascii
        $reboot = "@reboot nohup" ascii
        $lock = "/tmp/.td-agent.lock" ascii
        $ins = ".tdins.sh" ascii
        $path = "/Q1fc8a9OCb7AsC6f/" ascii
        $proj = "TD_PROJ" ascii
        $d_cdn = "cdn.876553.xyz" ascii
        $d_123 = "123872.xyz" ascii
        $d_ip = "130.94.37.220" ascii
        $r2 = ".r2.dev/agent-linux" ascii
        $ua = "Wget/1.21.4" ascii
        // The December 11th loader is "echo '<base64>' | base64 -d | sh": the same strings at the three Base64 alignments.
        $agent_b64 = ".td-agent" base64
        $bypass_b64 = "--bypass" base64
        $reboot_b64 = "@reboot nohup" base64
        $lock_b64 = "/tmp/.td-agent.lock" base64
        $ins_b64 = ".tdins.sh" base64
        $b64_decode = /base64[ \t]+(-d|-D|--decode)/ ascii
    condition:
        filesize < 20000 and
        (
            (
                $agent and $bypass and
                ($reboot or $lock or $ins) and
                1 of ($path, $proj, $d_cdn, $d_123, $d_ip, $r2, $ua)
            ) or
            (
                $b64_decode and $agent_b64 and $bypass_b64 and
                ($reboot_b64 or $lock_b64 or $ins_b64)
            ) or
            (
                $path and $bypass and 1 of ($d_cdn, $d_123, $d_ip, $r2)
            )
        )
}

rule CYFAR_MALWARE_TDGate_PowerShell_Loader {
    meta:
        description = "TDGate Windows PowerShell loader that saves the agent as svchost.exe in the temp directory and starts it hidden with --bypass (ASCII or UTF-16 script text)"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-11"
        modified = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/tdgates-operator-server-c2-rotations-and-shared-nemesiis-sources.md"
        sha256 = "02d150e4a3801d3f8f3ceb00d4e2d2a88f24e7701d1479642d1c98e9358e9ea6"
        severity = "high"
        tlp = "clear"
    strings:
        $save = /(\$env:TEMP|%TEMP%)\\svchost\.exe/ ascii wide nocase
        $start = "Start-Process" ascii wide nocase
        $bypass = "--bypass" ascii wide
        $hidden = "-WindowStyle Hidden" ascii wide nocase
        $iwr = /(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)/ ascii wide nocase
        $certutil = "certutil -urlcache -split -f" ascii wide nocase
    condition:
        filesize < 8000 and
        $save and $start and $bypass and $hidden and
        ($iwr or $certutil)
}
