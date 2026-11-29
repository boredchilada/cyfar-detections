rule CYFAR_MALWARE_CogniCleaner_WordPress_Plugin {
    meta:
        description = "Detects unpacked cogni-cleaner and lite-speed-cache-cogni WordPress plugin PHP files, extracted helper MU-plugins, and ClickFix/rival-removal JavaScript modules"
        author = "Cyfar"
        date = "2026-11-27"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md"
        sha256 = "992c34765d8ead4058e67e0ac533a313b71ebf8dd1c9c7185c34d3a1a2feb941"
        severity = "high"
        tlp = "clear"
    strings:
        $php_b64 = "COGNI_CAPTCHA_JS_B64" ascii
        $php_ping = "0cogni-ping.php" ascii
        $php_opt = "cogni_captcha_js" ascii
        $php_upd_push = "lsc_cogni_self_update_push" ascii
        $php_upd_ping = "lsc_cogni_self_update_ping" ascii
        $php_lock_act = "lsc_cogni_lock_uploads" ascii
        $php_lock_cmt = "lsc-cogni-upload-lock" ascii
        $js_root = "#bw-cf-root" ascii
        $js_rival_fn = "lscCogniRivalKillInit" ascii
        $js_rival_var = "__cogniRivalKill" ascii
        $js_cogni_cfg = "cogni_" ascii
        $js_track = "0xB6bC9e1D0b2fB96Ab7C47E04Cb0BE477410bC1f2" ascii nocase
        $js_w1 = "0xf70730A4E5b89B6C6E02EdaeD582badf6465e9D9" ascii nocase
        $js_w2 = "0x289FD372FC932A5C68846b97E249A4e4299f4f48" ascii nocase
    condition:
        filesize < 2097152 and (
            ($php_b64 and $php_ping and $php_opt) or
            ($php_upd_push and $php_upd_ping) or
            ($php_lock_act and $php_lock_cmt) or
            ($js_root and $js_track and ($js_w1 or $js_w2 or $js_cogni_cfg)) or
            ($js_root and $js_rival_fn and $js_rival_var)
        )
}

rule CYFAR_MALWARE_VantageSync_Collector_PE {
    meta:
        description = "Detects the native x64 VantageSync surveillance and collector suite (hbsync.exe, hbcore.dll, and hbscan.dll) using verified UTF-16LE and export markers"
        author = "Cyfar"
        date = "2026-11-25"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md"
        sha256 = "b425a48b1adf6dc764e3196762f65c6b810049897d047cec6e75986b8d019d75"
        severity = "high"
        tlp = "clear"
    strings:
        $ua = "VantageSync/1.0" wide
        $run = "VantageSync Agent" wide
        $hdr = "X-Collector-Token" wide
        $mtx = "Local\\VantageSync_Running" wide
        $ctr = "0xb5a3db644aad5124b17BF96c3782D5d7623b89fD" wide nocase
        $uri = "/api/client/identify" wide
        $log = "TeamEndpoint lookup ok" wide
        $core_wnd = "VantageSyncWnd" wide
        $core_inp = "VantageSyncInput" wide
        $core_stop = "Local\\VantageSync_Stop2" wide
        $core_exp = "HbCoreKillOldProcesses" ascii
        $scan_uri = "/api/client/wallets" wide
        $scan_st = "\\state\\st2.dat" wide
        $scan_exp = "HbScanSetServerUrl" ascii
    condition:
        uint16(0) == 0x5A4D and
        uint32(0x3C) < filesize - 4 and
        uint32(uint32(0x3C)) == 0x00004550 and
        filesize < 5242880 and (
            ($ua and $hdr and $uri) or
            ($ctr and $uri) or
            ($mtx and $run and $log) or
            ($core_wnd and $core_inp and $core_stop and $core_exp) or
            ($hdr and $scan_uri and $scan_st and $scan_exp)
        )
}

rule CYFAR_MALWARE_ABE_Payload_COM_Helper {
    meta:
        description = "Detects the compact x64 PE32+ DLL helper build implementing environment-variable-gated COM IElevator App-Bound Encryption calls"
        author = "Cyfar"
        date = "2026-11-24"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md"
        sha256 = "47a76888121a06bf9d56313b21be269a3b5acb32a7c25c0ef8c4739e219c27ce"
        severity = "high"
        tlp = "clear"
    strings:
        $e_in = "ABE_IN" ascii
        $e_out = "ABE_OUT" ascii
        $e_clsid = "ABE_CLSID" ascii
        $e_iid = "ABE_IID" ascii
        $msg = "decrypt_fail iid=" ascii
    condition:
        uint16(0) == 0x5A4D and
        uint32(0x3C) < filesize - 28 and
        uint32(uint32(0x3C)) == 0x00004550 and
        uint16(uint32(0x3C) + 4) == 0x8664 and
        uint16(uint32(0x3C) + 24) == 0x020B and
        (uint16(uint32(0x3C) + 22) & 0x2000) != 0 and
        filesize < 65536 and
        all of them
}
