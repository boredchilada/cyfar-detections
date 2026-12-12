rule CYFAR_MALWARE_CogniCleaner_WordPress_Plugin {
    meta:
        description = "Detects unpacked cogni-cleaner and lite-speed-cache-cogni WordPress plugin PHP files, planted helper MU-plugins, and cogni ClickFix/rival-removal JavaScript across contract rotations"
        author = "Cyfar"
        category = "malware"
        date = "2026-11-30"
        modified = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md"
        sha256 = "992c34765d8ead4058e67e0ac533a313b71ebf8dd1c9c7185c34d3a1a2feb941"
        severity = "high"
        tlp = "clear"
    strings:
        $php_open = "<?php" ascii
        $php_b64 = "COGNI_CAPTCHA_JS_B64" ascii
        $php_ping = "0cogni-ping.php" ascii
        $php_guard = "0cogni-guard.php" ascii
        $php_rival = "0cogni-rival.php" ascii
        $php_html_ping = "<!--COGNI_PING-->" ascii
        $php_opt = "cogni_captcha_js" ascii
        $php_rival_opt = "cogni_rival_kill_js" ascii
        $php_rival_hdr = "Plugin Name: 0cogni-rival" ascii
        $php_rival_id = "cogni-rival-kill-mu" ascii
        $php_cleanup_opt = "litespeed_cache_rival_cleanup_v5" ascii
        $php_rival_cmt = "lsc-cogni-rival-kill-" ascii
        $b64_rival_fn = "lscCogniRivalKillInit" base64
        $b64_track = "0xB6bC9e1D0b2fB96Ab7C47E04Cb0BE477410bC1f2" base64
        $b64_w1 = "0xf70730A4E5b89B6C6E02EdaeD582badf6465e9D9" base64
        $b64_w2 = "0x289FD372FC932A5C68846b97E249A4e4299f4f48" base64
        $php_upd_push = "lsc_cogni_self_update_push" ascii
        $php_upd_ping = "lsc_cogni_self_update_ping" ascii
        $php_lock_act = "lsc_cogni_lock_uploads" ascii
        $php_lock_cmt = "lsc-cogni-upload-lock" ascii
        $js_root = "#bw-cf-root" ascii
        $js_rival_fn = "lscCogniRivalKillInit" ascii
        $js_rival_var = "__cogniRivalKill" ascii
        $js_cogni_cfg = "cogni_link_cfg" ascii
        $js_graft_esc = "escapeCmdExeQuotedArg" ascii
        $js_graft_cmd = "buildClipboardCommand" ascii
        $js_graft_post = "buildPostDataFields" ascii
        $js_graft_avt = "window.__AVT_" ascii
        $js_graft_os = "OS_INSTRUCTION_PACKS" ascii
        $js_graft_c1 = "linkConfigContract" ascii
        $js_graft_c2 = "payloadUrlContract" ascii
        $js_graft_chain = "fetchPayloadUrlsFromChain" ascii
        $js_track = "0xB6bC9e1D0b2fB96Ab7C47E04Cb0BE477410bC1f2" ascii nocase
        $js_w1 = "0xf70730A4E5b89B6C6E02EdaeD582badf6465e9D9" ascii nocase
        $js_w2 = "0x289FD372FC932A5C68846b97E249A4e4299f4f48" ascii nocase
    condition:
        filesize < 2097152 and
        uint16(0) != 0x2123 and (
            (
                $php_open in (0..16) and (
                    1 of ($b64_*) or
                    2 of ($php_b64, $php_ping, $php_guard, $php_rival, $php_html_ping, $php_opt, $php_rival_opt, $php_rival_hdr, $php_rival_id, $php_cleanup_opt, $php_rival_cmt) or
                    ($php_upd_push and $php_upd_ping) or
                    ($php_lock_act and $php_lock_cmt)
                )
            ) or
            ($js_root and $js_track and ($js_w1 or $js_w2 or $js_cogni_cfg)) or
            ($js_root and ($js_graft_avt or $js_graft_os or $js_graft_c1 or $js_graft_c2) and 3 of ($js_graft_esc, $js_graft_cmd, $js_graft_post, $js_graft_avt, $js_graft_os, $js_graft_c1, $js_graft_c2, $js_graft_chain)) or
            ($js_root and $js_rival_fn and $js_rival_var)
        )
}

rule CYFAR_MALWARE_VantageSync_Collector_PE {
    meta:
        description = "Detects the native x64 HarborSync and VantageSync C++ collector suite (hbsync.exe, hbcore.dll, and hbscan.dll) across persona rebrands and contract rotations"
        author = "Cyfar"
        category = "malware"
        date = "2026-11-30"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md"
        sha256 = "b425a48b1adf6dc764e3196762f65c6b810049897d047cec6e75986b8d019d75"
        severity = "high"
        tlp = "clear"
    strings:
        $hdr = "X-Collector-Token" wide
        $uri_id = "/api/client/identify" wide
        $uri_hb = "/api/client/heartbeat" wide
        $uri_up = "/api/client/upload" wide
        $uri_wl = "/api/client/wallets" wide
        $log_te = "TeamEndpoint lookup ok" wide
        $upd_pfx = "hbs_update_" wide
        $scan_st = "\\state\\st2.dat" wide
        $mtx_vs = "Local\\VantageSync_Running" wide
        $mtx_hb = "Local\\HarborSync_Running" wide
        $mtx_ps = "Local\\PrintSpoolHost_Running" wide
        $ctr = "0xb5a3db644aad5124b17BF96c3782D5d7623b89fD" wide nocase
        $core_exp1 = "HbCoreKillOldProcesses" ascii
        $core_exp2 = "HbCoreKillProcessesInDir" ascii
        $core_exp3 = "HbCoreRun" ascii
        $core_exp4 = "HbCoreStop" ascii
        $scan_exp1 = "HbScanSetServerUrl" ascii
        $scan_exp2 = "HbScanStart" ascii
        $scan_exp3 = "HbScanStop" ascii
    condition:
        uint16(0) == 0x5A4D and
        uint32(0x3C) < filesize - 4 and
        uint32(uint32(0x3C)) == 0x00004550 and
        filesize < 5242880 and (
            ($hdr and 3 of ($uri_id, $uri_hb, $uri_up, $uri_wl)) or
            ($log_te and ($hdr or $upd_pfx or 1 of ($mtx_*))) or
            ($ctr and 1 of ($uri_*)) or
            (3 of ($core_exp1, $core_exp2, $core_exp3, $core_exp4)) or
            (2 of ($scan_exp1, $scan_exp2, $scan_exp3) and ($hdr or $uri_wl or $scan_st))
        )
}

rule CYFAR_MALWARE_ABE_Payload_COM_Helper {
    meta:
        description = "Detects x64 PE32+ DLL helpers implementing environment-variable-gated COM IElevator App-Bound Encryption decryption calls"
        author = "Cyfar"
        category = "malware"
        date = "2026-11-30"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md"
        sha256 = "47a76888121a06bf9d56313b21be269a3b5acb32a7c25c0ef8c4739e219c27ce"
        severity = "high"
        tlp = "clear"
    strings:
        $e_in = "ABE_IN" ascii wide
        $e_out = "ABE_OUT" ascii wide
        $e_clsid = "ABE_CLSID" ascii wide
        $e_iid = "ABE_IID" ascii wide
        $msg = "decrypt_fail iid=" ascii wide
        $api_cci = "CoCreateInstance" ascii
        $api_cspb = "CoSetProxyBlanket" ascii
        $api_genv = "GetEnvironmentVariable" ascii
    condition:
        uint16(0) == 0x5A4D and
        uint32(0x3C) < filesize - 28 and
        uint32(uint32(0x3C)) == 0x00004550 and
        uint16(uint32(0x3C) + 4) == 0x8664 and
        uint16(uint32(0x3C) + 24) == 0x020B and
        (uint16(uint32(0x3C) + 22) & 0x2000) != 0 and
        filesize < 524288 and (
            (all of ($e_in, $e_out, $e_clsid, $e_iid) and $api_cci and $api_cspb and $api_genv) or
            (3 of ($e_in, $e_out, $e_clsid, $e_iid) and $msg)
        )
}

rule CYFAR_MALWARE_ContagiousInterview_Mac_Clipwatcher {
    meta:
        description = "Detects the compiled Swift macOS pasteboard and modifier-key surveillance helper (mac-clipwatcher / com.keywatcher.agent) delivered alongside Contagious Interview Stage 6 modules"
        author = "Cyfar"
        category = "malware"
        date = "2026-11-30"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md"
        sha256 = "1e0cfdb71df64e16052af7159f996d794736540c2ba3e9864777bbbd16879b18"
        severity = "high"
        tlp = "clear"
    strings:
        $id = "com.keywatcher.agent" ascii
        $log = "Clipboard + modifier capture active" ascii
        $fn_pb = "readPasteboard" ascii
        $fn_mod = "startModifierCapture" ascii
        $fn_snap = "writeSnapshot" ascii
        $fn_evt = "writeModEvent" ascii
    condition:
        (uint32(0) == 0xFEEDFACF or (uint32be(0) == 0xCAFEBABE and uint32be(4) > 0 and uint32be(4) < 20)) and
        filesize < 5242880 and (
            ($id and $log) or
            ($id and 2 of ($fn_pb, $fn_mod, $fn_snap, $fn_evt)) or
            ($log and 3 of ($fn_pb, $fn_mod, $fn_snap, $fn_evt))
        )
}

rule CYFAR_MALWARE_OtterCookie_VSCode_Session_Package {
    meta:
        description = "Detects forged VS Code extension package.json C2 responses carrying an obfuscated Contagious Interview Stage 5 JavaScript payload inside a top-level sessions field"
        author = "Cyfar"
        category = "malware"
        date = "2026-11-30"
        modified = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/cogni-cleaner-wordpress-clickfix-etherhiding.md"
        sha256 = "97d5107a16fceca45f8f505afbda9a1befddb92150a331065b531c67ead966bc"
        severity = "high"
        tlp = "clear"
    strings:
        $pkg_eng = "\"engines\"" ascii
        $pkg_vsc = "\"vscode\"" ascii
        $pkg_cnt = "\"contributes\"" ascii
        $pkg_name = "\"name\"" ascii
        $pkg_ver = "\"version\"" ascii
        $inj = /"sessions"[ \t\r\n]{0,16}:[ \t\r\n]{0,16}"(function[ (]|var |const |let |\(function|!function|\(\(\)[ \t]{0,4}=>|async )/ ascii
    condition:
        filesize < 10485760 and
        2 of ($pkg_*) and
        $inj
}
