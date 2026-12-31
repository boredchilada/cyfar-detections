rule CYFAR_MALWARE_Silasloit_File_Manager
{
    meta:
        sha256 = "8156856e72d1e0074fa8dc7bc5cd9122807bafefb5fd66dab18d5f00c9643b26"
        description = "PHP file managers delivered through WP Rocket: the wrapped SILASLOIT FM file (reversed Base64 and gzinflate behind split function names), its plain code, the smaller plain file manager that shares its RLFM_ marker, or the plugin SILASLOIT FM writes to hide an administrator"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-30"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/wp-rocket-dirty-wrap-copy-fail.md"
        severity = "high"
        tlp = "clear"

    strings:
        $wrap_names = "$a='base'.'64_decode';$b='gzin'.'flate';" ascii
        $wrap_eval = "@eval($b($a(strrev($c))));" ascii
        $mark = "$RLFM_MARK='RLFM_" ascii
        $forced = "RLFM_ROOT_FORCED" ascii
        $ping = "isset($_GET['ping'])" ascii
        $prompt = "silas@fm:" ascii
        $hidden_meta = "_sl_hidden_admin" ascii
        $hidden_hook = "pre_user_query" ascii
        $fn_wpadmin = "function sl_wpadmin(" ascii
        $fn_diag = "function sl_diag_step(" ascii
        $fn_wproot = "function sl_wp_find_root(" ascii
        $fn_unzip = "function fsm_unzip(" ascii
        $fn_zdir = "function fsm_zdir(" ascii

    condition:
        filesize < 1MB and
        (
            ($wrap_names and $wrap_eval) or
            ($mark and $ping) or
            ($forced and 1 of ($fn_*)) or
            ($prompt and 1 of ($fn_*)) or
            ($hidden_meta and $hidden_hook) or
            2 of ($fn_*)
        )
}

rule CYFAR_EXPLOIT_CopyFail_Setuid_Patcher
{
    meta:
        sha256 = "0e304dfa02da17f0789fd143f0a27a657ac3ad0325468dff680b6ecbab00006a"
        description = "Linux ELF build of a Copy Fail exploit that tests a setuid program with --check, patches it in memory and leaves a setuid copy of bash named .rb"
        author = "Cyfar"
        category = "exploit"
        date = "2026-12-30"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/wp-rocket-dirty-wrap-copy-fail.md"
        severity = "high"
        tlp = "clear"

    strings:
        $check_yes = "CHECK=YES target=%s" ascii
        $check_no = "CHECK=NO target=%s" ascii
        $patch_fail = "PATCH_FAIL target=%s" ascii
        $done = "EXPLOIT_DONE target=%s rc=%d" ascii
        $copy = "cp /bin/bash ./.rb" ascii
        $mode = "chmod 4755 ./.rb" ascii

    condition:
        uint32(0) == 0x464c457f and filesize < 4MB and 3 of them
}

rule CYFAR_EXPLOIT_DirtyWrap_Su_Page_Cache
{
    meta:
        sha256 = "38a6dda56a38f2476599330e8c6222dbcd39c97956b8c0d037a4438813c98080"
        description = "Dirty Wrap exploit that changes the in-memory copy of su through a kernel TLS socket: the ELF builds that print their steps, or the Python version"
        author = "Cyfar"
        category = "exploit"
        date = "2026-12-30"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/wp-rocket-dirty-wrap-copy-fail.md"
        severity = "high"
        tlp = "clear"

    strings:
        $elf_ulp = "setsockopt TCP_ULP tls" ascii
        $elf_tx = "setsockopt TLS_TX" ascii
        $elf_splice = "splice pipe->sock (su)" ascii
        $elf_cache = "/bin/su now runs your code from cache" ascii
        $elf_banner = "kTLS page-cache corruption local privesc" ascii
        $py_ulp = "setsockopt(SOL_TCP, TCP_ULP, b\"tls\")" ascii
        $py_tx = "setsockopt(SOL_TLS, TLS_TX," ascii
        $py_targets = "TARGET_CANDIDATES = (\"/bin/su\", \"/usr/bin/su\")" ascii
        $py_splice = "libc.vmsplice" ascii

    condition:
        (uint32(0) == 0x464c457f and filesize < 4MB and 3 of ($elf_*)) or
        (filesize < 200KB and $py_ulp and 2 of ($py_tx, $py_targets, $py_splice))
}
