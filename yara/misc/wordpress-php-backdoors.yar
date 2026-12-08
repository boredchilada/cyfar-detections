// wordpress-php-backdoors.yar
// WordPress plugin backdoors, PHP backdoors and exploit request bodies captured by Cyfar WordPress honeypots
// No engagement report: context is in yara/misc/README.md
// https://github.com/boredchilada/cyfar-detections

rule CYFAR_MALWARE_WordPress_WT_Backdoor_Dropper_And_Dumper
{
    meta:
        description = "WordPress wt_* backdoor (REST wt/v1/op, AJAX wt_op), the fake plugin that drops it from base64, and its companion wp-config and database dumper"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-08"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/yara/misc/README.md"
        sha256_dumper = "1c33e4c01ee56d70f7fb701d04762a930ec4b394c1b4de5f27ee6bbae5f94e1b"

    strings:
        $wt_rest = "register_rest_route('wt/v1', '/op'" ascii
        $wt_ajax = "wp_ajax_nopriv_wt_op" ascii
        $wt_upd = "WT_UPDATE_NO_CODE" ascii
        $wt_self = "'no_self_payload'" ascii
        $wt_fmt = "%!(EXTRA string=" ascii
        $wtb_rest = "register_rest_route('wt/v1', '/op'" base64
        $wtb_ajax = "wp_ajax_nopriv_wt_op" base64
        $wtb_upd = "WT_UPDATE_NO_CODE" base64
        $wtb_self = "'no_self_payload'" base64
        $dmp_root = "ERR: no_wp_root (wp-load.php/wp-config.php not found" ascii
        $dmp_wpdb = "ERR: no_wpdb (wp-load.php loaded" ascii
        $dmp_only = "only=wp_options" ascii
        $dmp_out = "echo base64_encode($body);" ascii
        $dmpb_root = "ERR: no_wp_root (wp-load.php/wp-config.php not found" base64
        $dmpb_wpdb = "ERR: no_wpdb (wp-load.php loaded" base64

    condition:
        filesize < 500KB and
        (
            2 of ($wt_*) or
            2 of ($wtb_*) or
            3 of ($dmp_*) or
            1 of ($dmpb_*)
        )
}

rule CYFAR_MALWARE_WordPress_Fake_Sucuri_Hidden_Admin
{
    meta:
        description = "Fake Sucuri App Setup plugin and look-alikes that create an administrator and hide it from the user list, user counts and the REST API"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-08"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/yara/misc/README.md"
        sha256 = "c8e07067f95d3281e2070033dfe639da71603cee2f136b0b3b79109d82b596d0"

    strings:
        $php = "<?php" ascii nocase
        $fam1 = "sucuri_core_hide_from_users_list" ascii
        $fam2 = "sucuri_self_destruct" ascii
        $fam3 = "sucuri-app-core.php" ascii
        $fam4 = "_sucuri_hidden" ascii
        $fam5 = "sucuri_core_rest_remove_users_endpoint" ascii
        $fam6 = "Plugin Name: Sucuri App Setup" ascii
        $fam7 = "Plugin Name: Sucuri App Core" ascii
        $gen_ins = "wp_insert_user(" ascii
        $gen_role = "'administrator'" ascii
        $gen_where = "user_login !=" ascii
        $gen_h1 = "add_filter('pre_user_query'" ascii
        $gen_h2 = "add_filter('views_users'" ascii
        $gen_h3 = "add_filter('rest_user_query'" ascii

    condition:
        $php and filesize < 200KB and
        (
            2 of ($fam*) or
            ($gen_ins and $gen_role and $gen_where and 2 of ($gen_h*))
        )
}

rule CYFAR_MALWARE_WordPress_Easypost_SEO_Implant
{
    meta:
        description = "Easypost WordPress implant: signed endpoint, hidden SEO link placements, tracked hidden administrators and MU-plugin runtimes"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-08"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/yara/misc/README.md"

    strings:
        $php = "<?php" ascii nocase
        $s1 = "EASYPOST_ENDPOINT_CONFIG" ascii
        $s2 = "x-easypost-signature" ascii
        $s3 = "reconcile_portfolio_admin" ascii
        $s4 = "wsh_tracked_admin_ids" ascii
        $s5 = "SITE_HEALTH_RUNTIME_MANIFEST_V1" ascii
        $s6 = "easypost_sitewide_placements" ascii
        $s7 = "easypost_homepage_placements" ascii
        $s8 = "left:-11407px;top:-10560px;position:absolute;" ascii

    condition:
        $php and filesize < 512KB and 3 of ($s*)
}

rule CYFAR_MALWARE_PHP_UserAgent_Cookie_Split_Backdoor
{
    meta:
        description = "Small PHP backdoor, often saved as .txt or .ini, gated on a User-Agent value that joins base64 parts from Referer and a cookie and runs them with eval, include data:// or a shell function"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-08"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/yara/misc/README.md"

    strings:
        $php = "<?php" ascii nocase
        $kit_ua = "18.025.01.1022" ascii
        $kit_cookie = "session_id_wp" ascii
        $kit_ref = "/v=1\\.(.+)/" ascii
        $hdr_ua = "HTTP_USER_AGENT" ascii
        $hdr_ref = "HTTP_REFERER" ascii
        $hdr_cookie = "$_COOKIE[" ascii
        $b64 = "base64_decode(" ascii
        $exec1 = "eval(base64_decode(" ascii
        $exec2 = "data://text/plain;base64," ascii
        $exec3 = "shell_exec(" ascii
        $exec4 = "passthru(" ascii

    condition:
        $php and filesize < 10KB and
        (
            ($kit_ua and ($kit_cookie or $kit_ref)) or
            ($hdr_ua and $hdr_ref and $hdr_cookie and $b64 and 1 of ($exec*))
        )
}

rule CYFAR_ATTACK_PHP_Pearcmd_Config_Create_Body
{
    meta:
        description = "pearcmd.php config-create request body: a serialized PEAR config whose directory fields carry PHP code, used to turn a file inclusion into code execution"
        author = "Cyfar"
        category = "exploit"
        date = "2026-12-08"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/yara/misc/README.md"

    strings:
        $hdr = "#PEAR_Config " ascii
        $dir = "\"php_dir\";s:" ascii
        $php_open = "<?php" ascii nocase
        $php_short = "<?=" ascii

    condition:
        filesize < 256KB and $hdr at 0 and $dir and ($php_open or $php_short)
}

rule CYFAR_ATTACK_WordPress_FontFace_Traversal_PHP_Drop
{
    meta:
        description = "CSS @font-face request body whose font URL climbs directories with ../ to a .php file, sent to font-caching plugins to drop a PHP webshell"
        author = "Cyfar"
        category = "exploit"
        date = "2026-12-08"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/yara/misc/README.md"

    strings:
        $ff = "@font-face" ascii nocase
        $trav = /src\s*:\s*url\(\s*['"]?https?:\/\/[^)\r\n]{1,300}\.\.\/\.\.\/[^)\r\n]{0,200}\.php/ nocase

    condition:
        filesize < 256KB and $ff and $trav
}
