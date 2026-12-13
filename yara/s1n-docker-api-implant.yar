// s1n-docker-api-implant.yar
// Four Ways to Stage One Implant: s1n-1.5 Against an Exposed Docker API
// https://github.com/boredchilada/cyfar-detections

rule CYFAR_MALWARE_s1n_Agent_Kit_Source
{
    meta:
        description = "s1n implant kit source: agent core, collector, exploit module or Linux installer, matched on kit identifiers that ship in each file"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/four-ways-to-stage-one-implant-s1n-1-5-against-an-exposed-docker-api.md"
        sha256 = "fbb354e5bc96920013b209c1d548fe3839bfa4af8a2f934af3956ef99978d7c9"

    strings:
        // agent.py
        $a_ver = /VER = ["']s1n-[0-9]/ ascii
        $a_e2e = "s1n-e2e" ascii
        $a_sin1 = /["']avaritia["']: *steal\./ ascii
        $a_sin2 = /["']superbia["']: *exploits\./ ascii
        $a_sin3 = /["']acedia["']: *m_persist_status/ ascii
        $a_dead = "def deadman_reason" ascii
        $a_rop = "def m_rop" ascii
        $a_keeper = "keeper - start the node only if it is not already up" ascii
        $a_conf = /os\.environ\.get\(["']AGENT_CONF["']/ ascii
        $a_pinweb = /CFG\.get\(["']pin_web["']\)/ ascii
        $a_troll = "s1ngularity" ascii
        // steal.py
        $s_hijack = "# c2-hijack-" ascii
        $s_shadow = "# c2-shadow-" ascii
        $s_bundle = "C2_BUNDLE" ascii
        $s_hijack_fn = "_c2_sudo()" ascii
        // exploits.py
        $e_chain = "s1nchain" ascii
        $e_proof = "s1n_proof" ascii
        $e_hit = "s1n-hit" ascii
        $e_probe = "s1nprobe" ascii
        // stager.sh
        $i_unit = "systemd-resolved-helper" ascii
        $i_pinweb = "PIN_WEB=" ascii
        $i_orphan = "orphan_days" ascii
        $i_conf = "AGENT_CONF=" ascii
        $i_ttl = "C2_TTL_DAYS" ascii
        $i_nodead = "C2_NO_DEADMAN" ascii
        $i_aid = "C2_AGENT_ID" ascii
        $i_dir = "C2_DIR" ascii
        $i_unitvar = "C2_UNIT" ascii

    condition:
        filesize < 10MB and
        (
            ($a_ver and 2 of ($a_e2e, $a_sin*, $a_dead, $a_rop, $a_keeper, $a_conf, $a_pinweb, $a_troll)) or
            (3 of ($a_e2e, $a_sin*, $a_dead, $a_rop, $a_keeper, $a_troll)) or
            (3 of ($s_hijack, $s_shadow, $s_bundle, $s_hijack_fn, $i_unit)) or
            (2 of ($e_*)) or
            (4 of ($i_ttl, $i_nodead, $i_aid, $i_dir, $i_unitvar) and 1 of ($i_unit, $i_orphan, $i_pinweb, $i_conf)) or
            ($i_unit and $i_conf and $i_orphan and $i_pinweb)
        )
}

rule CYFAR_MALWARE_s1n_PyInstaller_Build
{
    meta:
        description = "s1n agent PyInstaller ELF build: entry script named agent, bundled BIP39 wordlist, and steal and exploits modules in the archive"
        author = "Cyfar"
        category = "malware"
        date = "2026-12-12"
        reference = "https://github.com/boredchilada/cyfar-detections/blob/main/actors/four-ways-to-stage-one-implant-s1n-1-5-against-an-exposed-docker-api.md"
        sha256 = "42a822dbb4559f954fb9627d64d8c955f50c63cf49423e1af18e4bd092d89e95"

    strings:
        $mei = { 4D 45 49 0C 0B 0A 0B 0E }
        $toc_agent = { 01 73 61 67 65 6E 74 00 }
        $toc_bip39 = "xbip39_english.txt" ascii
        $pyz_steal = { FA 05 73 74 65 61 6C 29 }
        $pyz_exploits = { FA 08 65 78 70 6C 6F 69 74 73 29 }

    condition:
        uint32(0) == 0x464c457f and
        filesize < 30MB and
        $mei and $toc_agent and $toc_bip39 and
        $pyz_steal and $pyz_exploits
}
