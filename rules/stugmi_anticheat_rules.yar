// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/stugmi/rivals_usermode_anticheat/blob/db2942766dbac3372f6ccbb286d598e3fd45c959/lua/anticheat_rules.yara
// Pinned: https://raw.githubusercontent.com/stugmi/rivals_usermode_anticheat/db2942766dbac3372f6ccbb286d598e3fd45c959/lua/anticheat_rules.yara
// Author: stugmi
// License: unspecified
// Fetched: 2026-12-01
// Techniques: known-plaintext, match-offset-arithmetic, read-arithmetic
// Expect: warn

// ACSDK YARA rule catalog -- every distinct rule recovered across every
// fetch and region, ever. See catalog.json for first-seen/sources per rule.
// 13 distinct rule(s).

rule x20_module_0526_dxrk
{
    meta:
        description = "Combined detection - matches any 2+ key functions"
    
    strings:
        $d3d12_hook_present = { 48 89 5C 24 ?? 55 56 57 41 56 41 57 48 8D AC 24 ?? ?? ?? ?? 48 81 EC ?? ?? ?? ?? 4C 8B F1 }
        $render_buf_mgmt = { 48 8B C4 48 89 58 ?? 4C 89 40 ?? 89 50 ?? 48 89 48 ?? 55 56 57 41 54 41 55 41 56 41 57 48 8D 68 ?? 48 81 EC ?? ?? ?? ?? C5 F8 29 70 ?? 49 8B F8 44 8B EA 48 8B D9 45 33 F6 }
        $d3d12_feature_query = { E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 33 72 }
        $esp_overlay_render = { 48 8B C4 48 89 58 ?? 55 56 57 41 54 41 55 41 56 41 57 48 8D A8 ?? ?? ?? ?? 48 81 EC ?? ?? ?? ?? C5 F8 29 70 ?? C5 F8 29 78 ?? C5 78 29 40 ?? C5 78 29 48 ?? C5 78 29 90 ?? ?? ?? ?? C5 78 29 98 ?? ?? ?? ?? C5 78 29 A0 ?? ?? ?? ?? C5 78 29 A8 ?? ?? ?? ?? C5 78 29 B0 ?? ?? ?? ?? C5 78 29 B8 ?? ?? ?? ?? 4D 8B F8 48 8B DA 48 8B F1 C7 44 24 }
        $shader_helper_1 = { 48 8B C4 48 89 58 ?? 48 89 48 ?? 55 56 57 41 54 41 55 41 56 41 57 48 8D A8 ?? ?? ?? ?? 48 81 EC ?? ?? ?? ?? C5 F8 29 70 ?? 4D 8B E9 C5 F8 28 F2 48 8B DA C7 44 24 ?? ?? ?? ?? ?? 41 0F B6 41 ?? 88 44 24 ?? 84 C0 75 ?? C6 44 24 ?? ?? 40 32 F6 C6 85 ?? ?? ?? ?? ?? 41 8B 51 ?? 41 0F BE 41 ?? 83 C0 ?? 41 B9 ?? ?? ?? ?? 83 F8 ?? 77 ?? 45 32 FF 48 98 4C 8D 05 ?? ?? ?? ?? 41 0F B6 84 00 ?? ?? ?? ?? 41 8B 8C 80 ?? ?? ?? ?? 49 03 C8 FF E1 41 0F B6 F1 41 BC ?? ?? ?? ?? C6 85 ?? ?? ?? ?? ?? 41 B6 ?? EB ?? 41 0F B6 F1 B8 ?? ?? ?? ?? 83 FA ?? 0F 44 D0 45 8B E1 EB ?? 41 0F B6 F1 B8 ?? ?? ?? ?? 83 FA ?? 0F 44 D0 41 BC ?? ?? ?? ?? EB ?? 41 0F B6 F1 83 FA ?? 75 ?? BA ?? ?? ?? ?? EB ?? 85 D2 41 0F 44 D1 EB ?? 45 0F B6 F9 41 BC ?? ?? ?? ?? 41 B6 ?? 8B C2 B9 ?? ?? ?? ?? 3B D1 0F 4F C1 89 44 24 ?? 8D BA ?? ?? ?? ?? 33 C0 3B D1 0F 4E F8 C5 F8 28 C6 E8 ?? ?? ?? ?? 85 C0 0F 95 44 24 ?? C5 F8 2E F6 }

    condition:
        2 of them
}

rule x20_0416_module_xInstantHookEncStrTableDensity {
    meta:
        description = "xInstantHook - encrypted sting table density detection"
        date        = "2026-04-16"

    strings:
        $enc_anchor = { ?? ?? ?? ?? ?? 00 00 00 2A [2-20] 00 }

    condition:
        #enc_anchor >= 6 and
        for any i in (1..(#enc_anchor - 5)) : (
            uint32(@enc_anchor[i] + 4) >= 2 and
            uint32(@enc_anchor[i] + 4) <= 20 and
            uint8(@enc_anchor[i] + 9 + uint32(@enc_anchor[i] + 4)) == 0x00 and
            (@enc_anchor[i+1] - @enc_anchor[i]) == ((10 + uint32(@enc_anchor[i] + 4) + 7) & 0xFFFFFFF8) and

            uint32(@enc_anchor[i+1] + 4) >= 2 and
            uint32(@enc_anchor[i+1] + 4) <= 20 and
            uint8(@enc_anchor[i+1] + 9 + uint32(@enc_anchor[i+1] + 4)) == 0x00 and
            (@enc_anchor[i+2] - @enc_anchor[i+1]) == ((10 + uint32(@enc_anchor[i+1] + 4) + 7) & 0xFFFFFFF8) and

            uint32(@enc_anchor[i+2] + 4) >= 2 and
            uint32(@enc_anchor[i+2] + 4) <= 20 and
            uint8(@enc_anchor[i+2] + 9 + uint32(@enc_anchor[i+2] + 4)) == 0x00 and
            (@enc_anchor[i+3] - @enc_anchor[i+2]) == ((10 + uint32(@enc_anchor[i+2] + 4) + 7) & 0xFFFFFFF8) and

            uint32(@enc_anchor[i+3] + 4) >= 2 and
            uint32(@enc_anchor[i+3] + 4) <= 20 and
            uint8(@enc_anchor[i+3] + 9 + uint32(@enc_anchor[i+3] + 4)) == 0x00 and
            (@enc_anchor[i+4] - @enc_anchor[i+3]) == ((10 + uint32(@enc_anchor[i+3] + 4) + 7) & 0xFFFFFFF8) and

            uint32(@enc_anchor[i+4] + 4) >= 2 and
            uint32(@enc_anchor[i+4] + 4) <= 20 and
            uint8(@enc_anchor[i+4] + 9 + uint32(@enc_anchor[i+4] + 4)) == 0x00 and
            (@enc_anchor[i+5] - @enc_anchor[i+4]) == ((10 + uint32(@enc_anchor[i+4] + 4) + 7) & 0xFFFFFFF8)
        )
}

rule x20_0417_module_FuryESPAimbot
{
    meta:
        description = "Detects Fury/hexraze Marvel Rivals cheat - ESP and Aimbot module"
        date = "2026-04-17"
    
    strings:
        $esp_box = "esp_box" ascii
        $esp_hero_name = "esp_hero_name" ascii
        $esp_skeletons = "esp_skeletons" ascii
        $esp_chams = "esp_chams" ascii
        $esp_show_only_enemies = "esp_show_only_enemies" ascii
        
        $aimbot_enable = "aimbot_enable" ascii
        $aimbot_smooth = "aimbot_smooth" ascii
        $aimbot_bone = "aimbot_bone" ascii
        $aimbot_target_teammates = "aimbot_target_teammates" ascii
        $aimbot_check_visibility = "aimbot_check_visibility" ascii
    
    condition:
        (3 of ($esp_*)) and (2 of ($aimbot_*))
}

rule x20_0408_module_xInstantHookCodeSignature {
    meta:
        description = "xInstantHook - code-level detection independent of encrypted strings"
        date        = "2026-04-08"

    strings:
        $render_init = {
            89 6D 48
            48 C7 45 50 A8 00 00 00
            49 8D BF 20 41 00 00
            48 89 7C 24 38
            48 89 54 24 30
            48 8D 55 D8
            48 C7 45 5C 01 00 01 00
            4C 89 65 64
            4C 89 65 6C
        }

        $frame_render = {
            48 89 5C 24 20
            55 56 57
            48 81 EC 90 00 00 00
            80 B9 7D 85 01 00 00
            48 8B F1
            74 3F
            48 8B 59 78
            48 8D 43 01
            48 89 41 78
            48 8B 49 68
            48 8B 01
            FF 50 40
        }

        $w2s_projection = {
            48 89 5C 24 08
            57
            48 83 EC 70
            0F 29 74 24 60
            49 8B D9
            0F 29 7C 24 50
            0F 57 F6
            44 0F 29 44 24 40
            48 8B F9
            44 0F 29 4C 24 30
            44 0F 29 54 24 20
            F3 44 0F 10 94 24 B0 00 00 00
            44 0F 2E D6
        }

        $aimbot_calc = {
            49 8B C1
            F3 44 0F 10 55 6F
            44 0F 2E D6
            7A 06
            0F 84 E9 00 00 00
            F3 41 0F 10 38
            4C 8D 4D DF
            F3 45 0F 10 40 04
            48 8B C8
            F3 45 0F 10 48 08
            4C 8D 45 CF
            F3 0F 5C 3A
            F3 44 0F 5C 42 04
            F3 44 0F 5C 4A
        }

        $font_table_init = {
            48 89 5C 24 08
            48 89 74 24 10
            48 89 7C 24 18
            55 41 56 41 57
            48 8D AC 24 50 EC FF FF
            B8 B0 14 00 00
        }

        $d3d_cleanup = {
            C9 74 0D
            48 8B 01 FF 50 10
            48 89 AB 80 00 00 00
            48 8B 8B 98 00 00 00
            48 85 C9 74 0D
            48 8B 01 FF 50 10
            48 89 AB 98 00 00 00
            48 8B 8B A0 00 00 00
            48 85 C9 74 0D
            48 8B 01 FF 50 10
            48 89 AB A0 00 00 00
        }

    condition:
        filesize > 100KB and filesize < 1MB and
        3 of ($render_init, $frame_render, $w2s_projection, $aimbot_calc, $font_table_init, $d3d_cleanup)
}

rule x20_0417_module_FuryDevFingerprint
{
    meta:
        description = "Detects Fury/hexraze Marvel Rivals cheat - Developer fingerprint"
        date = "2026-04-17"
    
    strings:
        $pdb_full = "C:\\Users\\hypervisor\\Desktop\\marvel-rivals\\x64\\Release\\marvel-rivals.pdb" ascii
        $pdb_username = "\\hypervisor\\" ascii
        $pdb_project = "marvel-rivals.pdb" ascii
            
    condition:
        $pdb_full or 
        ($pdb_username and $pdb_project and @pdb_project - @pdb_username > 0 and @pdb_project - @pdb_username < 100)
}

rule x20_0416_module_xInstantHookEncTitle {
    meta:
        description = "xInstantHook - key-rotation, 'xInstantHook v2.0 for Marvel Rivals'"
        date        = "2026-04-16"

    strings:
        $enc_header = { ?? ?? ?? ?? 23 00 00 00 2A [35] 00 }

    condition:
        for any i in (1..#enc_header) : (
            (uint8(@enc_header[i] + 9 +  0) ^ uint8(@enc_header[i] + 9 +  8)) == 0x30 and 
            (uint8(@enc_header[i] + 9 +  1) ^ uint8(@enc_header[i] + 9 +  9)) == 0x26 and 
            (uint8(@enc_header[i] + 9 +  2) ^ uint8(@enc_header[i] + 9 + 10)) == 0x01 and 
            (uint8(@enc_header[i] + 9 +  3) ^ uint8(@enc_header[i] + 9 + 11)) == 0x18 and 
            (uint8(@enc_header[i] + 9 +  4) ^ uint8(@enc_header[i] + 9 + 12)) == 0x54 and 
            (uint8(@enc_header[i] + 9 +  5) ^ uint8(@enc_header[i] + 9 + 13)) == 0x17 and 
            (uint8(@enc_header[i] + 9 +  6) ^ uint8(@enc_header[i] + 9 + 14)) == 0x5C and 
            (uint8(@enc_header[i] + 9 +  7) ^ uint8(@enc_header[i] + 9 + 15)) == 0x5A and 

            (uint8(@enc_header[i] + 9 + 16) ^ uint8(@enc_header[i] + 9 + 24)) == 0x42 and 
            (uint8(@enc_header[i] + 9 + 17) ^ uint8(@enc_header[i] + 9 + 25)) == 0x56 and 
            (uint8(@enc_header[i] + 9 + 18) ^ uint8(@enc_header[i] + 9 + 26)) == 0x03 and 
            (uint8(@enc_header[i] + 9 + 19) ^ uint8(@enc_header[i] + 9 + 27)) == 0x03 and 
            (uint8(@enc_header[i] + 9 + 20) ^ uint8(@enc_header[i] + 9 + 28)) == 0x52 and 
            (uint8(@enc_header[i] + 9 + 21) ^ uint8(@enc_header[i] + 9 + 29)) == 0x72 and 
            (uint8(@enc_header[i] + 9 + 22) ^ uint8(@enc_header[i] + 9 + 30)) == 0x24 and 
            (uint8(@enc_header[i] + 9 + 23) ^ uint8(@enc_header[i] + 9 + 31)) == 0x17     
        )
}

rule x20na_0417_module_FuryESPAimbot
{
    meta:
        description = "Detects Fury/hexraze Marvel Rivals cheat - ESP and Aimbot module"
        date = "2026-04-17"
    
    strings:
        $esp_box = "esp_box" ascii
        $esp_hero_name = "esp_hero_name" ascii
        $esp_skeletons = "esp_skeletons" ascii
        $esp_chams = "esp_chams" ascii
        $esp_show_only_enemies = "esp_show_only_enemies" ascii
        
        $aimbot_enable = "aimbot_enable" ascii
        $aimbot_smooth = "aimbot_smooth" ascii
        $aimbot_bone = "aimbot_bone" ascii
        $aimbot_target_teammates = "aimbot_target_teammates" ascii
        $aimbot_check_visibility = "aimbot_check_visibility" ascii
    
    condition:
        (3 of ($esp_*)) and (2 of ($aimbot_*))
}

rule x20na_module_0526_dxrk
{
    meta:
        description = "Combined detection - matches any 2+ key functions"
    
    strings:
        $d3d12_hook_present = { 48 89 5C 24 ?? 55 56 57 41 56 41 57 48 8D AC 24 ?? ?? ?? ?? 48 81 EC ?? ?? ?? ?? 4C 8B F1 }
        $render_buf_mgmt = { 48 8B C4 48 89 58 ?? 4C 89 40 ?? 89 50 ?? 48 89 48 ?? 55 56 57 41 54 41 55 41 56 41 57 48 8D 68 ?? 48 81 EC ?? ?? ?? ?? C5 F8 29 70 ?? 49 8B F8 44 8B EA 48 8B D9 45 33 F6 }
        $d3d12_feature_query = { E8 ?? ?? ?? ?? E8 ?? ?? ?? ?? 33 72 }
        $esp_overlay_render = { 48 8B C4 48 89 58 ?? 55 56 57 41 54 41 55 41 56 41 57 48 8D A8 ?? ?? ?? ?? 48 81 EC ?? ?? ?? ?? C5 F8 29 70 ?? C5 F8 29 78 ?? C5 78 29 40 ?? C5 78 29 48 ?? C5 78 29 90 ?? ?? ?? ?? C5 78 29 98 ?? ?? ?? ?? C5 78 29 A0 ?? ?? ?? ?? C5 78 29 A8 ?? ?? ?? ?? C5 78 29 B0 ?? ?? ?? ?? C5 78 29 B8 ?? ?? ?? ?? 4D 8B F8 48 8B DA 48 8B F1 C7 44 24 }
        $shader_helper_1 = { 48 8B C4 48 89 58 ?? 48 89 48 ?? 55 56 57 41 54 41 55 41 56 41 57 48 8D A8 ?? ?? ?? ?? 48 81 EC ?? ?? ?? ?? C5 F8 29 70 ?? 4D 8B E9 C5 F8 28 F2 48 8B DA C7 44 24 ?? ?? ?? ?? ?? 41 0F B6 41 ?? 88 44 24 ?? 84 C0 75 ?? C6 44 24 ?? ?? 40 32 F6 C6 85 ?? ?? ?? ?? ?? 41 8B 51 ?? 41 0F BE 41 ?? 83 C0 ?? 41 B9 ?? ?? ?? ?? 83 F8 ?? 77 ?? 45 32 FF 48 98 4C 8D 05 ?? ?? ?? ?? 41 0F B6 84 00 ?? ?? ?? ?? 41 8B 8C 80 ?? ?? ?? ?? 49 03 C8 FF E1 41 0F B6 F1 41 BC ?? ?? ?? ?? C6 85 ?? ?? ?? ?? ?? 41 B6 ?? EB ?? 41 0F B6 F1 B8 ?? ?? ?? ?? 83 FA ?? 0F 44 D0 45 8B E1 EB ?? 41 0F B6 F1 B8 ?? ?? ?? ?? 83 FA ?? 0F 44 D0 41 BC ?? ?? ?? ?? EB ?? 41 0F B6 F1 83 FA ?? 75 ?? BA ?? ?? ?? ?? EB ?? 85 D2 41 0F 44 D1 EB ?? 45 0F B6 F9 41 BC ?? ?? ?? ?? 41 B6 ?? 8B C2 B9 ?? ?? ?? ?? 3B D1 0F 4F C1 89 44 24 ?? 8D BA ?? ?? ?? ?? 33 C0 3B D1 0F 4E F8 C5 F8 28 C6 E8 ?? ?? ?? ?? 85 C0 0F 95 44 24 ?? C5 F8 2E F6 }

    condition:
        2 of them
}

rule x20na_0417_module_FuryDevFingerprint
{
    meta:
        description = "Detects Fury/hexraze Marvel Rivals cheat - Developer fingerprint"
        date = "2026-04-17"
    
    strings:
        $pdb_full = "C:\\Users\\hypervisor\\Desktop\\marvel-rivals\\x64\\Release\\marvel-rivals.pdb" ascii
        $pdb_username = "\\hypervisor\\" ascii
        $pdb_project = "marvel-rivals.pdb" ascii
            
    condition:
        $pdb_full or 
        ($pdb_username and $pdb_project and @pdb_project - @pdb_username > 0 and @pdb_project - @pdb_username < 100)
}

rule x20na_0417_module_FuryUIStrings
{
    meta:
        description = "Detects Fury/hexraze Marvel Rivals cheat - Cheat menu UI strings"
        date = "2026-04-17"
    
    strings:
        $ui_cheat_settings = "Cheat settings" wide
        $ui_enable_aimbot = "Enable Aimbot" wide
        $ui_players_esp = "Players ESP" wide
        $ui_show_only_enemies = "Show only Enemies" wide
        $ui_players_chams = "Players Chams" wide
            
    condition:
        (3 of them)
}

rule x20na_0416_module_xInstantHookEncStrTableDensity {
    meta:
        description = "xInstantHook - encrypted sting table density detection"
        date        = "2026-04-16"

    strings:
        $enc_anchor = { ?? ?? ?? ?? ?? 00 00 00 2A [2-20] 00 }

    condition:
        #enc_anchor >= 6 and
        for any i in (1..(#enc_anchor - 5)) : (
            uint32(@enc_anchor[i] + 4) >= 2 and
            uint32(@enc_anchor[i] + 4) <= 20 and
            uint8(@enc_anchor[i] + 9 + uint32(@enc_anchor[i] + 4)) == 0x00 and
            (@enc_anchor[i+1] - @enc_anchor[i]) == ((10 + uint32(@enc_anchor[i] + 4) + 7) & 0xFFFFFFF8) and

            uint32(@enc_anchor[i+1] + 4) >= 2 and
            uint32(@enc_anchor[i+1] + 4) <= 20 and
            uint8(@enc_anchor[i+1] + 9 + uint32(@enc_anchor[i+1] + 4)) == 0x00 and
            (@enc_anchor[i+2] - @enc_anchor[i+1]) == ((10 + uint32(@enc_anchor[i+1] + 4) + 7) & 0xFFFFFFF8) and

            uint32(@enc_anchor[i+2] + 4) >= 2 and
            uint32(@enc_anchor[i+2] + 4) <= 20 and
            uint8(@enc_anchor[i+2] + 9 + uint32(@enc_anchor[i+2] + 4)) == 0x00 and
            (@enc_anchor[i+3] - @enc_anchor[i+2]) == ((10 + uint32(@enc_anchor[i+2] + 4) + 7) & 0xFFFFFFF8) and

            uint32(@enc_anchor[i+3] + 4) >= 2 and
            uint32(@enc_anchor[i+3] + 4) <= 20 and
            uint8(@enc_anchor[i+3] + 9 + uint32(@enc_anchor[i+3] + 4)) == 0x00 and
            (@enc_anchor[i+4] - @enc_anchor[i+3]) == ((10 + uint32(@enc_anchor[i+3] + 4) + 7) & 0xFFFFFFF8) and

            uint32(@enc_anchor[i+4] + 4) >= 2 and
            uint32(@enc_anchor[i+4] + 4) <= 20 and
            uint8(@enc_anchor[i+4] + 9 + uint32(@enc_anchor[i+4] + 4)) == 0x00 and
            (@enc_anchor[i+5] - @enc_anchor[i+4]) == ((10 + uint32(@enc_anchor[i+4] + 4) + 7) & 0xFFFFFFF8)
        )
}

rule x20na_0416_module_xInstantHookEncTitle {
    meta:
        description = "xInstantHook - key-rotation, 'xInstantHook v2.0 for Marvel Rivals'"
        date        = "2026-04-16"

    strings:
        $enc_header = { ?? ?? ?? ?? 23 00 00 00 2A [35] 00 }

    condition:
        for any i in (1..#enc_header) : (
            (uint8(@enc_header[i] + 9 +  0) ^ uint8(@enc_header[i] + 9 +  8)) == 0x30 and 
            (uint8(@enc_header[i] + 9 +  1) ^ uint8(@enc_header[i] + 9 +  9)) == 0x26 and 
            (uint8(@enc_header[i] + 9 +  2) ^ uint8(@enc_header[i] + 9 + 10)) == 0x01 and 
            (uint8(@enc_header[i] + 9 +  3) ^ uint8(@enc_header[i] + 9 + 11)) == 0x18 and 
            (uint8(@enc_header[i] + 9 +  4) ^ uint8(@enc_header[i] + 9 + 12)) == 0x54 and 
            (uint8(@enc_header[i] + 9 +  5) ^ uint8(@enc_header[i] + 9 + 13)) == 0x17 and 
            (uint8(@enc_header[i] + 9 +  6) ^ uint8(@enc_header[i] + 9 + 14)) == 0x5C and 
            (uint8(@enc_header[i] + 9 +  7) ^ uint8(@enc_header[i] + 9 + 15)) == 0x5A and 

            (uint8(@enc_header[i] + 9 + 16) ^ uint8(@enc_header[i] + 9 + 24)) == 0x42 and 
            (uint8(@enc_header[i] + 9 + 17) ^ uint8(@enc_header[i] + 9 + 25)) == 0x56 and 
            (uint8(@enc_header[i] + 9 + 18) ^ uint8(@enc_header[i] + 9 + 26)) == 0x03 and 
            (uint8(@enc_header[i] + 9 + 19) ^ uint8(@enc_header[i] + 9 + 27)) == 0x03 and 
            (uint8(@enc_header[i] + 9 + 20) ^ uint8(@enc_header[i] + 9 + 28)) == 0x52 and 
            (uint8(@enc_header[i] + 9 + 21) ^ uint8(@enc_header[i] + 9 + 29)) == 0x72 and 
            (uint8(@enc_header[i] + 9 + 22) ^ uint8(@enc_header[i] + 9 + 30)) == 0x24 and 
            (uint8(@enc_header[i] + 9 + 23) ^ uint8(@enc_header[i] + 9 + 31)) == 0x17     
        )
}

rule x20na_0408_module_xInstantHookCodeSignature {
    meta:
        description = "xInstantHook - code-level detection independent of encrypted strings"
        date        = "2026-04-08"

    strings:
        $render_init = {
            89 6D 48
            48 C7 45 50 A8 00 00 00
            49 8D BF 20 41 00 00
            48 89 7C 24 38
            48 89 54 24 30
            48 8D 55 D8
            48 C7 45 5C 01 00 01 00
            4C 89 65 64
            4C 89 65 6C
        }

        $frame_render = {
            48 89 5C 24 20
            55 56 57
            48 81 EC 90 00 00 00
            80 B9 7D 85 01 00 00
            48 8B F1
            74 3F
            48 8B 59 78
            48 8D 43 01
            48 89 41 78
            48 8B 49 68
            48 8B 01
            FF 50 40
        }

        $w2s_projection = {
            48 89 5C 24 08
            57
            48 83 EC 70
            0F 29 74 24 60
            49 8B D9
            0F 29 7C 24 50
            0F 57 F6
            44 0F 29 44 24 40
            48 8B F9
            44 0F 29 4C 24 30
            44 0F 29 54 24 20
            F3 44 0F 10 94 24 B0 00 00 00
            44 0F 2E D6
        }

        $aimbot_calc = {
            49 8B C1
            F3 44 0F 10 55 6F
            44 0F 2E D6
            7A 06
            0F 84 E9 00 00 00
            F3 41 0F 10 38
            4C 8D 4D DF
            F3 45 0F 10 40 04
            48 8B C8
            F3 45 0F 10 48 08
            4C 8D 45 CF
            F3 0F 5C 3A
            F3 44 0F 5C 42 04
            F3 44 0F 5C 4A
        }

        $font_table_init = {
            48 89 5C 24 08
            48 89 74 24 10
            48 89 7C 24 18
            55 41 56 41 57
            48 8D AC 24 50 EC FF FF
            B8 B0 14 00 00
        }

        $d3d_cleanup = {
            C9 74 0D
            48 8B 01 FF 50 10
            48 89 AB 80 00 00 00
            48 8B 8B 98 00 00 00
            48 85 C9 74 0D
            48 8B 01 FF 50 10
            48 89 AB 98 00 00 00
            48 8B 8B A0 00 00 00
            48 85 C9 74 0D
            48 8B 01 FF 50 10
            48 89 AB A0 00 00 00
        }

    condition:
        filesize > 100KB and filesize < 1MB and
        3 of ($render_init, $frame_render, $w2s_projection, $aimbot_calc, $font_table_init, $d3d_cleanup)
}
