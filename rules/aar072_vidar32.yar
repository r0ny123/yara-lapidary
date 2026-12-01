// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/AAR072/vidar32-toolkit/blob/31aa01b5c5cd0553c778f6e6e581ec02bf54b797/vidar32.yar
// Pinned: https://raw.githubusercontent.com/AAR072/vidar32-toolkit/31aa01b5c5cd0553c778f6e6e581ec02bf54b797/vidar32.yar
// Author: AAR072
// License: MIT
// Fetched: 2026-12-01
// Techniques: known-plaintext, read-arithmetic
// Expect: warn

/*
 * Vidar 3.2 family-oriented detection rules
 *
 * Runtime markers and key-relative fixed-field layout detection.
 */

rule vidar32_runtime_config
{
    meta:
        description = "Vidar 3.2 runtime-decrypted config indicators"
        family = "Vidar"
        config_version = "3.x"
        tlp = "CLEAR"
    strings:
        $marker   = "o0oi1" ascii
        $gsa_ua   = " GSA/" ascii
        $ff_ua    = "Gecko/20100101 Firefox/34.0" ascii
        $telegram = "telegram.me/" ascii
        $epic     = "user_profiles/profile.json" ascii
        $build    = /[0-9a-fA-F]{32}/ ascii
    condition:
        uint16(0) == 0x5A4D and
        filesize < 20MB and
        3 of ($marker, $gsa_ua, $ff_ua, $telegram, $epic, $build)
}

rule vidar32_encrypted_fixed_field_config
{
    meta:
        description = "Vidar 3.x inline XOR key followed by validated fixed-field layout"
        family = "Vidar"
        config_version = "3.x"
        tlp = "CLEAR"
    condition:
        uint16(0) == 0x5A4D and
        filesize > 0x1B8 and filesize < 20MB and
        for any i in (0..filesize - 0x1B8) : (
            /* version begins with '3.' and has a plausible explicit length */
            (uint8(i + 16) ^ uint8(i)) == 0x33 and
            (uint8(i + 17) ^ uint8(i + 1)) == 0x2E and
            uint8(i + 48) >= 3 and uint8(i + 48) <= 15 and

            /* build ID occupies the next 0x40-byte field and is 32 bytes */
            uint8(i + 113) == 32 and

            /* the following 0x100-byte C2 field begins with 'http' */
            (uint8(i + 114) ^ uint8(i)) == 0x68 and
            (uint8(i + 115) ^ uint8(i + 1)) == 0x74 and
            (uint8(i + 116) ^ uint8(i + 2)) == 0x74 and
            (uint8(i + 117) ^ uint8(i + 3)) == 0x70 and
            uint8(i + 370) >= 8 and

            /* after the reserved field, the request UA begins 'Moz' */
            (uint8(i + 436) ^ uint8(i)) == 0x4D and
            (uint8(i + 437) ^ uint8(i + 1)) == 0x6F and
            (uint8(i + 438) ^ uint8(i + 2)) == 0x7A
        )
}

rule vidar32_dead_drop_record
{
    meta:
        description = "Vidar public-profile dead-drop record"
        family = "Vidar"
        tlp = "CLEAR"
    strings:
        $record = /o0oi1[\s]*(enc)[\s]*:[\s]*[0-9a-fA-F]{20,}/ nocase
    condition:
        $record
}

rule vidar32_gate_checkin_http_artifact
{
    meta:
        description = "Vidar multipart gate check-in field combination"
        family = "Vidar"
        tlp = "CLEAR"
    strings:
        $hwid   = "name=\"hwid\"" ascii
        $build  = "name=\"build_id\"" ascii
        $format = "name=\"format\"" ascii
    condition:
        filesize < 10MB and all of them
}
