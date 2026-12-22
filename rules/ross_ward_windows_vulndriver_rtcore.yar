// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/Ross-Ward/Shield-Engine/blob/9dd4c4b7925f28729039bc02fa7ebebb8ca09615/rules/elastic/Windows_VulnDriver_RtCore.yar
// Pinned: https://raw.githubusercontent.com/Ross-Ward/Shield-Engine/9dd4c4b7925f28729039bc02fa7ebebb8ca09615/rules/elastic/Windows_VulnDriver_RtCore.yar
// Author: Ross-Ward
// License: MIT
// Fetched: 2026-12-22
// Techniques: header-arithmetic, read-arithmetic
// Expect: pass

rule SHIELD_Windows_VulnDriver_RtCore_4eeb2ce5 {
        meta:
        shield_engine = "Shield"
        shield_category = "elastic"

        author = "Elastic Security"
        id = "4eeb2ce5-e481-4e9c-beda-2b01f259ed96"
        fingerprint = "ce2b0a6b9f1168b692362ef39c7014a41941555de6aed8c41fea016e931331b8"
        creation_date = "2022-04-04"
        last_modified = "2025-01-29"
        threat_name = "Windows.VulnDriver.RtCore"
        reference_sample = "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd"
        severity = 50
        arch_context = "x86"
        scan_context = "file"
        license = "Elastic License v2"
        os = "windows"
    strings:
        $str1 = "\\Device\\RTCore64" wide fullword
        $str2 = "Kaspersky Lab Anti-Rootkit Monitor Driver" wide fullword
    condition:
        int16(uint32(0x3C) + 0x5c) == 0x0001 and uint32(uint32(0x3C) + 8) < 1713095596 and $str1 and not $str2
}


