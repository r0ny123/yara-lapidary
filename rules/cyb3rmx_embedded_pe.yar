// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/CYB3RMX/Qu1cksc0pe/blob/1020c98c4eff580c5c4b0c2856a5267c808ec3d8/Systems/Windows/YaraRules_Windows/Embedded_PE.yara
// Pinned: https://raw.githubusercontent.com/CYB3RMX/Qu1cksc0pe/1020c98c4eff580c5c4b0c2856a5267c808ec3d8/Systems/Windows/YaraRules_Windows/Embedded_PE.yara
// Author: CYB3RMX
// License: GPL-3.0
// Fetched: 2026-12-29
// Techniques: match-offset-arithmetic
// Expect: warn

rule Embedded_PE
{
    meta:
        Author      = "InQuest Labs"
        URL         = "https://github.com/InQuest/yara-rules"
        Description = "Discover embedded PE files, without relying on easily stripped/modified header strings."
    strings:
        $mz = { 4D 5A 90 00 } // 4D 5A gives false positives so I changed it to 4D 5A 90 00
    condition:
        for any i in (1..#mz):
        (
            @mz[i] != 0 and uint32(@mz[i] + uint32(@mz[i] + 0x3C)) == 0x00004550
        )
}
