// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/morigaki-2/malware-analysis-24w/blob/c51176bddc94fe71e87819b2377bee599da1d270/solutions/week-20/rules/lab-specimens.yar
// Pinned: https://raw.githubusercontent.com/morigaki-2/malware-analysis-24w/c51176bddc94fe71e87819b2377bee599da1d270/solutions/week-20/rules/lab-specimens.yar
// Author: morigaki-2
// License: NOASSERTION
// Fetched: 2026-12-02
// Techniques: module-iterator, non-pe-module
// Expect: pass

import "elf"

// Reference rules for the course specimens (Week 20). Spoilers: write your own first!
// Test:  yara -r solutions/week-20/rules/lab-specimens.yar specimens/bin
// FP:    yara -r solutions/week-20/rules/lab-specimens.yar /usr/bin     (expect no output)

rule LAB_S01_Hello
{
    meta:
        description = "Specimen S01: banner + update host (plain strings)"
    strings:
        $banner = "LAB-SPECIMEN-S01" ascii
        $host   = "updates.lab.invalid" ascii
    condition:
        uint32(0) == 0x464c457f and all of them
}

rule LAB_S03_XorConfig
{
    meta:
        description = "Specimen S03: matches the XOR(0x37)-ENCODED gate URL bytes or the format string"
    strings:
        $enc_url = { 5f 43 43 47 0d 18 18 06 05 00 19 07 19 07 19 06 0d 0f 07 0f 07 18 50 56 43 52 19 47 5f 47 }
        $fmt     = "[s03] gate (NOT contacted)" ascii
    condition:
        uint32(0) == 0x464c457f and ($enc_url or $fmt)
}

rule LAB_S05_Rc4Config
{
    meta:
        description = "Specimen S05: RC4 key literal + first bytes of the encrypted config blob"
    strings:
        $key  = "labkey01" ascii
        $blob = { 2c 5b ca 07 3e a3 7a 1c 64 63 60 f7 }
    condition:
        uint32(0) == 0x464c457f and $key and $blob
}

rule LAB_S09_SelfDecrypt
{
    meta:
        description = "Specimen S09: encoded 5-byte stage + message + mmap/mprotect imports"
    strings:
        $stage = { e6 2f 54 41 a8 }
        $msg   = "[s09] stage(5)" ascii
    condition:
        uint32(0) == 0x464c457f and $stage and $msg and
        for any s in elf.dynsym : (s.name == "mprotect") and
        for any s in elf.dynsym : (s.name == "mmap")
}
