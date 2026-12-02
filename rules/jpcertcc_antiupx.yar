// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/JPCERTCC/jpcert-yara/blob/fa2a1aaebd824e0a1e0c71586fc63bdae1397c68/other/antiupx.yara
// Pinned: https://raw.githubusercontent.com/JPCERTCC/jpcert-yara/fa2a1aaebd824e0a1e0c71586fc63bdae1397c68/other/antiupx.yara
// Author: JPCERTCC
// License: NOASSERTION
// Fetched: 2026-12-02
// Techniques: header-arithmetic, read-arithmetic
// Expect: pass

rule upx_antiunpack_elf32 {
     meta:
        description = "UPX Anti-Unpacking technique to magic renamed for ELF32"
        author = "JPCERT/CC Incident Response Group"

     condition:
       uint32(0) == 0x464C457F and
       uint8(4) == 1 and
       (
         (
           for any magic in (uint32(filesize - 0x24)) : (magic == uint32(uint16(0x2C) * uint16(0x2A) + uint16(0x28) + 4)) and
           not for any magic in (0x21585055, 0) : (magic == uint32(uint16(0x2C) * uint16(0x2A) + uint16(0x28) + 4)) and
           uint32(uint16(0x2C) * uint16(0x2A) + uint16(0x28) + 4) > 0x0000FFFF
         )
         or
         (
           for any magic in (uint32(filesize - 0x24)) : (magic == uint32(uint16be(0x2C) * uint16be(0x2A) + uint16be(0x28) + 4)) and
           not for any magic in (0x21585055, 0) : (magic == uint32(uint16be(0x2C) * uint16be(0x2A) + uint16be(0x28) + 4)) and
           uint32(uint16be(0x2C) * uint16be(0x2A) + uint16be(0x28) + 4) > 0x0000FFFF
         )
       )
}

rule upx_antiunpack_elf64 {
     meta:
        description = "UPX Anti-Unpacking technique to magic renamed for ELF64"
        author = "JPCERT/CC Incident Response Group"

     condition:
       uint32(0) == 0x464C457F and
       uint8(4) == 2 and
       (
         (
           for any magic in (uint32(filesize - 0x24)) : (magic == uint32(uint16(0x36) * uint16(0x38) + uint16(0x34) + 4)) and
           not for any magic in (0x21585055, 0) : (magic == uint32(uint16(0x36) * uint16(0x38) + uint16(0x34) + 4)) and
           uint32(uint16(0x36) * uint16(0x38) + uint16(0x34) + 4) > 0x000000FF
         )
         or
         (
           for any magic in (uint32(filesize - 0x24)) : (magic == uint32(uint16be(0x36) * uint16be(0x38) + uint16be(0x34) + 4)) and
           not for any magic in (0x21585055, 0) : (magic == uint32(uint16be(0x36) * uint16be(0x38) + uint16be(0x34) + 4)) and
           uint32(uint16be(0x36) * uint16be(0x38) + uint16be(0x34) + 4) > 0x000000FF
         )
       )
}
