// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/cawalch/go-yara/blob/3b908fe2298c6f0a005c6d08ae229a15a593743f/examples/demo_rule.yar
// Pinned: https://raw.githubusercontent.com/cawalch/go-yara/3b908fe2298c6f0a005c6d08ae229a15a593743f/examples/demo_rule.yar
// Author: cawalch
// License: MIT
// Fetched: 2026-12-08
// Techniques: read-arithmetic
// Expect: fail

rule DemoRule {
    meta:
        author = "go-yara"
        description = "Demonstrates advanced YARA features"
        version = "1.0"
        
    strings:
        $text1 = "malware" nocase wide
        $text2 = "virus" ascii fullword  
        $hex1 = { E2 34 A1 C8 } private
        $regex1 = /[a-z]{32}/i ascii
        
    condition:
        // String matching
        any of them and
        
        // File size operations (realistic range)
        filesize > 1KB and
        filesize < 1MB and
        
        // Data type functions with bitwise operations
        uint32(0) == 0x5A4D and
        uint32(entrypoint) & 0xFF00 == 0x4D00 and
        int16be(entrypoint + 4) > 0 and
        (uint16(2) & 0xFF00) == 0x4D00 and
        uint8(filesize - 1) != 0x00 and
        
        // Shift operations
        (filesize >> 10) < 1024 and
        (uint32(entrypoint) << 2) > 0x1000 and
        
        // Bitwise NOT and XOR
        ~uint16(2) == 0xFFFF and
        (uint16(4) ^ 0xAA) == 0xA4 and
        
        // Complex combined expressions
        ((uint32(entrypoint) & 0xFF00) >> 8) | 0x01 != 0
}
