// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/7a6570/hsb-fork/blob/7162136ac3bc64e1ab978e38e59f2ac017d1c36e/rules/rop_chain_context.yar
// Pinned: https://raw.githubusercontent.com/7a6570/hsb-fork/7162136ac3bc64e1ab978e38e59f2ac017d1c36e/rules/rop_chain_context.yar
// Author: 7a6570
// License: unspecified
// Fetched: 2026-12-02
// Techniques: hex-alternatives, match-offset-arithmetic, read-arithmetic
// Expect: warn

/*
 * YARA Rule: ROP Chain CONTEXT Struct Detection
 *
 * Scans for x64 CONTEXT structures matching the constraints used by
 * Hunt-Sleeping-Beacons' generic ROP chain scanner. These CONTEXT structs
 * are used with NtContinue to build ROP chains for sleep obfuscation.
 *
 * Constraints (from detection_strategies.md):
 *   - ContextFlags: has 0x10000B set (CONTEXT_FULL), no bits outside 0x10003F
 *   - SegCs: 0x0033 (x64 user-mode code segment)
 *   - SegSs: 0x002B (x64 user-mode stack segment)
 *   - Rsp: non-zero, 8-byte aligned, user-mode range (<0x800000000000)
 *   - Rip: non-zero, user-mode range (<0x800000000000)
 *
 * x64 CONTEXT layout (relevant offsets from struct base):
 *   +0x30: ContextFlags (DWORD)
 *   +0x34: MxCsr (DWORD)
 *   +0x38: SegCs (WORD)
 *   +0x42: SegSs (WORD)
 *   +0x98: Rsp (QWORD)
 *   +0xF8: Rip (QWORD)
 */

rule ROP_Chain_Context_Struct
{
    meta:
        description = "Detects x64 CONTEXT structs used in NtContinue-based ROP chains (sleep obfuscation)"
        author = "Hunt-Sleeping-Beacons"
        date = "2026-07-30"
        reference = "https://github.com/thefLink/Hunt-Sleeping-Beacons"

    strings:
        /*
         * Match from ContextFlags (offset 0x30 in CONTEXT struct):
         *   [0-3]  ContextFlags (LE): first byte must have bits 0,1,3 set (0x0B minimum)
         *          Valid first bytes: 0B,0F,1B,1F,2B,2F,3B,3F
         *          Byte 1: 0x00, Byte 2: 0x10, Byte 3: 0x00
         *   [4-7]  MxCsr (4 bytes, any value)
         *   [8-9]  SegCs = 0x0033 (LE: 33 00)
         *   [10-17] SegDs, SegEs, SegFs, SegGs (4 WORDs, any value)
         *   [18-19] SegSs = 0x002B (LE: 2B 00)
         */
        $context_header = {
            (0B | 0F | 1B | 1F | 2B | 2F | 3B | 3F) 00 10 00
            ?? ?? ?? ??
            33 00
            ?? ?? ?? ?? ?? ?? ?? ??
            2B 00
        }

    condition:
        for any i in (1..#context_header) : (
            // Rsp is at ContextFlags + 0x68 (CONTEXT+0x98 - CONTEXT+0x30)
            // Rsp must be non-zero (low or high DWORD non-zero)
            (uint32(@context_header[i] + 0x68) != 0 or uint32(@context_header[i] + 0x6C) != 0) and

            // Rsp must be 8-byte aligned (low byte AND 0x07 == 0)
            (uint8(@context_header[i] + 0x68) & 0x07) == 0 and

            // Rsp must be user-mode (high 2 bytes == 0x0000, i.e., < 0x0000800000000000)
            uint16(@context_header[i] + 0x6E) == 0x0000 and

            // Rsp must be above 0x10000
            (uint32(@context_header[i] + 0x68) >= 0x10000 or uint32(@context_header[i] + 0x6C) != 0) and

            // Rip is at ContextFlags + 0xC8 (CONTEXT+0xF8 - CONTEXT+0x30)
            // Rip must be non-zero
            (uint32(@context_header[i] + 0xC8) != 0 or uint32(@context_header[i] + 0xCC) != 0) and

            // Rip must be user-mode (high 2 bytes == 0x0000)
            uint16(@context_header[i] + 0xCE) == 0x0000 and

            // Rip must be above 0x10000
            (uint32(@context_header[i] + 0xC8) >= 0x10000 or uint32(@context_header[i] + 0xCC) != 0)
        )
}

rule ROP_Chain_Multiple_Contexts
{
    meta:
        description = "Detects multiple x64 CONTEXT structs in proximity indicating a ROP chain array"
        author = "Hunt-Sleeping-Beacons"
        date = "2026-07-30"
        reference = "https://github.com/thefLink/Hunt-Sleeping-Beacons"

    strings:
        $context_header = {
            (0B | 0F | 1B | 1F | 2B | 2F | 3B | 3F) 00 10 00
            ?? ?? ?? ??
            33 00
            ?? ?? ?? ?? ?? ?? ?? ??
            2B 00
        }

    condition:
        // At least 2 valid CONTEXT structs (constitutes a chain)
        #context_header >= 2 and
        for 2 i in (1..#context_header) : (
            (uint32(@context_header[i] + 0x68) != 0 or uint32(@context_header[i] + 0x6C) != 0) and
            (uint8(@context_header[i] + 0x68) & 0x07) == 0 and
            uint16(@context_header[i] + 0x6E) == 0x0000 and
            (uint32(@context_header[i] + 0x68) >= 0x10000 or uint32(@context_header[i] + 0x6C) != 0) and
            (uint32(@context_header[i] + 0xC8) != 0 or uint32(@context_header[i] + 0xCC) != 0) and
            uint16(@context_header[i] + 0xCE) == 0x0000 and
            (uint32(@context_header[i] + 0xC8) >= 0x10000 or uint32(@context_header[i] + 0xCC) != 0)
        )
}

rule ROP_Chain_With_RC4_Encryption
{
    meta:
        description = "Detects ROP chain CONTEXT structs combined with SystemFunction032 (RC4) usage"
        author = "Hunt-Sleeping-Beacons"
        date = "2026-07-30"
        reference = "https://github.com/thefLink/Hunt-Sleeping-Beacons"

    strings:
        $context_header = {
            (0B | 0F | 1B | 1F | 2B | 2F | 3B | 3F) 00 10 00
            ?? ?? ?? ??
            33 00
            ?? ?? ?? ?? ?? ?? ?? ??
            2B 00
        }

        $sf032_name = "SystemFunction032" ascii wide nocase
        $cryptsp = "cryptsp.dll" ascii wide nocase

    condition:
        #context_header >= 2 and
        for 2 i in (1..#context_header) : (
            (uint32(@context_header[i] + 0x68) != 0 or uint32(@context_header[i] + 0x6C) != 0) and
            (uint8(@context_header[i] + 0x68) & 0x07) == 0 and
            uint16(@context_header[i] + 0x6E) == 0x0000 and
            (uint32(@context_header[i] + 0x68) >= 0x10000 or uint32(@context_header[i] + 0x6C) != 0) and
            (uint32(@context_header[i] + 0xC8) != 0 or uint32(@context_header[i] + 0xCC) != 0) and
            uint16(@context_header[i] + 0xCE) == 0x0000 and
            (uint32(@context_header[i] + 0xC8) >= 0x10000 or uint32(@context_header[i] + 0xCC) != 0)
        ) and
        (1 of ($sf032_name, $cryptsp))
}
