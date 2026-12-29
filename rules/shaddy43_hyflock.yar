// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/shaddy43/MalwareAnalysisSeries/blob/3b270b81aa80c0d02829d2cd668082ca454f0039/HYFLOCK/Extracted_TTPs/HYFLOCK_Encrypter/Detection/hyflock.yar
// Pinned: https://raw.githubusercontent.com/shaddy43/MalwareAnalysisSeries/3b270b81aa80c0d02829d2cd668082ca454f0039/HYFLOCK/Extracted_TTPs/HYFLOCK_Encrypter/Detection/hyflock.yar
// Author: shaddy43
// License: MIT
// Fetched: 2026-12-29
// Techniques: match-offset-arithmetic
// Expect: warn

/*
  HYFLOCK / "Nishi" ransomware: case 2026-12-07_80c474154b1d_hyflock-ransomware
  Basis: lab runs on 2026-12-07 (debugger-validated) and static analysis of
    loader  80c474154b1df816cf513ae978936875b6dd77f47ef6bce78dda83ab1b89525b
    payload ac233f0bfefb8b39ea84c61b0bec54037285caf5fe439f2c5160842fa4eea815 (nishi.exe)
  Validation: conditions checked with scripts/yara_emulate.py (no YARA engine was available in the lab).
  Run real `yara` against these before production use.
*/

import "pe"

rule HYFLOCK_Loader_EXEPACK1
{
    meta:
        description = "HYFLOCK Rust loader: EXEPACK1 footer [marker][u32 len][12B nonce][32B AES-256 key] + AES-GCM payload to EOF"
        hash = "80c474154b1df816cf513ae978936875b6dd77f47ef6bce78dda83ab1b89525b"
        note = "The AES key ships in the footer, so any match can be unpacked statically (03-static/01-loader-exepack1.md)"
    strings:
        $m = "EXEPACK1"
        $crate = "loader\\src\\main.rs"
    condition:
        pe.is_pe and $crate and
        for any i in (1..#m) : ( @m[i] + 0x38 + uint32(@m[i] + 8) == filesize )
}

rule HYFLOCK_Nishi_Encryptor
{
    meta:
        description = "HYFLOCK 'Nishi' Rust encryptor (payload dropped by the EXEPACK1 loader)"
        hash = "ac233f0bfefb8b39ea84c61b0bec54037285caf5fe439f2c5160842fa4eea815"
    strings:
        $s1 = "Nishi Path-Specific Encryption Starting"
        $s2 = "hyflockerEncFile"
        $s3 = "[LETTER DEPLOYMENT]"
        $s4 = "[KEY BACKUP]"
        $s5 = "crypt::entry: running full disk encryption"
        $s6 = "Failed to write header+nonce"
        $s7 = "aes_ctr_ni.rs"
        $s8 = "ThreeLayerPipeline"
        $s9 = "[SelfDeleter]"
        $f1 = "system_config.dat"
        $f2 = "How to Restore My Files.html"
        $f3 = ".encrypting_flag"
    condition:
        pe.is_pe and filesize < 10MB and (4 of ($s*) or (2 of ($s*) and 2 of ($f*)))
}

rule HYFLOCK_Encrypted_File_Footer
{
    meta:
        description = "File encrypted by HYFLOCK/Nishi: 24-byte footer [u64 LE N][16-byte IV], N = min(original_size, 4096)"
        note = "Bytes N..filesize-24 are original PLAINTEXT (partial encryption): see 06-decryptor/hyflock_recover.py salvage"
        fp = "Low on random data (needs exact u64 == 4096 at EOF-24); structured formats ending in such a length field can match. Pair with the .locked extension when hunting."
    condition:
        filesize > 24 and uint32(filesize - 20) == 0 and
        (
            (filesize > 4120 and uint32(filesize - 24) == 4096) or
            (filesize <= 4120 and uint32(filesize - 24) == filesize - 24)
        )
}
