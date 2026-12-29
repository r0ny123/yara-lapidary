// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/sublime-security/sublime-rules/blob/5764946116b988b193afac928bf02f2880f926bf/yara/zip_cve_2026_0866.yar
// Pinned: https://raw.githubusercontent.com/sublime-security/sublime-rules/5764946116b988b193afac928bf02f2880f926bf/yara/zip_cve_2026_0866.yar
// Author: sublime-security
// License: MIT
// Fetched: 2026-12-29
// Techniques: match-offset-arithmetic, read-arithmetic
// Expect: warn

rule zip_cve_2026_0866
{
    meta:
        author = "kyle eaton"
        description = "match zip files with STORE compression method that have mismatched compressed/uncompressed sizes. CVE-2026-0866"
        reference = "https://github.com/bombadil-systems/zombie-zip"
        feed_tier = "core"
    strings:
        $pklfh = {50 4b 03 04}
        $pkeocd = {50 4b 05 06}
    condition:
        uint32be(0) == 0x504b0304 and
        #pkeocd == 1 and 
        // all files should be STORE compression method
        for all i in (1 .. #pklfh) : (
            uint8be(@pklfh[i] + 8) == 0x00 and
            // no pw flag -  thx greg
            uint16(@pklfh[i] + 6) & 0x01 != 1 and 
            // uncompressed size != compressed size
            uint32be(@pklfh[i] + 18) != uint32be(@pklfh[i] + 22)
        )
}
