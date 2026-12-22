// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/gam4er/NemesIIS-CVE-2026-142748/blob/cdba78a3587bd2fc173f442f56e3e442d4f922f7/yara/nemesiis_clr.yar
// Pinned: https://raw.githubusercontent.com/gam4er/NemesIIS-CVE-2026-142748/cdba78a3587bd2fc173f442f56e3e442d4f922f7/yara/nemesiis_clr.yar
// Author: gam4er
// License: MIT
// Fetched: 2026-12-22
// Techniques: anonymous-match-vars, hex-alternatives, match-length, match-offset-arithmetic, read-arithmetic
// Expect: warn

// Standalone YARA 4.x profile for mapped and raw CLR metadata.
// The engine still examines the target. Only complete hits within a declared
// #Strings or #US stream qualify. -s/-L still list unqualified string hits.
// ECMA-335 II.24.2.1-2. The tables stream (#~ or #-) leads the directory.
// No assumption about a PE base, process name, ASP.NET cache path or module count.

rule ASPNET_NemesIIS_CVE_2026_142748_VB_CLR : aspnet nemesiis
{
    meta:
        description = "NemesIIS VB artifacts in generated ASP.NET identifiers or virtual paths"
        scope = "CLR metadata heaps #Strings and #US in process memory or files"
        reference = "https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359"
        cve = "CVE-2026-142748"
        version = "1.1"

    strings:
        // Generated class / method names. Each expression stays inside one identifier.
        // Require a VB terminator, the normalized WinSxS path and an ASP.NET suffix.
        $id_sxs = /_end_sub_[a-z0-9_]{0,512}_windows_winsxs_[a-z0-9_]{1,192}_(aspx|ascx|master|ashx|asmx)/ ascii wide nocase

        // Alternative path: conditional terminator, optional short token and a long
        // underscore run from punctuation. At least eight underscores, never alone.
        $id_run = /_end_sub_[a-z0-9_]{0,192}_end_?if_{1,3}[a-z0-9]{0,40}_{8}[a-z0-9_]{1,256}_(aspx|ascx|master|ashx|asmx)/ ascii wide nocase

        // A virtual path can survive without the name. End Sub and #End[ ]If must
        // precede Windows/WinSxS or three adjacent ../ or .../ segments.
        // Keep this in one byte string, including UTF-8 and escaped separators.
        $path_8 = /End[ \t]{1,4}Sub\b[^\x00\r\n]{0,256}#End[ \t]?If[^\x00\r\n]{0,128}[\/\\](windows[\/\\]winsxs[\/\\]|(\.{2,3}[\/\\]){3})/ nocase

        // Same markers in a UTF-16LE .NET user string or heap string. Match the
        // nonzero low bytes explicitly, plus U+2028 (28 20) and U+2029 (29 20).
        // Both path branches stop at NUL, CR and LF. The first separator after
        // Sub is mandatory to avoid treating longer words as a VB terminator.
        $path_16 = /E\x00n\x00d\x00([ \t]\x00){1,4}S\x00u\x00b\x00([^\x00\r\na-z0-9_]\x00|[\x28\x29]\x20)([^\x00\r\n]\x00|[\x28\x29]\x20){0,255}#\x00E\x00n\x00d\x00([ \t]\x00)?I\x00f\x00([^\x00\r\n]\x00|[\x28\x29]\x20){0,128}[\/\\]\x00(w\x00i\x00n\x00d\x00o\x00w\x00s\x00[\/\\]\x00w\x00i\x00n\x00s\x00x\x00s\x00[\/\\]\x00|((\.\x00){2,3}[\/\\]\x00){3})/ nocase

        // BSJB, metadata v1.1, reserved zero, padded version string,
        // zero flags, stream count and tables header (offset, size, name).
        $root = {
            42 53 4A 42 01 00 01 00 00 00 00 00 ?? 00 00 00
            [4-128] 00 00 ?? 00 [8] 23 ( 7E | 2D ) 00 00
        }

    condition:
        any of ($id_*, $path_*) and $root and
        for any r in (1..#root) : (
            // The first stream starts immediately after the directory. Bound
            // the walk by the stream count and the maximum ECMA-335 name size.
            uint32(@root[r] + 12) == !root[r] - 32 and
            uint16(@root[r] + !root[r] - 14) >= 2 and
            uint16(@root[r] + !root[r] - 14) <= 32 and
            uint32(@root[r] + !root[r] - 12) >= !root[r] + 12 and
            uint32(@root[r] + !root[r] - 12) <=
                !root[r] + (uint16(@root[r] + !root[r] - 14) - 1) * 40 and
            for any h in (@root[r]+!root[r]..@root[r]+uint32(@root[r]+!root[r]-12)-12) : (
                (h - @root[r]) % 4 == 0 and
                // h points at a candidate descriptor: offset, size, name.
                (
                    uint32(h+8) == 0x00535523 or
                    (uint32(h+8) == 0x72745323 and uint32(h+12) == 0x73676e69 and
                     uint32(h+16) == 0 and h+20 <= @root[r] + uint32(@root[r] + !root[r] - 12))
                ) and
                uint32(h) >= uint32(@root[r] + !root[r] - 12) + uint32(@root[r] + !root[r] - 8) and
                uint32(h) % 4 == 0 and uint32(h+4) > 0 and
                uint32(h) + uint32(h+4) <= 0xffffffff and
                any of ($id_*, $path_*) in (@root[r]+uint32(h)..@root[r]+uint32(h)+uint32(h+4)-1) and
                // Both ends of the same match must fit in this heap.
                for any of ($id_*, $path_*) : (
                    for any i in (1..#) : (
                        @[i] >= @root[r]+uint32(h) and
                        @[i] + ![i] <= @root[r]+uint32(h)+uint32(h+4)
                    )
                )
            )
        )
}

rule ASPNET_NemesIIS_CVE_2026_142748_SuspiciousPath_CLR : aspnet nemesiis heuristic
{
    meta:
        description = "Suspicious ASP.NET virtual path or generated name; independent of VB and C# syntax"
        scope = "CLR metadata heaps #Strings and #US in process memory or files"
        reference = "https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/"
        cve = "CVE-2026-142748"
        version = "1.1"

    strings:
        // A path inside the data, not the location of the scanned file.
        // Require traversal, a WinSxS ASP.NET WebAdmin component and a page suffix.
        $webadmin_path = /(\.{2,3}[\/\\]){3}windows[\/\\]winsxs[\/\\][a-z0-9_.-]{0,80}aspnet_webadmin_[a-z0-9_.-]{1,160}[\/\\][a-z0-9_.\/\\-]{1,160}\.(aspx|ascx|master|ashx|asmx)\b/ ascii wide nocase
        $webadmin_id = /_{12}windows_winsxs_[a-z0-9_]{0,80}aspnet_webadmin_[a-z0-9_]{1,192}_(aspx|ascx|master|ashx|asmx)\b/ ascii wide nocase

        // Other targets: a .NET API name, a long punctuation run normalized
        // to underscores and a page suffix, all within one generated identifier.
        $managed_id = /_(assembly_load|frombase64string|httpcontext_current_request|process_start)_[a-z0-9_]{0,256}_{12}[a-z0-9][a-z0-9_]{0,192}_(aspx|ascx|master|ashx|asmx)\b/ ascii wide nocase

        // A Unicode line separator, traversal and an ASP.NET resource within
        // one text fragment. Include escaped separators in generated source.
        $separator_8 = /(\xe2\x80[\xa8\xa9]|\\u202[89])[^\x00\r\n]{0,96}[\/\\](\.{2,3}[\/\\]){3}[a-z0-9_.\/\\-]{1,240}\.(aspx|ascx|master|ashx|asmx)\b/ nocase
        $separator_16 = /([\x28\x29]\x20|\\\x00u\x002\x000\x002\x00[89]\x00)([^\x00\r\n]\x00){0,96}[\/\\]\x00((\.\x00){2,3}[\/\\]\x00){3}([a-z0-9_.\/\\-]\x00){1,240}\.\x00(a\x00s\x00p\x00x\x00|a\x00s\x00c\x00x\x00|m\x00a\x00s\x00t\x00e\x00r\x00|a\x00s\x00h\x00x\x00|a\x00s\x00m\x00x\x00)/ nocase

        // BSJB, metadata v1.1, reserved zero, padded version string,
        // zero flags, stream count and tables header (offset, size, name).
        $root = {
            42 53 4A 42 01 00 01 00 00 00 00 00 ?? 00 00 00
            [4-128] 00 00 ?? 00 [8] 23 ( 7E | 2D ) 00 00
        }

    condition:
        any of ($webadmin_*, $managed_id, $separator_*) and $root and
        for any r in (1..#root) : (
            // The first stream starts immediately after the directory. Bound
            // the walk by the stream count and the maximum ECMA-335 name size.
            uint32(@root[r] + 12) == !root[r] - 32 and
            uint16(@root[r] + !root[r] - 14) >= 2 and
            uint16(@root[r] + !root[r] - 14) <= 32 and
            uint32(@root[r] + !root[r] - 12) >= !root[r] + 12 and
            uint32(@root[r] + !root[r] - 12) <=
                !root[r] + (uint16(@root[r] + !root[r] - 14) - 1) * 40 and
            for any h in (@root[r]+!root[r]..@root[r]+uint32(@root[r]+!root[r]-12)-12) : (
                (h - @root[r]) % 4 == 0 and
                // h points at a candidate descriptor: offset, size, name.
                (
                    uint32(h+8) == 0x00535523 or
                    (uint32(h+8) == 0x72745323 and uint32(h+12) == 0x73676e69 and
                     uint32(h+16) == 0 and h+20 <= @root[r] + uint32(@root[r] + !root[r] - 12))
                ) and
                uint32(h) >= uint32(@root[r] + !root[r] - 12) + uint32(@root[r] + !root[r] - 8) and
                uint32(h) % 4 == 0 and uint32(h+4) > 0 and
                uint32(h) + uint32(h+4) <= 0xffffffff and
                any of ($webadmin_*, $managed_id, $separator_*) in (@root[r]+uint32(h)..@root[r]+uint32(h)+uint32(h+4)-1) and
                // Both ends of the same match must fit in this heap.
                for any of ($webadmin_*, $managed_id, $separator_*) : (
                    for any i in (1..#) : (
                        @[i] >= @root[r]+uint32(h) and
                        @[i] + ![i] <= @root[r]+uint32(h)+uint32(h+4)
                    )
                )
            )
        )
}
