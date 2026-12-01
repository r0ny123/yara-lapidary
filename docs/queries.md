# Finding candidate rules

GitHub web code search accepts regexes between slashes (escape forward
slashes inside; look-around is not supported) with `language:`, `path:`
(globs: `*` within a segment, `**` across directories, leading `/` anchors),
`repo:owner/name` (full name, no patterns) and the operators `AND`, `OR`,
`NOT`. Exclusion is written with `NOT`, not with a leading minus. The REST
API (`gh search code` and `scripts/discover.py`) takes literal tokens only;
use it to count how common a construct is and the web UI to read the hits.

Forks: code search includes files from forked repositories "if they meet
certain criteria", and a fork may be modified or stale. Add `NOT is:fork` to
every web query, and when a hit is in a fork anyway, add the file from the
original repository instead (`scripts/discover.py --add` refuses forks).

Noise exclusions for interactive web queries:
`NOT is:fork NOT maldoc NOT "generic_anomalies" NOT repo:Neo23x0/signature-base NOT repo:Yara-Rules/rules NOT path:test NOT path:tests`

Note on REST API filtering: GitHub REST `/search/code` ignores `NOT path:`
filters on filenames, whereas body-token exclusions (`NOT maldoc NOT "generic_anomalies"`)
do work. `scripts/discover.py` pairs those body-token exclusions with local
path filtering (`maldoc|generic_anomalies`) and skips VirusTotal Livehunt
rules after fetching.

Inside `/.../` escape `\$ \( \) \[ \] \\ \/`. Keep regexes bounded (avoid
unbounded `.*` or `.{1,}` across long lines) and under about 150 characters.
Files over 350 KiB and lines over 1,024 characters are not indexed, so very
large generated rule files will not appear.

## Saved web-UI searches

Three broad saved searches map directly to the scoring signals and split into
bounded REST queries in `scripts/discover.py`:

| Name | Web UI query | Notes |
|---|---|---|
| `YARA without @` | `/uint(8\|16\|32).{1,50}(\+\|\-\|\^\|>>\|<<)/ language:yara NOT maldoc` | Integer-read arithmetic, bit-shifts, masks, and PE pointer chasing (e.g. `suspicious_pe_buildtime.yara`, `vidar32.yar`). Add `NOT "generic_anomalies" NOT is:fork` interactively. |
| `YARA@` | `/uint(8\|16\|32)\(@.{0,60}(\+\|\-\|\^\|>>\|<<\|&\|\*\|\^)/ language:yara NOT maldoc` | Reads at match offsets, catching both named `@var` reads and anonymous `@` inside `for ... of`. |
| `YARA@[i]` | `/@[a-z_0-9]{0,30}\[i\]/ language:yara NOT "generic_anomalies" NOT maldoc` | Non-greedy form of `/@.{1,}\[i\]/ lang:YARA NOT "generic_anomalies" NOT maldoc` so `@` does not span unrelated tokens or email addresses on the same line. |

## Web UI regex catalog

| Construct | Query |
|---|---|
| `@a[i]` arithmetic | `/@[a-z_0-9]+\[[a-z0-9+ -]+\] *[-+<>=]/ language:yara` |
| match length | `/![a-z_0-9]+(\[[a-z0-9]+\])? *[-+<>=)]/ language:yara` |
| anonymous `@`/`!` in `for of` | `/for (any\|all\|[0-9]+) of \(\$[^)]*\) *: *\([^)]{0,120}(uint(8\|16\|32)\(@\|== *!\|@ *[-+] *@)/ language:yara` |
| pattern in computed window | `/\$[a-z_0-9]+ in \(@[a-z_0-9]+/ language:yara` |
| anchored to computed offset | `/\$[a-z_0-9]+ at (pe\.\|uint\|@\|\()/ language:yara` |
| counted range | `/#[a-z_0-9]+ in \(/ language:yara` |
| last occurrence | `/@[a-z_0-9]+\[#[a-z_0-9]+\]/ language:yara` |
| nested `for` | `/for (any\|all\|[0-9]+) [a-z_]+ in \([^)]*\) *: *\( *for /i language:yara` |
| bound read from file | `/for (any\|all\|[0-9]+) [a-z_]+ in \([^)]*uint(8\|16\|32)\(/ language:yara` |
| quantifier is an expression | `/for \(uint(8\|16\|32)\([^)]*\)\) [a-z_]+ in/ language:yara` |
| capped bounds | `/in \([^)]*math\.(min\|max)\(/ language:yara` |
| module array loops | `/for (any\|all\|[0-9]+) [a-z_]+ in (pe\|elf\|macho\|dotnet\|lnk\|dex)\.[a-z_]+ *:/ language:yara` |
| dictionary iteration | `/for (any\|all) [a-z_]+, *[a-z_]+ in /i language:yara` |
| `with` (YARA-X) | `/\bwith +[a-z_]+ *= *[a-z_.]+/ language:yara` |
| XOR between reads | `/uint(8\|16\|32)(be)?\([^)]*\) *\^ *uint/ language:yara` |
| integer division | `/uint(8\|16\|32)\([^)]*\) *\\ *[0-9]/ language:yara` |
| modulo | `/(filesize\|uint(8\|16\|32)\([^)]*\)) *% *(0x[0-9a-f]+\|[0-9]+)/ language:yara` |
| shifts and masks | `/uint(8\|16\|32)\([^)]*\) *(<<\|>>\|&) *(0x)?[0-9a-f]+/ language:yara` |
| pointer chasing | `/uint(16\|32)\(uint(16\|32)\([^)]*\) *[-+]/ language:yara` |
| reads relative to filesize | `/uint(8\|16\|32)(be)?\(filesize *-/ language:yara` |
| `defined` | `/\b(not )?defined (pe\|elf\|macho\|dotnet\|lnk)\./ language:yara` |
| hash over computed range | `/hash\.(md5\|sha1\|sha256\|crc32\|checksum32)\( *(pe\.\|@\|uint\|filesize)/ language:yara` |
| entropy over computed range | `/math\.(entropy\|mean\|mode\|percentage\|count)\( *(pe\.\|@\|uint)/ language:yara` |
| data-directory arithmetic | `/data_directories\[pe\.IMAGE_DIRECTORY_ENTRY_[A-Z_]+\]\.(virtual_address\|size) *[-+<>=]/ language:yara` |
| RVA conversion fed by a read | `/rva_to_offset\( *(uint32\|@)/ language:yara` |
| rich header | `/rich_signature\.(clear_data\|toolid\|version\|key\|offset)/ language:yara` |
| overlay arithmetic | `/overlay\.(offset\|size) *[-+<>=%]/ language:yara` |
| resource geometry | `/resources\[[0-9a-z]+\]\.(length\|offset\|rva) *[-+<>=]/ language:yara` |
| version-info dictionary | `/version_info\["[A-Za-z]+"\] *(==\|contains\|icontains\|matches)/ language:yara` |
| Mach-O hashes | `/macho\.(dylib_hash\|entitlement_hash\|export_hash\|symhash\|has_entitlement)/ language:yara` |
| ELF iterators | `/for (any\|all) [a-z_]+ in elf\.(symtab\|dynsym\|dynamic\|segments)/ language:yara` |
| .NET collections | `/dotnet\.(user_strings\|classes\|resources\|assembly_refs\|streams\|constants)/ language:yara` |
| console mining rules | `/console\.(log\|hex)\(/ language:yara` |
| nibble masks in alternatives | `/\( *[0-9A-Fa-f]\? *\|/ language:yara` |
| jumps inside alternatives | `/\( *[0-9A-Fa-f]{2}[^)]*\[[0-9]+-[0-9]*\][^)]*\|/ language:yara` |
| negated bytes | `/\{[^}]*~[0-9A-Fa-f?]{2}[^}]*\}/ language:yara` |
| mnemonic comments in hex | `/\{[^}]*\/\/ *(mov\|push\|call\|xor\|lea\|cmp\|jmp\|jn?e)\b/i language:yara` |
| long literal tables | `/\{( *[0-9A-Fa-f]{2}){96,}\s*\}/ language:yara` |
| `of` sets anchored or ranged | `/of \(\$[^)]*\) (in\|at) \(/ language:yara` |

## Automated REST API queries (`scripts/discover.py`)

`scripts/discover.py` appends `language:yara` to each query in `QUERIES`
(31 literal-token queries). Broad queries are split and filtered so every
`total_count` stays at or below 385 (December 2026 calibration):

| Query (before `language:yara`) | Count | Target / notes |
|---|---|---|
| `"math.min" "for any"` | 29 | Capped loop bounds |
| `"math.max" "for any"` | 13 | Capped loop bounds |
| `"rva_to_offset(" "uint32("` | 27 | PE RVA conversion fed by a read |
| `"not defined"` | 33 | `defined` guard on module fields |
| `"for any of" "uint8(@"` | 14 | `YARA@` (anonymous `@` in `for of`) |
| `"for any of" "uint32(@"` | 152 | `YARA@` (anonymous `@` in `for of`) |
| `"uint8(@" NOT maldoc NOT "generic_anomalies"` | 112 | `YARA@` (named `@var` and anonymous `@`) |
| `"uint16(@" NOT maldoc NOT "generic_anomalies"` | 143 | `YARA@` (named `@var` and anonymous `@`) |
| `"uint32(@" "[i]" NOT maldoc NOT "generic_anomalies"` | 265 | `YARA@` + `YARA@[i]` (avoids 442-hit unfiltered `"uint32(@"`) |
| `"math.entropy(" "[i]" "@" NOT "generic_anomalies" NOT maldoc` | 239 | `YARA@[i]` + entropy (replaces greedy `"math.entropy(" "@"`, 738) |
| `"hash.md5(" "export_details"` | 7 | Content hash over export details |
| `"hash.sha256(" "resources["` | 75 | Content hash over PE resources |
| `"data_directories[" "virtual_address" "filesize"` | 128 | PE data-directory bounds checks |
| `"rich_signature.clear_data" "for"` | 122 | Rich header iteration |
| `"overlay.offset" "uint16"` | 97 | PE overlay arithmetic |
| `"in (@" "[i]" NOT "generic_anomalies" NOT maldoc` | 271 | `YARA@[i]` window (replaces greedy `"@" "in (@"`, 1,536) |
| `"[i] +" "@" NOT "generic_anomalies" NOT maldoc` | 385 | `YARA@[i]` forward offset arithmetic (splits 2,656-hit `"@" "[i]"`) |
| `"[i] -" "@" NOT "generic_anomalies" NOT maldoc` | 55 | `YARA@[i]` backward offset arithmetic |
| `"with " "dotnet."` | 204 | YARA-X `with` binding over `.NET` fields |
| `"macho.dylib_hash"` | 6 | YARA-X Mach-O structural hash |
| `"elf.dynsym" "for any"` | 26 | ELF dynamic symbol iteration |
| `"dotnet.user_strings" "for any"` | 3 | `.NET` user-string iteration |
| `"lnk." "for any"` | 2 | LNK structure iteration |
| `"icontains" "version_info"` | 7 | Version-info dictionary checks |
| `"console.hex("` | 17 | Console mining / diagnostic rules |
| `"uint8(" "^ uint8(" NOT maldoc NOT "generic_anomalies"` | 37 | `YARA without @` byte-wise XOR (`vidar32.yar`) |
| `"uint32(" "^ uint32(" NOT maldoc NOT "generic_anomalies"` | 102 | `YARA without @` 32-bit XOR arithmetic |
| `"uint32(uint32(0x3c) +" NOT maldoc NOT "generic_anomalies"` | 32 | `YARA without @` PE header pointer chasing (`suspicious_pe_buildtime.yara`) |
| `"uint8(" ">>" NOT maldoc NOT "generic_anomalies"` | 108 | `YARA without @` bit-shifts |
| `"uint8(" "& 0xff" NOT maldoc NOT "generic_anomalies"` | 13 | `YARA without @` byte masks |
| `"for any" "uint8(" "filesize -" NOT maldoc NOT "generic_anomalies"` | 29 | `YARA without @` tail-relative reads (`vidar32.yar`) |

Greedy candidates deliberately avoided (December 2026): `"@" "[i]"` (2,656),
`"@" "in (@"` (1,536), `"for any i in" "[i]" "@"` (1,386), `"uint32(" ">>"`
(813, mostly `packer_compiler_signatures.yar`), `"math.entropy(" "@"` (738),
`"uint32(@"` without `"[i]"` (442), and `"uint32(" "<<" "&"` (325–327,
mostly `packer_compiler_signatures.yar`).

To calibrate counts via the GitHub API (keep >= 7 seconds between calls
because `search/code` has a 10 req/min limit):

```bash
gh api -X GET search/code -f q='language:yara "math.min" "for any"' --jq '.total_count'
```

When reading hits: skip conditions that are `all of them` behind an MZ
check, follow the author rather than the repository, and compile anything
you keep before adding it to the index.
