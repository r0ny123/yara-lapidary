// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/br-data/2019-winnti-analyse/blob/765a50edc0935f00947fd20dea250430f869243c/yara/rule_ffd8.yara
// Pinned: https://raw.githubusercontent.com/br-data/2019-winnti-analyse/765a50edc0935f00947fd20dea250430f869243c/yara/rule_ffd8.yara
// Author: br-data
// License: unspecified
// Fetched: 2026-12-08
// Techniques: match-offset-arithmetic, pattern-in-window
// Expect: warn


rule MockingJay
{
  strings:
    $load_magic = { C7 44 ?? ?? FF D8 FF E0 }
    $iter = { E9 EA EB EC ED EE EF F0 }
    $jpeg = { FF D8 FF E0 00 00 00 00 00 00 }

  condition:
    uint16(0) == 0x5a4d and
      $jpeg and
      ($load_magic or $iter in (@jpeg[1]..@jpeg[1]+200)) and
      for any i in (1..#jpeg): ( uint8(@jpeg[i] + 11) != 0 )
}
