import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import common
import discover


class CommonTests(unittest.TestCase):
    def test_rule_names(self):
        text = (
            "rule plain : tag1 {\n condition: true }\n"
            "  private rule helper {\n condition: false }\n"
            "global rule gate {\n condition: true }\n"
        )
        self.assertEqual(common.rule_names(text), ["plain", "helper", "gate"])

    def test_score_signals_and_email_guard(self):
        email_rule = 'rule e { meta: author = "dev@foo-bar.com" condition: true }'
        self.assertEqual(common.score(email_rule), (0, 0.0, []))

        anon_rule = 'rule a { strings: $a = "aa" condition: for any of ($a*) : ( uint8(@ + 4) == 0x55 ) }'
        total, per_rule, tags = common.score(anon_rule)
        self.assertGreaterEqual(total, 4)
        self.assertEqual(per_rule, float(total))
        self.assertEqual(tags, ["anonymous-match-vars", "match-offset-arithmetic"])

        indexed_rule = (
            'rule idx { strings: $a = "aa" condition: '
            'for any i in (1..#a) : ( uint8(@a[i]) ^ uint8(@a[i] + 1) == 0x4d ) }'
        )
        _, _, idx_tags = common.score(indexed_rule)
        self.assertIn("match-offset-arithmetic", idx_tags)
        self.assertIn("read-arithmetic", idx_tags)

        anon_indexed = 'rule ai { strings: $a = "aa" condition: for any of ($a*) : ( uint8(@[i]) == 0x4d ) }'
        _, _, ai_tags = common.score(anon_indexed)
        self.assertIn("anonymous-match-vars", ai_tags)
        self.assertIn("match-offset-arithmetic", ai_tags)

        kp_hdr = "rule kh { condition: uint32(uint32(0x3c) + 0x18) + 4 > 0 and (uint8(0) ^ uint8(1)) == 0x17 }"
        _, _, kh_tags = common.score(kp_hdr)
        self.assertEqual(kh_tags, ["header-arithmetic", "known-plaintext", "read-arithmetic"])

    def test_read_write_rule_roundtrip_crlf_and_wrapping(self):
        long_url = "https://github.com/example/very-long-repo-name/blob/" + "a" * 80 + "/rule.yar"
        long_notes = "First sentence explains why this rule is interesting in detail. " + "word " * 20
        body = "rule r {\r\n    condition:\r\n        true\r\n}\r\n"
        meta = {
            "Source": long_url,
            "Pinned": long_url,
            "Author": "tester",
            "License": "MIT",
            "Expect": "pass",
            "Notes": long_notes.strip(),
        }
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sample.yar"
            common.write_rule(path, meta, body)
            raw = path.read_bytes().decode("utf-8")
            self.assertIn(f"// Source: {long_url}\n", raw)
            self.assertIn("\n//   ", raw)
            got_meta, got_body = common.read_rule(path)
            self.assertEqual(got_meta["Source"], long_url)
            self.assertEqual(got_meta["Notes"], long_notes.strip())
            self.assertEqual(got_body, body)


class DiscoverTests(unittest.TestCase):
    def test_noise_path_and_vt_rule_filters(self):
        self.assertIsNotNone(discover.NOISE_PATH.search("rules/generic_anomalies.yar"))
        self.assertIsNotNone(discover.NOISE_PATH.search("Maldoc_Rules/foo.yar"))
        self.assertIsNone(discover.NOISE_PATH.search("pe/suspicious_pe_buildtime.yara"))

        self.assertIsNotNone(discover.VT_RULE.search('import "vt"\nrule x { condition: true }'))
        self.assertIsNotNone(discover.VT_RULE.search("rule x { condition: vt.metadata.new_file }"))
        self.assertIsNone(discover.VT_RULE.search("rule x { condition: uint16(0) == 0x5a4d }"))

    def test_add_updates_seen(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rules_dir = root / "rules"
            rules_dir.mkdir()
            seen_file = root / "discovery" / "seen.txt"
            meta = {
                "Source": "https://github.com/TillmannW/yara-rules/blob/abcdef0123456789abcdef0123456789abcdef01/dir/test%20rule.yar",
                "Pinned": "https://raw.githubusercontent.com/TillmannW/yara-rules/abcdef0123456789abcdef0123456789abcdef01/dir/test%20rule.yar",
                "Author": "tillmannw",
                "License": "MIT",
            }
            with (
                mock.patch.object(discover, "ROOT", root),
                mock.patch.object(discover, "RULES", rules_dir),
                mock.patch.object(discover, "SEEN", seen_file),
                mock.patch.object(common, "RULES", rules_dir),
                mock.patch.object(discover, "resolve", return_value=meta),
                mock.patch.object(discover, "get", return_value="rule t { condition: uint32(uint32(0x3c) + 4) > 0 }\n"),
                mock.patch.object(discover, "compile_status", return_value=("pass", [])),
            ):
                discover.add(meta["Source"], "note")
                self.assertEqual(seen_file.read_text(), "tillmannw/yara-rules:dir/test rule.yar\n")
                self.assertEqual(discover.load_seen(), {"tillmannw/yara-rules:dir/test rule.yar"})

    def test_discover_rule_name_dedup(self):
        existing_body = "rule dup_one { condition: uint32(uint32(0x3c) + 4) > 0 }\n"
        full_dup = "rule dup_one {\n  condition: uint32(uint32(0x3c) + 8) > 0 and (uint8(0) ^ uint8(1)) == 1\n}\n"
        partial = (
            "rule dup_one { condition: uint32(uint32(0x3c) + 12) > 0 }\n"
            "rule brand_new { condition: uint32(uint32(0x3c) + 16) > 0 and (uint8(0) ^ uint8(1)) == 2 }\n"
        )
        same_batch_dup = "rule brand_new { condition: uint32(uint32(0x3c) + 20) > 0 and (uint8(0) ^ uint8(1)) == 3 }\n"
        bodies = {"a/r:full.yar": full_dup, "a/r:partial.yar": partial, "a/r:batch.yar": same_batch_dup}
        hits = [
            {"repository": {"full_name": "a/r", "owner": {"login": "a"}, "name": "r"}, "path": p}
            for p in ("full.yar", "partial.yar", "batch.yar")
        ]

        def fake_resolve(url):
            path = url.split("/blob/HEAD/", 1)[1]
            return {
                "Source": f"https://github.com/a/r/blob/{'0'*40}/{path}",
                "Pinned": f"https://raw.githubusercontent.com/a/r/{'0'*40}/{path}",
                "Author": "a",
                "License": "MIT",
            }

        def fake_get(pinned):
            return bodies["a/r:" + pinned.rsplit("/", 1)[1]]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rules_dir = root / "rules"
            rules_dir.mkdir()
            common.write_rule(rules_dir / "existing.yar", {"Source": "s", "Pinned": "p", "Author": "e", "License": "MIT", "Expect": "pass"}, existing_body)
            seen_file = root / "discovery" / "seen.txt"
            with (
                mock.patch.object(discover, "ROOT", root),
                mock.patch.object(discover, "RULES", rules_dir),
                mock.patch.object(discover, "SEEN", seen_file),
                mock.patch.object(common, "RULES", rules_dir),
                mock.patch.object(discover, "QUERIES", ['"q"']),
                mock.patch.object(discover, "search", return_value=hits),
                mock.patch.object(discover, "resolve", side_effect=fake_resolve),
                mock.patch.object(discover, "get", side_effect=fake_get),
                mock.patch.object(discover, "compile_status", return_value=("pass", [])),
            ):
                discover.discover(1, 10)
            summary = (root / "report" / "summary.md").read_text()
            self.assertIn("1 new rules from 3 unseen hits.", summary)
            self.assertIn("a_partial", summary)
            self.assertIn("Partial rule-name overlap: a_partial (1/2 existing rules).", summary)
            self.assertNotIn("a_full", summary)
            self.assertNotIn("a_batch", summary)


if __name__ == "__main__":
    unittest.main()
