#!/usr/bin/env python3
"""Find advanced YARA rules on GitHub and store them in rules/.

  discover.py [--max-queries N] [--max-candidates N]   search GitHub code
  discover.py --add URL [--notes TEXT]                 add one rule by hand

Searches skip forks: a hit is only taken from a repository that is not a
fork, and resolve() refuses forks again before anything is downloaded.
Each new file is pinned to a commit, compared by content with the rules
already stored, scored for advanced constructs and, if it scores high
enough, written to rules/<id>.yar. Every examined repo:path is listed in
discovery/seen.txt so later runs skip it. Writes report/summary.md for the
pull request. Needs GH_TOKEN or GITHUB_TOKEN (code search requires auth).
"""
import argparse, os, re, sys, time, urllib.error, urllib.parse
from datetime import date
from common import (RE_BLOB, RULES, ROOT, NotOriginal, all_rules, api, compile_status, content_id, fenced,
                    get, resolve, rule_id, rule_names, score, write_rule)

SEEN = ROOT / "discovery" / "seen.txt"
SELF = {r.lower() for r in (os.environ.get("GITHUB_REPOSITORY", ""), "r0ny123/yara-lapidary") if r}
THRESHOLD = 4
NOISE_PATH = re.compile(r"(?:maldoc|generic_anomalies)", re.I)
VT_RULE = re.compile(r'(?:^\s*import\s+"vt"|\bvt\.[a-z_]+)', re.M)

# Literal-token searches (the REST API takes no regexes). Each targets a
# construct that only appears in rules that parse structure or relate matches.
QUERIES = [
    '"math.min" "for any"',
    '"math.max" "for any"',
    '"rva_to_offset(" "uint32("',
    '"not defined"',
    '"for any of" "uint8(@"',
    '"for any of" "uint32(@"',
    '"uint8(@" NOT maldoc NOT "generic_anomalies"',
    '"uint16(@" NOT maldoc NOT "generic_anomalies"',
    '"uint32(@" "[i]" NOT maldoc NOT "generic_anomalies"',
    '"math.entropy(" "[i]" "@" NOT "generic_anomalies" NOT maldoc',
    '"hash.md5(" "export_details"',
    '"hash.sha256(" "resources["',
    '"data_directories[" "virtual_address" "filesize"',
    '"rich_signature.clear_data" "for"',
    '"overlay.offset" "uint16"',
    '"in (@" "[i]" NOT "generic_anomalies" NOT maldoc',
    '"[i] +" "@" NOT "generic_anomalies" NOT maldoc',
    '"[i] -" "@" NOT "generic_anomalies" NOT maldoc',
    '"with " "dotnet."',
    '"macho.dylib_hash"',
    '"elf.dynsym" "for any"',
    '"dotnet.user_strings" "for any"',
    '"lnk." "for any"',
    '"icontains" "version_info"',
    '"console.hex("',
    '"uint8(" "^ uint8(" NOT maldoc NOT "generic_anomalies"',
    '"uint32(" "^ uint32(" NOT maldoc NOT "generic_anomalies"',
    '"uint32(uint32(0x3c) +" NOT maldoc NOT "generic_anomalies"',
    '"uint8(" ">>" NOT maldoc NOT "generic_anomalies"',
    '"uint8(" "& 0xff" NOT maldoc NOT "generic_anomalies"',
    '"for any" "uint8(" "filesize -" NOT maldoc NOT "generic_anomalies"',
]


def search(q):
    url = "/search/code?per_page=100&q=" + urllib.parse.quote(q + " language:yara")
    for attempt in (1, 2):
        try:
            return api(url).get("items", [])
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and attempt == 1:   # primary or secondary rate limit
                reset = int(e.headers.get("X-RateLimit-Reset") or 0)
                wait = int(e.headers.get("Retry-After") or (max(reset - int(time.time()) + 2, 10) if reset else 60))
                time.sleep(min(max(wait, 1), 120)); continue
            print(f"search failed ({e.code}): code search needs a user token (DISCOVERY_TOKEN)", file=sys.stderr)
            return None
    return None


def store(meta, text, taken, notes=""):
    """Write rules/<id>.yar; returns the id."""
    rid = base = rule_id(meta["Author"], meta["Pinned"].split("/", 6)[-1])
    n = 2
    while rid in taken:
        rid, n = f"{base}_{n}", n + 1
    taken.add(rid)
    path = RULES / f"{rid}.yar"
    meta = {**meta, "Fetched": date.today().isoformat(), "Techniques": ", ".join(score(text)[2]),
            "Expect": "pass", "Notes": notes}
    write_rule(path, meta, text)
    status, _ = compile_status(path)
    if status != "pass":   # record what YARA-X says today so CI only flags regressions
        write_rule(path, {**meta, "Expect": status}, text)
    return rid, status


def load_seen():
    return {ln.strip() for ln in SEEN.read_text().splitlines() if ln.strip()} if SEEN.exists() else set()


def save_seen(seen):
    SEEN.parent.mkdir(exist_ok=True)
    SEEN.write_text("\n".join(sorted(seen)) + "\n")


def add(url, notes):
    meta = resolve(url)
    text = get(meta["Pinned"])
    text = fenced(text) if meta.get("Format") == "markdown-fenced" else text
    rid, status = store(meta, text, set(all_rules()), notes)
    m = RE_BLOB.match(meta["Source"])
    if m:
        owner, repo, _, path = m.groups()
        seen = load_seen()
        seen.add(f"{owner}/{repo}:{urllib.parse.unquote(path)}".lower())
        save_seen(seen)
    print(f"rules/{rid}.yar ({status})")


def discover(max_queries, max_candidates):
    seen = load_seen()
    rules = all_rules()
    known = {content_id(body) for _, body in rules.values()}
    known_paths = {m.get("Pinned", "") for m, _ in rules.values()}
    known_names = {n for _, body in rules.values() for n in rule_names(body)}

    hits, ok = {}, 0
    batch = QUERIES[:max_queries]
    for q_idx, q in enumerate(batch):
        items = search(q)
        ok += items is not None
        q_hits = len(items or ())
        for rank, it in enumerate(items or ()):
            repo = it["repository"]; path = it["path"]
            key = f"{repo['full_name'].lower()}:{path}"
            if (repo.get("fork") or repo.get("private") or repo["full_name"].lower() in SELF
                    or key in seen or NOISE_PATH.search(path)):
                continue
            entry = hits.setdefault(key, [repo["owner"]["login"], repo["name"], path, 0, q_hits, rank])
            entry[3] += 1
            entry[4] = min(entry[4], q_hits)
            entry[5] = min(entry[5], rank)
        if q_idx < len(batch) - 1:
            time.sleep(8)   # code search secondary limits bite well below the documented 30/min
    if not ok:
        sys.exit("every search failed; nothing examined")

    added = []
    ranked = sorted(hits.items(), key=lambda kv: (-kv[1][3], kv[1][4], kv[1][5]))[:max_candidates]
    for key, (owner, name, path, nq, _, _) in ranked:
        seen.add(key)
        try:
            meta = resolve(f"https://github.com/{owner}/{name}/blob/HEAD/{path}")
            if meta["Pinned"] in known_paths:
                continue
            text = get(meta["Pinned"])
        except (NotOriginal, ValueError, OSError) as e:
            print(f"skip {key}: {e}", file=sys.stderr); continue
        if VT_RULE.search(text):
            continue
        cid = content_id(text)
        total, per_rule, tags = score(text)
        if cid in known or total < THRESHOLD or per_rule < 1.0:
            continue
        names = rule_names(text)
        if names and set(names) <= known_names:
            continue
        overlap = len(set(names) & known_names)
        known.add(cid)
        known_names.update(names)
        rid, status = store(meta, text, set(rules) | {a[0] for a in added})
        added.append((rid, status, total, per_rule, meta["Source"], overlap, len(names)))

    save_seen(seen)
    report = ROOT / "report"; report.mkdir(exist_ok=True)
    lines = [f"{len(added)} new rules from {len(hits)} unseen hits. Delete any you don't want before merging.\n",
             "| rule | status | score | per rule |", "|---|---|---|---|"]
    lines += [f"| [{rid}]({src}) | {st} | {t} | {p} |" for rid, st, t, p, src, _, _ in added]
    overlaps = [f"{rid} ({ov}/{tot} existing rules)" for rid, _, _, _, _, ov, tot in added if 0 < ov < tot]
    if overlaps:
        lines += ["", f"Partial rule-name overlap: {', '.join(overlaps)}."]
    (report / "summary.md").write_text("\n".join(lines) + "\n")
    print(f"{len(added)} new rules from {len(hits)} unseen hits")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-queries", type=int, default=len(QUERIES))
    ap.add_argument("--max-candidates", type=int, default=75)
    ap.add_argument("--add", metavar="URL")
    ap.add_argument("--notes", default="")
    a = ap.parse_args()
    if a.add:
        add(a.add, a.notes)
    else:
        discover(a.max_queries, a.max_candidates)


if __name__ == "__main__":
    main()
