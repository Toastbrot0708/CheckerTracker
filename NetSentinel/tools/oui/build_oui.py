#!/usr/bin/env python3
"""Builds the compact OUI vendor table used by NetSentinel (app/src/main/assets/oui/oui.tsv.gz).

Source: IEEE Registration Authority public listings (MA-L, MA-M, MA-S):
  https://standards-oui.ieee.org/oui/oui.csv      (MA-L, 24-bit prefixes)
  https://standards-oui.ieee.org/oui28/mam.csv    (MA-M, 28-bit prefixes)
  https://standards-oui.ieee.org/oui36/oui36.csv  (MA-S, 36-bit prefixes)
Output format (UTF-8, gzip): one line per prefix: <HEX-PREFIX>\t<Organization name>
Prefix length is implied by the hex length (6, 7 or 9 hex digits).
Usage: python3 build_oui.py [--out path]
"""
import argparse, csv, gzip, io, re, sys, urllib.request

SOURCES = [
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
]

SUFFIXES = re.compile(r"[,\s]+(co\.?,?\s*ltd\.?|corporation|corp\.?|inc\.?|incorporated|ltd\.?|limited|gmbh|ag|s\.?a\.?|b\.?v\.?|llc|l\.l\.c\.|oy|ab|s\.r\.l\.|srl|kg|pte\.?|plc)\.?$", re.I)

def clean(name: str) -> str:
    name = " ".join(name.replace("\t", " ").split())
    for _ in range(3):
        new = SUFFIXES.sub("", name).strip(" ,.")
        if new == name or len(new) < 3:
            break
        name = new
    return name

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="app/src/main/assets/oui/oui.tsv.gz")
    args = ap.parse_args()
    rows = {}
    for url in SOURCES:
        req = urllib.request.Request(url, headers={"User-Agent": "NetSentinel-OUI-Builder/1.0"})
        with urllib.request.urlopen(req, timeout=120) as r:
            text = r.read().decode("utf-8", "replace")
        for rec in csv.DictReader(io.StringIO(text)):
            prefix = (rec.get("Assignment") or "").strip().upper()
            org = clean(rec.get("Organization Name") or "")
            if re.fullmatch(r"[0-9A-F]{6}|[0-9A-F]{7}|[0-9A-F]{9}", prefix) and org:
                rows[prefix] = org
        print(f"{url}: total {len(rows)}", file=sys.stderr)
    data = "".join(f"{k}\t{v}\n" for k, v in sorted(rows.items())).encode("utf-8")
    import os
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with gzip.open(args.out, "wb", compresslevel=9) as f:
        f.write(data)
    print(f"wrote {args.out}: {len(rows)} prefixes, {len(data)} bytes raw", file=sys.stderr)

if __name__ == "__main__":
    main()
