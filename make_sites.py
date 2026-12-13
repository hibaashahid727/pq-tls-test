#!/usr/bin/env python3
"""
Builds sites.txt from the Tranco list (a research-grade ranking of popular domains).
Uses only the Python standard library, so nothing needs installing.

Examples:
    python3 make_sites.py --top 1000 --out global.txt
    python3 make_sites.py --suffix .pk --out pk_candidates.txt

Tranco list: https://tranco-list.eu
For your report, cite the Tranco list and write down the date you downloaded it.
"""

import argparse
import csv
import io
import urllib.request
import zipfile
from datetime import date

URL = "https://tranco-list.eu/top-1m.csv.zip"


def download():
    req = urllib.request.Request(URL, headers={"User-Agent": "pq-tls-research-student-project"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read()
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        name = z.namelist()[0]
        return z.read(name).decode("utf-8")


def main():
    ap = argparse.ArgumentParser(description="Make a domain list from the Tranco top 1M")
    ap.add_argument("--top", type=int, default=1000,
                    help="how many of the top-ranked domains to keep (default 1000)")
    ap.add_argument("--suffix", default="",
                    help="only keep domains ending with this, e.g. .pk")
    ap.add_argument("--out", default="sites.txt")
    args = ap.parse_args()

    print("Downloading Tranco list (about 1 million domains)...")
    text = download()

    domains = []
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2:
            continue
        domain = row[1].strip().lower()
        if args.suffix and not domain.endswith(args.suffix):
            continue
        domains.append(domain)
        if len(domains) >= args.top:
            break

    with open(args.out, "w") as f:
        f.write(f"# Source: Tranco list (tranco-list.eu), downloaded {date.today()}\n")
        f.write("\n".join(domains) + "\n")

    print(f"Saved {len(domains)} domains to {args.out}")
    if args.suffix and len(domains) < args.top:
        print(f"Only {len(domains)} domains ending in {args.suffix} were found in the top 1M.")


if __name__ == "__main__":
    main()
