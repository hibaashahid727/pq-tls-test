#!/usr/bin/env python3
"""
Remove opted-out and blocked domains (and their subdomains) from a site list.

Usage:
    python3 filter_sites.py sites.txt --out sites_filtered.txt

Reads opt_out.txt (sites that asked not to be scanned) and blocklist.txt
(ad, analytics and tracking services that are not websites people visit).
A missing file is treated as an empty list. Lines starting with # are ignored.
"""

import argparse


def read_rules(path):
    try:
        with open(path) as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return set()
    return {l.strip().lower() for l in lines if l.strip() and not l.strip().startswith("#")}


def is_blocked(domain, rules):
    return any(domain == r or domain.endswith("." + r) for r in rules)


def main():
    ap = argparse.ArgumentParser(description="Filter a site list against opt-out and blocklists")
    ap.add_argument("input")
    ap.add_argument("--out", required=True)
    ap.add_argument("--optout", default="opt_out.txt")
    ap.add_argument("--blocklist", default="blocklist.txt")
    args = ap.parse_args()

    optout = read_rules(args.optout)
    blocklist = read_rules(args.blocklist)

    kept, removed, seen = [], [], set()
    with open(args.input) as f:
        for line in f:
            raw = line.rstrip("\n")
            if not raw.strip() or raw.startswith("#"):
                kept.append(raw)
                continue
            domain = raw.strip().lower()
            if domain in seen:
                continue
            seen.add(domain)
            if is_blocked(domain, optout):
                removed.append((domain, "opted out"))
            elif is_blocked(domain, blocklist):
                removed.append((domain, "blocklist"))
            else:
                kept.append(domain)

    with open(args.out, "w") as f:
        f.write("\n".join(kept) + "\n")

    count = sum(1 for k in kept if k and not k.startswith("#"))
    print(f"Kept {count} domain(s), removed {len(removed)}.")
    for domain, reason in removed:
        print(f"  removed {domain} ({reason})")


if __name__ == "__main__":
    main()
