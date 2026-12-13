#!/usr/bin/env python3
"""
Build one self-contained HTML results page from the scanner's CSV.

Usage:
    python3 make_results_page.py results.csv --out index.html

The page has no external files or internet links, so it opens offline.
Handshake timing is deliberately left out: the scanner's timing includes
OpenSSL startup and is not a valid measure of handshake cost yet.
"""

import argparse
import csv
import html
from collections import defaultdict


def load_rows(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def summarize(rows):
    """One item per domain: hybrid and classical results side by side."""
    by_domain = defaultdict(dict)
    for r in rows:
        by_domain[r["domain"]][r["probe"]] = r

    items = []
    for domain, probes in by_domain.items():
        h = probes.get("hybrid", {})
        c = probes.get("classical", {})
        h_ok = h.get("success") == "True"
        c_ok = c.get("success") == "True"
        item = {
            "domain": domain,
            "hybrid_group": h.get("negotiated_group", "") if h_ok else "",
            "classical_group": c.get("negotiated_group", "") if c_ok else "",
            "hybrid_bytes": int(h["clienthello_bytes"]) if h_ok and h.get("clienthello_bytes") else None,
            "classical_bytes": int(c["clienthello_bytes"]) if c_ok and c.get("clienthello_bytes") else None,
            "diff": None,
            "note": "",
        }
        if item["hybrid_bytes"] is not None and item["classical_bytes"] is not None:
            item["diff"] = item["hybrid_bytes"] - item["classical_bytes"]
        else:
            item["note"] = h.get("error") or c.get("error") or "failed"
        items.append(item)
    return items


def pq_status(group):
    return "Post-quantum" if "MLKEM" in group.upper() else ("Classical only" if group else "-")


def build_html(items, rows, sample_note):
    e = html.escape
    usable = [i for i in items if i["diff"] is not None]
    max_diff = max((i["diff"] for i in usable), default=1)
    dates = sorted(r["timestamp_utc"] for r in rows if r.get("timestamp_utc"))
    run_date = dates[0][:10] if dates else "unknown"

    table_rows = []
    for i in items:
        if i["diff"] is None:
            table_rows.append(
                f"<tr><td>{e(i['domain'])}</td><td colspan='5' class='fail'>No result: {e(i['note'])}</td></tr>"
            )
            continue
        width = round(100 * i["diff"] / max_diff)
        table_rows.append(
            f"<tr><td>{e(i['domain'])}</td>"
            f"<td>{e(pq_status(i['hybrid_group']))} ({e(i['hybrid_group'])})</td>"
            f"<td>{i['hybrid_bytes']}</td>"
            f"<td>{e(i['classical_group'])}</td>"
            f"<td>{i['classical_bytes']}</td>"
            f"<td><div class='bar' style='width:{width}%'></div><span>{i['diff']:,} bytes</span></td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Post-Quantum TLS Test Results</title>
<style>
  body {{ font-family: Arial, Helvetica, sans-serif; margin: 2rem auto; max-width: 960px; color: #222; line-height: 1.5; padding: 0 1rem; }}
  h1 {{ color: #1f3864; }}
  table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
  th, td {{ border: 1px solid #aaa; padding: 0.5rem; text-align: left; vertical-align: middle; }}
  th {{ background: #d9e2f3; }}
  .bar {{ background: #2f5496; height: 14px; display: inline-block; vertical-align: middle; margin-right: 0.5rem; }}
  .fail {{ color: #9c0006; }}
  .box {{ background: #fff2cc; border: 1px solid #d6b656; padding: 0.75rem 1rem; }}
  footer {{ color: #555; font-size: 0.9rem; margin-top: 2rem; }}
</style>
</head>
<body>
<h1>Post-Quantum TLS Test Results</h1>
<p>Each site was checked with two handshakes: a <strong>hybrid</strong> probe that offers the quantum-safe group
X25519MLKEM768 (and X25519 as a fallback), and a <strong>classical</strong> probe that offers only X25519.
The table shows how many bytes the first handshake message (ClientHello) takes up in each case.</p>

<table>
<thead>
<tr><th>Site</th><th>Hybrid probe: lock chosen</th><th>Hybrid bytes</th><th>Classical probe: lock chosen</th><th>Classical bytes</th><th>Extra bytes for the hybrid lock</th></tr>
</thead>
<tbody>
{chr(10).join(table_rows)}
</tbody>
</table>

<div class="box">
<strong>What this page does not show.</strong> Handshake time is not reported. The scanner's timer includes
OpenSSL's startup, so its numbers cannot be used as the cost of the quantum-safe lock.<br>
{e(sample_note)}
</div>

<footer>Data run: {e(run_date)}. Source: results CSV from pq_tls_scanner.py. Wireshark checks of these sizes
are listed in the accompanying workbook.</footer>
</body>
</html>
"""


def main():
    ap = argparse.ArgumentParser(description="Build an HTML results page from a scanner CSV")
    ap.add_argument("csv", help="results CSV written by pq_tls_scanner.py")
    ap.add_argument("--out", default="index.html")
    ap.add_argument("--note", default="Sample: a small number of test sites, one connection per probe, one network.",
                    help="sentence describing the sample, shown on the page")
    args = ap.parse_args()

    rows = load_rows(args.csv)
    items = summarize(rows)
    page = build_html(items, rows, args.note)
    with open(args.out, "w", encoding="utf-8") as f:
        f.write(page)
    print(f"Wrote {args.out} for {len(items)} site(s).")


if __name__ == "__main__":
    main()
