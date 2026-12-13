#!/usr/bin/env python3
"""
Post-Quantum TLS Scanner
------------------------
For each domain, completes a TLS 1.3 handshake (and nothing else) twice:

  1. "hybrid"    : offers X25519MLKEM768 first, X25519 as fallback
  2. "classical" : offers only X25519 (baseline for size/latency comparison)

Records the negotiated key exchange group, ClientHello size, handshake time,
success/failure, IP address and (optionally) the hosting ASN.

It does NOT send HTTP requests, log in, or test for vulnerabilities.
Only run it on domains your instructor has approved.

Requires: OpenSSL 3.5+ binary on PATH (needed for ML-KEM), Python 3.8+.

Usage:
    python pq_tls_scanner.py sites.txt --out results_home.csv --vantage home
    python pq_tls_scanner.py sites.txt --out results_vm.csv --vantage cloud --asn
"""

import argparse
import csv
import re
import shutil
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HYBRID_GROUPS = "X25519MLKEM768:X25519"
CLASSICAL_GROUPS = "X25519"

FIELDS = [
    "timestamp_utc", "vantage", "domain", "ip", "asn", "asn_org",
    "probe",                # hybrid or classical
    "success", "tls_version", "negotiated_group", "pq_negotiated",
    "clienthello_bytes", "tcp_connect_ms", "handshake_ms", "error",
]

# ---------- helpers ----------

def check_openssl(binary):
    """Return the openssl version string and warn if it is older than 3.5."""
    try:
        out = subprocess.run([binary, "version"], capture_output=True,
                             text=True, timeout=10).stdout.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired):
        sys.exit(f"Could not run '{binary}'. Install OpenSSL 3.5+ or use --openssl PATH.")
    m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
    if not m or (int(m.group(1)), int(m.group(2))) < (3, 5):
        print(f"WARNING: {out}\n  ML-KEM needs OpenSSL 3.5+. Hybrid probes will fail "
              f"on older versions.", file=sys.stderr)
    return out


def clean_domain(line):
    d = line.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split(":")[0]
    return d


def resolve(domain):
    try:
        return socket.getaddrinfo(domain, 443, socket.AF_INET,
                                  socket.SOCK_STREAM)[0][4][0]
    except socket.gaierror:
        return None


def tcp_connect_ms(ip, timeout):
    """Time a plain TCP connection (network round trip baseline)."""
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, 443), timeout=timeout):
            return round((time.perf_counter() - start) * 1000, 1)
    except OSError:
        return None


def lookup_asn(ip, cache):
    """ASN lookup through Team Cymru's whois service (port 43)."""
    if ip in cache:
        return cache[ip]
    result = ("", "")
    try:
        with socket.create_connection(("whois.cymru.com", 43), timeout=8) as s:
            s.sendall(f" -v {ip}\r\n".encode())
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        lines = data.decode(errors="replace").strip().splitlines()
        if len(lines) >= 2:
            parts = [p.strip() for p in lines[1].split("|")]
            # AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name
            result = (parts[0], parts[-1])
    except OSError:
        pass
    cache[ip] = result
    return result


def probe(binary, domain, groups, timeout):
    """Run one openssl s_client handshake and parse the output."""
    cmd = [binary, "s_client", "-connect", f"{domain}:443",
           "-servername", domain, "-tls1_3", "-groups", groups, "-msg"]
    info = {"success": False, "tls_version": "", "negotiated_group": "",
            "clienthello_bytes": "", "handshake_ms": "", "error": ""}
    start = time.perf_counter()
    try:
        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=timeout, errors="replace")
    except subprocess.TimeoutExpired:
        info["error"] = "timeout"
        return info
    # Timing note: this covers the whole openssl process, including startup.
    info["handshake_ms"] = round((time.perf_counter() - start) * 1000, 1)
    out = proc.stdout + "\n" + proc.stderr

    # ClientHello size (handshake message length from -msg trace)
    m = re.search(r"Handshake \[length ([0-9a-fA-F]+)\], ClientHello", out)
    if m:
        info["clienthello_bytes"] = int(m.group(1), 16) + 5  # TLS record header; OpenSSL length is the record body

    # Negotiated group (OpenSSL 3.2+ prints this; older prints Server Temp Key)
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", out)
    if not m:
        m = re.search(r"(?:Peer|Server) Temp Key:\s*([A-Za-z0-9_\-]+)", out)
    if m:
        info["negotiated_group"] = m.group(1)

    m = re.search(r"New,\s*(TLSv[\d.]+)", out) or re.search(r"Protocol\s*:\s*(TLSv[\d.]+)", out)
    if m:
        info["tls_version"] = m.group(1)

    # Handshake counts as successful if we got a version and a ServerHello
    if info["tls_version"] and (info["negotiated_group"] or "ServerHello" in out):
        info["success"] = True
    else:
        err = [l for l in out.splitlines()
               if "error" in l.lower() or "alert" in l.lower() or "errno" in l.lower()]
        info["error"] = (err[0].strip()[:150] if err else f"exit {proc.returncode}")
    return info


def load_done(path):
    """For resuming: set of (domain, probe) already written."""
    done = set()
    if path.exists():
        with open(path, newline="") as f:
            for row in csv.DictReader(f):
                done.add((row["domain"], row["probe"]))
    return done


# ---------- main ----------

def main():
    ap = argparse.ArgumentParser(description="Post-quantum TLS adoption scanner")
    ap.add_argument("input", help="text file, one domain per line")
    ap.add_argument("--out", default="results.csv")
    ap.add_argument("--vantage", default="home", help="label for this network (home, cloud...)")
    ap.add_argument("--delay", type=float, default=2.0,
                    help="seconds to wait between domains (be polite; default 2)")
    ap.add_argument("--timeout", type=int, default=15)
    ap.add_argument("--asn", action="store_true", help="look up hosting ASN via Team Cymru")
    ap.add_argument("--no-baseline", action="store_true", help="skip the classical probe")
    ap.add_argument("--openssl", default=shutil.which("openssl") or "openssl")
    ap.add_argument("--limit", type=int, default=0, help="only scan the first N domains")
    args = ap.parse_args()

    print("Using:", check_openssl(args.openssl))
    domains = []
    for line in Path(args.input).read_text().splitlines():
        if line.strip() and not line.startswith("#"):
            domains.append(clean_domain(line))
    domains = list(dict.fromkeys(domains))  # remove duplicates, keep order
    if args.limit:
        domains = domains[:args.limit]

    out_path = Path(args.out)
    done = load_done(out_path)
    new_file = not out_path.exists()
    asn_cache = {}
    probes = [("hybrid", HYBRID_GROUPS)]
    if not args.no_baseline:
        probes.append(("classical", CLASSICAL_GROUPS))

    with open(out_path, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        if new_file:
            writer.writeheader()

        for i, domain in enumerate(domains, 1):
            if all((domain, p) in done for p, _ in probes):
                continue
            ip = resolve(domain)
            asn, asn_org = ("", "")
            tcp_ms = ""
            if ip:
                tcp_ms = tcp_connect_ms(ip, args.timeout)
                if args.asn:
                    asn, asn_org = lookup_asn(ip, asn_cache)

            for name, groups in probes:
                if (domain, name) in done:
                    continue
                if ip:
                    res = probe(args.openssl, domain, groups, args.timeout)
                else:
                    res = {"success": False, "tls_version": "", "negotiated_group": "",
                           "clienthello_bytes": "", "handshake_ms": "", "error": "dns_failure"}
                row = {
                    "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "vantage": args.vantage, "domain": domain, "ip": ip or "",
                    "asn": asn, "asn_org": asn_org, "probe": name,
                    "success": res["success"], "tls_version": res["tls_version"],
                    "negotiated_group": res["negotiated_group"],
                    "pq_negotiated": "MLKEM" in res["negotiated_group"].upper(),
                    "clienthello_bytes": res["clienthello_bytes"],
                    "tcp_connect_ms": tcp_ms, "handshake_ms": res["handshake_ms"],
                    "error": res["error"],
                }
                writer.writerow(row)
                f.flush()
                print(f"[{i}/{len(domains)}] {domain:35} {name:9} "
                      f"group={res['negotiated_group'] or '-':16} "
                      f"ch={res['clienthello_bytes'] or '-'} "
                      f"{'OK' if res['success'] else 'FAIL ' + res['error']}")
                time.sleep(args.delay)

    print(f"\nDone. Results in {out_path}")


if __name__ == "__main__":
    main()
