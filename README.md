# Post-Quantum TLS Adoption Test

A student measurement project. It checks whether websites use the quantum-safe key exchange
X25519MLKEM768, and how much bigger the first handshake message (ClientHello) is when they do.

## What it does

- `make_sites.py`: builds a list of popular domains from the Tranco ranking (tranco-list.eu).
- `filter_sites.py`: removes opted-out domains and known ad/analytics services before scanning.
- `pq_tls_scanner.py`: completes one TLS 1.3 handshake per probe (hybrid and classical) and records
  the negotiated group and the ClientHello size. It sends no HTTP requests and tests for no weaknesses.
- `make_results_page.py`: builds a single offline HTML page (`index.html`) from the results CSV.

## Requirements

- Linux (tested on Kali Linux under WSL2)
- OpenSSL 3.5 or newer (`openssl version`)
- Python 3.8 or newer
- tshark, only for the packet-capture checks

## Run it

```
python3 make_sites.py --top 20 --out sites.txt
python3 filter_sites.py sites.txt --out sites_filtered.txt
python3 pq_tls_scanner.py sites_filtered.txt --out results.csv --vantage home
python3 make_results_page.py results.csv --out index.html
```

Only scan domains your instructor has approved in writing. Add opted-out domains to `opt_out.txt`.

## Results so far

Two sites were checked with one connection per probe, from one network, on 13 December 2026.
Wireshark captures confirm the sizes. The hybrid probe adds 1,186 bytes on both sites.

## Known limitations

- **Handshake timing is not reported.** The scanner's timer includes OpenSSL's startup, so its
  numbers are not a valid measure of handshake cost.
- One connection per probe is a method check, not a sample. Results need repeated connections.
- The ClientHello size depends on which groups the probe offers. Always compare like with like.
