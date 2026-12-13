#!/bin/bash
# Usage: ./time_handshake.sh SITE KEYGROUPS RUNS OUTFILE
SITE=$1; KEYGROUPS=$2; RUNS=$3; OUT=$4
echo "run,handshake_ms" > "$OUT"
for i in $(seq 1 "$RUNS"); do
  CAP=/tmp/hs_run.pcapng
  rm -f "$CAP"
  timeout -s INT 8 tshark -i eth0 -f "tcp port 443" -w "$CAP" >/dev/null 2>&1 &
  sleep 3
  timeout 10 openssl s_client -connect "$SITE:443" -servername "$SITE" -tls1_3 -groups "$KEYGROUPS" </dev/null >/dev/null 2>&1
  wait
  STREAM=$(tshark -r "$CAP" -Y "tls.handshake.type == 1 and tls.handshake.extensions_server_name == \"$SITE\"" -T fields -e tcp.stream 2>/dev/null | head -1)
  T=""
  if [ -n "$STREAM" ]; then
    T=$(tshark -r "$CAP" -Y "tcp.stream == $STREAM and (tls.handshake.type == 1 or tls.handshake.type == 2)" -T fields -e frame.time_epoch -e tls.handshake.type 2>/dev/null | awk '$2==1{ch=$1} $2==2 && ch && !sh{sh=$1} END{ if(ch&&sh) printf "%.1f", (sh-ch)*1000 }')
  fi
  echo "$i,$T" >> "$OUT"
done
echo "done: $OUT"
