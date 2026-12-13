#!/bin/bash
# Usage: ./lab_loss.sh LOSS_PERCENT RUNS OUTFILE
LOSS=$1; RUNS=$2; OUT=$3
echo "run,loss_pct,handshake_ms,retransmissions" > "$OUT"
for i in $(seq 1 "$RUNS"); do
  CAP=/tmp/lab_run.pcapng
  rm -f "$CAP"
  sudo tc qdisc add dev lo root netem loss "${LOSS}%"
  tshark -i lo -f "tcp port 4443" -a duration:15 -w "$CAP" >/dev/null 2>&1 &
  TPID=$!
  sleep 2
  timeout 15 openssl s_client -connect 127.0.0.1:4443 -servername localhost -tls1_3 -groups X25519MLKEM768:X25519 </dev/null >/dev/null 2>&1
  wait $TPID
  sudo tc qdisc del dev lo root
  T=$(tshark -r "$CAP" -Y "tls.handshake.type == 1 or tls.handshake.type == 2" -T fields -e tcp.stream -e frame.time_epoch -e tls.handshake.type 2>/dev/null | awk '$3==1{ch=$2} $3==2 && ch && !sh{sh=$2} END{ if(ch&&sh) printf "%.1f", (sh-ch)*1000 }')
  R=$(tshark -r "$CAP" -Y "tcp.analysis.retransmission" 2>/dev/null | wc -l)
  echo "$i,$LOSS,$T,$R" >> "$OUT"
done
echo "done: $OUT"
