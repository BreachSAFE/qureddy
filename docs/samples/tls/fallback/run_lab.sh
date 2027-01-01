#!/bin/sh
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Four loopback connections: two listeners, two clients. Usage: run_lab.sh <outdir>
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?output directory}
OPENSSL=${OPENSSL:-/opt/homebrew/opt/openssl@3.5/bin/openssl}
PYTHON=${PYTHON:-python3}
DUMPCAP=${DUMPCAP:-/Applications/Wireshark.app/Contents/MacOS/dumpcap}
mkdir -p "$OUT/www" && cd "$OUT"

"$OPENSSL" req -x509 -newkey mldsa87 -nodes -days 30 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout server.key -out server.pem 2>/dev/null
printf '{"account":"LAB-0001","holder":"Example Person","balance":"18250.00","note":"lab data, no customer record"}\n' \
  > www/statement.json

"$DUMPCAP" -q -i lo0 -f 'tcp port 4443 or tcp port 4444' -w "$OUT/tls-fallback.pcapng" >dumpcap.log 2>&1 &
CAP=$!
trap 'kill $S1 $S2 2>/dev/null; kill -INT $CAP 2>/dev/null' EXIT
S1= S2=
serve() { # port groups
  (cd www && exec "$OPENSSL" s_server -accept "$1" -cert ../server.pem -key ../server.key \
     -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups "$2" -num_tickets 0 \
     -keylogfile "../server-$1.keylog" -WWW -quiet) >"server-$1.log" 2>&1 </dev/null &
}
serve 4443 X25519MLKEM768:X25519; S1=$!
serve 4444 X25519MLKEM768; S2=$!
sleep 2

"$PYTHON" "$HERE/lab_client.py" 4443 X25519MLKEM768 "$OUT/client-0.json"
"$PYTHON" "$HERE/lab_client.py" 4443 X25519         "$OUT/client-1.json"
"$PYTHON" "$HERE/lab_client.py" 4444 X25519MLKEM768 "$OUT/client-2.json"
"$PYTHON" "$HERE/lab_client.py" 4444 X25519         "$OUT/client-3.json"

sleep 2
echo "capture: $OUT/tls-fallback.pcapng"
