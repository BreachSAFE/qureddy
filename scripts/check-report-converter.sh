#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# A local image → offline certificate → HTML and PDF with the installed converter only.
set -euo pipefail
image=${1:?usage: scripts/check-report-converter.sh LOCAL_IMAGE}

docker run --rm --pull=never --network none --entrypoint /bin/sh \
    -e PATH=/usr/bin:/bin "$image" -ec '
    test "$(id -u)" != 0
    /usr/local/bin/qureddy scan cert /certs/self_signed.pem --format html --format pdf -o /tmp/out
    test -s /tmp/out/report.html
    grep -Fq "<span class=\"protocol\">CERT</span> cert://" /tmp/out/report.html
    grep -Fq "<title>Quantum Threat Exposure Report</title>" /tmp/out/report.html
    pdfinfo /tmp/out/report.pdf | grep -Eq "^Title: +Quantum Threat Exposure Report$"
    pdftotext -layout /tmp/out/report.pdf /tmp/report.txt
    grep -Eq "^[ ]*BREACHSAFE +QUANTUM THREAT EXPOSURE REPORT +QuReddy *$" /tmp/report.txt
    grep -Eq "^[ ]*CERT +cert://" /tmp/report.txt
'

# Move only the disposable container copy. A working converter in /usr/local/bin
# must not mask a packaging error or overwrite reports from a prior successful run.
docker run --rm --pull=never --network none --user 0:0 --entrypoint /bin/sh "$image" -ec '
    mv /usr/local/libexec/qureddy/*/breachsafe-pdf /usr/local/bin/
    command -v breachsafe-pdf
    cd /tmp
    for fmt in html pdf; do
        printf previous > "report.$fmt"
        rc=0
        qureddy scan cert /certs/self_signed.pem --format "$fmt" -o "report.$fmt" || rc=$?
        test "$rc" = 3
        test "$(cat "report.$fmt")" = previous
    done
'

# A verified refusal of the standalone exchange is positive even if the lab
# certificate is self-signed. Keep trust and fallback as independent results.
docker run --rm --pull=never --network none --tmpfs /tmp:mode=1777 \
    --entrypoint /bin/sh -i "$image" -eu <<'LAB'
umask 077
cd /tmp
openssl req -x509 -newkey ML-DSA-87 -noenc -days 1 -subj /CN=localhost \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=serverAuth" -keyout key.pem -out cert.pem </dev/null
start_tls_server() {
    openssl s_server -accept "127.0.0.1:$1" -cert cert.pem -key key.pem -tls1_3 \
        -groups "$2" -www -ign_eof </dev/null >"$1.log" 2>&1 &
    pid=$!
    trap 'kill "$pid" 2>/dev/null || true' EXIT
    timeout 5 sh -c 'until grep -q "^ACCEPT" "$1"; do sleep 0.1; done' sh "$1.log"
}
start_tls_server 54443 MLKEM1024
qureddy scan tls 127.0.0.1:54443 --sni localhost --format html --format pdf -o /tmp/tls
cd tls
pdftotext -layout ./*.pdf text.txt
grep -F 'X25519 alone rejected' text.txt
grep -F 'SERVER REJECTED TLS 1.0, TLS 1.1, TLS 1.2' text.txt
grep -F '<strong class="report-label positive">Server rejected TLS 1.0, TLS 1.1, TLS 1.2</strong>' ./*.html
grep -B1 'Classical fallback</span>' ./*.html | grep -F '<div class="positive">'
grep -B1 'Trust check · OpenSSL' ./*.html | grep -F '<div class="failed">'
grep -F 'WARNING · SERVER IDENTITY' text.txt
grep -F 'Certificate chain verification failed' text.txt
grep -E '820 +A[+]' text.txt

# Trust the lab leaf only for this invocation so that identity does not
# take precedence over the key exchange recommendation.
kill "$pid"
wait "$pid" || true
cd /tmp
start_tls_server 54444 X25519
SSL_CERT_FILE=/tmp/cert.pem qureddy scan tls 127.0.0.1:54444 --sni localhost \
    --format html --format pdf -o /tmp/classical
cd classical
pdftotext -raw ./*.pdf text.txt
grep -F 'NEGOTIATED PROTOCOL' text.txt
test "$(grep -c '^CLASSICAL EXCHANGE$' text.txt)" = 1
grep -F 'X25519 accepted' text.txt
grep -F 'prefer the hybrid group X25519MLKEM768' text.txt
grep -F 'prefer the hybrid group X25519MLKEM768' ./*.html
LAB
