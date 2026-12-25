#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Validate live mail DNS with temporary online signing and an independent TLS validator.
set -euo pipefail
umask 077
unset QUREDDY_EMAIL_DIR QUREDDY_EMAIL_INBOX
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
cli=${QUREDDY_BIN:-qureddy}
server=qureddy-mail-test-dns
zone=qureddy.test
# Use the local CoreDNS 1.15.0 image without reaching any registry.
image=coredns/coredns@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26
if ! command -v unbound >/dev/null && [[ -x /opt/homebrew/sbin/unbound ]]; then
    export PATH="/opt/homebrew/sbin:$PATH"
fi
for cmd in python openssl jq docker unbound unbound-checkconf "$cli"; do
    command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }
done
docker image inspect "$image" >/dev/null
[[ ! -e $zone && ! -L $zone ]]
jq -e '.["qureddy.test"] == 15553' "${XDG_CONFIG_HOME:-"$HOME/.config"}/qureddy/test-dns.json" >/dev/null
target=$(docker inspect "$server" --format '{{.NetworkSettings.Networks.bridge.IPAddress}}')
[[ $target =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.]+$ ]]
docker port "$server" 15553/udp | grep -qx '127.0.0.1:15553'
lab=$(mktemp -d /tmp/qureddy-dns-validation.XXXXXXXX)
pid=
signer=

stop_validator() {
    if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; pid=; fi
}

cleanup() {
    stop_validator
    if [[ -n $signer ]]; then docker rm -f "$signer" >/dev/null || true; fi
    rm -rf "$lab"
}

trap cleanup EXIT
trap 'exit 130' INT TERM
mkdir -m 700 "$lab/signer" "$lab/qureddy"
# Two independent live signers share one upstream. A third key is deliberately unrelated.
make_dns_keys() {
    python - "$lab" <<'PY'
import base64
import socket
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

root = Path(sys.argv[1])
for owner, name in [("test.", "signer/zone"), ("qureddy.test.", "signer/mail"), ("test.", "wrong")]:
    keyfile = root / name
    key = ec.generate_private_key(ec.SECP256R1()).private_numbers()
    point = key.public_numbers
    wire = point.x.to_bytes(32) + point.y.to_bytes(32)
    public = base64.b64encode(wire).decode()
    keyfile.with_suffix(".key").write_text(f"{owner} 60 IN DNSKEY 257 3 13 {public}\n")
    if name != "wrong":
        private = base64.b64encode(key.private_value.to_bytes(32)).decode()
        keyfile.with_suffix(".private").write_text(
            "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\n"
            f"PrivateKey: {private}\n"
        )
with socket.socket() as a, socket.socket() as b, socket.socket() as c:
    for sock in [a, b, c]:
        sock.bind(("127.0.0.1", 0))
    ports = " ".join(str(sock.getsockname()[1]) for sock in [a, b, c])
    (root / "ports").write_text(ports + "\n")
PY
    read -r sign_port tls_port pin_port < "$lab/ports"
}

make_tls_keys() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
        -keyout "$lab/ca.key" -out "$lab/ca.pem" -subj /CN=LoopbackLabCA \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' 2>/dev/null
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=resolver.qureddy.test \
        -keyout "$lab/dot.key" -out "$lab/dot.csr" 2>/dev/null
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
        'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:resolver.qureddy.test' > "$lab/san"
    openssl x509 -req -in "$lab/dot.csr" -CA "$lab/ca.pem" -CAkey "$lab/ca.key" -days 1 \
        -CAcreateserial -out "$lab/dot.pem" -extfile "$lab/san" 2>/dev/null
}

start_signer() {
    cat > "$lab/signer/Corefile" <<EOF
qureddy.test.:10554 {
    dnssec qureddy.test. {
        key file /signer/mail
    }
    forward . $target:15553 {
        health_check 0
    }
}

test.:10553 {
    dnssec test. {
        key file /signer/zone
    }
    forward . $target:15553 {
        health_check 0
    }
}

EOF
    signer=$(docker run -d --pull=never --user "$(id -u):$(id -g)" \
        --read-only --cap-drop=ALL --cap-add=NET_BIND_SERVICE -v "$lab/signer:/signer:ro" \
        -p "127.0.0.1:$pin_port:10554/udp" -p "127.0.0.1:$pin_port:10554/tcp" \
        -p "127.0.0.1:$sign_port:10553/udp" -p "127.0.0.1:$sign_port:10553/tcp" \
        "$image" -conf /signer/Corefile)
    for ((i=0; i<50; i++)); do
        if docker logs "$signer" 2>&1 | grep -q '^CoreDNS-'; then return; fi
        sleep 0.1
    done
    echo "The temporary signer did not start" >&2
    return 1
}

write_validator_config() {
    cat > "$lab/unbound.conf" <<EOF
server:
    chroot: ""
    username: ""
    directory: "$lab"
    pidfile: ""
    do-daemonize: no
    use-syslog: no
    interface: 127.0.0.1@$tls_port
    tls-port: $tls_port
    tls-service-key: "$lab/dot.key"
    tls-service-pem: "$lab/dot.pem"
    do-ip6: no
    do-not-query-localhost: no
    local-zone: "." refuse
    local-zone: "test." transparent
    trust-anchor-file: "$lab/$1"
    module-config: "validator iterator"
    ede: yes
    trust-anchor-signaling: no
    qname-minimisation: no
    harden-dnssec-stripped: yes
    serve-expired: no
stub-zone:
    name: "test."
    stub-addr: 127.0.0.1@$sign_port
    stub-first: no
EOF
    unbound-checkconf "$lab/unbound.conf" >/dev/null
}

start_validator() {
    stop_validator
    write_validator_config "$1"
    unbound -d -c "$lab/unbound.conf" >"$lab/resolver.log" 2>&1 &
    pid=$!
    for ((i=0; i<50; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        if grep -q 'start of service' "$lab/resolver.log"; then return; fi
        sleep 0.1
    done
    echo "The private Unbound service did not start" >&2
    return 1
}

use_validator() {
    jq -n --argjson port "$tls_port" --arg host "$1" \
        '{"qureddy.test": {port:$port, validator_name:$host}}' > "$lab/qureddy/test-dns.json"
}

use_pin() {
    jq -Rn --argjson port "$pin_port" \
        '{"qureddy.test": {port:$port, dnskey:(input | split(" ")[4:] | join(" "))}}' \
        < "$lab/$1" > "$lab/qureddy/test-dns.json"
}

scan() {
    local kind=$1 mode=$2 expected=$3 rc=0
    shift 3
    "$cli" scan "$kind" "$zone" "$@" --format json </dev/null > "$lab/result" || rc=$?
    printf '%s %s exit %s\n' "$kind" "$mode" "$rc"
    [[ $rc == "$expected" ]]
    jq -ec '
        [.evidence[] | .dns | select(.)] as $rows |
        {questions:($rows|length), answers:([$rows[] | select(.status=="answer")]|length),
         verdicts:($rows|map(.dnssec)|unique), ede:([$rows[].ede_codes[]?]|unique),
         critical_dns:([.findings[] | select(.protocol=="dns" and .severity=="critical")]|length),
         policy:(.summary.policy_score // .summary.quscore | .score),
         rating:(.summary.policy_score // .summary.quscore | .rating),
         dane:[.findings[] | select(.rule_id=="email.dane")|.finding_type]}' "$lab/result"
    jq -e '
        any(.evidence[]; .dns!=null) and
        any(.coverage[]; .scope=="Local chain validation" and .state=="not_run") and
        all(.evidence[].dns|select(.); (.source|startswith("loopback-")) and
            ((.status=="answer") == has("rrset_sha256")))' "$lab/result" >/dev/null
}

apex_digest() {
    jq -er '[.evidence[].dns | select(.name=="qureddy.test" and .rrtype=="TXT")
             | .rrset_sha256] | if length==1 then .[0] else error("Missing apex TXT") end' "$lab/result"
}

check_alerts() {
    jq -e --arg kind "$1" '
        [.evidence[] | select(.dns.dnssec=="bogus" or (.dns.ede_codes // [] | index(6)!=null)) | .id] as $bad |
        [.findings[] | select(.protocol=="dns")] as $alerts |
        ($bad|length)>0 and ($bad|sort)==([$alerts[].evidence_ids[]]|sort) and
        (.summary.highest_severity=="critical") and
        ($alerts|length)==([$alerts[].finding_hash]|unique|length) and
        all($alerts[]; .severity=="critical" and .finding_type==("dns.dnssec.bogus."+$kind)
            and (.evidence_ids|length)==1)' "$lab/result" >/dev/null
}

check_direct() {
    use_pin signer/mail.key
    scan dns pinned 0
    [[ $(apex_digest) == "$baseline" ]]
    jq -e 'any(.coverage[]; .scope=="Pinned RRset signatures" and .state=="complete") and
        all(.evidence[].dns; .source=="loopback-pinned-dnskey" and
            .dnssec==(if .status=="answer" then "secure" else "indeterminate" end)) and
        (.findings|length)==0' "$lab/result" >/dev/null
    use_pin wrong.key
    scan dns wrong-pin 0
    [[ $(apex_digest) == "$baseline" ]]
    check_alerts pinned
}

check_delegated() {
    scan "$1" trusted 0 "${@:2}"
    [[ $(apex_digest) == "$baseline" ]]
    jq -e '
        any(.coverage[]; .scope=="Validating resolver" and .state=="complete") and
        all(.evidence[].dns|select(.); .source=="loopback-validating-resolver" and .dnssec=="secure") and
        any(.evidence[].dns; .rrtype=="TLSA" and (.status|IN("nodata","nxdomain"))) and
        all(.findings[]; .protocol!="dns") and
        (if .scan.scanner_name=="email" then
            any(.findings[]; .finding_type=="email.dane.missing") and
            any(.coverage[]; .collector=="DANE" and .state=="complete") and
            (.summary.policy_score // .summary.quscore | .rating!=null)
         else true end)' "$lab/result" >/dev/null
    if [[ $# -gt 1 ]]; then
        jq -e '.summary.quscore.scope=="message" and .summary.policy_score.scope=="policy" and
            .summary.quscore.transport=="unreported" and
            any(.coverage[]; .collector=="Inbox" and .state=="complete")' "$lab/result" >/dev/null
    fi
}

check_rejection() {
    scan "$1" "$2" 2
    jq -e 'any(.coverage[]; .scope=="Validating resolver" and .state=="failed") and
        all(.evidence[].dns|select(.); .status=="error" and .dnssec=="indeterminate" and
            .source=="loopback-validating-resolver") and .summary.quscore.score==null' "$lab/result" >/dev/null
    if [[ $2 == wrong-name ]]; then
        jq -e '(.findings | length)==0 and all(.evidence[].dns; has("ede_codes")|not)' "$lab/result" >/dev/null
    else
        check_alerts resolver_ede
        jq -e 'all(.evidence[].dns|select(.); .ede_codes==[6]) and
            all(.findings[]; .rule_id!="email.dane" or .finding_type=="email.dane.unassessed")' "$lab/result" >/dev/null
    fi
}

# A failed key lookup can coexist with a scored message. The DNS event owns no message grade.
check_events() {
    "$cli" scan email "$zone" --inbox http://127.0.0.1:8025 --format ocsf </dev/null |
        jq -ser '
            [.[] | select(.finding_info.types[0]=="dns.dnssec.bogus")] as $dns |
            if ($dns|length)>0 and
                all($dns[]; all(.enrichments[]; .type!="qureddy_assessment") and
                    any(.enrichments[]; (.data.evidence_ids|length)==1)) and
                any(.[].enrichments[]; .type=="qureddy_assessment" and .data.quscore_scope=="message")
            then "OCSF DNS alerts with one link and no email grade: \($dns|length)"
            else error("Incorrect scope or missing evidence on a DNS alert") end'
}

scan dns original 0
jq -e 'all(.evidence[].dns; .source=="loopback-resolver" and .dnssec=="indeterminate")
    and (.findings|length)==0' "$lab/result" >/dev/null
baseline=$(apex_digest)
make_dns_keys
make_tls_keys
start_signer
export XDG_CONFIG_HOME="$lab" SSL_CERT_FILE="$lab/ca.pem"
check_direct
start_validator signer/zone.key
use_validator resolver.qureddy.test
check_delegated dns
check_delegated email
check_delegated email --inbox http://127.0.0.1:8025
use_validator mismatch.qureddy.test
check_rejection dns wrong-name
use_validator resolver.qureddy.test
start_validator wrong.key
check_rejection dns wrong-anchor
check_rejection email wrong-anchor
check_events
echo "PASS · live mail DNS, direct signatures, delegated denial, TLS identity and DNSSEC diagnostics"
