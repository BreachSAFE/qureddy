#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Issue 1667. Publish the certificate associations of a live STARTTLS proxy for local MailHog.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/mail-trust-lib.sh"

nginx=nginx@sha256:15306c4d74667b1bc983f3683fd35331b2eceb1325c860df6905b568b3a0ebbb
docker image inspect "$nginx" >/dev/null
mailhog=$(docker inspect "${QUREDDY_MAILHOG_CONTAINER:-insecure-mailhog}" --format '{{.NetworkSettings.Networks.bridge.IPAddress}}')
[[ $mailhog =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.]+$ ]]

make_leaf() {
    local name=$1
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$name" \
        -keyout "$lab/front/$name.key" -out "$lab/leaf.csr" 2>/dev/null
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
        'extendedKeyUsage=serverAuth' "subjectAltName=DNS:$name" > "$lab/leaf.san"
    openssl x509 -req -in "$lab/leaf.csr" -CA "$lab/ca.pem" -CAkey "$lab/ca.key" -days 1 \
        -CAcreateserial -out "$lab/front/$name.pem" -extfile "$lab/leaf.san" 2>/dev/null
}

policy_listener() {
    local port=$1 name=$2 response=$3
    cat >> "$lab/front/nginx.conf" <<EOF
    server {
        listen $port ssl;
        ssl_certificate /front/$name.pem;
        ssl_certificate_key /front/$name.key;
        location = /.well-known/mta-sts.txt { $response }
    }
EOF
}

configure_proxy() {
    cat > "$lab/front/nginx.conf" <<EOF
pid /tmp/nginx.pid;
error_log /dev/stderr error;
events { worker_connections 64; }
mail {
    auth_http 127.0.0.1:8080/mail;
    server {
        listen 25;
        server_name $zone;
        protocol smtp;
        smtp_auth none;
        starttls only;
        ssl_certificate /front/$zone.pem;
        ssl_certificate_key /front/$zone.key;
    }
}
http {
    access_log off;
    client_body_temp_path /tmp/client;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/fastcgi;
    uwsgi_temp_path /tmp/uwsgi;
    scgi_temp_path /tmp/scgi;
EOF
    finish_front_config
}

finish_front_config() {
    cat >> "$lab/front/nginx.conf" <<EOF
    server {
        listen 127.0.0.1:8080;
        location = /mail {
            add_header Auth-Status OK;
            add_header Auth-Server $mailhog;
            add_header Auth-Port 1025;
            return 200;
        }
    }
EOF
    policy_listener 8443 "mta-sts.$zone" 'default_type text/plain; charset utf-8; root /front;'
    policy_listener 8447 "mta-sts.$zone" 'default_type text/html; root /front;'
    policy_listener 8444 "$zone" 'root /front;'
    policy_listener 8445 "mta-sts.$zone" 'return 302 /other;'
    policy_listener 8446 "mta-sts.$zone" 'root /front/retired;'
    echo '}' >> "$lab/front/nginx.conf"
}

launch_front() {
    mkdir -p "$lab/front/.well-known" "$lab/front/retired/.well-known"
    make_leaf "$zone"
    make_leaf "mta-sts.$zone"
    printf 'version: STSv1\r\nmode: enforce\r\nmx: %s\r\nmax_age: 3600\r\n' "$zone" \
        > "$lab/front/.well-known/mta-sts.txt"
    printf 'version: STSv1\r\nmode: enforce\r\nmx: %s\r\nmax_age: 0\r\n' "$zone" \
        > "$lab/front/retired/.well-known/mta-sts.txt"
    configure_proxy
    mail_front=$(docker run -d --pull=never --user "$(id -u):$(id -g)" --cap-drop=ALL \
        -v "$lab/front:/front:ro" -p 127.0.0.1::25 -p 127.0.0.1::8443 -p 127.0.0.1::8444 \
        -p 127.0.0.1::8445 -p 127.0.0.1::8446 -p 127.0.0.1::8447 --entrypoint nginx "$nginx" \
        -c /front/nginx.conf -g 'daemon off;')
    sleep 0.5
    if [[ $(docker inspect "$mail_front" --format '{{.State.Running}}') != true ]]; then
        docker logs "$mail_front" >&2
        return 1
    fi
}

host_port() {
    docker port "$mail_front" "$1/tcp" | sed -n 's/^127\.0\.0\.1://p'
}

# Take only the public certificate from the negotiated session. Do not send a message.
read_associations() {
    local pem
    pem=$(openssl s_client -starttls smtp -connect "127.0.0.1:$(host_port 25)" -servername "$zone" \
        -verify_hostname "$zone" -verify_return_error -CAfile "$lab/ca.pem" </dev/null 2>"$lab/handshake.log" |
        openssl x509 -outform PEM)
    spki=$(openssl x509 -pubkey -noout <<< "$pem" | openssl pkey -pubin -outform DER |
        openssl dgst -sha256 -r | cut -d' ' -f1)
    cert=$(openssl x509 -outform DER <<< "$pem" | openssl dgst -sha512 -r | cut -d' ' -f1)
}

publish_live_associations() {
    local address
    address=$(docker inspect "$mail_front" --format '{{.NetworkSettings.Networks.bridge.IPAddress}}')
    read_associations
    [[ $spki =~ ^[0-9a-f]{64}$ && $cert =~ ^[0-9a-f]{128}$ ]]
    cat > "$lab/signer/publication" <<EOF
template IN A $zone. {
    match "^qureddy[.]test[.]$"
    answer "{{ .Name }} 60 IN A $address"
    fallthrough
}
template IN TLSA _25._tcp.$zone. {
    answer "{{ .Name }} 60 IN TLSA 3 1 1 $spki"
    answer "{{ .Name }} 60 IN TLSA 3 0 2 $cert"
}
EOF
    mail_import="import /signer/publication"
}

select_policy() {
    local port
    port=$(host_port "$1")
    jq -n --argjson port "$tls_port" --argjson sts "$port" \
        '{"qureddy.test":{port:$port,validator_name:"resolver.qureddy.test",sts_port:$sts}}' \
        > "$lab/qureddy/test-dns.json"
}

# Require the exact certificate hashes from this STARTTLS session in all three inventories.
check_associations() {
    jq -ser --arg spki "$spki" --arg cert "$cert" --arg format "$1" '
        def observations:
            (if $format=="jsonl" then map(select(.type=="scan_summary")) else . end) |
            if length!=1 then error("Expected one report summary") else .[0] end |
            if $format=="cbom" then
                .metadata.properties[] | select(.name|endswith(".dns")) | .value | fromjson
            elif $format=="jsonl" then .email_evidence[].dns
            else .evidence[].dns end;
        [observations | select(.rrtype=="TLSA")] as $rows |
        ($rows[0].tlsa | sort_by(.selector)) as $claims |
        if ($rows|length)==1 and $rows[0].dnssec=="secure" and
            $rows[0].name=="_25._tcp.qureddy.test" and
            ($rows[0].rrset_sha256|length)==64 and $rows[0].rrset_sha256!=$spki and
            $claims==[{usage:3,selector:0,matching_type:2,association_digest:$cert},
                      {usage:3,selector:1,matching_type:1,association_digest:$spki}]
        then "\($format) · both live TLSA associations match"
        else error("TLSA evidence differs from the live certificate") end'
}

check_policy() {
    local port=$1 outcome=$2 points=$3
    select_policy "$port"
    "$cli" scan email "$zone" --format json </dev/null > "$lab/report"
    jq -er --arg outcome "$outcome" --argjson pts "$points" '
        [.evidence[]|select(.evidence_type=="email.mta_sts.policy")] as $policy |
        [.evidence[]|select(.dns.rrtype=="TLSA")] as $tlsa |
        .summary.quscore as $score |
        def links($rule; $id): any(.findings[]; .rule_id==$rule and (.evidence_ids|index($id)!=null));
        def points($label): [$score.factors[]|select(.factor|startswith($label))|.points];
        # The live lab spans two grades. The indicator can lose 25 points or gain 100.
        def grade:
            if $outcome!="validated" then
                $score.score==750 and $score.rating==null and $score.status=="provisional" and
                $score.policy_gaps==["email.mta_sts.fetch_failed"] and
                (.summary.quscore_reason|contains("725 to 799"))
            elif $pts==0 then $score.score==725 and $score.rating=="B"
            else $score.score==799 and $score.rating=="A" end;
        if grade and (.summary.interpretation.headline | startswith("Published email policy only."))
           and (.summary.quscore_reason | contains("No quantum readiness inferred."))
           and ($policy|length)==1 and $policy[0].email.result==$outcome and
            links("email.mta_sts"; $policy[0].id) and links("email.dane"; $tlsa[0].id) and
            points("DANE")==[125] and points("MTA-STS")==[$pts] and
            ($score.scope=="policy" and $score.transport=="unreported") and
            any(.coverage[]; .collector=="MTA-STS" and
                .state==(if $outcome=="validated" then "complete" else "failed" end))
        then "MTA-STS \($outcome) · \($pts) points · policy \($score.score) (\($score.rating // $score.status))"
        else error("Incorrect MTA-STS outcome, evidence or score for \($outcome): \($score.score) \($score.rating // $score.status)") end' "$lab/report"
    if [[ $outcome != validated ]]; then
        jq -er '.findings[]|select(.rule_id=="email.mta_sts")|.finding_hash' "$lab/report" >> "$lab/failures"
    fi
    check_associations json < "$lab/report"
}

check_reports() {
    select_policy 8443
    "$cli" scan dns "$zone" --format json </dev/null | check_associations json
    "$cli" scan email "$zone" --format cbom </dev/null | check_associations cbom
    "$cli" scan email "$zone" --format jsonl </dev/null | check_associations jsonl
    "$cli" scan email "$zone" -vvv --format rich4 </dev/null |
        awk -v cert="$cert" -v spki="$spki" '
            /TLSA publication/ {in_table=1}
            in_table && /3 DANE-EE/ {match_type=$0 ~ /SHA-512/ ? 2 : 1}
            in_table && match_type && $NF ~ /^[a-f0-9]+$/ {seen[match_type]=seen[match_type] $NF}
            in_table && seen[2]==cert && seen[1]==spki {in_table=0}
            END {if (seen[2]!=cert || seen[1]!=spki) exit 1; print "Rich · both live TLSA associations match"}'
    "$cli" scan email "$zone" --inbox http://127.0.0.1:8025 --format json </dev/null |
        check_associations json
}

# Publish a signed MX set around the real STARTTLS certificate, varying only backup routes.
publish_mx_set() {
    local host priority=10
    cp "$lab/base" "$lab/signer/publication"
    {
        echo "template IN MX $zone. {"
        for host in "$@"; do
            [[ $host != primary ]] || host=$zone
            [[ $host == "$zone" ]] || host="$host.$zone"
            echo "    answer \"{{ .Name }} 60 IN MX $priority $host.\""
            priority=$((priority+10))
        done
        echo '}'
        for host in "$@"; do
            [[ $host != primary ]] || continue
            echo "template IN TLSA _25._tcp.$host.$zone. {"
            if [[ $host == unavailable ]]; then
                echo '    rcode SERVFAIL'
            else
                echo '    rcode NOERROR'
                echo '    authority "test. 60 IN SOA ns.test. hostmaster.test. 1 7200 3600 1209600 60"'
            fi
            echo '}'
        done
    } >> "$lab/signer/publication"
}

# Check both projections from one scan. Every applicable DNS question stays linked.
check_dane_bundle() {
    python -I - "$@" <<'PY'
import csv
import json
import sys
from pathlib import Path

directory, state, owner, *hosts = sys.argv[1:]
report = json.loads((Path(directory) / "scan.json").read_text())
with (Path(directory) / "findings.csv").open(newline="") as stream:
    row, = (item for item in csv.DictReader(stream) if item["rule_id"] == "email.dane")
finding, = (item for item in report["findings"] if item["rule_id"] == "email.dane")
links = finding["evidence_ids"]
dns = {item["id"]: item["dns"] for item in report["evidence"] if item["id"] in links}
score = report["summary"]["quscore"]
factors = [item for item in score["factors"] if item["factor"].startswith("DANE")]
names = {"primary": "_25._tcp.qureddy.test"}
names.update({host: f"_25._tcp.{host}.qureddy.test" for host in hosts if host != "primary"})
source = dns[factors[0]["source"]]["name"] if factors else "unassessed"
primary = dns[row["evidence_id"]]["name"]
points = factors[0]["points"] if factors else "pending"
print(f"{Path(directory).name}: {finding['finding_type']} · {points} · factor {source} · CSV {primary} · {len(links)} links")
status = {entry["name"]: (entry["status"], entry["dnssec"]) for entry in dns.values()}
expected = {"qureddy.test": ("answer", "secure"), names["primary"]: ("answer", "secure")}
for host in hosts:
    if host != "primary":
        expected[names[host]] = ("error", "indeterminate") if host == "unavailable" else ("nodata", "secure")
assert status == expected, status
assert finding["finding_type"] == row["finding_type"] == f"email.dane.{state}"
assert len(links) == len(expected) and row["evidence_ids"].split() == links
if state == "unassessed":
    assert not factors and "email.dane.unassessed" in score["policy_gaps"]
else:
    assert [part["points"] for part in factors] == [125 if state == "observed" else 0]
    assert source == names[owner] and factors[0]["source"] == row["evidence_id"], names[owner]
assert primary == names[owner], names[owner]
PY
}

check_dane_set() {
    local directory="$lab/$1" state=$2 owner=$3
    shift 3
    stop_validator
    if [[ -n $signer ]]; then docker rm -f "$signer" >/dev/null; signer=; fi
    publish_mx_set "$@"
    start_signer
    start_validator signer/zone.key
    select_policy 8443
    "$cli" scan email "$zone" --format json --output-dir "$directory" </dev/null
    check_dane_bundle "$directory" "$state" "$owner" "$@" || failed=$((failed+1))
}

check_dane_routes() {
    local failed=0
    cp "$lab/signer/publication" "$lab/base"
    check_dane_set healthy observed primary primary
    check_dane_set mixed missing secondary primary secondary
    check_dane_set reversed missing secondary secondary primary
    check_dane_set multiple missing backup primary secondary backup
    check_dane_set incomplete unassessed unavailable primary unavailable secondary
    echo "DANE primary evidence · $((5-failed))/5 passed"
    [[ $failed == 0 ]]
}

# The ordinary-domain validator check reuses the live STARTTLS proxy and certificate digests.
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return 0; fi

make_dns_keys
make_tls_keys
launch_front
publish_live_associations
export XDG_CONFIG_HOME="$lab" SSL_CERT_FILE="$lab/ca.pem"
if [[ ${1:-} == --dane-routes ]]; then
    check_dane_routes
    exit
fi
start_signer
start_validator signer/zone.key
check_policy 8443 validated 125
python -I "$(dirname "${BASH_SOURCE[0]}")/check_live_route_score.py"
python -I "$(dirname "${BASH_SOURCE[0]}")/check_live_mail_assessment.py" "$(host_port 25)"
check_policy 8444 certificate 25
check_policy 8445 redirect 25
check_policy 8446 validated 0
check_policy 8447 invalid 25
[[ $(sort -u "$lab/failures" | wc -l) -eq 3 ]] || { echo "Merged MTA-STS failures" >&2; exit 1; }
check_reports
echo "PASS · SMTP certificate digests, authenticated DNS, policy retrieval and export scope"
