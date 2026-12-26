#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Two fresh MailHog deliveries + two CoreDNS views of one .test name
#   -> CLI inbox and saved SMTP reports -> importer-visible keys (#1933).
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
python=.venv/bin/python
lab=$(mktemp -d)
mail=
dns=
cleanup() {
    if [[ -n $mail ]]; then docker rm -f "$mail" >/dev/null; fi
    if [[ -n $dns ]]; then docker rm -f "$dns" >/dev/null; fi
    rm -rf "$lab"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
unset QUREDDY_EMAIL_DIR QUREDDY_EMAIL_INBOX
export XDG_CONFIG_HOME="$lab"
mkdir "$lab/qureddy" "$lab/dns"

# Neither authority has an upstream. Only the second publishes a Null MX.
for port in 10553 10554; do
    printf 'keys.test.:%s {\n    file /dns/%s.zone\n}\n' "$port" "$port" >> "$lab/dns/Corefile"
    cat > "$lab/dns/$port.zone" <<'EOF'
$ORIGIN keys.test.
$TTL 60
@ IN SOA ns hostmaster ( 1 60 30 3600 60 )
@ IN NS ns
ns IN A 127.0.0.1
EOF
done
echo '@ IN MX 10 ns' >> "$lab/dns/10553.zone"
echo '@ IN MX 0 .' >> "$lab/dns/10554.zone"
dns=$(docker run -d --pull=always --read-only --user "$(id -u):$(id -g)" \
    -v "$lab/dns:/dns:ro" -p 127.0.0.1::10553/udp -p 127.0.0.1::10554/udp \
    coredns/coredns@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26 -conf /dns/Corefile)
mail=$(docker run -d --pull=always --platform linux/amd64 --read-only --cap-drop=ALL \
    -p 127.0.0.1::1025 -p 127.0.0.1::8025 \
    mailhog/mailhog@sha256:8d76a3d4ffa32a3661311944007a415332c4bb855657f4f6c57996405c009bea)

local_port() {
    local binding
    binding=$(docker port "$1" "$2")
    [[ $binding =~ ^127\.0\.0\.1:[0-9]+$ ]] || return 1
    echo "${binding##*:}"
}
smtp=$(local_port "$mail" 1025/tcp)
inbox=http://127.0.0.1:$(local_port "$mail" 8025/tcp)

# Record the SMTP client's actual session separately. The inbox API only attests to bytes.
deliver() {
    "$python" -I - "$smtp" <<'PY'
import hashlib
import secrets
import sys
from datetime import UTC, datetime
from email.message import EmailMessage
from email.policy import SMTP
from smtplib import SMTP as Client

from qureddy.core.email import EmailReceipt, MailDelivery
from qureddy.core.email_policy import MailSession

message = EmailMessage(policy=SMTP.clone(max_line_length=1500))
message["From"] = "sender@keys.test"
message["To"] = "inbox@keys.test"
message["X-Delivery"] = secrets.token_hex(500)
message.set_content(secrets.token_bytes(32), maintype="application", subtype="octet-stream")
raw = message.as_bytes()
with Client("127.0.0.1", int(sys.argv[1]), local_hostname="keys.test", timeout=5) as client:
    source, peer = client.sock.getsockname(), client.sock.getpeername()
    client.sendmail(message["From"], message["To"], raw)
    session = MailSession(
        utc=datetime.now(UTC), outcome="plaintext", client_ip=source[0], client_port=source[1],
        receiver_ip=peer[0], receiver_port=peer[1],
    )
digest = hashlib.sha256(raw).hexdigest()
delivery = MailDelivery(
    run_id=digest[:32], message_sha256=digest, author_domain="keys.test", transport=session,
)
print(EmailReceipt(local=delivery).model_dump_json(exclude_unset=True))
PY
}

for port in 10553 10554; do
    resolver=$(local_port "$dns" "$port/udp")
    printf '{"keys.test":%s}\n' "$resolver" > "$lab/qureddy/test-dns.json"
    deliver > "$lab/$port.json"
    "$python" -I -m qureddy scan email "$lab/$port.json" --offline --format nuclei > "$lab/$port.smtp"
    "$python" -I -m qureddy scan email keys.test --inbox "$inbox" --format nuclei > "$lab/$port.events"
done
"$python" -I -m qureddy scan email keys.test --inbox "$inbox" --format csv > "$lab/policy.csv"

"$python" -I - "$lab" <<'PY'
import csv
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
errors = []


def check(name, condition):
    print("PASS" if condition else "FAIL", name)
    if not condition:
        errors.append(name)


def kind(event):
    return event["info"]["tags"][-1]


def key(event):
    return event["template-id"], event["host"], event["matched-at"]


def canonical(event):
    rule = kind(event).rpartition(".")[0]
    return event["template-id"] == f'{rule}:{event["meta"]["qureddy:finding_hash"]}'


def matching(report, rule):
    return [e for e in report if kind(e).rpartition(".")[0] == rule]


def read(port, suffix):
    path = root / f"{port}.{suffix}"
    return [json.loads(line) for line in path.read_text().splitlines()]


ports = (10553, 10554)
reports = [read(port, "events") for port in ports]
formats = [matching(report, "email.format") for report in reports]
expected = {"email.format.binary_body": "info", "email.format.long_header": "low"}
severities = [{kind(e): e["info"]["severity"] for e in group} for group in formats]
check(
    "two message formats",
    severities == [expected, expected] and all(len(group) == 2 for group in formats),
)
counts = [len(set(map(key, group))) for group in formats]
check(f"two distinct import keys per delivery, got {counts}", counts == [2, 2])
first, second = [{kind(e): key(e) for e in group} for group in formats]
check(
    "format replay across distinct deliveries",
    first == second and set(first) == set(expected)
    and formats[0][0]["meta"]["qureddy:evidence_ids"] != formats[1][0]["meta"]["qureddy:evidence_ids"],
)

dane = [event for report in reports for event in matching(report, "email.dane")]
outcomes = [kind(e) for e in dane]
check(
    f"same target, different keys for {outcomes}",
    outcomes == ["email.dane.unassessed", "email.dane.not_applicable"]
    and {key(e)[1:] for e in dane} == {("keys.test", "keys.test")}
    and len(set(map(key, dane))) == 2,
)
smtp = [e for port in ports for e in matching(read(port, "smtp"), "email.smtp.session")]
check(
    "SMTP replay",
    [kind(e) for e in smtp] == ["email.smtp.session.plaintext"] * 2
    and key(smtp[0]) == key(smtp[1])
    and smtp[0]["meta"]["qureddy:evidence_ids"] != smtp[1]["meta"]["qureddy:evidence_ids"],
)
check("stable native identity", all(map(canonical, formats[0] + formats[1] + dane + smtp)))

with (root / "policy.csv").open(newline="") as stream:
    policies = list(csv.DictReader(stream))
changed = [r for r in policies if r["rule_id"] in ("email.dane", "email.format")]
check(
    "Prisma names",
    len(changed) == 3
    and all(r["Policy Name"] == f'{r["title"]} [{r["finding_hash"]}]' for r in changed),
)
spf, = (r for r in policies if r["rule_id"] == "email.spf")
check("unchanged SPF policy name", spf["Policy Name"] == spf["title"])
if errors:
    raise SystemExit(1)
PY
