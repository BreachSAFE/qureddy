# Email security masterclass

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../../../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../../../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../../../README.md) › [Documentation](../../../README.md) › [How-to guides](../../README.md)

**How can one email earn 606 for its signature evidence and 725 for delivery?**
The sender signed the message with RSA. The recorded SMTP hop used hybrid
key exchange. Change one line of the message and see which guarantee breaks.

The [offline lab](#2-verify-a-message-and-change-one-line) uses the
[latest release](https://github.com/BreachSAFE/qureddy/releases/latest).
It needs no mail server, account or DNS setup. For live measurements,
[check a server](#check-a-live-smtp-connection), [inspect domain policy](#4-check-published-policy)
or [collect a message from an inbox](#5-collect-an-original-from-an-inbox).

[Email inputs](../../../reference/email-profiles.md) · [Scoring rules](../../../quscore.md#12-email)

## Contents

1. [Choose the evidence](#1-choose-the-evidence)
2. [Verify a message and change one line](#2-verify-a-message-and-change-one-line)
3. [Read the SMTP session](#3-read-the-smtp-session)
4. [Check published policy](#4-check-published-policy)
5. [Collect an original from an inbox](#5-collect-an-original-from-an-inbox)
6. [Decide what to fix](#6-decide-what-to-fix)
7. [Export and verify the results](#7-export-and-verify-the-results)
8. [Follow the CBOM into CRYPT and KRYPTONITE](#8-follow-the-cbom-into-crypt-and-kryptonite)

## 1. Choose the evidence

**Try it in one command.** The [release image](../../docker.md#10-read-a-saved-email-receipt)
includes a saved delivery. Docker needs network access to pull the image.
The scan itself runs offline.

```sh
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest \
  scan email /tests/artifacts/email/delivery.json --offline --format rich4 --vvv
```

Look for **725 (B) · Email delivery**. The [breakdown](#3-read-the-smtp-session)
explains how a strong transport result can coexist with a classical signature.

Start with the question an operator needs to answer. A domain alone is enough
to check published policy. A signature check needs the original message bytes.
For transport, check a server directly or inspect a recorded session.

[![Domain policy, signature verification, SMTP transport and a recorded delivery each have their own scope. A message and key let QuReddy check DKIM.](../../../diagrams/masterclasses/email-inputs.svg)](../../../diagrams/masterclasses/email-inputs.svg)

<details>
<summary>Choose a command by input and trace each email score</summary>

```mermaid
flowchart TD
    accTitle: Four ways to check mail security
    accDescr: A domain supports DNS publication and mail policy checks. A server and port let you inspect a connection. A message supplies the signed bytes.
    Q{"What do you have?"}:::focus
    Q --> D["Domain"]
    Q --> S["Server and port"]
    Q --> M["Original message"]
    D --> P["DNSSEC and TLSA<br/>scan dns"]:::result
    D --> E["Mail policy<br/>scan email"]:::result
    S --> T["One SMTP connection<br/>scan email"]:::result
    M --> A["Signature evidence<br/>scan email"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

```mermaid
flowchart LR
    accTitle: Which email input answers each question
    accDescr: Domain policy, signature verification, SMTP transport and a recorded delivery each have their own scope. A message and key let QuReddy check DKIM.
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
    class Domain,Inbox,File,Server,Receipt focus
    class Policy,Message,Hop,Delivery result
    Domain[From domain] --> DNS[Published controls] --> Policy[Policy QuScore]
    Inbox[Dedicated inbox] --> Original[Original message]
    File[Saved .eml] --> Original
    Original --> DKIM[DKIM verification]
    Key[DNS or saved public key] --> DKIM
    DKIM --> Message[Message QuScore]
    Server[SMTP host and port] --> Session[Verified TLS session] --> Hop[Transport QuScore]
    Receipt[Saved delivery] --> Transport[Recorded SMTP and signing results]
    Transport --> Delivery[Delivery QuScore]
```

</details>

The [recorded Gmail submission handshake](../../../reference/starttls-profiles.md#33-smtp-handshake)
illustrates the distinction. TLS 1.3 and X25519MLKEM768 describe a connection
to `smtp.gmail.com:587`. A submission server can serve many customers. Use the
domain in the visible `From` address to check a sender’s policy.

| Input to `qureddy scan email` | What you can learn | What still needs evidence |
| --- | --- | --- |
| Domain | Published controls and reporting destinations | A receiver verdict and a record of the delivery path |
| SMTP server and port | Negotiated TLS, peer identity and available certificate details | Domain policy and signatures on an actual message |
| Original message | Signing domain, selector and declared algorithm | A matching public key to verify the signature |
| Domain with `--inbox` | Policy and a matching message, including DNS key checks | The negotiated SMTP session |
| Delivery receipt | Recorded signing and transport outcomes | Other routes, server alternatives and omitted checks |
| Provider export | Results for the recorded population and time window | Individual message bytes and sessions |

## 2. Verify a message and change one line

Use Bash or Zsh, Docker, `tar`, `sed` and the [QuReddy CLI](../../install.md).
The first command group copies the message, its public key and the delivery
receipt from the latest image to a fresh directory. The image pull needs
network access. All three scans of the signed message run offline.
Keep the same shell open for later exercises.

To examine the results first, open the [delivery PDF](../../../../tests/artifacts/reports/delivery.pdf)
and [compare nine exports](../../../../tests/artifacts/README.md#2-compare-the-reports)
from one recorded assessment. The image also includes a
[two-seal ARC example](../../../../tests/artifacts/README.md#1-try-the-built-image).

```sh
lab=$(mktemp -d)
docker run --rm --pull=always --network none --entrypoint tar \
  docker.io/breachsafe/qureddy:latest \
  -C /tests/artifacts/email -cf - delivery.eml delivery-key.txt delivery.json |
  tar -xf - -C "$lab"
qureddy scan email "$lab/delivery.eml" --offline --format rich4 --vvv
```

**361 (F), provisional.** The header declares `rsa-sha256`, signing domain
`qureddy.test` and selector `delivery`. Anyone can write a header. The method
alone earns 10 provisional points. Supply the saved public DNS answer to
check whether the signature actually verifies.

```sh
qureddy scan email "$lab/delivery.eml" --offline \
  --dkim-key "$lab/delivery-key.txt" --format rich4 --vvv
```

**606 (C), verified against the supplied key.** Look for **Supplied key check
passed**. The RSA-2048 signature earns 20 points, an exact match between the
signer and signed From domain earns 20, and full canonicalized body coverage
earns 10. The message calculation is `300 + round(550 × 50 / 90) = 606`.
The key’s origin matters. An offline pass cannot confirm its current DNS
publication or who controls the mailbox.

Change the body in a pipe. The original file stays intact.

```sh
sed 's/One local delivery/One changed delivery/' "$lab/delivery.eml" |
  qureddy scan email - --offline --dkim-key "$lab/delivery-key.txt" --format rich4 --vvv
```

**300 (F), verification failed.** The changed body no longer matches the
signed hash. The key size and algorithm are identical. A suitable signing
algorithm can still produce a failed check. See [RFC 6376 §6.1](https://www.rfc-editor.org/rfc/rfc6376.html#section-6.1)
and [RFC 8301 §3](https://www.rfc-editor.org/rfc/rfc8301.html#section-3).

| Original message | Changed body |
| --- | --- |
| [![The original passes the supplied key check](../../../images/dkim-pass.png)](../../../images/dkim-pass.png) | [![The edited body fails the same check](../../../images/dkim-fail.png)](../../../images/dkim-fail.png) |

Both scans exit with code 0 because both produce reports. Check
the verification row before treating a message as verified. Compare the
failure above with an unsigned message.

```sh
printf 'From: sender@qureddy.test\r\nSubject: Test unsigned mail\r\n\r\nTest\r\n' |
  qureddy scan email - --offline --format rich4 --vvv
```

The unsigned message also scores **300 (F)**. One message lacks a signature.
The other carries a signature that failed verification. The appropriate
next steps differ even when the scores match.

## 3. Read the SMTP session

```sh
qureddy scan email "$lab/delivery.json" --offline --format rich4 --vvv
```

**725 (B), delivery.** The receipt records a DKIM pass by the original
verifier. QuReddy imports that result. The previous step ran the verifier
against the message itself.

| Factor in the recorded delivery | Points | Interpretation |
| --- | ---: | --- |
| Starting score | 300 | The floor for a measured result |
| X25519MLKEM768 | 125 | Hybrid key exchange on this hop |
| TLS 1.3 | 140 | Negotiated protocol |
| AES-256-GCM | 110 | Negotiated bulk encryption |
| DKIM signature and coverage | 50 | The same 20 + 20 + 10 as above |
| Total | **725** | 300 + 375 transport points + 50 signing points |

The message grade scales signing evidence on its own. The delivery grade
adds the raw signing points to the transport points. **Do not add the two
grades or read the difference as an improvement.** The [email scoring
rules](../../../quscore.md#12-email) explain the weights and caps.

See the [delivery and inventory screenshots](#8-follow-the-cbom-into-crypt-and-kryptonite) together.

**What the hybrid exchange protects.** An observer could retain encrypted
traffic for future decryption. This session combined a classical exchange
with [ML-KEM](https://csrc.nist.gov/pubs/fips/203/final). The separate
RSA signing key remains classical. The record supplies no peer validation
result, handshake signature or evidence of end-to-end encryption. It cannot
show how another hop protected the same message.

### Check a live SMTP connection

Use the [installed CLI](../../install.md) and a fresh output directory.
Replace `smtp.example.org` with the hostname on your server certificate.
This command requires STARTTLS. For implicit TLS, use `smtps://smtp.example.org`
on its default port 465. Neither check logs in or sends a message.

```sh
qureddy scan email smtp://smtp.example.org:587 --output-dir ./smtp-run
```

Open `smtp-run/scan.rich.txt` or use `jq` to compare the connection with
its certificate inventory from the same run.

```sh
jq '.summary.quscore | {scope, status, score, rating, transport,
    peer_validation, certificate_signature, handshake_signature}' smtp-run/scan.json
jq '.components[] | select(.cryptoProperties.assetType == "certificate")
    | .cryptoProperties.certificateProperties
    | {subjectName, subjectPublicKeyRef, signatureAlgorithmRef}' smtp-run/scan.cdx.json
```

**705 (B), transport.** On 27 December 2026 our local SMTP server negotiated
X25519MLKEM768, TLS 1.3 and AES-256-GCM. That earned 300 base points plus
125 + 140 + 110 for TLS and 30 for peer verification. The saved delivery
above earned 50 signing points instead of the 30 peer points. A server
check has no message to verify.

The [CycloneDX inventory](../../../reference/cbom.md#12-certificate-fields)
contained seven components. Follow the two references from `CN=localhost`
to the server's `EC-256` public key and the issuer's `sha384WithRSAEncryption`
signature. The hybrid exchange reduces future decryption risk on this hop.
The classical issuer signature still carries future forgery risk.
The TLS handshake signature remained `unreported`.

If the peer passed but no certificate appears, check **SMTP peer certificate**
under coverage. The local OpenSSL parser can fail after the client verified
the connection. For an ungraded report, check the
[SMTP outcome](../../../reference/cli.md#smtp-server-targets) before acting.

## 4. Check published policy

Replace `example.org` with the domain after the `@` in your address. In a
fresh terminal with no pipe, saved profile or configured inbox, compare
the DNS inventory with the email policy assessment.

```sh
qureddy scan dns example.org --format rich4 --vvv
qureddy scan email example.org --format rich4 --vvv
```

Start with the MX answer. Both commands request SMTP TLSA records at
`_25._tcp.<mx-host>` for up to eight routes, including third-party hosts.
Compare the response status with the DNSSEC column. The default system
resolver leaves trust `indeterminate`, so DANE publication remains unresolved.

With a [trusted DNS validator](../../../reference/email-profiles.md#use-a-trusted-dns-validator),
look for `secure` on both the MX and TLSA responses. A proven unsigned
delegation or a verified NSEC3 Opt-Out span can yield `insecure`. Neither
establishes DANE trust. Even a
secure TLSA record needs an observed SMTP peer to confirm a certificate match.

The email report adds SPF, DMARC, MTA-STS, TLS-RPT and BIMI checks.
With a valid MTA-STS indicator and an applicable route, it retrieves
the policy from `mta-sts.<domain>` over verified HTTPS on port 443.
Read the MTA-STS finding to see whether the policy covers the advertised
mail exchangers. This checks the route requirements without opening SMTP.

**Earlier Gmail result.** A TXT-only check on 25 December 2026 gave
**375 (F)**. The rubric awarded 25 points for an MTA-STS indicator and 50 for a
TLS reporting destination. SPF and DMARC both returned `review` and added
zero to the 300 base points. The grade covers these published controls only.
It cannot establish how Gmail handled a message, which key signed it or
whether the delivery used hybrid TLS. DNS answers can change.

![Gmail policy check showing 375 and the limits of a DNS-only assessment](../../../images/email-gmail-policy.png)

Compare it with a [local test zone](../../../reference/email-profiles.md#collect-an-original-from-a-test-inbox).
This example requires a running DNS service and an explicit loopback mapping
for `qureddy.test`. A domain policy check needs no inbox.

```sh
qureddy scan email qureddy.test --format rich4 --vvv
```

The local run on 25 December 2026 returned **625 provisional**. These four
published controls added 325 points to the same 300 base points.

| Published control | Points | Question left open |
| --- | ---: | --- |
| DMARC requests rejection | 150 | How did the receiver handle this message? |
| SPF ends in `-all` | 100 | Did the sending IP match the envelope identity? |
| TLS-RPT destination | 50 | Are reports arriving and being reviewed? |
| MTA-STS indicator | 25 | Does the HTTPS policy enforce delivery to matching MX hosts? |

**Why is the letter missing?** The local resolver returned `NODATA` for
MX. QuReddy therefore used the domain itself as the implicit mail exchanger
and queried `_25._tcp.qureddy.test` for TLSA. The answer was `NXDOMAIN`.
Both responses had indeterminate DNSSEC status. The result left DANE
publication unassessed, with 125 points unresolved. The possible range
is 625–750. Any unresolved policy control withholds the letter, even when
both ends of the range would earn the same grade.

In JSON, look for `email.dane.unassessed` in `summary.quscore.policy_gaps`
and follow the matching finding’s `evidence_ids` to those two DNS responses.
The report keeps `score` at 625 and sets `rating` to `null`. The
[scoring rules](../../../quscore.md#12-email) explain when a policy earns a letter.

The recorded HTML and PDF cards show **625** with
**Policy · Provisional**. A letter could change as more evidence arrives.
An **Ungraded** card means there is no numeric score for that scope. For
example, when a server omits required STARTTLS from its EHLO response,
the live transport result is adverse and ungraded. A separate domain
check can still measure published controls.

This run observed only the MTA-STS indicator. A loopback lab needs an
explicit `sts_port` for HTTPS policy retrieval. Public domain
checks can retrieve an advertised BIMI logo over HTTPS. Branding earns no
points. A domain policy check neither opens an SMTP session nor verifies
a peer certificate against TLSA. See
[MTA-STS discovery](https://www.rfc-editor.org/rfc/rfc8461.html#section-3),
[TLS reporting](https://www.rfc-editor.org/rfc/rfc8460.html#section-3)
and [SMTP DANE](https://www.rfc-editor.org/rfc/rfc7672.html).

The receipt’s [SPF policy](https://www.rfc-editor.org/rfc/rfc7208.html#section-2)
authorizes the loopback address. Its [DMARC policy](https://www.rfc-editor.org/rfc/rfc9989.html)
requests rejection and strict alignment. A passing aligned DKIM signature
or a passing aligned SPF identity can satisfy DMARC. The receiver’s actual
verdict and disposition are missing. Its reporting mailboxes identify
report destinations, which may be third parties.

## 5. Collect an original from an inbox

A domain cannot supply the signed bytes. Give QuReddy a dedicated receiving
inbox containing a message from the sender. In the local lab, MailHog
serves the original over its HTTP API and local DNS publishes the key.
Use the [inbox setup](../../../reference/email-profiles.md#collect-an-original-from-a-test-inbox)
for prerequisites or a read-only IMAPS session.

```sh
qureddy scan email qureddy.test --inbox http://127.0.0.1:8025 --format rich4 --vvv
```

The earlier lab screenshot shows **606 (C)** for the message and **625 (C)**
for published policy. Unresolved policy checks can withhold the policy
letter independently of the message grade.
QuReddy selects one matching original and uses
the signature’s selector and signing domain to look up its public key.
To check the original SMTP negotiation, inspect the delivery’s saved
session details.

![MailHog original with a DNS-verified signature scoring 606 and a separate domain policy score of 625](../../../images/email-mailhog.png)

For an exported message, preserve the original bytes. Forwarding or saving
through an editor can change them. For a provider view, use a saved
[Google Postmaster or Microsoft Exchange export](../../../reference/email-profiles.md#interpret-combined-receipts).
A domain lookup cannot access private provider data.

## 6. Decide what to fix

| Report observation | Next check |
| --- | --- |
| DKIM unchecked | Obtain the matching public key and original bytes. Repeat verification. |
| DKIM failed | Compare the received original with the sender’s copy. Check key rotation and changes to signed headers or body. |
| DKIM reports RSA-SHA1 or a short RSA key | Replace SHA-1 signing. Use [RFC 8301 §3.2](https://www.rfc-editor.org/rfc/rfc8301.html#section-3.2) to distinguish the 1024-bit minimum from the 2048-bit recommendation. |
| DMARC monitoring only | Inventory legitimate senders and check alignment in aggregate reports before changing enforcement. |
| Hybrid TLS with a classical signature | Track transport and signing migrations separately. Record the certificate and peer check on each route. |
| Provisional policy subtotal | Read `policy_gaps` and check the linked observations. For DANE, review MX and TLSA coverage and the DNSSEC status of each response. |
| No numerical score | Inspect collector coverage and failure reasons. An unavailable lookup cannot prove a control is missing. |

**Insufficient** means the available evidence cannot support a score. QuScore weights are BreachSAFE
policy. The RFCs specify protocol behavior.

## 7. Export and verify the results

Return to the original lab shell. Use `jq` for the last two commands.

```sh
qureddy scan email "$lab/delivery.json" --offline --format nuclei --output-dir "$lab/reports"
jq '.summary.quscore | {scope, score, rating, status, smtp_tls_points, signature_points, dkim_points}' "$lab/reports/scan.json"
jq '.findings[] | select(.dkim) | {rule_id, verdict: .dkim.verdict}' "$lab/reports/scan.json"
```

Expect `delivery`, **725**, **B**, `limited`, and components **375**, **20** and
**30**. The DKIM verdict is `pass`. For a combined inbox report, read the
separate policy assessment from `.summary.policy_score`. Use `.coverage` to explain missing
results such as `Receiver DMARC` with state `not_run`.

The bundle includes a hash manifest. Read `scan.md` for the summary and
`scan.cdx.json` for the cryptographic inventory. The Nuclei export
`scan.nuclei.jsonl` contains two informational findings. The [native JSONL](../../sample-output.md#2-compare-jsonl-formats)
adds a final summary. See the [CLI reference](../../../reference/cli.md#saved-email-evidence)
for SARIF, OCSF, CSV and optional HTML and PDF exports.

Review identifiers, addresses, IPs and fingerprints before sharing reports.

## 8. Follow the CBOM into CRYPT and KRYPTONITE

Open the CycloneDX 1.7 cryptography bill of materials (CBOM) from the
[previous step](#7-export-and-verify-the-results). This keeps the inventory
and the Nuclei findings tied to the same scan ID.

```sh
jq -r '.components[].name' "$lab/reports/scan.cdx.json"
jq -c '.annotations[].subjects' "$lab/reports/scan.cdx.json"
```

Find six components. SMTP accounts for `TLSv1.3`, `X25519MLKEM768`,
`AES-256-GCM` and `SHA-384`. DKIM accounts for `rsa-sha256` and the
RSA-2048 key at `delivery._domainkey.qureddy.test`. The annotations
identify the signing algorithm and key exchange behind the two findings.

**Why can a B coexist with “Not compliant”?** Open the file in the
BreachSAFE CBOM viewer. The local “NIST Post-Quantum Cryptography” policy
checks the inventory, which still contains classical RSA. QuScore awards
points for observed protections on this delivery, including the hybrid
exchange. Neither result certifies the domain or establishes NIST approval.

| QuReddy delivery assessment | Local CBOM policy check |
| --- | --- |
| [![QuReddy awards 725 for delivery with 375 transport, 20 signature and 30 coverage points](../../../images/email-delivery.png)](../../../images/email-delivery.png) | [![The CBOM viewer lists six assets and reports Not compliant](../../../images/email-cbom-viewer.png)](../../../images/email-cbom-viewer.png) |

**Check the saved revision.** With access to a CRYPT instance,
[save the CBOM](../../sample-output.md#4-save-a-cbom-in-crypt) under
`email://qureddy.test`. In **Reporting**, open the saved revision. The
local run retained the same six components, two findings and score of 725.
The downloaded JSON matched the submitted document.

![CRYPT Reporting showing the six components, NIST levels from 0 to 3 and the saved email grade](../../../images/email-crypt.png)

**Trace a finding.** Select **Explore in KRYPTONITE**, open **Explore** and
choose **All relationships**. Follow the first finding to `rsa-sha256` and
the signing key, then the second to `X25519MLKEM768`. The graph has nine
nodes because it includes the assessment and two findings alongside the
six components. These viewers run separately from the CLI.

![KRYPTONITE graph for qureddy.test with nine nodes, 22 links and 62 RDF triples](../../../images/email-kryptonite.png)

Remove the temporary lab directory after saving any reports you need.
