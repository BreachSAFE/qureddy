# Email security masterclass

A message can travel over a hybrid post-quantum connection and still carry
an RSA signature. In this lab, verify the signature, change one line, then
read the transport and policy evidence from the original delivery.

QuReddy 0.11.7 reads these files offline. The sample is a recorded loopback
delivery for `qureddy.test`. You can reproduce it without a mailbox.

## Contents

1. [What can a mail server tell you?](#1-what-can-a-mail-server-tell-you)
2. [Verify the original and change one line](#2-verify-the-original-and-change-one-line)
3. [Read the SMTP session](#3-read-the-smtp-session)
4. [Separate policy from receiver results](#4-separate-policy-from-receiver-results)
5. [Check your own message](#5-check-your-own-message)
6. [Export the evidence](#6-export-the-evidence)

## 1. What can a mail server tell you?

The [recorded Gmail handshake](../../../reference/starttls-profiles.md#33-smtp-handshake)
shows TLS 1.3 and X25519MLKEM768 on `smtp.gmail.com:587`.
[Google uses this endpoint for message submission](https://developers.google.com/workspace/gmail/imap/imap-smtp).
The handshake describes that connection. It cannot tell you who signed a
particular message or what its recipient decided.

| Question | Evidence to use |
| --- | --- |
| Did the signature verify? | Original message bytes and a trusted copy of the matching DKIM public key |
| What protected this hop? | The recorded SMTP session, including version, cipher and key exchange |
| Did the receiver accept the sender’s identity? | The receiver’s SPF and DMARC results, checked identities and disposition |
| How often did mail pass across a domain? | An authorized provider export with the metric, period and filters |

A bare domain in `scan email` checks the expected domain of a message on
stdin. It starts no DNS, SMTP or provider requests.

## 2. Verify the original and change one line

Use Bash or Zsh with [QuReddy installed](../../install.md), `curl` and `sed`.
Keep this shell open for the rest of the lab. Only the downloads use the
network. The three files come from the same revision.

```sh
lab=$(mktemp -d)
base=https://raw.githubusercontent.com/BreachSAFE/qureddy/6fb4194525181228bb420eac3b5239e889ccdd5c/tests/fixtures/email
curl -fsSL "$base/delivery.eml" -o "$lab/delivery.eml" &&
curl -fsSL "$base/delivery-key.txt" -o "$lab/delivery-key.txt" &&
curl -fsSL "$base/delivery.json" -o "$lab/delivery.json" &&
qureddy scan email "$lab/delivery.eml" --dkim-key "$lab/delivery-key.txt"
```

Look for **Supplied key check passed**. The signer is `qureddy.test`,
the selector is `delivery` and the key is RSA-2048. The check uses the
public key you supplied. Its source matters.

Now change text in the body as it passes through the pipe. The original
file stays intact.

```sh
sed 's/One local delivery/One changed delivery/' "$lab/delivery.eml" |
  qureddy scan email - --dkim-key "$lab/delivery-key.txt"
```

| Original message | Changed body |
| --- | --- |
| [![DKIM check passed on the original](../../../images/dkim-pass.png)](../../../images/dkim-pass.png) | [![DKIM check failed after the edit](../../../images/dkim-fail.png)](../../../images/dkim-fail.png) |

**Verification** changes to **Supplied key check failed**. The signature
covers the canonicalized body, and this edit changes it. **DKIM policy**
stays the same because the algorithm and key size stayed the same.
Both commands exit 0 when they produce a report. For automation, inspect
`findings[].dkim.verdict` on the DKIM finding.

See [DKIM verification](https://www.rfc-editor.org/rfc/rfc6376.html#section-6)
and the [algorithm and key size rules](https://www.rfc-editor.org/rfc/rfc8301.html#section-3).

## 3. Read the SMTP session

```sh
qureddy scan email "$lab/delivery.json"
```

![Recorded SMTP session with hybrid key exchange, published policies and missing receiver results](../../../images/email-delivery.png)

The receipt reports a successful DKIM check by the original verifier.
QuReddy imports that result. The previous exercise verified the message
directly.

- **TLSv1.3** identifies the protocol for this hop.
- **TLS_AES_256_GCM_SHA384** identifies the cipher suite.
- **X25519MLKEM768** identifies the hybrid key exchange.
- **RSA-2048** identifies the separate DKIM signing key.

The JSON inventory contains levels `[0, 3]`. One connection cannot establish
which alternatives the server would accept. QuReddy leaves the domain
QuScore blank. With only the message, SMTP coverage reads `not_run`.

## 4. Separate policy from receiver results

The receipt records `v=spf1 ip4:127.0.0.1 -all`. This lab policy authorizes
the loopback address. [SPF](https://www.rfc-editor.org/rfc/rfc7208.html#section-2)
checks a sending IP against a specific SMTP identity.

The [DMARC](https://www.rfc-editor.org/rfc/rfc9989.html) policy has
`p=reject`, `adkim=s` and `aspf=s`. The sender requests rejection on DMARC
failure and strict alignment for both methods. A passing aligned DKIM
signature or a passing aligned SPF identity can satisfy DMARC.

**Did this receiver reject the message?** The receipt supplies neither a
receiver verdict nor a disposition. The two **Unknown** rows mean the
results are missing. In JSON, check `coverage` for `Receiver DMARC` and
the reason `No result supplied`. The reporting addresses identify report
destinations. They do not establish the administrator’s identity.

For transport assurance, look separately for a recorded certificate check,
[MTA-STS policy](https://www.rfc-editor.org/rfc/rfc8461.html) and
[DANE TLSA match](https://www.rfc-editor.org/rfc/rfc7672.html). This sample
contains none of those observations.

## 5. Check your own message

Export the original as an `.eml` file. Forwarding or resaving it can alter
the signed bytes. Run `qureddy scan email message.eml` to read the declared
signing domain and selector. Supply the matching saved TXT response with
`--dkim-key` to verify RSA-SHA256. A signature marked **unchecked** still
needs verification. The [CLI reference](../../../reference/cli.md#saved-email-evidence)
covers wire-format keys, other signature algorithms and receipt fields.

For trends, obtain a saved [Google Postmaster export](https://developers.google.com/workspace/gmail/postmaster/reference/rest/v2/domains)
from someone with [access to the verified domain](https://support.google.com/mail/answer/9981691).
Use the CLI reference’s `postmaster_v2` structure for the saved responses.
The sample has no daily rates or compliance data.

## 6. Export the evidence

```sh
qureddy scan email "$lab/delivery.json" --output-dir "$lab/reports"
qureddy scan email "$lab/delivery.json" --format nuclei -o "$lab/findings.jsonl"
```

Start with `scan.md` for a readable summary and `scan.json` for coverage.
Open `scan.cdx.json` to trace the DKIM key and transport algorithms. The
bundle contains seven reports and a hash manifest. The separate Nuclei
export contains two informational findings. Choose **Info** when importing
them into DefectDojo. The [native JSONL](../../sample-output.md#2-compare-jsonl-formats)
also includes a final scan summary.

Review message identifiers, addresses, IPs and fingerprints before sharing
your own reports.
