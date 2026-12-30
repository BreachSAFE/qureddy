# Read and verify a QuScore report

[Reports](README.md) › [QuScore](quscore.md) · [Scoring reference](quscore-methods.md)

**Why did a hybrid TLS session score 600 (C)?** In the [saved Cloudflare assessment](../samples/tls/pq.cloudflareresearch.com.json), the selected handshake earned 710 points. Four exposures on the endpoint cost 110 points. Follow each deduction back to the connection that triggered it.

## Contents

1. [Read the terminal output](#1-read-the-terminal-output)
2. [Verify a saved score](#2-verify-a-saved-score)
3. [Use the result in an integration](#3-use-the-result-in-an-integration)

## 1. Read the terminal output

1. **Scope and status.** Identify the session, offer, message or other
   evidence behind the number. Check for a provisional subtotal.
2. **Breakdown.** Find the factor that changed. Look for a ceiling if the
   published score differs from the raw score.
3. **Findings and coverage.** Check trust warnings, severity and incomplete
   probes before deciding whether to accept a configuration.

The [selected session](quscore.md#cloudflare-pq-test-600-c) used TLS 1.3, X25519MLKEM768 and AES-256-GCM. Its 710 points come from the 300-point base, 125 for key exchange, 140 for the protocol, 110 for the cipher and 35 for the certificate issuer signature.

## 2. Verify a saved score

From the repository root, verify the [recorded Cloudflare test session](../samples/tls/pq.cloudflareresearch.com.json)
with `jq`. For a new TLS scan, substitute the path to its `scan.json`.
This calculation uses the [TLS scoring rules](quscore-methods.md#2-tls-and-starttls).

```sh
jq '.summary.quscore | {
  method, scope, status, raw_score, ceiling, score, rating,
  check: (300 + ([.factors[].points] | add))
}' docs/samples/tls/pq.cloudflareresearch.com.json
```

Both `check` and `raw_score` should be **600**. The ceiling is **689**.
It leaves the score unchanged, so the status is `assessed`. A ceiling
that reduces a graded TLS score gives `limited`.

To trace a deduction, match the factor’s `source` to the observation’s `id`.

```sh
jq '. as $scan | .summary.quscore.factors[]
  | select(.points < 0) as $factor
  | $scan.evidence[] | select(.id == $factor.source)
  | {factor: $factor.factor, points: $factor.points,
     protocol_version, negotiated_group, probe_role}' docs/samples/tls/pq.cloudflareresearch.com.json
```

| Exposure | Points | What to verify after a change |
| --- | ---: | --- |
| Deprecated TLS accepted | −20 | Legacy protocol connections fail. |
| Triple DES accepted | −35 | The listener rejects 3DES cipher suites. |
| TLS 1.2 static RSA accepted | −25 | TLS 1.2 clients must use an ephemeral key exchange. |
| Standalone X25519 accepted | −30 | A client offering only X25519 cannot connect when hybrid key exchange is required. |

The `classical_control` row records a separate handshake. Its X25519 group explains the deduction even though the selected session used ML-KEM.

## 3. Use the result in an integration

Use [`summary.quscore`](../reference/json-schema.md) for the primary assessment.
Read `summary.quscore_reason` and `coverage` whenever a result is incomplete.

| Field | How to use it |
| --- | --- |
| `method`, `scope` | Select the scoring rules and identify the evidence being graded. |
| `status` | Interpret the result using that method’s rules. |
| `factors[]` | Follow each `source` to its evidence. Some scopes normalize points before adding the base. |
| `raw_score`, `ceiling` | For TLS, compare the arithmetic with the highest eligible score. |
| `score`, `rating` | A provisional result can have a number and a null letter. Keep missing values distinct from zero. |

The [scope policy](../../src/qureddy/core/score_policy.py) checks which methods
each scanner can use. The [TLS scorer](../../src/qureddy/core/quscore.py)
grades a selected path. Only findings that cite that transport observation
inherit its grade. A leaf-only finding can appear in a graded report
without carrying the TLS grade itself.

[CBOM properties](../reference/cbom.md) use `qureddy:scan.quscore*`. For CI,
check the command exit code, method, scope, grade, coverage and findings
independently. [Automate assessments with JSON and jq](ci.md).
