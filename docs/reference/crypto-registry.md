<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# Crypto registry reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Use a finding’s `rule_id` to look up guidance and its `evidence_ids` to
check what QuReddy observed. The [finding registry](../../src/qureddy/data/registry.json)
supplies text, citations and weakness mappings. Separate code selects
collectors, resolves algorithm names and calculates scores.

## Contents

1. [Trace a report field](#1-trace-a-report-field)
2. [Read a protocol identifier](#2-read-a-protocol-identifier)
3. [Interpret classification status](#3-interpret-classification-status)
4. [Check a catalog or probe plan offline](#4-check-a-catalog-or-probe-plan-offline)
   1. [Map protocol entries to OIDs and NIST rules](#41-map-protocol-entries-to-oids-and-nist-rules)
5. [Refresh the signed catalog](#5-refresh-the-signed-catalog)

## 1. Trace a report field

| Question | Report field | Source |
| --- | --- | --- |
| Which collector ran? | `scan.scanner_name`, `dependencies[]`, `coverage[]` | TLS, SSH and IKE use [collector selection](scan-contract.md#2-registry-selection). [Other commands](scan-contract.md#4-commands-outside-the-registry) choose their scanners directly. |
| Which name or code did QuReddy recognize? | `protocol_identifiers[]` | [Protocol names and aliases](../../src/qureddy/core/protocol_identifiers.py) and the [TLS cipher suite table](../../src/qureddy/core/tls_cipher_suites.py) |
| Which algorithm properties are known? | `oid`, `classical_security_level`, `nist_quantum_security_level` | [Cryptographic metadata](../../src/qureddy/core/crypto_metadata.py) |
| What triggered the finding? | `findings[].rule_id` and `evidence_ids` | Scanner rules such as [TLS readiness policy](../../src/qureddy/core/policy.py), [SSH algorithm classification](../../src/qureddy/core/ssh_algorithms.py) and [IKE findings](../../src/qureddy/scanners/ike/classify.py) |
| Where did the recommendation and CWE come from? | `references`, `remediation`, `cwe_ids` | [Rule lookup](../../src/qureddy/core/rules.py) and [finding registry mappings](json-schema.md#finding-registry) |
| What earned points? | `summary.quscore.method`, `scope` and `factors` | [Eligible assessments](../../src/qureddy/core/score_policy.py) and the [QuScore methods](../reports/quscore-methods.md) |

A single observation can support a finding and contribute to a score.
Follow the evidence links for each separately. A rule can have a
recommendation without a CWE or a score.

[![A finding cites evidence by ID and links to guidance by rule ID. A score factor can cite an observation independently. The observation carries protocol identifiers and algorithm properties.](../diagrams/reference/registry-lookup.svg)](../diagrams/reference/registry-lookup.svg)

## 2. Read a protocol identifier

In the [saved delivery report](../../tests/artifacts/reports/delivery.json),
follow `email.smtp.session` to the TLS record in `evidence[]`. It records
one negotiation. Several identifiers describe that same exchange.

| Recorded field | Values under the `iana` namespace |
| --- | --- |
| `protocol_version` | `TLSv1.3` |
| `cipher_suite` | `TLS_AES_256_GCM_SHA384` and its code `0x13,0x02` |
| `negotiated_group` | `x25519mlkem768` for the recorded spelling `X25519MLKEM768` |

Each [identifier](../../src/qureddy/core/registry_identifiers.py) has a
`namespace`, `value` and `case_sensitive` flag. TLS suite aliases can use
`openssl`. Unrecognized TLS suites and groups retain their spelling under
`unknown`. SSH algorithm names use `ssh` and numeric IKE group IDs use
`ike-transform`. A `starttls` identifier records the requested upgrade.
Check `observation_type` for the outcome.

A finding combines the distinct identifiers of all its supporting
observations. [Resolve each evidence ID](json-schema.md#7-evidence) before
pairing a group with a cipher suite. The array is absent when empty.

## 3. Interpret classification status

The [report builder](../../src/qureddy/core/ids.py) resolves metadata on
evidence and findings. Read `classification_status` alongside the individual
fields. A single missing object identifier (OID) can have several causes.

| Status | Meaning |
| --- | --- |
| `classified` | QuReddy resolved at least one of the OID, NIST category or classical security level. |
| `unclassified` | The record has no resolved algorithm properties. Keep any observed name. |
| `not_applicable_composite` | The combination has no single assigned OID. Individual security levels can still be present. |
| `not_observed` | The evidence was `not_offered`, `not_testable` or `no_response`, or the finding lacks a supporting observation on its own asset. |

The saved TLS record has `not_applicable_composite` and a null OID.
It still reports NIST category 3 and 128 bits of classical security.
These values describe the observed group. The [assessment](json-schema.md#10-summary)
describes the graded subject.

## 4. Check a catalog or probe plan offline

The reader loads the [BreachSAFE catalog](../../src/qureddy/data/breachsafe-crypto-registry.json)
on first use. It resolves IKE ECP names, reported IKEv2 ML-KEM identifiers,
registered SSH and TLS hybrids, TLS 1.3 cipher suites, TLS signature schemes, JOSE and COSE
identifiers, DNSSEC signatures, DS and DANE digests and DKIM methods. The [loader](../../src/qureddy/core/crypto_catalog/builtin.py)
binds the receipt to the SHA-256 digest of the installed JSON.
Each QuReddy-generated CBOM records the rendering catalog in `metadata.properties`
under `breachsafe:catalog.id`, `breachsafe:catalog.version` and `breachsafe:catalog.sha256`.
When you replay evidence, compare this digest with the original CBOM to see
whether the renderer used the same catalog bytes.

QuReddy 0.15.22 uses catalog `2027.01.01.2`. Its `ikev2-ke.19` entry sets
`breachsafe_policy.severity` to `high` when IKEv2 selects ECDH-P-256 alone
and [NIST](https://csrc.nist.gov/Projects/crypto-transitions/timelines#ecdh)
classifies new key establishment (`ke-initiate`) as `deprecated` on the scan
date. BreachSAFE sets the finding severity. [QuScore](../reports/quscore-methods.md)
continues to use the recorded IKE evidence.

For example, a TLS 1.3 session that selects `TLS_AES_128_CCM_SHA256` records
`0x13,0x04` on the suite and links two algorithm assets, `AES-128-CCM` and
`SHA-256`. The negotiated group and signature come from separate observations.
The [QuScore policy](../../src/qureddy/core/_quscore_tables.py) determines
which suites can earn points.

```python
from qureddy.core.crypto_catalog import ComponentRole, Protocol
from qureddy.core.crypto_catalog.builtin import builtin_catalog

catalog = builtin_catalog()
group = catalog.classify(Protocol.IKE, "iana-ikev2.ke", "20")
assert group.algorithm_ids == ("ecdh-p-384",)
assert catalog.resolve_algorithm("ike.ecp-name", "ecp384").facts.curve == "P-384"
```

**Trace IKEv2 group 36 to NIST guidance.** The same snapshot keeps the ML-KEM
family record and the rule selection for each parameter set. The returned
timeline describes an operation. A score still requires observed evidence.

```python
((role, kem),) = catalog.resolve_components(Protocol.IKE, "iana-ikev2.ke", "36")
assert role is ComponentRole.POST_QUANTUM_COMPONENT
assert kem.name == "ML-KEM-768"
assert kem.facts.nist_quantum_security_level == 3
record = catalog.nist_for(kem)
assert record is not None
assert record.specified_in == ("fips203",)
(rule,) = catalog.guidance_for(kem, "key-establish")
assert rule.timeline[0].status == "acceptable"
```

`nist_for` returns the shared family record or `None` for an unresolved
identity. `guidance_for` returns the rules for that algorithm and use, or
an empty tuple. Check each rule's dates, conditions and parameters before
applying it. The two bounds on a timeline phase are inclusive.

Use `evaluate` for a date and operation. Provide measured values for
constraints the identifier leaves open. The result retains the selected
rules, their citations and any remaining conditions.

```python
from datetime import date

scheme = catalog.algorithms_by_id["id-rsassa-pss"]
decision = catalog.evaluate(
    scheme, "verify", as_of=date(2028, 1, 1), parameters={"modulus_bits": 3072}
)
for rule in decision.rules:
    for citation in rule.sources:
        print(catalog.publications[citation.source].designation)
```

Omitting `modulus_bits` returns `insufficient-parameters`. The phase is
absent until one rule applies. For ML-DSA-44, `implementation_category`
also requires the observed strength of the approved random bit generator.

The same number can identify different algorithms. The first column below
is part of every lookup.

| Namespace | Value | Resolved identity |
| --- | --- | --- |
| `iana-dnssec.ds-digest` | 1 | SHA-1 |
| `iana-dane.matching-type` | 1 | SHA-256 |
| `iana-dnssec.algorithm` | 18 | ML-DSA-44 |
| `iana-tls.signature-scheme` | 0x0904 | ML-DSA-44 |
| `iana-jose.alg` | ML-DSA-44 | ML-DSA-44 |
| `iana-cose.alg` | -48 | ML-DSA-44 |

```python
parts = catalog.resolve_components(Protocol.DKIM, "dkim.signature", "ed25519-sha256")
assert [(role.value, a.name) for role, a in parts] == [
    ("authentication", "Ed25519"), ("digest", "SHA-256")
]
```

The email CBOM keeps both names on the signature component. A DKIM declaration
identifies the method. The verification result belongs to the individual message.
For SMTP, the [DANE association](cli/dns.md) identifies a digest,
while a peer match needs certificate evidence and validated DNS data.

In the [recorded IKEv2 session](../../tests/fixtures/ike-discovery/strongswan-v2.txt),
`ECP_384` appears in the selected proposal. QuReddy preserves `ecp384` in the
inventory and adds `P-384` and 192 bits of classical security to its CBOM
component. An identifier in a tool response alone leaves selection unconfirmed.

An SSH server can advertise `mlkem1024nistp384-sha384` in its key exchange
offer. The CBOM records the method as offered. Its `dependsOn` links point
to ECDH P-384, ML-KEM-1024 and SHA-384. The property
`qureddy:component.exchange_hash` identifies the SHA-384 reference.
The endpoint's `provides` list includes only independently observed assets.

```python
ssh = dict(catalog.resolve_components(Protocol.SSH, "iana-ssh.kex", "mlkem1024nistp384-sha384"))
tls = dict(catalog.resolve_components(Protocol.TLS, "iana-tls.supported-group", "4589"))
assert ssh.pop(ComponentRole.EXCHANGE_HASH).name == "SHA-384"
assert ssh == tls
```

[SSH](https://www.rfc-editor.org/rfc/rfc10042.html#section-2.3.2) specifies
the hash in the method name. [TLS](https://www.rfc-editor.org/rfc/rfc10024.html)
uses the same key exchange pair with the hash determined separately by the cipher suite.

- [`compile_catalog(definition)`](../../src/qureddy/core/crypto_catalog/compiler.py)
  builds an immutable snapshot from a [`CatalogDefinition`](../../src/qureddy/core/crypto_catalog/models.py).
  It rejects ambiguous identifiers, unresolved references and references
  to sources marked unverified. The receipt identifies the registry and
  version. Its SHA-256 covers the canonical definition by default.
  `published_bytes` records a digest supplied by the caller.
- [`snapshot.classify(protocol, namespace, value)`](../../src/qureddy/core/crypto_catalog/snapshot.py)
  applies the namespace’s case policy. An exact match returns the entry,
  component algorithm IDs and ratings. An unknown match keeps the original
  value and receipt without assigning ratings. See the [catalog examples](../../tests/test_crypto_catalog.py).
- [`ProbePlan.from_catalog`](../../src/qureddy/core/probe_plan.py) checks the
  catalog receipt and candidate IDs. `ProbeReceipt` requires a terminal
  entry for every candidate in plan order. A truncated plan records a
  budget reason and `not_attempted` entries. See the [receipt examples](../../tests/test_probe_plan.py).

These checks make no connections. For a CLI run, use the
[coverage receipts](json-schema.md#51-coverage-receipts) in `scan.json`.

### 4.1 Map protocol entries to OIDs and NIST rules

In snapshot `2027.01.01.2`, 250 protocol entries refer to 98 of the 142
algorithm identities. The table counts an entry in each coverage column
only if **every component** has the indicated field. A composite method
keeps the OIDs of its constituents on their individual components.

| Registry scope | Entries | Each component has one OID | Each component has a NIST reference |
| --- | ---: | ---: | ---: |
| TLS | 62 | 32 | 57 |
| IKE | 47 | 18 | 45 |
| COSE | 44 | 35 | 44 |
| JOSE | 31 | 24 | 31 |
| X.509 | 29 | 20 | 27 |
| SSH | 20 | 13 | 17 |
| DNSSEC | 12 | 6 | 12 |
| DKIM | 3 | 1 | 3 |
| DANE | 2 | 2 | 2 |
| Total | 250 | 151 | 238 |

These counts describe the packaged registry. Runtime coverage depends
on what a scanner records. A NIST reference points to usage rules.
Applying a rule requires the operation, date and any required parameters.
For example, `tls-supported-group.4588` has a reference for ML-KEM-768.
The X25519 component has its own OID and lacks a NIST reference in this
snapshot. The ML-KEM decision applies only to that component.

**Trace an SSH offer.** The [IANA SSH registry](https://www.iana.org/assignments/ssh-parameters/ssh-parameters.xhtml)
separates encryption and MAC names. QuReddy uses the name-list where
the server advertised the algorithm to choose the lookup namespace.

| Offered name | Lookup | CBOM role | Algorithm OID |
| --- | --- | --- | --- |
| `aes128-cbc` | `iana-ssh.cipher` · `aes128-cbc` | `confidentiality` | `2.16.840.1.101.3.4.1.2` |
| `hmac-sha2-256-etm@openssh.com` | `iana-ssh.mac` · `hmac-sha2-256` | `integrity` | `1.2.840.113549.2.9` |

The OpenSSH suffix identifies encrypt-then-MAC ordering. The CBOM keeps
the full name and the `offered` observation. The OID describes the
underlying [MAC](https://www.rfc-editor.org/rfc/rfc6668.html#section-2).
Inspect the algorithm, role and NIST record in a saved SSH inventory.

```sh
jq -r '.components[] as $c | $c.properties[]?
  | select(.name == "breachsafe:nist.guidance")
  | (.value | fromjson) as $g
  | [$c.name, $c.cryptoProperties.oid, $g.role, $g.algorithm_id, $g.record_id]
  | @tsv' scan.cdx.json
```

## 5. Refresh the signed catalog

Maintainers can import a reviewed snapshot before building a new package.
Ordinary builds and scans use the [checked-in JSON](../../src/qureddy/data/breachsafe-crypto-registry.json)
offline. Only a refresh needs the bundle, trusted key and approved commit.

From an authenticated channel independent of the bundle, obtain the signer’s
ML-DSA-87 public key in PEM format and the approved 40-character lowercase
Git commit ID for the catalog. Keep the key outside the bundle. Set
`TRUSTED_KEY` to its path, `APPROVED_COMMIT` to the full ID and `BUNDLE`
to the directory containing these four files.

```text
SHA512SUMS
SHA512SUMS.mldsa87.sig
breachsafe-catalog-<approved-commit>.tar.gz
breachsafe-crypto-registry.json
```

Run from the QuReddy checkout with `just` and `uv` installed.

```sh
just catalog-build "$BUNDLE" "$TRUSTED_KEY" "$APPROVED_COMMIT"
```

The [importer](../../scripts/import_crypto_catalog.py) verifies the signature
over the exact `SHA512SUMS` bytes with context `breachsafe-catalog-snapshot-v1`.
It hashes the archive without extracting it and compares the two manifest lines
in order. Each line contains a lowercase SHA-512 digest, two spaces, the
filename and a newline. The archive comes first and the registry second.

The importer requires `registry_id` to be `breachsafe.crypto`. The reader accepts
`schema_version` equal to the string `"1"` and validates `$schema` against
`https://breachsafe.io/schemas/breachsafe-crypto-registry.v1.schema.json`.
The separate `registry_version`
identifies the data snapshot. Each protocol assignment requires a source
and locator. The compiler checks three digests before replacing the JSON
atomically. The first covers identities, aliases and facts. The second
covers protocol assignments, role and algorithm ID pairs, and any
`breachsafe_policy` on each entry. The
third covers NIST records, the source digest and each algorithm's selection
of parameter values and usage rules. A valid signature on a document that assigns IKEv2 group 36 to
ML-KEM-512 still fails the second check. For an intentional mapping change,
review the publisher evidence and update the reader with its registry. An import failure
leaves the previous file in place and stops the build. On success, record
the printed version, approved commit and SHA-256 of the installed bytes.
The recipe then runs `uv build`. Review the JSON diff before committing.
