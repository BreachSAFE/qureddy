# CBOM blocker closure evidence

## Contents

1. [CBOM blocker closure evidence](#cbom-blocker-closure-evidence)
2. [Recorded live run](#recorded-run-on-2026-12-12)

This workstream targets CycloneDX 1.7.2 JSON, pinned to specification commit
`349314a9d7671d7d2ca5b711a725f49a73979da6`. The offline gate verifies the SHA-256
digest of every vendored schema before it validates a CBOM.

The source blocker list contains several names that are not legal CycloneDX
1.7.2 JSON fields. The closure contract therefore uses the official native
fields and keeps producer-specific rollups under the `qureddy:` property
namespace:

| Blocker | Closure evidence |
|---|---|
| #1166 | Hybrid KEX emits `algorithmProperties.primitive=kem` and NIST level 3. |
| #1167 | Observed TLS CertificateVerify schemes emit native `tlsSignatureSchemes`. |
| #1168 | Known curve values use official registry identifiers such as `nist/P-256`; TLS group names remain `tlsGroups` strings. |
| #952 | Signature schemes that encode a known curve carry classical strength in bits. Unknown key size is not fabricated. |
| #887 | Protocols use the legal 1.7.2 `protocolProperties.cipherSuites` contract; `algorithmProperties` is not a protocol field in the official JSON schema. |
| #886 | Hybrid KEM assets retain the classical half strength (`X25519MLKEM768` emits 128 bits). |
| #885 | Symmetric cipher/MAC assets carry explicit CycloneDX level `0` when no NIST category applies. |
| #882 | Scan-level NIST categories and maximum are emitted as namespaced metadata properties. |
| #983 | Certificate components carry legal `algorithmProperties`; protocols carry native related algorithm refs; related public-key material retains its legal algorithm reference. |
| #965 | `scripts/cbom-schema-validator.py` validates pinned 1.7.2 schema bytes plus semantic invariants. |
| #798 | `tests/test_cbom_live_endpoints.py` executes opt-in network scans through the `qureddy` executable. |
| #641 | Finding hashes are stable, present in JSONL, and surfaced in CBOM annotation text and subject properties. |

Hermetic proof:

```text
uv run pytest -o addopts='' tests/test_cbom_conformance_blockers.py tests/conformance/test_final_bytes.py
uv run python scripts/cbom-schema-validator.py tests/conformance/fixtures/positive/p1-hybrid-tls.cbom.json
```

Live proof is run with the actual CLI, not a Python scanner call:

```text
uv run qureddy scan tls rc4.badssl.com --skip-legacy-openssl --format cbom --output /tmp/cbom-fix-proof/rc4.badssl.com.cdx.json --timeout 15 --quiet
uv run qureddy scan tls google.com --format cbom --output /tmp/cbom-fix-proof/google.com.cdx.json --timeout 15 --quiet
```

The final audit record includes each command's exit status, artifact SHA-256,
CycloneDX `specVersion`, schema-gate result, and representative CBOM fields.

## Recorded run on 2026-12-12

Recorded run:

| Target | CLI exit | Artifact SHA-256 | Gate | CBOM evidence |
|---|---:|---|---|---|
| `rc4.badssl.com` | 0 | `c55d7d74bebc4fdd009b39ec886cfc33e5598fade7c9b0b9ecc949d20119f788` | PASS | `specVersion=1.7`, 4 components, 6 annotations, legacy `RC4-SHA` suites linked to `crypto/algorithm/rc4-sha` |
| `google.com` | 0 | `f78f4fb6b6177382f9b708289a26202a9626e569fcbf0a4baf834f15bb046f15` | PASS | `specVersion=1.7`, 28 components, 12 annotations, hybrid `128/3`, native `tlsGroups` and `tlsSignatureSchemes=[ecdsa_secp256r1_sha256]` |
