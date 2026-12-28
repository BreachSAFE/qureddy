# TLS service profiles

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

[![Diátaxis reference](https://img.shields.io/badge/Di%C3%A1taxis-reference-1f6feb?style=flat-square)](https://diataxis.fr/reference/)

QuReddy supports direct TLS and 14 explicit upgrade modes. Jump to the
[recorded STARTTLS results](#31-recorded-starttls-results) to compare
TLS versions and QuScores from saved reports.

## Contents

1. [Scope](#1-scope)
2. [Profile model](#2-profile-model)
3. [Profile catalog](#3-profile-catalog)
   - [3.1 Recorded STARTTLS results](#31-recorded-starttls-results)
   - [3.2 PostgreSQL comparison](#32-postgresql-comparison)
   - [3.3 SMTP handshake](#33-smtp-handshake)
4. [Evidence contract](#4-evidence-contract)
5. [Source requirements](#5-source-requirements)
6. [Execution boundary](#6-execution-boundary)
7. [Failure and coverage states](#7-failure-and-coverage-states)
8. [Application integration](#8-application-integration)
9. [Verification requirements](#9-verification-requirements)
10. [Related references](#10-related-references)

## 1. Scope

Direct TLS starts with a TLS handshake. STARTTLS begins with an application
protocol exchange that upgrades the connection to TLS. Select the mode
explicitly. For example, use `postgres` when the database expects a
PostgreSQL SSLRequest before the TLS handshake.

```mermaid
flowchart TD
    accTitle: Choosing direct TLS or a PostgreSQL upgrade
    accDescr: Direct TLS starts the handshake immediately. With the postgres upgrade mode, the server must first accept an SSLRequest. A refusal stops the upgrade before the TLS handshake.
    Connection["TCP connection"]:::focus --> Mode{"Selected mode"}
    Mode -->|Direct TLS| Handshake["TLS handshake"]:::result
    Mode -->|"--starttls postgres"| Request["Send SSLRequest"]
    Request --> Reply{"Server accepts TLS?"}
    Reply -->|Yes| Handshake
    Reply -->|No| Refused["Upgrade refused"]
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

QuReddy records the host, port, SNI and upgrade mode in `ScanTarget`.
The report separates the client's capabilities from the protocol, cipher
suite and key exchange observed on the connection.

## 2. Profile model

The profile catalog is immutable and versioned. It contains declarative
connection rules; it does not contain socket state machines or protocol codecs.

```python
class TLSProfileRef(BaseModel):
    id: str
    version: str


class TLSConnectionProfile(BaseModel):
    id: str
    transport: Literal["tcp"]
    upgrade: Literal["direct", "starttls"]
    openssl_starttls_mode: str | None
    accepts_application_identity: bool
    application_identity_label: str | None
    allows_sni: bool
    certificate_policy: str
```

`ScanTarget` must remain backward compatible. Omitting a profile selects the
existing direct-TLS behavior.

The selected mode is recorded in the canonical target and every output projection
so QuReddy App can distinguish, for example, LDAP StartTLS on port 389 from direct
LDAPS on port 636.

## 3. Profile catalog

The catalog describes each connection path. The [CLI values](#31-recorded-starttls-results)
select explicit upgrades. Direct TLS services use the default connection path.

| Profile | TLS entry path | Application identity | Evidence boundary |
| --- | --- | --- | --- |
| `direct` | TLS from the first application byte | none | Direct TLS negotiation and certificates |
| `postgresql` | PostgreSQL SSLRequest, then TLS | none | Upgrade outcome and TLS evidence |
| `postgresql-direct` | Direct TLS | none | Direct TLS evidence; no PostgreSQL inference from the port |
| `mysql` | MySQL capability exchange, then CLIENT_SSL | none | Upgrade outcome and TLS evidence |
| `mariadb` | OpenSSL `mysql` mode | none | Requires independent MariaDB live validation |
| `openldap` | LDAP StartTLS ExtendedRequest | none | Upgrade outcome and TLS evidence |
| `ldaps` | Direct TLS | none | Direct TLS evidence on an LDAPS deployment |
| `smtp` | EHLO, then STARTTLS | EHLO identity | SMTP upgrade and TLS evidence |
| `imap` | IMAP greeting, then STARTTLS | none | IMAP upgrade and TLS evidence |
| `pop3` | POP3 greeting, then STLS | none | POP3 upgrade and TLS evidence |
| `ftp` | FTP `AUTH TLS` | none | Explicit control-channel upgrade |
| `ftps` | Direct TLS | none | Implicit TLS; not an FTP STARTTLS exchange |
| `xmpp` | Client-to-server XML stream, then STARTTLS | XMPP stream domain | Client stream and TLS evidence |
| `xmpp-server` | Server-to-server XML stream, then STARTTLS | XMPP federation domain | Federation stream and TLS evidence |
| `lmtp` | LHLO, then STARTTLS | LHLO identity | LMTP upgrade and TLS evidence |
| `nntp` | NNTP greeting, then STARTTLS | none | NNTP upgrade and TLS evidence |
| `sieve` | ManageSieve greeting, then STARTTLS | none | Sieve upgrade and TLS evidence |
| `irc` | IRC STARTTLS exchange | implementation-specific | Upgrade and handshake evidence |
| `telnet` | Telnet TLS option | implementation-specific | Upgrade and handshake evidence |

`postgresql` means the explicit PostgreSQL upgrade profile. A deployment that
starts TLS immediately uses `postgresql-direct` or the existing `direct` profile.
The CLI spelling for the explicit upgrade mode is `--starttls postgres`.
`ftp` and `ftps` are intentionally separate because explicit `AUTH TLS` and
implicit TLS have different pre-handshake behavior.

### 3.1 Recorded STARTTLS results

Each row comes from a completed QuReddy assessment saved as a CycloneDX
CBOM. The TLS column lists the versions recorded for that endpoint. The
grade belongs to the endpoint and its configuration.

| `--starttls` | Evidence | TLS versions | QuScore |
| --- | --- | --- | --- |
| `smtp` | Saved service report | 1.0, 1.1, 1.2, 1.3 | **725 (B)** |
| `lmtp` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `imap` | Saved service report | 1.2, 1.3 | **610 (C)** |
| `pop3` | Saved service report | 1.2, 1.3 | **610 (C)** |
| `sieve` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `nntp` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `postgres` | Development database | 1.3 | **799 (A)** |
| `mysql` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `xmpp` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `xmpp-server` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `irc` | Loopback fixture | 1.2, 1.3 | **775 (A)** |
| `ftp` | Saved service report | 1.2, 1.3 | **635 (C)** |
| `ldap` | Saved service report | 1.2, 1.3 | **695 (C)** |
| `telnet` | Loopback fixture | 1.2, 1.3 | **775 (A)** |

Eight loopback fixtures recorded the same TLS versions and grade under
QuReddy 0.9.41. The six service reports used QuReddy 0.10.3. Each row
shows the original grade stored in the CBOM.

The CBOM stores the mode in `qureddy:target.starttls_mode`, the score in
`qureddy:scan.quscore` and the grade in `qureddy:scan.quscore_rating`.
Read the TLS versions from the protocol components.

### 3.2 PostgreSQL comparison

We added `X25519MLKEM768` to [`ssl_groups`](https://www.postgresql.org/docs/current/runtime-config-connection.html#GUC-SSL-GROUPS)
in a separate PostgreSQL 19 lab. The same QuReddy build measured the
same listener twice. TLS 1.3, `TLS_AES_256_GCM_SHA384` and the ML-DSA-87
certificate stayed the same.

| Before · X25519 | After · X25519MLKEM768 |
| --- | --- |
| [![QuScore 590 D before the change](../images/postgres-before.png)](../images/postgres-before.png) | [![QuScore 675 C after the change](../images/postgres-after.png)](../images/postgres-after.png) |

| Scoring factor | Before | After |
| --- | ---: | ---: |
| Base | 300 | 300 |
| Key exchange | 40 | 125 |
| TLS version | 140 | 140 |
| Cipher suite | 110 | 110 |
| Certificate | 0 | 0 |
| **QuScore** | **590 (D)** | **675 (C)** |

Both runs saved the same certificate. The scoring output reported
`Leaf certificate signature unavailable` in both runs and awarded zero
certificate points. The entire 85-point change came from key exchange.

### 3.3 SMTP handshake

An SMTP connection to `smtp.gmail.com:587` produced this OpenSSL output. It verifies the TLS upgrade and
server identity. The SMTP grade in §3.1 comes from a separate QuReddy report.

```text
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=smtp.gmail.com
Verification: OK
Verified peername: smtp.gmail.com
Negotiated TLS1.3 group: X25519MLKEM768
```

## 4. Evidence contract

Every profile produces the same canonical `ScanResult` shape. Profile-specific
facts are observations attached to the shared result.

The result records, when available:

- target and selected profile;
- local OpenSSL path, version, and capability output;
- application upgrade requested and observed;
- SNI and application identity values, kept as separate fields;
- selected TLS version, group, cipher suite, signature, and certificates;
- attempt number, timeout, duration, and failure category;
- evidence references and output provenance.

An OpenSSL nonzero exit is not, by itself, proof that a server refused STARTTLS.
The evaluator must distinguish an explicit refusal, an unavailable local mode,
an ambiguous diagnostic, a timeout, and no response.

CBOM output records observed cryptographic assets. It does not claim that the
application authenticated successfully or that a database, mail system, or
directory is secure.

## 5. Source requirements

Each supported profile requires an immutable source record containing the source
URI, document revision, retrieval date, SHA-256, license status, and exact
section anchors.

| Profile family | Primary source |
| --- | --- |
| SMTP | RFC 3207 |
| IMAP and POP3 | RFC 2595 plus the base protocol specification |
| FTP | RFC 4217 |
| XMPP | RFC 6120 and applicable federation requirements |
| LDAP | RFC 4511, section 4.14 |
| LMTP | RFC 2033 plus its TLS semantics |
| NNTP | RFC 4642 |
| ManageSieve | RFC 5804 |
| Implicit mail TLS | RFC 8314 where cited |
| PostgreSQL | Versioned PostgreSQL protocol and TLS documentation |
| MySQL | Versioned Oracle MySQL protocol and TLS documentation |
| MariaDB | Versioned MariaDB documentation, independently |
| IRC | Specification or maintained implementation for the tested server |
| Telnet | Applicable TLS option specification plus OpenSSL source behavior |

OpenSSL `s_client(1)` is the source for the pinned executable's `-starttls`,
`-name`, `-servername`, `-showcerts`, and `-quic` behavior. Artifact help proves
local capability. It does not prove endpoint interoperability.

The source-corpus custody requirements and claim dictionary are tracked in
[#577](https://github.com/BreachSAFE/qureddy/issues/577). Until the corpus is
committed or represented by immutable metadata, line references to a local
standards checkout remain unverified.

## 6. Execution boundary

OpenSSL owns the application upgrade for modes it implements. QuReddy owns
target validation, profile validation, bounded process execution, evidence
normalization, evaluation, and output projection.

```text
TLS profile
  -> shared OpenSSL argument builder
  -> TLS 1.3 probes
  -> legacy protocol probes
  -> certificate probe
  -> shared evaluator
  -> one ScanResult
  -> Rich | JSON | JSONL | CBOM
```

The optional [OpenSSL 1.0.2 helper](https://docs.openssl.org/1.0.2/man1/s_client/#options)
accepts SMTP, POP3, IMAP, FTP and XMPP upgrades. An XMPP profile with SNI
also needs `-xmpphost`, which that helper lacks. Unsupported profiles receive
one `not_run` coverage receipt for the helper. Its reason is
`starttls_unsupported_by_runtime` or `xmpphost_unsupported_by_runtime`.
When the helper is unsupported, unavailable or explicitly skipped, one
`not_testable` observation records the gap without claiming a protocol version
or a timeout. STARTTLS has no native fallback, so incomplete coverage earns
no clean legacy bonus. The primary runtime still handles the requested upgrade.

The argument builder must be the only production location that adds
`-starttls`, `-name`, or `-servername`. Profile branches must not construct
their own subprocess commands.

**Decision for [#710](https://github.com/BreachSAFE/qureddy/issues/710).**
The OpenSSL subprocess owns each STARTTLS upgrade as specified by
[#578](https://github.com/BreachSAFE/qureddy/issues/578) and
[#590](https://github.com/BreachSAFE/qureddy/issues/590).
The direct TLS selector in [#700](https://github.com/BreachSAFE/qureddy/issues/700)
cannot reuse that subprocess's upgraded socket. QuReddy never sends a direct
TLS ClientHello to the plaintext service as a fallback.

For every STARTTLS mode, the `tls.native_excluded_suites` coverage entry
reports `not_run` with reason `native_selector_requires_direct_tls`.
This receipt describes a local limitation. It says nothing about which suites the
peer accepts. An OpenSSL result retains its own scope and evidence independently.
Direct TLS keeps its existing coverage. A future transport provider would need
a fresh upgraded stream for each attempt and separate acceptance evidence.

TDS/MSSQL is outside this boundary because OpenSSL has no TDS STARTTLS mode.
It requires a separate, explicitly scoped `PRELOGIN` adapter tracked by
[#581](https://github.com/BreachSAFE/qureddy/issues/581).

## 7. Failure and coverage states

Profile support is not inferred from a successful TCP connection or a port.

| State | Meaning |
| --- | --- |
| `accepted` | A real configured service reached the TLS handshake through the requested profile |
| `upgrade_refused` | The service explicitly refused the requested transition |
| `unavailable` | The local OpenSSL artifact lacks the requested mode |
| `unknown` | Timeout, filtering, incomplete diagnostics, or ambiguous behavior |
| `not_tested` | The profile is cataloged but no attempt was scheduled |
| `conflicting` | Artifact, source, and live behavior disagree |

The scanner must not convert `unknown`, `unavailable`, or `not_tested` into a
favorable security result. A profile that succeeds in direct TLS says nothing
about its STARTTLS counterpart.

## 8. Application integration

QuReddy App can expose profiles as tabs under its TLS section without creating
separate scanner implementations:

```text
TLS
├── Direct TLS
├── PostgreSQL
├── MySQL
├── MariaDB
├── OpenLDAP StartTLS
├── LDAPS
├── SMTP
├── IMAP
├── POP3
├── FTP AUTH TLS
└── FTPS
```

Each tab supplies a profile identifier and renders the same result contract.
The application must not infer a profile from the port or silently retry a
different acquisition mode.

## 9. Verification requirements

Before a profile is advertised as supported, its issue must provide:

1. the pinned OpenSSL path, version, digest, and mode capability;
2. a real configured server implementation and version;
3. a successful live upgrade through the installed wheel and container;
4. an explicit refusal or unavailable case;
5. separate SNI and application-identity checks where applicable;
6. timeout and malformed-diagnostic handling;
7. identical evidence identifiers across Rich, JSON, JSONL, and CBOM;
8. documentation and link checks.

The [saved reports](#31-recorded-starttls-results) document successful
upgrades. Track refusal handling, client compatibility and coverage across
server implementations separately in [#590](https://github.com/BreachSAFE/qureddy/issues/590).

## 10. Related references

- [CLI reference](cli.md)
- [JSON output reference](json-schema.md)
- [CBOM reference](cbom.md)
- [Scanner contract](scan-contract.md)
- [STARTTLS source and provenance issue #577](https://github.com/BreachSAFE/qureddy/issues/577)
- [Shared OpenSSL execution issue #578](https://github.com/BreachSAFE/qureddy/issues/578)
- [Service reachability milestone #590](https://github.com/BreachSAFE/qureddy/issues/590)
- [TDS/MSSQL issue #581](https://github.com/BreachSAFE/qureddy/issues/581)
