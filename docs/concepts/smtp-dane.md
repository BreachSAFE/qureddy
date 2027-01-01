<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# SMTP routes and DANE

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Concepts](README.md)

A secure MX answer lists two mail exchangers. The first has a usable,
authenticated TLSA record. The lookup for the backup times out. The
domain’s DANE score stays open because a sender could use either route.
If the resolver instead returns authenticated proof that the backup has
no TLSA record, the domain earns zero DANE units.

## Contents

1. [Reading SMTP DANE coverage](#reading-smtp-dane-coverage)
2. [Select the route from MX](#select-the-route-from-mx)
3. [Check the TLSA association](#check-the-tlsa-association)
4. [Calculate the association data](#calculate-the-association-data)
5. [Decide the DANE contribution](#decide-the-dane-contribution)
6. [Two exchangers and one timeout](#two-exchangers-and-one-timeout)

## Reading SMTP DANE coverage

An MX record directs a sender to a receiving mail server. A TLSA record
identifies a certificate or key the sender can trust there. **DNS-Based
Authentication of Named Entities (DANE)** relies on [DNSSEC](dnssec.md#how-dnssec-authenticates-mail-routes)
to authenticate both answers. A valid TLSA record for the wrong destination
cannot establish the domain’s choice of gateway.

A domain scan checks both publications. To verify a match, obtain the
[certificate the gateway presented](../masterclasses/dns-security.md#when-an-a-mail-route-fails-authentication).
A lookup of `_25._tcp.mx.qureddy.test` sends a DNS question. The `25` in
that name identifies the service. An SMTP connection requires an explicit
[server and port](../reference/cli/smtp.md#smtp-server-targets).

## Select the route from MX

| MX result | TLSA questions | Effect on standalone DANE |
| --- | --- | --- |
| One or more exchangers | `_25._tcp.<mx-host>` for each eligible host, up to eight | Check trust on the MX selection and all expected routes. |
| `nodata` | `_25._tcp.<domain>` | Evaluate the implicit route. |
| Null MX (`0 .`) | None | Inapplicable. The grade stays open. |
| Missing observation, error, unusable reply, NXDOMAIN or malformed MX | None selected | Route unknown. |

For ordinary names, a route can belong to a third-party provider. For a
lab zone, the resolver's scope limits the eligible names. The MX projection
keeps a digest for every expected owner, including those beyond the query
limit. Eight good replies for nine expected owners leave a gap.

## Check the TLSA association

A usable SMTP association in this profile has all three fields below.
Read the three numbers from left to right, then compare the association
data that follows them.

| TLSA field | Accepted values |
| --- | --- |
| Usage | `2` (DANE trust anchor) or `3` (DANE end entity) |
| Selector | `0` (certificate) or `1` (subject public key information) |
| Matching type | `1` (SHA-256) or `2` (SHA-512), with a digest of the matching length |

Usage `3` binds the gateway’s own certificate or key. Usage `2` identifies
a trust anchor against which the sender must verify a certificate path.
A shared TLSA record behind a CNAME retains the selected MX host as the
reference name. See [RFC 7672 §2.2](https://www.rfc-editor.org/rfc/rfc7672.html#section-2.2),
[§3.1](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.1) and the
[IANA matching types](https://www.iana.org/assignments/dane-parameters/dane-parameters.xhtml#matching-types).

## Calculate the association data

**Why does a certificate viewer show a different fingerprint?** Compare
two SHA-256 digests of the [same test certificate](../../tests/fixtures/certs/self_signed.pem).
From the repository root, use OpenSSL to extract the public key information
and then the whole certificate. Both commands hash the binary DER encoding.

```sh
cert=tests/fixtures/certs/self_signed.pem
openssl x509 -in "$cert" -noout -pubkey |
  openssl pkey -pubin -outform DER | openssl dgst -sha256
openssl x509 -in "$cert" -outform DER | openssl dgst -sha256
```

The first command computes the `3 1 1` association for the public key
information. The second computes `3 0 1` for the entire leaf. Put the
three fields before each digest to get the corresponding TLSA data.

```text
3 1 1 dc5008a5f1bde8556a6ca90defbbb359567571f2dfb39a61d770e61262068403
3 0 1 dcf3c241e2a6a739705750bb8c6f8dbc4a9a6ccd7ee80655e7a0d6af2aeff38a
```

The middle field changes the input. A renewed certificate with identical
public key information keeps the first digest. A new serial number alone
changes the second. This exercise computes associations locally. It makes
no claim about a live gateway.

For a real `3 1 1` comparison, use the leaf from that gateway’s STARTTLS
handshake. Compare all 32 bytes with the authenticated `3 1 1` digests
for that destination. One match suffices within that set. If none match
and these are the only usable associations, a DANE sender must withhold
delivery through that server. [Plan the overlap before changing keys](../masterclasses/dns-security.md#rotate-a-gateway-key-without-delaying-mail).

See [RFC 6698 §2.1](https://www.rfc-editor.org/rfc/rfc6698.html#section-2.1)
and [RFC 7672 §3.2](https://www.rfc-editor.org/rfc/rfc7672.html#section-3.2).

## Decide the DANE contribution

Read the MX decision first. Then check the expected owners in that MX
observation against the TLSA responses. These outcomes apply to `scan dns`.

| Live evidence | DANE units | Reason |
| --- | ---: | --- |
| Proven insecure MX selection with routes | 0 | The route itself lacks authenticated selection. |
| Secure MX, one secure TLSA denial, another route unresolved | Gap | The denial describes only one host. |
| Secure MX, every route resolved with a trust decision, at least one route lacks an authenticated usable association | 0 | The check completed and the full publication condition failed. |
| Secure MX, at least one usable authenticated association on every route | 125 | All expected routes qualify. |
| TLSA answer with indeterminate trust on an otherwise secure route | Gap | The collector recorded an answer and left its authenticity open. |

## Two exchangers and one timeout

For the two exchangers above, first confirm that the MX selection is
secure. Then check the TLSA response for the backup route. A timeout
calls for a repeat lookup. Authenticated NODATA calls for a review of
the backup’s TLSA publication. When both routes have usable authenticated
associations, the domain earns all 125 units.

To decide whether the backup can accept a delivery under DANE, compare
its presented certificate or key with the association. The
[gateway exercise](../masterclasses/dns-security.md#when-an-a-mail-route-fails-authentication)
shows how a domain can earn full credit and still fail that comparison.

[DNS evidence](dns-evidence.md) · [DNS policy score](dns-score.md#standalone-dns-scoring-budget) · [SMTP connection](../reference/cli/smtp.md#smtp-server-targets)
