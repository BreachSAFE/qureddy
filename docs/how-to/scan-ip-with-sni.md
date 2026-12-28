# Scan an IP target with a custom SNI

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Use Server Name Indication (SNI) to request a virtual host at a specific
IP address. For example, you can check a new load balancer before changing
the DNS record. The IP and port select the listener. The hostname tells the
listener which service you want.

## Contents

1. [Run the scan](#1-run-the-scan)
2. [Verify the normalized target](#2-verify-the-normalized-target)
3. [Inspect the OpenSSL arguments](#3-inspect-the-openssl-arguments)

## 1. Run the scan

Check the [TLS prerequisites](scan-tls.md#1-prerequisites). Replace the
documentation address and name with an authorized listener and its DNS
hostname. Supply only the name to `--sni`. Use a fresh output directory.

```sh
qureddy scan tls 192.0.2.10:443 --sni www.example.org --output-dir reports/sni
```

For IPv6 with a port, quote the bracketed target, for example
`"[2001:db8::10]:8443"`. A DNS target defaults to its own name.
For an IP target without an override, QuReddy leaves `target.sni` unset.
The listener may return a default certificate or reject the handshake.

## 2. Verify the normalized target

Save the [exit code](../reference/exit-codes.md) before inspecting the
report. If the scan produced JSON, use `jq` to check the request.

```sh
jq '.target | {host, port, sni}' reports/sni/scan.json
```

For the example above, expect `host` to be `192.0.2.10`, `port` to be
`443` and `sni` to be `www.example.org`. These fields describe the client
configuration. Check the returned certificate and handshake evidence to
see how the listener responded.

[![The target IP and port determine the connection destination. The DNS name supplies the server name argument. The handshake result and any certificate provide separate response evidence.](../diagrams/scanners/sni-routing.svg)](../diagrams/scanners/sni-routing.svg)

<details>
<summary>Distinguish a TLS request from its response</summary>

```mermaid
flowchart TD
    accTitle: Distinguish a TLS request from its response
    accDescr: The target IP and port determine the connection destination. The DNS name supplies the server name argument. The handshake result and any certificate provide separate response evidence.
    IP["IP and port"] --> Connect["-connect"]
    Name["DNS name"] --> SNI["-servername"]
    Connect --> Client["OpenSSL client"]:::focus
    SNI --> Client
    Client --> Reply["Handshake outcome and any certificate"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

## 3. Inspect the OpenSSL arguments

Open `reports/sni/scan.rich.txt` and find **Commands run**. Look for
`-connect 192.0.2.10:443` and `-servername www.example.org` in an
`openssl s_client` command. The trace shows the arguments QuReddy
supplied. To establish which name reached the server, check the
listener's TLS logs for the corresponding connection.

If you see `sni_required_or_wrong`, check the configured name and the
[reported failure category](../reference/failure-categories.md) before
retrying. The [TLS scan guide](scan-tls.md#5-read-the-verdict) explains
how to interpret the negotiated groups and coverage.
