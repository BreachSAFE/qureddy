# Choose a scan by target

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

Use **TLS**, **SSH** or **IKE** to inspect a running service. For mail, choose **DNS** to verify published policy and **email** to inspect a gateway, message or delivery. To check what you ship, start with a certificate, directory or container image.

## Contents

1. [Services and gateways](#services-and-gateways)
2. [DNS and email](#dns-and-email)
3. [Certificates, wallets and files](#certificates-wallets-and-files)
4. [Choose a report](#choose-a-report)

## Services and gateways

| Question | Guide | Evidence to inspect |
| --- | --- | --- |
| What protects an HTTPS session? | [TLS](tls.md) · [IP with a specific server name](tls-sni.md) | Selected group, cipher suite and certificate chain |
| Can a cleartext service upgrade to TLS? | [STARTTLS](tls.md#3-scan-a-starttls-endpoint) · [PostgreSQL comparison](../reference/starttls-profiles.md#32-postgresql-comparison) | Protocol upgrade and negotiated group |
| What does an SSH server offer before login? | [SSH and SFTP](ssh.md) | Key exchanges, host keys, ciphers and MACs |
| Did a VPN gateway respond to IKEv1? | [IKE](ike.md) · [IPsec masterclass](../masterclasses/ike.md) | Accepted proposals, rejections and unanswered probes |

[![Choose among seven native scans and two file inventory commands.](../diagrams/guides/choose-a-scan.svg)](../diagrams/guides/choose-a-scan.svg)

## DNS and email

1. **Find the published route.** [Scan the mail domain](dns.md) to identify its MX hosts and check DNSSEC and TLSA records.
2. **Verify the gateway.** [Check the SMTP endpoint](../reference/cli/smtp.md) and compare the certificate with the association for that host.
3. **Verify the message.** [Inspect a signature or delivery receipt](email.md) to distinguish the sender’s DKIM signature from the connection that carried the message.

Follow a gateway replacement in the [DNS security masterclass](../masterclasses/dns-security.md) or change a signed message in the [email security masterclass](../masterclasses/email-security.md).

## Certificates, wallets and files

| Input | Guide | What you can establish |
| --- | --- | --- |
| Public certificate | [Compare RSA and ML-DSA certificates](certificates.md) | Subject key, issuer signature, validity and usage |
| Public address | [Inspect a wallet address](wallet.md) | Address type and any public evidence the provider returned |
| Directory or container image | [Inventory packaged cryptography](files-and-images.md) | Which cryptographic files Theia identified and where they occur |

[Build two images and compare the certificates they contain](check-image-contents.md) to verify a replacement before release.

## Choose a report

[Read QuScore](../reports/quscore.md) to interpret an assessment, [trace a finding](../reports/trace-a-finding.md) to the source observation or [choose an export](../reports/README.md#choose-a-format) for another tool.

[Command reference](../reference/cli.md) · [Scanner scope](../reference/scan-scope.md) · [How the scanners work](../architecture/README.md)
