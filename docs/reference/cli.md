<!--
SPDX-FileCopyrightText: 2026 BreachSAFE
SPDX-License-Identifier: LicenseRef-QuReddy-1.0
-->

# CLI reference

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [Reference](README.md)

Choose a command by input. For live examples, substitute a system you
have permission to assess. Offline examples use files from the repository root.

| Input | Command | What the report covers |
| --- | --- | --- |
| Mail domain or DNS snapshot | [`scan dns`](cli/dns.md) | Direct publications, DNSSEC and SMTP TLSA |
| Domain, SMTP server, inbox, message or receipt | [`scan email`](cli/email.md) | The policy, connection, signature or delivery selected by the input |
| Local PEM, DER or certificate directory | [`scan cert`](cli/cert.md) | Certificate inventory or a grade for a single certificate |
| SSH or SFTP endpoint | [`scan ssh`](cli/ssh.md) | Algorithms offered before login |
| TLS or STARTTLS listener | [`scan tls`](cli/tls.md) | Negotiated parameters, accepted alternatives and certificates |
| IKE gateway | [`scan ike`](cli/ike.md) | Discovery replies and confirmed IKEv1 exposure |
| Public wallet address | [`scan wallet`](cli/wallet.md) | Account evidence and provider connections |
| Local directory | [`scan dir`](cli/artifacts.md#directory-input) | CycloneDX inventory of files |
| OCI image | [`scan image`](cli/artifacts.md#image-reference-and-access) | CycloneDX inventory of packaged files |

[Save a report](cli/output.md#choose-a-destination) · [Check an exit code](cli/diagnostics.md#process-status) ·
[Inspect local tools](cli/capabilities.md) · [Find a setting](cli/environment.md)

## Contents

1. [Root command](#root-command)
2. [Help and version](#help-and-version)
3. [`qureddy scan`](#qureddy-scan)
4. [Shared scan options](#shared-scan-options)
5. [Target syntax](#target-syntax)
6. [Reports and diagnostics](#reports-and-diagnostics)

## Root command

```text
qureddy [OPTIONS] COMMAND [ARGS]...
```

## Help and version

```sh
qureddy --version
qureddy --help
qureddy scan --help
qureddy scan dns --help
```

| Option or command | Result |
| --- | --- |
| `-V`, `--version` | Print the product name, version and repository URL on one line. Place the flag before the command. |
| `-h`, `--help` | Help at the current command level |
| `qureddy help` | Root help |
| `--email` | As the first argument, forwards the rest to [`scan email`](cli/email.md) |
| `--show-completion`, `--install-completion` | Print or install shell completion. Root help hides these options. |

## `qureddy scan`

```text
qureddy scan COMMAND [OPTIONS] INPUT
```

## Shared scan options

The seven native commands are `cert`, `dns`, `email`, `ssh`, `tls`, `ike`
and `wallet`. Put options after the command name. The two Theia commands,
[`dir`](cli/artifacts.md#directory-input) and [`image`](cli/artifacts.md#image-reference-and-access), have
their own options.

| Option | Applies to | Effect |
| --- | --- | --- |
| `--format FORMAT` | All native scans | Repeat for [multiple files](cli/output.md#choose-a-destination) from one scan |
| `-o`, `--output PATH` | All native scans | Save the selected formats |
| `--output-dir DIR` | All native scans | Write the [standard bundle](cli/output.md#standard-bundle), extras and manifest |
| `--theme white` or `--theme black` | All native scans | Select the [HTML and PDF theme](../reports/html-and-pdf.md#2-generate-the-report-locally). Default `white`. |
| `-v`, `-vv`, `-vvv` | All native scans | Increase [verbosity](cli/diagnostics.md#verbosity-and-diagnostics) |
| `--compact` | Native except `wallet` | Minify JSON or CBOM |
| `--deterministic` | Native except `wallet` | Omit per-run CBOM identity and timing |
| `--min-severity LEVEL` | Native except `wallet` | Filter standalone Rich findings |
| `--json-logs`, `-q`, `--quiet` | `cert`, `ssh`, `tls`, `ike` | Format or suppress diagnostics |
| `--log PATH` | `tls` | Capture the run's logs in a file |

## Target syntax

For TLS, SSH and IKE, use a host with an optional port or an accepted URL
scheme. Bracket IPv6 addresses with a port. Omit credentials, paths,
query strings and fragments. A foreign scheme fails before collection.

[TLS targets](cli/tls.md#target-syntax) · [SSH targets](cli/ssh.md#target-syntax) · [IKE targets](cli/ike.md#target-syntax)

## Reports and diagnostics

| Task | Reference |
| --- | --- |
| Select formats and verify a bundle | [Files and destinations](cli/output.md) |
| Set a theme or install a converter | [HTML and PDF](../reports/html-and-pdf.md#2-generate-the-report-locally) |
| Import findings or correlate events | [CSV, Nuclei, SARIF and OCSF](../reports/trace-a-finding.md#how-findings-appear-in-each-export) |
| Separate reports from diagnostics | [Streams, logging and exit codes](cli/diagnostics.md) |
| Set paths, providers or credentials | [Environment variables](cli/environment.md) |

[Installation](../getting-started/install.md) · [Scanner coverage](scan-scope.md) · [Failure categories](failure-categories.md)
