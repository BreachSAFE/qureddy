# Install and troubleshoot QuReddy

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Install the `breachsafe-qureddy` distribution with Python 3.15 or newer. Use `pipx` for
the command line application or install into a managed virtual environment.
SSH scanning works without OpenSSL. TLS and certificate scanning require a separate OpenSSL
3.5.x LTS binary (minimum 3.5.8). IKE scanning requires a separate stock
`ike-scan` executable.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [Install with pipx](#2-install-with-pipx)
3. [Install on macOS](#3-install-on-macos)
4. [Install on Linux](#4-install-on-linux)
5. [Install on Windows](#5-install-on-windows)
6. [Install in a virtual environment](#6-install-in-a-virtual-environment)
7. [Select OpenSSL for TLS](#7-select-openssl-for-tls)
8. [Verify the installation](#8-verify-the-installation)
9. [Upgrade or uninstall](#9-upgrade-or-uninstall)
10. [Troubleshooting](#10-troubleshooting)
11. [Related documentation](#11-related-documentation)

## 1. Prerequisites

QuReddy requires:

- Python `>=3.15`
- macOS, Linux, or Windows
- network reachability for remote targets
- OpenSSL 3.5.x LTS for `scan tls`
- OpenSSL for `scan cert`. The [Docker example](../../README.md#34-offline-ml-dsa-87-example) includes the runtime.
- stock `ike-scan` for `scan ike` only

Check Python before installing:

```bash
python3.15 --version
```

On Windows PowerShell, use the Python launcher:

```powershell
py -3.15 --version
```

### Verify a signed source archive

Start in an empty directory with GitHub CLI, Cosign and `shasum`.
[QuReddy 0.12.1](https://github.com/BreachSAFE/qureddy/releases/tag/v0.12.1)
was signed manually. Verify the public key against the fingerprint in
the annotated tag (`git tag -n10 -l v0.12.1` in a clone with tags)
before trusting the signatures. Use Bash or Zsh for these checks.

```bash
(
  set -eu
  gh release download v0.12.1 --repo BreachSAFE/qureddy \
    --pattern 'breachsafe_qureddy-0.12.1*' --pattern 'qureddy-0.12.1-cosign.pub' \
    --pattern 'qureddy-0.12.1-image-digest.txt' --pattern 'SHA256SUMS*'
  pubfile=qureddy-0.12.1-cosign.pub
  echo "0a65a9c2088364bd9f4a7a792092327cae48831e873c70288ba00dbe37acf555  $pubfile" | shasum -a 256 -c -
  cosign verify-blob --key "$pubfile" --bundle SHA256SUMS.sigstore SHA256SUMS
  for artifact in breachsafe_qureddy-0.12.1.tar.gz breachsafe_qureddy-0.12.1-py3-none-any.whl
  do
    cosign verify-blob --key "$pubfile" --bundle "$artifact.sigstore" "$artifact"
  done
)
```

Expect a successful key checksum and three verified signatures. Stop if
any check fails. To verify the image as well, check its digest file against
the signed manifest, then use Cosign on the immutable image reference.

```bash
digest_file=qureddy-0.12.1-image-digest.txt
grep '  qureddy-0\.12\.1-image-digest\.txt$' SHA256SUMS | shasum -a 256 -c - &&
  cosign verify --key qureddy-0.12.1-cosign.pub "docker.io/breachsafe/qureddy@$(cat "$digest_file")"
```

## 2. Install with pipx

Use the verified wheel from the previous section. The 0.12.1 wheel ships
on GitHub Releases. TestPyPI can offer older builds. The installer still
needs access to a Python package index for runtime dependencies.

Follow the [pipx installation guide](https://pipx.pypa.io/stable/how-to/install-pipx.html)
and run the following commands from the directory containing the wheel.

```bash
pipx ensurepath
pipx install --python python3.15 ./breachsafe_qureddy-0.12.1-py3-none-any.whl
qureddy --version
```

Open a new terminal if `qureddy` is not found after `pipx ensurepath`.

If `pipx` selects an older interpreter, specify Python 3.15 with
`--python python3.15` on macOS and Linux. On Windows, run `pipx` with
`py -3.15 -m pipx` as shown below.

## 3. Install on macOS

Homebrew can install Python and pipx:

```bash
brew install python@3.15 pipx
pipx ensurepath
```

Install the optional IKE collector tool separately when needed:

```bash
brew install ike-scan
ike-scan --version
```

From the directory containing the [verified wheel](#verify-a-signed-source-archive), run the install command.

```bash
pipx install --python "$(brew --prefix python@3.15)/bin/python3.15" ./breachsafe_qureddy-0.12.1-py3-none-any.whl
```

Do not select `/usr/bin/openssl`; current macOS systems expose LibreSSL at that
path, and QuReddy rejects LibreSSL for TLS scans.

Homebrew's `openssl@3.5` formula is a moving 3.5.x channel, not an exact patch
pin. If you use it, inspect the installed runtime before selecting it:

```bash
brew install openssl@3.5
QUREDDY_OPENSSL_CANDIDATE="$(brew --prefix openssl@3.5)/bin/openssl"
"$QUREDDY_OPENSSL_CANDIDATE" version
"$QUREDDY_OPENSSL_CANDIDATE" list -tls1_3 -tls-groups
```

Export the candidate only when the executable and any explicitly reported
`Library:` version is within the supported 3.5.x series (at least 3.5.8) and
the group list contains
`X25519MLKEM768`:

```bash
export QUREDDY_OPENSSL="$QUREDDY_OPENSSL_CANDIDATE"
```

If the formula has moved, use the repository's
[checksum-pinned OpenSSL source-build recipe](../../.github/actions/setup-openssl/action.yml)
or the [QuReddy container](docker.md); do not bypass the version gate.

## 4. Install on Linux

Install Python 3.15 and pipx from the distribution's supported package source.
Run these commands from the [verified wheel](#verify-a-signed-source-archive) directory.

```bash
pipx ensurepath
pipx install --python python3.15 ./breachsafe_qureddy-0.12.1-py3-none-any.whl
```

Distribution OpenSSL versions vary. Check the installed binary:

```bash
openssl version
openssl list -tls1_3 -tls-groups
```

If the executable or any explicitly reported linked-library version is not
within the supported 3.5.x series (or the group list does not contain
`X25519MLKEM768`), install a
supported OpenSSL 3.5.x LTS vendor build or use the repository's
[checksum-pinned OpenSSL source-build recipe](../../.github/actions/setup-openssl/action.yml)
against the [official OpenSSL source](https://openssl-library.org/source/).
Do not substitute a current or moving release. Record the resulting path in
`QUREDDY_OPENSSL`.

## 5. Install on Windows

Install Python 3.15, then open PowerShell in the [verified wheel](#verify-a-signed-source-archive) directory.

```powershell
py -3.15 -m pip install --user pipx
py -3.15 -m pipx ensurepath
py -3.15 -m pipx install --python 3.15 .\breachsafe_qureddy-0.12.1-py3-none-any.whl
qureddy --version
```

For TLS scans, install a trusted OpenSSL 3.5.x LTS Windows build (minimum
3.5.8). QuReddy
does not bundle or endorse a third party OpenSSL binary. Set the full path:

```powershell
$env:QUREDDY_OPENSSL = "C:\Path\To\OpenSSL\bin\openssl.exe"
& $env:QUREDDY_OPENSSL version
```

SSH scans do not need this step.

## 6. Install in a virtual environment

Start in the directory containing the [verified wheel](#verify-a-signed-source-archive).

```bash
python3.15 -m venv .venv
. .venv/bin/activate
python -m pip install ./breachsafe_qureddy-0.12.1-py3-none-any.whl
qureddy --version
```

On Windows PowerShell, activate with:

```powershell
py -3.15 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .\breachsafe_qureddy-0.12.1-py3-none-any.whl
qureddy --version
```

Do not install into the operating system's managed Python environment.

## 7. Select OpenSSL for TLS

QuReddy resolves the collector binary in this order:

1. `--openssl PATH`
2. `QUREDDY_OPENSSL`
3. `openssl` on `PATH`

Confirm both the version and required group:

```bash
"${QUREDDY_OPENSSL:-openssl}" version
"${QUREDDY_OPENSSL:-openssl}" list -tls1_3 -tls-groups
```

The selected binary must report a supported OpenSSL 3.5.x version (minimum
3.5.8) and list
`X25519MLKEM768`.

## 8. Verify the installation

The version and help commands are offline:

```bash
qureddy --version
qureddy scan ssh --help
qureddy scan tls --help
qureddy scan ike --help
qureddy scan email --help
```

To test the CLI locally, run the [email verification lab](scan/masterclass/email-security.md#2-verify-a-message-and-change-one-line).
It uses the release fixtures and runs without a mail server.

The first network check uses SSH and needs outbound TCP port 22:

```bash
qureddy scan ssh github.com --format json > github-ssh.json
```

Verify that the result is one JSON document:

```bash
python -m json.tool github-ssh.json > /dev/null
```

On PowerShell:

```powershell
qureddy scan ssh github.com --format json |
  Set-Content -Encoding utf8 github-ssh.json
Get-Content github-ssh.json | ConvertFrom-Json | Out-Null
```

## 9. Upgrade or uninstall

For a newer release, verify the new wheel and substitute its filename below.
To replace a pipx installation, run `pipx uninstall breachsafe-qureddy` and
[install the verified wheel](#2-install-with-pipx) again.

For an existing virtual environment, install the wheel from its directory.

```bash
python -m pip install --upgrade ./breachsafe_qureddy-0.12.1-py3-none-any.whl
```

To remove it, run `python -m pip uninstall breachsafe-qureddy`.

## 10. Troubleshooting

### `qureddy` is not found

Run `pipx ensurepath`, open a new terminal, and inspect:

```bash
pipx list
```

### Python version is rejected

Select Python 3.15 explicitly when installing with `pipx`.

```bash
pipx install --python python3.15 ./breachsafe_qureddy-0.12.1-py3-none-any.whl
```

### TLS scan exits 3

Exit `3` means the local OpenSSL dependency is missing, LibreSSL, too old,
broken, or lacks `X25519MLKEM768`. Run:

```bash
qureddy scan tls example.com -v
```

Then select a supported binary with `--openssl` or `QUREDDY_OPENSSL`.

### SSH scan exits 2

Exit `2` means the target could not be reached or its SSH identification or
KEXINIT response was malformed. Confirm DNS, the port, firewall rules, and
source IP allowlisting. Do not install OpenSSL for this failure; SSH scans do
not use it.

### IKE scan exits 2

Exit `2` means a bounded `ike-scan` probe timed out or produced output that
QuReddy could not interpret safely. Confirm UDP reachability to the target,
then inspect process diagnostics:

```bash
qureddy scan ike free-nl.hide.me --nat-t -vv
```

### IKE scan exits 3

Exit `3` means the stock `ike-scan` executable is missing, cannot run, or
exited nonzero. Confirm the exact executable and, if necessary, select it
explicitly:

```bash
ike-scan --version
qureddy scan ike free-nl.hide.me --ike-scan /absolute/path/to/ike-scan
```

Direct probes bind UDP source port `500`; NAT-T probes bind source port `4500`.
Resolve local permission or port-conflict errors instead of overriding the
source port unless the target accepts a different one.

### Machine output does not parse

Do not combine explicitly requested verbose logs with standard output. Use:

```bash
qureddy scan ssh github.com --format json > scan.json 2> scan.log
```

Without `-v`, `-vv`, or `-vvv`, successful JSON and CBOM scans keep standard
error empty.

## 11. Related documentation

- [Your first scan](../tutorials/your-first-scan.md)
- [CLI reference](../reference/cli.md)
- [Exit codes](../reference/exit-codes.md)
- [Scan SSH or SFTP](scan-ssh.md)
- [Scan an IKE endpoint](scan-ike.md)
- [Generate and validate a CBOM](generate-a-cbom.md)
