# Install and troubleshoot QuReddy

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md) › [How-to guides](README.md)

[![Diátaxis how-to](https://img.shields.io/badge/Di%C3%A1taxis-how--to-2ea44f?style=flat-square)](https://diataxis.fr/how-to-guides/)

Install the latest signed `breachsafe-qureddy` wheel with pipx or a Python
virtual environment. For a bundled runtime, use the [Docker guide](docker.md).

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

- Use macOS, Linux or Windows with a Python interpreter that meets
  [`requires-python`](../../pyproject.toml). Check `python3 --version` on
  macOS or Linux and `py --version` in PowerShell.
- For TLS and certificate scans, use the [supported OpenSSL LTS series](../../src/qureddy/scanners/tls/openssl_probe/_constants.py).
  SSH scans work without OpenSSL.
- Install stock `ike-scan` for IKE scans.
- Provide network access for downloads, dependency installation and remote scans.

### Verify a signed source archive

Resolve the [latest release](https://github.com/BreachSAFE/qureddy/releases/latest)
once per installation. Download the wheel, source archive and verification files
from that same release. The installer needs access to a Python package index
for runtime dependencies.

Use an empty directory and keep the same shell open through installation.
You need the [GitHub CLI](https://cli.github.com/manual/gh_release_download)
and [Cosign](https://docs.sigstore.dev/cosign/verifying/verify/).
On Windows, follow the [PowerShell steps](#5-install-on-windows).
On macOS or Linux, use Bash or Zsh with `shasum`.

```bash
repo=BreachSAFE/qureddy
tag=$(gh release view --repo "$repo" --json tagName --jq .tagName)
version=${tag#v}
wheel="breachsafe_qureddy-$version-py3-none-any.whl"
archive="breachsafe_qureddy-$version.tar.gz"
key="qureddy-$version-cosign.pub"
digest_file="qureddy-$version-image-digest.txt"
(
  set -eu
  test -n "$version"
  gh release download "$tag" --repo "$repo" \
    --pattern "$wheel*" --pattern "$archive*" --pattern "$key" \
    --pattern "$digest_file" --pattern 'SHA256SUMS*'
  printf 'Release %s\n' "$tag"
  shasum -a 256 "$key" SHA256SUMS
)
```

Compare both hashes with the Cosign public key and `SHA256SUMS` hashes
from an independently trusted copy of the annotated release tag. In a trusted
checkout with that tag, run `git tag -n10 -l "$tag"`. The downloaded public
key alone cannot establish who signed the files. Stop if either hash is
unavailable or differs. Stop if any command fails.

[![Match the public key and checksum manifest to the trusted tag. Verify the manifest signature, wheel checksum and wheel signature. Stop if any check fails.](../diagrams/guides/verify-wheel.svg)](../diagrams/guides/verify-wheel.svg)

<details>
<summary>Verify the release before installing its wheel</summary>

```mermaid
flowchart TD
    accTitle: Verify the release before installing its wheel
    accDescr: Match the public key and checksum manifest to the trusted tag. Verify the manifest signature, wheel checksum and wheel signature. Stop if any check fails.
    Tag["Independently trusted tag"]:::focus --> Match{"Key and manifest hashes match?"}
    Match -->|No| Stop["Stop installation"]
    Match -->|Yes| Manifest["Verify the manifest signature"]
    Manifest --> Wheel["Check wheel hash and signature"]
    Wheel --> Checks{"All checks passed?"}
    Checks -->|No| Stop
    Checks -->|Yes| Install["Install the verified wheel"]:::result
    classDef focus fill:#143354,stroke:#38bdb0,color:#ffffff,stroke-width:2px
    classDef result fill:#d9f7ed,stroke:#08796c,color:#123b37,stroke-width:2px
```

</details>

```bash
(
  set -eu
  cosign verify-blob --key "$key" --bundle SHA256SUMS.sigstore SHA256SUMS
  for file in "$wheel" "$archive" "$digest_file"
  do
    checksum=$(shasum -a 256 "$file")
    grep -Fx -- "$checksum" SHA256SUMS
  done
  for file in "$wheel" "$archive"
  do
    cosign verify-blob --key "$key" --bundle "$file.sigstore" "$file"
  done
)
```

Expect three matching checksum lines and three successful signature checks.
To verify the corresponding Docker image, use the digest from the verified
file. This checks the exact image associated with the release.

```bash
cosign verify --key "$key" "docker.io/breachsafe/qureddy@$(cat "$digest_file")"
```

## 2. Install with pipx

Use the wheel you just verified. Choose either pipx or the
[virtual environment instructions](#6-install-in-a-virtual-environment).

Follow the [pipx installation guide](https://pipx.pypa.io/stable/how-to/install-pipx.html)
and run the following commands from the directory containing the wheel.

```bash
pipx ensurepath
pipx install --python python3 "./${wheel:?Verify the latest wheel first}"
qureddy --version
```

Open a new terminal if `qureddy` is not found after `pipx ensurepath`.

The [Windows instructions](#5-install-on-windows) use the Python launcher.

For [live DNSSEC validation](../reference/email-profiles.md#use-a-trusted-dns-validator),
install Unbound with `brew install unbound` on macOS or `sudo apt install unbound`
on Debian. QuReddy starts its own process for the scan. You can also use the
Docker image or configure an existing validator.

## 3. Install on macOS

Install Python and pipx with Homebrew.

```bash
brew install python pipx
pipx ensurepath
```

Install the optional IKE collector tool separately when needed:

```bash
brew install ike-scan
ike-scan --version
```

From the directory containing the [verified wheel](#verify-a-signed-source-archive), run the install command.

```bash
pipx install --python "$(brew --prefix)/bin/python3" "./${wheel:?Verify the latest wheel first}"
```

Check which OpenSSL build QuReddy found and which LTS series it supports.

```bash
qureddy capabilities --help
qureddy capabilities
```

If the capability check fails, use the Homebrew command printed in the
diagnostic and repeat `qureddy capabilities`. QuReddy searches Homebrew’s
installation directories for a compatible executable. Confirm that the
report lists `X25519MLKEM768: yes`.

If Homebrew lacks the required formula, use the
[checksum-verified OpenSSL build recipe](../../.github/actions/setup-openssl/action.yml)
or the [QuReddy container](docker.md).

## 4. Install on Linux

Install a supported Python interpreter and pipx from your distribution. Then
[verify the latest wheel](#verify-a-signed-source-archive) and
[install it with pipx](#2-install-with-pipx).

[Check the installed OpenSSL binary](#7-select-openssl-for-tls). If your
distribution lacks a supported build, use a vendor package or the
[OpenSSL build recipe](../../.github/actions/setup-openssl/action.yml)
with the [official source](https://openssl-library.org/source/).
Record the resulting path in `QUREDDY_OPENSSL`.

## 5. Install on Windows

Use PowerShell in an empty directory with Python, GitHub CLI and Cosign
available. Download the latest wheel and its verification files.

```powershell
$repo = 'BreachSAFE/qureddy'
$tag = gh release view --repo $repo --json tagName --jq .tagName
if ($LASTEXITCODE -ne 0 -or !$tag) { throw 'Release lookup failed' }
$version = $tag -replace '^v', ''
$wheel = "breachsafe_qureddy-$version-py3-none-any.whl"
$key = "qureddy-$version-cosign.pub"
gh release download $tag --repo $repo --pattern "$wheel*" --pattern $key --pattern 'SHA256SUMS*'
if ($LASTEXITCODE -ne 0) { throw 'Download failed' }
$tag
Get-FileHash -Algorithm SHA256 -Path $key, SHA256SUMS | Format-List Path, Hash
```

[Compare both hashes with the trusted tag](#verify-a-signed-source-archive)
before continuing. Verify the manifest, wheel checksum and wheel signature.

```powershell
cosign verify-blob --key $key --bundle SHA256SUMS.sigstore SHA256SUMS
if ($LASTEXITCODE -ne 0) { throw 'Manifest verification failed' }
$hash = (Get-FileHash -Algorithm SHA256 -Path $wheel).Hash.ToLowerInvariant()
if ((Get-Content SHA256SUMS) -notcontains "$hash  $wheel") { throw 'Wheel checksum failed' }
cosign verify-blob --key $key --bundle "$wheel.sigstore" $wheel
if ($LASTEXITCODE -ne 0) { throw 'Wheel verification failed' }
```

After successful verification, install with pipx or continue to the
[virtual environment instructions](#6-install-in-a-virtual-environment).

```powershell
py -m pip install --user pipx
py -m pipx ensurepath
if (!$wheel) { throw 'Verify the latest wheel first' }
py -m pipx install --python (py -c "import sys; print(sys.executable)") ".\$wheel"
qureddy --version
```

For TLS scans, check `qureddy capabilities --help` for the required LTS
series. Install a trusted Windows build and set the full path to its executable.

```powershell
$env:QUREDDY_OPENSSL = "C:\Path\To\OpenSSL\bin\openssl.exe"
& $env:QUREDDY_OPENSSL version
```

SSH scans do not need this step.

## 6. Install in a virtual environment

Continue in the same shell and directory used to [verify the latest wheel](#verify-a-signed-source-archive).

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install "./${wheel:?Verify the latest wheel first}"
qureddy --version
```

On Windows PowerShell, activate with:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
if (!$wheel) { throw 'Verify the latest wheel first' }
python -m pip install ".\$wheel"
qureddy --version
```

Do not install into the operating system's managed Python environment.

## 7. Select OpenSSL for TLS

QuReddy resolves the collector binary in this order:

1. `--openssl PATH`
2. `QUREDDY_OPENSSL`
3. `openssl` on `PATH`

Read the installed CLI’s OpenSSL requirements and check the local collector.

```bash
qureddy capabilities --help
qureddy capabilities
```

Confirm the reported path and look for `X25519MLKEM768: yes`.
To check a specific binary, use `qureddy capabilities --openssl PATH`.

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
It uses the packaged examples and runs without a mail server.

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

For each upgrade, repeat the [latest release download and verification](#verify-a-signed-source-archive)
in a new empty directory. This sets `$wheel` to the current filename.
To replace a pipx installation, run `pipx uninstall breachsafe-qureddy` and
[install the verified wheel](#2-install-with-pipx) again.

Activate the existing virtual environment and upgrade it from the download directory.

```bash
python -m pip install --upgrade "./${wheel:?Verify the latest wheel first}"
```

In PowerShell, use `python -m pip install --upgrade ".\$wheel"` after verification.
To remove the package, run `python -m pip uninstall breachsafe-qureddy`.

## 10. Troubleshooting

### `qureddy` is not found

Run `pipx ensurepath`, open a new terminal, and inspect:

```bash
pipx list
```

### Python version is rejected

Check that `python3 --version` meets [`requires-python`](../../pyproject.toml).
Select that interpreter explicitly when installing the verified wheel.

```bash
pipx install --python python3 "./${wheel:?Verify the latest wheel first}"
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
