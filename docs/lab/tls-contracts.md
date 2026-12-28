# Local TLS lab contracts

## Contents

1. [Scope](#1-scope)
2. [Contracts](#2-contracts)
3. [Profile expectations](#3-profile-expectations)
4. [Acceptance boundary](#4-acceptance-boundary)

## 1. Scope

Issue #770 defines reusable inputs for the native TLS lab. The contracts live
in `tests/lab/tls_contracts.py` and remain outside the product scanner.

## 2. Contracts

`TLSScanRequest` carries a host, port, protocol label, direct or STARTTLS mode,
timeouts, and optional SNI. Its protocol field is a label, so the request does
not depend on an SMTP, IMAP, or other application client implementation.

`TLSProfileCatalog` is an immutable ordered lookup of descriptive lab
expectations shared by lab tests.

## 3. Profile expectations

The catalog names `rsa-1024`, `tls1.0-1.1`, and `3des-cbc`. Each entry records
descriptive fixture intent. The catalog does not generate weak keys, enable weak
protocols, select ciphers, or run client probes.

## 4. Acceptance boundary

The acceptance test generates a fresh RSA-2048 self-signed certificate under
pytest's temporary directory and runs one TLS 1.3 server/client exchange on
`127.0.0.1` with an ephemeral port. The listener is loopback-only. The test
does not use sudo, alter the operating system, contact public targets, or leave
certificate material in the repository.
