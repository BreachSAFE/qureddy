# Run your first QuReddy assessment

<a href="https://breachsafe.io/qureddy">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../images/qureddy-header-dark.png">
    <img alt="BreachSAFE QuReddy" src="../images/qureddy-header-light.png">
  </picture>
</a>

[QuReddy](../../README.md) › [Documentation](../README.md)

A public certificate is built into the Docker image. Scan it offline to see how the public key and signature contribute to a grade, then follow each point back to the certificate.

## Contents

1. [Start with Docker](#start-with-docker)
2. [Choose an installation](#choose-an-installation)
3. [Assess a service](#assess-a-service)

## Start with Docker

```sh
docker run --rm --pull=always --network none docker.io/breachsafe/qureddy:latest scan cert /certs/ml_dsa_87.pem --format rich
```

Docker pulls the image before it disables networking for the scan. Look for **ML-DSA-87** in the subject key and issuer signature. The bundled certificate earned **850 (A+)** while valid.

The [first scan tutorial](first-scan.md) grades a different certificate, an RSA root. Save the Rich and JSON reports together and trace its **690 (C)** to the four scoring factors.

## Choose an installation

| What you have | Where to start |
| --- | --- |
| Docker and a terminal | [Pull the image, mount input files and save reports](docker.md) |
| A local CLI environment | [Verify the signed release and install QuReddy](install.md) |
| A saved assessment | [Compare the saved report formats](../reports/trace-a-finding.md#how-findings-appear-in-each-export) |

## Assess a service

A certificate tells you which key can authenticate a service. To find out how the service protects a connection, [inspect a TLS handshake](../scans/tls.md). Check the negotiated group and whether a second connection could use classical key exchange alone.

[Choose another scan](../scans/README.md) · [Compare two results](../reports/compare-scans.md) · [Read the CLI reference](../reference/cli.md)
