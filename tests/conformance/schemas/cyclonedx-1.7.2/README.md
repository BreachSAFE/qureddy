# Pinned CycloneDX 1.7.2 JSON schemas

These four files are the minimum offline set referenced by the official
`bom-1.7.schema.json`. They are copied byte-for-byte from CycloneDX
specification tag `1.7.2`, commit
`349314a9d7671d7d2ca5b711a725f49a73979da6`, under the upstream Apache-2.0
license.

The authoritative source URLs and SHA-256 digests are in
`tests/conformance/manifest.json`. The gate computes every digest before
constructing the validator and does not fetch schemas from the network.
