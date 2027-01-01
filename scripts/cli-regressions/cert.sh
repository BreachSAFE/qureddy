#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# OpenSSL -> four public certificates -> scan cert -> CBOM links by subject
#   RSA roots -> same signature scheme, different verified signer sizes (#2039)
#   ML-DSA issuer + RSA leaf -> one shared algorithm, two roles (#2046)
#   RSA leaf alone -> ML-DSA signature without a subject-key verdict

cert_openssl() {
    "$timeout_cmd" 30 "$openssl" "$@" </dev/null >/dev/null 2>"$work/cert-openssl.log" ||
        die "OpenSSL $1 failed for ${!#} (exit $?)"
}

cert_root() {
    local name=$1 algorithm=$2
    shift 2
    cert_openssl req -config req.cnf -new -x509 -noenc -days 1 -newkey "$algorithm" "$@" \
        -subj "/CN=$name" -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$name.key" -out "$name.crt"
    cert_openssl verify -check_ss_sig -CAfile "$name.crt" "$name.crt"
}

# Confine keys to this fresh directory and remove them before any scanner runs.
cert_inputs() (
    umask 077
    mkdir "$1" || die "Cannot create certificate workspace"
    cd "$1" || die "Cannot enter certificate workspace"
    trap 'for key in ./*.key; do if [[ -f "$key" ]]; then rm "$key"; fi; done' EXIT
    printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' 'CN = Common Name' > req.cnf
    cert_root RSA-2048 rsa:2048 -sha256
    cert_root RSA-4096 rsa:4096 -sha256
    cert_root ML-DSA-87-CA ML-DSA-87
    cert_openssl req -config req.cnf -new -noenc -newkey rsa:2048 -subj '/CN=RSA-leaf' \
        -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=critical,digitalSignature' \
        -keyout leaf.key -out leaf.csr
    cert_openssl x509 -req -in leaf.csr -copy_extensions copy -days 1 -set_serial 2 \
        -CA ML-DSA-87-CA.crt -CAkey ML-DSA-87-CA.key -out leaf.crt
    cert_openssl verify -CAfile ML-DSA-87-CA.crt leaf.crt
    cat RSA-2048.crt RSA-4096.crt leaf.crt ML-DSA-87-CA.crt > forward.pem
    cat ML-DSA-87-CA.crt leaf.crt RSA-4096.crt RSA-2048.crt > reverse.pem
)

# Resolve both links before checking values. A correct but unrelated component
# elsewhere in the inventory must never satisfy a certificate assertion.
cert_roles() {
    jq -e '
        def values_for($name): [.properties[]? | select(.name == $name) | .value];
        INDEX(.components[]; ."bom-ref") as $assets |
        def linked($role; $ref):
            if [.relatedCryptographicAssets[] | select(.type == $role) | .ref] != [$ref]
               or $assets[$ref].cryptoProperties.assetType != "algorithm"
            then error("Invalid \($role) link for \(.subjectName)") else . end |
            $assets[$ref] | {
                ref: $ref, name, facts: .cryptoProperties.algorithmProperties,
                readiness: values_for("qureddy:readiness"), severity: values_for("qureddy:severity"),
                signers: [values_for("breachsafe:nist.guidance")[] | fromjson |
                     select(.role == "authentication" and .by_use.sign.resolution == "resolved") |
                     .parameters.modulus_bits]
            };
        if ($assets | length) != (.components | length)
        then error("Duplicate component ref") else . end |
        if ([.components[] | select(.cryptoProperties.algorithmProperties.parameterSetIdentifier
                                    == "ML-DSA-87")] | length) != 1
        then error("#2046 expected one ML-DSA-87 component") else . end |
        [.components[].cryptoProperties | select(.assetType == "certificate") |
            .certificateProperties | {subjectName, fingerprint: .fingerprint.content,
                signature: linked("algorithm"; .signatureAlgorithmRef),
                key: linked("publicKey"; .subjectPublicKeyRef)}] |
        if (unique_by(.subjectName) | length) != length or any(.[]; .fingerprint == null)
        then error("Duplicate subject or missing certificate fingerprint") else . end |
        INDEX(.[]; .subjectName)
    ' "$work/$1/scan.cdx.json" > "$work/$1.roles.json" || die "$1 failed certificate link checks"
}

check_rsa_signatures() {
    jq -e '
        .["CN=RSA-2048"] as $small | .["CN=RSA-4096"] as $large |
        if $small.key.name != "RSA-2048" or $large.key.name != "RSA-4096"
        then error("Wrong RSA public key")
        elif $small.signature.ref == $large.signature.ref
        then error("Both signer sizes point to the same signature")
        elif any($small.signature, $large.signature;
                 .name != "sha256WithRSAEncryption" or .facts.primitive != "signature")
        then error("Expected SHA-256 with RSA on both roots")
        elif $small.signature.facts.classicalSecurityLevel != 112 or
             $small.signature.signers != [2048]
        then error("Incorrect RSA-2048 strength or signer attribution")
        elif ($large.signature.facts | has("classicalSecurityLevel")) or $large.signature.signers != [4096]
        then error("Incorrect RSA-4096 strength or signer attribution")
        else true end
    ' "$work/$1.roles.json" >/dev/null ||
        die "$1 #2039 failed RSA signer checks"
}

check_ml_dsa_roles() {
    jq -e --argjson shared "$2" '
        .["CN=RSA-leaf"] as $leaf | .["CN=ML-DSA-87-CA"] as $issuer |
        $leaf.signature as $sig |
        if $leaf.key.name != "RSA-2048" or $leaf.key.readiness != ["quantum_vulnerable"]
        then error("Wrong RSA leaf key or verdict")
        elif $sig.facts.parameterSetIdentifier != "ML-DSA-87" or
             $sig.facts.nistQuantumSecurityLevel != 5 or $sig.facts.primitive != "signature"
        then error("Leaf signature must be ML-DSA-87 at level 5")
        elif ($sig.facts.cryptoFunctions // [] | sort) != ["sign","verify"]
        then error("Missing ML-DSA-87 sign or verify function")
        elif $shared and (length != 4 or $issuer.signature.ref != $sig.ref or $issuer.key.ref != $sig.ref)
        then error("Issuer and leaf do not share one ML-DSA-87 component")
        elif $shared and ($sig.readiness != ["quantum_safe"] or $sig.severity != ["low"])
        then error("Shared ML-DSA-87 component lost the issuer key verdict")
        elif ($shared | not) and (length != 1 or $sig.readiness != [] or $sig.severity != [])
        then error("Expected only the leaf and no ML-DSA-87 key verdict")
        else true end
    ' "$work/$1.roles.json" >/dev/null ||
        die "$1 #2046 failed ML-DSA-87 role checks"
}

# Keep the target path fixed so only the PEM blocks change between scans.
cert_scan() {
    cp "$2" "$work/certificates.pem"
    run_bundle "$1" cert "$work/certificates.pem" --openssl "$openssl"
    cert_roles "$1"
}

test_cert() {
    local dir="$work/cert-inputs" label
    cert_inputs "$dir"
    cert_scan cert-forward "$dir/forward.pem"
    cert_scan cert-reverse "$dir/reverse.pem"
    cert_scan cert-repeat "$dir/forward.pem"
    for label in cert-forward cert-reverse cert-repeat; do
        check_rsa_signatures "$label"
        check_ml_dsa_roles "$label" true
    done
    jq -es '
        def role: del(.ref) |
            if .facts.cryptoFunctions then .facts.cryptoFunctions |= sort else . end;
        map(map_values(.signature |= role | .key |= role)) |
        if .[0] != .[1] then error("Reversed PEM changed fingerprints or linked role facts")
        elif .[0] != .[2] then error("Repeated PEM changed fingerprints or linked role facts")
        else true end
    ' "$work"/cert-{forward,reverse,repeat}.roles.json >/dev/null ||
        die "Certificate order or repeat check failed"
    cert_scan cert-signature-only "$dir/leaf.crt"
    check_ml_dsa_roles cert-signature-only false
    say "PASS  #2039 RSA signer sizes and #2046 ML-DSA roles in both orders, repeat and leaf alone"
}
