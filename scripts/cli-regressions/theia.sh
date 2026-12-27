#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# A fresh public certificate takes the same path through each Theia provider.
# The scanner must return its actual key, even when several runs share a subject.

theia_cleanup() {
    if [[ -n "$image" ]] && docker image inspect "$image" >/dev/null 2>&1; then
        docker image rm "$image" >/dev/null || say "Cleanup failed for $image" >&2
    fi
    if [[ -n "$registry" ]]; then
        docker logs "$registry" >"$work/registry.log" 2>&1 || :
        docker stop -t 2 "$registry" >/dev/null || say "Cleanup failed for $registry" >&2
    fi
}

theia_registry() {
    local endpoint attempt
    endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}
    [[ "$endpoint" == unix://* ]] || die "Select a local Docker socket"
    registry=$(docker run --rm --pull=never -d -p 127.0.0.1::5000 registry:2)
    host=$(docker port "$registry" 5000/tcp)
    [[ "$host" =~ ^127\.0\.0\.1:[0-9]+$ ]] || die "Expected one loopback registry"
    for ((attempt=0; attempt<40; attempt++)); do
        if curl --noproxy '*' -fs --max-time 1 "http://$host/v2/" >/dev/null; then return; fi
        sleep 0.1
    done
    die "Registry $host did not become ready"
}

theia_image() {
    local input="$work/root/$relative"
    mkdir -p "$(dirname "$input")" "$work/layout"
    cert_openssl req -new -x509 -noenc -newkey rsa:2048 -sha256 -days 1 \
        -subj /CN=theia.invalid -keyout /dev/null -out "$input"
    public=$("$openssl" x509 -in "$input" -noout -pubkey | sed '/^-/d' | tr -d '\r\n')
    [[ -n "$public" ]] || die "Cannot extract generated certificate public key"
    image="$host/qureddy/cert:${registry:0:12}"
    COPYFILE_DISABLE=1 tar -cf "$work/layer.tar" -C "$work/root" "$relative"
    docker image import "$work/layer.tar" "$image" >"$work/image.id"
    docker image save -o "$work/docker.tar" "$image"
    tar -xf "$work/docker.tar" -C "$work/layout" oci-layout index.json blobs
    tar -cf "$work/oci.tar" -C "$work/layout" oci-layout index.json blobs
}

theia_verify() {
    local report=$1 location=$2
    cyclonedx validate --input-file "$report" --input-format json --input-version v1_6 \
        --fail-on-errors >"$report.validation" || die "$report failed schema validation"
    jq -e --arg key "$public" --arg path "$location" '
        INDEX(.components[]; .["bom-ref"]) as $refs |
        [.components[].cryptoProperties | select(.assetType=="certificate")
            | .certificateProperties] as $certs |
        $certs[0] as $cert |
        $refs[$cert.subjectPublicKeyRef].cryptoProperties.relatedCryptoMaterialProperties as $pk |
        .specVersion == "1.6" and ($refs | length) == (.components | length) and
        all(.components[]; .type == "cryptographic-asset" and
            any(.evidence.occurrences[]?; .location == $path)) and
        ($certs | length) == 1 and $cert.subjectName == "theia.invalid" and
        $pk.type == "public-key" and $pk.value == $key and $pk.size == 2048 and
        $refs[$pk.algorithmRef].name == "RSA" and
        $refs[$cert.signatureAlgorithmRef].name == "SHA256-RSA" and
        any(.dependencies[]; .ref == $cert.signatureAlgorithmRef and
            ([.dependsOn[] | $refs[.].name] | sort) == ["RSA","SHA256"])
    ' "$report" >/dev/null || die "$report lost a location, key or algorithm link"
}

theia_scan() {
    local label=$1 mode=$2 source=$3 report="$work/$1.cdx.json" path="/$relative"
    local -a cli=(uv run --locked qureddy scan "$mode" "$source" --timeout 30)
    say "RUN   $label · qureddy scan $mode $source"
    if [[ "$mode" == dir ]]; then
        path=$relative
        "$timeout_cmd" 45 "${cli[@]}" >"$report"
    else
        "$timeout_cmd" 45 "${cli[@]}" --output "$report" >"$report.stdout"
        [[ ! -s "$report.stdout" ]] || die "$label leaked file output to stdout"
    fi
    theia_verify "$report" "$path"
    jq -r --arg file "$label.cdx.json" --arg source "$source" \
        '[$file,$source,.serialNumber,.metadata.component.name // "unreported",
            (.components | length)] | @tsv' "$report" >>"$work/sources.tsv"
    say "PASS  $label · $(jq '.components|length' "$report") assets · $path"
}

# A daemon cache hit also produces a valid CBOM. Require a manifest and a
# layer fetch in each individual registry run before counting it as covered.
theia_remote() {
    local label=$1 source=$2 manifest=$3 first log="$work/$1.requests"
    first=$(docker logs "$registry" 2>&1 | wc -l)
    theia_scan "$label" image "oci-registry:$source"
    docker logs "$registry" 2>&1 | tail -n "+$((first+1))" >"$log"
    grep -Fq "GET /v2/qureddy/cert/manifests/$manifest HTTP/1.1\" 200" "$log" ||
        die "$label missing manifest read"
    grep -Fq "GET /v2/qureddy/cert/blobs/$layer HTTP/1.1\" 200" "$log" ||
        die "$label missing image layer read"
}

theia_missing() {
    local rc=0
    "$timeout_cmd" 45 uv run --locked qureddy scan image \
        "oci-registry:$host/qureddy/cert:missing" --timeout 30 --output "$work/missing.cdx.json" \
        >"$work/missing.stdout" 2>"$work/missing.stderr" || rc=$?
    [[ $rc == 2 && ! -e "$work/missing.cdx.json" && ! -s "$work/missing.stdout" ]] ||
        die "Expected missing tag to exit 2 without producing a CBOM, got $rc"
    docker logs "$registry" 2>&1 | grep -F 'GET /v2/qureddy/cert/manifests/missing HTTP/1.1" 404' \
        >"$work/missing.requests" || die "Missing tag did not reach registry"
    say "PASS  missing tag · HTTP 404 · exit 2 · no CBOM"
}

test_theia() (
    local registry= host= image= public= pin layer tool relative=etc/qureddy/issued.crt
    for tool in docker curl tar cyclonedx "${QUREDDY_THEIA:-cbomkit-theia}"; do
        require_tool "$tool"
    done
    trap theia_cleanup EXIT
    theia_registry
    theia_image
    printf 'report\tsource\tbom_serial\tmetadata_component\tassets\n' >"$work/sources.tsv"
    theia_scan directory dir "$work/root"
    theia_scan docker image "docker:$image"
    theia_scan docker-archive image "docker-archive:$work/docker.tar"
    theia_scan oci-dir image "oci-dir:$work/layout"
    theia_scan oci-archive image "oci-archive:$work/oci.tar"
    "$timeout_cmd" 60 docker push "$image" >"$work/push.log"
    pin=$(docker image inspect "$image" --format '{{index .RepoDigests 0}}')
    [[ "$pin" == "$host/qureddy/cert@sha256:"* ]] || die "Missing local digest"
    curl --noproxy '*' -fsS --max-time 5 -H 'Accept: application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.manifest.v1+json' \
        "http://$host/v2/qureddy/cert/manifests/${pin##*@}" >"$work/manifest.json"
    layer=$(jq -er '.layers | select(length == 1) | .[0].digest' "$work/manifest.json")
    docker image rm "$image" >"$work/removed.log"
    theia_remote registry-tag "$image" "${image##*:}"
    theia_remote registry-digest "$pin" "${pin##*@}"
    theia_missing
    say "PASS  Theia · seven CBOMs and one missing tag · registry $pin"
)
