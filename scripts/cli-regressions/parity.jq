# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Compare typed fields by finding identity. Prose containing a key size cannot
# substitute for a number. A reported zero is a value, including NIST level 0.
def compact_object:
    walk(if type == "object" then with_entries(select(.value != null)) else . end);

def events:
    {
        csv: $csv,
        jsonl: [$lines[] | select(.type != "scan_summary" and .type != "tls13_ciphersuite")
                | .info.metadata + {consumer_hash:.finding_hash}],
        nuclei: [$nuclei[] | (.meta | with_entries(.key |= ltrimstr("qureddy:")))
                 + {consumer_hash:."matcher-name"}],
        sarif: [$sarif[0].runs[].results[] | .properties + {consumer_hash:.fingerprints.finding_hash}],
        ocsf: [$ocsf[] | {finding_id:.finding_info.uid} + ([.enrichments[].data] | add)]
    };

def counts: group_by(.) | map({key:.[0], value:length}) | from_entries;

def compare_events($doc; $format; $rows):
    ($doc.findings | map(.id) | sort) as $expected |
    if ($rows | map(.finding_id) | sort) != $expected then {finding_set:1}
    else
        INDEX($rows[]; .finding_id) as $index |
        [ $doc.findings[] as $f |
          $index[$f.id] as $actual |
          ($f + {scan_id:$doc.scan.scan_id,consumer_hash:$f.finding_hash}) as $source |
          ("scan_id","finding_hash","consumer_hash","asset_id","evidence_ids","algorithm","confidence",
           "primitive","key_size","nist_quantum_security_level","dkim") as $key |
          select($key != "consumer_hash" or ($format != "csv" and $format != "ocsf")) |
          select($key != "dkim" or $format != "csv") |
          select(($actual[$key] | compact_object) != ($source[$key] | compact_object)) |
          if $actual[$key] == null then "missing."+$key
          elif $source[$key] == null then "extra."+$key
          else "changed."+$key end ] | counts
    end;

# A hash can have several annotations. Read properties on the exact subject,
# using the disambiguated annotation reference, then compare as a multiset.
def links_match($doc; $ids):
    INDEX(($bom[0].metadata.component, $bom[0].components[]?); .["bom-ref"]) as $subjects |
    [$bom[0].annotations[]? |
     (.["bom-ref"] | ltrimstr("annotation/finding/")) as $key |
     ("qureddy:finding."+$key+".") as $name |
     [$subjects[.subjects[0]].properties[]? | select(.name|startswith($name))] as $fields |
     [($key|split("-")[0]),
      ($fields | map(select(.name == $name+"confidence").value)),
      ([$fields[] | select(.name == $name+"evidence_id") | $ids[.value]] | sort)]
    ] as $links |
    ($links|sort) == ([$doc.findings[] | [.finding_hash,[.confidence],(.evidence_ids|sort)]] | sort);

# The CBOM uses stable evidence aliases. Resolve those before comparing a
# policy's source links or a delivery, rather than relying on list order.
def compare_domain($doc; $props):
    ("qureddy:" + $doc.target.scheme + ".") as $prefix |
    [$props | to_entries[] | select(.key | startswith($prefix+"evidence/") and endswith(".id"))
        | {key:(.key | ltrimstr($prefix) | rtrimstr(".id")), value:.value}] as $pairs |
    ($pairs | from_entries) as $ids |
    ($ids | to_entries | map({key:.value,value:.key}) | from_entries) as $aliases |
    ($doc.summary.quscore.factors // []) as $expected |
    (if $doc.target.scheme == "dns" then
         ($props["qureddy:dns.policy_factors"] // "{}" | fromjson | .factors // [])
     else
         ($props["qureddy:scan.quscore_factors"] // "{}" | fromjson | .factors // [])
         | map(if .source == null then . else .source = $ids[.source] end)
     end) as $factors |
    [ if ($pairs | map(.value) | sort) != ($doc.evidence | map(.id) | sort)
      then "evidence_ids" else empty end,
      if links_match($doc; $ids) then empty else "finding_links" end,
      if $props["qureddy:scan.quscore_scope"] != $doc.summary.quscore.scope
      then "scope" else empty end,
      if $expected != $factors then "score_factors" else empty end,
      ($doc.evidence[] as $ev |
       (if $ev.dns then ["dns",$ev.dns]
        elif $ev.evidence_type == "email.dkim.signature" then ["dkim",$ev.email]
        elif $ev.email.run_id then ["context",($ev.email|del(.contacts))]
        else empty end) as $field |
       ($prefix + $aliases[$ev.id] + "." + $field[0]) as $name |
       select(($props[$name] // "null" | fromjson) != ($field[1] | compact_object)) |
       $field[0]) ] | counts;

def compare_cbom($doc):
    ($bom[0].metadata.properties | map({key:.name,value}) | from_entries) as $props |
    [$bom[0].annotations[]?.text | split("\n")[] | select(startswith("Finding hash: "))
       | ltrimstr("Finding hash: ")] as $hashes |
    (if ($hashes|sort) == ($doc.findings|map(.finding_hash)|sort)
     then {} else {finding_set:1} end) +
    (if $props["qureddy:scan.id"] == $doc.scan.scan_id then {} else {scan_id:1} end) +
    (if $doc.target.scheme == "dns" or $doc.target.scheme == "email"
     then compare_domain($doc; $props) else {} end);

# Until #2059, only the original capture can supply these fields. Report
# their exact owners without printing file paths or key identifiers. Never
# exempt a duplicate or a property attached to another kind of component.
def capture_only:
    [((.components // []) | to_entries[]) as $c |
     $c.value | select(.cryptoProperties.assetType == "certificate") |
     .["bom-ref"] as $ref |
     ((.cryptoProperties.certificateProperties.fingerprint |
       select(.alg == "SHA-256" and (.content | type == "string" and test("^[a-f0-9]{64}$"))) |
       {field:"fingerprint", path:["cryptoProperties","certificateProperties","fingerprint"]}),
      ((.properties // []) | to_entries[] |
       select(.value.value | type == "string" and length > 0) |
       select(.value.name == "qureddy:certificate.source" or .value.name == "qureddy:issuer.keyid"
              or (.value.name == "qureddy:pubkey.sha256" and (.value.value | test("^[a-f0-9]{64}$")))) |
       {field:.value.name, path:["properties",.key]})) |
     {field,ref:$ref,path:(["components",$c.key] + .path)}]
    | group_by(.ref,.field) | map(select(length == 1) | .[0]);

def sort_array: if type == "array" then sort else . end;

# Keep each observation, grade, NIST level and annotation tied to its owner.
# Sorting preserves multiplicity, unlike indexing by a possibly damaged ref.
# Only the document UUID and emission time change on every invocation.
def replay_graph:
    [.metadata.component, .components[]?] as $assets |
    {
        header: del(.serialNumber,.metadata.timestamp,.metadata.properties,
                    .metadata.component.properties,.metadata.component.evidence,
                    .components,.dependencies,.annotations),
        components: ([.components[]? | del(.cryptoProperties,.evidence,.properties)] | sort),
        crypto_properties: ([$assets[] | select(has("cryptoProperties")) |
                             [.["bom-ref"],.cryptoProperties]] | sort),
        evidence: ([$assets[] | select(has("evidence")) |
                    [.["bom-ref"],(.evidence | .occurrences |= sort_array)]] | sort),
        properties: ([(.metadata,$assets[]) | .["bom-ref"] as $ref |
                      .properties[]? | [$ref,.]] | sort),
        dependencies: ([.dependencies[]? | (.dependsOn,.provides) |= sort_array] | sort),
        annotations: ([.annotations[]? | .subjects |= sort_array] | sort)
    };

def compare_replay($capture):
    ($rebuilt[0].cbom | replay_graph) as $expected |
    $bom[0] | delpaths($capture | map(.path)) | replay_graph |
    [to_entries[] | select(.value != $expected[.key]) | .key] | counts;

(if length != 1 or ($bom|length) != 1 or ($rebuilt|length) != 1 or ($sarif|length) != 1
    or ($sarif[0].runs|length) != 1 or $lines[-1].type != "scan_summary"
    or ([$lines[] | select(.type == "scan_summary")]|length) != 1
    or .[0].summary.finding_count != (.[0].findings|length)
    or $lines[-1].scan_id != .[0].scan.scan_id or (.[0].scan.scan_id|type) != "string"
    or (.[0].findings | map(.id) | unique | length) != (.[0].findings|length)
then error("Expected a single scan with unique findings and a matching JSONL summary")
else .[0] end) as $doc |
($bom[0] | capture_only) as $capture |
# Suite rows must follow the findings in the order derived from native evidence.
[$rebuilt[0].suites[] | . + {type:"tls13_ciphersuite"}] as $suites |
(events | with_entries(.value = compare_events($doc; .key; .value))) +
{cbom:(compare_cbom($doc) + compare_replay($capture))} |
if $lines[($doc.findings|length):-1] == $suites then .
else .jsonl.tls13_ciphersuites = 1 end |
{scan:$doc.scan.scan_id, scanner:$doc.target.scheme, findings:($doc.findings|length),
 evidence:($doc.evidence|length),
 capture_only:($capture | group_by(.field) | map({field:.[0].field,count:length,refs:map(.ref)})),
 differences:with_entries(select(.value != {}))}
