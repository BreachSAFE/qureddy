# SPDX-FileCopyrightText: 2026 BreachSAFE
# SPDX-License-Identifier: LicenseRef-QuReddy-1.0
# Read the canonical report. A DNS question, an answer RRset and a usable
# DANE publication have different meanings. Keep domain and MX owners apart.
def dns_rows:
    [.evidence[].dns | select(. != null)];

def dns_answers($type):
    map(select(.rrtype == $type and .status == "answer"));

def dns_verdicts:
    map(.dnssec) | unique;

def mail_dns:
    .target.host as $host |
    dns_rows as $rows |
    [$rows[] | select(.name == $host and (.rrtype == "TXT" or .rrtype == "MX"))] as $domain |
    [$rows[] | select(.rrtype == "TLSA")] as $routes |
    ($routes | dns_answers("TLSA")) as $answers |
    if ($domain | length) == 0 or any($rows[];
        (.status | IN("answer", "nodata", "nxdomain", "error") | not) or
        (.dnssec | IN("secure", "insecure", "bogus", "indeterminate") | not))
    then error("Missing mail-domain DNS evidence or invalid DNS status")
    else {
        domain_verdicts: ($domain | dns_verdicts),
        domain_errors: ([$domain[] | select(.status == "error")] | length),
        mx_answers: ($domain | dns_answers("MX") | length),
        tlsa_questions: ($routes | length),
        tlsa_answers: ($answers | length),
        tlsa_negative: ([$routes[] | select(.status == "nodata" or .status == "nxdomain")] | length),
        tlsa_errors: ([$routes[] | select(.status == "error")] | length),
        tlsa_verdicts: ($routes | dns_verdicts),
        associations: ([$answers[].tlsa[]?] | length),
        dane: [.findings[] | select(.rule_id == "email.dane") | .finding_type]
    } end;
