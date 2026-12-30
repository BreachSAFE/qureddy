// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Canonical properties and occurrences -> measured controls, signatures and certificate links.
// Only the scanner decides points, eligibility and the meaning of an algorithm.
package main

import (
	"crypto/sha256"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strconv"
	"strings"
)

const certificatePEM = "qureddy:certificate.pem"

// The converter also accepts CBOMs on stdin. A property name alone cannot
// establish that the entire value is one public certificate (RFC 7468 §5).
func (c *Component) validatePEM() (bool, error) {
	found := false
	for _, property := range c.Properties {
		if property.Name != certificatePEM {
			continue
		}
		if found || c.Type != "cryptographic-asset" || string(c.CryptoProperties["assetType"]) != `"certificate"` {
			return false, fmt.Errorf("duplicate or misplaced public certificate")
		}
		block, rest := pem.Decode([]byte(property.Value))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(rest) != 0 ||
			strings.TrimSuffix(string(pem.EncodeToMemory(block)), "\n") != property.Value {
			return false, fmt.Errorf("expected one canonical public certificate")
		}
		if !certificateEnvelope(block.Bytes) || !c.matchesFingerprint(block.Bytes) {
			return false, fmt.Errorf("invalid or mismatched public certificate")
		}
		found = true
	}
	return found, nil
}

// RFC 5280 §4.1 defines the signed envelope and mandatory TBSCertificate
// fields. Reject relabelled keys without asking Go to support the scanner's
// public key algorithms (for example secp256k1).
func certificateEnvelope(der []byte) bool {
	var envelope, tbs []asn1.RawValue
	rest, err := asn1.Unmarshal(der, &envelope)
	if err != nil || len(rest) != 0 || len(envelope) != 3 ||
		envelope[0].Tag != asn1.TagSequence || envelope[1].Tag != asn1.TagSequence ||
		envelope[2].Tag != asn1.TagBitString {
		return false
	}
	if _, err := asn1.Unmarshal(envelope[0].FullBytes, &tbs); err != nil || len(tbs) == 0 {
		return false
	}
	if tbs[0].Class == asn1.ClassContextSpecific && tbs[0].Tag == 0 {
		tbs = tbs[1:] // Optional explicit version precedes the serial number.
	}
	if len(tbs) < 6 || tbs[0].Tag != asn1.TagInteger {
		return false
	}
	for _, field := range tbs[1:6] {
		if field.Class != asn1.ClassUniversal || field.Tag != asn1.TagSequence {
			return false
		}
	}
	return true
}

// Match the DER against this component's native fingerprint, never the
// subject key digest or a certificate that shares the same name.
func (c *Component) matchesFingerprint(der []byte) bool {
	if err := json.Unmarshal(c.CryptoProperties["certificateProperties"], &c.Certificate); err != nil {
		return false
	}
	fp := c.Certificate.Fingerprint
	return fp.Alg == "SHA-256" && fp.Content == fmt.Sprintf("%x", sha256.Sum256(der))
}

// Index the original components by occurrence. Fingerprints and names can
// repeat at different wire positions or in different input blocks.
func (rd *ReportData) indexCertificates(components []Component) error {
	rd.CertificateByEvidence = make(map[string]*Component)
	for i := range components {
		component := &components[i]
		present, err := component.validatePEM()
		if err != nil {
			return err
		}
		if !present {
			continue
		}
		if len(component.Evidence.Occurrences) == 0 {
			return fmt.Errorf("missing certificate occurrence")
		}
		for _, occurrence := range component.Evidence.Occurrences {
			ref := occurrence.evidenceID()
			if ref == "" || rd.CertificateByEvidence[ref] != nil {
				return fmt.Errorf("missing or ambiguous certificate evidence reference")
			}
			rd.CertificateByEvidence[ref] = component
		}
	}
	return nil
}

// The v1 provenance codec escapes semicolons within values. Read only the
// stable evidence key, keeping paths and other occurrence data out of print.
func (o Occurrence) evidenceID() string {
	for field := range strings.SplitSeq(o.AdditionalContext, "; ") {
		if ref, ok := strings.CutPrefix(field, "evidence_id="); ok {
			return ref
		}
	}
	return ""
}

// Use the recorded position on the wire, including any gaps in the chain.
func (c *Component) certificatePosition() (string, string) {
	var role, position string
	for _, p := range c.Properties {
		switch p.Name {
		case "qureddy:certificate.role":
			role = p.Value
		case "qureddy:certificate.chain.wire_index":
			position = p.Value
		}
	}
	return role, position
}

func (c *Component) SignedItem() string {
	role, position := c.certificatePosition()
	switch role {
	case "leaf":
		return "Leaf certificate"
	case "intermediate":
		return strings.TrimSpace("Intermediate " + position)
	case "root":
		return "Root certificate"
	}
	return "Certificate"
}

const (
	dnsPolicyKey = "qureddy:dns.policy_factors"
	dnsReportKey = "qureddy:dns.report"
	signatureKey = "qureddy:scan.signature_exposure"
)

// DNSPolicy keeps policy publication, assessment coverage and quantum scope
// separate. The engine owns their wording even when no grade is available.
type DNSPolicy struct {
	Refs   map[string]string `json:"-"`
	Report struct {
		Detail, Action, Progress, Breakdown string
		Credit                              map[string]struct{ State, Label string }
		Missing                             map[string]string
	} `json:"-"`
	DNSSECLabel string        `json:"-"`
	DANELabel   string        `json:"-"`
	Units       string        `json:"-"`
	Budget      string        `json:"-"`
	Publication string        `json:"-"`
	Coverage    string        `json:"-"`
	Readiness   string        `json:"-"`
	Factors     []scoreFactor `json:"factors"`
}

// CoverageNote is the scanner's reason for a completed or unresolved check.
type CoverageNote struct {
	Collector string `json:"collector"`
	Reason    string `json:"reason"`
	State     string `json:"state"`
	Scope     string `json:"scope"`
	Runtime   string `json:"runtime"`
}

func (rd *ReportData) readDetails(props map[string]string) error {
	if raw, ok := props[signatureKey]; ok {
		if err := rd.readSignatures(raw); err != nil {
			return err
		}
	}
	raw, ok := props[dnsPolicyKey]
	if !ok {
		return nil
	}
	if rd.Scan.QuScoreScope != "dns" {
		return fmt.Errorf("DNS policy requires a DNS assessment")
	}
	policy := &DNSPolicy{
		DNSSECLabel: props["qureddy:dns.dnssec_label"],
		DANELabel:   props["qureddy:dns.dane_label"],
		Units:       props["qureddy:scan.quscore_units"],
		Budget:      props["qureddy:scan.quscore_budget"],
		Publication: strings.TrimSpace(props["qureddy:scan.quscore_publication"]),
		Coverage:    strings.TrimSpace(props["qureddy:scan.quscore_coverage"]),
		Readiness:   strings.TrimSpace(props["qureddy:scan.quscore_readiness"]),
	}
	if err := json.Unmarshal([]byte(raw), policy); err != nil {
		return fmt.Errorf("invalid DNS policy factors: %w", err)
	}
	if err := policy.validate(props); err != nil {
		return err
	}
	if raw, ok := props[dnsReportKey]; ok {
		if err := json.Unmarshal([]byte(raw), &policy.Report); err != nil {
			return fmt.Errorf("invalid DNS report: %w", err)
		}
		if policy.Report.Detail == "" || policy.Report.Breakdown == "" || len(policy.Report.Credit) != len(policy.Factors) {
			return fmt.Errorf("incomplete DNS report")
		}
		for _, factor := range policy.Factors {
			if policy.Report.Credit[factor.Category].Label == "" {
				return fmt.Errorf("missing DNS result for %s", factor.Category)
			}
		}
	}
	// Match full factor IDs to this CBOM's references, independent of property order.
	policy.Refs = make(map[string]string, len(rd.DNSObservations))
	for _, row := range rd.DNSObservations {
		id := props["qureddy:dns."+row.Reference+".id"]
		if id != "" && policy.Refs[id] != "" {
			return fmt.Errorf("duplicate DNS evidence ID")
		}
		policy.Refs[id] = row.Reference
	}
	rd.DNSPolicy = policy
	return nil
}

// Check agreement with the flat CBOM fields without interpreting absent controls as zero.
func (p *DNSPolicy) validate(props map[string]string) error {
	if p.Factors == nil || p.Units == "" || p.Budget == "" {
		return fmt.Errorf("incomplete DNS policy")
	}
	// A report without the scope panel can still carry measured factors.
	// A partial panel would present a subtotal without its limits.
	if p.Publication != "" || p.Coverage != "" || p.Readiness != "" {
		if p.Publication == "" || p.Coverage == "" || p.Readiness == "" {
			return fmt.Errorf("incomplete DNS assessment scope")
		}
	}
	remaining := make(map[string]string)
	for k, v := range props {
		if strings.HasPrefix(k, "qureddy:scan.quscore_") && strings.HasSuffix(k, "_units") && k != "qureddy:scan.quscore_units" {
			remaining[k] = v
		}
	}
	for _, row := range p.Factors {
		key := "qureddy:scan.quscore_" + row.Category + "_units"
		if row.Source == "" || row.Label == "" || row.Points == nil || strconv.FormatInt(int64(*row.Points), 10) != remaining[key] {
			return fmt.Errorf("inconsistent DNS policy factor")
		}
		delete(remaining, key)
	}
	if len(remaining) > 0 {
		return fmt.Errorf("missing DNS policy factor")
	}
	return nil
}

// The scanner owns the classification. Only the repeat count is a display field.
type signatureRow struct {
	EvidenceID  string `json:"evidence_id"`
	Role        string `json:"role"`
	Algorithm   string `json:"algorithm"`
	KeyBits     int    `json:"key_bits"`
	Basis       string `json:"basis"`
	Status      string `json:"status"`
	Description string `json:"description"`
	Extra       int    `json:"-"`
}

// Method preserves the wire name for algorithms with no display label.
func (s signatureRow) Method() string {
	switch s.Algorithm {
	case "ecdsa_secp256r1_sha256":
		return "ECDSA P-256 · SHA-256"
	case "ecdsa_secp384r1_sha384":
		return "ECDSA P-384 · SHA-384"
	case "ecdsa-with-SHA256":
		return "ECDSA · SHA-256"
	case "ecdsa-with-SHA384":
		return "ECDSA · SHA-384"
	case "sha256WithRSAEncryption":
		return "RSA · SHA-256"
	default:
		return s.Algorithm
	}
}

// shortName shortens simple certificate subjects and issuers for the assessment.
// Keep complex or escaped names intact. The evidence ID identifies the certificate.
func shortName(name string) string {
	if !strings.ContainsAny(name, "\\+\"") {
		for field := range strings.SplitSeq(name, ", ") {
			if cn, ok := strings.CutPrefix(field, "CN="); ok && cn != "" {
				return cn
			}
		}
	}
	return name
}

// Keep each certificate occurrence. Repeated handshakes and DNS signatures share the first
// evidence reference in print and retain all source observations in the CBOM.
func (rd *ReportData) readSignatures(raw string) error {
	var rows []signatureRow
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return fmt.Errorf("invalid signature observations: %w", err)
	}
	seen := make(map[signatureRow]int)
	for _, row := range rows {
		if strings.TrimSpace(row.Description) == "" {
			return fmt.Errorf("missing signature description")
		}
		key := row
		if row.EvidenceID == "" || row.Algorithm == "" || row.Basis == "" || row.Status == "" {
			return fmt.Errorf("incomplete signature observation")
		}
		if rd.TLS != nil {
			if row.Role == "tls_handshake" {
				key.EvidenceID = ""
			} else if row.Role != "certificate_issuer" {
				return fmt.Errorf("invalid TLS signature role")
			}
		}
		if row.Role == "dnssec_rrsig" {
			key.EvidenceID = ""
		}
		if i, ok := seen[key]; ok {
			rd.Signatures[i].Extra++
			continue
		}
		seen[key] = len(rd.Signatures)
		rd.Signatures = append(rd.Signatures, row)
	}
	return nil
}
