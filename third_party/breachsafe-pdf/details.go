// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Canonical properties and occurrences -> measured controls, signatures and certificate links.
// Only the scanner decides points, eligibility and the meaning of an algorithm.
package main

import (
	"crypto/x509"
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
		// Check only certificate syntax. The scanner owns algorithm labels,
		// strength and trust, including algorithms unknown to Go.
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false, fmt.Errorf("invalid X.509 certificate")
		}
		found = true
	}
	return found, nil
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

const (
	dnsPolicyKey = "qureddy:dns.policy_factors"
	signatureKey = "qureddy:scan.signature_exposure"
)

// DNSPolicy keeps policy publication, assessment coverage and quantum scope
// separate. The engine owns their wording even when no grade is available.
type DNSPolicy struct {
	Units       string `json:"-"`
	Budget      string `json:"-"`
	Publication string `json:"-"`
	Coverage    string `json:"-"`
	Readiness   string `json:"-"`
	Factors     []struct {
		Category string `json:"category"`
		Label    string `json:"factor"`
		Points   *int   `json:"points"`
		Source   string `json:"source"`
	} `json:"factors"`
}

// CoverageNote is the scanner's reason for a completed or unresolved check.
type CoverageNote struct {
	Collector string `json:"collector"`
	Reason    string `json:"reason"`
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
		if row.Source == "" || row.Label == "" || row.Points == nil || strconv.Itoa(*row.Points) != remaining[key] {
			return fmt.Errorf("inconsistent DNS policy factor")
		}
		delete(remaining, key)
	}
	if len(remaining) > 0 {
		return fmt.Errorf("missing DNS policy factor")
	}
	return nil
}

// Keep all references in the CBOM. Repeated handshakes need one line per distinct description.
func (rd *ReportData) readSignatures(raw string) error {
	var rows []struct {
		Description string `json:"description"`
	}
	if err := json.Unmarshal([]byte(raw), &rows); err != nil {
		return fmt.Errorf("invalid signature observations: %w", err)
	}
	seen := make(map[string]bool)
	for _, row := range rows {
		if strings.TrimSpace(row.Description) == "" {
			return fmt.Errorf("missing signature description")
		}
		if !seen[row.Description] {
			rd.Signatures = append(rd.Signatures, row.Description)
			seen[row.Description] = true
		}
	}
	return nil
}
