// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Canonical report properties -> measured controls and distinct signature observations.
// Only the scanner decides points, eligibility and the meaning of an algorithm.
package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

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
