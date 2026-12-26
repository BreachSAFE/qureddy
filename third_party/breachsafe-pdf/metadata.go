// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Tool and target properties -> one consistent report identity and inventory.
package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// DNSObservation is the public subset of a redacted DNS evidence property.
type DNSObservation struct {
	Name   string `json:"name"`
	RRType string `json:"rrtype"`
	Status string `json:"status"`
	DNSSEC string `json:"dnssec"`
}

func (rd *ReportData) addDNSObservation(value string) error {
	var row DNSObservation
	if err := json.Unmarshal([]byte(value), &row); err != nil {
		return fmt.Errorf("invalid DNS observation: %w", err)
	}
	if row.Name == "" || row.RRType == "" || row.Status == "" || row.DNSSEC == "" {
		return fmt.Errorf("incomplete DNS observation")
	}
	rd.DNSObservations = append(rd.DNSObservations, row)
	return nil
}

// Preserve repeated inventory values without deriving any verdict from them.
// Reject conflicting report identity and assessment fields in either order.
func (rd *ReportData) readMetadata(meta CBOMMetadata) (map[string]string, error) {
	for _, tool := range meta.Tools.Components {
		if tool.Name != "qureddy" {
			continue
		}
		if rd.ScannerVersion != "" && rd.ScannerVersion != tool.Version {
			return nil, fmt.Errorf("conflicting scanner versions")
		}
		rd.ScannerVersion = tool.Version
	}
	props := make(map[string]string)
	var levels []string
	for _, p := range meta.Properties {
		switch {
		case strings.HasPrefix(p.Name, "qureddy:dns.evidence/") && strings.HasSuffix(p.Name, ".dns"):
			if err := rd.addDNSObservation(p.Value); err != nil {
				return nil, err
			}
		case p.Name == "qureddy:scan.coverage":
			rd.Coverage = append(rd.Coverage, p.Value)
		case p.Name == "qureddy:scan.nist_quantum_security_level":
			levels = append(levels, p.Value)
		default:
			if prev, ok := props[p.Name]; ok && prev != p.Value && singleton(p.Name) {
				return nil, fmt.Errorf("conflicting %s", p.Name)
			}
			props[p.Name] = p.Value
		}
	}
	slices.Sort(levels)
	rd.InventoryLevels = strings.Join(slices.Compact(levels), ", ")
	return props, nil
}

func singleton(name string) bool {
	switch name {
	case "qureddy:target.locator", "qureddy:scan.readiness", "qureddy:scan.quscore",
		"qureddy:scan.quscore_rating", "qureddy:scan.quscore_reason",
		"qureddy:scan.scanner_name", "qureddy:scan.quscore_scope", "qureddy:scan.quscore_status":
		return true
	}
	return false
}

// The converter transports the supplied assessment. It never infers a grade
// from the score, a policy subtotal in the explanation or the NIST inventory.
func (s ScanProperties) checkGrade() error {
	if s.ScannerName == "dns" {
		graded := s.QuScoreStatus == "assessed" && s.QuScore != "" && s.QuScoreRating != ""
		ungraded := s.QuScoreStatus == "insufficient" && s.QuScore == "" && s.QuScoreRating == ""
		if s.QuScoreScope != "dns" || s.QuScoreReason == "" || (!graded && !ungraded) {
			return fmt.Errorf("inconsistent DNS policy assessment")
		}
		return nil
	}
	if s.ScannerName != "email" {
		return nil
	}
	if s.QuScoreScope == "" || s.QuScoreStatus == "" {
		return fmt.Errorf("missing email assessment scope or status")
	}
	provisional := s.QuScoreStatus == "provisional"
	if s.QuScore == "" {
		if s.QuScoreRating != "" || provisional {
			return fmt.Errorf("email assessment requires a number")
		}
	} else if provisional != (s.QuScoreRating == "") {
		return fmt.Errorf("inconsistent email rating and status")
	}
	return nil
}

func targetProperties(props map[string]string) TargetProperties {
	return TargetProperties{
		Locator:       props["qureddy:target.locator"],
		Host:          props["qureddy:target.host"],
		Port:          props["qureddy:target.port"],
		Scheme:        props["qureddy:target.scheme"],
		SNI:           props["qureddy:target.sni"],
		OriginalInput: props["qureddy:target.original_input"],
	}
}

func targetLocator(target TargetProperties, component Component) string {
	if target.Locator != "" {
		return target.Locator
	}
	if len(component.Evidence.Occurrences) > 0 && component.Evidence.Occurrences[0].Location != "" {
		return component.Evidence.Occurrences[0].Location
	}
	return component.Name
}
