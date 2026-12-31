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
	Reference string `json:"-"`
	Name      string `json:"name"`
	RRType    string `json:"rrtype"`
	Status    string `json:"status"`
	DNSSEC    string `json:"dnssec"`
}

func (rd *ReportData) addDNSObservation(name, value string) error {
	var row DNSObservation
	if err := json.Unmarshal([]byte(value), &row); err != nil {
		return fmt.Errorf("invalid DNS observation: %w", err)
	}
	if row.Name == "" || row.RRType == "" || row.Status == "" || row.DNSSEC == "" {
		return fmt.Errorf("incomplete DNS observation")
	}
	row.Reference = strings.TrimSuffix(strings.TrimPrefix(name, "qureddy:dns."), ".dns")
	rd.DNSObservations = append(rd.DNSObservations, row)
	return nil
}

// Each exchange cites the notification when available, otherwise its mode record.
type ikeExchange struct {
	Mode, Transport, Response, Evidence string
	PacketsIn, PacketsOut               string
	Installed                           bool
	IKE, ESP, Authentication            string
}

func ikeExchanges(props map[string]string) []ikeExchange {
	modes := map[string]string{"ikev1": "IKEv1", "ikev1_main": "IKEv1 Main Mode", "ikev1_aggressive": "IKEv1 Aggressive Mode", "ikev2": "IKEv2"}
	transports := map[string]string{"udp": "UDP", "nat_t": "NAT-T"}
	outcomes := map[string]string{"responded": "Handshake returned", "rejected": "Rejected", "no_response": "No response", "notified": "Notification", "unbound": "Unbound reply"}
	var rows []ikeExchange
	for name, outcome := range props {
		if !strings.HasPrefix(name, "qureddy:ike.") || !strings.HasSuffix(name, ".outcome") {
			continue
		}
		parts := strings.Split(name, ".")
		if len(parts) != 5 || modes[parts[1]] == "" || transports[parts[2]] == "" {
			continue
		}
		key := strings.TrimSuffix(name, "outcome")
		row := ikeExchange{Mode: modes[parts[1]], Transport: transports[parts[2]], Response: outcomes[outcome], Evidence: props[key+"evidence_id"]}
		if outcome == "installed" && props[key+"esp_proposal"] != "" {
			row.Installed = true
			row.Response = "ESP Child SA installed on this client"
			row.IKE = strings.ReplaceAll(props[key+"ike_proposal"], "/", " / ")
			row.ESP = strings.ReplaceAll(props[key+"esp_proposal"], "/", " / ")
			row.PacketsIn, row.PacketsOut = props[key+"packets_in"], props[key+"packets_out"]
		} else if props[key+"esp_proposal"] != "" && props[key+"peer_authentication"] != "" && outcome == "responded" {
			row.Response = "ESP Child SA established"
			row.IKE = strings.ReplaceAll(props[key+"ike_proposal"], "/", " / ")
			row.ESP = strings.ReplaceAll(props[key+"esp_proposal"], "/", " / ")
			row.Authentication = props[key+"peer_authentication"]
			if parts[2] == "nat_t" {
				row.Transport = "UDP 4500"
			}
		} else if parts[1] == "ikev1_main" && outcome == "responded" && props[key+"probe_state"] == "negotiated" {
			row.Response = "Phase 1 policy selected"
		}
		if notification := props[key+"notification"]; notification != "" && (outcome == "rejected" || outcome == "notified") {
			row.Response = notification
			row.Evidence = props[key+"notification_id"]
			if code := props[key+"notify_code"]; code != "" {
				row.Response += " (" + code + ")"
			}
		}
		rows = append(rows, row)
	}
	slices.SortFunc(rows, func(a, b ikeExchange) int { return strings.Compare(a.Evidence, b.Evidence) })
	return rows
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
			if err := rd.addDNSObservation(p.Name, p.Value); err != nil {
				return nil, err
			}
		case p.Name == "qureddy:scan.coverage":
			var note CoverageNote
			if err := json.Unmarshal([]byte(p.Value), &note); err != nil {
				return nil, fmt.Errorf("invalid collector coverage: %w", err)
			}
			rd.Coverage = append(rd.Coverage, note)
		case p.Name == "qureddy:scan.nist_quantum_security_level":
			levels = append(levels, p.Value)
		default:
			if prev, ok := props[p.Name]; ok && duplicateDetail(p, prev) {
				return nil, fmt.Errorf("conflicting %s", p.Name)
			}
			props[p.Name] = p.Value
		}
	}
	slices.Sort(levels)
	rd.InventoryLevels = strings.Join(slices.Compact(levels), ", ")
	return props, nil
}

func duplicateDetail(p Property, prev string) bool {
	if p.Name == dnsPolicyKey || p.Name == dnsReportKey || p.Name == signatureKey || p.Name == "qureddy:scan.tls_groups" {
		return true
	}
	return prev != p.Value && singleton(p.Name)
}

func singleton(name string) bool {
	if strings.HasPrefix(name, "qureddy:ike.") {
		return true
	}
	if strings.HasPrefix(name, "qureddy:scan.quscore_") || strings.HasPrefix(name, "qureddy:scan.tls_") {
		return true
	}
	switch name {
	case "qureddy:target.host", "qureddy:target.sni", "qureddy:target.port",
		"qureddy:target.locator", "qureddy:target.subject", "qureddy:target.scheme",
		"qureddy:scan.readiness", "qureddy:scan.quscore",
		"qureddy:scan.scanner_name", "qureddy:scan.nist.negotiated",
		"qureddy:email.smtp.negotiated_group", "qureddy:email.smtp.issuer_algorithm",
		"qureddy:email.smtp.issuer_level":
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
		provisional := s.QuScoreStatus == "provisional" && s.QuScore != "" && s.QuScoreRating == ""
		if s.QuScoreScope != "dns" || s.QuScoreReason == "" || (!graded && !ungraded && !provisional) {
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
		Locator:       strings.TrimSpace(props["qureddy:target.locator"]),
		Subject:       strings.TrimSpace(props["qureddy:target.subject"]),
		Host:          props["qureddy:target.host"],
		Port:          props["qureddy:target.port"],
		Scheme:        props["qureddy:target.scheme"],
		SNI:           props["qureddy:target.sni"],
		OriginalInput: props["qureddy:target.original_input"],
	}
}

// IsWallet keeps a provider separate from the account even if the subject
// is missing. Component names and evidence locations never identify accounts.
func (rd *ReportData) IsWallet() bool {
	switch rd.Target.Scheme {
	case "btc", "ltc", "eth":
		return true
	}
	return rd.Scan.ScannerName == "wallet"
}
