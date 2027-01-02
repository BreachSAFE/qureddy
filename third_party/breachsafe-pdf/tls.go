// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// TLS score properties and attributed factors -> one HTML and PDF assessment.
// Only the scanner selects the path, evaluates protection and applies grade limits.
package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type tlsAssessment struct {
	Offered                                       string
	Rejected                                      []string
	TrustSource, Reference, ChainError, NameMatch string
	Protocol, Protection, Fallback, Issuer        string
	FallbackSource, FallbackStatus                string
	PathSource, Exchange, Cipher, LeafSource      string
	Groups                                        []tlsGroup
	Handshakes                                    int
}

// Each group is tied to one negotiation, independent of the selected score path.
type tlsGroup struct {
	Group      string `json:"group"`
	KEM        string `json:"kem"`
	Protection string `json:"protection"`
	EvidenceID string `json:"evidence_id"`
	Level      *int   `json:"nist_level"`
}

func (group tlsGroup) IsMLKEM() bool {
	return strings.HasPrefix(group.KEM, "ML-KEM-")
}

func (rd *ReportData) readTLS(props map[string]string) error {
	s := rd.Scan
	if s.ScannerName != "tls" {
		return nil
	}
	const prefix = "qureddy:scan.quscore_"
	// A certificate check can succeed even when no transport path earned a score.
	panel := &tlsAssessment{}
	rd.TLS = panel
	panel.Protocol = strings.TrimSpace(props[prefix+"protocol"])
	panel.Protection = strings.TrimSpace(props[prefix+"protection"])
	panel.Fallback = strings.TrimSpace(props[prefix+"fallback"])
	panel.FallbackSource = props[prefix+"fallback_source"]
	panel.FallbackStatus = props[prefix+"fallback_status"]
	panel.TrustSource = props["qureddy:scan.tls_trust_source"]
	panel.Reference = props["qureddy:scan.tls_trust_reference"]
	panel.NameMatch = props["qureddy:scan.tls_trust_name"]
	panel.ChainError = props["qureddy:scan.tls_trust_chain_error"]
	if raw, ok := props["qureddy:scan.tls_groups"]; ok {
		if err := json.Unmarshal([]byte(raw), &panel.Groups); err != nil {
			return fmt.Errorf("invalid TLS groups: %w", err)
		}
	}
	panel.Issuer = strings.TrimSpace(props[prefix+"issuer"])
	if s.QuScore == "" && s.QuScoreRating == "" && (s.QuScoreStatus == "insufficient" || s.QuScoreStatus == "") {
		for key := range props {
			if strings.HasPrefix(key, prefix) && key != prefix+"reason" && key != prefix+"status" {
				return fmt.Errorf("unscored TLS assessment contains %s", key)
			}
		}
		return nil
	}
	if panel.Protocol == "" || panel.Protection == "" || panel.Fallback == "" || panel.Issuer == "" {
		return fmt.Errorf("incomplete TLS assessment")
	}
	if props[prefix+"method"] != "quscore-tls-v2" ||
		(s.QuScoreScope != "session" && s.QuScoreScope != "tls_probe" && s.QuScoreScope != "tls_offer") {
		return fmt.Errorf("invalid TLS assessment scope")
	}
	graded := s.QuScoreStatus == "assessed" || s.QuScoreStatus == "limited"
	if (!graded && s.QuScoreStatus != "provisional") || graded != (s.QuScoreRating != "") {
		return fmt.Errorf("inconsistent TLS rating and status")
	}
	for _, f := range rd.Factors {
		switch f.Category {
		case "cipher":
			panel.PathSource, panel.Cipher = f.Source, f.Label
		case "pq_kex":
			panel.Exchange = f.Label
		case "certificate":
			panel.LeafSource = f.Source
		}
	}
	return nil
}

// A failed probe alone cannot establish that the server declined TLS 1.3.
func (s ScanProperties) TLS13NotOffered() bool {
	return slices.Contains(strings.Split(s.ReasonCodes, ","), "tls13_not_offered")
}

func (p *tlsAssessment) IdentityFailed() bool {
	return p.NameMatch == "mismatch" || (p.ChainError != "" && p.ChainError != "0")
}

// The CBOM writer emits one protocol asset per observed version. A scored
// path describes one exchange, and a rejected probe stays on the endpoint.
func offeredTLSVersions(components []Component) (string, error) {
	type version struct{ major, minor uint16 }
	var versions []version
	for i := range components {
		c := &components[i]
		if c.Type != "cryptographic-asset" || string(c.CryptoProperties["assetType"]) != `"protocol"` {
			continue
		}
		var protocol struct{ Type, Version string }
		if err := json.Unmarshal(c.CryptoProperties["protocolProperties"], &protocol); err != nil {
			return "", fmt.Errorf("invalid protocol properties: %w", err)
		}
		if protocol.Type != "tls" || protocol.Version == "" {
			continue
		}
		var v version
		if _, err := fmt.Sscanf(protocol.Version, "%d.%d", &v.major, &v.minor); err != nil ||
			fmt.Sprintf("%d.%d", v.major, v.minor) != protocol.Version {
			return "", fmt.Errorf("invalid TLS protocol version")
		}
		versions = append(versions, v)
	}
	slices.SortFunc(versions, func(a, b version) int {
		return cmp.Or(cmp.Compare(b.major, a.major), cmp.Compare(b.minor, a.minor))
	})
	var labels []string
	for _, v := range slices.Compact(versions) {
		labels = append(labels, fmt.Sprintf("%d.%d", v.major, v.minor))
	}
	return strings.Join(labels, ", "), nil
}

func (p *tlsAssessment) RejectedVersions() string {
	versions := make([]string, 0, len(p.Rejected))
	for _, name := range p.Rejected {
		if name == "TLSv1" {
			name = "TLSv1.0"
		}
		versions = append(versions, strings.Replace(name, "TLSv", "TLS ", 1))
	}
	return strings.Join(versions, ", ")
}

// Trust applies to the certificate fetched for this name, separately from the grade.
func (rd *ReportData) checkPeerRef() error {
	p := rd.TLS
	if p.TrustSource == "" && p.Reference == "" && p.NameMatch == "" && p.ChainError == "" {
		return nil
	}
	name := rd.Target.SNI
	if name == "" {
		name = rd.Target.Host
	}
	cert := rd.CertificateByEvidence[p.TrustSource]
	if cert == nil || name == "" || name != p.Reference || (p.LeafSource != "" && p.LeafSource != p.TrustSource) {
		return fmt.Errorf("TLS verification reference does not match the target or leaf")
	}
	expected := "tls://" + net.JoinHostPort(rd.Target.Host, rd.Target.Port)
	if rd.Target.Scheme != "tls" || rd.Target.Host == "" || rd.Target.Port == "" || rd.Target.Locator != expected ||
		!slices.ContainsFunc(cert.Evidence.Occurrences, func(o Occurrence) bool {
			return o.evidenceID() == p.TrustSource && o.Location == expected
		}) {
		return fmt.Errorf("TLS verification certificate belongs to a different endpoint")
	}
	role, position := cert.certificatePosition()
	if role != "leaf" || (position != "" && position != "0") {
		return fmt.Errorf("TLS verification requires the presented leaf")
	}
	if p.ChainError != "" {
		if _, err := strconv.ParseUint(p.ChainError, 10, 32); err != nil {
			return fmt.Errorf("invalid TLS verification code")
		}
	}
	if p.NameMatch != "" && p.NameMatch != "match" && p.NameMatch != "mismatch" {
		return fmt.Errorf("invalid TLS identity result")
	}
	return nil
}

func (p *tlsAssessment) IdentityLabel() string {
	if _, err := netip.ParseAddr(p.Reference); err == nil {
		return "IP address"
	}
	return "Hostname"
}

func (p *tlsAssessment) ChainLabel() string {
	switch p.ChainError {
	case "":
		return "Chain unverified"
	case "0":
		return "Chain verified"
	case "20":
		return "Issuer unavailable"
	case "18":
		return "Self-signed leaf"
	case "10":
		return "Expired certificate"
	default:
		return "Chain check failed"
	}
}

func (rd *ReportData) checkTLSRefs(refs map[string]bool) error {
	p := rd.TLS
	if err := rd.checkPeerRef(); err != nil {
		return err
	}
	if (rd.Scan.QuScore != "" && !refs[p.PathSource]) || (p.FallbackSource != "" && !refs[p.FallbackSource]) {
		return fmt.Errorf("missing TLS path or fallback evidence")
	}
	for _, f := range rd.Factors {
		if (f.Category == "pq_kex" || f.Category == "protocol") && f.Source != p.PathSource {
			return fmt.Errorf("unresolved TLS factor evidence")
		}
	}
	for _, g := range p.Groups {
		if g.Group == "" || !refs[g.EvidenceID] {
			return fmt.Errorf("unresolved TLS group evidence")
		}
	}
	for _, s := range rd.Signatures {
		if s.Role == "tls_handshake" {
			p.Handshakes += 1 + s.Extra
		}
	}
	return nil
}
