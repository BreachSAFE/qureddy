// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// TLS score properties and attributed factors -> one HTML and PDF assessment.
// Only the scanner selects the path, evaluates protection and applies grade limits.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type tlsAssessment struct {
	Rejected                                      []string
	TrustSource, Reference, ChainError, NameMatch string
	Protocol, Protection, Fallback, Issuer        string
	FallbackSource, FallbackStatus                string
	PathSource, Exchange, Cipher, LeafSource      string
	Groups                                        []tlsGroup
	Handshakes                                    int
	Minimum, Maximum, Raw, Total                  int64
	Percent                                       float64
	Factors                                       []tlsFactor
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

type tlsFactor struct {
	Category  string `json:"category"`
	Label     string `json:"factor"`
	Points    *int32 `json:"points"`
	Source    string `json:"source"`
	Highlight bool   `json:"-"`
}

// SignedPoints keeps measured zeros distinct from missing contributions.
func (f tlsFactor) SignedPoints() string {
	return fmt.Sprintf("%+d", *f.Points)
}

func (f tlsFactor) Deduction() bool {
	return *f.Points < 0
}

// Reuse the same scanner highlights in the headline and the points table.
func (p *tlsAssessment) Highlighted(category string) bool {
	return slices.ContainsFunc(p.Factors, func(f tlsFactor) bool {
		return f.Category == category && f.Highlight
	})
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
	if err := panel.readPoints(s.QuScore, props[prefix+"min"], props[prefix+"max"], props[prefix+"raw"], props[prefix+"factors"]); err != nil {
		return err
	}
	highlights := strings.Split(props[prefix+"highlights"], ",")
	for i, f := range panel.Factors {
		panel.Factors[i].Highlight = *f.Points > 0 && slices.Contains(highlights, f.Category)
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

// Summarize explicit endpoint rejections separately from incomplete cipher sweeps.
func (rd *ReportData) CoverageGaps() []string {
	type gap struct{ runtime, reason string }
	var order []gap
	scopes := make(map[gap][]string)
	for _, note := range rd.Coverage {
		if note.State == "complete" {
			continue
		}
		if note.Collector == "tls.legacy_cipher_sweep" && note.Reason == "probe_timeout_before_observation" &&
			slices.Contains(rd.TLS.Rejected, note.Scope) {
			continue
		}
		reason := strings.ReplaceAll(note.Reason, "_", " ")
		switch note.Reason {
		case "probe_timeout_before_observation":
			reason = "timeout before results"
		case "probe_timeout_after_observations":
			reason = "timeout after partial results"
		case "":
			reason = strings.ReplaceAll(note.State, "_", " ")
		}
		key := gap{note.Runtime, reason}
		if _, ok := scopes[key]; !ok {
			order = append(order, key)
		}
		scopes[key] = append(scopes[key], note.Scope)
	}
	var gaps []string
	for _, key := range order {
		gaps = append(gaps, fmt.Sprintf("%s · %s · %s", key.runtime, strings.Join(scopes[key], ", "), key.reason))
	}
	return gaps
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

// Occurrences can repeat on multiple components. A failed control may occur
// only on the target. Resolve the citations before rendering either document.
func (rd *ReportData) checkTLSRefs(bom *CBOM) error {
	refs := make(map[string]bool)
	index := func(c *Component) {
		for _, o := range c.Evidence.Occurrences {
			if id := o.evidenceID(); id != "" {
				refs[id] = true
			}
		}
	}
	index(&bom.Metadata.Component)
	for i := range bom.Components {
		index(&bom.Components[i])
	}
	p := rd.TLS
	if err := rd.checkPeerRef(); err != nil {
		return err
	}
	if (rd.Scan.QuScore != "" && !refs[p.PathSource]) || (p.FallbackSource != "" && !refs[p.FallbackSource]) {
		return fmt.Errorf("missing TLS path or fallback evidence")
	}
	for _, f := range p.Factors {
		if !refs[f.Source] || ((f.Category == "pq_kex" || f.Category == "protocol") && f.Source != p.PathSource) {
			return fmt.Errorf("unresolved TLS factor evidence")
		}
	}
	for _, g := range p.Groups {
		if g.Group == "" || !refs[g.EvidenceID] {
			return fmt.Errorf("unresolved TLS group evidence")
		}
	}
	for _, s := range rd.Signatures {
		if !refs[s.EvidenceID] {
			return fmt.Errorf("unresolved TLS signature evidence")
		}
		if s.Role == "tls_handshake" {
			p.Handshakes += 1 + s.Extra
		}
	}
	return nil
}

// Verify the displayed arithmetic, keeping every signed row in scanner order.
// A legacy protocol can contribute both a weight and a separate penalty.
func (p *tlsAssessment) readPoints(score, minimum, maximum, raw, factors string) error {
	var errScore, errMin, errMax, errRaw error
	p.Total, errScore = strconv.ParseInt(score, 10, 32)
	p.Minimum, errMin = strconv.ParseInt(minimum, 10, 32)
	p.Maximum, errMax = strconv.ParseInt(maximum, 10, 32)
	p.Raw, errRaw = strconv.ParseInt(raw, 10, 32)
	if errScore != nil || errMin != nil || errMax != nil || errRaw != nil {
		return fmt.Errorf("invalid TLS assessment points")
	}
	if p.Minimum >= p.Maximum || p.Total < p.Minimum || p.Total > p.Maximum {
		return fmt.Errorf("invalid TLS assessment range")
	}
	p.Percent = 100 * float64(p.Total-p.Minimum) / float64(p.Maximum-p.Minimum)
	var rows struct {
		Factors []tlsFactor `json:"factors"`
	}
	if err := json.Unmarshal([]byte(factors), &rows); err != nil || len(rows.Factors) == 0 {
		return fmt.Errorf("invalid TLS assessment factors")
	}
	sum := p.Minimum
	for _, row := range rows.Factors {
		if row.Category == "" || row.Label == "" || row.Source == "" || row.Points == nil {
			return fmt.Errorf("incomplete TLS assessment factor")
		}
		sum += int64(*row.Points)
	}
	if sum != p.Raw {
		return fmt.Errorf("TLS factors disagree with raw score")
	}
	p.Factors = rows.Factors
	return nil
}
