// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Report fields -> escaped, self-contained HTML shared by both output formats.
package main

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"slices"
	"strings"
	"time"
)

//go:embed helmet-light.png
var lightHelmet []byte

//go:embed helmet-dark.png
var darkHelmet []byte

// TemplateData wraps ReportData with computed fields for the template
type TemplateData struct {
	*ReportData
	Theme     string
	CWECounts map[string]int
}

// HelmetPNG keeps the selected mark inside the standalone report.
func (td *TemplateData) HelmetPNG() string {
	mark := lightHelmet
	if td.Theme == "black" {
		mark = darkHelmet
	}
	return base64.StdEncoding.EncodeToString(mark)
}

// NewTemplateData creates TemplateData from ReportData
func NewTemplateData(rd *ReportData) *TemplateData {
	td := &TemplateData{
		ReportData: rd,
		CWECounts:  make(map[string]int),
	}

	// Count CWEs from findings
	for _, f := range rd.Findings {
		if f.CWE != "" {
			td.CWECounts[f.CWE]++
		}
	}

	return td
}

// LiveDNS separates the collector's verdicts from statuses supplied in a snapshot.
func (rd *ReportData) LiveDNS() bool {
	return slices.ContainsFunc(rd.Coverage, func(note CoverageNote) bool {
		return note.Collector == "DNS"
	})
}

// A zero is an observed gap. An omitted factor has no verdict.
func (p *DNSPolicy) Control(category string) string {
	for _, f := range p.Factors {
		if f.Category == category && f.Points != nil {
			if *f.Points > 0 {
				return "positive"
			}
			return "caution"
		}
	}
	return ""
}

// The current CBOM attributes one score to one scanner. Protocol inventory
// and linked certificates do not establish additional scoring inputs.
func (s ScanProperties) ScoreSources() []string {
	if s.QuScore == "" || s.ScannerName == "" {
		return nil
	}
	name := strings.ToUpper(s.ScannerName)
	switch s.ScannerName {
	case "cert":
		name = "certificate"
	case "wallet", "email":
		name = s.ScannerName
	}
	return []string{"BreachSAFE " + name + " scan"}
}

// ScoreContext preserves the scope and limitations of inventory and offer scores.
func (rd *ReportData) ScoreContext() string {
	scope := rd.Scan.QuScoreScope
	switch scope {
	case "offered":
		scope = "SSH offers"
	case "ike_exposure":
		scope = "IKE exposure"
	case "dns":
		scope = "DNS policy"
	default:
		scope = strings.Title(scope)
	}
	status := strings.Title(rd.Scan.QuScoreStatus)
	if scope == "" {
		return status
	}
	if status == "" {
		return scope
	}
	return scope + " · " + status
}

// AllIKEProposalsRejected uses the scanner verdict. One rejected mode can also set Status.
func (s ScanProperties) AllIKEProposalsRejected() bool {
	return s.ScannerName == "ike" && s.Status == "rejected" &&
		slices.Contains(strings.Split(s.ReasonCodes, ","), "ike_all_proposals_rejected")
}

// Keep references on the IKEv1 finding. The template permits only known link destinations.
func (rd *ReportData) IKEv1References() []string {
	for _, f := range rd.Findings {
		if f.RuleID == "ike.v1.present" {
			return f.References
		}
	}
	return nil
}

// Keep scope text supplied by the scanner without repeating the headline.
func (rd *ReportData) EvaluationDetail() string {
	return strings.TrimSpace(strings.TrimPrefix(rd.Scan.DisplayEvaluation, rd.Scan.Headline))
}

// CoverageGaps groups incomplete checks by collector and recorded cause.
func (rd *ReportData) CoverageGaps() []string {
	type gap struct{ runtime, reason string }
	var order []gap
	scopes := make(map[gap][]string)
	for _, note := range rd.Coverage {
		if note.State == "complete" {
			continue
		}
		// A completed delegated DNS assessment does not also require a second validator.
		if rd.DNSPolicy != nil && rd.Scan.QuScoreStatus == "assessed" &&
			note.Collector == "DNSSEC" && note.Scope == "Local chain validation" && note.State == "not_run" {
			continue
		}
		if rd.TLS != nil && note.Collector == "tls.legacy_cipher_sweep" && note.Reason == "probe_timeout_before_observation" &&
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
		runtime := note.Runtime
		if runtime == "" {
			runtime = note.Collector
		}
		key := gap{runtime, reason}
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

// RankedFindings keeps the original order within each severity and all citations.
func (rd *ReportData) RankedFindings() []Finding {
	rank := map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
	rows := slices.Clone(rd.Findings)
	slices.SortStableFunc(rows, func(a, b Finding) int { return rank[b.Severity] - rank[a.Severity] })
	return rows
}

// Keep a delivery or policy qualification separate from its recommended action.
func (s ScanProperties) ActionScope() string {
	if s.ScannerName == "email" && s.RecommendedAction != "" {
		if qualifier, ok := strings.CutSuffix(s.DisplayEvaluationRecommendedAction, s.RecommendedAction); ok {
			return strings.TrimSpace(qualifier)
		}
	}
	return ""
}

// SourceLabel uses the scanner's human-readable signature role.
func (s signatureRow) SourceLabel() string {
	label, _, _ := strings.Cut(s.Description, " · ")
	return label
}

// Keep the scanner label separate from the endpoint on network reports.
func endpoint(locator string) string {
	scheme, host, ok := strings.Cut(locator, "://")
	if ok && (scheme == "tls" || scheme == "ssh" || scheme == "ike") {
		return host
	}
	return locator
}

// A list of IDs shares one prefix. Preserve each ordinal in the original order.
func (f Finding) EvidenceLabel() string {
	ids := strings.ReplaceAll(f.EvidenceIDs, ", evidence/", ", ")
	if len(f.CertificateRefs) > 0 && strings.Join(f.CertificateRefs, ", ") == f.EvidenceIDs {
		return "Certificate · " + ids
	}
	return ids
}

// RenderHTML renders the report to HTML
func RenderHTML(rd *ReportData, tmplContent, theme string, w io.Writer) error {
	funcMap := template.FuncMap{
		"upper":       strings.ToUpper,
		"readiness":   func(s string) string { return strings.ReplaceAll(s, "_", " ") },
		"title":       strings.Title,
		"shortName":   shortName,
		"actionLines": func(action string) []string { return strings.SplitAfterN(action, ". ", 2) },
		"endpoint":    endpoint,
		"contains":    strings.Contains,
		"formatTimestamp": func(ts string) string {
			if t, err := time.Parse(time.RFC3339, ts); err == nil {
				return t.UTC().Format("2006-01-02 15:04 MST")
			}
			return ts
		},
	}

	tmpl, err := template.New("report").Funcs(funcMap).Parse(tmplContent)
	if err != nil {
		return err
	}

	td := NewTemplateData(rd)
	td.Theme = theme
	return tmpl.Execute(w, td)
}
