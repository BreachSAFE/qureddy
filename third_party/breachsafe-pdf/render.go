// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Report fields -> escaped, self-contained HTML shared by both output formats.
package main

import (
	_ "embed"
	"encoding/base64"
	"html/template"
	"io"
	"sort"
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

// TopFindings returns top N findings sorted by severity
func (td *TemplateData) TopFindings(n int) []Finding {
	severityOrder := map[string]int{
		"critical": 0,
		"high":     1,
		"medium":   2,
		"low":      3,
		"info":     4,
	}

	findings := make([]Finding, len(td.Findings))
	copy(findings, td.Findings)

	sort.Slice(findings, func(i, j int) bool {
		return severityOrder[findings[i].Severity] < severityOrder[findings[j].Severity]
	})

	if len(findings) > n {
		return findings[:n]
	}
	return findings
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

// RenderHTML renders the report to HTML
func RenderHTML(rd *ReportData, tmplContent, theme string, w io.Writer) error {
	funcMap := template.FuncMap{
		"lower":       strings.ToLower,
		"upper":       strings.ToUpper,
		"title":       strings.Title,
		"shortName":   shortName,
		"split":       strings.Split,
		"actionLines": func(action string) []string { return strings.SplitAfterN(action, ". ", 2) },
		"endpoint":    func(locator string) string { return strings.TrimPrefix(locator, "tls://") },
		"sub": func(a, b int) int {
			return a - b
		},
		"ge": func(a, b string) bool {
			return a >= b
		},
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
