// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Report fields -> escaped, self-contained HTML shared by both output formats.
package main

import (
	"html/template"
	"io"
	"regexp"
	"sort"
	"strings"
)

// TemplateData wraps ReportData with computed fields for the template
type TemplateData struct {
	*ReportData
	CWECounts map[string]int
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
func RenderHTML(rd *ReportData, tmplContent string, w io.Writer) error {
	funcMap := template.FuncMap{
		"lower": strings.ToLower,
		"upper": strings.ToUpper,
		"title": strings.Title,
		"sub": func(a, b int) int {
			return a - b
		},
		"ge": func(a, b string) bool {
			return a >= b
		},
		"formatTimestamp": func(ts string) string {
			// "2026-12-24T15:08:03.136420+00:00" -> "2026-12-24 15:08 UTC"
			re := regexp.MustCompile(`(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})`)
			matches := re.FindStringSubmatch(ts)
			if len(matches) >= 3 {
				return matches[1] + " " + matches[2] + " UTC"
			}
			return ts
		},
	}

	tmpl, err := template.New("report").Funcs(funcMap).Parse(tmplContent)
	if err != nil {
		return err
	}

	td := NewTemplateData(rd)
	return tmpl.Execute(w, td)
}
