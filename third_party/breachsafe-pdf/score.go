// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Read the scanner's grade and citations once for HTML and PDF.
package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

type scoreFactor struct {
	Category  string `json:"category"`
	Label     string `json:"factor"`
	Points    *int32 `json:"points"`
	Source    string `json:"source"`
	Highlight bool   `json:"-"`
}

// SignedPoints keeps measured zeros distinct from missing contributions.
func (f scoreFactor) SignedPoints() string {
	return fmt.Sprintf("%+d", *f.Points)
}

func (f scoreFactor) Deduction() bool {
	return *f.Points < 0
}

// Reuse the same scanner highlights in the headline and the points table.
func (p *ReportData) Highlighted(category string) bool {
	return slices.ContainsFunc(p.Factors, func(f scoreFactor) bool {
		return f.Category == category && f.Highlight
	})
}

// Split the existing role and observation without assigning points or classifying algorithms.
func (f scoreFactor) Role() string {
	if role, _, ok := strings.Cut(f.Label, " · "); ok {
		return role
	}
	return strings.ReplaceAll(f.Category, "_", " ")
}

func (f scoreFactor) Observation() string {
	return strings.TrimPrefix(f.Label, f.Role()+" · ")
}

// DNS policy uses its own units. Message points are normalized by the scanner.
func (rd *ReportData) readScore(props map[string]string) error {
	const prefix = "qureddy:scan.quscore_"
	s := rd.Scan
	if s.QuScore != "" {
		var errScore, errMin, errMax error
		rd.Total, errScore = strconv.ParseInt(s.QuScore, 10, 32)
		rd.Minimum, errMin = strconv.ParseInt(props[prefix+"min"], 10, 32)
		rd.Maximum, errMax = strconv.ParseInt(props[prefix+"max"], 10, 32)
		if errScore != nil || errMin != nil || errMax != nil ||
			rd.Minimum >= rd.Maximum || rd.Total < rd.Minimum || rd.Total > rd.Maximum {
			return fmt.Errorf("invalid assessment range or score")
		}
		rd.Percent = 100 * float64(rd.Total-rd.Minimum) / float64(rd.Maximum-rd.Minimum)
	} else if s.QuScoreRating != "" {
		return fmt.Errorf("rating without a score")
	}
	// Incomplete inventories can still contain measured contributions.
	if s.QuScoreScope == "dns" || (s.QuScore == "" && props[prefix+"factors"] == "") {
		return nil
	}
	var rows struct {
		Factors []scoreFactor `json:"factors"`
	}
	if err := json.Unmarshal([]byte(props[prefix+"factors"]), &rows); err != nil || len(rows.Factors) == 0 {
		return fmt.Errorf("invalid assessment factors")
	}
	rd.Factors = rows.Factors
	sum := rd.Minimum
	highlights := strings.Split(props[prefix+"highlights"], ",")
	for i, f := range rd.Factors {
		if f.Category == "" || f.Label == "" || f.Points == nil {
			return fmt.Errorf("incomplete assessment factor")
		}
		if f.Source == "" && !(s.ScannerName == "ssh" && *f.Points == 0 && (f.Category == "mac" || f.Category == "cipher")) {
			return fmt.Errorf("missing assessment evidence")
		}
		sum += int64(*f.Points)
		rd.Factors[i].Highlight = *f.Points > 0 && slices.Contains(highlights, f.Category)
	}
	switch s.ScannerName {
	case "tls":
		raw, err := strconv.ParseInt(props[prefix+"raw"], 10, 32)
		if err != nil || raw != sum {
			return fmt.Errorf("TLS factors disagree with raw score")
		}
		rd.Raw = raw
	case "ssh":
		if sum != rd.Total {
			return fmt.Errorf("SSH factors disagree with offer score")
		}
	case "ike":
		if s.QuScoreScope != "ike_exposure" || props[prefix+"method"] != "ike-exposure-v2" ||
			s.QuScoreRating == "" || s.QuScoreStatus != "limited" || len(rd.Factors) != 1 ||
			rd.Factors[0].Category != "protocol" || sum != rd.Total {
			return fmt.Errorf("inconsistent IKE exposure assessment")
		}
	}
	return nil
}

// Occurrences can repeat on multiple components. A failed control may occur
// only on the target. Resolve the citations before rendering either document.
func (rd *ReportData) checkReportRefs(bom *CBOM) error {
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
	for _, f := range rd.Factors {
		if f.Source != "" && !refs[f.Source] {
			return fmt.Errorf("unresolved score evidence")
		}
	}
	for _, s := range rd.Signatures {
		if !refs[s.EvidenceID] {
			return fmt.Errorf("unresolved signature evidence")
		}
	}
	if rd.TLS != nil {
		return rd.checkTLSRefs(refs)
	}
	return nil
}
