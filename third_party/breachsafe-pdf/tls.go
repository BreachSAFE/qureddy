// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// TLS score properties and attributed factors -> one HTML and PDF assessment.
// Only the scanner selects the path, evaluates protection and applies grade limits.
package main

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type tlsAssessment struct {
	Protocol, Protection, Fallback, Issuer string
	Minimum, Maximum, Raw, Total           int64
	Percent                                float64
	Factors                                []tlsFactor
}

type tlsFactor struct {
	Category string `json:"category"`
	Label    string `json:"factor"`
	Points   *int32 `json:"points"`
	Source   string `json:"source"`
}

// SignedPoints keeps measured zeros distinct from missing contributions.
func (f tlsFactor) SignedPoints() string {
	return fmt.Sprintf("%+d", *f.Points)
}

func (f tlsFactor) Deduction() bool {
	return *f.Points < 0
}

func (rd *ReportData) readTLS(props map[string]string) error {
	s := rd.Scan
	if s.ScannerName != "tls" {
		return nil
	}
	const prefix = "qureddy:scan.quscore_"
	var panel tlsAssessment
	// Archived reports may predate all five properties. Never fill a partial
	// panel from inventory levels, other probes or the prose of a finding.
	for _, key := range []string{"protocol", "protection", "fallback", "issuer", "raw"} {
		if _, present := props[prefix+key]; present {
			rd.TLS = &panel
			break
		}
	}
	if rd.TLS == nil {
		return nil
	}
	panel.Protocol = strings.TrimSpace(props[prefix+"protocol"])
	panel.Protection = strings.TrimSpace(props[prefix+"protection"])
	panel.Fallback = strings.TrimSpace(props[prefix+"fallback"])
	panel.Issuer = strings.TrimSpace(props[prefix+"issuer"])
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
	return panel.readPoints(s.QuScore, props[prefix+"min"], props[prefix+"max"], props[prefix+"raw"], props[prefix+"factors"])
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
