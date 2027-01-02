// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// CycloneDX metadata, components and annotations -> report fields, findings and evidence.
package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// CBOM represents CycloneDX 1.7 BOM with QuReddy extensions
type CBOM struct {
	BOMFormat   string       `json:"bomFormat"`
	SpecVersion string       `json:"specVersion"`
	Metadata    CBOMMetadata `json:"metadata"`
	Components  []Component  `json:"components"`
	Annotations []Annotation `json:"annotations"`
}

type ToolInventory struct {
	Components []Component `json:"components"`
}

type CBOMMetadata struct {
	Tools      ToolInventory `json:"tools"`
	Timestamp  string        `json:"timestamp"`
	Component  Component     `json:"component"`
	Properties []Property    `json:"properties"`
}

type Component struct {
	Version          string                     `json:"version"`
	BOMRef           string                     `json:"bom-ref"`
	Name             string                     `json:"name"`
	Type             string                     `json:"type"`
	Evidence         Evidence                   `json:"evidence"`
	Properties       []Property                 `json:"properties"`
	CryptoProperties map[string]json.RawMessage `json:"cryptoProperties"`
	// Populated only by validatePEM from the native CycloneDX properties.
	Certificate struct {
		IssuerName    string
		NotValidAfter string
		Fingerprint   struct{ Alg, Content string }
	} `json:"-"`
}

type Evidence struct {
	Occurrences []Occurrence `json:"occurrences"`
}

type Occurrence struct {
	Location          string `json:"location"`
	AdditionalContext string `json:"additionalContext"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Annotation struct {
	BOMRef    string   `json:"bom-ref"`
	Subjects  []string `json:"subjects"`
	Timestamp string   `json:"timestamp"`
	Text      string   `json:"text"`
}

// ScanProperties maps 1:1 from qureddy:* properties in CBOM
type ScanProperties struct {
	// Core scan identifiers
	ID              string `prop:"qureddy:scan.id"`
	StartedAt       string `prop:"qureddy:scan.started_at"`
	CompletedAt     string `prop:"qureddy:scan.completed_at"`
	Status          string `prop:"qureddy:scan.status"`
	FailureCategory string `prop:"qureddy:scan.failure_category"`

	// QuScore
	QuScore       string `prop:"qureddy:scan.quscore"`
	QuScoreRating string `prop:"qureddy:scan.quscore_rating"`
	QuScoreReason string `prop:"qureddy:scan.quscore_reason"`
	QuScoreScope  string `prop:"qureddy:scan.quscore_scope"`
	QuScoreStatus string `prop:"qureddy:scan.quscore_status"`

	// NIST levels
	NISTQuantumSecurityLevelMax string `prop:"qureddy:scan.nist_quantum_security_level_max"`
	NISTNegotiated              string `prop:"qureddy:scan.nist.negotiated"`
	SMTPGroup                   string `prop:"qureddy:email.smtp.negotiated_group"`
	SMTPIssuer                  string `prop:"qureddy:email.smtp.issuer_algorithm"`
	SMTPIssuerLevel             string `prop:"qureddy:email.smtp.issuer_level"`

	// Finding summary
	FindingCount    string `prop:"qureddy:scan.finding_count"`
	HighestSeverity string `prop:"qureddy:scan.highest_severity"`

	// Readiness & status
	Readiness          string `prop:"qureddy:scan.readiness"`
	EffectiveReadiness string `prop:"qureddy:scan.effective_readiness"`
	PQCSupport         string `prop:"qureddy:scan.pqc_support"`
	HygieneStatus      string `prop:"qureddy:scan.hygiene_status"`
	HNDLExposure       string `prop:"qureddy:scan.hndl_exposure"`
	Headline           string `prop:"qureddy:scan.headline"`
	RecommendedAction  string `prop:"qureddy:scan.recommended_action"`
	ReasonCodes        string `prop:"qureddy:scan.reason_codes"`

	// Axes
	AxisAuthentication      string `prop:"qureddy:scan.axis.authentication"`
	AxisDowngradeResistance string `prop:"qureddy:scan.axis.downgrade_resistance"`
	AxisKeyExchange         string `prop:"qureddy:scan.axis.key_exchange"`
	AxisProtocolHygiene     string `prop:"qureddy:scan.axis.protocol_hygiene"`

	// Display strings (human-readable)
	DisplayOverallStatus     string `prop:"qureddy:scan.display.overall_status"`
	DisplayCurrentHygiene    string `prop:"qureddy:scan.display.current_hygiene"`
	DisplayQuantumProtection string `prop:"qureddy:scan.display.quantum_protection"`
	DisplayFutureQuantumRisk string `prop:"qureddy:scan.display.future_quantum_risk"`
	DisplayEvaluation        string `prop:"qureddy:scan.display.evaluation"`

	// Display evaluation sub-properties
	DisplayEvaluationRecommendedAction string `prop:"qureddy:scan.display.evaluation.recommended_action"`
	DisplayEvaluationHardening         string `prop:"qureddy:scan.display.evaluation.hardening"`
	DisplayEvaluationHNDLRisk          string `prop:"qureddy:scan.display.evaluation.hndl_risk"`
	DisplayEvaluationProtection        string `prop:"qureddy:scan.display.evaluation.protection"`
	DisplayEvaluationObservedFacts     string `prop:"qureddy:scan.display.evaluation.observed_facts"`

	// Scanner info
	ScannerName   string `prop:"qureddy:scan.scanner_name"`
	PolicyID      string `prop:"qureddy:scan.policy_id"`
	PolicyVersion string `prop:"qureddy:scan.policy_version"`
	TotalAttempts string `prop:"qureddy:scan.total_attempts"`

	// Provenance
	ProvenanceDistribution string `prop:"qureddy:provenance.distribution"`
}

// TargetProperties maps 1:1 from qureddy:target.* properties
type TargetProperties struct {
	Locator       string `prop:"qureddy:target.locator"`
	Subject       string `prop:"qureddy:target.subject"`
	Host          string `prop:"qureddy:target.host"`
	Port          string `prop:"qureddy:target.port"`
	Scheme        string `prop:"qureddy:target.scheme"`
	SNI           string `prop:"qureddy:target.sni"`
	OriginalInput string `prop:"qureddy:target.original_input"`
}

// Finding represents a parsed annotation/finding
type Finding struct {
	// From bom-ref
	BOMRef string

	// Parsed from text (1:1 mapping)
	Title           string
	Description     string
	FindingRef      string
	FindingHash     string
	RuleID          string
	FindingType     string
	Readiness       string
	Severity        string
	Runtime         string
	EvidenceIDs     string
	CertificateRefs []string
	References      []string
	Confidence      string
	CWE             string // optional
}

// ReportData is the complete extracted data from CBOM
type ReportData struct {
	// CycloneDX metadata
	BOMFormat   string
	SpecVersion string
	Timestamp   string

	// Component (target)
	ComponentName                string
	ComponentType                string
	ScannerVersion               string
	InventoryLevels              string
	Minimum, Maximum, Raw, Total int64
	Percent                      float64
	Factors                      []scoreFactor

	// Extracted properties
	Scan   ScanProperties
	Target TargetProperties

	// Findings
	Findings              []Finding
	CertificateByEvidence map[string]*Component
	DNSObservations       []DNSObservation
	IKEExchanges          []ikeExchange

	// Coverage entries (multiple values allowed)
	Coverage   []CoverageNote
	DNSPolicy  *DNSPolicy
	TLS        *tlsAssessment
	Signatures []signatureRow
}

// ParseCBOM extracts ReportData from CBOM JSON with 1:1 mapping
func ParseCBOM(data []byte) (*ReportData, error) {
	var cbom CBOM
	if err := json.Unmarshal(data, &cbom); err != nil {
		return nil, fmt.Errorf("failed to parse CBOM JSON: %w", err)
	}

	rd := &ReportData{
		BOMFormat:     cbom.BOMFormat,
		SpecVersion:   cbom.SpecVersion,
		Timestamp:     cbom.Metadata.Timestamp,
		ComponentName: cbom.Metadata.Component.Name,
		ComponentType: cbom.Metadata.Component.Type,
	}

	props, err := rd.readMetadata(cbom.Metadata)
	if err != nil {
		return nil, err
	}
	rd.Scan = scanProperties(props)
	if rd.Scan.ScannerName == "ike" {
		rd.IKEExchanges = ikeExchanges(props)
	}
	if err := rd.Scan.checkGrade(); err != nil {
		return nil, err
	}
	if err := rd.readScore(props); err != nil {
		return nil, err
	}
	if err := rd.readTLS(props); err != nil {
		return nil, err
	}
	if err := rd.readDetails(props); err != nil {
		return nil, err
	}
	rd.Target = targetProperties(props)
	if err := rd.indexCertificates(cbom.Components); err != nil {
		return nil, err
	}
	if rd.TLS != nil {
		rd.TLS.Offered, err = offeredTLSVersions(cbom.Components)
		if err != nil {
			return nil, err
		}
		for _, prop := range cbom.Metadata.Component.Properties {
			if prop.Name == "qureddy:protocol.not_offered" && prop.Value != "" {
				rd.TLS.Rejected = strings.Split(prop.Value, ",")
			}
		}
	}
	if err := rd.checkReportRefs(&cbom); err != nil {
		return nil, err
	}
	// Parse findings from annotations
	for _, ann := range cbom.Annotations {
		if !strings.HasPrefix(ann.BOMRef, "annotation/finding/") {
			continue
		}

		f := parseFindingAnnotation(ann)
		// A signature finding can name the algorithm as its subject. Its
		// evidence references still identify the exact certificate occurrence.
		for ref := range strings.SplitSeq(f.EvidenceIDs, ", ") {
			if rd.CertificateByEvidence[ref] != nil {
				f.CertificateRefs = append(f.CertificateRefs, ref)
			}
		}
		rd.Findings = append(rd.Findings, f)
	}

	return rd, nil
}

func scanProperties(propMap map[string]string) ScanProperties {
	scan := ScanProperties{
		ID:                          propMap["qureddy:scan.id"],
		StartedAt:                   propMap["qureddy:scan.started_at"],
		CompletedAt:                 propMap["qureddy:scan.completed_at"],
		Status:                      propMap["qureddy:scan.status"],
		FailureCategory:             propMap["qureddy:scan.failure_category"],
		QuScore:                     propMap["qureddy:scan.quscore"],
		QuScoreRating:               propMap["qureddy:scan.quscore_rating"],
		QuScoreReason:               propMap["qureddy:scan.quscore_reason"],
		QuScoreScope:                propMap["qureddy:scan.quscore_scope"],
		QuScoreStatus:               propMap["qureddy:scan.quscore_status"],
		NISTQuantumSecurityLevelMax: propMap["qureddy:scan.nist_quantum_security_level_max"],
		NISTNegotiated:              propMap["qureddy:scan.nist.negotiated"],
		SMTPGroup:                   propMap["qureddy:email.smtp.negotiated_group"],
		SMTPIssuer:                  propMap["qureddy:email.smtp.issuer_algorithm"],
		SMTPIssuerLevel:             propMap["qureddy:email.smtp.issuer_level"],
		FindingCount:                propMap["qureddy:scan.finding_count"],
		HighestSeverity:             propMap["qureddy:scan.highest_severity"],
		Readiness:                   propMap["qureddy:scan.readiness"],
		EffectiveReadiness:          propMap["qureddy:scan.effective_readiness"],
		PQCSupport:                  propMap["qureddy:scan.pqc_support"],
		HygieneStatus:               propMap["qureddy:scan.hygiene_status"],
		HNDLExposure:                propMap["qureddy:scan.hndl_exposure"],
		Headline:                    propMap["qureddy:scan.headline"],
		RecommendedAction:           propMap["qureddy:scan.recommended_action"],
		ReasonCodes:                 propMap["qureddy:scan.reason_codes"],
		AxisAuthentication:          propMap["qureddy:scan.axis.authentication"],
		AxisDowngradeResistance:     propMap["qureddy:scan.axis.downgrade_resistance"],
		AxisKeyExchange:             propMap["qureddy:scan.axis.key_exchange"],
		AxisProtocolHygiene:         propMap["qureddy:scan.axis.protocol_hygiene"],
		ScannerName:                 propMap["qureddy:scan.scanner_name"],
		PolicyID:                    propMap["qureddy:scan.policy_id"],
		PolicyVersion:               propMap["qureddy:scan.policy_version"],
		TotalAttempts:               propMap["qureddy:scan.total_attempts"],
		ProvenanceDistribution:      propMap["qureddy:provenance.distribution"],
	}

	setDisplay(&scan, propMap)
	return scan
}

func setDisplay(scan *ScanProperties, propMap map[string]string) {
	scan.DisplayOverallStatus = propMap["qureddy:scan.display.overall_status"]
	scan.DisplayCurrentHygiene = propMap["qureddy:scan.display.current_hygiene"]
	scan.DisplayQuantumProtection = propMap["qureddy:scan.display.quantum_protection"]
	scan.DisplayFutureQuantumRisk = propMap["qureddy:scan.display.future_quantum_risk"]
	scan.DisplayEvaluation = propMap["qureddy:scan.display.evaluation"]
	scan.DisplayEvaluationRecommendedAction = propMap["qureddy:scan.display.evaluation.recommended_action"]
	scan.DisplayEvaluationHardening = propMap["qureddy:scan.display.evaluation.hardening"]
	scan.DisplayEvaluationHNDLRisk = propMap["qureddy:scan.display.evaluation.hndl_risk"]
	scan.DisplayEvaluationProtection = propMap["qureddy:scan.display.evaluation.protection"]
	scan.DisplayEvaluationObservedFacts = propMap["qureddy:scan.display.evaluation.observed_facts"]
}

// parseFindingAnnotation extracts fields from annotation text
func parseFindingAnnotation(ann Annotation) Finding {
	f := Finding{
		BOMRef: ann.BOMRef,
	}

	lines := strings.Split(ann.Text, "\n")
	if len(lines) >= 1 {
		f.Title = lines[0]
	}
	if len(lines) < 2 {
		return f
	}
	f.Description = lines[1]

	// Parse key-value lines
	for _, line := range lines[2:] {
		line = strings.TrimSpace(line)
		if idx := strings.Index(line, ": "); idx > 0 {
			key := line[:idx]
			value := line[idx+2:]

			f.setAnnotation(key, value)
		}
	}

	return f
}

func (f *Finding) setAnnotation(key, value string) {
	switch key {
	case "Finding reference":
		f.FindingRef = value
	case "Finding hash":
		f.FindingHash = value
	case "Rule ID":
		f.RuleID = value
	case "Finding type":
		f.FindingType = value
	case "Readiness":
		f.Readiness = value
	case "Severity":
		f.Severity = value
	case "Runtime":
		f.Runtime = value
	case "Evidence IDs":
		f.EvidenceIDs = value
	case "Confidence":
		f.Confidence = value
	case "CWE":
		f.CWE = value
	case "Reference":
		f.References = append(f.References, value)
	}
}
