// SPDX-FileCopyrightText: 2026 BreachSAFE
// SPDX-License-Identifier: LicenseRef-QuReddy-1.0

// Tool and target properties -> one consistent report identity and inventory.
package main

import (
	"fmt"
	"slices"
	"strings"
)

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
		switch p.Name {
		case "qureddy:scan.coverage":
			rd.Coverage = append(rd.Coverage, p.Value)
		case "qureddy:scan.nist_quantum_security_level":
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
		"qureddy:scan.quscore_rating", "qureddy:scan.quscore_reason":
		return true
	}
	return false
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
