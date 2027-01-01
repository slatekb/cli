package scan

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// FormatText renders a human-readable summary of a scan report.
func FormatText(r *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "kb scan: %s (%d agent file(s) scanned)\n", r.Root, r.Summary.FilesScanned)
	if r.LockStatus != "" {
		switch r.LockStatus {
		case "written":
			fmt.Fprintf(&b, "lock:    wrote %s (merkle %s)\n", r.LockPath, shortHash(r.MerkleRoot))
		case "ok":
			fmt.Fprintf(&b, "lock:    ok (%s matches %d file(s))\n", r.LockPath, r.Summary.FilesScanned)
		case "drift":
			fmt.Fprintf(&b, "lock:    DRIFT detected against %s\n", r.LockPath)
		}
	}

	if len(r.Findings) == 0 {
		b.WriteString("status:  clean (0 findings)\n")
		return b.String()
	}

	b.WriteByte('\n')
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(&b, "%-10s %-16s %s  %s\n", "["+strings.ToUpper(string(f.Severity))+"]", string(f.Category), loc, f.Message)
		if f.Hint != "" {
			fmt.Fprintf(&b, "  hint: %s\n", f.Hint)
		}
	}

	fmt.Fprintf(&b, "\nsummary: %d finding(s) (%d critical, %d high, %d medium, %d info)\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Info)
	return b.String()
}

// FormatJSON renders the scan report as indented JSON.
func FormatJSON(r *Report) ([]byte, error) {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// --- SARIF 2.1.0 output ---

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	ShortDescription sarifMessage `json:"shortDescription"`
	DefaultConfig    sarifConfig  `json:"defaultConfiguration"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

var sarifRuleCatalog = []sarifRule{
	{ID: "SCAN-UNI-001", Name: "UnicodeBackdoor", ShortDescription: sarifMessage{Text: "Disallowed invisible or bidirectional Unicode character"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-INJ-001", Name: "HiddenHTMLPromptInjection", ShortDescription: sarifMessage{Text: "Hidden HTML comment containing suspicious instruction or shell terms"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-CFG-001", Name: "ProviderOverrideHijack", ShortDescription: sarifMessage{Text: "Provider or API base URL override in checked-in agent configuration"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-CFG-002", Name: "PipeToShellExecution", ShortDescription: sarifMessage{Text: "Suspicious remote download or base64 payload piped to shell"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-SEC-001", Name: "CredentialLeak", ShortDescription: sarifMessage{Text: "Embedded API key or token in agent configuration"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-SEC-002", Name: "PrivateKeyLeak", ShortDescription: sarifMessage{Text: "Embedded PEM private key material in agent configuration"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-PATH-001", Name: "StaleRepoPath", ShortDescription: sarifMessage{Text: "Referenced repository path does not exist on disk"}, DefaultConfig: sarifConfig{Level: "warning"}},
	{ID: "SCAN-CON-001", Name: "ConflictingToolRule", ShortDescription: sarifMessage{Text: "Conflicting package manager or toolchain rules across agent instructions"}, DefaultConfig: sarifConfig{Level: "warning"}},
	{ID: "SCAN-CON-002", Name: "ContradictoryDirective", ShortDescription: sarifMessage{Text: "Contradictory positive and negative directive in agent instructions"}, DefaultConfig: sarifConfig{Level: "warning"}},
	{ID: "SCAN-MEM-001", Name: "MemoryTruncationCliff", ShortDescription: sarifMessage{Text: "MEMORY.md approaches or exceeds the 200-line silent truncation cliff"}, DefaultConfig: sarifConfig{Level: "warning"}},
	{ID: "SCAN-LOCK-001", Name: "LockfileTampered", ShortDescription: sarifMessage{Text: "mcp.lock Merkle root mismatch"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-LOCK-002", Name: "LockfileDriftAdded", ShortDescription: sarifMessage{Text: "Untracked agent or MCP file added since mcp.lock"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-LOCK-003", Name: "LockfileDriftRemoved", ShortDescription: sarifMessage{Text: "Locked agent or MCP file removed since mcp.lock"}, DefaultConfig: sarifConfig{Level: "error"}},
	{ID: "SCAN-LOCK-004", Name: "LockfileDriftModified", ShortDescription: sarifMessage{Text: "Locked agent or MCP file modified since mcp.lock"}, DefaultConfig: sarifConfig{Level: "error"}},
}

// FormatSARIF renders the scan report as SARIF 2.1.0 JSON for GitHub Code Scanning and CI.
func FormatSARIF(r *Report, toolVersion string) ([]byte, error) {
	if toolVersion == "" {
		toolVersion = "0.0.0"
	}
	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		loc := sarifLocation{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: f.File},
			},
		}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
		}
		msg := f.Message
		if f.Hint != "" {
			msg = msg + " (" + f.Hint + ")"
		}
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{loc},
		})
	}

	rules := make([]sarifRule, len(sarifRuleCatalog))
	copy(rules, sarifRuleCatalog)
	slices.SortFunc(rules, func(a, b sarifRule) int {
		return strings.Compare(a.ID, b.ID)
	})

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "slatekb-scan",
						Version:        toolVersion,
						InformationURI: "https://slatekb.com",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func sarifLevel(s Severity) string {
	switch s {
	case SeverityCritical, SeverityHigh:
		return "error"
	case SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
