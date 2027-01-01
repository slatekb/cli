// Package scan provides zero-account local security and hygiene scanning for
// AI coding agent instruction, memory, hook, and MCP configuration files.
package scan

// Severity classifies the urgency of a scan finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityInfo     Severity = "info"
)

// Rank returns a numeric sort rank where higher values are more severe.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Category groups findings by deterministic rule family.
type Category string

const (
	CategoryStalePath       Category = "stale-path"
	CategoryContradiction   Category = "contradiction"
	CategoryMemoryBloat     Category = "memory-bloat"
	CategoryUnicodeBackdoor Category = "unicode-backdoor"
	CategoryPromptInjection Category = "prompt-injection"
	CategoryConfigHijack    Category = "config-hijack"
	CategorySecretLeak      Category = "secret-leak"
	CategoryMCPDrift        Category = "mcp-drift"
)

// FileKind classifies a discovered agent configuration or instruction file.
type FileKind string

const (
	FileKindInstruction FileKind = "instruction"
	FileKindMemory      FileKind = "memory"
	FileKindSettings    FileKind = "settings"
	FileKindMCP         FileKind = "mcp"
)

// ScannedFile represents one discovered target file and its contents.
type ScannedFile struct {
	AbsPath string
	RelPath string // slash-normalized path relative to scan root
	Kind    FileKind
	Data    []byte
}

// Finding represents a single deterministic issue detected during a scan.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Category Category `json:"category"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	Line     int      `json:"line,omitempty"`
	Message  string   `json:"message"`
	Detail   string   `json:"detail,omitempty"`
	Hint     string   `json:"hint,omitempty"`
}

// Summary aggregates counts for a scan report.
type Summary struct {
	FilesScanned int `json:"files_scanned"`
	Total        int `json:"total"`
	Critical     int `json:"critical"`
	High         int `json:"high"`
	Medium       int `json:"medium"`
	Info         int `json:"info"`
}

// Options configures a scan run.
type Options struct {
	Root      string
	WriteLock bool
	CheckLock bool
	LockFile  string // default "mcp.lock"; relative to Root unless absolute
	Strict    bool
}

// Report is the complete structured output of a scan.
type Report struct {
	Root       string    `json:"root"`
	Files      []string  `json:"files"`
	Findings   []Finding `json:"findings"`
	Summary    Summary   `json:"summary"`
	LockStatus string    `json:"lock_status,omitempty"`
	LockPath   string    `json:"lock_path,omitempty"`
	MerkleRoot string    `json:"merkle_root,omitempty"`
}

// ExitCode returns 1 when policy thresholds are breached, 0 otherwise.
// By default, critical/high findings or lock drift fail; --strict also fails on medium.
func (r *Report) ExitCode(strict bool) int {
	if r.LockStatus == "drift" {
		return 1
	}
	if r.Summary.Critical > 0 || r.Summary.High > 0 {
		return 1
	}
	if strict && r.Summary.Medium > 0 {
		return 1
	}
	return 0
}
