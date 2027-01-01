package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Run scans opts.Root for agent configuration hygiene and security findings,
// optionally writing or verifying an mcp.lock manifest.
func Run(opts Options) (*Report, error) {
	if opts.WriteLock && opts.CheckLock {
		return nil, fmt.Errorf("--write-lock and --check-lock cannot be used together")
	}
	root := strings.TrimSpace(opts.Root)
	if root == "" {
		root = "."
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve path %s: %w", root, err)
	}
	pathRoot := absRoot
	if info, statErr := os.Stat(absRoot); statErr == nil && !info.IsDir() {
		pathRoot = filepath.Dir(absRoot)
	}

	var lockAbs, lockRel string
	if opts.WriteLock || opts.CheckLock || opts.LockFile != "" {
		lockAbs, lockRel, err = ResolveLockPath(absRoot, opts.LockFile)
		if err != nil {
			return nil, err
		}
	}

	files, err := Discover(absRoot, lockAbs)
	if err != nil {
		return nil, err
	}

	rep := &Report{
		Root:     root,
		Files:    make([]string, 0, len(files)),
		Findings: make([]Finding, 0),
	}
	for _, f := range files {
		rep.Files = append(rep.Files, f.RelPath)
	}

	// Build a lightweight repo path index once so stale-path checks can resolve
	// monorepo/subpackage shorthand paths without extra filesystem walks.
	pathIdx := buildRepoPathIndex(pathRoot)

	// Per-file checks.
	for _, f := range files {
		rep.Findings = append(rep.Findings, checkUnicodeAndSecurity(f)...)
		rep.Findings = append(rep.Findings, checkSecrets(f)...)
		rep.Findings = append(rep.Findings, checkStalePaths(pathRoot, pathIdx, f)...)
	}

	// Cross-file and memory-bloat checks.
	rep.Findings = append(rep.Findings, checkContradictionsAndBloat(files)...)

	// Lockfile write or drift check.
	if opts.WriteLock {
		lf := BuildLockFile(files)
		if err := WriteLockFile(lockAbs, lf); err != nil {
			return nil, err
		}
		rep.LockStatus = "written"
		rep.LockPath = lockRel
		rep.MerkleRoot = lf.MerkleRoot
	} else if opts.CheckLock {
		expected, err := ReadLockFile(lockAbs)
		if err != nil {
			return nil, err
		}
		drift := CheckLockDrift(lockRel, expected, files)
		rep.Findings = append(rep.Findings, drift...)
		rep.LockPath = lockRel
		rep.MerkleRoot = expected.MerkleRoot
		if len(drift) > 0 {
			rep.LockStatus = "drift"
		} else {
			rep.LockStatus = "ok"
		}
	}

	// Deterministic sort: highest severity first, then file, line, rule ID.
	slices.SortFunc(rep.Findings, func(a, b Finding) int {
		if c := b.Severity.Rank() - a.Severity.Rank(); c != 0 {
			return c
		}
		if c := strings.Compare(a.File, b.File); c != 0 {
			return c
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		if c := strings.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		return strings.Compare(a.Message, b.Message)
	})

	rep.Summary.FilesScanned = len(files)
	rep.Summary.Total = len(rep.Findings)
	for _, f := range rep.Findings {
		switch f.Severity {
		case SeverityCritical:
			rep.Summary.Critical++
		case SeverityHigh:
			rep.Summary.High++
		case SeverityMedium:
			rep.Summary.Medium++
		default:
			rep.Summary.Info++
		}
	}

	return rep, nil
}
