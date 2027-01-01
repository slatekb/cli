package scan

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/slatekb/cli/pkg/refmon"
)

// DefaultLockFile is the default lockfile name created by --write-lock.
const DefaultLockFile = "mcp.lock"

// LockFormatVersion identifies the mcp.lock schema version.
const LockFormatVersion = 1

// LockEntry records the canonical SHA-256 hash and metadata of one tracked file.
type LockEntry struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// LockFile is the deterministic sorted manifest written to mcp.lock.
type LockFile struct {
	Version    int         `json:"version"`
	MerkleRoot string      `json:"merkle_root"`
	Files      []LockEntry `json:"files"`
}

// CanonicalFileHash computes a domain-separated canonical SHA-256 over a file's
// relative path and exact byte contents using pkg/refmon.
func CanonicalFileHash(relPath string, data []byte) [32]byte {
	w := refmon.NewCanonicalWriter("slatekb.mcp_lock.file.v1")
	w.WriteString(relPath)
	w.WriteBytes(data)
	return w.Sum256()
}

// BuildLockFile builds a deterministic sorted LockFile and RFC 6962 Merkle root
// over all discovered files.
func BuildLockFile(files []ScannedFile) LockFile {
	sorted := make([]ScannedFile, len(files))
	copy(sorted, files)
	slices.SortFunc(sorted, func(a, b ScannedFile) int {
		return strings.Compare(a.RelPath, b.RelPath)
	})

	entries := make([]LockEntry, 0, len(sorted))
	leaves := make([][32]byte, 0, len(sorted))
	for _, f := range sorted {
		sum := CanonicalFileHash(f.RelPath, f.Data)
		leaves = append(leaves, sum)
		entries = append(entries, LockEntry{
			Path:   f.RelPath,
			Kind:   string(f.Kind),
			SHA256: hex.EncodeToString(sum[:]),
			Size:   int64(len(f.Data)),
		})
	}
	root := refmon.ComputeMerkleRoot(leaves)
	return LockFile{
		Version:    LockFormatVersion,
		MerkleRoot: hex.EncodeToString(root[:]),
		Files:      entries,
	}
}

// WriteLockFile writes lf as deterministic sorted JSON with a trailing newline.
func WriteLockFile(path string, lf LockFile) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create lock directory: %w", err)
		}
	}
	raw, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		return fmt.Errorf("write lock file %s: %w", path, err)
	}
	return nil
}

// ReadLockFile parses an existing mcp.lock file from disk.
func ReadLockFile(path string) (LockFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return LockFile{}, fmt.Errorf("read lock file %s: %w", path, err)
	}
	var lf LockFile
	if err := json.Unmarshal(raw, &lf); err != nil {
		return LockFile{}, fmt.Errorf("parse lock file %s: %w", path, err)
	}
	if lf.Version != LockFormatVersion {
		return LockFile{}, fmt.Errorf("unsupported lock file version %d in %s", lf.Version, path)
	}
	return lf, nil
}

// CheckLockDrift compares current discovered files against expected and returns
// high-severity mcp-drift findings for tampering, additions, modifications, or removals.
func CheckLockDrift(lockRelPath string, expected LockFile, current []ScannedFile) []Finding {
	var out []Finding

	// Verify lockfile internal Merkle root consistency first.
	if !verifyLockMerkleRoot(expected) {
		out = append(out, Finding{
			RuleID:   "SCAN-LOCK-001",
			Category: CategoryMCPDrift,
			Severity: SeverityHigh,
			File:     lockRelPath,
			Message:  "lockfile merkle_root does not match its file entries (possible lockfile tampering)",
			Hint:     "Inspect git diff of mcp.lock and regenerate with 'kb scan --write-lock' after review.",
		})
	}

	curLock := BuildLockFile(current)
	expMap := make(map[string]LockEntry, len(expected.Files))
	for _, e := range expected.Files {
		expMap[e.Path] = e
	}
	curMap := make(map[string]LockEntry, len(curLock.Files))
	for _, e := range curLock.Files {
		curMap[e.Path] = e
	}

	allPaths := make([]string, 0, len(expMap)+len(curMap))
	seen := make(map[string]struct{}, len(expMap)+len(curMap))
	for p := range expMap {
		seen[p] = struct{}{}
		allPaths = append(allPaths, p)
	}
	for p := range curMap {
		if _, ok := seen[p]; !ok {
			allPaths = append(allPaths, p)
		}
	}
	slices.Sort(allPaths)

	for _, p := range allPaths {
		exp, inExp := expMap[p]
		cur, inCur := curMap[p]
		switch {
		case !inExp && inCur:
			out = append(out, Finding{
				RuleID:   "SCAN-LOCK-002",
				Category: CategoryMCPDrift,
				Severity: SeverityHigh,
				File:     p,
				Message:  fmt.Sprintf("new %s file added since lock (%s)", cur.Kind, shortHash(cur.SHA256)),
				Detail:   "added",
				Hint:     "Review the new file and update mcp.lock with 'kb scan --write-lock'.",
			})
		case inExp && !inCur:
			out = append(out, Finding{
				RuleID:   "SCAN-LOCK-003",
				Category: CategoryMCPDrift,
				Severity: SeverityHigh,
				File:     p,
				Message:  fmt.Sprintf("locked %s file removed (expected %s)", exp.Kind, shortHash(exp.SHA256)),
				Detail:   "removed",
				Hint:     "Restore the file or update mcp.lock with 'kb scan --write-lock'.",
			})
		case exp.SHA256 != cur.SHA256:
			out = append(out, Finding{
				RuleID:   "SCAN-LOCK-004",
				Category: CategoryMCPDrift,
				Severity: SeverityHigh,
				File:     p,
				Message:  fmt.Sprintf("locked %s file modified (expected %s, got %s)", cur.Kind, shortHash(exp.SHA256), shortHash(cur.SHA256)),
				Detail:   "modified",
				Hint:     "Audit the diff for prompt injection or MCP hijacking, then refresh mcp.lock.",
			})
		}
	}

	return out
}

func verifyLockMerkleRoot(lf LockFile) bool {
	sorted := make([]LockEntry, len(lf.Files))
	copy(sorted, lf.Files)
	slices.SortFunc(sorted, func(a, b LockEntry) int {
		return strings.Compare(a.Path, b.Path)
	})
	leaves := make([][32]byte, 0, len(sorted))
	for _, e := range sorted {
		b, err := hex.DecodeString(e.SHA256)
		if err != nil || len(b) != 32 {
			return false
		}
		var sum [32]byte
		copy(sum[:], b)
		leaves = append(leaves, sum)
	}
	root := refmon.ComputeMerkleRoot(leaves)
	return strings.EqualFold(lf.MerkleRoot, hex.EncodeToString(root[:]))
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// ResolveLockPath resolves lockFile relative to root when not absolute.
func ResolveLockPath(root, lockFile string) (absPath string, relDisplay string, err error) {
	if strings.TrimSpace(lockFile) == "" {
		lockFile = DefaultLockFile
	}
	if filepath.IsAbs(lockFile) {
		absPath = filepath.Clean(lockFile)
	} else {
		info, statErr := os.Stat(root)
		base := root
		if statErr == nil && !info.IsDir() {
			base = filepath.Dir(root)
		}
		absPath, err = filepath.Abs(filepath.Join(base, lockFile))
		if err != nil {
			return "", "", err
		}
	}
	if rel, relErr := filepath.Rel(root, absPath); relErr == nil && !strings.HasPrefix(rel, "..") {
		relDisplay = filepath.ToSlash(rel)
	} else {
		relDisplay = lockFile
	}
	return absPath, relDisplay, nil
}
