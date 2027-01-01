package scan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const maxFileBytes = 2 << 20 // 2 MiB per config/instruction file

var skippedDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
	".venv":        {},
	"venv":         {},
	"target":       {},
	"dist":         {},
	"build":        {},
	"__pycache__":  {},
	".next":        {},
}

// classifyRelPath returns (kind, true) if a slash-normalized relative path
// matches a supported AI agent instruction, memory, settings, or MCP file.
func classifyRelPath(rel string) (FileKind, bool) {
	rel = strings.TrimPrefix(rel, "./")
	if rel == "" || rel == "." {
		return "", false
	}
	base := pathBase(rel)

	// Exact root or nested suffix path matches.
	switch {
	case rel == ".github/copilot-instructions.md" || strings.HasSuffix(rel, "/.github/copilot-instructions.md"):
		return FileKindInstruction, true
	case rel == ".claude/settings.json" || strings.HasSuffix(rel, "/.claude/settings.json"),
		rel == ".claude/settings.local.json" || strings.HasSuffix(rel, "/.claude/settings.local.json"),
		rel == ".vscode/tasks.json" || strings.HasSuffix(rel, "/.vscode/tasks.json"):
		return FileKindSettings, true
	case rel == ".cursor/mcp.json" || strings.HasSuffix(rel, "/.cursor/mcp.json"),
		rel == ".vscode/mcp.json" || strings.HasSuffix(rel, "/.vscode/mcp.json"):
		return FileKindMCP, true
	}

	// Directory-scoped matches: .cursor/rules/*.mdc and .claude/{commands,agents,skills}/**/*.{md,mdx,mdc}
	// Restrict .claude/{commands,agents,skills} to markdown/rule instruction files so helper scripts,
	// CSV data tables, and binary font/image assets inside skill directories are not scanned as prompts.
	if hasPathSegmentPrefix(rel, ".cursor/rules/") && strings.HasSuffix(base, ".mdc") {
		return FileKindInstruction, true
	}
	if hasPathSegmentPrefix(rel, ".claude/commands/") ||
		hasPathSegmentPrefix(rel, ".claude/agents/") ||
		hasPathSegmentPrefix(rel, ".claude/skills/") {
		if isInstructionDocExt(base) {
			return FileKindInstruction, true
		}
		return "", false
	}

	// Basename matches anywhere in the repo.
	switch base {
	case "CLAUDE.md", "AGENTS.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules":
		return FileKindInstruction, true
	case "MEMORY.md":
		return FileKindMemory, true
	case ".mcp.json", "mcp.json":
		return FileKindMCP, true
	}

	return "", false
}

func pathBase(slashPath string) string {
	if idx := strings.LastIndexByte(slashPath, '/'); idx >= 0 {
		return slashPath[idx+1:]
	}
	return slashPath
}

func hasPathSegmentPrefix(rel, segmentPrefix string) bool {
	return strings.HasPrefix(rel, segmentPrefix) || strings.Contains(rel, "/"+segmentPrefix)
}

func isInstructionDocExt(base string) bool {
	low := strings.ToLower(base)
	return strings.HasSuffix(low, ".md") || strings.HasSuffix(low, ".mdx") || strings.HasSuffix(low, ".mdc")
}

// Discover walks root and returns all matching agent files sorted by RelPath.
// excludeAbs, if non-empty, skips that absolute path (used to avoid scanning the lockfile).
func Discover(root string, excludeAbs string) ([]ScannedFile, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", root, err)
	}

	// Allow scanning a single explicit file directly.
	if !info.IsDir() {
		abs, err := filepath.Abs(root)
		if err != nil {
			return nil, err
		}
		if excludeAbs != "" && abs == excludeAbs {
			return nil, nil
		}
		rel := filepath.ToSlash(filepath.Base(abs))
		kind, ok := classifyRelPath(rel)
		if !ok {
			kind = FileKindInstruction
		}
		data, err := readCapped(abs)
		if err != nil {
			return nil, err
		}
		return []ScannedFile{{
			AbsPath: abs,
			RelPath: rel,
			Kind:    kind,
			Data:    data,
		}}, nil
	}

	var files []ScannedFile
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != root {
				if _, skip := skippedDirs[d.Name()]; skip {
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		if excludeAbs != "" && abs == excludeAbs {
			return nil
		}
		relOS, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relOS)
		kind, ok := classifyRelPath(rel)
		if !ok {
			return nil
		}
		data, err := readCapped(abs)
		if err != nil {
			return err
		}
		files = append(files, ScannedFile{
			AbsPath: abs,
			RelPath: rel,
			Kind:    kind,
			Data:    data,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	slices.SortFunc(files, func(a, b ScannedFile) int {
		return strings.Compare(a.RelPath, b.RelPath)
	})
	return files, nil
}

func readCapped(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxFileBytes {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		buf := make([]byte, maxFileBytes)
		n, err := f.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}
	return os.ReadFile(path)
}
