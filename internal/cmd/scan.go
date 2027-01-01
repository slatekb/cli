package cmd

import (
	"fmt"
	"io"
	"strings"

	"github.com/slatekb/cli/internal/scan"
	"github.com/slatekb/cli/internal/version"
)

// ScanUsage returns usage help for `kb scan`.
func ScanUsage() string {
	return `Usage: kb scan [path] [options]
  Zero-account local security and hygiene scanner for AI agent instructions,
  memory files, settings, hooks, and MCP configs (defaults to current directory).

Options:
  --format text|json|sarif   output format (default text; sarif outputs SARIF 2.1.0)
  --json                     shorthand for --format json
  --write-lock               write canonical SHA-256 + Merkle root manifest (mcp.lock)
  --check-lock               verify tracked agent and MCP files against mcp.lock
  --lock-file PATH           lock file path (default mcp.lock, relative to [path])
  --strict                   exit 1 on medium warnings in addition to high/critical findings
  --help, -h                 show this help

Checks:
  stale-path                 broken repo-relative paths in agent instructions
  contradiction / bloat      conflicting tool/workflow rules and MEMORY.md > 180 lines
  unicode / injection        invisible/bidi/tag Unicode, hidden HTML comments, config hijack
  secret-leak                embedded API keys, tokens, and PEM private keys
  mcp-drift                  added, removed, or modified files vs mcp.lock

Examples:
  kb scan
  kb scan ./my-repo --format sarif > scan.sarif
  kb scan --write-lock && kb scan --check-lock --strict
`
}

type scanCLIOpts struct {
	scanOpts scan.Options
	format   string
	help     bool
}

// ParseScanArgs parses CLI flags and optional positional path for `kb scan`.
func ParseScanArgs(args []string) (scanCLIOpts, error) {
	out := scanCLIOpts{
		scanOpts: scan.Options{
			Root:     ".",
			LockFile: scan.DefaultLockFile,
		},
		format: "text",
	}

	var pos []string
	formatExplicit := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if a == "-h" || a == "--help" || (i == 0 && a == "help") {
			out.help = true
			return out, nil
		}
		if strings.HasPrefix(a, "--") && len(a) > 2 {
			key := a[2:]
			val := ""
			inline := false
			if eq := strings.IndexByte(key, '='); eq >= 0 {
				val = key[eq+1:]
				key = key[:eq]
				inline = true
			}
			switch key {
			case "write-lock":
				if inline && val == "false" {
					out.scanOpts.WriteLock = false
				} else {
					out.scanOpts.WriteLock = true
				}
			case "check-lock":
				if inline && val == "false" {
					out.scanOpts.CheckLock = false
				} else {
					out.scanOpts.CheckLock = true
				}
			case "strict":
				if inline && val == "false" {
					out.scanOpts.Strict = false
				} else {
					out.scanOpts.Strict = true
				}
			case "json":
				if !formatExplicit {
					out.format = "json"
				}
			case "format":
				if !inline {
					if i+1 >= len(args) {
						return out, fmt.Errorf("missing value for --format")
					}
					i++
					val = args[i]
				}
				val = strings.ToLower(strings.TrimSpace(val))
				if val != "text" && val != "json" && val != "sarif" {
					return out, fmt.Errorf("invalid --format %q (must be text, json, or sarif)", val)
				}
				out.format = val
				formatExplicit = true
			case "lock-file":
				if !inline {
					if i+1 >= len(args) {
						return out, fmt.Errorf("missing value for --lock-file")
					}
					i++
					val = args[i]
				}
				if strings.TrimSpace(val) == "" {
					return out, fmt.Errorf("--lock-file requires a non-empty path")
				}
				out.scanOpts.LockFile = val
			default:
				return out, fmt.Errorf("unknown flag --%s for scan", key)
			}
			continue
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			return out, fmt.Errorf("unknown flag %s for scan", a)
		}
		pos = append(pos, a)
	}

	if len(pos) > 1 {
		return out, fmt.Errorf("scan takes at most one path argument (got %d)", len(pos))
	}
	if len(pos) == 1 {
		out.scanOpts.Root = pos[0]
	}
	if out.scanOpts.WriteLock && out.scanOpts.CheckLock {
		return out, fmt.Errorf("--write-lock and --check-lock cannot be used together")
	}
	return out, nil
}

func runScan(args []string, stdout, stderr io.Writer) int {
	parsed, err := ParseScanArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "kb scan: %v\n", err)
		fmt.Fprint(stderr, ScanUsage())
		return 2
	}
	if parsed.help {
		fmt.Fprint(stderr, ScanUsage())
		return 0
	}

	rep, err := scan.Run(parsed.scanOpts)
	if err != nil {
		fmt.Fprintf(stderr, "kb scan: %v\n", err)
		return 1
	}

	switch parsed.format {
	case "json":
		raw, err := scan.FormatJSON(rep)
		if err != nil {
			fmt.Fprintf(stderr, "kb scan: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(raw)
	case "sarif":
		raw, err := scan.FormatSARIF(rep, version.Version)
		if err != nil {
			fmt.Fprintf(stderr, "kb scan: %v\n", err)
			return 1
		}
		_, _ = stdout.Write(raw)
	default:
		fmt.Fprint(stdout, scan.FormatText(rep))
	}

	return rep.ExitCode(parsed.scanOpts.Strict)
}
