package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/internal/mcp"
	"github.com/slatekb/cli/internal/update"
	"github.com/slatekb/cli/internal/version"
)

// ExitStale is the distinct non-retryable exit code (outside sysexits.h 64-78 so
// wrappers never confuse it with EX_TEMPFAIL) returned when the server rejects a
// call with HTTP 409 ESTALE (terminal revoked-memory capability shootdown).
const ExitStale = 86

const staleHumanMessage = "ESTALE: previously read memory was revoked; kill this agent session, discard uncommitted workspace edits, and restart on a fresh capability"

func handleCommandError(prefix string, err error, asJSON bool, stdout, stderr io.Writer) int {
	if client.IsStaleError(err) {
		if asJSON {
			b, _ := json.Marshal(map[string]any{
				"error":     staleHumanMessage,
				"code":      "ESTALE",
				"action":    "kill_and_restart",
				"exit_code": ExitStale,
			})
			fmt.Fprintln(stdout, string(b))
		} else {
			fmt.Fprintln(stderr, staleHumanMessage)
		}
		return ExitStale
	}
	fmt.Fprintf(stderr, "%s: %v\n", prefix, err)
	return 1
}

// Usage prints the top-level CLI usage to w.
func Usage(w io.Writer) {
	fmt.Fprintf(w, `SlateKB kb %s: Local Scanner (kb scan), Claude Protect (kb protect), Knowledge (recall, remember, ...), Dashboards (kb dashboard), Artifacts (kb artifact)
Usage: kb <command> [arguments] [--json]
  scan [path] [--format text|json|sarif] [--write-lock | --check-lock] [--lock-file PATH] [--strict]
    zero-account local scanner for CLAUDE.md, AGENTS.md, hooks, and MCP configs   (kb scan --help)
  protect --claude [--project-dir DIR] [--global] [--dry-run] [--remove] [--self-test] [--json]
    1-command Claude Code PreToolUse sink-gate hook installer + offline self-test   (kb protect --help)
  recall [query] | list | about <path>
    [--project P] [--tags a,b] [--tag T] [--path-prefix P] [--limit N] [--valid-only]
  remember --title T [--body TXT | --text TXT | --file F]
    [--tags a,b] [--paths p1,p2] [--project P] [--agent A] [--provider P] [--supersedes ID]
    [--expires-in SECONDS]   the entry reads as stale after that long (86400 = a day)
  get <id> [--screened] | forget <id> | supersede <old-id> <new-id>
  fork --rw <home-seg-id> [--ro <id,...>] [--ttl 1h] [--fault-budget 5] [--net] [--tainted]
    [--no-raw-tainted] [--no-screened-pull] [--clearance TAGS] [--max-bits 8] [--json]   (kb fork --help)
  faults [--since 1h] [--json] | revoke (--entry <id> | --cap <id>) [--json]
  sink-check --tool <edit|write|bash> --target <target> | --claude-hook   deterministic sink gate (kb sink-check --help)
  sink-approve --cap-id <id> --tool <edit|write|bash> --target <target> --sha256 <hex>   approve one protected sink (admin)
  hook init [--claude] [--json]   print Claude Code PreToolUse hook configuration
  verify-log [--file PATH] [--pin-file PATH | --no-pin] [--repin] [--json]   verify hash-chained Merkle audit log locally
  policy [get | set --tainted-ttl D --screened-ttl D --clean-ttl D --write-limit N --supersede-limit N] [--json]
  snapshot [list | create <name> [--note TXT]] [--json]
  rollback (--to-seq N | --snapshot NAME) [--dry-run] [--include-verified] [--json]
  anomalies [--unacked | --ack ID] [--json]
  segment-schema (set <seg-id> (--file F | --clear) | validate --file S --payload P) [--json]
  dashboard list [--kind metrics|gallery|interactive] | get <slug> | put <slug> [--panels JSON | --spec JSON | --file F]
  dashboard dag <slug> --dag JSON | state <slug> [--since ID] | patch <slug> --state JSON
  dashboard promote <slug> | delete <slug>   (kb dashboard help for flags)
  artifact put <file> --name <name> [--ttl 7d|pin] | list | info <name> | rm <name>
  artifact get <name> [-o <path>] [--if-none-match SHA256]   (kb artifact help; needs an artifacts:* key)
  login [--url URL] [--scope SCOPES] [--name LABEL] [--write-mcp LIST] [--project P] [--agent A]
    [--config-dir DIR] [--no-save]   sign in with a short code; never opens a browser   (kb login --help)
  init --url URL (--token-stdin | --token-env VAR | --token T) [--project P] [--agent A]
    [--write-mcp claude,codex,gemini,cursor] [--config-dir DIR] [--dry-run]   (kb init --help)
  stats | health | mcp | version
  update [--check] [--force]   install the latest release of kb
Env: SLATEKB_URL (default https://slatekb.com), SLATEKB_TOKEN / SLATEKB_WRITE_KEY / SLATEKB_KEY
     SLATEKB_AGENT, SLATEKB_PROVIDER, SLATEKB_MODEL, SLATEKB_PROJECT, SLATEKB_SESSION
     Each SLATEKB_* variable falls back to TROVEKB_*; token falls back to TROVEKB_TOKEN.
Recall/about filters apply to at most 20 server candidates.
`, version.Version)
}

// ParseCoreArgs parses arguments for recall/list/about/remember/get/forget/supersede/stats/health.
func ParseCoreArgs(cfg *config.Config, cmd string, args []string) (map[string]any, bool, error) {
	isRead := cmd == "recall" || cmd == "list" || cmd == "about"
	var allowedValueFlags []string
	allowedBoolFlags := []string{"json"}
	if isRead {
		allowedValueFlags = []string{"project", "tags", "tag", "kind", "path-prefix", "limit"}
		allowedBoolFlags = append(allowedBoolFlags, "valid-only")
	} else if cmd == "remember" {
		allowedValueFlags = []string{
			"title", "body", "text", "file", "tags", "paths",
			"project", "agent", "provider", "model", "session", "kind",
			"supersedes", "expires-in",
		}
	} else if cmd == "get" {
		allowedBoolFlags = append(allowedBoolFlags, "screened")
	}

	var pos []string
	f := newFlagMap()
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			key := strings.TrimLeft(a, "-")
			val := ""
			inline := false
			if eq := strings.IndexByte(key, '='); eq >= 0 {
				val = key[eq+1:]
				key = key[:eq]
				inline = true
			}
			if containsStr(allowedBoolFlags, key) {
				if !inline {
					val = "true"
				}
				f.set(key, val)
				continue
			}
			if !containsStr(allowedValueFlags, key) {
				return nil, false, fmt.Errorf("unknown flag %s", a)
			}
			if !inline {
				if i+1 >= len(args) {
					return nil, false, fmt.Errorf("missing value for %s", a)
				}
				i++
				val = args[i]
			}
			f.set(key, val)
		} else {
			pos = append(pos, a)
		}
	}

	asJSON := f.has("json") && f.get("json") != "false"
	out := map[string]any{}

	if isRead {
		if len(pos) > 1 || (cmd == "list" && len(pos) > 0) {
			return nil, asJSON, fmt.Errorf("unexpected positional argument")
		}
		if cmd == "about" && len(pos) != 1 {
			return nil, asJSON, fmt.Errorf("about requires a path")
		}
		if len(pos) > 0 {
			if cmd == "about" {
				out["path"] = pos[0]
			} else {
				out["query"] = pos[0]
			}
		}
		proj := cfg.Project
		if f.has("project") && f.get("project") != "" {
			proj = f.get("project")
		}
		out["project"] = proj
		out["path_prefix"] = f.get("path-prefix")
		tag := f.get("tag")
		if tag == "" {
			tag = f.get("kind")
		}
		if tag == "preference" {
			tag = "rule"
		}
		out["tag"] = tag
		out["tags"] = splitCSV(f.get("tags"))
		limit := int64(20)
		if f.has("limit") {
			n, err := strconv.ParseInt(f.get("limit"), 10, 64)
			if err != nil || n <= 0 {
				return nil, asJSON, fmt.Errorf("limit must be positive")
			}
			limit = n
		}
		out["limit"] = limit
		out["only_valid"] = f.has("valid-only") && f.get("valid-only") != "false"
		return out, asJSON, nil
	}

	if cmd == "remember" {
		if len(pos) > 0 {
			return nil, asJSON, fmt.Errorf("remember takes flags, not positional arguments")
		}
		for _, k := range []string{"title", "project", "agent", "provider", "model", "session"} {
			out[k] = f.get(k)
		}
		body := f.get("body")
		if body == "" {
			body = f.get("text")
		}
		if body == "" && f.get("file") != "" {
			b, err := os.ReadFile(f.get("file"))
			if err != nil {
				return nil, asJSON, err
			}
			body = string(b)
		}
		out["body"] = body

		tagsCSV := f.get("tags")
		if kind := f.get("kind"); kind != "" {
			if kind == "preference" {
				kind = "rule"
			}
			if tagsCSV != "" {
				tagsCSV += ","
			}
			tagsCSV += kind
		}
		out["tags"] = splitCSV(tagsCSV)
		out["paths"] = splitCSV(f.get("paths"))

		if f.has("supersedes") {
			sup, err := strconv.ParseInt(f.get("supersedes"), 10, 64)
			if err != nil || sup < 0 {
				return nil, asJSON, fmt.Errorf("--supersedes must be a positive integer")
			}
			if sup > 0 {
				out["supersedes"] = sup
			}
		}
		if f.has("expires-in") {
			ttl, err := client.ParseExpiresIn(f.get("expires-in"))
			if err != nil {
				return nil, asJSON, err
			}
			out["expires_in"] = ttl
		}
		return out, asJSON, nil
	}

	if cmd == "get" || cmd == "forget" || cmd == "supersede" {
		n := 1
		if cmd == "supersede" {
			n = 2
		}
		if len(pos) != n {
			return nil, asJSON, fmt.Errorf("%s requires %d numeric ID(s)", cmd, n)
		}
		for j := 0; j < n; j++ {
			id, err := strconv.ParseInt(pos[j], 10, 64)
			if err != nil || id <= 0 {
				return nil, asJSON, fmt.Errorf("IDs must be positive integers")
			}
			if cmd != "supersede" {
				out["id"] = id
			} else if j == 0 {
				out["old_id"] = id
			} else {
				out["new_id"] = id
			}
		}
		if cmd == "get" && f.has("screened") && f.get("screened") != "false" {
			out["screened"] = true
		}
		return out, asJSON, nil
	}

	if len(pos) > 0 {
		return nil, asJSON, fmt.Errorf("unexpected positional argument")
	}
	return out, asJSON, nil
}

// Execute runs the CLI with the given argv, streams, and HTTP sender.
func Execute(args []string, stdin io.Reader, stdout, stderr io.Writer, send client.SendFunc) int {
	if len(args) < 2 {
		Usage(stderr)
		return 0
	}
	cmd := args[1]
	switch cmd {
	case "help", "--help", "-h":
		Usage(stderr)
		return 0
	case "version", "--version":
		fmt.Fprintln(stdout, version.Line("kb"))
		return 0
	case "update":
		return runUpdate(args[2:], stdout, stderr)
	case update.CheckCmd:
		return update.RunBackgroundCheck()
	case "init":
		return runInit(args[2:], stdout, stderr, stdin)
	case "login":
		return runLogin(args[2:], stdout, stderr)
	case "scan":
		return runScan(args[2:], stdout, stderr)
	case "protect":
		return runProtect(args[2:], stdout, stderr)
	case "hook":
		return runHook(args[2:], stdout, stderr)
	}

	cfg := config.Default()
	switch cmd {
	case "mcp":
		if err := mcp.Serve(&cfg, stdin, stdout, send); err != nil {
			fmt.Fprintf(stderr, "kb mcp: %v\n", err)
			return 1
		}
		return 0
	case "dashboard", "dashboards":
		return runDashboard(&cfg, "dashboards", args[2:], stdout, stderr, stdin)
	case "app", "apps":
		return runDashboard(&cfg, "apps", args[2:], stdout, stderr, stdin)
	case "artifact", "artifacts":
		return runArtifact(&cfg, args[2:], stdout, stderr)
	case "fork":
		return runFork(&cfg, args[2:], stdout, stderr, send)
	case "faults":
		return runFaults(&cfg, args[2:], stdout, stderr, send)
	case "revoke":
		return runRevoke(&cfg, args[2:], stdout, stderr, send)
	case "sink-check":
		return runSinkCheck(&cfg, args[2:], stdin, stdout, stderr, send)
	case "sink-approve":
		return runSinkApprove(&cfg, args[2:], stdout, stderr, send)
	case "verify-log":
		return runVerifyLog(&cfg, args[2:], stdout, stderr, send)
	case "policy":
		return runPolicy(&cfg, args[2:], stdout, stderr, send)
	case "snapshot":
		return runSnapshot(&cfg, args[2:], stdout, stderr, send)
	case "rollback":
		return runRollback(&cfg, args[2:], stdout, stderr, send)
	case "anomalies":
		return runAnomalies(&cfg, args[2:], stdout, stderr, send)
	case "segment-schema":
		return runSegmentSchema(&cfg, args[2:], stdout, stderr, send)
	}

	if !containsStr([]string{"recall", "list", "about", "remember", "get", "supersede", "forget", "stats", "health"}, cmd) {
		fmt.Fprintf(stderr, "kb: unknown command '%s'\n", cmd)
		Usage(stderr)
		return 2
	}

	payload, asJSON, err := ParseCoreArgs(&cfg, cmd, args[2:])
	if err != nil {
		fmt.Fprintf(stderr, "kb: %v\n", err)
		return 2
	}

	body, err := client.ExecuteTool(&cfg, "kb_"+cmd, payload, send)
	if err != nil {
		return handleCommandError("kb", err, asJSON, stdout, stderr)
	}

	if asJSON {
		fmt.Fprintln(stdout, string(body))
		return 0
	}

	var result map[string]any
	if err := json.Unmarshal(body, &result); err != nil {
		fmt.Fprintln(stdout, string(body))
		return 0
	}

	switch cmd {
	case "recall", "list", "about":
		fmt.Fprint(stdout, client.FormatEntries(result))
	case "get":
		fmt.Fprint(stdout, client.FormatEntryCompact(result, true))
	case "stats":
		fmt.Fprint(stdout, client.FormatStats(result))
	case "remember":
		fmt.Fprintf(stdout, "stored=%v #%d\n", mapBool(result, "stored"), mapInt(result, "id"))
	case "forget":
		fmt.Fprintf(stdout, "deleted=%v\n", mapBool(result, "deleted"))
	case "supersede":
		fmt.Fprintf(stdout, "superseded=%v\n", mapBool(result, "superseded"))
	default:
		fmt.Fprintln(stdout, string(body))
	}
	return 0
}

// Main is the process entry point.
func Main() int {
	code := Execute(os.Args, os.Stdin, os.Stdout, os.Stderr, client.Send)
	update.MaybeNotice(os.Args)
	return code
}
