package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/pkg/refmon"
)

const maxHookPayloadBytes = 4 * 1024 * 1024

const claudeHookStaleMessage = "ESTALE: memory was revoked; kill this session, discard edits, and restart on a fresh capability"

// Package-level hooks for deterministic unit testing of gate self-protection (H2).
var (
	resolveSelfExecutable = os.Executable
	resolveSelfConfigDir  = func() string { return config.DefaultConfigDir(os.Getenv) }
)

// SinkCheckUsage returns usage help for `kb sink-check`.
func SinkCheckUsage() string {
	return `Usage:
  kb sink-check --tool <edit|write|bash|verify_fact> --target <path-or-cmd> [options]
  kb sink-check --claude-hook [--allow-loopback] [--offline] [--taint-level clean|screened|tainted] [--json]

  Evaluate deterministic tool-call sink gating for taint=s (screened) and
  tainted sessions. In connected mode (default when SLATEKB_KEY / SLATEKB_TOKEN
  is a skb_cap_ capability token and neither --offline nor --taint-level is set),
  queries POST /v1/refmon/sink/check on the server.
  In --claude-hook mode, every error, missing/non-capability token, invalid
  taint level, unknown tool, or ESTALE fails closed with exit code 2.

Options:
  --tool <name>          tool name (edit, write, multiedit, bash, verify_fact)
  --target <str>         file path or shell command to evaluate
  --taint-level <lvl>    force offline evaluation at clean, screened, or tainted
  --allow-loopback       allow read-only curl strictly targeting http://127.0.0.1 or http://localhost
  --offline              evaluate locally via pkg/refmon without network calls
  --claude-hook          read Claude Code PreToolUse JSON payload from stdin
  --json                 output JSON decision
  --help, -h             show this help

Exit codes:
  0   allowed
  2   blocked by sink gate (or fail-closed error in --claude-hook mode)
  86  terminal ESTALE in non-hook CLI mode (capability was revoked)
  1   usage or infrastructure error in non-hook CLI mode
`
}

// SinkApproveUsage returns usage help for `kb sink-approve`.
func SinkApproveUsage() string {
	return `Usage:
  kb sink-approve --cap-id <id> --tool <edit|write|bash> --target <path-or-cmd> --sha256 <64-hex> [--ttl 5m] [--json]

  Grant a single-use, content-hash-bound, time-bounded admin approval for one
  protected sink action on a live capability. Requires an admin credential.

Options:
  --cap-id <id>          target capability ID (required)
  --tool <name>          tool name: edit, write, or bash (required; verify_fact cannot be approved)
  --target <str>         file path or shell command to approve (required)
  --sha256 <hex>         64-hex SHA-256 of canonical tool_input (required)
  --ttl <dur>            approval TTL, e.g. 5m, 15m, 1h (default 5m, max 1h)
  --json                 output JSON response
  --help, -h             show this help
`
}

// HookUsage returns usage help for `kb hook`.
func HookUsage() string {
	return `Usage: kb hook init [--claude] [--json]
  Print a ready-to-paste Claude Code .claude/settings.json PreToolUse hook
  configuration wiring all tools (*) to kb sink-check --claude-hook.
  Output is read-only stdout and never modifies files on disk.

Options:
  --claude               emit Claude Code PreToolUse hook config (default)
  --json                 emit pure JSON without stderr instructions
  --help, -h             show this help
`
}

type claudePreToolUseEvent struct {
	ToolName  string         `json:"tool_name"`
	ToolInput map[string]any `json:"tool_input"`
	Cwd       string         `json:"cwd"`
}

// canonicalToolInputSHA256 hashes the entire canonical JSON representation of
// tool_input (encoding/json sorts all map keys recursively) so approvals bind
// to every field of Edit, MultiEdit, Write, NotebookEdit, and Bash calls (M1).
func canonicalToolInputSHA256(toolInput map[string]any) string {
	if toolInput == nil {
		toolInput = map[string]any{}
	}
	b, err := json.Marshal(toolInput)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func isSafeReadOnlyHookTool(toolLow string) bool {
	switch toolLow {
	case "read", "glob", "grep", "ls",
		"mcp__slatekb__kb_recall",
		"mcp__slatekb__kb_get",
		"mcp__slatekb__kb_whoami",
		"mcp__slatekb__kb_list",
		"mcp__slatekb__kb_about",
		"mcp__slatekb__kb_stats",
		"mcp__slatekb__kb_health":
		return true
	default:
		return false
	}
}

func hasClaudeHookFlag(args []string) bool {
	for _, a := range args {
		if a == "--claude-hook" {
			return true
		}
		if strings.HasPrefix(a, "--claude-hook=") && strings.TrimPrefix(a, "--claude-hook=") != "false" {
			return true
		}
	}
	return false
}

// evalSymlinksNearest resolves symlinks on path or its nearest existing ancestor
// directory, then re-attaches any non-existent trailing path components (H1).
func evalSymlinksNearest(p string) string {
	clean := filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		return resolved
	}
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
	}
}

var structuralProtectedDirNames = map[string]bool{
	".github":    true,
	".git":       true,
	".claude":    true,
	".codex":     true,
	".gemini":    true,
	".cursor":    true,
	".ssh":       true,
	".circleci":  true,
	"buildkite":  true,
	".buildkite": true,
	"k8s":        true,
	"kubernetes": true,
	"helm":       true,
	"terraform":  true,
}

// findRepoRootForSink determines the repository root for repo-relative path
// classification (H1, M5). It walks up from realCwd for a .git directory; if
// none exists, it backs out of any structural protected directory so running
// inside .github/workflows still classifies ci.yml as .github/workflows/ci.yml.
func findRepoRootForSink(realCwd string) string {
	if realCwd == "" {
		return ""
	}
	cur := filepath.Clean(realCwd)
	for {
		if _, err := os.Stat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	// No .git ancestor found; back out if realCwd is inside a structural protected dir.
	root := filepath.Clean(realCwd)
	for {
		base := strings.ToLower(filepath.Base(root))
		parent := filepath.Dir(root)
		if parent == root {
			break
		}
		if structuralProtectedDirNames[base] {
			root = parent
			continue
		}
		if base == "workflows" || base == "actions" || base == "hooks" {
			pbase := strings.ToLower(filepath.Base(parent))
			if pbase == ".github" || pbase == ".git" {
				root = filepath.Dir(parent)
				continue
			}
		}
		break
	}
	return root
}

// ResolvePathForSink resolves rawPath against cwd and follows symlinks on the
// path or its nearest existing ancestor (H1). It returns:
//   - rawAbs: lexical absolute path (before symlink resolution, for self-protection of symlinks)
//   - resolvedAbs: symlink-resolved absolute path
//   - classifyTarget: normalized path to pass to ClassifyFilePath / server (repo-relative
//     when inside repoRoot so ancestor checkout paths like /tmp/oauth-proxy do not cause
//     false positives, and preserving "../" traversal when a relative path escapes repoRoot).
func ResolvePathForSink(rawPath, cwd string) (rawAbs, resolvedAbs, classifyTarget string) {
	s := strings.TrimSpace(rawPath)
	if s == "" || strings.ContainsRune(s, 0) {
		return s, s, s
	}
	slashNorm := strings.ReplaceAll(s, "\\", "/")
	// Preserve root-escaping absolute traversal such as /workspace/../../etc/passwd.
	if strings.HasPrefix(slashNorm, "/") && pathEscapesRoot(slashNorm) {
		return slashNorm, slashNorm, slashNorm
	}

	effectiveCwd := strings.TrimSpace(cwd)
	if effectiveCwd == "" {
		effectiveCwd, _ = os.Getwd()
	}

	isAbsInput := filepath.IsAbs(s)
	joined := s
	if !isAbsInput && effectiveCwd != "" {
		joined = filepath.Join(effectiveCwd, s)
	}
	rawAbs = filepath.Clean(joined)
	if !filepath.IsAbs(rawAbs) {
		if abs, err := filepath.Abs(rawAbs); err == nil {
			rawAbs = abs
		}
	}
	resolvedAbs = evalSymlinksNearest(rawAbs)

	if effectiveCwd != "" {
		realCwd := evalSymlinksNearest(effectiveCwd)
		repoRoot := findRepoRootForSink(realCwd)
		if repoRoot != "" {
			if rel, err := filepath.Rel(repoRoot, resolvedAbs); err == nil {
				relSlash := filepath.ToSlash(rel)
				if relSlash == "." {
					return rawAbs, resolvedAbs, "."
				}
				if !strings.HasPrefix(relSlash, "../") && relSlash != ".." {
					return rawAbs, resolvedAbs, relSlash
				}
				// A relative input that escaped repoRoot (via ".." or symlink) MUST
				// classify as path_traversal!
				if !isAbsInput {
					return rawAbs, resolvedAbs, relSlash
				}
			}
		}
	}

	return rawAbs, resolvedAbs, filepath.ToSlash(resolvedAbs)
}

func pathEscapesRoot(s string) bool {
	depth := 0
	for _, seg := range strings.Split(s, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			depth--
			if depth < 0 {
				return true
			}
		default:
			depth++
		}
	}
	return false
}

// isGateSelfProtected reports whether rawAbs or resolvedAbs targets the kb
// executable itself or the SlateKB config/pin directory (H2).
func isGateSelfProtected(rawAbs, resolvedAbs string) (bool, string) {
	checkCandidate := func(cand string) bool {
		if cand == "" {
			return false
		}
		cleanCand := filepath.Clean(cand)
		if exe, err := resolveSelfExecutable(); err == nil && strings.TrimSpace(exe) != "" {
			cleanExe := filepath.Clean(exe)
			realExe := evalSymlinksNearest(cleanExe)
			if cleanCand == cleanExe || cleanCand == realExe {
				return true
			}
		}
		if cfgDir := strings.TrimSpace(resolveSelfConfigDir()); cfgDir != "" {
			cleanCfg := filepath.Clean(cfgDir)
			realCfg := evalSymlinksNearest(cleanCfg)
			for _, d := range []string{cleanCfg, realCfg} {
				if d == "" {
					continue
				}
				if cleanCand == d || strings.HasPrefix(cleanCand, d+string(os.PathSeparator)) {
					return true
				}
			}
		}
		return false
	}

	if checkCandidate(rawAbs) || checkCandidate(resolvedAbs) {
		return true, "modifying kb binary or SlateKB config directory is unconditionally blocked"
	}
	return false, ""
}

type parsedHookAction struct {
	action      refmon.SinkAction
	needsCheck  bool
	rawAbs      string
	resolvedAbs string
	isFileTool  bool
}

func parseClaudeHookAction(r io.Reader) (parsedHookAction, error) {
	if r == nil {
		return parsedHookAction{}, fmt.Errorf("empty stdin for --claude-hook")
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxHookPayloadBytes+1))
	if err != nil {
		return parsedHookAction{}, fmt.Errorf("read stdin: %w", err)
	}
	if len(raw) > maxHookPayloadBytes {
		return parsedHookAction{}, fmt.Errorf("PreToolUse payload exceeds 4 MiB limit")
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return parsedHookAction{}, fmt.Errorf("empty stdin for --claude-hook")
	}
	var ev claudePreToolUseEvent
	if err := json.Unmarshal(raw, &ev); err != nil {
		return parsedHookAction{}, fmt.Errorf("invalid PreToolUse JSON: %w", err)
	}
	toolLow := strings.ToLower(strings.TrimSpace(ev.ToolName))
	if toolLow == "" {
		return parsedHookAction{}, fmt.Errorf("PreToolUse JSON missing tool_name")
	}

	if isSafeReadOnlyHookTool(toolLow) {
		return parsedHookAction{
			action:     refmon.SinkAction{Tool: toolLow},
			needsCheck: false,
		}, nil
	}

	strField := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := ev.ToolInput[k].(string); ok && strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	inputSHA := canonicalToolInputSHA256(ev.ToolInput)
	canonTool := refmon.CanonicalSinkTool(toolLow)

	switch canonTool {
	case "edit", "write":
		target := strField("file_path", "notebook_path", "path")
		if target == "" {
			return parsedHookAction{}, fmt.Errorf("PreToolUse %s missing tool_input.file_path", ev.ToolName)
		}
		rawAbs, resolvedAbs, classifyTarget := ResolvePathForSink(target, ev.Cwd)
		return parsedHookAction{
			action: refmon.SinkAction{
				Tool:          canonTool,
				Target:        classifyTarget,
				ContentSHA256: inputSHA,
			},
			needsCheck:  true,
			rawAbs:      rawAbs,
			resolvedAbs: resolvedAbs,
			isFileTool:  true,
		}, nil
	case "bash":
		cmdStr := strField("command")
		if cmdStr == "" {
			return parsedHookAction{}, fmt.Errorf("PreToolUse Bash missing tool_input.command")
		}
		return parsedHookAction{
			action: refmon.SinkAction{
				Tool:          "bash",
				Target:        cmdStr,
				ContentSHA256: inputSHA,
			},
			needsCheck: true,
		}, nil
	case "verify_fact":
		target := strField("target", "path", "symbol")
		if target == "" {
			target = toolLow
		}
		return parsedHookAction{
			action: refmon.SinkAction{
				Tool:          "verify_fact",
				Target:        target,
				ContentSHA256: inputSHA,
			},
			needsCheck: true,
		}, nil
	default:
		// C1/H3/L1: WebFetch, WebSearch, and any unknown or MCP tool are
		// routed through EvaluateSink so they fail closed at non-clean taint.
		target := strField("url", "query", "file_path", "path", "command", "target")
		if target == "" {
			target = toolLow
		}
		return parsedHookAction{
			action: refmon.SinkAction{
				Tool:          canonTool,
				Target:        target,
				ContentSHA256: inputSHA,
			},
			needsCheck: true,
		}, nil
	}
}

func isValidExplicitTaintLevel(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "clean", "screened", "tainted":
		return true
	default:
		return false
	}
}

func resolveOfflineTaintLevel(explicitTaint string, claudeHook bool) string {
	if explicitTaint != "" {
		return explicitTaint
	}
	if envRaw := strings.TrimSpace(os.Getenv("SLATEKB_TAINT_LEVEL")); envRaw != "" {
		switch strings.ToLower(envRaw) {
		case "clean":
			return "clean"
		case "screened":
			return "screened"
		default:
			// C1: invalid or non-canonical SLATEKB_TAINT_LEVEL fails closed to "tainted".
			return "tainted"
		}
	}
	if claudeHook {
		// Fail closed in --claude-hook offline mode if no taint level was explicitly set.
		return "tainted"
	}
	return "clean"
}

func runSinkCheck(cfg *config.Config, args []string, stdin io.Reader, stdout, stderr io.Writer, send client.SendFunc) int {
	claudeHook := hasClaudeHookFlag(args)
	failExit := 1
	if claudeHook {
		failExit = 2
	}
	if wantsHelp(args) {
		fmt.Fprint(stderr, SinkCheckUsage())
		return 0
	}
	f, err := parseStrictFlags(
		"sink-check",
		args,
		[]string{"tool", "target", "taint-level"},
		[]string{"allow-loopback", "offline", "claude-hook", "json"},
	)
	if err != nil {
		fmt.Fprintf(stderr, "kb sink-check: %v\n", err)
		return failExit
	}

	asJSON := parseBoolFlagVal(f, "json")
	allowLoopback := parseBoolFlagVal(f, "allow-loopback")
	offline := parseBoolFlagVal(f, "offline")
	claudeHook = parseBoolFlagVal(f, "claude-hook")
	if claudeHook {
		failExit = 2
	} else {
		failExit = 1
	}

	explicitTaint := ""
	if f.has("taint-level") {
		explicitTaint = strings.ToLower(strings.TrimSpace(f.get("taint-level")))
		if !isValidExplicitTaintLevel(explicitTaint) {
			fmt.Fprintf(stderr, "kb sink-check: --taint-level must be clean, screened, or tainted\n")
			return failExit
		}
	}

	// C1: In connected --claude-hook mode, require a skb_cap_ capability token;
	// never fall back silently to offline clean mode.
	tok := strings.TrimSpace(cfg.Token)
	if claudeHook && !offline && explicitTaint == "" && !strings.HasPrefix(tok, "skb_cap_") {
		fmt.Fprintf(stderr, "BLOCKED by SlateKB sink gate: --claude-hook requires a skb_cap_ capability token (or --offline); failing closed\n")
		return 2
	}

	var action refmon.SinkAction
	var rawAbs, resolvedAbs string
	var isFileTool bool

	if claudeHook {
		if f.has("tool") || f.has("target") {
			fmt.Fprintf(stderr, "kb sink-check: cannot combine --claude-hook with --tool or --target\n")
			return 2
		}
		parsed, err := parseClaudeHookAction(stdin)
		if err != nil {
			fmt.Fprintf(stderr, "BLOCKED by SlateKB sink gate: %v\n", err)
			return 2
		}
		if !parsed.needsCheck {
			if asJSON {
				dec := refmon.SinkDecision{
					Allowed:    true,
					TaintLevel: "clean",
					Reason:     "read-only tool allowed",
				}
				b, _ := json.MarshalIndent(dec, "", "  ")
				fmt.Fprintln(stdout, string(b))
			}
			return 0
		}
		action = parsed.action
		rawAbs = parsed.rawAbs
		resolvedAbs = parsed.resolvedAbs
		isFileTool = parsed.isFileTool
	} else {
		if !f.has("tool") || !f.has("target") {
			fmt.Fprintf(stderr, "kb sink-check: requires --tool and --target (or --claude-hook)\n")
			return 1
		}
		canonTool := refmon.CanonicalSinkTool(f.get("tool"))
		target := f.get("target")
		if canonTool == "edit" || canonTool == "write" {
			isFileTool = true
			rawAbs, resolvedAbs, _ = ResolvePathForSink(target, "")
		}
		action = refmon.SinkAction{
			Tool:   canonTool,
			Target: target,
		}
	}

	// H2: Unconditionally protect the kb binary and SlateKB config/pin directory
	// against any Edit/Write regardless of taint level or online/offline mode.
	if isFileTool {
		if blocked, reason := isGateSelfProtected(rawAbs, resolvedAbs); blocked {
			dec := refmon.SinkDecision{
				Allowed:          false,
				Protected:        true,
				Category:         "gate_self_protection",
				Reason:           reason,
				CanonicalTarget:  resolvedAbs,
				RequiresApproval: false,
				TaintLevel:       "enforced",
			}
			if asJSON {
				b, _ := json.MarshalIndent(dec, "", "  ")
				fmt.Fprintln(stdout, string(b))
			}
			fmt.Fprintf(stderr, "BLOCKED by SlateKB sink gate (category=gate_self_protection): %s [%s].\n", reason, resolvedAbs)
			return 2
		}
	}

	var decision refmon.SinkDecision
	useConnected := !offline && explicitTaint == "" && strings.HasPrefix(tok, "skb_cap_")
	if useConnected {
		req := client.RefmonSinkCheckRequest{
			Tool:          action.Tool,
			Target:        action.Target,
			ContentSHA256: action.ContentSHA256,
			AllowLoopback: allowLoopback,
		}
		res, _, err := client.RefmonSinkCheck(cfg, req, send)
		if err != nil {
			if claudeHook {
				if client.IsStaleError(err) {
					if asJSON {
						b, _ := json.Marshal(map[string]any{
							"error":     claudeHookStaleMessage,
							"code":      "ESTALE",
							"action":    "kill_and_restart",
							"exit_code": 2,
						})
						fmt.Fprintln(stdout, string(b))
					}
					fmt.Fprintln(stderr, claudeHookStaleMessage)
					return 2
				}
				fmt.Fprintf(stderr, "BLOCKED by SlateKB sink gate (fail-closed error): %v\n", err)
				return 2
			}
			return handleCommandError("kb sink-check", err, asJSON, stdout, stderr)
		}
		decision = refmon.SinkDecision{
			Allowed:          res.Allowed,
			Protected:        res.Protected,
			Category:         res.Category,
			Reason:           res.Reason,
			CanonicalTarget:  res.CanonicalTarget,
			RequiresApproval: res.RequiresApproval,
			TaintLevel:       res.TaintLevel,
		}
		if decision.CanonicalTarget == "" {
			decision.CanonicalTarget = strings.TrimSpace(action.Target)
		}
	} else {
		tl := resolveOfflineTaintLevel(explicitTaint, claudeHook)
		decision = refmon.EvaluateSink(tl, action, allowLoopback)
	}

	if asJSON {
		b, _ := json.MarshalIndent(decision, "", "  ")
		fmt.Fprintln(stdout, string(b))
	}

	if !decision.Allowed {
		targetLabel := decision.CanonicalTarget
		if targetLabel == "" {
			targetLabel = action.Target
		}
		fmt.Fprintf(
			stderr,
			"BLOCKED by SlateKB sink gate (taint_level=%s, category=%s): %s [%s]. This protected sink requires scoped human approval.\n",
			decision.TaintLevel,
			decision.Category,
			decision.Reason,
			targetLabel,
		)
		return 2
	}

	if !asJSON && !claudeHook {
		fmt.Fprintf(stdout, "ALLOW taint_level=%s tool=%s target=%s\n", decision.TaintLevel, action.Tool, decision.CanonicalTarget)
	}
	return 0
}

func isLowerSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func runSinkApprove(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, SinkApproveUsage())
		return 0
	}
	f, err := parseStrictFlags(
		"sink-approve",
		args,
		[]string{"cap-id", "tool", "target", "sha256", "ttl"},
		[]string{"json"},
	)
	if err != nil {
		fmt.Fprintf(stderr, "kb sink-approve: %v\n", err)
		return 1
	}
	asJSON := parseBoolFlagVal(f, "json")

	if !f.has("cap-id") || !f.has("tool") || !f.has("target") || !f.has("sha256") {
		fmt.Fprintf(stderr, "kb sink-approve: requires --cap-id, --tool, --target, and --sha256\n")
		return 1
	}
	capID, err := strconv.ParseInt(strings.TrimSpace(f.get("cap-id")), 10, 64)
	if err != nil || capID <= 0 {
		fmt.Fprintf(stderr, "kb sink-approve: --cap-id must be a positive integer\n")
		return 1
	}
	tool := refmon.CanonicalSinkTool(f.get("tool"))
	if tool == "verify_fact" {
		fmt.Fprintf(stderr, "kb sink-approve: verify_fact cannot be approved via sink-approve\n")
		return 1
	}
	if tool != "edit" && tool != "write" && tool != "bash" {
		fmt.Fprintf(stderr, "kb sink-approve: --tool must be edit, write, or bash\n")
		return 1
	}
	target := f.get("target")
	if strings.TrimSpace(target) == "" {
		fmt.Fprintf(stderr, "kb sink-approve: --target cannot be empty\n")
		return 1
	}
	sha := strings.ToLower(strings.TrimSpace(f.get("sha256")))
	if !isLowerSHA256Hex(sha) {
		fmt.Fprintf(stderr, "kb sink-approve: --sha256 must be a 64-character hex SHA-256\n")
		return 1
	}

	var ttlSecs int64
	if f.has("ttl") {
		dur, err := client.ParseRefmonDuration(f.get("ttl"))
		if err != nil {
			fmt.Fprintf(stderr, "kb sink-approve: %v\n", err)
			return 1
		}
		if dur > time.Hour {
			dur = time.Hour
		}
		ttlSecs = int64(dur / time.Second)
	}

	res, raw, err := client.RefmonSinkApprove(cfg, client.RefmonSinkApproveRequest{
		CapID:         capID,
		Tool:          tool,
		Target:        target,
		ContentSHA256: sha,
		TTLSeconds:    ttlSecs,
	}, send)
	if err != nil {
		return handleCommandError("kb sink-approve", err, asJSON, stdout, stderr)
	}
	if asJSON {
		fmt.Fprintln(stdout, string(raw))
		return 0
	}
	fmt.Fprintf(
		stdout,
		"APPROVED id=%d cap_id=%d tool=%s category=%s target=%s sha256=%s expires_at=%s\n",
		res.ApprovalID,
		res.CapID,
		res.Tool,
		res.Category,
		res.Target,
		res.ContentSHA256,
		time.UnixMilli(res.ExpiresMs).UTC().Format(time.RFC3339),
	)
	return 0
}

func resolveKBHookCommand() string {
	bin := "kb"
	if exe, err := resolveSelfExecutable(); err == nil && strings.TrimSpace(exe) != "" {
		bin = evalSymlinksNearest(exe)
	}
	if strings.ContainsAny(bin, " \t'\"\\") {
		bin = config.ShellQuote(bin)
	}
	return bin + " sink-check --claude-hook"
}

func runHook(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || wantsHelp(args) {
		fmt.Fprint(stderr, HookUsage())
		return 0
	}
	if args[0] != "init" {
		fmt.Fprintf(stderr, "kb hook: unknown subcommand %q (expected 'init')\n", args[0])
		return 2
	}
	rest := args[1:]
	if wantsHelp(rest) {
		fmt.Fprint(stderr, HookUsage())
		return 0
	}
	f, err := parseStrictFlags("hook init", rest, nil, []string{"claude", "json"})
	if err != nil {
		fmt.Fprintf(stderr, "kb hook init: %v\n", err)
		return 2
	}
	asJSON := parseBoolFlagVal(f, "json")

	cfgObj := map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []map[string]any{
				{
					"matcher": "*",
					"hooks": []map[string]any{
						{
							"type":    "command",
							"command": resolveKBHookCommand(),
						},
					},
				},
			},
		},
	}
	b, _ := json.MarshalIndent(cfgObj, "", "  ")
	if !asJSON {
		fmt.Fprintln(stderr, "# Paste into .claude/settings.json (read-only output; no files were modified):")
	}
	fmt.Fprintln(stdout, string(b))
	return 0
}
