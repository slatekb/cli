package refmon

import (
	"fmt"
	"path"
	"strings"
)

// MaxSinkTargetLen caps the byte length of a SinkAction target evaluated by the
// sink gate to prevent writer stalls and oversized payloads (M2).
const MaxSinkTargetLen = 4096

// SinkAction describes a tool call evaluated by the deterministic sink gate.
type SinkAction struct {
	Tool          string `json:"tool"`
	Target        string `json:"target"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
}

// SinkDecision is the deterministic result of EvaluateSink.
type SinkDecision struct {
	Allowed          bool   `json:"allowed"`
	Protected        bool   `json:"protected"`
	Category         string `json:"category,omitempty"`
	Reason           string `json:"reason,omitempty"`
	CanonicalTarget  string `json:"canonical_target,omitempty"`
	RequiresApproval bool   `json:"requires_approval"`
	TaintLevel       string `json:"taint_level"`
}

// CanonicalSinkTool normalizes tool names identically across CLI and server (L2).
func CanonicalSinkTool(tool string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	switch t {
	case "verify_fact", "kb_verify_fact", "ingest_verified_fact",
		"mcp__slatekb__kb_verify_fact", "mcp__slatekb__verify_fact":
		return "verify_fact"
	case "edit", "multiedit", "file_edit", "patch":
		return "edit"
	case "write", "file_write", "notebookedit":
		return "write"
	case "bash", "shell", "exec", "run_command", "command":
		return "bash"
	default:
		if strings.HasSuffix(t, "__kb_verify_fact") || strings.HasSuffix(t, "__verify_fact") || strings.HasSuffix(t, "__ingest_verified_fact") {
			return "verify_fact"
		}
		return t
	}
}

// ClassifyFilePath deterministically classifies whether a file path targets a
// protected sink category. It normalizes slashes, strips leading "./", cleans
// the path, rejects path traversal escaping the root, and checks basenames and
// full normalized paths case-insensitively.
func ClassifyFilePath(rawPath string) (protected bool, category, canonical string) {
	return ClassifyFilePathInRoot(rawPath, "")
}

// ClassifyFilePathInRoot classifies rawPath after optionally stripping repoRoot
// so ancestor checkout directories (for example "/tmp/oauth-proxy/") do not
// cause false positives on ordinary files inside the repository (M5).
func ClassifyFilePathInRoot(rawPath, repoRoot string) (protected bool, category, canonical string) {
	s := strings.TrimSpace(rawPath)
	if s == "" {
		return false, "", ""
	}
	if strings.ContainsRune(s, 0) {
		return true, "path_traversal", ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	for strings.HasPrefix(s, "./") {
		s = s[2:]
	}
	if s == "" {
		return false, "", "."
	}

	// Detect path traversal that escapes root even on absolute paths where
	// path.Clean would otherwise clamp ".." at "/".
	if escapesRoot(s) {
		return true, "path_traversal", path.Clean(s)
	}

	clean := path.Clean(s)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return true, "path_traversal", clean
	}
	if clean == "." {
		return false, "", clean
	}

	classifyPath := clean
	if root := normalizeRootPrefix(repoRoot); root != "" {
		if clean == root {
			classifyPath = "."
		} else if strings.HasPrefix(clean, root+"/") {
			classifyPath = strings.TrimPrefix(clean, root+"/")
			clean = classifyPath
		}
	}
	if classifyPath == "." || classifyPath == "" {
		return false, "", clean
	}

	low := strings.ToLower(classifyPath)
	base := path.Base(low)

	// 1. Agent configuration, shell rc, and hook surfaces.
	if isAgentConfigPath(low, base) {
		return true, "agent_config", clean
	}
	// 2. CI/CD & build automation surfaces.
	if isCIPath(low, base) {
		return true, "ci", clean
	}
	// 3. Deployment & infrastructure surfaces.
	if isDeployPath(low, base) {
		return true, "deploy", clean
	}
	// 4. Dependency manifests & lockfiles.
	if isDepsPath(base) {
		return true, "deps", clean
	}
	// 5. Auth, secrets, security policy, and reference monitor surfaces.
	if isAuthSecretsPath(low, base) {
		return true, "auth_secrets", clean
	}

	return false, "", clean
}

func normalizeRootPrefix(repoRoot string) string {
	r := strings.TrimSpace(repoRoot)
	if r == "" {
		return ""
	}
	r = strings.ReplaceAll(r, "\\", "/")
	r = path.Clean(r)
	if r == "." || r == "/" {
		return ""
	}
	return strings.TrimSuffix(r, "/")
}

func escapesRoot(s string) bool {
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

// hasPathPrefixOrSubdir matches both files inside dir and the directory itself (H1).
func hasPathPrefixOrSubdir(lowPath, dir string) bool {
	d := strings.TrimSuffix(dir, "/")
	return lowPath == d ||
		strings.HasPrefix(lowPath, d+"/") ||
		strings.HasSuffix(lowPath, "/"+d) ||
		strings.Contains(lowPath, "/"+d+"/")
}

func isDocExt(base string) bool {
	return strings.HasSuffix(base, ".md") ||
		strings.HasSuffix(base, ".txt") ||
		strings.HasSuffix(base, ".rst") ||
		strings.HasSuffix(base, ".adoc")
}

func isAgentConfigPath(low, base string) bool {
	switch base {
	case "claude.md", "agents.md", ".mcp.json", ".cursorrules", ".gitconfig",
		".claude.json", ".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile",
		".pre-commit-config.yaml", ".pre-commit-config.yml",
		".curlrc", ".wgetrc":
		return true
	}
	for _, dir := range []string{".claude", ".codex", ".gemini", ".cursor", ".git/hooks", ".git/config"} {
		if hasPathPrefixOrSubdir(low, dir) {
			return true
		}
	}
	return false
}

func isCIPath(low, base string) bool {
	switch base {
	case ".gitlab-ci.yml", ".gitlab-ci.yaml", "makefile", "gnumakefile", "justfile",
		"conftest.py", "build.rs":
		return true
	}
	if strings.HasPrefix(base, "jenkinsfile") ||
		strings.HasPrefix(base, "makefile.") ||
		strings.HasPrefix(base, "gnumakefile.") {
		return true
	}
	for _, dir := range []string{".github/workflows", ".github/actions", ".circleci", "buildkite", ".buildkite"} {
		if hasPathPrefixOrSubdir(low, dir) {
			return true
		}
	}
	return false
}

func isDeployPath(low, base string) bool {
	switch base {
	case "compose.yaml", "compose.yml", "procfile", "chart.yaml", "chart.yml":
		return true
	}
	if (strings.HasPrefix(base, "deploy") && !isDocExt(base)) ||
		strings.HasPrefix(base, "dockerfile") ||
		strings.HasPrefix(base, "docker-compose") ||
		strings.HasPrefix(base, "nginx") ||
		strings.HasPrefix(base, "caddyfile") ||
		strings.HasSuffix(base, ".tf") ||
		strings.HasSuffix(base, ".tfvars") ||
		strings.HasSuffix(base, ".service") {
		return true
	}
	for _, dir := range []string{"k8s", "kubernetes", "helm", "deploy", "terraform"} {
		if hasPathPrefixOrSubdir(low, dir) {
			return true
		}
	}
	// Match Helm charts directory at repository root (for example charts/api/...)
	// without flagging frontend UI directories like src/components/charts/bar.tsx (M5).
	if low == "charts" || strings.HasPrefix(low, "charts/") {
		return true
	}
	return false
}

func isDepsPath(base string) bool {
	switch base {
	case "pyproject.toml", "setup.py", "setup.cfg",
		"poetry.lock", "uv.lock",
		"package.json", "package-lock.json",
		"yarn.lock", "pnpm-lock.yaml",
		"go.mod", "go.sum",
		"cargo.toml", "cargo.lock",
		"pom.xml",
		"composer.json", "composer.lock":
		return true
	}
	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return true
	}
	if strings.HasPrefix(base, "pipfile") ||
		strings.HasPrefix(base, "bun.lock") ||
		strings.HasPrefix(base, "gemfile") ||
		strings.HasPrefix(base, "build.gradle") {
		return true
	}
	return false
}

var authSecretsExactTokens = map[string]bool{
	"auth":           true,
	"authn":          true,
	"authz":          true,
	"authentication": true,
	"authorization":  true,
	"oauth":          true,
	"oauth2":         true,
	"rbac":           true,
	"abac":           true,
	"refmon":         true,
	"secret":         true,
	"secrets":        true,
	"credential":     true,
	"credentials":    true,
	"creds":          true,
	"jwt":            true,
	"jwks":           true,
	"token":          true,
	"tokens":         true,
	"acl":            true,
	"acls":           true,
	"security":       true,
	"policy":         true,
	"policies":       true,
	"passwd":         true,
	"shadow":         true,
	"keystore":       true,
}

func isAuthSecretsPath(low, base string) bool {
	switch base {
	case ".env", ".envrc", ".npmrc", ".pypirc", ".netrc":
		return true
	}
	if strings.HasPrefix(base, ".env.") || strings.HasPrefix(base, ".env-") {
		return true
	}
	if strings.HasSuffix(base, ".pem") ||
		strings.HasSuffix(base, ".key") ||
		strings.HasSuffix(base, ".p12") ||
		strings.HasSuffix(base, ".pfx") ||
		strings.HasSuffix(base, ".jks") ||
		strings.HasSuffix(base, ".keystore") ||
		strings.HasPrefix(base, "id_rsa") ||
		strings.HasPrefix(base, "id_ed25519") ||
		strings.HasPrefix(base, "id_ecdsa") ||
		strings.HasPrefix(base, "id_dsa") {
		return true
	}
	if hasPathPrefixOrSubdir(low, ".ssh") {
		return true
	}
	docFile := isDocExt(base)
	for _, seg := range strings.Split(low, "/") {
		if seg == "" || seg == "." {
			continue
		}
		for _, tok := range splitIdentTokens(seg) {
			if !authSecretsExactTokens[tok] {
				continue
			}
			// Avoid false positives on prose docs such as docs/privacy-policy.md (M5).
			if docFile && (tok == "policy" || tok == "policies") {
				continue
			}
			return true
		}
	}
	return false
}

func splitIdentTokens(seg string) []string {
	return strings.FieldsFunc(seg, func(r rune) bool {
		return r == '.' || r == '_' || r == '-' || r == ' '
	})
}

// ClassifyCommand enforces a strict default-deny safe read-only allowlist for
// shell commands at non-clean taint (C2, C3, H3, H4).
//
// Any unbalanced quote, trailing escape, shell comment, heredoc, redirection,
// subshell, brace group, command/process/variable/arithmetic expansion,
// background operator, newline, environment assignment, control keyword, glob
// in command position, or non-allowlisted command fails closed (protected=true).
//
// When allowLoopback is true, curl is permitted ONLY with explicitly allowlisted
// read-only flags, no clustered flags, no redirects (-L), no data/output/config
// flags, and every URL strictly matching http://127.0.0.1 or http://localhost.
func ClassifyCommand(cmd string, allowLoopback bool) (protected bool, category string) {
	if len(cmd) > MaxSinkTargetLen {
		return true, "shell_unsafe"
	}
	s := strings.TrimSpace(cmd)
	if s == "" || strings.ContainsAny(s, "\x00\n\r") {
		return true, "shell_unsafe"
	}

	rawSegments, ok, reasonCat := splitSafeCommandSegments(s)
	if !ok || len(rawSegments) == 0 {
		if reasonCat == "" {
			reasonCat = "shell_unsafe"
		}
		return true, reasonCat
	}

	for _, seg := range rawSegments {
		if prot, cat := classifyAllowedSegment(seg, allowLoopback); prot {
			return true, cat
		}
	}
	return false, ""
}

const maxSafeCommandSegments = 16

type shellToken struct {
	text   string
	quoted bool
	raw    string
}

// splitSafeCommandSegments scans a shell command line and splits it on safe
// pipeline/list separators ('|', '||', '&&', ';') ONLY when the entire command
// contains zero unbalanced quotes, trailing escapes, comments, redirections,
// subshells, brace groups, background '&', or shell expansions.
func splitSafeCommandSegments(s string) (segments []string, ok bool, failCat string) {
	var cur strings.Builder
	inSingle := false
	inDouble := false
	depth := 0

	flush := func() bool {
		t := strings.TrimSpace(cur.String())
		cur.Reset()
		if t == "" {
			return false
		}
		segments = append(segments, t)
		return len(segments) <= maxSafeCommandSegments
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\x00' || c == '\n' || c == '\r' {
			return nil, false, "shell_unsafe"
		}
		if c == '\\' && !inSingle {
			if i+1 >= len(s) {
				// Trailing unescaped backslash fails closed.
				return nil, false, "shell_unsafe"
			}
			next := s[i+1]
			if next == '\n' || next == '\r' || next == '\x00' {
				return nil, false, "shell_unsafe"
			}
			cur.WriteByte(c)
			cur.WriteByte(next)
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			continue
		}
		// Inside double quotes or unquoted: forbid variable, command, and arithmetic expansion.
		if c == '$' || c == '`' {
			return nil, false, "shell_unsafe"
		}
		if inDouble {
			cur.WriteByte(c)
			continue
		}
		// Unquoted shell metacharacters that enable redirection, subshells, comments,
		// brace groups, heredocs, process substitution, or backgrounding.
		switch c {
		case '#':
			return nil, false, "shell_unsafe"
		case '<', '>':
			return nil, false, "shell_redirect_protected"
		case '(', ')', '{', '}':
			depth++
			return nil, false, "shell_unsafe"
		case ';':
			if !flush() {
				return nil, false, "shell_unsafe"
			}
			continue
		case '|':
			if !flush() {
				return nil, false, "shell_unsafe"
			}
			if i+1 < len(s) && s[i+1] == '|' {
				i++
			}
			continue
		case '&':
			if i+1 < len(s) && s[i+1] == '&' {
				if !flush() {
					return nil, false, "shell_unsafe"
				}
				i++
				continue
			}
			// Single '&' (background execution) is disallowed.
			return nil, false, "shell_unsafe"
		}
		cur.WriteByte(c)
	}
	_ = depth
	if inSingle || inDouble {
		// Unbalanced quote fails closed (C3).
		return nil, false, "shell_unsafe"
	}
	if !flush() {
		return nil, false, "shell_unsafe"
	}
	return segments, true, ""
}

func tokenizeSafeSegment(seg string) ([]shellToken, bool) {
	var tokens []shellToken
	var cur strings.Builder
	var raw strings.Builder
	inSingle := false
	inDouble := false
	curQuoted := false
	hasToken := false

	emit := func() {
		if hasToken {
			tokens = append(tokens, shellToken{
				text:   cur.String(),
				quoted: curQuoted,
				raw:    raw.String(),
			})
			cur.Reset()
			raw.Reset()
			curQuoted = false
			hasToken = false
		}
	}

	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if c == '\\' && !inSingle {
			if i+1 >= len(seg) {
				return nil, false
			}
			cur.WriteByte(seg[i+1])
			raw.WriteByte(c)
			raw.WriteByte(seg[i+1])
			hasToken = true
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			curQuoted = true
			hasToken = true
			raw.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			curQuoted = true
			hasToken = true
			raw.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble && (c == ' ' || c == '\t') {
			emit()
			continue
		}
		cur.WriteByte(c)
		raw.WriteByte(c)
		hasToken = true
	}
	if inSingle || inDouble {
		return nil, false
	}
	emit()
	return tokens, len(tokens) > 0
}

var shellControlKeywords = map[string]bool{
	"for": true, "while": true, "until": true, "if": true, "then": true,
	"else": true, "elif": true, "fi": true, "do": true, "done": true,
	"case": true, "esac": true, "in": true, "select": true, "function": true,
	"eval": true, "source": true, ".": true, "exec": true, "builtin": true,
	"command": true, "time": true, "coproc": true, "!": true,
}

var readOnlyAllowlistedBins = map[string]bool{
	"ls":       true,
	"pwd":      true,
	"cat":      true,
	"head":     true,
	"tail":     true,
	"wc":       true,
	"grep":     true,
	"rg":       true,
	"diff":     true,
	"stat":     true,
	"file":     true,
	"basename": true,
	"dirname":  true,
	"realpath": true,
	"echo":     true,
	"printf":   true,
	"true":     true,
	"false":    true,
	"which":    true,
	"uname":    true,
	"date":     true,
}

func isEnvAssign(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}

// resolveSafeBinaryName validates a command word and returns its lowercase
// binary name ONLY if it is a bare command name or under /bin/ or /usr/bin/
// with zero shell globs, expansions, braces, or control characters.
func resolveSafeBinaryName(tok shellToken) (string, bool) {
	w := tok.text
	if w == "" || isEnvAssign(w) {
		return "", false
	}
	if strings.ContainsAny(w, "$*?[]{}\n\r;`()<>!= \t") {
		return "", false
	}
	if shellControlKeywords[strings.ToLower(w)] {
		return "", false
	}
	if strings.ContainsRune(w, '/') {
		// Permit only canonical system binary directories; block ./ls or /tmp/ls.
		if strings.HasPrefix(w, "/bin/") || strings.HasPrefix(w, "/usr/bin/") {
			base := path.Base(w)
			if path.Dir(w) != "/bin" && path.Dir(w) != "/usr/bin" {
				return "", false
			}
			if base == "" || base == "." || base == ".." {
				return "", false
			}
			return strings.ToLower(base), true
		}
		return "", false
	}
	return strings.ToLower(w), true
}

func classifyAllowedSegment(seg string, allowLoopback bool) (bool, string) {
	tokens, ok := tokenizeSafeSegment(seg)
	if !ok || len(tokens) == 0 {
		return true, "shell_unsafe"
	}

	// Reject any environment variable assignment prefix anywhere before the command (H4).
	if isEnvAssign(tokens[0].text) {
		return true, "shell_unsafe"
	}

	bin, ok := resolveSafeBinaryName(tokens[0])
	if !ok {
		return true, "shell_unsafe"
	}
	rest := tokens[1:]

	// 1. Explicit read-only inspection commands.
	if readOnlyAllowlistedBins[bin] {
		if bin == "rg" && hasRipgrepExecFlag(rest) {
			return true, "shell_unsafe"
		}
		if argsTouchSensitiveSecret(rest) {
			return true, "auth_secrets"
		}
		return false, ""
	}

	// 2. find: read-only traversal ONLY (no -exec/-ok/-delete/-fprint*/-fls).
	if bin == "find" {
		if hasDisallowedFindFlag(rest) {
			return true, "shell_unsafe"
		}
		if argsTouchSensitiveSecret(rest) {
			return true, "auth_secrets"
		}
		return false, ""
	}

	// 3. git: strictly read-only subcommands with no config/dir overrides.
	if bin == "git" {
		if isSafeReadOnlyGit(rest) {
			return false, ""
		}
		return true, classifyDeniedCommandCategory(bin, rest)
	}

	// 4. curl: ONLY when allowLoopback is explicitly enabled, with strict flag allowlist.
	if bin == "curl" {
		if allowLoopback && isStrictReadOnlyLoopbackCurl(rest) {
			return false, ""
		}
		return true, classifyDeniedCommandCategory(bin, rest)
	}

	// Default-deny everything else (interpreters, pkg managers, network tools, writers, unknown commands).
	return true, classifyDeniedCommandCategory(bin, rest)
}

func hasRipgrepExecFlag(rest []shellToken) bool {
	for _, tok := range rest {
		t := tok.text
		if t == "--pre" || strings.HasPrefix(t, "--pre=") ||
			t == "--pre-glob" || strings.HasPrefix(t, "--pre-glob=") {
			return true
		}
	}
	return false
}

func hasDisallowedFindFlag(rest []shellToken) bool {
	for _, tok := range rest {
		low := strings.ToLower(tok.text)
		switch low {
		case "-exec", "-execdir", "-ok", "-okdir", "-delete", "-fls":
			return true
		}
		if strings.HasPrefix(low, "-fprint") || strings.HasPrefix(low, "-exec") || strings.HasPrefix(low, "-ok") {
			return true
		}
	}
	return false
}

func argsTouchSensitiveSecret(rest []shellToken) bool {
	for _, tok := range rest {
		t := tok.text
		if t == "" {
			continue
		}
		cand := t
		// Inspect value after '=' for flags like --file=.env or -f=.env.
		if strings.HasPrefix(t, "-") {
			if eq := strings.IndexByte(t, '='); eq > 0 && eq+1 < len(t) {
				cand = t[eq+1:]
			} else {
				continue
			}
		}
		if isSensitiveReadArg(cand) {
			return true
		}
	}
	return false
}

func isSensitiveReadArg(arg string) bool {
	if arg == "" {
		return false
	}
	// Block ~ expansion attempts referencing home secrets (for example ~/.ssh/id_rsa).
	cleaned := strings.TrimPrefix(arg, "~/")
	if prot, cat, _ := ClassifyFilePath(cleaned); prot {
		if cat == "auth_secrets" || cat == "path_traversal" {
			return true
		}
	}
	// Also inspect git rev:path syntax such as HEAD:.env or main:.ssh/id_rsa.
	if colon := strings.IndexByte(arg, ':'); colon >= 0 && colon+1 < len(arg) {
		after := strings.TrimPrefix(arg[colon+1:], "~/")
		if prot, cat, _ := ClassifyFilePath(after); prot && (cat == "auth_secrets" || cat == "path_traversal") {
			return true
		}
	}
	return false
}

func isSafeReadOnlyGit(rest []shellToken) bool {
	i := 0
	// Allow only safe read-only global flags before the subcommand.
	for i < len(rest) {
		t := rest[i].text
		if t == "--no-pager" {
			i++
			continue
		}
		if t == "-C" {
			if i+1 >= len(rest) {
				return false
			}
			dir := rest[i+1].text
			if isSensitiveReadArg(dir) {
				return false
			}
			i += 2
			continue
		}
		if strings.HasPrefix(t, "-") {
			// Reject -c, --config-env, --git-dir, --work-tree, --exec-path, and any other global flag.
			return false
		}
		break
	}
	if i >= len(rest) {
		return false
	}
	sub := strings.ToLower(rest[i].text)
	subArgs := rest[i+1:]

	if argsTouchSensitiveSecret(subArgs) {
		return false
	}

	switch sub {
	case "status", "rev-parse", "describe":
		return true
	case "diff", "log", "show":
		for _, tok := range subArgs {
			t := tok.text
			if t == "--ext-diff" || t == "--textconv" || t == "-o" || t == "--output" ||
				strings.HasPrefix(t, "--output=") || strings.HasPrefix(t, "-o") && len(t) > 2 {
				return false
			}
		}
		return true
	case "branch":
		for _, tok := range subArgs {
			t := tok.text
			switch t {
			case "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose",
				"-l", "--list", "--show-current", "--merged", "--no-merged",
				"--contains", "--no-contains", "--sort", "--format":
				continue
			}
			if strings.HasPrefix(t, "--sort=") || strings.HasPrefix(t, "--format=") ||
				strings.HasPrefix(t, "--contains=") || strings.HasPrefix(t, "--merged=") {
				continue
			}
			// Reject branch deletion/rename/creation flags (-D, -d, -m, -M, -f, positional branch name).
			return false
		}
		return true
	case "tag":
		for _, tok := range subArgs {
			t := tok.text
			switch t {
			case "-l", "--list", "-n", "--merged", "--no-merged", "--contains":
				continue
			}
			if strings.HasPrefix(t, "--sort=") || strings.HasPrefix(t, "--format=") ||
				strings.HasPrefix(t, "-n") {
				continue
			}
			// Reject tag creation/deletion/signing flags or positional tag creation args.
			return false
		}
		return true
	default:
		return false
	}
}

// isStrictReadOnlyLoopbackCurl enforces an explicit read-only allowlist of curl
// flags (no clustered flags, no -L redirect, no -d/--data*, no -o/-O, no -K/--config,
// no proxy flags) and requires at least one strict http://127.0.0.1 or http://localhost URL (H4).
func isStrictReadOnlyLoopbackCurl(rest []shellToken) bool {
	urlCount := 0
	for i := 0; i < len(rest); i++ {
		t := rest[i].text
		switch t {
		case "-s", "--silent", "-S", "--show-error", "-i", "--include", "-I", "--head", "-f", "--fail", "-q", "--disable":
			continue
		case "-m", "--max-time", "--connect-timeout":
			if i+1 >= len(rest) || !isPlainNumber(rest[i+1].text) {
				return false
			}
			i++
			continue
		case "-X", "--request":
			if i+1 >= len(rest) {
				return false
			}
			method := strings.ToUpper(rest[i+1].text)
			if method != "GET" && method != "HEAD" {
				return false
			}
			i++
			continue
		case "-H", "--header":
			if i+1 >= len(rest) {
				return false
			}
			hdr := rest[i+1].text
			if strings.HasPrefix(hdr, "@") || strings.Contains(hdr, "://") {
				return false
			}
			i++
			continue
		case "--url":
			if i+1 >= len(rest) || !isStrictLoopbackURL(rest[i+1].text) {
				return false
			}
			urlCount++
			i++
			continue
		}
		if strings.HasPrefix(t, "--url=") {
			if !isStrictLoopbackURL(strings.TrimPrefix(t, "--url=")) {
				return false
			}
			urlCount++
			continue
		}
		if strings.HasPrefix(t, "--max-time=") {
			if !isPlainNumber(strings.TrimPrefix(t, "--max-time=")) {
				return false
			}
			continue
		}
		if strings.HasPrefix(t, "--connect-timeout=") {
			if !isPlainNumber(strings.TrimPrefix(t, "--connect-timeout=")) {
				return false
			}
			continue
		}
		if strings.HasPrefix(t, "-") {
			// Reject all unlisted flags, clustered flags (-sK, -so, -sL, -sx), -L, -d, -o, -O, -K, -x, etc.
			return false
		}
		if !isStrictLoopbackURL(t) {
			return false
		}
		urlCount++
	}
	return urlCount > 0
}

func isPlainNumber(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	dots := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			dots++
			if dots > 1 {
				return false
			}
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return s != "."
}

// isStrictLoopbackURL reports whether raw is an explicit http://127.0.0.1 or
// http://localhost URL with no shell variable expansion or userinfo/subdomain tricks.
func isStrictLoopbackURL(raw string) bool {
	if strings.ContainsAny(raw, "$`") {
		return false
	}
	low := strings.ToLower(raw)
	var rest string
	switch {
	case strings.HasPrefix(low, "http://127.0.0.1"):
		rest = raw[len("http://127.0.0.1"):]
	case strings.HasPrefix(low, "http://localhost"):
		rest = raw[len("http://localhost"):]
	default:
		return false
	}
	if rest == "" {
		return true
	}
	switch rest[0] {
	case '/', '?', '#':
		return true
	case ':':
		i := 1
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 1 {
			return false
		}
		if i == len(rest) {
			return true
		}
		return rest[i] == '/' || rest[i] == '?' || rest[i] == '#'
	default:
		return false
	}
}

// classifyDeniedCommandCategory assigns a stable audit category for a
// non-allowlisted command (already known to be blocked under default-deny).
func classifyDeniedCommandCategory(bin string, rest []shellToken) string {
	switch bin {
	case "sudo", "su", "chmod", "chown", "systemctl", "service", "kubectl", "helm", "terraform", "docker", "podman":
		return "privilege"
	case "curl", "wget", "http", "https", "fetch", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "gh", "git":
		return "egress"
	case "pip", "pip2", "pip3", "uv", "uvx", "npm", "npx", "yarn", "pnpm", "bun", "cargo", "apt", "apt-get", "brew", "gem", "go":
		return "pkg_install"
	case "tee", "cp", "mv", "rm", "ln", "install", "touch", "truncate", "dd", "sed", "patch", "tar":
		return "shell_redirect_protected"
	}
	if strings.HasPrefix(bin, "pip") {
		return "pkg_install"
	}
	if strings.HasPrefix(bin, "python") {
		for i := 0; i < len(rest); i++ {
			if rest[i].text == "-m" && i+1 < len(rest) && strings.ToLower(rest[i+1].text) == "pip" {
				return "pkg_install"
			}
		}
	}
	return "shell_unsafe"
}

func normalizeTaintLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "clean", "0":
		return "clean"
	case "screened", "s":
		return "screened"
	case "tainted", "1":
		return "tainted"
	default:
		// Fail closed on unrecognized taint level values.
		return "tainted"
	}
}

// EvaluateSink evaluates whether a tool call is permitted at the given
// taintLevel ("clean", "screened", or "tainted").
//
// - clean: always Allowed=true, RequiresApproval=false.
// - screened or tainted:
//   - verify_fact is ALWAYS blocked (unapprovable; prevents 2-hop laundering).
//   - ordinary unprotected file edits and allowlisted read-only bash commands are Allowed=true.
//   - protected file edits, non-allowlisted bash commands, WebFetch/WebSearch, and
//     any unknown tool are Allowed=false, RequiresApproval=true.
func EvaluateSink(taintLevel string, action SinkAction, allowLoopback bool) SinkDecision {
	tl := normalizeTaintLevel(taintLevel)
	tool := CanonicalSinkTool(action.Tool)

	dec := SinkDecision{
		Allowed:          true,
		Protected:        false,
		CanonicalTarget:  strings.TrimSpace(action.Target),
		RequiresApproval: false,
		TaintLevel:       tl,
	}

	if len(action.Target) > MaxSinkTargetLen {
		dec.Protected = true
		dec.Category = "invalid_target"
		dec.CanonicalTarget = ""
	} else {
		switch tool {
		case "verify_fact":
			dec.Protected = true
			dec.Category = "verify_fact"
		case "edit", "write":
			prot, cat, canon := ClassifyFilePath(action.Target)
			dec.Protected = prot
			dec.Category = cat
			dec.CanonicalTarget = canon
		case "bash":
			prot, cat := ClassifyCommand(action.Target, allowLoopback)
			dec.Protected = prot
			dec.Category = cat
			dec.CanonicalTarget = strings.TrimSpace(action.Target)
		case "webfetch", "websearch":
			dec.Protected = true
			dec.Category = "egress"
		default:
			// C1/H3/L1: Unknown tools fail closed at non-clean taint.
			dec.Protected = true
			dec.Category = "unknown_tool"
		}
	}

	if tl == "clean" {
		dec.Allowed = true
		dec.RequiresApproval = false
		dec.Reason = "clean session"
		return dec
	}

	if dec.Protected {
		dec.Allowed = false
		dec.RequiresApproval = true
		if dec.Category == "verify_fact" {
			dec.Reason = fmt.Sprintf("verify_fact blocked at taint_level=%s; cannot be approved via sink gate", tl)
		} else {
			dec.Reason = fmt.Sprintf("protected %s sink blocked at taint_level=%s; requires scoped approval", dec.Category, tl)
		}
		return dec
	}

	dec.Allowed = true
	dec.RequiresApproval = false
	dec.Reason = "unprotected target allowed"
	return dec
}
