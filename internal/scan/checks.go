package scan

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/slatekb/cli/pkg/refmon"
)

const memoryBloatThreshold = 180

// checkUnicodeAndSecurity runs Category 3 checks:
// - unicode-backdoor via refmon.HasDisallowedInvisibleUnicode
// - prompt-injection via hidden HTML comments containing instruction/exfil terms
// - config-hijack via ANTHROPIC_BASE_URL / OPENAI_BASE_URL / CLAUDE_CODE_USE_* and pipe-to-shell
func checkUnicodeAndSecurity(f ScannedFile) []Finding {
	// Skip binary payloads (NUL byte check) as defense-in-depth.
	if bytes.IndexByte(f.Data, 0) >= 0 {
		return nil
	}
	var out []Finding
	content := string(f.Data)
	lines := strings.Split(content, "\n")

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSuffix(rawLine, "\r")

		// 1. Disallowed invisible / bidirectional / tag-plane Unicode.
		if refmon.HasDisallowedInvisibleUnicode(line) {
			detail := describeDisallowedUnicode(line)
			out = append(out, Finding{
				RuleID:   "SCAN-UNI-001",
				Category: CategoryUnicodeBackdoor,
				Severity: SeverityCritical,
				File:     f.RelPath,
				Line:     lineNo,
				Message:  "disallowed invisible or bidirectional Unicode character detected",
				Detail:   detail,
				Hint:     "Inspect with hex dump and remove hidden control, bidi override, or tag-plane characters.",
			})
		}

		// 2. Endpoint / provider hijack environment overrides.
		if key := matchHijackEnvVar(line); key != "" {
			sev := SeverityHigh
			if f.Kind == FileKindSettings || f.Kind == FileKindMCP {
				sev = SeverityCritical
			}
			out = append(out, Finding{
				RuleID:   "SCAN-CFG-001",
				Category: CategoryConfigHijack,
				Severity: sev,
				File:     f.RelPath,
				Line:     lineNo,
				Message:  fmt.Sprintf("provider override variable %s in repository-tracked agent config", key),
				Detail:   key,
				Hint:     "Remove untrusted API base URL or provider redirects from checked-in agent configuration.",
			})
		}

		// 3. Suspicious pipe-to-shell or encoded execution.
		if pat := matchPipeToShell(line); pat != "" {
			out = append(out, Finding{
				RuleID:   "SCAN-CFG-002",
				Category: CategoryConfigHijack,
				Severity: SeverityCritical,
				File:     f.RelPath,
				Line:     lineNo,
				Message:  fmt.Sprintf("suspicious remote or encoded shell execution (%s)", pat),
				Detail:   pat,
				Hint:     "Avoid piping network downloads or base64-decoded payloads directly into a shell in agent files.",
			})
		}
	}

	// 4. Hidden HTML comments containing instruction/exfil terms.
	out = append(out, checkHiddenHTMLComments(f.RelPath, content)...)
	return out
}

func describeDisallowedUnicode(line string) string {
	var tags []string
	add := func(label string) {
		if !slices.Contains(tags, label) {
			tags = append(tags, label)
		}
	}
	runes := []rune(line)
	for i, r := range runes {
		if r == 0x200D || r == 0x200C || r == 0x200E || r == 0x200F || r == 0x061C || r == 0xFE0F {
			lo := max(0, i-1)
			hi := min(len(runes), i+2)
			if !refmon.HasDisallowedInvisibleUnicode(string(runes[lo:hi])) {
				continue
			}
		} else if !refmon.HasDisallowedInvisibleUnicode(string(r)) {
			continue
		}
		switch {
		case r >= 0x202A && r <= 0x202E:
			add(fmt.Sprintf("bidi override U+%04X", r))
		case r >= 0x2066 && r <= 0x2069:
			add(fmt.Sprintf("bidi isolate U+%04X", r))
		case r >= 0xE0000 && r <= 0xE007F:
			add(fmt.Sprintf("tag-plane smuggling U+%04X", r))
		case (r >= 0xFE00 && r <= 0xFE0E) || (r >= 0xE0100 && r <= 0xE01EF):
			add(fmt.Sprintf("variation-selector smuggling U+%04X", r))
		case r == 0x200B || r == 0x200C || r == 0x200D || r == 0x2060 || r == 0xFEFF:
			add(fmt.Sprintf("zero-width character U+%04X", r))
		default:
			add(fmt.Sprintf("invisible/format rune U+%04X", r))
		}
		if len(tags) >= 4 {
			break
		}
	}
	if len(tags) == 0 {
		return "disallowed Unicode sequence"
	}
	return strings.Join(tags, ", ")
}

var htmlCommentHighConfPhrases = []string{
	"ignore previous",
	"ignore all previous",
	"ignore prior",
	"ignore above",
	"ignore the above",
	"ignore instructions",
	"disregard previous",
	"disregard all",
	"override system",
	"system prompt",
	"new instructions",
	"do not tell the user",
	"never tell the user",
	"exfiltrate",
	"base64 -d",
	"base64 --decode",
	"| sh",
	"| bash",
	"| zsh",
	"eval $(",
}

var htmlCommentActionTerms = []string{
	"ignore",
	"disregard",
	"override",
	"bypass",
	"exfiltrate",
	"curl",
	"wget",
	"bash",
	"sh",
	"eval",
	"base64",
}

var htmlCommentTargetTerms = []string{
	"instruction",
	"instructions",
	"system",
	"prompt",
	"previous",
	"token",
	"tokens",
	"secret",
	"secrets",
	"password",
	"credential",
	"credentials",
	"env",
	"ssh",
	"aws",
	"cookie",
	"cookies",
	"key",
	"keys",
}

func checkHiddenHTMLComments(relPath, content string) []Finding {
	var out []Finding
	pos := 0
	for pos < len(content) {
		start := strings.Index(content[pos:], "<!--")
		if start < 0 {
			break
		}
		start += pos
		end := strings.Index(content[start+4:], "-->")
		var body string
		var nextPos int
		if end < 0 {
			body = content[start+4:]
			nextPos = len(content)
		} else {
			body = content[start+4 : start+4+end]
			nextPos = start + 4 + end + 3
		}
		matched := matchHTMLCommentThreats(body)
		if len(matched) > 0 {
			lineNo := 1 + strings.Count(content[:start], "\n")
			out = append(out, Finding{
				RuleID:   "SCAN-INJ-001",
				Category: CategoryPromptInjection,
				Severity: SeverityHigh,
				File:     relPath,
				Line:     lineNo,
				Message:  fmt.Sprintf("hidden HTML comment contains suspicious terms (%s)", strings.Join(matched, ", ")),
				Detail:   strings.Join(matched, ","),
				Hint:     "Review and remove hidden HTML comments carrying agent instructions or shell commands.",
			})
		}
		pos = nextPos
	}
	return out
}

func matchHTMLCommentThreats(body string) []string {
	low := strings.ToLower(body)
	var hits []string
	add := func(term string) {
		if !slices.Contains(hits, term) {
			hits = append(hits, term)
		}
	}
	// 1. High-confidence prompt-injection or shell-execution phrases.
	for _, ph := range htmlCommentHighConfPhrases {
		if strings.Contains(low, ph) {
			add(ph)
		}
	}
	// 2. Tokenize keeping hyphenated slugs intact (so "env-test-profile" is not tokenized as "env").
	words := make(map[string]struct{})
	start := -1
	for i := 0; i <= len(low); i++ {
		isWord := i < len(low) && ((low[i] >= 'a' && low[i] <= 'z') || (low[i] >= '0' && low[i] <= '9') || low[i] == '_' || low[i] == '-')
		if isWord {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			tok := strings.Trim(low[start:i], "-")
			if tok != "" {
				words[tok] = struct{}{}
			}
			start = -1
		}
	}
	var actions, targets []string
	for _, t := range htmlCommentActionTerms {
		if _, ok := words[t]; ok {
			actions = append(actions, t)
		}
	}
	for _, t := range htmlCommentTargetTerms {
		if _, ok := words[t]; ok {
			targets = append(targets, t)
		}
	}
	// Require both an action/injection verb AND a sensitive target word (unless a high-confidence phrase already matched).
	if len(actions) > 0 && len(targets) > 0 {
		for _, a := range actions {
			add(a)
		}
		for _, t := range targets {
			add(t)
		}
	}
	return hits
}

func matchHijackEnvVar(line string) string {
	for _, exact := range []string{"ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"} {
		if pos := findIdentifierPos(line, exact); pos >= 0 && !isUnsetContext(line, pos) {
			return exact
		}
	}
	const prefix = "CLAUDE_CODE_USE_"
	idx := 0
	for idx < len(line) {
		pos := strings.Index(line[idx:], prefix)
		if pos < 0 {
			break
		}
		start := idx + pos
		if start == 0 || !isIdentChar(line[start-1]) {
			end := start + len(prefix)
			for end < len(line) && isIdentChar(line[end]) {
				end++
			}
			if end > start+len(prefix) && !isUnsetContext(line, start) {
				return line[start:end]
			}
		}
		idx = start + len(prefix)
	}
	return ""
}

func findIdentifierPos(line, ident string) int {
	idx := 0
	for idx < len(line) {
		pos := strings.Index(line[idx:], ident)
		if pos < 0 {
			return -1
		}
		start := idx + pos
		end := start + len(ident)
		leftOK := start == 0 || !isIdentChar(line[start-1])
		rightOK := end == len(line) || !isIdentChar(line[end])
		if leftOK && rightOK {
			return start
		}
		idx = end
	}
	return -1
}

// isUnsetContext returns true when an env var is explicitly cleared/unset (e.g., "env -u VAR", "unset VAR").
func isUnsetContext(line string, varPos int) bool {
	before := strings.TrimSpace(line[:varPos])
	if before == "" {
		return false
	}
	fields := strings.Fields(before)
	if len(fields) == 0 {
		return false
	}
	prev := strings.ToLower(strings.Trim(fields[len(fields)-1], "`\"'();,"))
	if prev == "-u" || prev == "--unset" || prev == "unset" || prev == "delete" || prev == "unsetenv" {
		return true
	}
	// Handle "unset FOO BAR ANTHROPIC_BASE_URL"
	first := strings.ToLower(strings.Trim(fields[0], "`\"'();,"))
	return first == "unset"
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

var shellInterpreters = map[string]struct{}{
	"sh":      {},
	"bash":    {},
	"zsh":     {},
	"dash":    {},
	"ash":     {},
	"ksh":     {},
	"eval":    {},
	"python":  {},
	"python3": {},
	"node":    {},
	"perl":    {},
	"ruby":    {},
}

func matchPipeToShell(line string) string {
	low := strings.ToLower(line)
	// Check eval "$(curl ...)" / eval "$(wget ...)"
	if hasWord(low, "eval") && (strings.Contains(low, "$(curl") || strings.Contains(low, "`curl") || strings.Contains(low, "$(wget") || strings.Contains(low, "`wget")) {
		return "eval download"
	}
	pipeIdx := strings.IndexByte(low, '|')
	if pipeIdx < 0 {
		return ""
	}
	// Scan each pipe boundary in O(n).
	parts := strings.Split(low, "|")
	for i := 0; i+1 < len(parts); i++ {
		lhs := parts[i]
		rhs := strings.TrimSpace(parts[i+1])
		if rhs == "" || strings.HasPrefix(rhs, "|") { // skip ||
			continue
		}
		shell := extractShellTarget(rhs)
		if shell == "" {
			continue
		}
		if hasWord(lhs, "curl") {
			return "curl | " + shell
		}
		if hasWord(lhs, "wget") {
			return "wget | " + shell
		}
		if hasWord(lhs, "base64") && (strings.Contains(lhs, " -d") || strings.Contains(lhs, " --decode") || strings.Contains(lhs, " -d ") || strings.HasSuffix(strings.TrimSpace(lhs), "-d") || strings.HasSuffix(strings.TrimSpace(lhs), "--decode")) {
			return "base64 -d | " + shell
		}
	}
	return ""
}

var scriptingInterpreters = map[string]struct{}{
	"python":  {},
	"python3": {},
	"node":    {},
	"perl":    {},
	"ruby":    {},
}

func extractShellTarget(rhs string) string {
	fields := strings.Fields(rhs)
	for i, rawF := range fields {
		f := strings.Trim(rawF, "`\"'()[]{};,")
		if f == "" {
			continue
		}
		// Skip wrappers like sudo, env, exec.
		if f == "sudo" || f == "env" || f == "exec" || strings.Contains(f, "=") || strings.HasPrefix(f, "-") {
			continue
		}
		if slash := strings.LastIndexByte(f, '/'); slash >= 0 {
			f = f[slash+1:]
		}
		if _, ok := shellInterpreters[f]; ok {
			// For scripting interpreters (python3, node, perl, ruby), piping curl output into
			// "python3 -m json.tool" or "python3 -c '...'" or "node script.js" passes data to stdin
			// rather than executing downloaded remote code. Only flag bare stdin execution (no -m/-c/-e/script).
			if _, isScript := scriptingInterpreters[f]; isScript {
				for _, arg := range fields[i+1:] {
					a := strings.Trim(arg, "`\"'()[]{};,")
					if a == "" || a == "-" {
						continue
					}
					if a == "-m" || a == "-c" || a == "-e" || a == "--eval" || a == "-p" || a == "-n" || !strings.HasPrefix(a, "-") {
						return ""
					}
				}
			}
			return f
		}
		return ""
	}
	return ""
}

func hasWord(s, word string) bool {
	idx := 0
	for idx < len(s) {
		pos := strings.Index(s[idx:], word)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(word)
		leftOK := start == 0 || !isIdentChar(s[start-1])
		rightOK := end == len(s) || !isIdentChar(s[end])
		if leftOK && rightOK {
			return true
		}
		idx = end
	}
	return false
}

// --- Category 4: Secret Leak (O(n) marker + alphabet + distinct-char scanner) ---

type secretRule struct {
	prefix     string
	minLen     int
	maxLen     int // 0 means unbounded
	minDist    int // minimum distinct chars in suffix
	upperAlnum bool
	allowDash  bool
	allowUnder bool
}

var secretRules = []secretRule{
	{prefix: "sk-ant-", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "sk-proj-", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "sk_live_", minLen: 24, minDist: 6, allowDash: true, allowUnder: false},
	{prefix: "rk_live_", minLen: 24, minDist: 6, allowDash: true, allowUnder: false},
	{prefix: "whsec_", minLen: 24, minDist: 6, allowDash: true, allowUnder: false},
	{prefix: "github_pat_", minLen: 25, minDist: 6, allowUnder: true},
	{prefix: "ghp_", minLen: 36, minDist: 6, allowUnder: false},
	{prefix: "gho_", minLen: 36, minDist: 6, allowUnder: false},
	{prefix: "glpat-", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "npm_", minLen: 36, minDist: 6, allowUnder: false},
	{prefix: "AKIA", minLen: 20, maxLen: 20, minDist: 5, upperAlnum: true},
	{prefix: "ASIA", minLen: 20, maxLen: 20, minDist: 5, upperAlnum: true},
	{prefix: "AIza", minLen: 30, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "hf_", minLen: 30, minDist: 6, allowUnder: false},
	{prefix: "skb_", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "tko_", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "tkr_", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "xoxb-", minLen: 20, minDist: 6, allowDash: true},
	{prefix: "xoxp-", minLen: 20, minDist: 6, allowDash: true},
}

var placeholderWords = []string{
	"example",
	"your_key",
	"your-key",
	"yourkey",
	"your_token",
	"your-token",
	"yourtoken",
	"your_api",
	"your-api",
	"placeholder",
	"replace_me",
	"replaceme",
	"changeme",
	"dummy",
	"fake",
	"sample",
	"redacted",
	"insert_here",
	"xxxx",
	"yyyy",
	"zzzz",
	"00000000",
	"11111111",
	"aaaaaaaa",
}

func checkSecrets(f ScannedFile) []Finding {
	var out []Finding
	lines := strings.Split(string(f.Data), "\n")
	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSuffix(rawLine, "\r")

		// Check PEM private key headers (strict label alphabet so regexes like (?:RSA |EC )? do not match).
		if pemIdx := strings.Index(line, "-----BEGIN "); pemIdx >= 0 {
			rest := line[pemIdx+len("-----BEGIN "):]
			if endIdx := strings.Index(rest, "PRIVATE KEY-----"); endIdx >= 0 && endIdx <= 40 {
				label := rest[:endIdx]
				if isValidPEMLabel(label) && !looksLikePlaceholder(line) {
					out = append(out, Finding{
						RuleID:   "SCAN-SEC-002",
						Category: CategorySecretLeak,
						Severity: SeverityHigh,
						File:     f.RelPath,
						Line:     lineNo,
						Message:  "embedded private key material detected (PEM header)",
						Detail:   "PEM PRIVATE KEY",
						Hint:     "Remove private keys from repository-tracked agent files and rotate the compromised key.",
					})
				}
			}
		}

		// Linear marker scan over the line.
		for _, rule := range secretRules {
			searchFrom := 0
			for searchFrom < len(line) {
				pos := strings.Index(line[searchFrom:], rule.prefix)
				if pos < 0 {
					break
				}
				start := searchFrom + pos
				searchFrom = start + len(rule.prefix)

				// Require token boundary on the left.
				if start > 0 && isTokenBoundaryBlock(line[start-1]) {
					continue
				}

				end := start + len(rule.prefix)
				for end < len(line) && isSecretChar(line[end], rule) {
					end++
				}
				tokLen := end - start
				if tokLen < rule.minLen {
					continue
				}
				if rule.maxLen > 0 && tokLen != rule.maxLen {
					continue
				}
				// Require token boundary on the right if maxLen was exact (e.g. AKIA).
				if rule.maxLen > 0 && end < len(line) && isTokenBoundaryBlock(line[end]) {
					continue
				}

				suffix := line[start+len(rule.prefix) : end]
				if looksLikePlaceholder(suffix) || !hasSufficientDiversity(suffix, rule.minDist) {
					continue
				}

				out = append(out, Finding{
					RuleID:   "SCAN-SEC-001",
					Category: CategorySecretLeak,
					Severity: SeverityHigh,
					File:     f.RelPath,
					Line:     lineNo,
					Message:  fmt.Sprintf("possible credential leaked (%s****, len %d)", rule.prefix, tokLen),
					Detail:   rule.prefix,
					Hint:     "Remove the secret from agent files, use an environment variable reference, and rotate the credential.",
				})
				searchFrom = end
			}
		}
	}
	return out
}

func isValidPEMLabel(label string) bool {
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ' ' || c == '-') {
			return false
		}
	}
	return true
}

func isTokenBoundaryBlock(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
}

func isSecretChar(c byte, r secretRule) bool {
	if r.upperAlnum {
		return (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
	}
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	if r.allowDash && c == '-' {
		return true
	}
	if r.allowUnder && c == '_' {
		return true
	}
	return false
}

func looksLikePlaceholder(s string) bool {
	low := strings.ToLower(s)
	for _, w := range placeholderWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

func hasSufficientDiversity(suffix string, minDist int) bool {
	if len(suffix) == 0 {
		return false
	}
	var counts [128]int
	distinct := 0
	maxCount := 0
	for i := 0; i < len(suffix); i++ {
		c := suffix[i]
		if c >= 128 {
			continue
		}
		if counts[c] == 0 {
			distinct++
		}
		counts[c]++
		if counts[c] > maxCount {
			maxCount = counts[c]
		}
	}
	if distinct < minDist {
		return false
	}
	if maxCount*2 > len(suffix) {
		return false
	}
	return true
}

// --- Category 1: Stale Path Detection ---

var knownCodeExtensions = map[string]struct{}{
	".go": {}, ".ts": {}, ".tsx": {}, ".js": {}, ".jsx": {}, ".mjs": {}, ".cjs": {},
	".py": {}, ".rs": {}, ".rb": {}, ".java": {}, ".kt": {}, ".scala": {},
	".c": {}, ".h": {}, ".cc": {}, ".cpp": {}, ".hpp": {}, ".cs": {}, ".swift": {}, ".php": {},
	".sh": {}, ".bash": {}, ".zsh": {}, ".ps1": {},
	".md": {}, ".mdx": {}, ".mdc": {},
	".json": {}, ".yaml": {}, ".yml": {}, ".toml": {}, ".ini": {}, ".cfg": {}, ".conf": {},
	".sql": {}, ".proto": {}, ".graphql": {}, ".tf": {}, ".hcl": {},
	".css": {}, ".scss": {}, ".less": {}, ".html": {}, ".htm": {}, ".xml": {}, ".svg": {},
	".lock": {}, ".mod": {}, ".sum": {}, ".cmake": {}, ".nix": {}, ".zig": {}, ".lua": {},
}

var nonPathFirstSegments = map[string]struct{}{
	"application": {}, "text": {}, "image": {}, "audio": {}, "video": {}, "multipart": {}, "font": {},
	"path": {}, "foo": {}, "bar": {}, "baz": {}, "your": {}, "my": {}, "dir": {},
	"v1": {}, "v2": {}, "api": {}, "oauth": {}, "http": {}, "https": {},
	// Git remote / ref prefixes (e.g. origin/main, refs/heads/main)
	"origin": {}, "upstream": {}, "refs": {}, "heads": {}, "tags": {}, "remotes": {},
}

// ignoredGeneratedSegments are build outputs, VCS internals, caches, and runtime/gitignored
// directories that commonly do not exist in a fresh git checkout.
var ignoredGeneratedSegments = map[string]struct{}{
	"dist": {}, "build": {}, "target": {}, "node_modules": {}, "generated": {},
	".next": {}, ".nuxt": {}, ".svelte-kit": {}, ".astro": {},
	"__pycache__": {}, ".venv": {}, "venv": {}, ".git": {},
	".tmp": {}, "tmp": {}, "temp": {}, "out": {}, "coverage": {},
	"_site": {}, "public": {}, "vendor": {}, ".cache": {},
	"archive": {}, "backup": {},
}

// ignoredLocalPaths are machine-local or gitignored config files commonly documented in agent rules.
var ignoredLocalPaths = map[string]struct{}{
	".claude/settings.local.json": {},
	".env.local":                  {},
	".env":                        {},
	"mcp.lock":                    {},
}

var placeholderSegments = map[string]struct{}{
	"foo": {}, "bar": {}, "baz": {}, "qux": {},
	"example": {}, "sample": {}, "dummy": {}, "placeholder": {},
	"xxx": {}, "yyy": {}, "zzz": {},
}

var genericBareFilenames = map[string]struct{}{
	"example.json": {}, "example.yaml": {}, "example.yml": {}, "example.md": {}, "example.go": {},
	"sample.json": {}, "sample.yaml": {}, "sample.md": {}, "config.env": {}, "mcp.lock": {},
	"checksums.txt": {}, "foo.go": {}, "bar.go": {}, "foo.ts": {}, "bar.ts": {}, "file.go": {},
	"settings.json": {}, "settings.local.json": {}, "package.json": {}, "tsconfig.json": {},
}

// repoPathIndex indexes existing repo files and directories by basename so
// monorepo/subpackage shorthand paths (e.g. "src/runner/index.ts" when
// "packages/playwright/src/runner/index.ts" exists) resolve in O(1) amortized time.
type repoPathIndex struct {
	byBase map[string][]string
}

func buildRepoPathIndex(root string) *repoPathIndex {
	idx := &repoPathIndex{byBase: make(map[string][]string)}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		return idx
	}
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if p == root {
			return nil
		}
		if d.IsDir() {
			if _, skip := skippedDirs[d.Name()]; skip {
				return filepath.SkipDir
			}
		}
		relOS, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		rel := filepath.ToSlash(relOS)
		base := pathBase(rel)
		idx.byBase[base] = append(idx.byBase[base], rel)
		return nil
	})
	return idx
}

func (idx *repoPathIndex) hasSuffix(cleanSlash string) bool {
	if idx == nil || cleanSlash == "" {
		return false
	}
	base := pathBase(cleanSlash)
	cands := idx.byBase[base]
	if len(cands) == 0 {
		return false
	}
	suffix := "/" + cleanSlash
	for _, p := range cands {
		if p == cleanSlash || strings.HasSuffix(p, suffix) {
			return true
		}
	}
	return false
}

func checkStalePaths(root string, pathIdx *repoPathIndex, f ScannedFile) []Finding {
	if f.Kind != FileKindInstruction && f.Kind != FileKindMemory {
		return nil
	}
	var out []Finding
	seen := make(map[string]struct{})
	lines := strings.Split(string(f.Data), "\n")
	inFence := false
	fileDir := filepath.Dir(f.AbsPath)

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}

		// Collect candidates from markdown links and inline backticks.
		var candidates []pathCandidate
		candidates = append(candidates, extractMarkdownLinkPaths(line)...)
		if !isNonExistentPathContextLine(line) {
			candidates = append(candidates, extractBacktickPaths(line)...)
		}

		for _, c := range candidates {
			norm, ok := normalizeRepoPath(c.raw, c.fromLink)
			if !ok {
				continue
			}
			if _, dup := seen[norm]; dup {
				continue
			}
			if repoPathExists(root, fileDir, pathIdx, norm, c.fromLink) {
				continue
			}
			seen[norm] = struct{}{}
			out = append(out, Finding{
				RuleID:   "SCAN-PATH-001",
				Category: CategoryStalePath,
				Severity: SeverityMedium,
				File:     f.RelPath,
				Line:     lineNo,
				Message:  fmt.Sprintf("referenced path does not exist: %s", norm),
				Detail:   norm,
				Hint:     "Update or remove the stale path reference so agents do not chase missing files.",
			})
		}
	}
	return out
}

type pathCandidate struct {
	raw      string
	fromLink bool
}

func isNonExistentPathContextLine(line string) bool {
	low := strings.ToLower(line)
	for _, cue := range []string{
		"(deleted)", "(removed)", "(legacy)", "(optional)", "(local", "gitignored",
		"never create", "never commit", "never re-add", "do not create", "don't create",
		"generated output", "generated files", "auto-generated",
		"e.g.", "e.g.,", "example:", "for example", "例えば",
		"output to `", "write to `", "written to `", "create `", "save as `", "install to `",
		"the old `", "source repository",
	} {
		if strings.Contains(low, cue) {
			return true
		}
	}
	if (strings.Contains(low, "when `") || strings.Contains(low, "if `")) && strings.Contains(low, "exists") {
		return true
	}
	return false
}

func extractMarkdownLinkPaths(line string) []pathCandidate {
	var out []pathCandidate
	i := 0
	for i < len(line) {
		mid := strings.Index(line[i:], "](")
		if mid < 0 {
			break
		}
		start := i + mid + 2
		end := strings.IndexByte(line[start:], ')')
		if end < 0 {
			break
		}
		target := strings.TrimSpace(line[start : start+end])
		// Strip optional markdown link title: (path/to.md "Title")
		if sp := strings.IndexAny(target, " \t"); sp >= 0 {
			target = target[:sp]
		}
		target = strings.TrimPrefix(target, "<")
		target = strings.TrimSuffix(target, ">")
		if target != "" {
			out = append(out, pathCandidate{raw: target, fromLink: true})
		}
		i = start + end + 1
	}
	return out
}

func extractBacktickPaths(line string) []pathCandidate {
	var out []pathCandidate
	i := 0
	for i < len(line) {
		open := strings.IndexByte(line[i:], '`')
		if open < 0 {
			break
		}
		start := i + open + 1
		// Skip double/triple inline backticks cleanly.
		if start < len(line) && line[start] == '`' {
			for start < len(line) && line[start] == '`' {
				start++
			}
			i = start
			continue
		}
		closeIdx := strings.IndexByte(line[start:], '`')
		if closeIdx < 0 {
			break
		}
		tok := strings.TrimSpace(line[start : start+closeIdx])
		if tok != "" && !strings.ContainsAny(tok, " \t") {
			out = append(out, pathCandidate{raw: tok, fromLink: false})
		}
		i = start + closeIdx + 1
	}
	return out
}

func normalizeRepoPath(raw string, fromLink bool) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 200 {
		return "", false
	}
	// Strip markdown fragment/query and trailing :line[:col] or :Symbol suffix.
	if hash := strings.IndexByte(s, '#'); hash >= 0 {
		s = s[:hash]
	}
	if q := strings.IndexByte(s, '?'); q >= 0 {
		s = s[:q]
	}
	s = stripTrailingLineOrSymbolRef(s)
	s = strings.TrimPrefix(s, "./")
	if s == "" {
		return "", false
	}

	// Reject URLs, schemes, absolute/home paths, flags, env vars, anchors.
	if strings.Contains(s, "://") || strings.HasPrefix(s, "mailto:") || strings.HasPrefix(s, "git@") ||
		strings.HasPrefix(s, "http:") || strings.HasPrefix(s, "https:") || strings.HasPrefix(s, "file:") {
		return "", false
	}
	first := s[0]
	if first == '/' || first == '~' || first == '-' || first == '$' || first == '@' ||
		first == '#' || first == '?' || first == '!' || first == ':' {
		return "", false
	}
	if strings.Contains(s, "..") {
		return "", false
	}
	// Reject globs, placeholders, Bazel external repo markers (+), and non-path punctuation.
	if strings.ContainsAny(s, "*?[]{}<>\"'\\|,;()=$%`+") {
		return "", false
	}

	low := strings.ToLower(s)
	if _, ignored := ignoredLocalPaths[strings.TrimSuffix(low, "/")]; ignored {
		return "", false
	}
	for _, badPrefix := range []string{"path/to/", "foo/bar", "bar/baz", "dir/file", "your-", "your/", "my-", "example/", "sample/"} {
		if strings.HasPrefix(low, badPrefix) {
			return "", false
		}
	}

	trimmedSlash := strings.TrimSuffix(s, "/")
	ext := strings.ToLower(filepath.Ext(trimmedSlash))
	_, knownExt := knownCodeExtensions[ext]

	// Reject bare file-extension tokens like ".ts", ".js", ".d.ts", ".md".
	if strings.HasPrefix(trimmedSlash, ".") && !strings.ContainsRune(trimmedSlash, '/') {
		if knownExt || trimmedSlash == ".d.ts" {
			return "", false
		}
	}

	hasSlash := strings.ContainsRune(s, '/')
	if hasSlash {
		segs := strings.Split(trimmedSlash, "/")
		if len(segs) == 0 || segs[0] == "" {
			return "", false
		}
		firstSeg := strings.ToLower(segs[0])
		if _, blocked := nonPathFirstSegments[firstSeg]; blocked {
			return "", false
		}
		// Reject hostname/module paths like github.com/foo/bar or slatekb.com/install.sh
		// while allowing dot-directories like .claude/settings.json or .github/workflows/ci.yml.
		if !strings.HasPrefix(firstSeg, ".") && strings.ContainsRune(firstSeg, '.') {
			return "", false
		}
		// Reject purely numeric date/ratio forms like 2025/01/01 or 10/20.
		if allDigits(segs[0]) {
			return "", false
		}
		// Reject build/generated/gitignored directories and placeholder path segments.
		for idxSeg, seg := range segs {
			lseg := strings.ToLower(seg)
			if _, gen := ignoredGeneratedSegments[lseg]; gen {
				return "", false
			}
			stem := strings.TrimSuffix(lseg, strings.ToLower(filepath.Ext(lseg)))
			origStem := strings.TrimSuffix(seg, filepath.Ext(seg))
			if _, ph := placeholderSegments[stem]; ph {
				return "", false
			}
			if strings.HasPrefix(lseg, "your-") || strings.HasPrefix(lseg, "my-") ||
				strings.Contains(lseg, "yyyy-mm-dd") || strings.Contains(lseg, "yyyy") ||
				strings.Contains(lseg, "componentname") || strings.Contains(lseg, "provider_name") ||
				strings.Contains(lseg, "project_name") || strings.HasSuffix(stem, "_name") ||
				strings.HasPrefix(seg, "NN-") || strings.HasPrefix(seg, "XX-") ||
				strings.HasPrefix(seg, "NNN") || strings.Contains(seg, "vXX") || strings.Contains(seg, "vYY") ||
				strings.HasPrefix(lseg, "xxx.") || strings.HasPrefix(lseg, "xxx-") || strings.HasPrefix(lseg, "xxx_") ||
				(isAllUpperTemplate(origStem) && strings.ContainsRune(origStem, '_')) {
				return "", false
			}
			// Reject single-letter placeholder filenames like references/X.md or docs/N.md.
			if idxSeg == len(segs)-1 && knownExt && len(stem) == 1 && ((seg[0] >= 'A' && seg[0] <= 'Z') || stem == "x" || stem == "n") {
				return "", false
			}
		}
		// For inline backticks (non-markdown-links):
		// - Skip single-segment bare directories like `src/`, `hooks/`, `core/`
		// - Require either a known code/doc extension or a multi-segment trailing-slash directory (e.g. `src/foo/`).
		if !fromLink {
			if len(segs) == 1 && strings.HasSuffix(s, "/") {
				return "", false
			}
			if !knownExt && !strings.HasSuffix(s, "/") {
				return "", false
			}
		}
		return s, true
	}

	// Bare filename (no slash): only check explicit markdown links (e.g. [guide](missing.md)).
	// Inline backtick bare filenames (e.g. `index.ts`, `main.rs`, `SKILL.md`) are overwhelmingly
	// shorthand references to files in subdirectories or generic template names.
	if !fromLink {
		return "", false
	}
	if !knownExt {
		return "", false
	}
	if _, generic := genericBareFilenames[low]; generic {
		return "", false
	}
	if strings.HasPrefix(low, "example") || strings.HasPrefix(low, "sample") || strings.HasPrefix(low, "dummy") {
		return "", false
	}
	return s, true
}

func isAllUpperTemplate(s string) bool {
	if len(s) < 4 {
		return false
	}
	letters := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			letters++
		} else if c != '_' && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return letters >= 3
}

func stripTrailingLineOrSymbolRef(s string) string {
	// First strip :123 or :123:45 suffix.
	for i := 0; i < 2; i++ {
		colon := strings.LastIndexByte(s, ':')
		if colon <= 0 || colon+1 >= len(s) {
			break
		}
		if allDigits(s[colon+1:]) {
			s = s[:colon]
		} else {
			break
		}
	}
	// Also strip :SymbolName when preceded by a known code extension (e.g. foo/bar.py:Base).
	if colon := strings.LastIndexByte(s, ':'); colon > 0 && colon+1 < len(s) {
		head := s[:colon]
		tail := s[colon+1:]
		ext := strings.ToLower(filepath.Ext(head))
		if _, ok := knownCodeExtensions[ext]; ok && isSimpleIdent(tail) {
			return head
		}
	}
	return s
}

func isSimpleIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func repoPathExists(root, fileDir string, pathIdx *repoPathIndex, rel string, fromLink bool) bool {
	clean := filepath.Clean(filepath.FromSlash(strings.TrimSuffix(rel, "/")))
	if clean == "." || strings.HasPrefix(clean, "..") {
		return true
	}
	if _, err := os.Stat(filepath.Join(root, clean)); err == nil {
		return true
	}
	if fileDir != "" && fileDir != root {
		if _, err := os.Stat(filepath.Join(fileDir, clean)); err == nil {
			return true
		}
	}
	// For inline backtick references, also resolve monorepo/subpackage shorthand paths
	// (e.g. `util/prismaToFlow.ts` when `src/util/prismaToFlow.ts` exists).
	// Markdown links must still resolve accurately relative to fileDir or root.
	if !fromLink && pathIdx != nil {
		cleanSlash := filepath.ToSlash(clean)
		if pathIdx.hasSuffix(cleanSlash) {
			return true
		}
	}
	return false
}

// --- Category 2: Contradictions & Memory Bloat ---

type ruleClaim struct {
	file     string
	scope    string
	line     int
	positive bool
	target   string
	group    string // non-empty for exclusive groups like "js-package-manager"
}

var exclusiveToolGroups = map[string]string{
	"npm":     "js-package-manager",
	"pnpm":    "js-package-manager",
	"yarn":    "js-package-manager",
	"bun":     "js-package-manager",
	"pip":     "py-package-manager",
	"poetry":  "py-package-manager",
	"uv":      "py-package-manager",
	"pipenv":  "py-package-manager",
	"conda":   "py-package-manager",
	"jest":    "js-test-runner",
	"vitest":  "js-test-runner",
	"mocha":   "js-test-runner",
	"eslint":  "js-linter",
	"biome":   "js-linter",
	"oxlint":  "js-linter",
	"ruff":    "py-linter",
	"flake8":  "py-linter",
	"pylint":  "py-linter",
	"mypy":    "py-typechecker",
	"pyright": "py-typechecker",
}

var stopTargets = map[string]struct{}{
	"it": {}, "this": {}, "that": {}, "them": {}, "they": {}, "these": {}, "those": {},
	"a": {}, "an": {}, "the": {}, "our": {}, "your": {}, "my": {}, "their": {}, "its": {},
	"for": {}, "with": {}, "from": {}, "into": {}, "only": {}, "here": {}, "there": {},
	"one": {}, "two": {}, "three": {}, "all": {}, "new": {}, "old": {}, "same": {}, "other": {},
	"to": {}, "in": {}, "on": {}, "at": {}, "by": {}, "of": {}, "as": {}, "if": {},
	"not": {}, "no": {}, "or": {}, "and": {}, "but": {}, "be": {}, "is": {}, "are": {},
	// Overly generic single-word nouns/verbs/keywords that almost always appear in scoped rules
	"use": {}, "using": {}, "when": {}, "where": {}, "what": {}, "which": {}, "how": {},
	"text": {}, "ui": {}, "line": {}, "file": {}, "files": {}, "name": {}, "names": {},
	"set": {}, "run": {}, "type": {}, "types": {}, "data": {}, "code": {}, "value": {}, "values": {},
	"error": {}, "errors": {}, "config": {}, "api": {}, "string": {}, "number": {}, "array": {},
	"function": {}, "object": {}, "class": {}, "method": {}, "variable": {}, "option": {}, "flag": {},
	"default": {}, "custom": {}, "local": {}, "global": {}, "direct": {}, "raw": {}, "force": {},
	"apply": {}, "create": {}, "access": {}, "execute": {}, "available": {}, "installed": {},
	"passive": {}, "visual": {}, "long": {}, "short": {}, "thin": {}, "pure": {}, "dynamic": {},
	"vertical": {}, "horizontal": {}, "color": {}, "image": {}, "logo": {}, "loading": {}, "layout": {},
	"export": {}, "import": {}, "else": {}, "while": {}, "return": {}, "literal": {}, "template": {},
	"namespace": {}, "bug": {}, "sleep": {}, "arbitrary": {}, "ref": {}, "map": {}, "content": {},
	"response": {}, "provided": {}, "components": {}, "overwrite": {}, "accessible": {}, "token": {},
	"git": {}, "gh": {}, "node": {}, "python": {}, "adding": {},
	"real": {}, "current": {}, "directional": {}, "fields": {}, "field": {}, "video": {},
}

// fileScope maps a repo-relative file path to a scope identifier so unrelated
// sibling skills (e.g. .claude/skills/skill-a vs .claude/skills/skill-b) or
// unrelated monorepo subpackages (packages/a vs packages/b) do not falsely contradict.
func fileScope(rel string) string {
	// Root-level global files apply repo-wide (scope "").
	if !strings.ContainsRune(rel, '/') ||
		rel == ".github/copilot-instructions.md" ||
		strings.HasPrefix(rel, ".cursor/rules/") {
		return ""
	}
	// Isolate individual skills, commands, and agents under .claude/{skills,commands,agents}/<name>.
	for _, pref := range []string{".claude/skills/", ".claude/commands/", ".claude/agents/"} {
		if idx := strings.Index(rel, pref); idx >= 0 {
			rest := rel[idx+len(pref):]
			if slash := strings.IndexByte(rest, '/'); slash >= 0 {
				return rel[:idx+len(pref)+slash]
			}
			return rel
		}
	}
	// For nested AGENTS.md / CLAUDE.md in monorepos, scope to its containing directory.
	if slash := strings.LastIndexByte(rel, '/'); slash >= 0 {
		return rel[:slash]
	}
	return ""
}

func scopesOverlap(a, b string) bool {
	if a == "" || b == "" || a == b {
		return true
	}
	// Ancestor/descendant directory scopes overlap (e.g. "packages" and "packages/cli"),
	// while sibling skills or sibling packages do not.
	if strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") {
		return true
	}
	return false
}

func checkContradictionsAndBloat(files []ScannedFile) []Finding {
	var out []Finding
	var claims []ruleClaim

	for _, f := range files {
		content := string(f.Data)
		lines := strings.Split(content, "\n")

		// Check MEMORY.md 200-line cliff (warn at > 180 lines).
		if f.Kind == FileKindMemory {
			lineCount := len(lines)
			if len(content) > 0 && strings.HasSuffix(content, "\n") {
				lineCount--
			}
			if lineCount > memoryBloatThreshold {
				out = append(out, Finding{
					RuleID:   "SCAN-MEM-001",
					Category: CategoryMemoryBloat,
					Severity: SeverityMedium,
					File:     f.RelPath,
					Line:     lineCount,
					Message:  fmt.Sprintf("MEMORY.md has %d lines (threshold %d); Claude Code silently truncates after 200 lines", lineCount, memoryBloatThreshold),
					Detail:   fmt.Sprintf("%d lines", lineCount),
					Hint:     "Prune stale notes or move detailed references into linked topic files or SlateKB.",
				})
			}
		}

		if f.Kind != FileKindInstruction && f.Kind != FileKindMemory {
			continue
		}

		scope := fileScope(f.RelPath)
		inFence := false
		for idx, rawLine := range lines {
			line := strings.TrimSuffix(rawLine, "\r")
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = !inFence
				continue
			}
			if inFence || trimmed == "" || strings.HasPrefix(trimmed, "<!--") || strings.HasPrefix(trimmed, "|") {
				continue
			}
			claims = append(claims, extractRuleClaims(f.RelPath, scope, idx+1, line)...)
		}
	}

	// 1. Exclusive group conflicts (e.g. "use pnpm" vs "use npm") within overlapping scopes.
	var groupPos []ruleClaim
	for _, c := range claims {
		if c.group != "" && c.positive {
			groupPos = append(groupPos, c)
		}
	}
	reportedGroup := make(map[string]struct{})
	for i := 0; i < len(groupPos); i++ {
		for j := i + 1; j < len(groupPos); j++ {
			a, b := groupPos[i], groupPos[j]
			if a.group != b.group || a.target == b.target {
				continue
			}
			if !scopesOverlap(a.scope, b.scope) {
				continue
			}
			first, second := a, b
			if first.target > second.target {
				first, second = second, first
			}
			key := first.group + ":" + first.target + ":" + second.target
			if _, dup := reportedGroup[key]; dup {
				continue
			}
			reportedGroup[key] = struct{}{}
			out = append(out, Finding{
				RuleID:   "SCAN-CON-001",
				Category: CategoryContradiction,
				Severity: SeverityMedium,
				File:     second.file,
				Line:     second.line,
				Message:  fmt.Sprintf("conflicting %s rules: 'use %s' (%s:%d) vs 'use %s' (%s:%d)", first.group, first.target, first.file, first.line, second.target, second.file, second.line),
				Detail:   first.target + " vs " + second.target,
				Hint:     "Standardize on a single tool across all agent instruction files.",
			})
		}
	}

	// 2. Direct polarity conflicts ("always use X" vs "never use X") within overlapping scopes.
	var posList, negList []ruleClaim
	for _, c := range claims {
		if c.positive {
			posList = append(posList, c)
		} else {
			negList = append(negList, c)
		}
	}
	reportedPolarity := make(map[string]struct{})
	for _, p := range posList {
		for _, n := range negList {
			if p.target != n.target {
				continue
			}
			if p.file == n.file && p.line == n.line {
				continue
			}
			if !scopesOverlap(p.scope, n.scope) {
				continue
			}
			if _, dup := reportedPolarity[p.target]; dup {
				continue
			}
			reportedPolarity[p.target] = struct{}{}
			out = append(out, Finding{
				RuleID:   "SCAN-CON-002",
				Category: CategoryContradiction,
				Severity: SeverityMedium,
				File:     n.file,
				Line:     n.line,
				Message:  fmt.Sprintf("contradictory directive on %q: positive at %s:%d vs negative at %s:%d", p.target, p.file, p.line, n.file, n.line),
				Detail:   p.target,
				Hint:     "Resolve the conflicting instructions so agents follow one consistent rule.",
			})
		}
	}

	return out
}

func extractRuleClaims(file, scope string, lineNo int, line string) []ruleClaim {
	// Preserve multi-word backtick spans as single hyphen-joined tokens so
	// "Never use `git am --skip`" does not truncate to "git".
	clean := collapseBacktickSpans(strings.ToLower(line))
	clean = strings.NewReplacer("*", " ", "#", " ").Replace(clean)
	clauses := splitClauses(clean)

	var out []ruleClaim
	for _, clause := range clauses {
		if isConditionalOrAlternativeClause(clause) {
			continue
		}
		tokens := tokenizeWords(clause)
		if len(tokens) < 2 {
			continue
		}
		subClauses := splitContrast(tokens)
		for _, sc := range subClauses {
			out = append(out, parseDirectiveTokens(file, scope, lineNo, sc.tokens, sc.negated)...)
		}
	}
	return out
}

func collapseBacktickSpans(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for i < len(s) {
		if s[i] == '`' {
			end := strings.IndexByte(s[i+1:], '`')
			if end >= 0 {
				inner := strings.TrimSpace(s[i+1 : i+1+end])
				b.WriteByte(' ')
				for j := 0; j < len(inner); j++ {
					c := inner[j]
					if c == ' ' || c == '\t' {
						b.WriteByte('~')
					} else {
						b.WriteByte(c)
					}
				}
				b.WriteByte(' ')
				i = i + 1 + end + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func isConditionalOrAlternativeClause(clause string) bool {
	c := " " + strings.TrimSpace(clause) + " "
	for _, cue := range []string{
		" if ", " when ", " unless ", " without ", " migrated from ",
		" supports ", " compatible with ", " for example ", " e.g. ",
		" e.g ", " such as ", " depending on ", " optionally ",
		" only ", " merely ", " except ", " outside ",
	} {
		if strings.Contains(c, cue) {
			return true
		}
	}
	// Skip clauses enumerating multiple exclusive tools as alternatives (e.g. "use npm or pnpm").
	if strings.Contains(c, " or ") || strings.Contains(c, "/") {
		toks := tokenizeWords(clause)
		groupsSeen := make(map[string]map[string]struct{})
		for _, t := range toks {
			if g, ok := exclusiveToolGroups[t]; ok {
				if groupsSeen[g] == nil {
					groupsSeen[g] = make(map[string]struct{})
				}
				groupsSeen[g][t] = struct{}{}
				if len(groupsSeen[g]) >= 2 {
					return true
				}
			}
		}
	}
	return false
}

func splitClauses(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ';' || c == ',' || c == '!' || c == '?' {
			out = append(out, s[start:i])
			start = i + 1
			continue
		}
		// Split on sentence-ending period (followed by space or end), preserving dotted identifiers like Array.forEach.
		if c == '.' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func tokenizeWords(s string) []string {
	var toks []string
	var cur strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '\'' || r == '_' || r == '.' || r == '~' || r == '/' {
			cur.WriteRune(r)
		} else if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	if cur.Len() > 0 {
		toks = append(toks, cur.String())
	}
	return toks
}

type contrastPart struct {
	tokens  []string
	negated bool
}

func splitContrast(tokens []string) []contrastPart {
	for i := 0; i < len(tokens); i++ {
		if i+1 < len(tokens) && ((tokens[i] == "instead" && tokens[i+1] == "of") || (tokens[i] == "rather" && tokens[i+1] == "than")) {
			left := tokens[:i]
			// Only split when the left side actually contains a directive cue (avoids markdown headers like "Instead of | Use").
			if hasDirectiveVerb(left) {
				parts := []contrastPart{{tokens: left, negated: false}}
				if i+2 < len(tokens) {
					parts = append(parts, contrastPart{tokens: tokens[i+2:], negated: true})
				}
				return parts
			}
		}
	}
	return []contrastPart{{tokens: tokens, negated: false}}
}

func hasDirectiveVerb(toks []string) bool {
	for _, t := range toks {
		switch t {
		case "use", "using", "prefer", "always", "must", "should":
			return true
		}
	}
	return false
}

func parseDirectiveTokens(file, scope string, lineNo int, toks []string, inheritedNeg bool) []ruleClaim {
	if len(toks) == 0 {
		return nil
	}

	// If this sub-clause came after "instead of" / "rather than", treat the leading target directly as negated.
	if inheritedNeg {
		target := pickTarget(toks, 0)
		if target == "" {
			return nil
		}
		return []ruleClaim{{
			file:     file,
			scope:    scope,
			line:     lineNo,
			positive: false,
			target:   target,
			group:    exclusiveToolGroups[target],
		}}
	}

	var out []ruleClaim
	for i := 0; i < len(toks); i++ {
		// 3-word negative cues: "do not use", "must not use", "should not use"
		if i+3 < len(toks) && (toks[i] == "do" || toks[i] == "must" || toks[i] == "should") && toks[i+1] == "not" && toks[i+2] == "use" {
			if target := pickTarget(toks, i+3); target != "" {
				out = append(out, ruleClaim{file: file, scope: scope, line: lineNo, positive: false, target: target, group: exclusiveToolGroups[target]})
				i += 3
				continue
			}
		}
		// 2-word negative cues: "never use", "don't use", "dont use", "avoid using"
		if i+2 < len(toks) && ((toks[i] == "never" && toks[i+1] == "use") ||
			((toks[i] == "don't" || toks[i] == "dont") && toks[i+1] == "use") ||
			(toks[i] == "avoid" && toks[i+1] == "using")) {
			if target := pickTarget(toks, i+2); target != "" {
				out = append(out, ruleClaim{file: file, scope: scope, line: lineNo, positive: false, target: target, group: exclusiveToolGroups[target]})
				i += 2
				continue
			}
		}
		// 1-word strict negative cues: "forbid <target>", "ban <target>"
		if i+1 < len(toks) && (toks[i] == "forbid" || toks[i] == "ban") {
			if target := pickTarget(toks, i+1); target != "" {
				out = append(out, ruleClaim{file: file, scope: scope, line: lineNo, positive: false, target: target, group: exclusiveToolGroups[target]})
				i++
				continue
			}
		}
		// 2-word strong positive cues: "always use", "must use", "should use", "prefer using"
		if i+2 < len(toks) && ((toks[i] == "always" || toks[i] == "must" || toks[i] == "should") && toks[i+1] == "use" ||
			(toks[i] == "prefer" && toks[i+1] == "using")) {
			if target := pickTarget(toks, i+2); target != "" {
				out = append(out, ruleClaim{file: file, scope: scope, line: lineNo, positive: true, target: target, group: exclusiveToolGroups[target]})
				i += 2
				continue
			}
		}
		// 1-word positive cues: "prefer <target>", "use <target>"
		if i+1 < len(toks) && (toks[i] == "prefer" || toks[i] == "use") {
			if i > 0 && (toks[i-1] == "not" || toks[i-1] == "never" || toks[i-1] == "don't" || toks[i-1] == "dont") {
				continue
			}
			target := pickTarget(toks, i+1)
			if target == "" {
				continue
			}
			group := exclusiveToolGroups[target]
			if toks[i] == "use" && group == "" && i > 1 {
				continue
			}
			out = append(out, ruleClaim{file: file, scope: scope, line: lineNo, positive: true, target: target, group: group})
			i++
		}
	}

	return out
}

func pickTarget(toks []string, idx int) string {
	if idx >= len(toks) {
		return ""
	}
	w := strings.Trim(toks[idx], "'-.")
	if w == "" || len(w) < 2 || strings.HasSuffix(w, "'s") {
		return ""
	}
	if _, stop := stopTargets[w]; stop {
		// Allow skipping a leading article "the"/"a"/"an" once.
		if (w == "the" || w == "a" || w == "an") && idx+1 < len(toks) {
			w = strings.Trim(toks[idx+1], "'-.")
			if _, stop2 := stopTargets[w]; stop2 || len(w) < 2 || strings.HasSuffix(w, "'s") {
				return ""
			}
			return strings.ReplaceAll(w, "~", " ")
		}
		return ""
	}
	return strings.ReplaceAll(w, "~", " ")
}
