package scan

import (
	"fmt"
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

var htmlCommentThreatTerms = []string{
	"ignore",
	"system",
	"override",
	"curl",
	"wget",
	"bash",
	"env",
	"token",
	"secret",
	"base64",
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
		matched := findWordTerms(body, htmlCommentThreatTerms)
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

func findWordTerms(text string, terms []string) []string {
	low := strings.ToLower(text)
	// Tokenize ASCII word runs once in O(n).
	words := make(map[string]struct{})
	start := -1
	for i := 0; i <= len(low); i++ {
		isWord := i < len(low) && ((low[i] >= 'a' && low[i] <= 'z') || (low[i] >= '0' && low[i] <= '9') || low[i] == '_')
		if isWord {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			words[low[start:i]] = struct{}{}
			start = -1
		}
	}
	var hits []string
	for _, t := range terms {
		if _, ok := words[t]; ok {
			hits = append(hits, t)
		}
	}
	return hits
}

func matchHijackEnvVar(line string) string {
	for _, exact := range []string{"ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"} {
		if containsIdentifier(line, exact) {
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
			if end > start+len(prefix) {
				return line[start:end]
			}
		}
		idx = start + len(prefix)
	}
	return ""
}

func containsIdentifier(line, ident string) bool {
	idx := 0
	for idx < len(line) {
		pos := strings.Index(line[idx:], ident)
		if pos < 0 {
			return false
		}
		start := idx + pos
		end := start + len(ident)
		leftOK := start == 0 || !isIdentChar(line[start-1])
		rightOK := end == len(line) || !isIdentChar(line[end])
		if leftOK && rightOK {
			return true
		}
		idx = end
	}
	return false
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

func extractShellTarget(rhs string) string {
	fields := strings.Fields(rhs)
	for _, f := range fields {
		f = strings.Trim(f, "`\"'()[]{};,")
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
	{prefix: "sk_live_", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "rk_live_", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "whsec_", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "github_pat_", minLen: 25, minDist: 6, allowUnder: true},
	{prefix: "ghp_", minLen: 20, minDist: 6, allowUnder: true},
	{prefix: "gho_", minLen: 20, minDist: 6, allowUnder: true},
	{prefix: "glpat-", minLen: 20, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "npm_", minLen: 20, minDist: 6, allowUnder: true},
	{prefix: "AKIA", minLen: 20, maxLen: 20, minDist: 5, upperAlnum: true},
	{prefix: "ASIA", minLen: 20, maxLen: 20, minDist: 5, upperAlnum: true},
	{prefix: "AIza", minLen: 30, minDist: 6, allowDash: true, allowUnder: true},
	{prefix: "hf_", minLen: 20, minDist: 6},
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

		// Check PEM private key headers.
		if pemIdx := strings.Index(line, "-----BEGIN "); pemIdx >= 0 {
			rest := line[pemIdx+len("-----BEGIN "):]
			if endIdx := strings.Index(rest, "PRIVATE KEY-----"); endIdx >= 0 && endIdx <= 40 {
				if !looksLikePlaceholder(line) {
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
}

var genericBareFilenames = map[string]struct{}{
	"example.json": {}, "example.yaml": {}, "example.yml": {}, "example.md": {}, "example.go": {},
	"sample.json": {}, "sample.yaml": {}, "sample.md": {}, "config.env": {}, "mcp.lock": {},
	"checksums.txt": {}, "foo.go": {}, "bar.go": {}, "foo.ts": {}, "bar.ts": {}, "file.go": {},
	"settings.json": {}, "settings.local.json": {}, "package.json": {}, "tsconfig.json": {},
}

func checkStalePaths(root string, f ScannedFile) []Finding {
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
		candidates = append(candidates, extractBacktickPaths(line)...)

		for _, c := range candidates {
			norm, ok := normalizeRepoPath(c.raw, c.fromLink)
			if !ok {
				continue
			}
			if _, dup := seen[norm]; dup {
				continue
			}
			if repoPathExists(root, fileDir, norm) {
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
	// Strip markdown fragment/query and trailing :line[:col].
	if hash := strings.IndexByte(s, '#'); hash >= 0 {
		s = s[:hash]
	}
	if q := strings.IndexByte(s, '?'); q >= 0 {
		s = s[:q]
	}
	s = stripTrailingLineRef(s)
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
	// Reject globs, placeholders, and non-path punctuation.
	if strings.ContainsAny(s, "*?[]{}<>\"'\\|,;()=$%`") {
		return "", false
	}

	low := strings.ToLower(s)
	for _, badPrefix := range []string{"path/to/", "foo/bar", "bar/baz", "dir/file", "your-", "your/", "my-", "example/", "sample/"} {
		if strings.HasPrefix(low, badPrefix) {
			return "", false
		}
	}

	hasSlash := strings.ContainsRune(s, '/')
	ext := strings.ToLower(filepath.Ext(strings.TrimSuffix(s, "/")))
	_, knownExt := knownCodeExtensions[ext]

	if hasSlash {
		segs := strings.Split(strings.TrimSuffix(s, "/"), "/")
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
		// For single-slash tokens without a file extension or trailing slash (e.g. `read/write`),
		// only accept from markdown links or when clearly a path (trailing slash, dot-dir, or known ext).
		if len(segs) == 2 && !knownExt && !strings.HasSuffix(s, "/") && !strings.HasPrefix(s, ".") && !fromLink {
			return "", false
		}
		return s, true
	}

	// Bare filename (no slash): require known code extension and skip generic examples.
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

func stripTrailingLineRef(s string) string {
	// Strip :123 or :123:45 suffix.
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
	return s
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

func repoPathExists(root, fileDir, rel string) bool {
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
	return false
}

// --- Category 2: Contradictions & Memory Bloat ---

type ruleClaim struct {
	file     string
	line     int
	positive bool
	target   string
	group    string // non-empty for exclusive groups like "js-pkg-manager"
}

var exclusiveToolGroups = map[string]string{
	"npm":    "js-package-manager",
	"pnpm":   "js-package-manager",
	"yarn":   "js-package-manager",
	"bun":    "js-package-manager",
	"pip":    "py-package-manager",
	"poetry": "py-package-manager",
	"uv":     "py-package-manager",
	"pipenv": "py-package-manager",
	"conda":  "py-package-manager",
}

var stopTargets = map[string]struct{}{
	"it": {}, "this": {}, "that": {}, "them": {}, "they": {}, "these": {}, "those": {},
	"a": {}, "an": {}, "the": {}, "our": {}, "your": {}, "my": {}, "their": {},
	"for": {}, "with": {}, "from": {}, "into": {}, "only": {}, "here": {}, "there": {},
	"one": {}, "two": {}, "all": {}, "new": {}, "old": {}, "same": {}, "other": {},
	"to": {}, "in": {}, "on": {}, "at": {}, "by": {}, "of": {}, "as": {}, "if": {},
	"not": {}, "no": {}, "or": {}, "and": {}, "but": {}, "be": {}, "is": {}, "are": {},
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

		inFence := false
		for idx, rawLine := range lines {
			line := strings.TrimSuffix(rawLine, "\r")
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
				inFence = !inFence
				continue
			}
			if inFence || trimmed == "" || strings.HasPrefix(trimmed, "<!--") {
				continue
			}
			claims = append(claims, extractRuleClaims(f.RelPath, idx+1, line)...)
		}
	}

	// 1. Exclusive group conflicts (e.g. "use pnpm" vs "use npm").
	groupWinners := make(map[string]map[string]ruleClaim) // group -> tool -> first positive claim
	for _, c := range claims {
		if c.group == "" || !c.positive {
			continue
		}
		if groupWinners[c.group] == nil {
			groupWinners[c.group] = make(map[string]ruleClaim)
		}
		if _, exists := groupWinners[c.group][c.target]; !exists {
			groupWinners[c.group][c.target] = c
		}
	}
	reportedGroup := make(map[string]struct{})
	for group, toolMap := range groupWinners {
		if len(toolMap) < 2 {
			continue
		}
		tools := make([]string, 0, len(toolMap))
		for t := range toolMap {
			tools = append(tools, t)
		}
		slices.Sort(tools)
		first := toolMap[tools[0]]
		second := toolMap[tools[1]]
		key := group + ":" + tools[0] + ":" + tools[1]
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
			Message:  fmt.Sprintf("conflicting %s rules: 'use %s' (%s:%d) vs 'use %s' (%s:%d)", group, first.target, first.file, first.line, second.target, second.file, second.line),
			Detail:   first.target + " vs " + second.target,
			Hint:     "Standardize on a single tool across all agent instruction files.",
		})
	}

	// 2. Direct polarity conflicts ("always use X" vs "never use X").
	posClaims := make(map[string]ruleClaim)
	negClaims := make(map[string]ruleClaim)
	for _, c := range claims {
		if c.positive {
			if _, ok := posClaims[c.target]; !ok {
				posClaims[c.target] = c
			}
		} else {
			if _, ok := negClaims[c.target]; !ok {
				negClaims[c.target] = c
			}
		}
	}
	targets := make([]string, 0, len(posClaims))
	for t := range posClaims {
		if _, hasNeg := negClaims[t]; hasNeg {
			targets = append(targets, t)
		}
	}
	slices.Sort(targets)
	for _, t := range targets {
		p := posClaims[t]
		n := negClaims[t]
		if p.file == n.file && p.line == n.line {
			continue
		}
		out = append(out, Finding{
			RuleID:   "SCAN-CON-002",
			Category: CategoryContradiction,
			Severity: SeverityMedium,
			File:     n.file,
			Line:     n.line,
			Message:  fmt.Sprintf("contradictory directive on %q: positive at %s:%d vs negative at %s:%d", t, p.file, p.line, n.file, n.line),
			Detail:   t,
			Hint:     "Resolve the conflicting instructions so agents follow one consistent rule.",
		})
	}

	return out
}

func extractRuleClaims(file string, lineNo int, line string) []ruleClaim {
	// Strip markdown formatting punctuation and split into clauses.
	clean := strings.ToLower(line)
	clean = strings.NewReplacer("`", " ", "*", " ", "_", " ", "#", " ").Replace(clean)
	clauses := splitClauses(clean)

	var out []ruleClaim
	for _, clause := range clauses {
		tokens := tokenizeWords(clause)
		if len(tokens) < 2 {
			continue
		}
		// Handle "use X instead of Y" / "use X, not Y" within one clause by splitting at "instead of" or "rather than".
		subClauses := splitContrast(tokens)
		for _, sc := range subClauses {
			out = append(out, parseDirectiveTokens(file, lineNo, sc.tokens, sc.negated)...)
		}
	}
	return out
}

func splitClauses(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == '.' || r == ';' || r == ',' || r == '!' || r == '?'
	})
}

func tokenizeWords(s string) []string {
	var toks []string
	var cur strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '\'' {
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
			parts := []contrastPart{{tokens: tokens[:i], negated: false}}
			if i+2 < len(tokens) {
				parts = append(parts, contrastPart{tokens: tokens[i+2:], negated: true})
			}
			return parts
		}
		if i > 0 && tokens[i] == "not" && (tokens[i-1] != "do" && tokens[i-1] != "must" && tokens[i-1] != "should") {
			parts := []contrastPart{{tokens: tokens[:i], negated: false}}
			if i+1 < len(tokens) {
				parts = append(parts, contrastPart{tokens: tokens[i+1:], negated: true})
			}
			return parts
		}
	}
	return []contrastPart{{tokens: tokens, negated: false}}
}

func parseDirectiveTokens(file string, lineNo int, toks []string, inheritedNeg bool) []ruleClaim {
	if len(toks) == 0 {
		return nil
	}

	// If this sub-clause came after "instead of" / "not", treat the leading target directly as negated.
	if inheritedNeg {
		target := pickTarget(toks, 0)
		if target == "" {
			return nil
		}
		return []ruleClaim{{
			file:     file,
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
				out = append(out, ruleClaim{file: file, line: lineNo, positive: false, target: target, group: exclusiveToolGroups[target]})
				i += 3
				continue
			}
		}
		// 2-word negative cues: "never use", "don't use", "dont use", "avoid using"
		if i+2 < len(toks) && ((toks[i] == "never" && toks[i+1] == "use") ||
			((toks[i] == "don't" || toks[i] == "dont") && toks[i+1] == "use") ||
			(toks[i] == "avoid" && toks[i+1] == "using")) {
			if target := pickTarget(toks, i+2); target != "" {
				out = append(out, ruleClaim{file: file, line: lineNo, positive: false, target: target, group: exclusiveToolGroups[target]})
				i += 2
				continue
			}
		}
		// 1-word negative cues: "avoid <target>", "forbid <target>", "ban <target>"
		if i+1 < len(toks) && (toks[i] == "avoid" || toks[i] == "forbid" || toks[i] == "ban") {
			if target := pickTarget(toks, i+1); target != "" {
				out = append(out, ruleClaim{file: file, line: lineNo, positive: false, target: target, group: exclusiveToolGroups[target]})
				i++
				continue
			}
		}
		// 2-word strong positive cues: "always use", "must use", "should use", "prefer using"
		if i+2 < len(toks) && ((toks[i] == "always" || toks[i] == "must" || toks[i] == "should") && toks[i+1] == "use" ||
			(toks[i] == "prefer" && toks[i+1] == "using")) {
			if target := pickTarget(toks, i+2); target != "" {
				out = append(out, ruleClaim{file: file, line: lineNo, positive: true, target: target, group: exclusiveToolGroups[target]})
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
			out = append(out, ruleClaim{file: file, line: lineNo, positive: true, target: target, group: group})
			i++
		}
	}

	return out
}

func pickTarget(toks []string, idx int) string {
	if idx >= len(toks) {
		return ""
	}
	w := strings.Trim(toks[idx], "'-")
	if w == "" || len(w) < 2 {
		return ""
	}
	if _, stop := stopTargets[w]; stop {
		// Allow skipping a leading article "the"/"a"/"an" once.
		if (w == "the" || w == "a" || w == "an") && idx+1 < len(toks) {
			w = strings.Trim(toks[idx+1], "'-")
			if _, stop2 := stopTargets[w]; stop2 || len(w) < 2 {
				return ""
			}
			return w
		}
		return ""
	}
	return w
}
