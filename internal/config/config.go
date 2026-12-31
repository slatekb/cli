package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const DefaultURL = "https://slatekb.com"

// Config holds the resolved SlateKB client configuration.
type Config struct {
	BaseURL  string
	Token    string
	Provider string
	Model    string
	Agent    string
	Session  string
	Project  string
}

// EnvFunc resolves an environment variable name to its value.
type EnvFunc func(string) string

// InferProvider derives a canonical provider name from an agent identifier.
func InferProvider(agent string) string {
	t := strings.TrimSpace(agent)
	if t == "" {
		return ""
	}
	s := strings.ToLower(t)
	if strings.Contains(s, "claude") || strings.Contains(s, "anthropic") {
		return "claude"
	}
	if strings.Contains(s, "gemini") || strings.Contains(s, "agy") || strings.Contains(s, "antigravity") {
		return "gemini"
	}
	if strings.Contains(s, "codex") || strings.Contains(s, "openai") || strings.Contains(s, "gpt") {
		return "codex"
	}
	if strings.Contains(s, "grok") || strings.Contains(s, "xai") {
		return "grok"
	}
	if strings.Contains(s, "cursor") {
		return "cursor"
	}
	return s
}

func envPair(env EnvFunc, primary, legacy string) string {
	if v := env(primary); v != "" {
		return v
	}
	return env(legacy)
}

// FromEnv builds a Config solely from environment variables.
func FromEnv(env EnvFunc) Config {
	base := env("SLATEKB_URL")
	if base == "" {
		base = env("TROVEKB_URL")
	}
	if base == "" {
		base = DefaultURL
	}
	base = strings.TrimRight(base, "/")

	token := env("SLATEKB_TOKEN")
	if token == "" {
		token = env("SLATEKB_WRITE_KEY")
	}
	if token == "" {
		token = env("SLATEKB_KEY")
	}
	if token == "" {
		token = env("TROVEKB_TOKEN")
	}

	prov := envPair(env, "SLATEKB_PROVIDER", "TROVEKB_PROVIDER")
	ag := envPair(env, "SLATEKB_AGENT", "TROVEKB_AGENT")
	if prov == "" && ag != "" {
		prov = InferProvider(ag)
	}
	if ag == "" && prov != "" {
		ag = prov
	}

	return Config{
		BaseURL:  base,
		Token:    token,
		Provider: prov,
		Agent:    ag,
		Model:    envPair(env, "SLATEKB_MODEL", "TROVEKB_MODEL"),
		Session:  envPair(env, "SLATEKB_SESSION", "TROVEKB_SESSION"),
		Project:  envPair(env, "SLATEKB_PROJECT", "TROVEKB_PROJECT"),
	}
}

// UnquoteEnvVal unquotes a shell-style config.env value.
func UnquoteEnvVal(raw string) string {
	t := strings.TrimSpace(raw)
	if len(t) >= 2 && t[0] == '\'' && t[len(t)-1] == '\'' {
		inner := t[1 : len(t)-1]
		inner = strings.ReplaceAll(inner, `'\''`, "'")
		inner = strings.ReplaceAll(inner, `'"'"'`, "'")
		return inner
	}
	if len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"' {
		return t[1 : len(t)-1]
	}
	return t
}

// ReadSavedValue extracts the last assignment for key in a config.env file.
func ReadSavedValue(text, key string) string {
	out := ""
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(s, "export ") {
			s = strings.TrimSpace(s[7:])
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			continue
		}
		if strings.TrimSpace(s[:eq]) == key {
			out = UnquoteEnvVal(s[eq+1:])
		}
	}
	return out
}

// ApplyConfigEnvText fills empty fields in cfg from config.env content without overriding env vars.
func ApplyConfigEnvText(cfg *Config, text string, env EnvFunc) {
	var fURL, fTok, fWKey, fKey, fAgent, fProv, fModel, fSess, fProj string
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "#") {
			continue
		}
		if strings.HasPrefix(s, "export ") {
			s = strings.TrimSpace(s[7:])
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(s[:eq])
		v := UnquoteEnvVal(s[eq+1:])
		if v == "" {
			continue
		}
		switch k {
		case "SLATEKB_URL":
			fURL = v
		case "SLATEKB_TOKEN":
			fTok = v
		case "SLATEKB_WRITE_KEY":
			fWKey = v
		case "SLATEKB_KEY":
			fKey = v
		case "SLATEKB_AGENT":
			fAgent = v
		case "SLATEKB_PROVIDER":
			fProv = v
		case "SLATEKB_MODEL":
			fModel = v
		case "SLATEKB_SESSION":
			fSess = v
		case "SLATEKB_PROJECT":
			fProj = v
		}
	}

	hasEnvURL := env("SLATEKB_URL") != "" || env("TROVEKB_URL") != ""
	if !hasEnvURL && fURL != "" {
		cfg.BaseURL = strings.TrimRight(fURL, "/")
	}
	if cfg.Token == "" {
		if fTok != "" {
			cfg.Token = fTok
		} else if fWKey != "" {
			cfg.Token = fWKey
		} else if fKey != "" {
			cfg.Token = fKey
		}
	}
	if cfg.Agent == "" && fAgent != "" {
		cfg.Agent = fAgent
	}
	if cfg.Provider == "" {
		if fProv != "" {
			cfg.Provider = fProv
		} else if cfg.Agent != "" {
			cfg.Provider = InferProvider(cfg.Agent)
		}
	}
	if cfg.Agent == "" && cfg.Provider != "" {
		cfg.Agent = cfg.Provider
	}
	if cfg.Model == "" && fModel != "" {
		cfg.Model = fModel
	}
	if cfg.Session == "" && fSess != "" {
		cfg.Session = fSess
	}
	if cfg.Project == "" && fProj != "" {
		cfg.Project = fProj
	}
}

// DefaultConfigDir returns the default SlateKB config directory.
func DefaultConfigDir(env EnvFunc) string {
	if xdg := env("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "slatekb")
	}
	if home := env("HOME"); home != "" {
		return filepath.Join(home, ".config", "slatekb")
	}
	if home := env("USERPROFILE"); home != "" {
		return filepath.Join(home, ".config", "slatekb")
	}
	return ""
}

// DefaultConfigEnvPath returns the default config.env file path.
func DefaultConfigEnvPath(env EnvFunc) string {
	dir := DefaultConfigDir(env)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "config.env")
}

// Default loads configuration from process env and the default config.env file.
func Default() Config {
	cfg := FromEnv(os.Getenv)
	if path := DefaultConfigEnvPath(os.Getenv); path != "" {
		if b, err := os.ReadFile(path); err == nil {
			ApplyConfigEnvText(&cfg, string(b), os.Getenv)
		}
	}
	return cfg
}

// NormalizeURL validates and normalizes a workspace base URL.
func NormalizeURL(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	low := strings.ToLower(u)
	restAt := 0
	if strings.HasPrefix(low, "https://") {
		restAt = 8
	} else if strings.HasPrefix(low, "http://") {
		restAt = 7
	} else {
		return "", fmt.Errorf("--url must start with http:// or https:// (got '%s')", u)
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		if c <= ' ' || c == 127 || c == '"' || c == '\'' || c == '\\' || c == '?' || c == '#' || c == '@' {
			return "", fmt.Errorf("--url must be a plain base URL (no spaces, quotes, credentials, ?query or #fragment)")
		}
	}
	for len(u) > restAt && u[len(u)-1] == '/' {
		u = u[:len(u)-1]
	}
	if len(u) >= restAt+4 && strings.HasSuffix(u, "/mcp") {
		u = u[:len(u)-4]
	}
	for len(u) > restAt && u[len(u)-1] == '/' {
		u = u[:len(u)-1]
	}
	if len(u) == restAt || u[restAt] == '/' || u[restAt] == ':' {
		return "", fmt.Errorf("--url has no host name")
	}
	return low[:restAt] + u[restAt:], nil
}

// parseIPv4 parses strict dotted-decimal IPv4 (no leading zeros, octal, hex, or short forms).
func parseIPv4(s string) ([4]int, bool) {
	var out [4]int
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return out, false
	}
	for i, part := range parts {
		if len(part) == 0 || len(part) > 3 || (len(part) > 1 && part[0] == '0') {
			return out, false
		}
		v := 0
		for j := 0; j < len(part); j++ {
			c := part[j]
			if c < '0' || c > '9' {
				return out, false
			}
			v = v*10 + int(c-'0')
		}
		if v > 255 {
			return out, false
		}
		out[i] = v
	}
	return out, true
}

// IsPrivateHost reports whether traffic to u stays private: https, or http to localhost, [::1],
// loopback (127.0.0.0/8), RFC 1918 (10/8, 172.16/12, 192.168/16), or CGNAT (100.64/10).
func IsPrivateHost(u string) bool {
	if !strings.HasPrefix(u, "http://") {
		return true
	}
	host := u[7:]
	if slash := strings.IndexByte(host, '/'); slash >= 0 {
		host = host[:slash]
	}
	port := ""
	if strings.HasPrefix(host, "[::1]") {
		port = host[5:]
		host = host[:5]
	} else if colon := strings.IndexByte(host, ':'); colon >= 0 {
		port = host[colon:]
		host = host[:colon]
	}
	if len(port) == 1 || (len(port) > 0 && port[0] != ':') {
		return false
	}
	for i := 1; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	if strings.ToLower(host) == "localhost" || host == "[::1]" {
		return true
	}
	b, ok := parseIPv4(host)
	if !ok {
		return false
	}
	if b[0] == 127 || b[0] == 10 {
		return true
	}
	if b[0] == 172 {
		return b[1] >= 16 && b[1] <= 31
	}
	if b[0] == 192 {
		return b[1] == 168
	}
	return b[0] == 100 && b[1] >= 64 && b[1] <= 127
}

// CheckToken validates a SlateKB API key or OAuth token.
func CheckToken(t string) error {
	if t == "" {
		return fmt.Errorf("no API token: pass --token-stdin, --token-env VAR or --token, or set SLATEKB_TOKEN (create a key in Settings, API keys)")
	}
	if len(t) < 16 || len(t) > 512 {
		return fmt.Errorf("the API token should be 16-512 characters (got %d); was it copied whole?", len(t))
	}
	for i := 0; i < len(t); i++ {
		c := t[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '~' || c == '+' || c == '/' || c == '='
		if !ok {
			return fmt.Errorf("the API token contains spaces or unexpected characters; was it copied whole?")
		}
	}
	return nil
}

// MaskToken masks a token to show only its prefix and last 4 characters.
func MaskToken(t string) string {
	if len(t) < 16 {
		return "****"
	}
	return t[:8] + "..." + t[len(t)-4:]
}

// CheckName validates a project or agent name.
func CheckName(flag, v string) error {
	ok := len(v) > 0 && len(v) <= 64
	for i := 0; i < len(v) && ok; i++ {
		c := v[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':') {
			ok = false
		}
	}
	if !ok {
		return fmt.Errorf("--%s must be 1-64 of A-Z a-z 0-9 _ - . : (got '%s')", flag, v)
	}
	return nil
}

// ExpandHome expands a leading ~ or ~/ against HOME (or USERPROFILE on Windows).
func ExpandHome(path string, env EnvFunc) (string, error) {
	if path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		home := env("HOME")
		if home == "" {
			home = env("USERPROFILE")
		}
		if home == "" {
			return "", fmt.Errorf("HOME is not set; pass an absolute --config-dir")
		}
		return home + path[1:], nil
	}
	return path, nil
}

// ShellQuote wraps s in POSIX single quotes.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// WriteFileAtomic writes data to path via a sibling temp file with the given permissions.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".kb-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		// On Windows, renaming over an existing file can fail; remove and retry.
		_ = os.Remove(path)
		if err2 := os.Rename(tmpPath, path); err2 != nil {
			return err
		}
	}
	cleanup = false
	return nil
}
