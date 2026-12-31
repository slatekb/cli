package config

import (
	"os"
	"path/filepath"
	"testing"
)

func mapEnv(m map[string]string) EnvFunc {
	return func(k string) string { return m[k] }
}

func TestFromEnvAndConfigEnvPrecedence(t *testing.T) {
	env := mapEnv(map[string]string{
		"SLATEKB_URL":     "https://kb.example.com///",
		"SLATEKB_KEY":     "skb_key_from_env_1234567890",
		"SLATEKB_AGENT":   "Claude-Code",
		"SLATEKB_PROJECT": "env-proj",
	})
	cfg := FromEnv(env)
	if cfg.BaseURL != "https://kb.example.com" {
		t.Fatalf("BaseURL = %q", cfg.BaseURL)
	}
	if cfg.Token != "skb_key_from_env_1234567890" {
		t.Fatalf("Token = %q", cfg.Token)
	}
	if cfg.Provider != "claude" {
		t.Fatalf("Provider = %q, want claude", cfg.Provider)
	}
	if cfg.Project != "env-proj" {
		t.Fatalf("Project = %q", cfg.Project)
	}

	// Config file does not overwrite env values, but fills missing ones.
	ApplyConfigEnvText(&cfg, `
# comment
export SLATEKB_URL='https://other.example.com'
export SLATEKB_TOKEN='skb_from_file_1234567890'
export SLATEKB_MODEL='claude-opus'
SLATEKB_SESSION=sess-1
export SLATEKB_PROJECT='file-proj'
`, env)
	if cfg.BaseURL != "https://kb.example.com" || cfg.Token != "skb_key_from_env_1234567890" || cfg.Project != "env-proj" {
		t.Fatalf("env values overwritten: %+v", cfg)
	}
	if cfg.Model != "claude-opus" || cfg.Session != "sess-1" {
		t.Fatalf("missing fields not filled: %+v", cfg)
	}

	// Empty env falls back to config.env completely.
	empty := mapEnv(nil)
	cfg2 := FromEnv(empty)
	ApplyConfigEnvText(&cfg2, "export SLATEKB_URL='http://127.0.0.1:7778/'\nexport SLATEKB_TOKEN='skb_file_0123456789'\nexport SLATEKB_AGENT='gemini-cli'\n", empty)
	if cfg2.BaseURL != "http://127.0.0.1:7778" || cfg2.Token != "skb_file_0123456789" || cfg2.Provider != "gemini" {
		t.Fatalf("unexpected fallback cfg: %+v", cfg2)
	}
}

func TestNormalizeURLAndPrivateHost(t *testing.T) {
	u, err := NormalizeURL("HTTPS://kb.example.com/mcp/")
	if err != nil || u != "https://kb.example.com" {
		t.Fatalf("NormalizeURL = %q, %v", u, err)
	}
	for _, bad := range []string{"slatekb.com", "https://user@kb.example.com", "https://kb.example.com?a=1", "https://", "http://:8080"} {
		if _, err := NormalizeURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}

	for _, priv := range []string{
		"https://slatekb.com",
		"http://localhost:7778",
		"http://LOCALHOST",
		"http://[::1]:7778",
		"http://127.0.0.1:7778",
		"http://10.0.0.5:8080",
		"http://172.16.0.1",
		"http://172.31.255.254",
		"http://192.168.1.4",
		"http://100.64.0.10:7778",
		"http://100.127.255.254",
	} {
		if !IsPrivateHost(priv) {
			t.Fatalf("expected private: %s", priv)
		}
	}
	for _, pub := range []string{
		"http://127.evil.example",
		"http://10.evil.example:7778",
		"http://localhost.evil.example",
		"http://172.15.0.1",
		"http://172.32.0.1",
		"http://100.63.0.1",
		"http://100.128.0.1",
		"http://192.0.2.10",
		"http://0127.0.0.1",
		"http://slatekb.com",
	} {
		if IsPrivateHost(pub) {
			t.Fatalf("expected public (non-private): %s", pub)
		}
	}
}

func TestTokenAndAtomicWrite(t *testing.T) {
	if err := CheckToken(""); err == nil {
		t.Fatal("empty token should fail")
	}
	if err := CheckToken("short"); err == nil {
		t.Fatal("short token should fail")
	}
	if err := CheckToken("skb_has space 1234567890"); err == nil {
		t.Fatal("token with space should fail")
	}
	tok := "skb_0123456789abcdef0123456789abcdef"
	if err := CheckToken(tok); err != nil {
		t.Fatalf("valid token failed: %v", err)
	}
	if got := MaskToken(tok); got != "skb_0123...cdef" {
		t.Fatalf("MaskToken = %q", got)
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "secret.env")
	if err := WriteFileAtomic(p, []byte("secret"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", info.Mode().Perm())
	}
}
