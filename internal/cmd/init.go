package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
)

// InitOpts holds parsed options for `kb init` (and shared config writing for `kb login`).
type InitOpts struct {
	URL         string
	Token       string
	TokenSource string
	Project     string
	Agent       string
	ConfigDir   string
	Clients     []string
	WriteMCP    bool
	DryRun      bool
	InlineToken bool
	WrittenBy   string
	Notes       []string
}

// InitIO injects I/O side effects for testability.
type InitIO struct {
	Send  client.SendFunc
	Mkdir func(string) error
	Write func(string, []byte) error
}

// InitReport captures the human-readable output and optional error of InitRun.
type InitReport struct {
	Out   string
	Error error
}

// InitUsage returns usage help for `kb init`.
func InitUsage() string {
	return `Usage: kb init [--url URL] (--token-stdin | --token-env VAR | --token TOKEN) [options]
  --url URL            workspace URL, http:// or https:// (default $SLATEKB_URL, then https://slatekb.com)
  --token-stdin        read the API token from stdin (also: --token -)
  --token-env VAR      read the API token from environment variable VAR
  --token TOKEN        the token itself (lands in shell history; prefer the two above)
                       with no token flag, $SLATEKB_TOKEN is used
  --project P          default project, written as SLATEKB_PROJECT
  --agent A            agent name, written as SLATEKB_AGENT (claude, codex, gemini, cursor, ...)
  --write-mcp LIST     save MCP snippets for LIST (claude,codex,gemini,cursor or all) under <config-dir>/mcp/
  --config-dir DIR     where config.env goes (default $XDG_CONFIG_HOME/slatekb or ~/.config/slatekb)
  --inline-token       put the token itself in MCP snippets instead of $SLATEKB_TOKEN
  --dry-run            check the URL and token and print everything, but write no files
Example: printf %s "$KEY" | kb init --url https://slatekb.com --token-stdin --project web --agent claude
`
}

func resolveConfigDir(f *flagMap, env config.EnvFunc) (string, error) {
	var dir string
	if f.has("config-dir") {
		d := strings.TrimSpace(f.get("config-dir"))
		if d == "" {
			return "", fmt.Errorf("--config-dir needs a directory")
		}
		var err error
		dir, err = config.ExpandHome(d, env)
		if err != nil {
			return "", err
		}
	} else if xdg := env("XDG_CONFIG_HOME"); xdg != "" {
		dir = filepath.Join(xdg, "slatekb")
	} else {
		var err error
		dir, err = config.ExpandHome("~/.config/slatekb", env)
		if err != nil {
			return "", err
		}
	}
	if len(dir) > 1 {
		dir = strings.TrimRight(dir, "/")
	}
	return dir, nil
}

func addMCPClient(o *InitOpts, name string) {
	for _, existing := range o.Clients {
		if existing == name {
			return
		}
	}
	o.Clients = append(o.Clients, name)
}

func parseMCPClients(o *InitOpts, raw string) error {
	for _, part := range strings.Split(raw, ",") {
		c := strings.ToLower(strings.TrimSpace(part))
		if c == "" {
			continue
		}
		switch c {
		case "all":
			for _, n := range []string{"claude", "codex", "gemini", "cursor"} {
				addMCPClient(o, n)
			}
		case "claude", "claude-code":
			addMCPClient(o, "claude")
		case "codex", "gemini", "cursor":
			addMCPClient(o, c)
		default:
			return fmt.Errorf("--write-mcp: unknown client '%s' (claude, codex, gemini, cursor or all)", c)
		}
	}
	if len(o.Clients) == 0 {
		return fmt.Errorf("--write-mcp needs a client list, e.g. claude,codex")
	}
	return nil
}

// InitParse parses and validates arguments for `kb init`.
func InitParse(args []string, env config.EnvFunc, stdin io.Reader) (*InitOpts, error) {
	f, err := parseStrictFlags("init", args,
		[]string{"url", "token", "token-env", "project", "agent", "write-mcp", "config-dir"},
		[]string{"dry-run", "token-stdin", "inline-token"},
	)
	if err != nil {
		return nil, err
	}
	o := &InitOpts{
		DryRun:      f.has("dry-run"),
		InlineToken: f.has("inline-token"),
	}

	rawURL := f.get("url")
	if !f.has("url") {
		rawURL = env("SLATEKB_URL")
	}
	if rawURL == "" {
		rawURL = config.DefaultURL
	}
	u, err := config.NormalizeURL(rawURL)
	if err != nil {
		return nil, err
	}
	o.URL = u
	if !config.IsPrivateHost(u) {
		o.Notes = append(o.Notes, "plain http:// sends the token unencrypted; use https:// outside a private network (Tailscale, LAN)")
	}

	fromStdin := f.has("token-stdin") || (f.has("token") && f.get("token") == "-")
	fromEnv := f.has("token-env")
	fromArg := f.has("token") && f.get("token") != "-"
	sources := 0
	if fromStdin {
		sources++
	}
	if fromEnv {
		sources++
	}
	if fromArg {
		sources++
	}
	if sources > 1 {
		return nil, fmt.Errorf("give the token one way: --token-stdin, --token-env VAR or --token")
	}
	if fromStdin {
		if stdin == nil {
			return nil, fmt.Errorf("could not read the token from stdin (pipe it in, or use --token-env VAR)")
		}
		raw, err := io.ReadAll(stdin)
		if err != nil {
			return nil, fmt.Errorf("could not read the token from stdin (pipe it in, or use --token-env VAR)")
		}
		o.Token = strings.TrimSpace(string(raw))
		o.TokenSource = "stdin"
	} else if fromEnv {
		name := f.get("token-env")
		if name == "" {
			return nil, fmt.Errorf("--token-env needs a variable name")
		}
		v := strings.TrimSpace(env(name))
		if v == "" {
			return nil, fmt.Errorf("environment variable %s is empty or unset", name)
		}
		o.Token = v
		o.TokenSource = "$" + name
	} else if fromArg {
		o.Token = strings.TrimSpace(f.get("token"))
		o.TokenSource = "--token"
		o.Notes = append(o.Notes, "--token leaves the token in shell history; next time pipe it with --token-stdin or use --token-env VAR")
	} else {
		o.Token = strings.TrimSpace(env("SLATEKB_TOKEN"))
		o.TokenSource = "$SLATEKB_TOKEN"
	}
	if err := config.CheckToken(o.Token); err != nil {
		return nil, err
	}

	if f.has("project") {
		if err := config.CheckName("project", f.get("project")); err != nil {
			return nil, err
		}
		o.Project = f.get("project")
	}
	if f.has("agent") {
		if err := config.CheckName("agent", f.get("agent")); err != nil {
			return nil, err
		}
		o.Agent = f.get("agent")
	}

	if f.has("write-mcp") {
		if err := parseMCPClients(o, f.get("write-mcp")); err != nil {
			return nil, err
		}
		o.WriteMCP = true
	} else {
		for _, n := range []string{"claude", "codex", "gemini", "cursor"} {
			addMCPClient(o, n)
		}
	}

	dir, err := resolveConfigDir(f, env)
	if err != nil {
		return nil, err
	}
	o.ConfigDir = dir
	return o, nil
}

// InitConfigEnv renders config.env contents (masking token when mask is true).
func InitConfigEnv(o *InitOpts, path string, mask bool) []byte {
	var out strings.Builder
	by := o.WrittenBy
	if by == "" {
		by = "init"
	}
	fmt.Fprintf(&out, "# SlateKB client settings, written by `kb %s`. Load them with:\n", by)
	fmt.Fprintf(&out, "#   . %s\n", path)
	out.WriteString("# This file holds an API token: keep it private (mode 0600), never commit it.\n")
	out.WriteString("export SLATEKB_URL=")
	out.WriteString(config.ShellQuote(o.URL))
	out.WriteString("\nexport SLATEKB_TOKEN=")
	if mask {
		out.WriteString(config.ShellQuote(config.MaskToken(o.Token)))
	} else {
		out.WriteString(config.ShellQuote(o.Token))
	}
	out.WriteByte('\n')
	if o.Project != "" {
		out.WriteString("export SLATEKB_PROJECT=")
		out.WriteString(config.ShellQuote(o.Project))
		out.WriteByte('\n')
	}
	if o.Agent != "" {
		out.WriteString("export SLATEKB_AGENT=")
		out.WriteString(config.ShellQuote(o.Agent))
		out.WriteByte('\n')
	}
	return []byte(out.String())
}

func initAuthValue(o *InitOpts, envRef string) string {
	if o.InlineToken {
		return "Bearer " + o.Token
	}
	return "Bearer " + envRef
}

func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// InitMCPSnippet returns (filename, label, content) for a client's Remote HTTP MCP config.
func InitMCPSnippet(o *InitOpts, clientName string) (string, string, []byte) {
	mcpURL := o.URL + "/mcp"
	var t strings.Builder
	switch clientName {
	case "claude":
		auth := initAuthValue(o, "$SLATEKB_TOKEN")
		t.WriteString("claude mcp add --scope user --transport http slatekb ")
		t.WriteString(config.ShellQuote(mcpURL))
		t.WriteString(" \\\n  --header ")
		hdr := "Authorization: " + auth
		if o.InlineToken {
			t.WriteString(config.ShellQuote(hdr))
		} else {
			fmt.Fprintf(&t, "\"%s\"", hdr)
		}
		t.WriteByte('\n')
		return "claude.sh", "Claude Code (run in a shell where config.env is loaded)", []byte(t.String())
	case "codex":
		t.WriteString("[mcp_servers.slatekb]\nurl = ")
		t.WriteString(jsonStr(mcpURL))
		if o.InlineToken {
			t.WriteString("\nhttp_headers = { \"Authorization\" = ")
			t.WriteString(jsonStr(initAuthValue(o, "")))
			t.WriteString(" }\n")
		} else {
			t.WriteString("\nbearer_token_env_var = \"SLATEKB_TOKEN\"\n")
		}
		return "codex.toml", "Codex (append to ~/.codex/config.toml)", []byte(t.String())
	default:
		isGemini := clientName == "gemini"
		envRef := "${env:SLATEKB_TOKEN}"
		urlKey := "url"
		if isGemini {
			envRef = "$SLATEKB_TOKEN"
			urlKey = "httpUrl"
		}
		auth := initAuthValue(o, envRef)
		fmt.Fprintf(&t, "{\n  \"mcpServers\": {\n    \"slatekb\": {\n      %s: %s,\n      \"headers\": { \"Authorization\": %s }\n    }\n  }\n}\n",
			jsonStr(urlKey), jsonStr(mcpURL), jsonStr(auth))
		if isGemini {
			return "gemini.json", "Gemini CLI (merge into ~/.gemini/settings.json)", []byte(t.String())
		}
		return "cursor.json", "Cursor (merge into ~/.cursor/mcp.json)", []byte(t.String())
	}
}

func initFail(stage string, resp *client.Response) error {
	msg := string(resp.Body)
	var doc map[string]any
	if err := json.Unmarshal(resp.Body, &doc); err == nil {
		if e, ok := doc["error"].(string); ok && e != "" {
			msg = e
		}
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return fmt.Errorf("%s: HTTP %d: %s", stage, resp.Status, msg)
}

// InitRun verifies health & auth, writes config.env and optional MCP snippets, and reports results.
func InitRun(o *InitOpts, ioOps InitIO) InitReport {
	var out strings.Builder
	for _, note := range o.Notes {
		fmt.Fprintf(&out, "note: %s\n", note)
	}

	// 1. Reachability without token.
	anon := &config.Config{BaseURL: o.URL}
	hreq := &client.Request{Method: "GET", Path: "/v1/health"}
	hresp, err := ioOps.Send(anon, hreq)
	if err != nil {
		return InitReport{Out: out.String(), Error: fmt.Errorf("cannot reach %s: %w", o.URL, err)}
	}
	if hresp.Status == 404 || hresp.Status == 405 {
		hreq.Path = "/healthz"
		hresp, err = ioOps.Send(anon, hreq)
		if err != nil {
			return InitReport{Out: out.String(), Error: fmt.Errorf("cannot reach %s: %w", o.URL, err)}
		}
	}
	if hresp.Status < 200 || hresp.Status >= 300 {
		return InitReport{Out: out.String(), Error: initFail("health check "+o.URL+hreq.Path, hresp)}
	}
	var hdoc map[string]any
	if err := json.Unmarshal(hresp.Body, &hdoc); err != nil {
		return InitReport{Out: out.String(), Error: fmt.Errorf("%s answered, but not like a SlateKB server (health reply is not JSON)", o.URL)}
	}
	if okVal, _ := hdoc["ok"].(bool); !okVal {
		return InitReport{Out: out.String(), Error: fmt.Errorf("%s%s reports the service is not healthy", o.URL, hreq.Path)}
	}
	svc, _ := hdoc["service"].(string)
	if svc == "" {
		svc = "healthy"
	}
	fmt.Fprintf(&out, "ok  reachable    %s (%s)\n", o.URL, svc)

	// 2. Authenticate via /v1/stats.
	cfg := &config.Config{BaseURL: o.URL, Token: o.Token, Agent: o.Agent}
	sreq := &client.Request{Method: "GET", Path: "/v1/stats"}
	sresp, err := ioOps.Send(cfg, sreq)
	if err != nil {
		return InitReport{Out: out.String(), Error: fmt.Errorf("cannot reach %s/v1/stats: %w", o.URL, err)}
	}
	masked := config.MaskToken(o.Token)
	if sresp.Status == 401 {
		return InitReport{Out: out.String(), Error: fmt.Errorf("the token %s (from %s) was rejected (HTTP 401): check it was copied whole and not revoked, or create a new key in Settings, API keys", masked, o.TokenSource)}
	}
	if sresp.Status == 403 {
		need := "read"
		var doc map[string]any
		if err := json.Unmarshal(sresp.Body, &doc); err == nil {
			if n, ok := doc["required_scope"].(string); ok && n != "" {
				need = n
			}
		}
		fmt.Fprintf(&out, "ok  signed in    token %s is valid but lacks the %s privilege, so kb recall/stats will be refused (fine for a metrics-only key)\n", masked, need)
	} else if sresp.Status < 200 || sresp.Status >= 300 {
		return InitReport{Out: out.String(), Error: initFail("authenticating with GET /v1/stats", sresp)}
	} else {
		var sdoc map[string]any
		if err := json.Unmarshal(sresp.Body, &sdoc); err != nil {
			return InitReport{Out: out.String(), Error: fmt.Errorf("GET /v1/stats did not return JSON")}
		}
		tenant, _ := sdoc["tenant"].(string)
		entries, _ := sdoc["entries"].(float64)
		valid, _ := sdoc["valid_entries"].(float64)
		fmt.Fprintf(&out, "ok  signed in    tenant %s · %d entries (%d valid) · %d dashboards\n",
			tenant, int64(entries), int64(valid), client.DashboardCount(sdoc))
	}

	// 3. Write config.env (0600).
	cfgPath := filepath.Join(o.ConfigDir, "config.env")
	if o.DryRun {
		fmt.Fprintf(&out, "--  dry run      would write %s (0600):\n", cfgPath)
		preview := InitConfigEnv(o, cfgPath, true)
		for _, line := range strings.Split(string(preview), "\n") {
			if line != "" {
				fmt.Fprintf(&out, "      %s\n", line)
			}
		}
	} else {
		if err := ioOps.Mkdir(o.ConfigDir); err != nil {
			return InitReport{Out: out.String(), Error: fmt.Errorf("cannot create %s: %w", o.ConfigDir, err)}
		}
		text := InitConfigEnv(o, cfgPath, false)
		if err := ioOps.Write(cfgPath, text); err != nil {
			return InitReport{Out: out.String(), Error: fmt.Errorf("cannot write %s: %w", cfgPath, err)}
		}
		fmt.Fprintf(&out, "ok  wrote        %s (0600, token %s)\n", cfgPath, masked)
		fmt.Fprintf(&out, "    load it now and in new shells:  . %s   (add that line to ~/.bashrc or ~/.zshrc)\n", cfgPath)
	}

	// 4. MCP snippets.
	tokenHint := "$SLATEKB_TOKEN from config.env"
	if o.InlineToken {
		tokenHint = "the token itself (--inline-token)"
	}
	fmt.Fprintf(&out, "\nRemote HTTP MCP: %s/mcp with Authorization: Bearer <token>, using %s.\n", o.URL, tokenHint)
	if o.WriteMCP && !o.DryRun {
		mdir := filepath.Join(o.ConfigDir, "mcp")
		if err := ioOps.Mkdir(mdir); err != nil {
			return InitReport{Out: out.String(), Error: fmt.Errorf("cannot create %s: %w", mdir, err)}
		}
	}
	for _, c := range o.Clients {
		file, dest, text := InitMCPSnippet(o, c)
		fmt.Fprintf(&out, "\n# %s\n%s", dest, string(text))
		if o.WriteMCP {
			p := filepath.Join(o.ConfigDir, "mcp", file)
			if o.DryRun {
				fmt.Fprintf(&out, "# (dry run: would save as %s)\n", p)
			} else {
				if err := ioOps.Write(p, text); err != nil {
					return InitReport{Out: out.String(), Error: fmt.Errorf("cannot write %s: %w", p, err)}
				}
				fmt.Fprintf(&out, "# saved as %s (0600)\n", p)
			}
		}
	}
	if o.DryRun {
		out.WriteString("\nDry run: no files were written.\n")
	}
	return InitReport{Out: out.String()}
}

func osMkdirPrivate(path string) error {
	_, statErr := os.Stat(path)
	existed := statErr == nil
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	if !existed {
		_ = os.Chmod(path, 0o700)
	}
	return nil
}

func osWritePrivate(path string, data []byte) error {
	return config.WriteFileAtomic(path, data, 0o600)
}

func runInit(args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	for _, a := range args {
		if a == "--help" || a == "-h" || a == "help" {
			fmt.Fprint(stdout, InitUsage())
			return 0
		}
	}
	o, err := InitParse(args, os.Getenv, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "kb init: %v\n", err)
		return 2
	}
	rep := InitRun(o, InitIO{
		Send:  client.Send,
		Mkdir: osMkdirPrivate,
		Write: osWritePrivate,
	})
	fmt.Fprint(stdout, rep.Out)
	if rep.Error != nil {
		fmt.Fprintf(stderr, "kb init: %v\n", rep.Error)
		return 1
	}
	return 0
}
