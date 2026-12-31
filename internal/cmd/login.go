package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
)

const (
	loginDefaultScopes = "read write apps:write"
	loginGrantType     = "urn:ietf:params:oauth:grant-type:device_code"
	loginSlackMS       = 250
	loginLostAdvice    = "If you did approve it and the connection dropped, a key may exist already: check API keys in Settings, and revoke the one you do not have."
)

// LoginOpts holds parsed options for `kb login`.
type LoginOpts struct {
	Base   InitOpts
	Scope  string
	Name   string
	NoSave bool
}

// LoginIO injects network, clock, filesystem, and terminal output for testing.
type LoginIO struct {
	Post    func(cfg *config.Config, path, formBody string) (*client.Response, error)
	Send    client.SendFunc
	NowMS   func() int64
	SleepMS func(int64)
	Mkdir   func(string) error
	Write   func(string, []byte) error
	Say     func(string)
}

// LoginUsage returns usage help for `kb login`.
func LoginUsage() string {
	return `Usage: kb login [--url URL] [--scope SCOPES] [--name LABEL] [--write-mcp CLIENTS] [--project P] [--agent A] [--config-dir DIR] [--no-save]
Signs this machine in without a browser on it: prints a short code to enter at https://slatekb.com/device
on any phone or computer, waits for the approval and saves an API key. It never opens a browser.
  --url URL            workspace URL (default $SLATEKB_URL, then the one in config.env, then https://slatekb.com);
                       plain http:// only for localhost and private addresses
  --scope SCOPES       the most to ask for: read, write, kb:write, apps:write (default read,write,apps:write);
                       whoever approves can give less, and never more than their own role allows
  --name LABEL         what to call this machine on the approval page and in Settings (default its host name)
  --write-mcp LIST     save MCP snippets for LIST (claude,codex,gemini,cursor or all) under <config-dir>/mcp/
  --project P          default project, written as SLATEKB_PROJECT (default the one in config.env)
  --agent A            agent name, written as SLATEKB_AGENT (claude, codex, gemini, cursor, ...; default the one in config.env)
  --config-dir DIR     where config.env goes (default $XDG_CONFIG_HOME/slatekb or ~/.config/slatekb)
  --no-save            write no files: eval "$(kb login --no-save)" signs in the current shell only
The key is listed under API keys in Settings, where it can be revoked.
`
}

func parseLoginScopes(raw string) (string, error) {
	replaced := strings.ReplaceAll(raw, ",", " ")
	var out []string
	for _, part := range strings.Split(replaced, " ") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if p == "admin" {
			return "", fmt.Errorf("--scope: kb login never gets an admin key; create one in Settings, API keys, and use kb init")
		}
		if p != "read" && p != "write" && p != "kb:write" && p != "apps:write" {
			return "", fmt.Errorf("--scope: unknown scope '%s' (read, write, kb:write, apps:write)", p)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return "", fmt.Errorf("--scope needs a list, e.g. read,write")
	}
	return strings.Join(out, " "), nil
}

// LoginParse parses flags, env vars, and existing config.env for `kb login`.
func LoginParse(args []string, env config.EnvFunc, host string, readFile func(string) string) (*LoginOpts, error) {
	f, err := parseStrictFlags("login", args,
		[]string{"url", "scope", "name", "write-mcp", "project", "agent", "config-dir"},
		[]string{"no-save"},
	)
	if err != nil {
		return nil, err
	}
	if readFile == nil {
		readFile = func(string) string { return "" }
	}
	o := &LoginOpts{
		Scope:  loginDefaultScopes,
		NoSave: f.has("no-save"),
	}
	o.Base.WrittenBy = "login"

	oldText := ""
	oldPath := ""
	if dir, err := resolveConfigDir(f, env); err == nil {
		if !o.NoSave {
			o.Base.ConfigDir = dir
		}
		oldPath = filepath.Join(dir, "config.env")
		oldText = readFile(oldPath)
	} else if !o.NoSave {
		return nil, err
	}

	oldURL := config.ReadSavedValue(oldText, "SLATEKB_URL")
	rawURL := f.get("url")
	if !f.has("url") {
		rawURL = env("SLATEKB_URL")
	}
	if rawURL == "" {
		rawURL = oldURL
	}
	if rawURL == "" {
		rawURL = config.DefaultURL
	}
	base, err := config.NormalizeURL(rawURL)
	if err != nil {
		return nil, err
	}
	if !config.IsPrivateHost(base) {
		return nil, fmt.Errorf("%s would send the key over the network unencrypted: use https://. Plain http:// is only for localhost and private addresses (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10)", base)
	}
	o.Base.URL = base

	if f.has("scope") {
		sc, err := parseLoginScopes(f.get("scope"))
		if err != nil {
			return nil, err
		}
		o.Scope = sc
	}
	if f.has("name") {
		name := strings.TrimSpace(f.get("name"))
		if name == "" {
			return nil, fmt.Errorf("--name needs a label, e.g. build-box")
		}
		o.Name = name
	} else {
		fallbackName := runtime.GOOS + "-cli"
		for _, candidate := range []string{strings.TrimSpace(host), strings.TrimSpace(env("HOSTNAME")), fallbackName} {
			if candidate != "" {
				o.Name = candidate
				break
			}
		}
	}

	if f.has("project") {
		if err := config.CheckName("project", f.get("project")); err != nil {
			return nil, err
		}
		o.Base.Project = f.get("project")
	} else {
		kept := config.ReadSavedValue(oldText, "SLATEKB_PROJECT")
		if config.CheckName("project", kept) == nil {
			o.Base.Project = kept
		}
	}
	if f.has("agent") {
		if err := config.CheckName("agent", f.get("agent")); err != nil {
			return nil, err
		}
		o.Base.Agent = f.get("agent")
	} else {
		kept := config.ReadSavedValue(oldText, "SLATEKB_AGENT")
		if config.CheckName("agent", kept) == nil {
			o.Base.Agent = kept
		}
	}

	if f.has("write-mcp") {
		if o.NoSave {
			return nil, fmt.Errorf("--no-save writes no files, so it cannot go with --write-mcp")
		}
		if err := parseMCPClients(&o.Base, f.get("write-mcp")); err != nil {
			return nil, err
		}
		o.Base.WriteMCP = true
	}

	if oldKey := config.ReadSavedValue(oldText, "SLATEKB_TOKEN"); !o.NoSave && oldKey != "" {
		o.Base.Notes = append(o.Base.Notes, fmt.Sprintf("%s already holds a key (%s), which signing in replaces; the old key itself works until it is revoked in Settings, API keys", oldPath, config.MaskToken(oldKey)))
	}
	if !o.NoSave && env("SLATEKB_TOKEN") != "" {
		o.Base.Notes = append(o.Base.Notes, "SLATEKB_TOKEN is set in this shell and wins over the saved key: unset it, or load the new config.env")
	}
	return o, nil
}

func sanitizeTerminalText(s string) string {
	var out strings.Builder
	for i := 0; i < len(s) && out.Len() < 512; i++ {
		c := s[i]
		if c >= ' ' && c != 0x7f {
			out.WriteByte(c)
		}
	}
	return out.String()
}

type loginErr struct {
	code string
	why  string
}

func parseLoginErr(resp *client.Response) loginErr {
	var doc map[string]any
	if err := json.Unmarshal(resp.Body, &doc); err != nil {
		return loginErr{}
	}
	c, _ := doc["error"].(string)
	w, _ := doc["error_description"].(string)
	return loginErr{
		code: sanitizeTerminalText(c),
		why:  sanitizeTerminalText(w),
	}
}

type loginCode struct {
	device    string
	intervalS int64
	expiresS  int64
}

type loginKey struct {
	token         string
	scope         string
	workspace     string
	workspaceName string
}

func loginStart(o *LoginOpts, anon *config.Config, ioOps *LoginIO) (*loginCode, error) {
	form := "client_id=slatekb-cli&device_name=" + url.QueryEscape(o.Name) + "&scope=" + url.QueryEscape(o.Scope)
	base := o.Base.URL
	resp, err := ioOps.Post(anon, "/oauth/device", form)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", base, err)
	}
	if resp.Status == 404 || resp.Status == 405 {
		return nil, fmt.Errorf("%s does not offer sign-in with a code: create a key in Settings, API keys, and use kb init --token-stdin", base)
	}
	if resp.Status != 200 {
		e := parseLoginErr(resp)
		why := e.why
		if why == "" {
			why = e.code
		}
		if why != "" {
			return nil, fmt.Errorf("%s refused the request: HTTP %d: %s", base, resp.Status, why)
		}
		return nil, fmt.Errorf("%s refused the request: HTTP %d", base, resp.Status)
	}
	var doc map[string]any
	if err := json.Unmarshal(resp.Body, &doc); err != nil {
		return nil, fmt.Errorf("%s answered, but not like a SlateKB server", base)
	}
	device, _ := doc["device_code"].(string)
	userCode, _ := doc["user_code"].(string)
	at, _ := doc["verification_uri"].(string)
	link, _ := doc["verification_uri_complete"].(string)
	userCode = sanitizeTerminalText(userCode)
	at = sanitizeTerminalText(at)
	link = sanitizeTerminalText(link)
	if device == "" || userCode == "" || at == "" {
		return nil, fmt.Errorf("%s answered, but not like a SlateKB server", base)
	}
	interval := int64(5)
	if iv, ok := doc["interval"].(float64); ok && int64(iv) > 0 {
		interval = int64(iv)
	}
	expires := int64(600)
	if ex, ok := doc["expires_in"].(float64); ok && int64(ex) > 0 && int64(ex) <= 3600 {
		expires = int64(ex)
	}

	var msg strings.Builder
	fmt.Fprintf(&msg, "Open this URL on any phone or computer:\n  %s\n\nEnter code:\n  %s\n\n", at, userCode)
	if link != "" {
		fmt.Fprintf(&msg, "(Direct link: %s)\n", link)
	}
	fmt.Fprintf(&msg, "Waiting for approval (expires in %dm)...\n", (expires+59)/60)
	ioOps.Say(msg.String())

	return &loginCode{
		device:    device,
		intervalS: interval,
		expiresS:  expires,
	}, nil
}

func loginWait(c *loginCode, anon *config.Config, ioOps *LoginIO) (*loginKey, error) {
	form := "grant_type=" + url.QueryEscape(loginGrantType) +
		"&device_code=" + url.QueryEscape(c.device) +
		"&client_id=slatekb-cli"
	end := ioOps.NowMS() + c.expiresS*1000
	interval := c.intervalS
	trouble := ""

	for {
		if ioOps.NowMS()+interval*1000 >= end {
			if trouble != "" {
				return nil, fmt.Errorf("no answer before the code expired; the last request failed: %s. %s", trouble, loginLostAdvice)
			}
			return nil, fmt.Errorf("the code expired before it was approved; run kb login again")
		}
		ioOps.SleepMS(interval*1000 + loginSlackMS)
		resp, err := ioOps.Post(anon, "/oauth/token", form)
		if err != nil {
			trouble = err.Error()
			interval += 5
			continue
		}
		if resp.Status == 429 || resp.Status >= 500 {
			trouble = fmt.Sprintf("HTTP %d", resp.Status)
			interval += 5
			continue
		}
		trouble = ""
		if resp.Status == 200 {
			var doc map[string]any
			if err := json.Unmarshal(resp.Body, &doc); err != nil {
				return nil, fmt.Errorf("the server approved, but its answer is not JSON")
			}
			tok, _ := doc["access_token"].(string)
			if err := config.CheckToken(tok); err != nil {
				return nil, err
			}
			scope, _ := doc["scope"].(string)
			ws, _ := doc["workspace"].(string)
			wsName, _ := doc["workspace_name"].(string)
			return &loginKey{
				token:         tok,
				scope:         sanitizeTerminalText(scope),
				workspace:     sanitizeTerminalText(ws),
				workspaceName: sanitizeTerminalText(wsName),
			}, nil
		}
		e := parseLoginErr(resp)
		switch e.code {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += 5
			continue
		case "access_denied":
			return nil, fmt.Errorf("the request was denied")
		case "expired_token":
			return nil, fmt.Errorf("the code has expired or was already used; run kb login again. %s", loginLostAdvice)
		default:
			msg := e.why
			if msg == "" {
				msg = e.code
			}
			return nil, fmt.Errorf("signing in failed: HTTP %d: %s", resp.Status, msg)
		}
	}
}

func loginAccessLabel(scope string) string {
	all, kb, dash := false, false, false
	for _, part := range strings.Split(scope, " ") {
		switch part {
		case "write":
			all = true
		case "kb:write":
			kb = true
		case "apps:write":
			dash = true
		}
	}
	if all || (kb && dash) {
		return "read, write & dashboards"
	}
	if kb {
		return "read & write"
	}
	if dash {
		return "read & dashboards"
	}
	return "read only"
}

func loginArg(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '/' || c == '.' || c == '-' || c == '_') {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	return config.ShellQuote(s)
}

// LoginRun executes the RFC 8628 device flow and saves credentials (unless --no-save).
// Returns stdout exports when --no-save is set, else empty string.
func LoginRun(o *LoginOpts, ioOps *LoginIO) (string, error) {
	for _, note := range o.Base.Notes {
		ioOps.Say("note: " + note + "\n")
	}
	anon := &config.Config{BaseURL: o.Base.URL}
	code, err := loginStart(o, anon, ioOps)
	if err != nil {
		return "", err
	}
	key, err := loginWait(code, anon, ioOps)
	if err != nil {
		return "", err
	}
	o.Base.Token = key.token

	var out strings.Builder
	name := key.workspaceName
	if name == "" {
		name = key.workspace
	}
	fmt.Fprintf(&out, "\nok  approved     %s (%s), %s\n", name, key.workspace, loginAccessLabel(key.scope))

	cfg := &config.Config{BaseURL: o.Base.URL, Token: key.token, Agent: o.Base.Agent}
	sresp, err := ioOps.Send(cfg, &client.Request{Method: "GET", Path: "/v1/stats"})
	if err != nil {
		fmt.Fprintf(&out, "note: the key could not be checked (%v)\n", err)
	} else if sresp.Status == 401 {
		return "", fmt.Errorf("the server does not accept the key it just gave out (HTTP 401); was it revoked already?")
	} else if sresp.Status == 200 {
		out.WriteString("ok  checked      the key works\n")
	} else {
		fmt.Fprintf(&out, "note: the key could not be checked (HTTP %d)\n", sresp.Status)
	}

	if o.NoSave {
		out.WriteString("ok  not saved    nothing was written; the exports below hold the key\n")
		ioOps.Say(out.String())
		var exports strings.Builder
		text := string(InitConfigEnv(&o.Base, "", false))
		for _, line := range strings.Split(text, "\n") {
			if strings.HasPrefix(line, "export ") {
				exports.WriteString(line)
				exports.WriteByte('\n')
			}
		}
		return exports.String(), nil
	}

	if err := loginSave(o, ioOps, &out); err != nil {
		ioOps.Say(out.String())
		return "", fmt.Errorf("%w; the key \"CLI: %s\" was made but not saved: revoke it in Settings, API keys, and run kb login again", err, o.Name)
	}
	if o.Base.WriteMCP {
		if err := loginSaveMCP(o, ioOps, &out); err != nil {
			ioOps.Say(out.String())
			return "", fmt.Errorf("signed in, but %w", err)
		}
	}

	mcpArg := loginArg(o.Base.URL + "/mcp")
	out.WriteString("\nConnect Claude Code, with no browser either:\n")
	out.WriteString("  claude mcp add --scope user slatekb -- kb mcp\n")
	out.WriteString("kb finds the default config.env by itself; load any other one in the shell that starts Claude Code.\n")
	out.WriteString("Or over HTTP, with config.env loaded in the shell. This puts the key in the arguments of a\nprogram, where other users of this machine can see it:\n")
	fmt.Fprintf(&out, "  claude mcp add --scope user --transport http slatekb %s --header \"Authorization: Bearer $SLATEKB_TOKEN\"\n", mcpArg)
	ioOps.Say(out.String())
	return "", nil
}

func loginSave(o *LoginOpts, ioOps *LoginIO, out *strings.Builder) error {
	dir := o.Base.ConfigDir
	if err := ioOps.Mkdir(dir); err != nil {
		return fmt.Errorf("cannot create %s: %w", dir, err)
	}
	path := filepath.Join(dir, "config.env")
	text := InitConfigEnv(&o.Base, path, false)
	if err := ioOps.Write(path, text); err != nil {
		return fmt.Errorf("cannot write %s: %w", path, err)
	}
	fmt.Fprintf(out, "ok  wrote        %s (0600, key %s)\n", path, config.MaskToken(o.Base.Token))
	fmt.Fprintf(out, "    load it now and in new shells:  . %s   (add that line to ~/.bashrc or ~/.zshrc)\n", path)
	return nil
}

func loginSaveMCP(o *LoginOpts, ioOps *LoginIO, out *strings.Builder) error {
	mdir := filepath.Join(o.Base.ConfigDir, "mcp")
	if err := ioOps.Mkdir(mdir); err != nil {
		return fmt.Errorf("cannot create %s: %w", mdir, err)
	}
	for _, c := range o.Base.Clients {
		file, dest, snippet := InitMCPSnippet(&o.Base, c)
		p := filepath.Join(mdir, file)
		if err := ioOps.Write(p, snippet); err != nil {
			return fmt.Errorf("cannot write %s: %w", p, err)
		}
		fmt.Fprintf(out, "\n# %s\n%s# saved as %s (0600)\n", dest, string(snippet), p)
	}
	return nil
}

func loginPost(cfg *config.Config, path, body string) (*client.Response, error) {
	return client.Send(cfg, &client.Request{
		Method:      "POST",
		Path:        path,
		ContentType: "application/x-www-form-urlencoded",
		Body:        []byte(body),
	})
}

func runLogin(args []string, stdout, stderr io.Writer) int {
	for _, a := range args {
		if a == "--help" || a == "-h" || a == "help" {
			fmt.Fprint(stdout, LoginUsage())
			return 0
		}
	}
	host, _ := os.Hostname()
	readFile := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			return ""
		}
		return string(b)
	}
	o, err := LoginParse(args, os.Getenv, host, readFile)
	if err != nil {
		fmt.Fprintf(stderr, "kb login: %v\n", err)
		return 2
	}
	say := func(s string) { fmt.Fprint(stdout, s) }
	if o.NoSave {
		say = func(s string) { fmt.Fprint(stderr, s) }
	}
	ioOps := &LoginIO{
		Post:    loginPost,
		Send:    client.Send,
		NowMS:   func() int64 { return time.Now().UnixMilli() },
		SleepMS: func(ms int64) { time.Sleep(time.Duration(ms) * time.Millisecond) },
		Mkdir:   osMkdirPrivate,
		Write:   osWritePrivate,
		Say:     say,
	}
	exports, err := LoginRun(o, ioOps)
	if err != nil {
		fmt.Fprintf(stderr, "kb login: %v\n", err)
		return 1
	}
	fmt.Fprint(stdout, exports)
	return 0
}
