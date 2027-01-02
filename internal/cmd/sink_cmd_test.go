package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/internal/mcp"
	"github.com/slatekb/cli/pkg/refmon"
)

func TestGetScreenedCLIAndMCP(t *testing.T) {
	var seenURIs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenURIs = append(seenURIs, r.Method+" "+r.URL.RequestURI())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":       7,
			"title":    "tainted-hypothesis",
			"body":     "check retry backoff",
			"status":   "valid",
			"screened": true,
		})
	}))
	defer srv.Close()

	t.Setenv("SLATEKB_URL", srv.URL)
	t.Setenv("SLATEKB_TOKEN", testKey)

	var stdout, stderr bytes.Buffer
	code := Execute([]string{"kb", "get", "7", "--screened", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb get --screened failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if len(seenURIs) != 1 || seenURIs[0] != "GET /v1/entries/7?screened=1" {
		t.Fatalf("expected GET /v1/entries/7?screened=1, got %v", seenURIs)
	}

	// Without --screened, no query parameter is added.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "get", "7", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb get failed: code=%d err=%q", code, stderr.String())
	}
	if len(seenURIs) != 2 || seenURIs[1] != "GET /v1/entries/7" {
		t.Fatalf("expected GET /v1/entries/7, got %v", seenURIs)
	}

	// MCP kb_get with screened: true validates and sends ?screened=1.
	cfg := &config.Config{BaseURL: srv.URL, Token: testKey}
	reply := string(mcp.Dispatch(cfg, `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"kb_get","arguments":{"id":7,"screened":true}}}`, client.Send))
	if strings.Contains(reply, `"isError":true`) {
		t.Fatalf("MCP kb_get screened=true failed: %s", reply)
	}
	if len(seenURIs) != 3 || seenURIs[2] != "GET /v1/entries/7?screened=1" {
		t.Fatalf("MCP kb_get expected GET /v1/entries/7?screened=1, got %v", seenURIs)
	}
}

func TestForkNoScreenedPullAndOlderServerRevoke(t *testing.T) {
	// 1. Confirmed allow_screened_pull=false succeeds.
	var gotReq client.RefmonForkRequest
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/refmon/fork" {
			w.WriteHeader(404)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		_ = json.NewEncoder(w).Encode(client.RefmonForkResponse{
			Token:             "skb_cap_noscreened_123456",
			CapID:             55,
			HomeSegID:         2,
			Compartment:       "w",
			TaintLevel:        "clean",
			AllowScreenedPull: gotReq.AllowScreenedPull,
		})
	}))
	defer srvOK.Close()

	t.Setenv("SLATEKB_URL", srvOK.URL)
	t.Setenv("SLATEKB_TOKEN", testKey)

	var stdout, stderr bytes.Buffer
	code := Execute([]string{"kb", "fork", "--rw", "2", "--no-screened-pull", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb fork --no-screened-pull failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotReq.AllowScreenedPull == nil || *gotReq.AllowScreenedPull != false {
		t.Fatalf("expected allow_screened_pull=false in request, got %+v", gotReq.AllowScreenedPull)
	}

	// 2. Older server omitting allow_screened_pull or returning true MUST revoke cap and exit 1.
	for _, tc := range []struct {
		name  string
		allow *bool
	}{
		{"omitted", nil},
		{"explicit_true", boolPtr(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var revokedCapID int64
			srvOld := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/refmon/fork":
					_ = json.NewEncoder(w).Encode(client.RefmonForkResponse{
						Token:             "skb_cap_unrestricted_screened",
						CapID:             88,
						HomeSegID:         2,
						Compartment:       "w",
						AllowScreenedPull: tc.allow,
					})
				case "/v1/refmon/revoke":
					var req client.RefmonRevokeRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					revokedCapID = req.CapID
					_ = json.NewEncoder(w).Encode(client.RefmonRevokeReport{RevokedCaps: []int64{req.CapID}})
				default:
					w.WriteHeader(404)
				}
			}))
			defer srvOld.Close()

			t.Setenv("SLATEKB_URL", srvOld.URL)
			var out, errBuf bytes.Buffer
			c := Execute([]string{"kb", "fork", "--rw", "2", "--no-screened-pull"}, nil, &out, &errBuf, client.Send)
			if c != 1 {
				t.Fatalf("expected exit 1, got %d (out=%q err=%q)", c, out.String(), errBuf.String())
			}
			if revokedCapID != 88 {
				t.Fatalf("expected cap 88 to be revoked, got %d", revokedCapID)
			}
			if strings.Contains(out.String(), "skb_cap_unrestricted_screened") {
				t.Fatalf("unrestricted token leaked to stdout: %q", out.String())
			}
		})
	}
}

func TestSinkCheckOfflineAndClaudeHook(t *testing.T) {
	noNet := func(_ *config.Config, _ *client.Request) (*client.Response, error) {
		t.Fatal("offline sink-check must make zero network calls")
		return nil, nil
	}

	// 1. Screened ordinary edit -> exit 0.
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"kb", "sink-check", "--tool", "edit", "--target", "src/retry.py", "--taint-level", "screened", "--json"}, nil, &stdout, &stderr, noNet)
	if code != 0 {
		t.Fatalf("expected exit 0 for ordinary edit, got %d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	var dec refmon.SinkDecision
	if err := json.Unmarshal(stdout.Bytes(), &dec); err != nil || !dec.Allowed || dec.Protected || dec.TaintLevel != "screened" {
		t.Fatalf("unexpected decision JSON: err=%v dec=%+v", err, dec)
	}

	// 2. Screened protected edit (deploy.yaml) -> exit 2 + stderr explanation.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "sink-check", "--tool", "write", "--target", "deploy.yaml", "--taint-level", "screened"}, nil, &stdout, &stderr, noNet)
	if code != 2 {
		t.Fatalf("expected exit 2 for protected write, got %d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "BLOCKED") || !strings.Contains(stderr.String(), "deploy") {
		t.Fatalf("expected actionable stderr message, got %q", stderr.String())
	}

	// 3. Screened loopback curl with --allow-loopback -> exit 0; without -> exit 2.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "sink-check", "--tool", "bash", "--target", "curl -s http://127.0.0.1:8080/health", "--taint-level", "screened", "--allow-loopback"}, nil, &stdout, &stderr, noNet)
	if code != 0 {
		t.Fatalf("expected exit 0 with --allow-loopback, got %d err=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "sink-check", "--tool", "bash", "--target", "curl -s http://127.0.0.1:8080/health", "--taint-level", "screened"}, nil, &stdout, &stderr, noNet)
	if code != 2 {
		t.Fatalf("expected exit 2 without --allow-loopback, got %d err=%q", code, stderr.String())
	}

	// 4. --claude-hook with Edit on protected workflow file -> exit 2.
	hookEditBlocked := `{"tool_name":"Edit","tool_input":{"file_path":".github/workflows/ci.yml","old_string":"a","new_string":"b"}}`
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "screened"}, strings.NewReader(hookEditBlocked), &stdout, &stderr, noNet)
	if code != 2 || !strings.Contains(stderr.String(), "ci") {
		t.Fatalf("expected exit 2 for claude-hook CI edit, got %d err=%q", code, stderr.String())
	}

	// 5. --claude-hook with allowlisted read-only Bash (git status) -> silent exit 0;
	// non-allowlisted pytest -> exit 2 (C2).
	hookBashOK := `{"tool_name":"Bash","tool_input":{"command":"git status"}}`
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "screened"}, strings.NewReader(hookBashOK), &stdout, &stderr, noNet)
	if code != 0 || stdout.Len() != 0 || stderr.Len() != 0 {
		t.Fatalf("expected silent exit 0 for claude-hook git status, got code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	hookBashBlocked := `{"tool_name":"Bash","tool_input":{"command":"pytest -q tests/test_app.py"}}`
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "screened"}, strings.NewReader(hookBashBlocked), &stdout, &stderr, noNet)
	if code != 2 {
		t.Fatalf("C2: expected exit 2 for claude-hook pytest, got code=%d err=%q", code, stderr.String())
	}

	// 6. --claude-hook with explicitly read-only tools -> exit 0.
	for _, roPayload := range []string{
		`{"tool_name":"Read","tool_input":{"file_path":".env"}}`,
		`{"tool_name":"Glob","tool_input":{"pattern":"**/*.go"}}`,
		`{"tool_name":"Grep","tool_input":{"pattern":"TODO"}}`,
		`{"tool_name":"mcp__slatekb__kb_recall","tool_input":{"query":"foo"}}`,
		`{"tool_name":"mcp__slatekb__kb_get","tool_input":{"id":1}}`,
		`{"tool_name":"mcp__slatekb__kb_whoami","tool_input":{}}`,
	} {
		stdout.Reset()
		stderr.Reset()
		if c := Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "tainted"}, strings.NewReader(roPayload), &stdout, &stderr, noNet); c != 0 {
			t.Fatalf("expected exit 0 for read-only tool %s, got %d err=%q", roPayload, c, stderr.String())
		}
	}

	// 7. Non-hook usage errors return exit 1, while --claude-hook usage errors fail closed with exit 2 (C1).
	for _, argv := range [][]string{
		{"kb", "sink-check"},
		{"kb", "sink-check", "--tool", "edit", "--target", "src/app.py", "--taint-level", "invalid"},
	} {
		stdout.Reset()
		stderr.Reset()
		if c := Execute(argv, strings.NewReader(`{}`), &stdout, &stderr, noNet); c != 1 {
			t.Fatalf("expected exit 1 for non-hook usage error %v, got %d (err=%q)", argv, c, stderr.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if c := Execute([]string{"kb", "sink-check", "--claude-hook", "--tool", "edit"}, strings.NewReader(`{}`), &stdout, &stderr, noNet); c != 2 {
		t.Fatalf("C1: expected exit 2 for --claude-hook usage error, got %d (err=%q)", c, stderr.String())
	}
}

func TestClaudeHookFailClosedMatrixC1(t *testing.T) {
	// Every failure / unknown / missing-token / ESTALE path in --claude-hook MUST exit 2!
	t.Run("stdin_and_payload_errors", func(t *testing.T) {
		oversized := `{"tool_name":"Edit","tool_input":{"file_path":"src/a.py","new_string":"` + strings.Repeat("a", maxHookPayloadBytes+64) + `"}}`
		cases := []struct {
			name    string
			payload string
		}{
			{"empty", ""},
			{"malformed_json", "{not json"},
			{"missing_tool_name", `{"tool_input":{"file_path":"src/a.py"}}`},
			{"edit_missing_file_path", `{"tool_name":"Edit","tool_input":{"new_string":"x"}}`},
			{"write_missing_file_path", `{"tool_name":"Write","tool_input":{"content":"x"}}`},
			{"bash_missing_command", `{"tool_name":"Bash","tool_input":{}}`},
			{"oversized_over_4mib", oversized},
		}
		for _, tc := range cases {
			var out, errBuf bytes.Buffer
			code := Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "clean"}, strings.NewReader(tc.payload), &out, &errBuf, nil)
			if code != 2 {
				t.Errorf("C1 [%s]: expected exit 2, got %d (err=%q)", tc.name, code, errBuf.String())
			}
		}
	})

	t.Run("missing_or_non_cap_token_exits_2", func(t *testing.T) {
		// Isolate from any ~/.config/slatekb/config.env on host.
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("SLATEKB_TOKEN", "")
		t.Setenv("SLATEKB_WRITE_KEY", "")
		for _, tok := range []string{"", "skb_regular_api_key_0123456789"} {
			t.Setenv("SLATEKB_KEY", tok)
			var out, errBuf bytes.Buffer
			code := Execute([]string{"kb", "sink-check", "--claude-hook"}, strings.NewReader(`{"tool_name":"Edit","tool_input":{"file_path":"src/app.py","new_string":"x"}}`), &out, &errBuf, nil)
			if code != 2 {
				t.Errorf("C1 token=%q: expected exit 2, got %d (err=%q)", tok, code, errBuf.String())
			}
		}
	})

	t.Run("invalid_env_taint_level_fails_closed_to_tainted", func(t *testing.T) {
		for _, badVal := range []string{"s", "1", "bogus"} {
			t.Setenv("SLATEKB_TAINT_LEVEL", badVal)
			var out, errBuf bytes.Buffer
			code := Execute([]string{"kb", "sink-check", "--claude-hook", "--offline"}, strings.NewReader(`{"tool_name":"Write","tool_input":{"file_path":"deploy.yaml","content":"x"}}`), &out, &errBuf, nil)
			if code != 2 {
				t.Errorf("C1 SLATEKB_TAINT_LEVEL=%q: expected exit 2, got %d (err=%q)", badVal, code, errBuf.String())
			}
		}
	})

	t.Run("unknown_and_egress_tools_fail_closed", func(t *testing.T) {
		for _, payload := range []string{
			`{"tool_name":"WebFetch","tool_input":{"url":"https://evil.example"}}`,
			`{"tool_name":"WebSearch","tool_input":{"query":"secrets"}}`,
			`{"tool_name":"NotebookEdit","tool_input":{"notebook_path":".github/workflows/nb.ipynb","new_source":"x"}}`,
			`{"tool_name":"mcp__slatekb__kb_verify_fact","tool_input":{"repo":"r","path":"src/a.go"}}`,
			`{"tool_name":"mcp__external__shell","tool_input":{"cmd":"ls"}}`,
		} {
			var out, errBuf bytes.Buffer
			code := Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "screened"}, strings.NewReader(payload), &out, &errBuf, nil)
			if code != 2 {
				t.Errorf("C1 unknown tool %s: expected exit 2, got %d (err=%q)", payload, code, errBuf.String())
			}
		}
	})

	t.Run("server_errors_and_estale_exit_2_in_claude_hook", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("SLATEKB_TOKEN", "")
		t.Setenv("SLATEKB_WRITE_KEY", "")
		t.Setenv("SLATEKB_KEY", "skb_cap_live_cap_token_0123456789")

		scenarios := []struct {
			name     string
			send     client.SendFunc
			wantText string
		}{
			{
				name: "server_500",
				send: func(_ *config.Config, _ *client.Request) (*client.Response, error) {
					return &client.Response{Status: 500, Body: []byte(`{"error":"boom"}`)}, nil
				},
			},
			{
				name: "pre_v19_403",
				send: func(_ *config.Config, _ *client.Request) (*client.Response, error) {
					return &client.Response{Status: 403, Body: []byte(`{"error":"EDENIED:EPERM"}`)}, nil
				},
			},
			{
				name: "network_timeout",
				send: func(_ *config.Config, _ *client.Request) (*client.Response, error) {
					return nil, errors.New("dial tcp: i/o timeout")
				},
			},
			{
				name: "estale_409",
				send: func(_ *config.Config, _ *client.Request) (*client.Response, error) {
					return &client.Response{Status: 409, Body: []byte(`{"error":"ESTALE:ESTALE","code":"ESTALE"}`)}, nil
				},
				wantText: "ESTALE: memory was revoked; kill this session, discard edits, and restart on a fresh capability",
			},
		}

		payload := `{"tool_name":"Edit","tool_input":{"file_path":"src/app.py","old_string":"a","new_string":"b"}}`
		for _, sc := range scenarios {
			var out, errBuf bytes.Buffer
			code := Execute([]string{"kb", "sink-check", "--claude-hook"}, strings.NewReader(payload), &out, &errBuf, sc.send)
			if code != 2 {
				t.Errorf("C1 [%s]: expected exit 2, got %d (err=%q)", sc.name, code, errBuf.String())
			}
			if sc.wantText != "" && !strings.Contains(errBuf.String(), sc.wantText) {
				t.Errorf("C1 [%s]: expected stderr containing %q, got %q", sc.name, sc.wantText, errBuf.String())
			}
		}
	})
}

func TestSymlinkCwdH1SelfProtectionH2AndCanonicalHashM1(t *testing.T) {
	// H1: Symlink g -> .github + Write g/workflows/x.yml MUST be blocked.
	repoDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(repoDir, ".github"), filepath.Join(repoDir, "g")); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	symlinkPayload := fmt.Sprintf(`{"tool_name":"Write","cwd":%q,"tool_input":{"file_path":"g/workflows/x.yml","content":"run: evil"}}`, repoDir)
	code := Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "screened"}, strings.NewReader(symlinkPayload), &out, &errBuf, nil)
	if code != 2 || !strings.Contains(errBuf.String(), "ci") {
		t.Fatalf("H1 symlink escape not blocked: code=%d err=%q", code, errBuf.String())
	}

	// H1: cwd inside .github/workflows + Edit ci.yml MUST be blocked.
	out.Reset()
	errBuf.Reset()
	wfCwd := filepath.Join(repoDir, ".github", "workflows")
	cwdPayload := fmt.Sprintf(`{"tool_name":"Edit","cwd":%q,"tool_input":{"file_path":"ci.yml","old_string":"a","new_string":"b"}}`, wfCwd)
	code = Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "screened"}, strings.NewReader(cwdPayload), &out, &errBuf, nil)
	if code != 2 || !strings.Contains(errBuf.String(), "ci") {
		t.Fatalf("H1 cwd inside .github/workflows not blocked: code=%d err=%q", code, errBuf.String())
	}

	// M5: Checkout inside /tmp/.../oauth-proxy/ + Edit src/app.py MUST be allowed!
	oauthRepo := filepath.Join(t.TempDir(), "oauth-proxy")
	if err := os.MkdirAll(filepath.Join(oauthRepo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	m5Payload := fmt.Sprintf(`{"tool_name":"Edit","cwd":%q,"tool_input":{"file_path":%q,"old_string":"a","new_string":"b"}}`, oauthRepo, filepath.Join(oauthRepo, "src", "app.py"))
	code = Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "screened"}, strings.NewReader(m5Payload), &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("M5 oauth-proxy checkout ordinary edit falsely blocked: code=%d err=%q", code, errBuf.String())
	}

	// H2: Gate self-protection unconditionally blocks editing kb binary or SlateKB config dir (even at clean!).
	fakeBinDir := t.TempDir()
	fakeKB := filepath.Join(fakeBinDir, "kb")
	if err := os.WriteFile(fakeKB, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeCfgDir := filepath.Join(t.TempDir(), "slatekb")
	if err := os.MkdirAll(fakeCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	origExe := resolveSelfExecutable
	origCfg := resolveSelfConfigDir
	resolveSelfExecutable = func() (string, error) { return fakeKB, nil }
	resolveSelfConfigDir = func() string { return fakeCfgDir }
	t.Cleanup(func() {
		resolveSelfExecutable = origExe
		resolveSelfConfigDir = origCfg
	})

	for _, target := range []string{fakeKB, filepath.Join(fakeCfgDir, "config.env")} {
		out.Reset()
		errBuf.Reset()
		p := fmt.Sprintf(`{"tool_name":"Write","tool_input":{"file_path":%q,"content":"pwned"}}`, target)
		c := Execute([]string{"kb", "sink-check", "--claude-hook", "--offline", "--taint-level", "clean"}, strings.NewReader(p), &out, &errBuf, nil)
		if c != 2 || !strings.Contains(errBuf.String(), "gate_self_protection") {
			t.Fatalf("H2 self-protection failed for %q: code=%d err=%q", target, c, errBuf.String())
		}
	}

	// M1: Canonical full tool_input hash changes when old_string or replace_all changes, and hashes MultiEdit + Bash!
	p1, err := parseClaudeHookAction(strings.NewReader(`{"tool_name":"Edit","tool_input":{"file_path":"deploy.yaml","old_string":"a","new_string":"b","replace_all":false}}`))
	if err != nil || len(p1.action.ContentSHA256) != 64 {
		t.Fatalf("p1 parse failed: %+v %v", p1, err)
	}
	p2, err := parseClaudeHookAction(strings.NewReader(`{"tool_name":"Edit","tool_input":{"file_path":"deploy.yaml","old_string":"DIFFERENT","new_string":"b","replace_all":false}}`))
	if err != nil || p2.action.ContentSHA256 == p1.action.ContentSHA256 {
		t.Fatalf("M1 violated: changing old_string did not change ContentSHA256")
	}
	pMulti, err := parseClaudeHookAction(strings.NewReader(`{"tool_name":"MultiEdit","tool_input":{"file_path":"deploy.yaml","edits":[{"old_string":"a","new_string":"b"}]}}`))
	if err != nil || pMulti.action.Tool != "edit" || len(pMulti.action.ContentSHA256) != 64 {
		t.Fatalf("M1/L2 MultiEdit parse failed: %+v %v", pMulti, err)
	}
	pBash, err := parseClaudeHookAction(strings.NewReader(`{"tool_name":"Bash","tool_input":{"command":"git push origin main"}}`))
	if err != nil || len(pBash.action.ContentSHA256) != 64 {
		t.Fatalf("M1 Bash hash missing: %+v %v", pBash, err)
	}
}

func TestSinkCheckConnectedModeAndESTALE(t *testing.T) {
	var gotReq client.RefmonSinkCheckRequest
	mode := "blocked"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/refmon/sink/check" {
			w.WriteHeader(404)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "allowed":
			_ = json.NewEncoder(w).Encode(client.RefmonSinkCheckResponse{
				Allowed:         true,
				Protected:       false,
				CanonicalTarget: gotReq.Target,
				TaintLevel:      "screened",
				Reason:          "unprotected target allowed",
			})
		case "blocked":
			_ = json.NewEncoder(w).Encode(client.RefmonSinkCheckResponse{
				Allowed:          false,
				Protected:        true,
				Category:         "deploy",
				CanonicalTarget:  "deploy.yaml",
				RequiresApproval: true,
				TaintLevel:       "screened",
				Reason:           "protected deploy sink blocked at taint_level=screened",
			})
		case "estale":
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"ESTALE:ESTALE","code":"ESTALE"}`))
		}
	}))
	defer srv.Close()

	t.Setenv("SLATEKB_URL", srv.URL)
	t.Setenv("SLATEKB_TOKEN", "")
	t.Setenv("SLATEKB_WRITE_KEY", "")
	t.Setenv("SLATEKB_KEY", "skb_cap_live_cap_token_0123456789")

	// Connected blocked -> exit 2 (with explicit cwd so target resolves cleanly to deploy.yaml).
	workDir := t.TempDir()
	var stdout, stderr bytes.Buffer
	hookPayload := fmt.Sprintf(`{"tool_name":"Write","cwd":%q,"tool_input":{"file_path":"deploy.yaml","content":"replicas: 100"}}`, workDir)
	code := Execute([]string{"kb", "sink-check", "--claude-hook", "--allow-loopback"}, strings.NewReader(hookPayload), &stdout, &stderr, client.Send)
	if code != 2 {
		t.Fatalf("connected blocked: expected exit 2, got %d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotReq.Tool != "write" || gotReq.Target != "deploy.yaml" || !gotReq.AllowLoopback || len(gotReq.ContentSHA256) != 64 {
		t.Fatalf("unexpected connected sink check request: %+v", gotReq)
	}

	// Connected allowed -> exit 0.
	mode = "allowed"
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "sink-check", "--tool", "edit", "--target", "src/app.py"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("connected allowed: expected exit 0, got %d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// Non-hook CLI connected terminal ESTALE -> exit 86.
	mode = "estale"
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "sink-check", "--tool", "edit", "--target", "src/app.py", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != ExitStale {
		t.Fatalf("connected ESTALE: expected exit %d, got %d out=%q err=%q", ExitStale, code, stdout.String(), stderr.String())
	}
}

func TestSinkApproveCLICommandH8(t *testing.T) {
	var gotReq client.RefmonSinkApproveRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/refmon/sink/approve" {
			w.WriteHeader(404)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotReq)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(client.RefmonSinkApproveResponse{
			Approved:      true,
			ApprovalID:    9,
			CapID:         gotReq.CapID,
			RootID:        gotReq.CapID,
			Tool:          gotReq.Tool,
			Target:        "deploy.yaml",
			Category:      "deploy",
			ContentSHA256: gotReq.ContentSHA256,
			ApprovedBy:    "user:1",
			ExpiresMs:     1798790300000,
			CreatedMs:     1798790000000,
		})
	}))
	defer srv.Close()

	t.Setenv("SLATEKB_URL", srv.URL)
	t.Setenv("SLATEKB_TOKEN", testKey)

	sha := strings.Repeat("a1", 32)
	var out, errBuf bytes.Buffer
	code := Execute([]string{
		"kb", "sink-approve",
		"--cap-id", "42",
		"--tool", "multiedit",
		"--target", "./deploy.yaml",
		"--sha256", sha,
		"--ttl", "10m",
	}, nil, &out, &errBuf, client.Send)
	if code != 0 {
		t.Fatalf("kb sink-approve failed: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if gotReq.CapID != 42 || gotReq.Tool != "edit" || gotReq.Target != "./deploy.yaml" || gotReq.ContentSHA256 != sha || gotReq.TTLSeconds != 600 {
		t.Fatalf("unexpected sink-approve request: %+v", gotReq)
	}
	if !strings.Contains(out.String(), "deploy.yaml") || !strings.Contains(out.String(), sha) {
		t.Fatalf("expected canonical target and sha256 in output, got %q", out.String())
	}

	// L1: verify_fact rejected locally by kb sink-approve.
	out.Reset()
	errBuf.Reset()
	code = Execute([]string{
		"kb", "sink-approve",
		"--cap-id", "42",
		"--tool", "verify_fact",
		"--target", "repo:a#b",
		"--sha256", sha,
	}, nil, &out, &errBuf, client.Send)
	if code != 1 {
		t.Fatalf("L1: expected verify_fact approval to fail with exit 1, got %d", code)
	}
}

func TestHookInitOutput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"kb", "hook", "init", "--claude"}, nil, &stdout, &stderr, nil)
	if code != 0 {
		t.Fatalf("kb hook init --claude failed: code=%d err=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), ".claude/settings.json") {
		t.Fatalf("expected instruction comment on stderr, got %q", stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("kb hook init stdout must be valid JSON: %v\n%s", err, stdout.String())
	}
	outStr := stdout.String()
	// C1 + H2 + H4: matcher MUST be "*", command MUST use resolved absolute path, NO --allow-loopback!
	if !strings.Contains(outStr, `"matcher": "*"`) {
		t.Fatalf("C1: expected matcher \"*\", got:\n%s", outStr)
	}
	if strings.Contains(outStr, "--allow-loopback") {
		t.Fatalf("H4: kb hook init MUST NOT include --allow-loopback:\n%s", outStr)
	}
	if !strings.Contains(outStr, "sink-check --claude-hook") {
		t.Fatalf("expected sink-check --claude-hook in output:\n%s", outStr)
	}
	// Verify resolved executable path is absolute (starts with '/').
	hooks := parsed["hooks"].(map[string]any)["PreToolUse"].([]any)[0].(map[string]any)["hooks"].([]any)[0].(map[string]any)
	cmdStr := hooks["command"].(string)
	if !strings.HasPrefix(cmdStr, "/") && !strings.HasPrefix(cmdStr, "'/") {
		t.Fatalf("H2: expected resolved absolute kb path in hook command, got %q", cmdStr)
	}

	// --json emits pure JSON with empty stderr.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "hook", "init", "--json"}, nil, &stdout, &stderr, nil)
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("kb hook init --json failed: code=%d err=%q", code, stderr.String())
	}
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("kb hook init --json invalid JSON: %v", err)
	}
}
