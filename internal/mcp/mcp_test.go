package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
)

func TestMCPProtocolAndAllToolFamilies(t *testing.T) {
	cfg := &config.Config{BaseURL: "https://slatekb.test", Token: "skb_0123456789abcdef"}
	var lastReq *client.Request
	send := func(_ *config.Config, req *client.Request) (*client.Response, error) {
		r := *req
		lastReq = &r
		switch {
		case req.Path == "/v1/stats":
			return &client.Response{Status: 200, Body: []byte(`{"tenant":"acme","entries":5}`)}, nil
		case strings.HasPrefix(req.Path, "/v1/apps"):
			return &client.Response{Status: 200, Body: []byte(`{"apps":[]}`)}, nil
		case strings.HasPrefix(req.Path, "/v1/dashboards"):
			return &client.Response{Status: 200, Body: []byte(`{"dashboards":[]}`)}, nil
		case strings.HasPrefix(req.Path, "/v1/pdfs"):
			return &client.Response{Status: 200, Body: []byte(`{"pdfs":[]}`)}, nil
		case strings.HasPrefix(req.Path, "/v1/artifacts"):
			return &client.Response{Status: 200, Body: []byte(`{"artifacts":[]}`)}, nil
		case strings.HasPrefix(req.Path, "/v1/work"):
			return &client.Response{Status: 200, Body: []byte(`{"id":9,"status":"open"}`)}, nil
		case strings.HasPrefix(req.Path, "/v1/metrics/prom"):
			return &client.Response{Status: 200, Body: []byte(`{"pushed":1}`)}, nil
		default:
			return &client.Response{Status: 200, Body: []byte(`{"ok":true}`)}, nil
		}
	}

	// Parse error
	if r := string(Dispatch(cfg, "{bad", send)); !strings.Contains(r, `-32700`) {
		t.Fatalf("expected -32700, got %s", r)
	}
	// Notification produces nil
	if r := Dispatch(cfg, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, send); r != nil {
		t.Fatalf("expected nil for notification, got %s", string(r))
	}
	// Initialize infers agent/provider
	initReply := string(Dispatch(cfg, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"Claude Code"}}}`, send))
	if !strings.Contains(initReply, `"protocolVersion":"2025-11-25"`) || cfg.Provider != "claude" {
		t.Fatalf("bad initialize: %s, cfg=%+v", initReply, cfg)
	}
	// Ping
	if r := string(Dispatch(cfg, `{"jsonrpc":"2.0","id":"p1","method":"ping"}`, send)); !strings.Contains(r, `"result":{}`) {
		t.Fatalf("bad ping: %s", r)
	}
	// tools/list includes memory, PDF, artifact, work, metric, and dashboard tools
	listRaw := Dispatch(cfg, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, send)
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRaw, &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	names := map[string]bool{}
	for _, tool := range listResp.Result.Tools {
		names[tool.Name] = true
	}
	for _, want := range []string{
		"kb_whoami", "kb_recall", "kb_remember", "kb_stats",
		"kb_work_create", "kb_push_metrics",
		"pdf_ingest", "pdf_search",
		"artifact_list", "artifact_get",
		"dashboard_put", "dashboard_list", "dashboard_state_patch",
	} {
		if !names[want] {
			t.Fatalf("tools/list missing %s", want)
		}
	}

	// Legacy app_list alias dispatches to /v1/apps
	r := string(Dispatch(cfg, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"app_list","arguments":{}}}`, send))
	if strings.Contains(r, `"isError":true`) || lastReq == nil || lastReq.Path != "/v1/apps" {
		t.Fatalf("app_list failed: %s, req=%+v", r, lastReq)
	}

	// Current dashboard_list dispatches to /v1/dashboards
	r = string(Dispatch(cfg, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dashboard_list","arguments":{}}}`, send))
	if strings.Contains(r, `"isError":true`) || lastReq.Path != "/v1/dashboards" {
		t.Fatalf("dashboard_list failed: %s, req=%+v", r, lastReq)
	}

	// PDF, artifact, work, metric tools via tools/call
	for _, call := range []string{
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"pdf_list","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"artifact_list","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"kb_work_create","arguments":{"title":"t"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"kb_push_metrics","arguments":{"prom_text":"x 1\n"}}}`,
	} {
		resp := string(Dispatch(cfg, call, send))
		if strings.Contains(resp, `"isError":true`) {
			t.Fatalf("call failed: %s -> %s", call, resp)
		}
	}

	// Validation rejects unknown arguments
	bad := string(Dispatch(cfg, `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"kb_get","arguments":{"id":1,"extra":true}}}`, send))
	if !strings.Contains(bad, `"isError":true`) || !strings.Contains(bad, "unsupported argument: extra") {
		t.Fatalf("expected validation error, got %s", bad)
	}

	// Serve stdio loop
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"ping\"}\n\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
	var out bytes.Buffer
	if err := Serve(cfg, in, &out, send); err != nil {
		t.Fatalf("Serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], `"id":10`) {
		t.Fatalf("unexpected Serve output: %q", out.String())
	}
}
