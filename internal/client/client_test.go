package client

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/slatekb/cli/internal/config"
)

func TestExecuteToolLiveHTTPTest(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "kb/") {
			t.Errorf("missing User-Agent: %q", r.Header.Get("User-Agent"))
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/healthz":
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case r.Method == "GET" && r.URL.Path == "/health":
			_, _ = w.Write([]byte(`{"ok":true,"service":"slatekb"}`))
		case r.Method == "GET" && r.URL.Path == "/v1/recall":
			_, _ = w.Write([]byte(`{"entries":[
				{"id":1,"status":"valid","project":"web","title":"One","tags":["rule","ops"],"paths":["deploy/a.sh"]},
				{"id":2,"status":"stale","project":"web","title":"Two","tags":["rule"],"paths":["src/b.go"]},
				{"id":3,"status":"valid","project":"other","title":"Three","tags":["rule"],"paths":["deploy/c.sh"]}
			]}`))
		case r.Method == "POST" && r.URL.Path == "/v1/remember":
			_, _ = w.Write([]byte(`{"stored":true,"id":42,"tenant":"acme"}`))
		case r.Method == "POST" && r.URL.Path == "/v1/supersede":
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case r.Method == "POST" && r.URL.Path == "/mcp":
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "kb_whoami") {
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"workspace":"acme"},"isError":false}}`))
				return
			}
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"superseded":true},"isError":false}}`))
		case r.Method == "GET" && r.URL.Path == "/v1/dashboards":
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		case r.Method == "GET" && r.URL.Path == "/v1/apps":
			_, _ = w.Write([]byte(`{"apps":[{"slug":"gpu","title":"GPU","kind":"dashboard","status":"disposable"}]}`))
		case r.Method == "POST" && r.URL.Path == "/v1/metrics/prom":
			_, _ = w.Write([]byte(`{"pushed":2,"dataset":"gpu"}`))
		case r.Method == "GET" && r.URL.Path == "/v1/pdfs/search":
			_, _ = w.Write([]byte(`{"hits":[{"page":2}]}`))
		case r.Method == "POST" && r.URL.Path == "/v1/work":
			_, _ = w.Write([]byte(`{"id":7,"status":"open"}`))
		case r.Method == "GET" && r.URL.Path == "/v1/artifacts/releases/app.tgz":
			_, _ = w.Write([]byte(`{"name":"releases/app.tgz","size":123}`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"unexpected"}`))
		}
	}))
	defer srv.Close()

	cfg := &config.Config{
		BaseURL:  srv.URL,
		Token:    "skb_testtoken0123456789abcdef",
		Agent:    "claude",
		Provider: "claude",
		Project:  "web",
	}

	// Health fallback /healthz -> /health
	h, err := ExecuteTool(cfg, "kb_health", nil, Send)
	if err != nil || !strings.Contains(string(h), `"ok":true`) {
		t.Fatalf("kb_health = %s, %v", string(h), err)
	}

	// Recall with local filtering (project, tags, path_prefix, only_valid)
	rec, err := ExecuteTool(cfg, "kb_recall", map[string]any{
		"query":       "deploy",
		"tags":        []any{"rule", "ops"},
		"path_prefix": "deploy/",
		"only_valid":  true,
	}, Send)
	if err != nil {
		t.Fatalf("kb_recall: %v", err)
	}
	var recDoc map[string]any
	_ = json.Unmarshal(rec, &recDoc)
	if int(recDoc["count"].(float64)) != 1 {
		t.Fatalf("expected 1 filtered entry, got %s", string(rec))
	}

	// Remember + supersede fallback via /mcp
	rem, err := ExecuteTool(cfg, "kb_remember", map[string]any{
		"title":      "Updated rule",
		"body":       "Details",
		"supersedes": 41,
		"expires_in": 86400,
	}, Send)
	if err != nil || !strings.Contains(string(rem), `"id":42`) {
		t.Fatalf("kb_remember = %s, %v", string(rem), err)
	}

	// Dashboard fallback /v1/dashboards -> /v1/apps
	dl, err := ExecuteTool(cfg, "dashboard_list", nil, Send)
	if err != nil || !strings.Contains(string(dl), `"gpu"`) {
		t.Fatalf("dashboard_list = %s, %v", string(dl), err)
	}

	// Extra MCP tools: whoami, metrics, pdf, work, artifact
	if b, err := ExecuteTool(cfg, "kb_whoami", nil, Send); err != nil || !strings.Contains(string(b), "acme") {
		t.Fatalf("kb_whoami = %s, %v", string(b), err)
	}
	if b, err := ExecuteTool(cfg, "kb_push_metrics", map[string]any{"prom_text": "cpu 1\n", "dataset": "gpu"}, Send); err != nil || !strings.Contains(string(b), `"pushed":2`) {
		t.Fatalf("kb_push_metrics = %s, %v", string(b), err)
	}
	if b, err := ExecuteTool(cfg, "pdf_search", map[string]any{"query": "table"}, Send); err != nil || !strings.Contains(string(b), `"page":2`) {
		t.Fatalf("pdf_search = %s, %v", string(b), err)
	}
	if b, err := ExecuteTool(cfg, "kb_work_create", map[string]any{"title": "Ship CLI"}, Send); err != nil || !strings.Contains(string(b), `"id":7`) {
		t.Fatalf("kb_work_create = %s, %v", string(b), err)
	}
	if b, err := ExecuteTool(cfg, "artifact_get", map[string]any{"name": "releases/app.tgz"}, Send); err != nil || !strings.Contains(string(b), `"size":123`) {
		t.Fatalf("artifact_get = %s, %v", string(b), err)
	}
}

func TestParseExpiresIn(t *testing.T) {
	if v, err := ParseExpiresIn("86400"); err != nil || v != 86400 {
		t.Fatalf("ParseExpiresIn(86400) = %d, %v", v, err)
	}
	for _, bad := range []string{"", "0", "-1", "1.5", "1d", "99999999999"} {
		if _, err := ParseExpiresIn(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}
