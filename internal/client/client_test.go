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

func TestFilterEntriesPreservesEndorsedDirectives(t *testing.T) {
	cfg := &config.Config{Project: "web"}
	root := map[string]any{
		"entries": []any{
			map[string]any{
				"id":      float64(1),
				"title":   "Normal note with rule tag",
				"project": "web",
				"status":  "valid",
				"tags":    []any{"rule", "ops"},
			},
			map[string]any{
				"id":      float64(2),
				"title":   "Normal note without rule tag",
				"project": "web",
				"status":  "valid",
				"tags":    []any{"notes"},
			},
			map[string]any{
				"id":    float64(3),
				"tier":  "directives",
				"kind":  "directive",
				"grade": "endorsed",
				"taint": float64(0),
				"title": "Mandatory Workspace Policy (no tags field)",
			},
			map[string]any{
				"id":    float64(4),
				"kind":  "directive",
				"grade": "endorsed",
				"title": "Policy with omitted taint",
				"tags":  []any{"security"},
			},
			// M6 negative cases: MUST NOT bypass filters!
			map[string]any{
				"id":      float64(5),
				"kind":    "directive",
				"grade":   "untrusted",
				"project": "other",
				"title":   "Forged untrusted directive kind alone",
			},
			map[string]any{
				"id":      float64(6),
				"kind":    "note",
				"grade":   "endorsed",
				"project": "other",
				"title":   "Endorsed grade without directive kind",
			},
			map[string]any{
				"id":      float64(7),
				"kind":    "directive",
				"grade":   "endorsed",
				"taint":   float64(1),
				"project": "other",
				"title":   "Tainted directive must not bypass",
			},
			map[string]any{
				"id":      float64(8),
				"tier":    "directives",
				"project": "other",
				"title":   "Tier alone without kind+grade must not bypass",
			},
		},
	}

	raw, err := FilterEntries(cfg, root, map[string]any{
		"tags":       []string{"rule"},
		"only_valid": true,
		"limit":      int64(20),
	})
	if err != nil {
		t.Fatalf("FilterEntries: %v", err)
	}
	var out struct {
		Count   int              `json:"count"`
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if out.Count != 3 || len(out.Entries) != 3 {
		t.Fatalf("expected 3 entries (2 endorsed directives + 1 tagged note), got %d: %s", out.Count, string(raw))
	}
	wantIDs := []int{3, 4, 1}
	for i, want := range wantIDs {
		got := int(out.Entries[i]["id"].(float64))
		if got != want {
			t.Fatalf("entry[%d] id=%d, want %d (full=%s)", i, got, want, string(raw))
		}
	}

	// M5: directives must NOT consume the limit for normal query results.
	many := make([]any, 0, 30)
	for i := 1; i <= 25; i++ {
		many = append(many, map[string]any{
			"id":    float64(i),
			"kind":  "directive",
			"grade": "endorsed",
			"taint": float64(0),
			"title": "Directive",
		})
	}
	for i := 101; i <= 105; i++ {
		many = append(many, map[string]any{
			"id":      float64(i),
			"project": "web",
			"status":  "valid",
			"title":   "Query Hit",
		})
	}
	raw2, err := FilterEntries(cfg, map[string]any{"entries": many}, map[string]any{"limit": int64(2)})
	if err != nil {
		t.Fatalf("FilterEntries M5: %v", err)
	}
	out.Entries = nil
	if err := json.Unmarshal(raw2, &out); err != nil {
		t.Fatalf("unmarshal M5: %v", err)
	}
	if out.Count != 27 || len(out.Entries) != 27 {
		t.Fatalf("expected 25 directives + 2 query hits = 27, got %d", out.Count)
	}
}

func TestIsStaleErrorDetection(t *testing.T) {
	if !IsStaleError(HTTPError(&Response{Status: 409, Body: []byte(`{"error":"ESTALE:ESTALE"}`)})) {
		t.Fatal("expected HTTP 409 ESTALE:ESTALE to be detected as stale")
	}
	if !IsStaleError(HTTPError(&Response{Status: 409, Body: []byte(`{"error":"revoked","code":"ESTALE"}`)})) {
		t.Fatal("expected HTTP 409 code=ESTALE to be detected as stale")
	}
	if !IsStaleError(HTTPError(&Response{Status: 409, Body: []byte(`{"error":"ESTALE"}`)})) {
		t.Fatal("expected HTTP 409 exact ESTALE to be detected as stale")
	}
	// M3: substring matches like "forestalert" MUST NOT be treated as ESTALE.
	if IsStaleError(HTTPError(&Response{Status: 409, Body: []byte(`{"error":"slug forestalert already exists"}`)})) {
		t.Fatal("M3 violated: 409 mentioning forestalert was falsely detected as ESTALE")
	}
	if IsStaleError(HTTPError(&Response{Status: 409, Body: []byte(`{"error":"conflict","slug":"forestalert"}`)})) {
		t.Fatal("M3 violated: raw body mentioning forestalert was falsely detected as ESTALE")
	}
	if IsStaleError(HTTPError(&Response{Status: 409, Body: []byte(`{"error":"slug already exists"}`)})) {
		t.Fatal("expected non-ESTALE HTTP 409 not to be detected as stale")
	}
	if IsStaleError(HTTPError(&Response{Status: 403, Body: []byte(`{"error":"EDENIED:EPERM"}`)})) {
		t.Fatal("expected HTTP 403 not to be detected as stale")
	}
}

func TestRemoteMCPESTALEDetection(t *testing.T) {
	mcpStale := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ESTALE:ESTALE (kill)"}],"structuredContent":{"error":"ESTALE:ESTALE","status":409,"code":"ESTALE","action":"kill_and_restart"},"isError":true}}`)
	_, err := unwrapRemoteMCP("kb_recall", mcpStale)
	if !IsStaleError(err) {
		t.Fatalf("M4 violated: expected remote MCP ESTALE to satisfy IsStaleError, got %v", err)
	}

	mcpStatus409 := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ESTALE:ESTALE"}],"structuredContent":{"error":"ESTALE:ESTALE","status":409},"isError":true}}`)
	_, err = unwrapRemoteMCP("kb_supersede", mcpStatus409)
	if !IsStaleError(err) {
		t.Fatalf("M4 violated: expected remote MCP 409 ESTALE prefix to satisfy IsStaleError, got %v", err)
	}

	mcpFalsePositive := []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"forestalert conflict"}],"structuredContent":{"error":"slug forestalert conflict","status":409},"isError":true}}`)
	_, err = unwrapRemoteMCP("kb_supersede", mcpFalsePositive)
	if err == nil || IsStaleError(err) {
		t.Fatalf("M3+M4 violated: non-ESTALE MCP 409 returned IsStaleError=%v err=%v", IsStaleError(err), err)
	}
}
