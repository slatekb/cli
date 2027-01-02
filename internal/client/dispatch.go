package client

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/slatekb/cli/internal/config"
)

// ExpiresInMaxSeconds is 100 years of 366 days, matching the server limit.
const ExpiresInMaxSeconds int64 = 100 * 366 * 86400

// ParseExpiresIn parses a strict positive integer in seconds up to ExpiresInMaxSeconds.
func ParseExpiresIn(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if len(s) == 0 || len(s) > 10 {
		return 0, fmt.Errorf("--expires-in takes a whole number of seconds from 1 to %d (100 years), such as 86400 for a day", ExpiresInMaxSeconds)
	}
	var n int64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("--expires-in takes a whole number of seconds from 1 to %d (100 years), such as 86400 for a day", ExpiresInMaxSeconds)
		}
		n = n*10 + int64(s[i]-'0')
	}
	if n < 1 || n > ExpiresInMaxSeconds {
		return 0, fmt.Errorf("--expires-in takes a whole number of seconds from 1 to %d (100 years), such as 86400 for a day", ExpiresInMaxSeconds)
	}
	return n, nil
}

// ToolNow resolves legacy app_* and dashboard_create aliases to current tool names.
func ToolNow(name string) string {
	switch name {
	case "app_put", "app_create", "dashboard_create":
		return "dashboard_put"
	case "app_list":
		return "dashboard_list"
	case "app_get":
		return "dashboard_get"
	case "app_state":
		return "dashboard_state"
	case "app_state_patch":
		return "dashboard_state_patch"
	case "app_promote":
		return "dashboard_promote"
	case "app_delete":
		return "dashboard_delete"
	default:
		return name
	}
}

// IsValidSlug checks whether s is a valid dashboard slug (1-64 of [a-z0-9-], not starting with '-').
func IsValidSlug(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c == '-' && i > 0)
		if !ok {
			return false
		}
	}
	return true
}

// IsSHA256Hex checks whether s is 64 lowercase hex digits.
func IsSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// IsArtifactNameOK validates an artifact name.
func IsArtifactNameOK(name string) bool {
	if len(name) < 1 || len(name) > 160 || name == "download" || strings.HasSuffix(name, "/download") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/'
		if !ok {
			return false
		}
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func kindSent(kind string) string {
	if kind == "metrics" {
		return "dashboard"
	}
	return kind
}

func strArg(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	v, _ := args[key].(string)
	return v
}

func argDefault(args map[string]any, key, fallback string) string {
	if v := strArg(args, key); v != "" {
		return v
	}
	return fallback
}

func boolArg(args map[string]any, key string) bool {
	if args == nil {
		return false
	}
	v, _ := args[key].(bool)
	return v
}

func intArg(args map[string]any, key string) (int64, bool) {
	if args == nil {
		return 0, false
	}
	raw, exists := args[key]
	if !exists || raw == nil {
		return 0, false
	}
	switch v := raw.(type) {
	case float64:
		if math.Trunc(v) != v || math.IsNaN(v) || math.IsInf(v, 0) {
			return 0, false
		}
		return int64(v), true
	case int:
		return int64(v), true
	case int64:
		return v, true
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return 0, false
		}
		return n, true
	default:
		return 0, false
	}
}

func expiresInArg(raw any) (int64, error) {
	if f, ok := raw.(float64); ok {
		if f >= 1 && f <= float64(ExpiresInMaxSeconds) && math.Trunc(f) == f {
			return int64(f), nil
		}
	} else if n, ok := raw.(int64); ok {
		if n >= 1 && n <= ExpiresInMaxSeconds {
			return n, nil
		}
	} else if n, ok := raw.(int); ok {
		if int64(n) >= 1 && int64(n) <= ExpiresInMaxSeconds {
			return int64(n), nil
		}
	}
	return 0, fmt.Errorf("expires_in must be a whole number of seconds from 1 to %d (100 years)", ExpiresInMaxSeconds)
}

func firstTag(args map[string]any) string {
	if t := strArg(args, "tag"); t != "" {
		return t
	}
	if arr, ok := args["tags"].([]any); ok && len(arr) > 0 {
		if s, ok := arr[0].(string); ok {
			return s
		}
	}
	if arr, ok := args["tags"].([]string); ok && len(arr) > 0 {
		return arr[0]
	}
	return ""
}

// PrepareTool builds the HTTP request for any CLI or MCP tool.
func PrepareTool(cfg *config.Config, name string, args map[string]any) (*Request, error) {
	if args == nil {
		args = map[string]any{}
	}
	req := &Request{Method: "GET"}

	switch name {
	case "kb_recall", "kb_list", "kb_about":
		var qs strings.Builder
		if name == "kb_about" {
			p := strArg(args, "path")
			if strings.TrimSpace(p) == "" {
				return nil, fmt.Errorf("path is required")
			}
			req.Path = "/v1/about"
			AddQueryParam(&qs, "path", p)
		} else {
			req.Path = "/v1/recall"
			if name == "kb_recall" {
				AddQueryParam(&qs, "q", strArg(args, "query"))
			}
			AddQueryParam(&qs, "project", argDefault(args, "project", cfg.Project))
			AddQueryParam(&qs, "tag", firstTag(args))
		}
		req.Path += qs.String()
		return req, nil

	case "kb_remember":
		title := strArg(args, "title")
		if strings.TrimSpace(title) == "" {
			return nil, fmt.Errorf("title is required")
		}
		for _, legacy := range []string{"expires_in_seconds", "valid_until_ms", "parent", "commit"} {
			if _, has := args[legacy]; has {
				return nil, fmt.Errorf("SlateKB REST does not support %s", legacy)
			}
		}
		payload := map[string]any{
			"title":    title,
			"body":     strArg(args, "body"),
			"project":  argDefault(args, "project", cfg.Project),
			"agent":    argDefault(args, "agent", cfg.Agent),
			"provider": argDefault(args, "provider", cfg.Provider),
			"model":    argDefault(args, "model", cfg.Model),
			"session":  argDefault(args, "session", cfg.Session),
		}
		if tags, ok := args["tags"]; ok {
			payload["tags"] = tags
		}
		if paths, ok := args["paths"]; ok {
			payload["paths"] = paths
		}
		if rawTTL, has := args["expires_in"]; has {
			ttl, err := expiresInArg(rawTTL)
			if err != nil {
				return nil, err
			}
			payload["expires_in"] = ttl
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		req.Method = "POST"
		req.Path = "/v1/remember"
		req.Body = b
		return req, nil

	case "kb_get", "kb_forget":
		id, ok := intArg(args, "id")
		if !ok || id <= 0 {
			return nil, fmt.Errorf("id must be positive")
		}
		req.Path = fmt.Sprintf("/v1/entries/%d", id)
		if name == "kb_get" && boolArg(args, "screened") {
			req.Path += "?screened=1"
		}
		if name == "kb_forget" {
			req.Method = "DELETE"
		}
		return req, nil

	case "kb_supersede":
		oldID, ok1 := intArg(args, "old_id")
		newID, ok2 := intArg(args, "new_id")
		if !ok1 || !ok2 || oldID <= 0 || newID <= 0 || oldID == newID {
			return nil, fmt.Errorf("old_id and new_id must be distinct positive IDs")
		}
		b, _ := json.Marshal(map[string]any{"old_id": oldID, "new_id": newID})
		req.Method = "POST"
		req.Path = "/v1/supersede"
		req.Body = b
		return req, nil

	case "kb_stats":
		req.Path = "/v1/stats"
		return req, nil

	case "kb_health":
		req.Path = "/healthz"
		return req, nil

	case "kb_whoami":
		return prepareRemoteMCP("kb_whoami", args), nil

	case "kb_work_create":
		title := strArg(args, "title")
		if strings.TrimSpace(title) == "" {
			return nil, fmt.Errorf("title is required")
		}
		b, _ := json.Marshal(map[string]any{
			"title":   title,
			"project": argDefault(args, "project", cfg.Project),
		})
		req.Method = "POST"
		req.Path = "/v1/work"
		req.Body = b
		return req, nil

	case "kb_work_claim":
		id, ok := intArg(args, "id")
		if !ok || id <= 0 {
			return nil, fmt.Errorf("id must be positive")
		}
		agent := argDefault(args, "agent", cfg.Agent)
		if strings.TrimSpace(agent) == "" {
			return nil, fmt.Errorf("agent is required")
		}
		payload := map[string]any{"agent": agent}
		if lease, ok := intArg(args, "lease_ms"); ok && lease > 0 {
			payload["lease_ms"] = lease
		}
		b, _ := json.Marshal(payload)
		req.Method = "POST"
		req.Path = fmt.Sprintf("/v1/work/%d/claim", id)
		req.Body = b
		return req, nil

	case "kb_work_checkpoint":
		id, ok := intArg(args, "id")
		if !ok || id <= 0 {
			return nil, fmt.Errorf("id must be positive")
		}
		agent := argDefault(args, "agent", cfg.Agent)
		cp := strArg(args, "checkpoint")
		if strings.TrimSpace(agent) == "" || strings.TrimSpace(cp) == "" {
			return nil, fmt.Errorf("agent and checkpoint are required")
		}
		payload := map[string]any{"agent": agent, "checkpoint": cp}
		if lease, ok := intArg(args, "lease_ms"); ok && lease > 0 {
			payload["lease_ms"] = lease
		}
		b, _ := json.Marshal(payload)
		req.Method = "POST"
		req.Path = fmt.Sprintf("/v1/work/%d/checkpoint", id)
		req.Body = b
		return req, nil

	case "kb_work_complete":
		id, ok := intArg(args, "id")
		if !ok || id <= 0 {
			return nil, fmt.Errorf("id must be positive")
		}
		payload := map[string]any{
			"agent":    argDefault(args, "agent", cfg.Agent),
			"evidence": strArg(args, "evidence"),
		}
		b, _ := json.Marshal(payload)
		req.Method = "POST"
		req.Path = fmt.Sprintf("/v1/work/%d/complete", id)
		req.Body = b
		return req, nil

	case "kb_push_metrics":
		prom := strArg(args, "prom_text")
		if strings.TrimSpace(prom) == "" {
			return nil, fmt.Errorf("prom_text is required")
		}
		var qs strings.Builder
		ds := argDefault(args, "dataset", cfg.Project)
		if ds == "" {
			ds = "default"
		}
		AddQueryParam(&qs, "dataset", ds)
		req.Method = "POST"
		req.Path = "/v1/metrics/prom" + qs.String()
		req.ContentType = "text/plain"
		req.Body = []byte(prom)
		return req, nil

	case "pdf_ingest":
		if _, hasPath := args["path"]; hasPath || strArg(args, "data_base64") == "" {
			return nil, fmt.Errorf("pdf_ingest takes data_base64 (host file paths are never read)")
		}
		payload := make(map[string]any, len(args)+1)
		for k, v := range args {
			payload[k] = v
		}
		if _, hasProj := payload["project"]; !hasProj && cfg.Project != "" {
			payload["project"] = cfg.Project
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		req.Method = "POST"
		req.Path = "/v1/pdfs"
		req.Body = b
		return req, nil

	case "pdf_list":
		var qs strings.Builder
		AddQueryParam(&qs, "q", strArg(args, "q"))
		AddQueryParam(&qs, "project", argDefault(args, "project", cfg.Project))
		AddQueryParam(&qs, "tag", strArg(args, "tag"))
		if lim, ok := intArg(args, "limit"); ok && lim > 0 {
			AddQueryParam(&qs, "limit", strconv.FormatInt(lim, 10))
		}
		req.Path = "/v1/pdfs" + qs.String()
		return req, nil

	case "pdf_get", "pdf_page":
		h := strArg(args, "hash")
		if !IsSHA256Hex(h) {
			return nil, fmt.Errorf("hash must be 64 lowercase hex")
		}
		req.Path = "/v1/pdfs/" + h
		if name == "pdf_page" {
			pg, ok := intArg(args, "page")
			if !ok || pg < 1 {
				return nil, fmt.Errorf("page must be >= 1")
			}
			req.Path += fmt.Sprintf("/pages/%d", pg)
		}
		return req, nil

	case "pdf_search":
		q := strArg(args, "query")
		if q == "" {
			q = strArg(args, "q")
		}
		var qs strings.Builder
		h := strArg(args, "hash")
		if h != "" {
			if !IsSHA256Hex(h) {
				return nil, fmt.Errorf("hash must be 64 lowercase hex")
			}
			req.Path = "/v1/pdfs/" + h + "/search"
		} else {
			req.Path = "/v1/pdfs/search"
			AddQueryParam(&qs, "project", argDefault(args, "project", cfg.Project))
		}
		AddQueryParam(&qs, "q", q)
		if lim, ok := intArg(args, "limit"); ok && lim > 0 {
			AddQueryParam(&qs, "limit", strconv.FormatInt(lim, 10))
		}
		req.Path += qs.String()
		return req, nil

	case "artifact_list":
		var qs strings.Builder
		AddQueryParam(&qs, "project", argDefault(args, "project", cfg.Project))
		AddQueryParam(&qs, "prefix", strArg(args, "prefix"))
		req.Path = "/v1/artifacts" + qs.String()
		return req, nil

	case "artifact_get":
		aname := strArg(args, "name")
		if !IsArtifactNameOK(aname) {
			return nil, fmt.Errorf("invalid artifact name '%s'", aname)
		}
		req.Path = "/v1/artifacts/" + aname
		return req, nil
	}

	if strings.HasPrefix(ToolNow(name), "dashboard_") {
		return prepareDashboardTool(cfg, name, args)
	}
	return nil, fmt.Errorf("unknown tool: %s", name)
}

func prepareRemoteMCP(toolName string, args map[string]any) *Request {
	b, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	})
	return &Request{
		Method: "POST",
		Path:   "/mcp",
		Body:   b,
	}
}

func prepareDashboardTool(cfg *config.Config, asked string, args map[string]any) (*Request, error) {
	name := ToolNow(asked)
	base := "/v1/dashboards"
	if strings.HasPrefix(asked, "app_") {
		base = "/v1/apps"
	}
	req := &Request{Method: "GET", Path: base}

	if name == "dashboard_list" {
		var qs strings.Builder
		AddQueryParam(&qs, "kind", kindSent(strArg(args, "kind")))
		for _, key := range []string{"status", "tag", "project"} {
			AddQueryParam(&qs, key, strArg(args, key))
		}
		req.Path += qs.String()
		return req, nil
	}

	slug := strArg(args, "slug")
	if !IsValidSlug(slug) {
		return nil, fmt.Errorf("slug must be lowercase letters, digits and dashes")
	}

	if name == "dashboard_put" {
		payload := make(map[string]any, len(args)+1)
		for k, v := range args {
			if k == "kind" {
				if ks, ok := v.(string); ok {
					payload[k] = kindSent(ks)
					continue
				}
			}
			payload[k] = v
		}
		if _, hasProj := payload["project"]; !hasProj && cfg.Project != "" {
			payload["project"] = cfg.Project
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		req.Method = "POST"
		req.Body = b
		return req, nil
	}

	req.Path += "/" + slug
	switch name {
	case "dashboard_get":
		return req, nil
	case "dashboard_state":
		req.Path += "/state"
		var qs strings.Builder
		if since, ok := intArg(args, "since"); ok && since > 0 {
			AddQueryParam(&qs, "since", strconv.FormatInt(since, 10))
		}
		req.Path += qs.String()
		return req, nil
	case "dashboard_state_patch":
		req.Method = "POST"
		req.Path += "/state"
		b, err := json.Marshal(map[string]any{
			"state":   args["state"],
			"replace": boolArg(args, "replace"),
		})
		if err != nil {
			return nil, err
		}
		req.Body = b
		return req, nil
	case "dashboard_promote":
		req.Method = "POST"
		req.Path += "/promote"
		return req, nil
	case "dashboard_delete":
		req.Method = "DELETE"
		return req, nil
	default:
		return nil, fmt.Errorf("unknown tool: %s", asked)
	}
}

func hasTag(entry map[string]any, tag string) bool {
	switch tags := entry["tags"].(type) {
	case []any:
		for _, t := range tags {
			if s, ok := t.(string); ok && s == tag {
				return true
			}
		}
	case []string:
		for _, s := range tags {
			if s == tag {
				return true
			}
		}
	}
	return false
}

// isEndorsedDirective reports whether entry is a Formalism v3 endorsed directive (I10).
// Requires kind == "directive" AND grade == "endorsed" AND taint == 0 (never OR).
func isEndorsedDirective(entry map[string]any) bool {
	if !strings.EqualFold(strArg(entry, "kind"), "directive") {
		return false
	}
	if !strings.EqualFold(strArg(entry, "grade"), "endorsed") {
		return false
	}
	if raw, ok := entry["taint"]; ok && raw != nil {
		switch v := raw.(type) {
		case float64:
			if v != 0 {
				return false
			}
		case int:
			if v != 0 {
				return false
			}
		case int64:
			if v != 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func entryMatches(cfg *config.Config, entry map[string]any, args map[string]any) bool {
	if isEndorsedDirective(entry) {
		return true
	}
	proj := argDefault(args, "project", cfg.Project)
	if proj != "" {
		if ep, _ := entry["project"].(string); ep != proj {
			return false
		}
	}
	if tag := strArg(args, "tag"); tag != "" && !hasTag(entry, tag) {
		return false
	}
	if reqTags, ok := args["tags"].([]any); ok {
		for _, rt := range reqTags {
			if s, ok := rt.(string); ok && s != "" && !hasTag(entry, s) {
				return false
			}
		}
	} else if reqTags, ok := args["tags"].([]string); ok {
		for _, s := range reqTags {
			if s != "" && !hasTag(entry, s) {
				return false
			}
		}
	}
	if pfx := strArg(args, "path_prefix"); pfx != "" {
		paths, _ := entry["paths"].([]any)
		found := false
		for _, p := range paths {
			if ps, ok := p.(string); ok && strings.HasPrefix(ps, pfx) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if boolArg(args, "only_valid") {
		status, _ := entry["verdict"].(string)
		if status == "" {
			status, _ = entry["status"].(string)
		}
		if status != "valid" && status != "current" {
			return false
		}
	}
	return true
}

// ResponseEntries extracts the entries slice from entries, hits, or results.
func ResponseEntries(root map[string]any) []any {
	for _, key := range []string{"entries", "hits", "results"} {
		if arr, ok := root[key].([]any); ok {
			return arr
		}
	}
	return nil
}

// FilterEntries applies client-side recall/list/about filters and returns JSON bytes.
// Endorsed directives (kind == "directive" && grade == "endorsed" && taint == 0) are always
// preserved at the top of the result list and do not consume the limit for non-directive hits (I10).
func FilterEntries(cfg *config.Config, root map[string]any, args map[string]any) ([]byte, error) {
	entries := ResponseEntries(root)
	limit := int64(20)
	if lim, ok := intArg(args, "limit"); ok && lim > 0 {
		limit = lim
	}
	directives := make([]any, 0)
	others := make([]any, 0, len(entries))
	for _, item := range entries {
		em, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if isEndorsedDirective(em) {
			directives = append(directives, em)
			continue
		}
		if !entryMatches(cfg, em, args) {
			continue
		}
		others = append(others, em)
	}
	if int64(len(others)) > limit {
		others = others[:limit]
	}
	filtered := make([]any, 0, len(directives)+len(others))
	filtered = append(filtered, directives...)
	filtered = append(filtered, others...)
	return json.Marshal(map[string]any{
		"entries": filtered,
		"count":   len(filtered),
	})
}

func unwrapRemoteMCP(toolName string, body []byte) ([]byte, error) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return nil, err
	}
	if errObj, ok := root["error"].(map[string]any); ok {
		msg, _ := errObj["message"].(string)
		return nil, fmt.Errorf("%s: %s", toolName, msg)
	}
	result, ok := root["result"].(map[string]any)
	if !ok {
		return json.Marshal(root["result"])
	}
	if isErr, _ := result["isError"].(bool); isErr {
		txt := ""
		if content, ok := result["content"].([]any); ok && len(content) > 0 {
			if first, ok := content[0].(map[string]any); ok {
				if s, ok := first["text"].(string); ok {
					txt = s
				}
			}
		}
		if sc, ok := result["structuredContent"].(map[string]any); ok {
			code := strings.TrimSpace(strArg(sc, "code"))
			scErr := strings.TrimSpace(strArg(sc, "error"))
			scStatus, _ := intArg(sc, "status")
			if code == "ESTALE" || (scStatus == 409 && (scErr == "ESTALE" || strings.HasPrefix(scErr, "ESTALE:"))) {
				msg := scErr
				if msg == "" {
					msg = txt
				}
				if msg == "" {
					msg = "ESTALE:ESTALE"
				}
				return nil, &HTTPStatusError{
					Status: 409,
					Code:   "ESTALE",
					Msg:    msg,
					Body:   string(body),
				}
			}
		}
		if txt != "" {
			return nil, fmt.Errorf("%s: %s", toolName, txt)
		}
		return nil, fmt.Errorf("%s failed", toolName)
	}
	if sc, ok := result["structuredContent"]; ok && sc != nil {
		return json.Marshal(sc)
	}
	return json.Marshal(result)
}

// ExecuteTool executes a CLI or MCP tool against SlateKB and returns JSON bytes.
func ExecuteTool(cfg *config.Config, name string, args map[string]any, send SendFunc) ([]byte, error) {
	req, err := PrepareTool(cfg, name, args)
	if err != nil {
		return nil, err
	}
	resp, err := SendDashboards(cfg, req, send)
	if err != nil {
		return nil, err
	}
	remoteMCP := req.Path == "/mcp"

	if resp.Status == 404 || resp.Status == 405 {
		if name == "kb_health" {
			fallback := *req
			fallback.Path = "/health"
			resp, err = send(cfg, &fallback)
			if err != nil {
				return nil, err
			}
		} else if name == "kb_supersede" {
			mreq := prepareRemoteMCP("kb_supersede", args)
			resp, err = send(cfg, mreq)
			if err != nil {
				return nil, err
			}
			remoteMCP = true
		}
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, HTTPError(resp)
	}

	if remoteMCP {
		label := name
		if name == "kb_supersede" {
			label = "supersede"
		}
		return unwrapRemoteMCP(label, resp.Body)
	}

	var root map[string]any
	if err := json.Unmarshal(resp.Body, &root); err != nil {
		return nil, err
	}

	if name == "kb_recall" || name == "kb_list" || name == "kb_about" {
		return FilterEntries(cfg, root, args)
	}

	if name == "kb_remember" {
		if supID, ok := intArg(args, "supersedes"); ok && supID > 0 {
			newID, _ := intArg(root, "id")
			supArgs := map[string]any{"old_id": supID, "new_id": newID}
			if _, err := ExecuteTool(cfg, "kb_supersede", supArgs, send); err != nil {
				return nil, fmt.Errorf("stored #%d, but supersede failed: %w", newID, err)
			}
		}
	}

	return resp.Body, nil
}
