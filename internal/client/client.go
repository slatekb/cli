package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/internal/version"
)

const DefaultTimeout = 15 * time.Second

// Request represents an HTTP request to a SlateKB server.
type Request struct {
	Method      string
	Path        string
	ContentType string
	Headers     map[string]string
	Body        []byte
	Timeout     time.Duration
}

// Response represents an HTTP response from a SlateKB server.
type Response struct {
	Status  int
	Headers http.Header
	Body    []byte
}

// SendFunc executes an HTTP request against a SlateKB server.
type SendFunc func(cfg *config.Config, req *Request) (*Response, error)

// UserAgent returns the User-Agent header value for every kb request.
func UserAgent() string {
	return "kb/" + version.Version
}

// AddQueryParam appends a URL-encoded query parameter when val is non-empty.
func AddQueryParam(qs *strings.Builder, key, val string) {
	if val == "" {
		return
	}
	if qs.Len() == 0 {
		qs.WriteByte('?')
	} else {
		qs.WriteByte('&')
	}
	qs.WriteString(key)
	qs.WriteByte('=')
	qs.WriteString(url.QueryEscape(val))
}

// Send performs an HTTP request using net/http.
func Send(cfg *config.Config, req *Request) (*Response, error) {
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	httpClient := &http.Client{Timeout: timeout}
	fullURL := strings.TrimRight(cfg.BaseURL, "/") + req.Path
	var bodyReader io.Reader
	if len(req.Body) > 0 {
		bodyReader = bytes.NewReader(req.Body)
	}
	hreq, err := http.NewRequest(req.Method, fullURL, bodyReader)
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("User-Agent", UserAgent())
	if cfg.Token != "" {
		hreq.Header.Set("Authorization", "Bearer "+cfg.Token)
	}
	ct := req.ContentType
	if ct == "" && len(req.Body) > 0 {
		ct = "application/json"
	}
	if ct != "" {
		hreq.Header.Set("Content-Type", ct)
	}
	if cfg.Agent != "" {
		hreq.Header.Set("X-Slatekb-Agent", cfg.Agent)
	}
	if cfg.Provider != "" {
		hreq.Header.Set("X-Slatekb-Provider", cfg.Provider)
	}
	for k, v := range req.Headers {
		hreq.Header.Set(k, v)
	}

	resp, err := httpClient.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &Response{
		Status:  resp.StatusCode,
		Headers: resp.Header,
		Body:    body,
	}, nil
}

// HTTPError formats an HTTP error response, extracting JSON {"error": "..."} when present.
func HTTPError(resp *Response) error {
	var parsed map[string]any
	if err := json.Unmarshal(resp.Body, &parsed); err == nil {
		if msg, ok := parsed["error"].(string); ok && msg != "" {
			return fmt.Errorf("HTTP %d: %s", resp.Status, msg)
		}
	}
	return fmt.Errorf("HTTP %d: %s", resp.Status, string(resp.Body))
}

// SendDashboards sends a request under /v1/dashboards, falling back to /v1/apps if an
// older server replies 404 with {"error":"not found"}.
func SendDashboards(cfg *config.Config, req *Request, send SendFunc) (*Response, error) {
	resp, err := send(cfg, req)
	if err != nil {
		return nil, err
	}
	const now = "/v1/dashboards"
	if resp.Status != 404 || !strings.HasPrefix(req.Path, now) {
		return resp, nil
	}
	var parsed map[string]any
	if err := json.Unmarshal(resp.Body, &parsed); err != nil {
		return resp, nil
	}
	if msg, _ := parsed["error"].(string); msg != "not found" {
		return resp, nil
	}
	fallback := *req
	fallback.Path = "/v1/apps" + req.Path[len(now):]
	return send(cfg, &fallback)
}
