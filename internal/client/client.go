package client

import (
	"bytes"
	"encoding/json"
	"errors"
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

// HTTPStatusError represents a non-2xx HTTP response from the SlateKB server.
type HTTPStatusError struct {
	Status int
	Code   string
	Msg    string
	Body   string
}

func (e *HTTPStatusError) Error() string {
	if e.Msg != "" {
		return fmt.Sprintf("HTTP %d: %s", e.Status, e.Msg)
	}
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Body)
}

// IsStale reports whether this HTTP error represents a Formalism v3 ESTALE
// capability shootdown (HTTP 409 with Code == "ESTALE" or Msg prefixed with "ESTALE:").
func (e *HTTPStatusError) IsStale() bool {
	if e == nil || e.Status != http.StatusConflict {
		return false
	}
	if strings.TrimSpace(e.Code) == "ESTALE" {
		return true
	}
	msg := strings.TrimSpace(e.Msg)
	return msg == "ESTALE" || strings.HasPrefix(msg, "ESTALE:")
}

// IsStaleError reports whether err (or any wrapped error) is an HTTP 409 ESTALE error.
func IsStaleError(err error) bool {
	var httpErr *HTTPStatusError
	if errors.As(err, &httpErr) {
		return httpErr.IsStale()
	}
	return false
}

// HTTPError formats an HTTP error response, extracting JSON {"error": "...", "code": "..."} when present.
func HTTPError(resp *Response) error {
	httpErr := &HTTPStatusError{
		Status: resp.Status,
		Body:   string(resp.Body),
	}
	var parsed map[string]any
	if err := json.Unmarshal(resp.Body, &parsed); err == nil {
		if msg, ok := parsed["error"].(string); ok && msg != "" {
			httpErr.Msg = msg
		}
		if code, ok := parsed["code"].(string); ok && code != "" {
			httpErr.Code = code
		}
	}
	return httpErr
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
