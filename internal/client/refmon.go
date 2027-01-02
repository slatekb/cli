package client

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/pkg/refmon"
)

// RefmonForkRequest is the JSON payload for POST /v1/refmon/fork.
type RefmonForkRequest struct {
	ROSegIDs              []int64  `json:"ro_seg_ids,omitempty"`
	HomeSegID             int64    `json:"home_seg_id"`
	TTLSeconds            int64    `json:"ttl_seconds"`
	FaultBudget           int      `json:"fault_budget"`
	Net                   bool     `json:"net"`
	Taint0                uint8    `json:"taint0"`
	InterlocutorClearance []string `json:"interlocutor_clearance,omitempty"`
	MaxProjectedBits      float64  `json:"max_projected_bits"`
	AllowRawTainted       *bool    `json:"allow_raw_tainted,omitempty"`
	AllowScreenedPull     *bool    `json:"allow_screened_pull,omitempty"`
}

// RefmonForkResponse is the JSON response from POST /v1/refmon/fork.
type RefmonForkResponse struct {
	Token             string   `json:"token"`
	CapID             int64    `json:"cap_id"`
	ParentID          int64    `json:"parent_id,omitempty"`
	HomeSegID         int64    `json:"home_seg_id,omitempty"`
	Compartment       string   `json:"compartment,omitempty"`
	Compartments      []string `json:"compartments,omitempty"`
	TTLSeconds        int64    `json:"ttl_seconds,omitempty"`
	TTL               string   `json:"ttl,omitempty"`
	ExpiresAt         string   `json:"expires_at,omitempty"`
	ExpiresAtMS       int64    `json:"expires_at_ms,omitempty"`
	FaultBudget       int      `json:"fault_budget,omitempty"`
	Budget            int      `json:"budget,omitempty"`
	Net               bool     `json:"net,omitempty"`
	Taint             uint8    `json:"taint,omitempty"`
	Screened          bool     `json:"screened,omitempty"`
	TaintLevel        string   `json:"taint_level,omitempty"`
	AllowRawTainted   *bool    `json:"allow_raw_tainted,omitempty"`
	AllowScreenedPull *bool    `json:"allow_screened_pull,omitempty"`
}

// EffectiveCompartment returns a readable compartment string ("public" when empty).
func (r *RefmonForkResponse) EffectiveCompartment() string {
	if s := strings.TrimSpace(r.Compartment); s != "" {
		return s
	}
	if len(r.Compartments) > 0 {
		return strings.Join(r.Compartments, ",")
	}
	return "public"
}

// EffectiveBudget returns the returned fault budget, falling back to fallback if omitted.
func (r *RefmonForkResponse) EffectiveBudget(fallback int) int {
	if r.FaultBudget > 0 {
		return r.FaultBudget
	}
	if r.Budget > 0 {
		return r.Budget
	}
	return fallback
}

// RefmonFaultRecord is a fixed-template fault entry from GET /v1/refmon/faults.
type RefmonFaultRecord struct {
	Seq         int64    `json:"seq"`
	CapID       int64    `json:"cap_id"`
	Compartment string   `json:"compartment,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Code        string   `json:"code"`
	Suspended   bool     `json:"suspended"`
	Timestamp   string   `json:"timestamp,omitempty"`
	TSMS        int64    `json:"ts_ms,omitempty"`
	CreatedAt   string   `json:"created_at,omitempty"`
}

// EffectiveCompartment formats the fault compartment for display.
func (f RefmonFaultRecord) EffectiveCompartment() string {
	if s := strings.TrimSpace(f.Compartment); s != "" {
		return s
	}
	if len(f.Tags) > 0 {
		return strings.Join(f.Tags, ",")
	}
	return "public"
}

// EffectiveTime formats the fault timestamp for display.
func (f RefmonFaultRecord) EffectiveTime() string {
	if s := strings.TrimSpace(f.Timestamp); s != "" {
		return s
	}
	if s := strings.TrimSpace(f.CreatedAt); s != "" {
		return s
	}
	if f.TSMS > 0 {
		return time.UnixMilli(f.TSMS).UTC().Format(time.RFC3339)
	}
	return "-"
}

// RefmonRevokeRequest is the JSON payload for POST /v1/refmon/revoke.
type RefmonRevokeRequest struct {
	EntryID int64 `json:"entry_id,omitempty"`
	CapID   int64 `json:"cap_id,omitempty"`
}

// RefmonRevokeReport is the JSON response from POST /v1/refmon/revoke.
type RefmonRevokeReport struct {
	RevokedCaps      []int64 `json:"revoked_caps"`
	RevokedEntries   []int64 `json:"revoked_entries"`
	DownstreamReport []int64 `json:"downstream_report"`
	NotifiedReaders  []int64 `json:"notified_readers"`
}

// RefmonMerkleExport is the JSON envelope for local exported Merkle logs
// or GET /v1/refmon/merkle/log responses.
type RefmonMerkleExport struct {
	Head    *refmon.MerkleLogHead `json:"head,omitempty"`
	Rows    []refmon.MerkleLogRow `json:"rows,omitempty"`
	Entries []refmon.MerkleLogRow `json:"entries,omitempty"`
	Log     []refmon.MerkleLogRow `json:"log,omitempty"`
	// Optional flat head fields when head is embedded at top level.
	Count       int64  `json:"count,omitempty"`
	LastSeq     int64  `json:"last_seq,omitempty"`
	Seq         int64  `json:"seq,omitempty"`
	LastRowHash string `json:"last_row_hash,omitempty"`
	MerkleRoot  string `json:"merkle_root,omitempty"`
}

// ParseRefmonDuration parses Go durations (e.g. 30m, 1h, 2h30m) plus day shorthand (e.g. 7d).
func ParseRefmonDuration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("duration cannot be empty")
	}
	if strings.HasSuffix(s, "d") && len(s) > 1 {
		days, err := strconv.ParseInt(s[:len(s)-1], 10, 64)
		if err != nil || days <= 0 {
			return 0, fmt.Errorf("invalid duration %q (use e.g. 30m, 1h, 24h, 7d)", raw)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid duration %q (use e.g. 30m, 1h, 24h, 7d)", raw)
	}
	return d, nil
}

// RefmonFork calls POST /v1/refmon/fork and returns the parsed response plus raw JSON body.
func RefmonFork(cfg *config.Config, reqBody RefmonForkRequest, send SendFunc) (*RefmonForkResponse, []byte, error) {
	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, err
	}
	resp, err := send(cfg, &Request{
		Method: "POST",
		Path:   "/v1/refmon/fork",
		Body:   b,
	})
	if err != nil {
		return nil, nil, err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, nil, HTTPError(resp)
	}
	var out RefmonForkResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, nil, fmt.Errorf("invalid fork response: %w", err)
	}
	if strings.TrimSpace(out.Token) == "" {
		return nil, nil, fmt.Errorf("server fork response missing token")
	}
	return &out, resp.Body, nil
}

// RefmonFaults calls GET /v1/refmon/faults (with optional since query param).
func RefmonFaults(cfg *config.Config, since string, send SendFunc) ([]RefmonFaultRecord, []byte, error) {
	var qs strings.Builder
	AddQueryParam(&qs, "since", strings.TrimSpace(since))
	resp, err := send(cfg, &Request{
		Method: "GET",
		Path:   "/v1/refmon/faults" + qs.String(),
	})
	if err != nil {
		return nil, nil, err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, nil, HTTPError(resp)
	}
	trimmed := strings.TrimSpace(string(resp.Body))
	if trimmed == "" || trimmed == "null" {
		return nil, resp.Body, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []RefmonFaultRecord
		if err := json.Unmarshal(resp.Body, &list); err != nil {
			return nil, nil, fmt.Errorf("invalid faults response: %w", err)
		}
		return list, resp.Body, nil
	}
	var env struct {
		Faults []RefmonFaultRecord `json:"faults"`
	}
	if err := json.Unmarshal(resp.Body, &env); err != nil {
		return nil, nil, fmt.Errorf("invalid faults response: %w", err)
	}
	return env.Faults, resp.Body, nil
}

// RefmonRevoke calls POST /v1/refmon/revoke and returns the RevokeReport plus raw JSON body.
func RefmonRevoke(cfg *config.Config, reqBody RefmonRevokeRequest, send SendFunc) (*RefmonRevokeReport, []byte, error) {
	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, err
	}
	resp, err := send(cfg, &Request{
		Method: "POST",
		Path:   "/v1/refmon/revoke",
		Body:   b,
	})
	if err != nil {
		return nil, nil, err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, nil, HTTPError(resp)
	}
	var out RefmonRevokeReport
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, nil, fmt.Errorf("invalid revoke response: %w", err)
	}
	return &out, resp.Body, nil
}

// ParseMerkleLogJSON parses either a JSON array of rows or an object envelope containing rows and optional head.
func ParseMerkleLogJSON(data []byte) ([]refmon.MerkleLogRow, *refmon.MerkleLogHead, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, nil, fmt.Errorf("empty merkle log")
	}
	if strings.HasPrefix(trimmed, "[") {
		var rows []refmon.MerkleLogRow
		if err := json.Unmarshal(data, &rows); err != nil {
			return nil, nil, fmt.Errorf("invalid merkle log array: %w", err)
		}
		return rows, nil, nil
	}
	var env RefmonMerkleExport
	if err := json.Unmarshal(data, &env); err != nil {
		return nil, nil, fmt.Errorf("invalid merkle log JSON: %w", err)
	}
	rows := env.Rows
	if len(rows) == 0 && len(env.Entries) > 0 {
		rows = env.Entries
	}
	if len(rows) == 0 && len(env.Log) > 0 {
		rows = env.Log
	}
	head := env.Head
	if head == nil && (env.MerkleRoot != "" || env.Count > 0 || env.LastSeq > 0 || env.Seq > 0 || env.LastRowHash != "") {
		head = &refmon.MerkleLogHead{
			Count:       env.Count,
			LastSeq:     env.LastSeq,
			Seq:         env.Seq,
			LastRowHash: env.LastRowHash,
			MerkleRoot:  env.MerkleRoot,
		}
	}
	return rows, head, nil
}

// RefmonMerkleLog fetches GET /v1/refmon/merkle/log.
func RefmonMerkleLog(cfg *config.Config, send SendFunc) ([]refmon.MerkleLogRow, *refmon.MerkleLogHead, error) {
	resp, err := send(cfg, &Request{
		Method: "GET",
		Path:   "/v1/refmon/merkle/log",
	})
	if err != nil {
		return nil, nil, err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, nil, HTTPError(resp)
	}
	return ParseMerkleLogJSON(resp.Body)
}

// RefmonMerkleHead fetches GET /v1/refmon/merkle/head.
func RefmonMerkleHead(cfg *config.Config, send SendFunc) (*refmon.MerkleLogHead, error) {
	resp, err := send(cfg, &Request{
		Method: "GET",
		Path:   "/v1/refmon/merkle/head",
	})
	if err != nil {
		return nil, err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, HTTPError(resp)
	}
	var head refmon.MerkleLogHead
	if err := json.Unmarshal(resp.Body, &head); err != nil {
		return nil, fmt.Errorf("invalid merkle head response: %w", err)
	}
	return &head, nil
}

// RefmonSinkCheckRequest is the JSON payload for POST /v1/refmon/sink/check.
type RefmonSinkCheckRequest struct {
	Tool          string `json:"tool"`
	Target        string `json:"target"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	AllowLoopback bool   `json:"allow_loopback,omitempty"`
}

// RefmonSinkCheckResponse is the JSON response from POST /v1/refmon/sink/check.
type RefmonSinkCheckResponse struct {
	Allowed          bool   `json:"allowed"`
	Protected        bool   `json:"protected"`
	Category         string `json:"category,omitempty"`
	Reason           string `json:"reason,omitempty"`
	CanonicalTarget  string `json:"canonical_target,omitempty"`
	RequiresApproval bool   `json:"requires_approval"`
	TaintLevel       string `json:"taint_level,omitempty"`
	ApprovedByToken  bool   `json:"approved_by_token,omitempty"`
}

// RefmonSinkCheck calls POST /v1/refmon/sink/check and returns the parsed decision plus raw JSON body.
func RefmonSinkCheck(cfg *config.Config, reqBody RefmonSinkCheckRequest, send SendFunc) (*RefmonSinkCheckResponse, []byte, error) {
	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, err
	}
	resp, err := send(cfg, &Request{
		Method: "POST",
		Path:   "/v1/refmon/sink/check",
		Body:   b,
	})
	if err != nil {
		return nil, nil, err
	}
	if resp.Status == 403 {
		var dec RefmonSinkCheckResponse
		if json.Unmarshal(resp.Body, &dec) == nil && !dec.Allowed && (dec.RequiresApproval || dec.Protected || dec.Category != "") {
			return &dec, resp.Body, nil
		}
		return nil, nil, HTTPError(resp)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, nil, HTTPError(resp)
	}
	var out RefmonSinkCheckResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, nil, fmt.Errorf("invalid sink check response: %w", err)
	}
	return &out, resp.Body, nil
}

// RefmonSinkApproveRequest is the JSON payload for POST /v1/refmon/sink/approve.
type RefmonSinkApproveRequest struct {
	CapID         int64  `json:"cap_id"`
	Tool          string `json:"tool"`
	Target        string `json:"target"`
	ContentSHA256 string `json:"content_sha256"`
	TTLSeconds    int64  `json:"ttl_seconds,omitempty"`
}

// RefmonSinkApproveResponse is the JSON response from POST /v1/refmon/sink/approve.
type RefmonSinkApproveResponse struct {
	Approved      bool   `json:"approved"`
	ApprovalID    int64  `json:"approval_id"`
	CapID         int64  `json:"cap_id"`
	RootID        int64  `json:"root_id"`
	Tool          string `json:"tool"`
	Target        string `json:"target"`
	Category      string `json:"category"`
	ContentSHA256 string `json:"content_sha256"`
	ApprovedBy    string `json:"approved_by"`
	ExpiresMs     int64  `json:"expires_ms"`
	CreatedMs     int64  `json:"created_ms"`
}

// RefmonSinkApprove calls POST /v1/refmon/sink/approve (admin-only control plane)
// to grant a single-use, content-hash-bound approval for a protected sink call.
func RefmonSinkApprove(cfg *config.Config, reqBody RefmonSinkApproveRequest, send SendFunc) (*RefmonSinkApproveResponse, []byte, error) {
	b, err := json.Marshal(reqBody)
	if err != nil {
		return nil, nil, err
	}
	resp, err := send(cfg, &Request{
		Method: "POST",
		Path:   "/v1/refmon/sink/approve",
		Body:   b,
	})
	if err != nil {
		return nil, nil, err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return nil, nil, HTTPError(resp)
	}
	var out RefmonSinkApproveResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, nil, fmt.Errorf("invalid sink approve response: %w", err)
	}
	return &out, resp.Body, nil
}
