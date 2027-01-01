package refmon

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// MerkleLogDomain is the canonical domain tag for Formalism v3 audit log row hashes.
const MerkleLogDomain = "slatekb.merkle_log.v3"

// FlexString unmarshals either a JSON string or a JSON number into a string.
type FlexString string

func (f *FlexString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		*f = FlexString(s)
		return nil
	}
	var num json.Number
	if err := json.Unmarshal(data, &num); err == nil {
		*f = FlexString(num.String())
		return nil
	}
	return fmt.Errorf("expected string or number, got %s", trimmed)
}

func (f FlexString) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(f))
}

// MerkleLogRow represents a single append-only hash-chained audit row.
type MerkleLogRow struct {
	Seq           int64      `json:"seq"`
	TSMS          int64      `json:"ts_ms"`
	EventKind     string     `json:"event_kind"`
	Principal     string     `json:"principal"`
	TargetID      FlexString `json:"target_id"`
	DetailJSON    string     `json:"detail_json"`
	ContentSHA256 string     `json:"content_sha256"`
	PrevHash      string     `json:"prev_hash"`
	RowHash       string     `json:"row_hash"`
}

// MerkleLogHead represents the signed/published Merkle head of the audit log.
type MerkleLogHead struct {
	Count       int64  `json:"count"`
	LastSeq     int64  `json:"last_seq,omitempty"`
	Seq         int64  `json:"seq,omitempty"`
	LastRowHash string `json:"last_row_hash,omitempty"`
	MerkleRoot  string `json:"merkle_root"`
	Tenant      string `json:"tenant,omitempty"`
}

// EffectiveLastSeq returns LastSeq when set, otherwise Seq.
func (h MerkleLogHead) EffectiveLastSeq() int64 {
	if h.LastSeq > 0 {
		return h.LastSeq
	}
	return h.Seq
}

// MerklePin stores a client-pinned Merkle log checkpoint for rollback and
// equivocation detection across verifications.
type MerklePin struct {
	TreeSize    int64  `json:"tree_size"`
	MerkleRoot  string `json:"merkle_root"`
	LastRowHash string `json:"last_row_hash,omitempty"`
	VerifiedAt  int64  `json:"verified_at"`
}

// MerkleVerifyResult summarizes local verification of a hash-chained Merkle log.
type MerkleVerifyResult struct {
	OK           bool   `json:"ok"`
	RowsVerified int    `json:"rows_verified"`
	FirstSeq     int64  `json:"first_seq,omitempty"`
	LastSeq      int64  `json:"last_seq,omitempty"`
	ComputedRoot string `json:"computed_root"`
	ExpectedRoot string `json:"expected_root,omitempty"`
	PinStatus    string `json:"pin_status,omitempty"`
	PinnedSize   int64  `json:"pinned_size,omitempty"`
	PinnedRoot   string `json:"pinned_root,omitempty"`
	Error        string `json:"error,omitempty"`
}

// ComputeMerkleLogRowHash deterministically hashes one audit log row using
// NewCanonicalWriter("slatekb.merkle_log.v3") over:
// (prev_hash, seq, ts_ms, event_kind, principal, target_id, detail_json, content_sha256).
func ComputeMerkleLogRowHash(r MerkleLogRow) [32]byte {
	w := NewCanonicalWriter(MerkleLogDomain)
	w.WriteString(r.PrevHash)
	w.WriteI64(r.Seq)
	w.WriteI64(r.TSMS)
	w.WriteString(r.EventKind)
	w.WriteString(r.Principal)
	w.WriteString(string(r.TargetID))
	w.WriteString(r.DetailJSON)
	w.WriteString(r.ContentSHA256)
	return w.Sum256()
}

// ComputeMerkleLogRowHashHex returns the lowercase hex digest of ComputeMerkleLogRowHash.
func ComputeMerkleLogRowHashHex(r MerkleLogRow) string {
	sum := ComputeMerkleLogRowHash(r)
	return hex.EncodeToString(sum[:])
}

func isGenesisPrevHash(h string) bool {
	s := strings.ToLower(strings.TrimSpace(h))
	return s == "" || s == strings.Repeat("0", 64)
}

// VerifyMerkleLog independently recomputes every row_hash, validates strict
// sequence continuity (1..N) and prev_hash chaining, and checks the RFC 6962
// Merkle tree root against head (when head != nil).
func VerifyMerkleLog(rows []MerkleLogRow, head *MerkleLogHead) (*MerkleVerifyResult, error) {
	res, _, err := verifyMerkleLogInternal(rows, head)
	return res, err
}

// VerifyMerkleLogWithPin runs full VerifyMerkleLog and, when pin is supplied,
// checks append-only prefix consistency against the pinned tree size, RFC 6962
// prefix Merkle root, and pinned last row hash to detect rollback/equivocation.
func VerifyMerkleLogWithPin(rows []MerkleLogRow, head *MerkleLogHead, pin *MerklePin) (*MerkleVerifyResult, error) {
	res, leaves, err := verifyMerkleLogInternal(rows, head)
	if err != nil {
		if pin != nil && pin.TreeSize > 0 {
			res.PinnedSize = pin.TreeSize
			res.PinnedRoot = strings.ToLower(strings.TrimSpace(pin.MerkleRoot))
		}
		return res, err
	}
	if pin == nil {
		res.PinStatus = "unpinned"
		return res, nil
	}
	wantPinRoot := strings.ToLower(strings.TrimSpace(pin.MerkleRoot))
	if pin.TreeSize <= 0 {
		if wantPinRoot == "" {
			res.PinStatus = "created"
			res.PinnedSize = int64(len(rows))
			res.PinnedRoot = res.ComputedRoot
			return res, nil
		}
		res.PinnedSize = 0
		res.PinnedRoot = wantPinRoot
		if len(rows) == 0 {
			if res.ComputedRoot != wantPinRoot {
				res.OK = false
				res.PinStatus = "mismatch"
				msg := fmt.Sprintf("rollback/equivocation detected at pinned size 0: prefix merkle root mismatch (pinned %s, observed %s)", wantPinRoot, res.ComputedRoot)
				res.Error = msg
				return res, fmt.Errorf("%s", msg)
			}
			res.PinStatus = "matched"
			return res, nil
		}
		res.PinStatus = "advanced"
		return res, nil
	}

	res.PinnedSize = pin.TreeSize
	res.PinnedRoot = wantPinRoot

	if int64(len(rows)) < pin.TreeSize {
		res.OK = false
		res.PinStatus = "mismatch"
		msg := fmt.Sprintf("rollback/truncation detected: log shrank from pinned size %d to %d", pin.TreeSize, len(rows))
		res.Error = msg
		return res, fmt.Errorf("%s", msg)
	}

	prefixRoot := ComputeMerkleRoot(leaves[:pin.TreeSize])
	prefixHex := hex.EncodeToString(prefixRoot[:])
	if wantPinRoot == "" || prefixHex != wantPinRoot {
		res.OK = false
		res.PinStatus = "mismatch"
		msg := fmt.Sprintf("rollback/equivocation detected at pinned size %d: prefix merkle root mismatch (pinned %s, observed %s)", pin.TreeSize, wantPinRoot, prefixHex)
		res.Error = msg
		return res, fmt.Errorf("%s", msg)
	}

	wantLastHash := strings.ToLower(strings.TrimSpace(pin.LastRowHash))
	if wantLastHash != "" {
		obsLastHash := strings.ToLower(strings.TrimSpace(rows[pin.TreeSize-1].RowHash))
		if obsLastHash != wantLastHash {
			res.OK = false
			res.PinStatus = "mismatch"
			msg := fmt.Sprintf("rollback/equivocation detected at pinned size %d: prefix last_row_hash mismatch (pinned %s, observed %s)", pin.TreeSize, wantLastHash, obsLastHash)
			res.Error = msg
			return res, fmt.Errorf("%s", msg)
		}
	}

	if int64(len(rows)) == pin.TreeSize {
		res.PinStatus = "matched"
	} else {
		res.PinStatus = "advanced"
	}
	return res, nil
}

func verifyMerkleLogInternal(rows []MerkleLogRow, head *MerkleLogHead) (*MerkleVerifyResult, [][32]byte, error) {
	res := &MerkleVerifyResult{}
	if head != nil {
		res.ExpectedRoot = strings.ToLower(strings.TrimSpace(head.MerkleRoot))
	}

	leaves := make([][32]byte, 0, len(rows))
	var prevHex string
	for i, r := range rows {
		wantSeq := int64(i + 1)
		if r.Seq != wantSeq {
			msg := fmt.Sprintf("row %d: sequence gap or deletion detected (got seq=%d, expected seq=%d)", i, r.Seq, wantSeq)
			res.Error = msg
			return res, nil, fmt.Errorf("%s", msg)
		}
		if i == 0 {
			if !isGenesisPrevHash(r.PrevHash) {
				msg := fmt.Sprintf("seq %d: invalid genesis prev_hash %q (possible deleted prefix rows)", r.Seq, r.PrevHash)
				res.Error = msg
				return res, nil, fmt.Errorf("%s", msg)
			}
		} else {
			if strings.ToLower(strings.TrimSpace(r.PrevHash)) != prevHex {
				msg := fmt.Sprintf("seq %d: prev_hash mismatch (got %q, expected %q)", r.Seq, r.PrevHash, prevHex)
				res.Error = msg
				return res, nil, fmt.Errorf("%s", msg)
			}
		}

		computed := ComputeMerkleLogRowHash(r)
		computedHex := hex.EncodeToString(computed[:])
		declaredHex := strings.ToLower(strings.TrimSpace(r.RowHash))
		if declaredHex != computedHex {
			msg := fmt.Sprintf("seq %d: row_hash mismatch (tampered row: declared %q, computed %q)", r.Seq, r.RowHash, computedHex)
			res.Error = msg
			return res, nil, fmt.Errorf("%s", msg)
		}
		prevHex = computedHex
		leaves = append(leaves, computed)
	}

	root := ComputeMerkleRoot(leaves)
	rootHex := hex.EncodeToString(root[:])
	res.RowsVerified = len(rows)
	res.ComputedRoot = rootHex
	if len(rows) > 0 {
		res.FirstSeq = rows[0].Seq
		res.LastSeq = rows[len(rows)-1].Seq
	}

	if head != nil {
		if head.Count != int64(len(rows)) && (head.Count > 0 || len(rows) > 0) {
			msg := fmt.Sprintf("merkle head count mismatch (head reports %d rows, log contains %d)", head.Count, len(rows))
			res.Error = msg
			return res, nil, fmt.Errorf("%s", msg)
		}
		if lastSeq := head.EffectiveLastSeq(); lastSeq != res.LastSeq && (lastSeq > 0 || res.LastSeq > 0) {
			msg := fmt.Sprintf("merkle head last_seq mismatch (head reports %d, log ends at %d)", lastSeq, res.LastSeq)
			res.Error = msg
			return res, nil, fmt.Errorf("%s", msg)
		}
		if lastHash := strings.ToLower(strings.TrimSpace(head.LastRowHash)); lastHash != "" && lastHash != prevHex {
			msg := fmt.Sprintf("merkle head last_row_hash mismatch (head %q, log %q)", head.LastRowHash, prevHex)
			res.Error = msg
			return res, nil, fmt.Errorf("%s", msg)
		}
		wantRoot := strings.ToLower(strings.TrimSpace(head.MerkleRoot))
		if wantRoot == "" {
			msg := "merkle head missing merkle_root"
			res.Error = msg
			return res, nil, fmt.Errorf("%s", msg)
		}
		if wantRoot != rootHex {
			msg := fmt.Sprintf("merkle root mismatch (head %q, computed %q)", head.MerkleRoot, rootHex)
			res.Error = msg
			return res, nil, fmt.Errorf("%s", msg)
		}
	}

	res.OK = true
	return res, leaves, nil
}

// ParseTargetID parses an optional string/int target ID for convenience.
func ParseTargetID(s FlexString) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(string(s)), 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
