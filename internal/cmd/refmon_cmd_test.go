package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/pkg/refmon"
)

func buildValidMerkleLog(n int) ([]refmon.MerkleLogRow, refmon.MerkleLogHead) {
	rows := make([]refmon.MerkleLogRow, 0, n)
	leaves := make([][32]byte, 0, n)
	prevHash := strings.Repeat("0", 64)
	for i := 1; i <= n; i++ {
		r := refmon.MerkleLogRow{
			Seq:           int64(i),
			TSMS:          1798790000000 + int64(i)*1000,
			EventKind:     "write",
			Principal:     "cap:1",
			TargetID:      refmon.FlexString("100"),
			DetailJSON:    `{"segment_id":2,"kind":"note"}`,
			ContentSHA256: strings.Repeat("a", 64),
			PrevHash:      prevHash,
		}
		h := refmon.ComputeMerkleLogRowHash(r)
		r.RowHash = hex.EncodeToString(h[:])
		prevHash = r.RowHash
		rows = append(rows, r)
		leaves = append(leaves, h)
	}
	root := refmon.ComputeMerkleRoot(leaves)
	head := refmon.MerkleLogHead{
		Count:       int64(len(rows)),
		LastSeq:     int64(len(rows)),
		LastRowHash: prevHash,
		MerkleRoot:  hex.EncodeToString(root[:]),
	}
	return rows, head
}

func TestRefmonCLICommandsEndToEnd(t *testing.T) {
	rows, head := buildValidMerkleLog(4)
	var gotForkReq client.RefmonForkRequest
	var gotFaultsSince string
	var gotRevokeReq client.RefmonRevokeRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "POST" && r.URL.Path == "/v1/refmon/fork":
			if err := json.NewDecoder(r.Body).Decode(&gotForkReq); err != nil {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(client.RefmonForkResponse{
				Token:       "skb_child_cap_token_123456",
				CapID:       42,
				HomeSegID:   gotForkReq.HomeSegID,
				Compartment: "w,proj-a",
				TTLSeconds:  gotForkReq.TTLSeconds,
				FaultBudget: gotForkReq.FaultBudget,
			})
		case r.Method == "GET" && r.URL.Path == "/v1/refmon/faults":
			gotFaultsSince = r.URL.Query().Get("since")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"faults": []client.RefmonFaultRecord{
					{
						Seq:         1,
						CapID:       42,
						Compartment: "w,proj-a",
						Code:        "ENOMAP",
						Suspended:   false,
						Timestamp:   "2027-01-01T12:00:00Z",
					},
					{
						Seq:         2,
						CapID:       42,
						Compartment: "w,proj-a",
						Code:        "EBUDGET",
						Suspended:   true,
						TSMS:        1798804860000,
					},
				},
			})
		case r.Method == "POST" && r.URL.Path == "/v1/refmon/revoke":
			if err := json.NewDecoder(r.Body).Decode(&gotRevokeReq); err != nil {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(client.RefmonRevokeReport{
				RevokedCaps:      []int64{42, 43},
				RevokedEntries:   []int64{101, 102, 103},
				DownstreamReport: []int64{205},
				NotifiedReaders:  []int64{7, 9},
			})
		case r.Method == "GET" && r.URL.Path == "/v1/refmon/merkle/log":
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": rows})
		case r.Method == "GET" && r.URL.Path == "/v1/refmon/merkle/head":
			_ = json.NewEncoder(w).Encode(head)
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer srv.Close()

	t.Setenv("SLATEKB_URL", srv.URL)
	t.Setenv("SLATEKB_TOKEN", testKey)

	var stdout, stderr bytes.Buffer

	// 1. kb fork default shell-eval output.
	code := Execute([]string{
		"kb", "fork",
		"--ro", "1,3",
		"--rw", "2",
		"--ttl", "2h",
		"--fault-budget", "7",
		"--tainted",
		"--clearance", "w,proj-a",
		"--max-bits", "6.5",
	}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb fork code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if stdout.String() != "export SLATEKB_TOKEN=skb_child_cap_token_123456\n" {
		t.Fatalf("unexpected fork stdout: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "# cap_id=42 compartment=w,proj-a ttl=2h0m0s budget=7") {
		t.Fatalf("unexpected fork stderr comment: %q", stderr.String())
	}
	if gotForkReq.HomeSegID != 2 || len(gotForkReq.ROSegIDs) != 2 || gotForkReq.ROSegIDs[0] != 1 || gotForkReq.ROSegIDs[1] != 3 ||
		gotForkReq.TTLSeconds != 7200 || gotForkReq.FaultBudget != 7 || gotForkReq.Taint0 != 1 || gotForkReq.MaxProjectedBits != 6.5 {
		t.Fatalf("unexpected fork request payload: %+v", gotForkReq)
	}

	// 1b. kb fork --json output.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "fork", "--rw", "2", "--net", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 || !strings.Contains(stdout.String(), `"cap_id":42`) || stderr.Len() != 0 {
		t.Fatalf("kb fork --json code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// 2. kb faults table output + --since normalization.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "faults", "--since", "1h"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb faults code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotFaultsSince != "1h" {
		t.Fatalf("expected since=1h, got %q", gotFaultsSince)
	}
	for _, want := range []string{"SEQ", "CAP_ID", "COMPARTMENT", "CODE", "SUSPENDED", "TIME", "ENOMAP", "EBUDGET", "w,proj-a"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("faults table missing %q:\n%s", want, stdout.String())
		}
	}

	// 3. kb revoke --cap.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "revoke", "--cap", "42"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb revoke code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotRevokeReq.CapID != 42 || gotRevokeReq.EntryID != 0 {
		t.Fatalf("unexpected revoke payload: %+v", gotRevokeReq)
	}
	for _, want := range []string{"revoked_caps:", "42, 43", "revoked_entries:", "101, 102, 103", "downstream_report:", "205", "notified_readers:", "7, 9"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("revoke output missing %q:\n%s", want, stdout.String())
		}
	}

	// 4. kb verify-log against connected server.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "verify-log"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb verify-log code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "OK  verified 4 row(s) (seq 1..4)") || !strings.Contains(stdout.String(), head.MerkleRoot) {
		t.Fatalf("unexpected verify-log output: %q", stdout.String())
	}

	// 4b. kb verify-log --json.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "verify-log", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb verify-log --json code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	var vr refmon.MerkleVerifyResult
	if err := json.Unmarshal(stdout.Bytes(), &vr); err != nil || !vr.OK || vr.RowsVerified != 4 || vr.ComputedRoot != head.MerkleRoot {
		t.Fatalf("bad verify-log json: err=%v res=%+v", err, vr)
	}
}

func TestVerifyLogDetectsTamperAndDeletionOffline(t *testing.T) {
	rows, head := buildValidMerkleLog(5)
	dir := t.TempDir()

	noNet := func(_ *config.Config, _ *client.Request) (*client.Response, error) {
		t.Fatal("kb verify-log --file must work completely offline")
		return nil, nil
	}

	writeExport := func(name string, rs []refmon.MerkleLogRow, h *refmon.MerkleLogHead) string {
		p := filepath.Join(dir, name)
		b, err := json.Marshal(client.RefmonMerkleExport{Head: h, Rows: rs})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	var stdout, stderr bytes.Buffer

	// Valid offline file passes with exit code 0.
	validPath := writeExport("valid.json", rows, &head)
	if code := Execute([]string{"kb", "verify-log", "--file", validPath}, nil, &stdout, &stderr, noNet); code != 0 {
		t.Fatalf("expected exit 0 on valid log, got %d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// Case 1: Tamper with one row's detail_json without updating row_hash -> exit 1.
	tampered := append([]refmon.MerkleLogRow(nil), rows...)
	tampered[2].DetailJSON = `{"segment_id":999,"kind":"note"}`
	tamperPath := writeExport("tampered.json", tampered, &head)
	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "verify-log", "--file", tamperPath}, nil, &stdout, &stderr, noNet); code != 1 || !strings.Contains(stderr.String(), "row_hash mismatch") {
		t.Fatalf("expected exit 1 + row_hash mismatch, got code=%d err=%q", code, stderr.String())
	}

	// Case 2: Delete an interior row (seq 3) -> exit 1.
	deletedMid := append(append([]refmon.MerkleLogRow(nil), rows[:2]...), rows[3:]...)
	delMidPath := writeExport("deleted_mid.json", deletedMid, &head)
	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "verify-log", "--file", delMidPath}, nil, &stdout, &stderr, noNet); code != 1 || !strings.Contains(stderr.String(), "sequence gap") {
		t.Fatalf("expected exit 1 + sequence gap, got code=%d err=%q", code, stderr.String())
	}

	// Case 3: Delete trailing row (seq 5) while head still claims 5 rows -> exit 1.
	deletedTail := append([]refmon.MerkleLogRow(nil), rows[:4]...)
	delTailPath := writeExport("deleted_tail.json", deletedTail, &head)
	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "verify-log", "--file", delTailPath}, nil, &stdout, &stderr, noNet); code != 1 || !strings.Contains(stderr.String(), "head count mismatch") {
		t.Fatalf("expected exit 1 + head count mismatch, got code=%d err=%q", code, stderr.String())
	}

	// Case 4: Forge row_hash chain cleanly for a modified row, but Merkle head root mismatches -> exit 1.
	forgedHead := head
	forgedHead.MerkleRoot = strings.Repeat("f", 64)
	badHeadPath := writeExport("bad_head.json", rows, &forgedHead)
	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "verify-log", "--file", badHeadPath}, nil, &stdout, &stderr, noNet); code != 1 || !strings.Contains(stderr.String(), "merkle root mismatch") {
		t.Fatalf("expected exit 1 + merkle root mismatch, got code=%d err=%q", code, stderr.String())
	}

	// Validation errors return exit code 2.
	for _, argv := range [][]string{
		{"kb", "fork"},
		{"kb", "fork", "--rw", "0"},
		{"kb", "revoke"},
		{"kb", "revoke", "--entry", "1", "--cap", "2"},
		{"kb", "faults", "--since", "bad"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := Execute(argv, nil, &stdout, &stderr, noNet); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d (err=%q)", argv, code, stderr.String())
		}
	}
}
