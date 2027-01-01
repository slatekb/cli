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
	"sync"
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
				Token:           "skb_child_cap_token_123456",
				CapID:           42,
				HomeSegID:       gotForkReq.HomeSegID,
				Compartment:     "w,proj-a",
				TTLSeconds:      gotForkReq.TTLSeconds,
				FaultBudget:     gotForkReq.FaultBudget,
				AllowRawTainted: gotForkReq.AllowRawTainted,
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
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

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

	// 1b. kb fork --json output + --no-raw-tainted.
	stdout.Reset()
	stderr.Reset()
	gotForkReq = client.RefmonForkRequest{}
	code = Execute([]string{"kb", "fork", "--rw", "2", "--net", "--no-raw-tainted", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 || !strings.Contains(stdout.String(), `"cap_id":42`) || stderr.Len() != 0 {
		t.Fatalf("kb fork --json code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotForkReq.AllowRawTainted == nil || *gotForkReq.AllowRawTainted != false {
		t.Fatalf("expected allow_raw_tainted=false with --no-raw-tainted, got %+v", gotForkReq.AllowRawTainted)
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
		{"kb", "verify-log", "--pin-file", "/tmp/p.json", "--no-pin"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := Execute(argv, nil, &stdout, &stderr, noNet); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d (err=%q)", argv, code, stderr.String())
		}
	}
}

func buildMerkleLogWithTag(n int, tag string) ([]refmon.MerkleLogRow, refmon.MerkleLogHead) {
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
			DetailJSON:    `{"tag":"` + tag + `"}`,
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

func extendMerkleLog(base []refmon.MerkleLogRow, extra int, tag string) ([]refmon.MerkleLogRow, refmon.MerkleLogHead) {
	rows := append([]refmon.MerkleLogRow(nil), base...)
	leaves := make([][32]byte, 0, len(rows)+extra)
	prevHash := strings.Repeat("0", 64)
	for _, r := range rows {
		leaves = append(leaves, refmon.ComputeMerkleLogRowHash(r))
		prevHash = r.RowHash
	}
	start := len(rows) + 1
	for i := 0; i < extra; i++ {
		seq := int64(start + i)
		r := refmon.MerkleLogRow{
			Seq:           seq,
			TSMS:          1798790000000 + seq*1000,
			EventKind:     "write",
			Principal:     "cap:1",
			TargetID:      refmon.FlexString("100"),
			DetailJSON:    `{"tag":"` + tag + `"}`,
			ContentSHA256: strings.Repeat("b", 64),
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

func TestVerifyLogPinningDetectsRollbackAndRegrow(t *testing.T) {
	rows10, head10 := buildMerkleLogWithTag(10, "orig")
	rows15, head15 := extendMerkleLog(rows10, 5, "append")
	// Roll back last 5 rows of rows15 (keeping 1..10) and regrow 6 validly re-hashed forged rows (1..16).
	forged16, forgedHead16 := extendMerkleLog(rows15[:10], 6, "forged")

	curRows := rows10
	curHead := head10

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/refmon/merkle/log":
			_ = json.NewEncoder(w).Encode(map[string]any{"rows": curRows})
		case "/v1/refmon/merkle/head":
			_ = json.NewEncoder(w).Encode(curHead)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	cfgDir := t.TempDir()
	pinFile := filepath.Join(cfgDir, "merkle-pins.json")
	t.Setenv("SLATEKB_URL", srv.URL)
	t.Setenv("SLATEKB_TOKEN", testKey)
	t.Setenv("XDG_CONFIG_HOME", cfgDir)

	var stdout, stderr bytes.Buffer

	// Step 1: initial run creates pin (size 10) with 0600 permissions.
	code := Execute([]string{"kb", "verify-log", "--pin-file", pinFile, "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("initial verify-log failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	var vr refmon.MerkleVerifyResult
	if err := json.Unmarshal(stdout.Bytes(), &vr); err != nil || !vr.OK || vr.PinStatus != "created" {
		t.Fatalf("expected pin_status=created, got err=%v res=%+v", err, vr)
	}
	info, err := os.Stat(pinFile)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected pin file mode 0600, got %v err=%v", info, err)
	}

	// Step 2: append-only growth (10 -> 15) succeeds and advances pin.
	curRows = rows15
	curHead = head15
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "verify-log", "--pin-file", pinFile, "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("append-only verify-log failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	vr = refmon.MerkleVerifyResult{}
	if err := json.Unmarshal(stdout.Bytes(), &vr); err != nil || !vr.OK || vr.PinStatus != "advanced" || vr.RowsVerified != 15 {
		t.Fatalf("expected pin_status=advanced at 15 rows, got err=%v res=%+v", err, vr)
	}

	// Step 3: rollback-and-regrow with validly recomputed hashes (15 -> 10 + 6 forged = 16) MUST FAIL!
	curRows = forged16
	curHead = forgedHead16
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "verify-log", "--pin-file", pinFile}, nil, &stdout, &stderr, client.Send)
	if code != 1 || !strings.Contains(stderr.String(), "rollback/equivocation detected") {
		t.Fatalf("expected exit 1 + rollback/equivocation detected, got code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// Verify pin file was NOT overwritten on failure (still pinned at size 15, head15.MerkleRoot).
	pins, err := loadMerklePins(pinFile)
	if err != nil {
		t.Fatalf("loadMerklePins: %v", err)
	}
	wantKey := merklePinKey(srv.URL, resolveWorkspacePinID(&config.Config{BaseURL: srv.URL, Token: testKey}, &head15, nil))
	saved, ok := pins[wantKey]
	if !ok || saved.TreeSize != 15 || saved.MerkleRoot != head15.MerkleRoot {
		t.Fatalf("pin file was corrupted or overwritten on failed verify: key=%q saved=%+v pins=%+v", wantKey, saved, pins)
	}

	// Step 4: --no-pin skips pin check and succeeds against the self-consistent forged chain.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "verify-log", "--no-pin", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("--no-pin failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	vr = refmon.MerkleVerifyResult{}
	if err := json.Unmarshal(stdout.Bytes(), &vr); err != nil || !vr.OK || vr.PinStatus != "unpinned" {
		t.Fatalf("expected pin_status=unpinned with --no-pin, got err=%v res=%+v", err, vr)
	}

	// Step 5: --repin explicitly replaces the pin after intentional recovery/restore.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "verify-log", "--pin-file", pinFile, "--repin", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("--repin failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	vr = refmon.MerkleVerifyResult{}
	if err := json.Unmarshal(stdout.Bytes(), &vr); err != nil || !vr.OK || vr.PinStatus != "repinned" || vr.RowsVerified != 16 {
		t.Fatalf("expected pin_status=repinned at 16 rows, got err=%v res=%+v", err, vr)
	}
	pins, err = loadMerklePins(pinFile)
	if err != nil {
		t.Fatalf("loadMerklePins after repin: %v", err)
	}
	if pins[wantKey].TreeSize != 16 || pins[wantKey].MerkleRoot != forgedHead16.MerkleRoot {
		t.Fatalf("pin not updated after --repin: %+v", pins[wantKey])
	}
}

func TestVerifyLogMultiWorkspaceConcurrencyAndMissingHome(t *testing.T) {
	rowsA, headA := buildMerkleLogWithTag(6, "ws-a")
	headA.Tenant = "alpha"
	rowsB, headB := buildMerkleLogWithTag(4, "ws-b")
	headB.Tenant = "beta"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		isB := strings.Contains(r.Header.Get("Authorization"), "token_beta")
		switch r.URL.Path {
		case "/v1/refmon/merkle/log":
			if isB {
				_ = json.NewEncoder(w).Encode(map[string]any{"rows": rowsB})
			} else {
				_ = json.NewEncoder(w).Encode(map[string]any{"rows": rowsA})
			}
		case "/v1/refmon/merkle/head":
			if isB {
				_ = json.NewEncoder(w).Encode(headB)
			} else {
				_ = json.NewEncoder(w).Encode(headA)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	pinFile := filepath.Join(t.TempDir(), "merkle-pins.json")
	t.Setenv("SLATEKB_URL", srv.URL)

	// M7: two workspaces on the same server URL MUST NOT collide in merkle-pins.json.
	t.Setenv("SLATEKB_TOKEN", "skb_token_alpha_0123456789abcdef")
	var outA, errA bytes.Buffer
	if code := Execute([]string{"kb", "verify-log", "--pin-file", pinFile}, nil, &outA, &errA, client.Send); code != 0 {
		t.Fatalf("workspace alpha verify-log failed: code=%d err=%q", code, errA.String())
	}
	t.Setenv("SLATEKB_TOKEN", "skb_token_beta_0123456789abcdef")
	var outB, errB bytes.Buffer
	if code := Execute([]string{"kb", "verify-log", "--pin-file", pinFile}, nil, &outB, &errB, client.Send); code != 0 {
		t.Fatalf("workspace beta verify-log failed (M7 collision!): code=%d err=%q", code, errB.String())
	}
	pins, err := loadMerklePins(pinFile)
	if err != nil {
		t.Fatalf("loadMerklePins: %v", err)
	}
	if len(pins) != 2 {
		t.Fatalf("expected 2 distinct workspace pins, got %d: %+v", len(pins), pins)
	}

	// M8: concurrent runs advancing 10 -> 20 never regress TreeSize below 20.
	rows15, head15 := extendMerkleLog(rowsA, 9, "grow15")
	head15.Tenant = "gamma"
	rows20, head20 := extendMerkleLog(rows15, 5, "grow20")
	head20.Tenant = "gamma"
	pinFileConc := filepath.Join(t.TempDir(), "conc-pins.json")
	sendConc := func(r []refmon.MerkleLogRow, h refmon.MerkleLogHead) client.SendFunc {
		return func(_ *config.Config, req *client.Request) (*client.Response, error) {
			var b []byte
			if req.Path == "/v1/refmon/merkle/log" {
				b, _ = json.Marshal(map[string]any{"rows": r})
			} else {
				b, _ = json.Marshal(h)
			}
			return &client.Response{Status: 200, Body: b}, nil
		}
	}
	// First advance to 20, then race concurrent 15 and 20 runs.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			cfg := &config.Config{BaseURL: srv.URL, Token: "skb_gamma_0123456789abcdef"}
			var o, e bytes.Buffer
			if idx%2 == 0 {
				_ = runVerifyLog(cfg, []string{"--pin-file", pinFileConc}, &o, &e, sendConc(rows20, head20))
			} else {
				_ = runVerifyLog(cfg, []string{"--pin-file", pinFileConc}, &o, &e, sendConc(rows15, head15))
			}
		}(i)
	}
	wg.Wait()
	concPins, err := loadMerklePins(pinFileConc)
	if err != nil {
		t.Fatalf("loadMerklePins conc: %v", err)
	}
	gotConc := concPins[merklePinKey(srv.URL, "tenant:gamma")]
	if gotConc.TreeSize != 20 || gotConc.MerkleRoot != head20.MerkleRoot {
		t.Fatalf("M8 violated: pin regressed under concurrency: %+v", gotConc)
	}

	// L5: unset HOME/XDG_CONFIG_HOME without --pin-file or --no-pin MUST fail loudly (exit 1).
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	var outL5, errL5 bytes.Buffer
	code := Execute([]string{"kb", "verify-log"}, nil, &outL5, &errL5, client.Send)
	if code != 1 || !strings.Contains(errL5.String(), "cannot resolve pin file directory") {
		t.Fatalf("L5 violated: expected exit 1 when no config dir resolves, got code=%d err=%q", code, errL5.String())
	}
}

func TestForkNoRawTaintedRevokesOnOlderServer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow *bool
	}{
		{"omitted_pre_v18", nil},
		{"explicit_true", boolPtr(true)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var revokedCapID int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/refmon/fork":
					_ = json.NewEncoder(w).Encode(client.RefmonForkResponse{
						Token:           "skb_cap_unrestricted_123456",
						CapID:           99,
						HomeSegID:       2,
						Compartment:     "w",
						AllowRawTainted: tc.allow,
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
			defer srv.Close()

			t.Setenv("SLATEKB_URL", srv.URL)
			t.Setenv("SLATEKB_TOKEN", testKey)

			var stdout, stderr bytes.Buffer
			code := Execute([]string{"kb", "fork", "--rw", "2", "--no-raw-tainted"}, nil, &stdout, &stderr, client.Send)
			if code != 1 {
				t.Fatalf("M11 violated: expected exit 1, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
			}
			if revokedCapID != 99 {
				t.Fatalf("M11 violated: expected minted cap 99 to be revoked, got %d", revokedCapID)
			}
			if strings.Contains(stdout.String(), "skb_cap_unrestricted") {
				t.Fatalf("M11 violated: unrestricted token leaked to stdout: %q", stdout.String())
			}
		})
	}
}

func boolPtr(b bool) *bool { return &b }

func TestESTALEExitCode86AndStructuredAction(t *testing.T) {
	if ExitStale != 86 {
		t.Fatalf("expected ExitStale=86 (outside sysexits.h), got %d", ExitStale)
	}
	statusCode := http.StatusConflict
	responseBody := `{"error":"ESTALE:ESTALE"}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_, _ = w.Write([]byte(responseBody))
	}))
	defer srv.Close()

	t.Setenv("SLATEKB_URL", srv.URL)
	t.Setenv("SLATEKB_TOKEN", testKey)

	// Test --json mode across core and refmon commands.
	for _, argv := range [][]string{
		{"kb", "recall", "auth", "--json"},
		{"kb", "get", "1", "--json"},
		{"kb", "remember", "--title", "t", "--body", "b", "--json"},
		{"kb", "supersede", "1", "2", "--json"},
		{"kb", "forget", "1", "--json"},
		{"kb", "fork", "--rw", "2", "--json"},
		{"kb", "revoke", "--cap", "1", "--json"},
		{"kb", "faults", "--json"},
	} {
		var stdout, stderr bytes.Buffer
		code := Execute(argv, nil, &stdout, &stderr, client.Send)
		if code != ExitStale {
			t.Fatalf("%v: expected exit %d, got %d (out=%q err=%q)", argv, ExitStale, code, stdout.String(), stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("%v: expected valid JSON on stdout, got %q (%v)", argv, stdout.String(), err)
		}
		if doc["code"] != "ESTALE" || doc["action"] != "kill_and_restart" || int(doc["exit_code"].(float64)) != ExitStale {
			t.Fatalf("%v: unexpected ESTALE JSON payload: %s", argv, stdout.String())
		}
	}

	// Test human/stderr mode.
	var stdout, stderr bytes.Buffer
	code := Execute([]string{"kb", "recall", "auth"}, nil, &stdout, &stderr, client.Send)
	if code != ExitStale {
		t.Fatalf("human mode: expected exit %d, got %d", ExitStale, code)
	}
	if !strings.Contains(stderr.String(), "ESTALE: previously read memory was revoked; kill this agent session, discard uncommitted workspace edits, and restart on a fresh capability") {
		t.Fatalf("unexpected ESTALE stderr message: %q", stderr.String())
	}

	// Non-ESTALE HTTP 409 conflict (including substring "forestalert") MUST still return generic exit 1.
	for _, body := range []string{`{"error":"entry version conflict"}`, `{"error":"slug forestalert conflict"}`} {
		responseBody = body
		stdout.Reset()
		stderr.Reset()
		code = Execute([]string{"kb", "recall", "auth"}, nil, &stdout, &stderr, client.Send)
		if code != 1 {
			t.Fatalf("expected non-ESTALE 409 (%s) to exit 1, got %d (err=%q)", body, code, stderr.String())
		}
	}

	// M4: remote MCP JSON-RPC 200 with structuredContent.code == "ESTALE" also exits with ExitStale (86).
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/supersede" {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ESTALE:ESTALE"}],"structuredContent":{"error":"ESTALE:ESTALE","status":409,"code":"ESTALE","action":"kill_and_restart"},"isError":true}}`))
	}))
	defer mcpSrv.Close()
	t.Setenv("SLATEKB_URL", mcpSrv.URL)
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{"kb", "supersede", "1", "2", "--json"}, nil, &stdout, &stderr, client.Send)
	if code != ExitStale {
		t.Fatalf("M4 violated: expected remote MCP ESTALE exit %d, got %d (out=%q err=%q)", ExitStale, code, stdout.String(), stderr.String())
	}
}
