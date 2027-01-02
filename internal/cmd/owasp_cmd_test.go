package cmd

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
)

func TestOWASPCLICommandsEndToEnd(t *testing.T) {
	var (
		gotPolicyUpdate client.RefmonPolicyUpdate
		gotSnapCreate   map[string]string
		gotRollbackReq  client.RefmonRollbackRequest
		gotUnackedQuery string
		gotAckID        int64
		gotSchemaSeg    string
		gotSchemaReq    client.RefmonSetSegmentSchemaRequest
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/refmon/policy":
			_ = json.NewEncoder(w).Encode(client.RefmonPolicy{
				TaintedTTLSeconds:  604800,
				ScreenedTTLSeconds: 1209600,
				CleanTTLSeconds:    0,
				WriteLimit:         50,
				SupersedeLimit:     10,
				UpdatedBy:          "admin",
				UpdatedMs:          1798804860000,
			})
		case r.Method == "POST" && r.URL.Path == "/v1/refmon/policy":
			if err := json.NewDecoder(r.Body).Decode(&gotPolicyUpdate); err != nil {
				w.WriteHeader(400)
				return
			}
			out := client.RefmonPolicy{
				TaintedTTLSeconds:  604800,
				ScreenedTTLSeconds: 1209600,
				CleanTTLSeconds:    0,
				WriteLimit:         50,
				SupersedeLimit:     10,
			}
			if gotPolicyUpdate.TaintedTTLSeconds != nil {
				out.TaintedTTLSeconds = *gotPolicyUpdate.TaintedTTLSeconds
			}
			if gotPolicyUpdate.ScreenedTTLSeconds != nil {
				out.ScreenedTTLSeconds = *gotPolicyUpdate.ScreenedTTLSeconds
			}
			if gotPolicyUpdate.CleanTTLSeconds != nil {
				out.CleanTTLSeconds = *gotPolicyUpdate.CleanTTLSeconds
			}
			if gotPolicyUpdate.WriteLimit != nil {
				out.WriteLimit = *gotPolicyUpdate.WriteLimit
			}
			if gotPolicyUpdate.SupersedeLimit != nil {
				out.SupersedeLimit = *gotPolicyUpdate.SupersedeLimit
			}
			_ = json.NewEncoder(w).Encode(out)
		case r.Method == "GET" && r.URL.Path == "/v1/refmon/snapshots":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"snapshots": []client.RefmonSnapshot{
					{
						ID:         1,
						Name:       "pre-migration",
						MerkleSeq:  42,
						MerkleRoot: strings.Repeat("a", 64),
						Note:       "before schema update",
						CreatedMs:  1798804860000,
					},
				},
			})
		case r.Method == "POST" && r.URL.Path == "/v1/refmon/snapshots":
			if err := json.NewDecoder(r.Body).Decode(&gotSnapCreate); err != nil {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(client.RefmonSnapshot{
				ID:         2,
				Name:       gotSnapCreate["name"],
				MerkleSeq:  55,
				MerkleRoot: strings.Repeat("b", 64),
				Note:       gotSnapCreate["note"],
			})
		case r.Method == "POST" && r.URL.Path == "/v1/refmon/rollback":
			if err := json.NewDecoder(r.Body).Decode(&gotRollbackReq); err != nil {
				w.WriteHeader(400)
				return
			}
			targetSeq := int64(42)
			if gotRollbackReq.ToSeq != nil {
				targetSeq = *gotRollbackReq.ToSeq
			}
			_ = json.NewEncoder(w).Encode(client.RefmonRollbackReport{
				DryRun:             gotRollbackReq.DryRun,
				Snapshot:           gotRollbackReq.Snapshot,
				TargetSeq:          targetSeq,
				PlanHash:           strings.Repeat("c", 64),
				RevokedEntries:     []int64{101, 102},
				RestoredEntries:    []int64{88},
				NotifiedReaders:    []int64{7, 9},
				PreservedFirewalls: []int64{103},
			})
		case r.Method == "GET" && r.URL.Path == "/v1/refmon/anomalies":
			gotUnackedQuery = r.URL.Query().Get("unacked")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"anomalies": []client.RefmonAnomaly{
					{
						ID:        11,
						Kind:      "keyword_stuffing",
						Severity:  "high",
						CapID:     4,
						Principal: "cap:4",
						Count:     18,
						EntryID:   99,
						Summary:   "keyword stuffing: max_repeat=18",
						Acked:     false,
						CreatedMs: 1798804860000,
					},
				},
			})
		case r.Method == "POST" && r.URL.Path == "/v1/refmon/anomalies/ack":
			var req struct {
				ID int64 `json:"id"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(400)
				return
			}
			gotAckID = req.ID
			_ = json.NewEncoder(w).Encode(client.RefmonAnomaly{
				ID:    req.ID,
				Acked: true,
			})
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/refmon/segments/") && strings.HasSuffix(r.URL.Path, "/schema"):
			gotSchemaSeg = r.URL.Path
			if err := json.NewDecoder(r.Body).Decode(&gotSchemaReq); err != nil {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(client.RefmonSegmentSchemaResponse{
				SegmentID:  3,
				SchemaName: "deploy_gate",
				SchemaJSON: gotSchemaReq.SchemaJSON,
				Cleared:    gotSchemaReq.Clear,
			})
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer srv.Close()

	t.Setenv("SLATEKB_URL", srv.URL)
	t.Setenv("SLATEKB_TOKEN", testKey)

	var stdout, stderr bytes.Buffer

	// 1. kb policy get (default and explicit)
	if code := Execute([]string{"kb", "policy"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb policy code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	for _, want := range []string{"tainted_ttl:", "7d (604800s)", "screened_ttl:", "14d (1209600s)", "clean_ttl:", "0 (disabled)", "write_limit:     50", "supersede_limit: 10"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("kb policy output missing %q:\n%s", want, stdout.String())
		}
	}

	// 1b. kb policy set with human durations, --write-threshold / --supersede-threshold, and explicit 0
	stdout.Reset()
	stderr.Reset()
	code := Execute([]string{
		"kb", "policy", "set",
		"--tainted-ttl", "24h",
		"--screened-ttl", "7d",
		"--clean-ttl", "0",
		"--write-threshold", "25",
		"--supersede-threshold", "5",
	}, nil, &stdout, &stderr, client.Send)
	if code != 0 {
		t.Fatalf("kb policy set code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotPolicyUpdate.TaintedTTLSeconds == nil || *gotPolicyUpdate.TaintedTTLSeconds != 86400 ||
		gotPolicyUpdate.ScreenedTTLSeconds == nil || *gotPolicyUpdate.ScreenedTTLSeconds != 604800 ||
		gotPolicyUpdate.CleanTTLSeconds == nil || *gotPolicyUpdate.CleanTTLSeconds != 0 ||
		gotPolicyUpdate.WriteLimit == nil || *gotPolicyUpdate.WriteLimit != 25 ||
		gotPolicyUpdate.SupersedeLimit == nil || *gotPolicyUpdate.SupersedeLimit != 5 {
		t.Fatalf("unexpected policy update payload: %+v", gotPolicyUpdate)
	}
	// Legacy --write-limit / --supersede-limit aliases also work, including 0.
	stdout.Reset()
	stderr.Reset()
	gotPolicyUpdate = client.RefmonPolicyUpdate{}
	if code := Execute([]string{"kb", "policy", "set", "--write-limit", "0", "--supersede-limit", "0"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb policy set alias 0 code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotPolicyUpdate.WriteLimit == nil || *gotPolicyUpdate.WriteLimit != 0 || gotPolicyUpdate.SupersedeLimit == nil || *gotPolicyUpdate.SupersedeLimit != 0 {
		t.Fatalf("expected 0 thresholds, got %+v", gotPolicyUpdate)
	}

	// 2. kb snapshot list + create
	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "snapshot"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb snapshot code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	for _, want := range []string{"NAME", "SEQ", "MERKLE_ROOT", "pre-migration", "42", "before schema update"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("kb snapshot list missing %q:\n%s", want, stdout.String())
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "snapshot", "create", "release-v1", "--note", "clean baseline"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb snapshot create code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotSnapCreate["name"] != "release-v1" || gotSnapCreate["note"] != "clean baseline" {
		t.Fatalf("unexpected snapshot create body: %+v", gotSnapCreate)
	}
	if !strings.Contains(stdout.String(), "created snapshot release-v1 seq=55") {
		t.Fatalf("unexpected snapshot create stdout: %q", stdout.String())
	}

	// 3. kb rollback --snapshot --dry-run --include-verified
	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "rollback", "--snapshot", "pre-migration", "--dry-run", "--include-verified"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb rollback code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotRollbackReq.Snapshot != "pre-migration" || !gotRollbackReq.DryRun || !gotRollbackReq.IncludeVerified || gotRollbackReq.ToSeq != nil {
		t.Fatalf("unexpected rollback request: %+v", gotRollbackReq)
	}
	for _, want := range []string{
		"DRY RUN",
		"target_seq:          42",
		"plan_hash:           " + strings.Repeat("c", 64),
		"revoked_entries:     2 [101, 102]",
		"restored_entries:    1 [88]",
		"notified_readers:    2 [7, 9]",
		"preserved_firewalls: 1 [103]",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("kb rollback output missing %q:\n%s", want, stdout.String())
		}
	}

	// 3b. kb rollback --to-seq 0 --yes --plan-hash --json (M13: --yes required, --to-seq 0 allowed!)
	stdout.Reset()
	stderr.Reset()
	gotRollbackReq = client.RefmonRollbackRequest{}
	planHash := strings.Repeat("c", 64)
	if code := Execute([]string{"kb", "rollback", "--to-seq", "0", "--yes", "--plan-hash", planHash, "--json"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb rollback --to-seq 0 --yes code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotRollbackReq.ToSeq == nil || *gotRollbackReq.ToSeq != 0 || gotRollbackReq.DryRun || gotRollbackReq.PlanHash != planHash {
		t.Fatalf("unexpected --to-seq 0 rollback request: %+v", gotRollbackReq)
	}
	if !strings.Contains(stdout.String(), `"target_seq":0`) {
		t.Fatalf("unexpected rollback --json output: %q", stdout.String())
	}

	// 4. kb anomalies --unacked and --ack (L5: prints PRINCIPAL, COUNT, ENTRY_ID)
	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "anomalies", "--unacked"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb anomalies code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotUnackedQuery != "1" {
		t.Fatalf("expected unacked=1 query param, got %q", gotUnackedQuery)
	}
	for _, want := range []string{"ID", "KIND", "SEVERITY", "PRINCIPAL", "COUNT", "ENTRY_ID", "ACKED", "keyword_stuffing", "high", "cap:4", "18", "99"} {
		if !strings.Contains(stdout.String(), want) {
			t.Fatalf("kb anomalies output missing %q:\n%s", want, stdout.String())
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "anomalies", "--ack", "11"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb anomalies --ack code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotAckID != 11 || !strings.Contains(stdout.String(), "acknowledged anomaly #11") {
		t.Fatalf("unexpected ack result: id=%d out=%q", gotAckID, stdout.String())
	}

	// 5. kb segment-schema set --file + --clear
	schemaDir := t.TempDir()
	validSchemaPath := filepath.Join(schemaDir, "deploy.json")
	validSchemaJSON := `{"name":"deploy_gate","reject_unknown_fields":true,"fields":{"env":{"type":"enum","required":true,"values":["dev","staging"]}}}`
	if err := os.WriteFile(validSchemaPath, []byte(validSchemaJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "segment-schema", "set", "3", "--file", validSchemaPath}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb segment-schema set code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if gotSchemaSeg != "/v1/refmon/segments/3/schema" || gotSchemaReq.Clear || gotSchemaReq.SchemaJSON != validSchemaJSON {
		t.Fatalf("unexpected segment schema set call: path=%q req=%+v", gotSchemaSeg, gotSchemaReq)
	}
	if !strings.Contains(stdout.String(), `set schema "deploy_gate" on segment 3`) {
		t.Fatalf("unexpected segment-schema set output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := Execute([]string{"kb", "segment-schema", "set", "3", "--clear"}, nil, &stdout, &stderr, client.Send); code != 0 {
		t.Fatalf("kb segment-schema set --clear code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if !gotSchemaReq.Clear || gotSchemaReq.SchemaJSON != "" {
		t.Fatalf("expected clear=true and empty schema_json, got %+v", gotSchemaReq)
	}
	if !strings.Contains(stdout.String(), "cleared schema for segment 3") {
		t.Fatalf("unexpected segment-schema clear output: %q", stdout.String())
	}
}

func TestSegmentSchemaOfflineValidateAndLocalPrecheck(t *testing.T) {
	noNet := func(_ *config.Config, _ *client.Request) (*client.Response, error) {
		t.Fatal("network must not be called for offline validation or invalid schema precheck")
		return nil, nil
	}

	dir := t.TempDir()
	schemaPath := filepath.Join(dir, "schema.json")
	badSchemaPath := filepath.Join(dir, "bad.json")
	payloadPath := filepath.Join(dir, "payload.json")

	schemaJSON := `{
		"name": "fact_card",
		"reject_unknown_fields": true,
		"fields": {
			"key": {"type": "string", "required": true, "pattern": "^[a-z_]+$"},
			"count": {"type": "int", "min": 1, "max": 10}
		}
	}`
	if err := os.WriteFile(schemaPath, []byte(schemaJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badSchemaPath, []byte(`{"name":"bad","unknown_key":true,"fields":{"a":{"type":"bool"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(payloadPath, []byte(`{"key":"pool_size","count":4}`), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer

	// Offline validate with inline JSON payload -> exit 0.
	code := Execute([]string{
		"kb", "segment-schema", "validate",
		"--file", schemaPath,
		"--payload", `{"key":"max_retries","count":3}`,
	}, nil, &stdout, &stderr, noNet)
	if code != 0 || !strings.Contains(stdout.String(), `OK payload matches schema "fact_card"`) {
		t.Fatalf("inline validate failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// Offline validate with file payload + --json -> exit 0.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{
		"kb", "segment-schema", "validate",
		"--file", schemaPath,
		"--payload", payloadPath,
		"--json",
	}, nil, &stdout, &stderr, noNet)
	if code != 0 || !strings.Contains(stdout.String(), `"valid": true`) {
		t.Fatalf("file validate --json failed: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// Offline validate rejecting float / unknown field -> exit 1.
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{
		"kb", "segment-schema", "validate",
		"--file", schemaPath,
		"--payload", `{"key":"max_retries","count":1.5}`,
		"--json",
	}, nil, &stdout, &stderr, noNet)
	if code != 1 || !strings.Contains(stdout.String(), `"valid": false`) {
		t.Fatalf("expected invalid float to exit 1: code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// segment-schema set MUST validate schema locally BEFORE sending to server!
	stdout.Reset()
	stderr.Reset()
	code = Execute([]string{
		"kb", "segment-schema", "set", "3",
		"--file", badSchemaPath,
	}, nil, &stdout, &stderr, noNet)
	if code != 2 || !strings.Contains(stderr.String(), "invalid schema") {
		t.Fatalf("expected invalid schema precheck exit 2 without network, got code=%d err=%q", code, stderr.String())
	}
}

func TestOWASPCLIValidationErrorsAndESTALE(t *testing.T) {
	noNet := func(_ *config.Config, _ *client.Request) (*client.Response, error) {
		t.Fatal("network should not be called on argument validation errors")
		return nil, nil
	}

	for _, argv := range [][]string{
		{"kb", "policy", "bogus"},
		{"kb", "policy", "set"},
		{"kb", "policy", "set", "--tainted-ttl", "bad"},
		{"kb", "policy", "set", "--write-limit", "-1"},
		{"kb", "snapshot", "bogus"},
		{"kb", "snapshot", "create"},
		{"kb", "snapshot", "create", "bad name"},
		{"kb", "rollback"},
		{"kb", "rollback", "--to-seq", "5"}, // M13: missing --yes when not --dry-run
		{"kb", "rollback", "--to-seq", "-1", "--yes"},
		{"kb", "rollback", "--to-seq", "5", "--snapshot", "s1", "--yes"},
		{"kb", "anomalies", "--unacked", "--ack", "1"},
		{"kb", "anomalies", "--ack", "0"},
		{"kb", "segment-schema"},
		{"kb", "segment-schema", "bogus"},
		{"kb", "segment-schema", "set", "3"},
		{"kb", "segment-schema", "set", "3", "--file", "a.json", "--clear"},
		{"kb", "segment-schema", "set", "0", "--clear"},
		{"kb", "segment-schema", "validate", "--file", "a.json"},
	} {
		var stdout, stderr bytes.Buffer
		if code := Execute(argv, nil, &stdout, &stderr, noNet); code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d (out=%q err=%q)", argv, code, stdout.String(), stderr.String())
		}
	}

	// Verify ESTALE (409) propagates ExitStale (86) across new server commands.
	staleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"ESTALE:ESTALE"}`))
	}))
	defer staleSrv.Close()
	t.Setenv("SLATEKB_URL", staleSrv.URL)
	t.Setenv("SLATEKB_TOKEN", testKey)

	for _, argv := range [][]string{
		{"kb", "policy", "get", "--json"},
		{"kb", "snapshot", "list", "--json"},
		{"kb", "rollback", "--to-seq", "10", "--yes", "--json"},
		{"kb", "anomalies", "--json"},
		{"kb", "segment-schema", "set", "2", "--clear", "--json"},
	} {
		var stdout, stderr bytes.Buffer
		if code := Execute(argv, nil, &stdout, &stderr, client.Send); code != ExitStale {
			t.Fatalf("%v: expected ExitStale (%d), got %d (out=%q err=%q)", argv, ExitStale, code, stdout.String(), stderr.String())
		}
	}
}
