package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/pkg/refmon"
)

// ForkUsage returns usage help for `kb fork`.
func ForkUsage() string {
	return `Usage: kb fork --rw <home-seg-id> [options]
  Mint an attenuated Formalism v3 child capability (POST /v1/refmon/fork).
  Default output is shell-eval-ready:
    eval $(kb fork --ro 1 --rw 2 --ttl 1h --fault-budget 5)

Options:
  --ro <seg-id,...>      comma-separated read-only segment IDs
  --rw <home-seg-id>     home read-write segment ID (required)
  --ttl <duration>       capability TTL (default 1h; e.g. 30m, 1h, 24h, 7d)
  --fault-budget <n>     max faults before child suspension (default 5)
  --net                  allow network egress (valid only for public compartment)
  --tainted              start capability with session taint=1
  --no-raw-tainted       deny raw reads of untrusted tainted entries (monotonic)
  --no-screened-pull     deny screened hypothesis pulls into taint=s (monotonic)
  --clearance <tags>     comma-separated interlocutor clearance tags
  --max-bits <f64>       FIDES closed-type projection bit budget (default 8)
  --json                 output raw JSON response
  --help, -h             show this help
`
}

// FaultsUsage returns usage help for `kb faults`.
func FaultsUsage() string {
	return `Usage: kb faults [options]
  List compartmentalized fixed-template fault records (GET /v1/refmon/faults).

Options:
  --since <duration>     filter faults since duration ago (e.g. 15m, 1h, 24h, 7d)
  --json                 output raw JSON response
  --help, -h             show this help
`
}

// RevokeUsage returns usage help for `kb revoke`.
func RevokeUsage() string {
	return `Usage: kb revoke (--entry <id> | --cap <id>) [--json]
  Revoke an entry or capability subtree and report blast radius (POST /v1/refmon/revoke).

Options:
  --entry <id>           entry ID to tombstone
  --cap <id>             capability ID (and descendant subtree) to revoke
  --json                 output raw JSON response
  --help, -h             show this help
`
}

// VerifyLogUsage returns usage help for `kb verify-log`.
func VerifyLogUsage() string {
	return `Usage: kb verify-log [--file <path>] [--pin-file <path> | --no-pin] [--repin] [--json]
  Independently recompute every row_hash (slatekb.merkle_log.v3) and verify the
  RFC 6962 Merkle head locally. Exits 1 if any row was tampered with, deleted,
  or rolled back relative to the client-pinned Merkle checkpoint.

Options:
  --file <path>          verify a local exported JSON Merkle log (offline)
  --pin-file <path>      path to Merkle root pin file (default: <config-dir>/merkle-pins.json)
  --no-pin               disable client-side Merkle root pinning for this run
  --repin                replace existing pin for this workspace after verifying internal log integrity
  --json                 output JSON verification report
  --help, -h             show this help
`
}

func wantsHelp(args []string) bool {
	return len(args) > 0 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h")
}

func parsePositiveInt64(raw, flagName string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", flagName)
	}
	return n, nil
}

func parseSegIDList(raw, flagName string) ([]int64, error) {
	parts := splitCSV(raw)
	out := make([]int64, 0, len(parts))
	for _, p := range parts {
		id, err := parsePositiveInt64(p, flagName)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func parseBoolFlagVal(f *flagMap, key string) bool {
	return f.has(key) && strings.ToLower(strings.TrimSpace(f.get(key))) != "false"
}

func formatShellTokenExport(token string) (string, error) {
	for i := 0; i < len(token); i++ {
		if token[i] < 0x20 || token[i] == 0x7f {
			return "", fmt.Errorf("server returned token containing control characters")
		}
	}
	safeBare := len(token) > 0
	for i := 0; i < len(token); i++ {
		c := token[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' || c == '/' || c == '+' || c == '='
		if !ok {
			safeBare = false
			break
		}
	}
	if safeBare {
		return "export SLATEKB_TOKEN=" + token + "\n", nil
	}
	return "export SLATEKB_TOKEN='" + strings.ReplaceAll(token, "'", `'\''`) + "'\n", nil
}

func formatInt64List(ids []int64) string {
	if len(ids) == 0 {
		return "none"
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	return fmt.Sprintf("%d [%s]", len(ids), strings.Join(parts, ", "))
}

// ParseForkArgs parses `kb fork` flags into a RefmonForkRequest.
func ParseForkArgs(args []string) (client.RefmonForkRequest, string, bool, error) {
	req := client.RefmonForkRequest{
		TTLSeconds:       3600,
		FaultBudget:      5,
		MaxProjectedBits: 8,
	}
	ttlLabel := "1h"

	f, err := parseStrictFlags(
		"fork",
		args,
		[]string{"ro", "rw", "ttl", "fault-budget", "clearance", "max-bits"},
		[]string{"net", "tainted", "no-raw-tainted", "no-screened-pull", "json"},
	)
	if err != nil {
		return req, ttlLabel, false, err
	}
	asJSON := parseBoolFlagVal(f, "json")

	if !f.has("rw") {
		return req, ttlLabel, asJSON, fmt.Errorf("fork requires --rw <home-seg-id>")
	}
	homeID, err := parsePositiveInt64(f.get("rw"), "--rw")
	if err != nil {
		return req, ttlLabel, asJSON, err
	}
	req.HomeSegID = homeID

	if f.has("ro") {
		roIDs, err := parseSegIDList(f.get("ro"), "--ro")
		if err != nil {
			return req, ttlLabel, asJSON, err
		}
		req.ROSegIDs = roIDs
	}

	if f.has("ttl") {
		ttlRaw := strings.TrimSpace(f.get("ttl"))
		d, err := client.ParseRefmonDuration(ttlRaw)
		if err != nil {
			return req, ttlLabel, asJSON, fmt.Errorf("--ttl: %w", err)
		}
		secs := int64(d / time.Second)
		if secs <= 0 {
			return req, ttlLabel, asJSON, fmt.Errorf("--ttl must be at least 1s")
		}
		req.TTLSeconds = secs
		ttlLabel = ttlRaw
	}

	if f.has("fault-budget") {
		b, err := parsePositiveInt64(f.get("fault-budget"), "--fault-budget")
		if err != nil || b > math.MaxInt32 {
			return req, ttlLabel, asJSON, fmt.Errorf("--fault-budget must be a positive integer")
		}
		req.FaultBudget = int(b)
	}

	if f.has("max-bits") {
		bits, err := strconv.ParseFloat(strings.TrimSpace(f.get("max-bits")), 64)
		if err != nil || math.IsNaN(bits) || math.IsInf(bits, 0) || bits < 0 {
			return req, ttlLabel, asJSON, fmt.Errorf("--max-bits must be a non-negative number")
		}
		req.MaxProjectedBits = bits
	}

	req.Net = parseBoolFlagVal(f, "net")
	if parseBoolFlagVal(f, "tainted") {
		req.Taint0 = 1
	}
	if parseBoolFlagVal(f, "no-raw-tainted") {
		allowRaw := false
		req.AllowRawTainted = &allowRaw
	}
	if parseBoolFlagVal(f, "no-screened-pull") {
		allowScreened := false
		req.AllowScreenedPull = &allowScreened
	}

	if f.has("clearance") {
		rawTags := splitCSV(f.get("clearance"))
		comp := refmon.NewCompartment(rawTags...)
		req.InterlocutorClearance = comp.Tags()
	}

	return req, ttlLabel, asJSON, nil
}

func runFork(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, ForkUsage())
		return 0
	}
	req, ttlLabel, asJSON, err := ParseForkArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "kb fork: %v\n", err)
		return 2
	}
	res, raw, err := client.RefmonFork(cfg, req, send)
	if err != nil {
		return handleCommandError("kb fork", err, asJSON, stdout, stderr)
	}
	if req.AllowRawTainted != nil && !*req.AllowRawTainted {
		if res.AllowRawTainted == nil || *res.AllowRawTainted {
			if res.CapID > 0 {
				_, _, _ = client.RefmonRevoke(cfg, client.RefmonRevokeRequest{CapID: res.CapID}, send)
			}
			fmt.Fprintf(stderr, "kb fork: server did not confirm allow_raw_tainted=false for --no-raw-tainted; minted capability %d was revoked\n", res.CapID)
			return 1
		}
	}
	if req.AllowScreenedPull != nil && !*req.AllowScreenedPull {
		if res.AllowScreenedPull == nil || *res.AllowScreenedPull {
			if res.CapID > 0 {
				_, _, _ = client.RefmonRevoke(cfg, client.RefmonRevokeRequest{CapID: res.CapID}, send)
			}
			fmt.Fprintf(stderr, "kb fork: server did not confirm allow_screened_pull=false for --no-screened-pull; minted capability %d was revoked\n", res.CapID)
			return 1
		}
	}
	if asJSON {
		fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	exportLine, err := formatShellTokenExport(res.Token)
	if err != nil {
		fmt.Fprintf(stderr, "kb fork: %v\n", err)
		return 1
	}
	if res.TTL != "" {
		ttlLabel = res.TTL
	} else if res.TTLSeconds > 0 {
		ttlLabel = (time.Duration(res.TTLSeconds) * time.Second).String()
	}
	fmt.Fprintf(stderr, "# cap_id=%d compartment=%s ttl=%s budget=%d\n",
		res.CapID,
		res.EffectiveCompartment(),
		ttlLabel,
		res.EffectiveBudget(req.FaultBudget),
	)
	fmt.Fprint(stdout, exportLine)
	return 0
}

// FormatFaultsTable renders a clean aligned fault table.
func FormatFaultsTable(faults []client.RefmonFaultRecord) string {
	if len(faults) == 0 {
		return "(no faults)\n"
	}
	seqW := len("SEQ")
	capW := len("CAP_ID")
	compW := len("COMPARTMENT")
	codeW := len("CODE")
	suspW := len("SUSPENDED")

	rows := make([][6]string, len(faults))
	for i, f := range faults {
		seqS := strconv.FormatInt(f.Seq, 10)
		capS := strconv.FormatInt(f.CapID, 10)
		compS := f.EffectiveCompartment()
		codeS := f.Code
		if codeS == "" {
			codeS = "-"
		}
		suspS := strconv.FormatBool(f.Suspended)
		timeS := f.EffectiveTime()
		rows[i] = [6]string{seqS, capS, compS, codeS, suspS, timeS}

		if len(seqS) > seqW {
			seqW = len(seqS)
		}
		if len(capS) > capW {
			capW = len(capS)
		}
		if len(compS) > compW {
			compW = len(compS)
		}
		if len(codeS) > codeW {
			codeW = len(codeS)
		}
		if len(suspS) > suspW {
			suspW = len(suspS)
		}
	}

	var out strings.Builder
	writeRow := func(r [6]string) {
		padRight(&out, r[0], seqW+2)
		padRight(&out, r[1], capW+2)
		padRight(&out, r[2], compW+2)
		padRight(&out, r[3], codeW+2)
		padRight(&out, r[4], suspW+2)
		out.WriteString(r[5])
		out.WriteByte('\n')
	}
	writeRow([6]string{"SEQ", "CAP_ID", "COMPARTMENT", "CODE", "SUSPENDED", "TIME"})
	for _, r := range rows {
		writeRow(r)
	}
	return out.String()
}

func runFaults(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, FaultsUsage())
		return 0
	}
	f, err := parseStrictFlags("faults", args, []string{"since"}, []string{"json"})
	if err != nil {
		fmt.Fprintf(stderr, "kb faults: %v\n", err)
		return 2
	}
	since := ""
	if f.has("since") {
		d, err := client.ParseRefmonDuration(f.get("since"))
		if err != nil {
			fmt.Fprintf(stderr, "kb faults: --since: %v\n", err)
			return 2
		}
		// Normalize day suffix (e.g. 7d -> 168h0m0s) so standard Go time.ParseDuration servers parse it cleanly.
		raw := strings.TrimSpace(f.get("since"))
		if strings.HasSuffix(raw, "d") {
			since = d.String()
		} else {
			since = raw
		}
	}
	asJSON := parseBoolFlagVal(f, "json")
	faults, raw, err := client.RefmonFaults(cfg, since, send)
	if err != nil {
		return handleCommandError("kb faults", err, asJSON, stdout, stderr)
	}
	if asJSON {
		fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	fmt.Fprint(stdout, FormatFaultsTable(faults))
	return 0
}

// FormatRevokeReport renders a human-readable blast-radius summary.
func FormatRevokeReport(rep *client.RefmonRevokeReport) string {
	var out strings.Builder
	fmt.Fprintf(&out, "revoked_caps:      %s\n", formatInt64List(rep.RevokedCaps))
	fmt.Fprintf(&out, "revoked_entries:   %s\n", formatInt64List(rep.RevokedEntries))
	fmt.Fprintf(&out, "downstream_report: %s (untrusted only; verified/endorsed act as firewalls)\n", formatInt64List(rep.DownstreamReport))
	fmt.Fprintf(&out, "notified_readers:  %s (queued for ESTALE shootdown)\n", formatInt64List(rep.NotifiedReaders))
	return out.String()
}

func runRevoke(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, RevokeUsage())
		return 0
	}
	f, err := parseStrictFlags("revoke", args, []string{"entry", "cap"}, []string{"json"})
	if err != nil {
		fmt.Fprintf(stderr, "kb revoke: %v\n", err)
		return 2
	}
	hasEntry := f.has("entry")
	hasCap := f.has("cap")
	if !hasEntry && !hasCap {
		fmt.Fprintf(stderr, "kb revoke: specify --entry <id> or --cap <id>\n")
		return 2
	}
	if hasEntry && hasCap {
		fmt.Fprintf(stderr, "kb revoke: specify either --entry or --cap, not both\n")
		return 2
	}
	var req client.RefmonRevokeRequest
	if hasEntry {
		id, err := parsePositiveInt64(f.get("entry"), "--entry")
		if err != nil {
			fmt.Fprintf(stderr, "kb revoke: %v\n", err)
			return 2
		}
		req.EntryID = id
	} else {
		id, err := parsePositiveInt64(f.get("cap"), "--cap")
		if err != nil {
			fmt.Fprintf(stderr, "kb revoke: %v\n", err)
			return 2
		}
		req.CapID = id
	}
	asJSON := parseBoolFlagVal(f, "json")
	rep, raw, err := client.RefmonRevoke(cfg, req, send)
	if err != nil {
		return handleCommandError("kb revoke", err, asJSON, stdout, stderr)
	}
	if asJSON {
		fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	fmt.Fprint(stdout, FormatRevokeReport(rep))
	return 0
}

func loadMerklePins(path string) (map[string]refmon.MerklePin, error) {
	pins := make(map[string]refmon.MerklePin)
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return pins, nil
		}
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return pins, nil
	}
	if err := json.Unmarshal(raw, &pins); err != nil {
		return nil, fmt.Errorf("invalid merkle pin file %s: %w", path, err)
	}
	return pins, nil
}

func saveMerklePins(path string, pins map[string]refmon.MerklePin) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(pins, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return config.WriteFileAtomic(path, data, 0o600)
}

func canonicalPinKeyURL(baseURL string) string {
	u := strings.TrimSpace(baseURL)
	if norm, err := config.NormalizeURL(u); err == nil {
		return norm
	}
	return strings.TrimRight(u, "/")
}

func resolveWorkspacePinID(cfg *config.Config, head *refmon.MerkleLogHead, send client.SendFunc) string {
	if head != nil {
		if slug := strings.TrimSpace(head.Tenant); slug != "" {
			return "tenant:" + slug
		}
	}
	if send != nil {
		if resp, err := send(cfg, &client.Request{Method: "GET", Path: "/v1/stats"}); err == nil && resp != nil && resp.Status >= 200 && resp.Status < 300 {
			var doc map[string]any
			if err := json.Unmarshal(resp.Body, &doc); err == nil {
				for _, field := range []string{"tenant", "workspace"} {
					if slug, ok := doc[field].(string); ok && strings.TrimSpace(slug) != "" {
						return "tenant:" + strings.TrimSpace(slug)
					}
				}
			}
		}
	}
	if tok := strings.TrimSpace(cfg.Token); tok != "" {
		sum := sha256.Sum256([]byte(tok))
		return "key:" + hex.EncodeToString(sum[:])[:12]
	}
	return "anon"
}

func merklePinKey(baseURL, workspaceID string) string {
	return canonicalPinKeyURL(baseURL) + "|" + workspaceID
}

func runVerifyLog(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, VerifyLogUsage())
		return 0
	}
	f, err := parseStrictFlags("verify-log", args, []string{"file", "pin-file"}, []string{"json", "no-pin", "repin"})
	if err != nil {
		fmt.Fprintf(stderr, "kb verify-log: %v\n", err)
		return 2
	}
	asJSON := parseBoolFlagVal(f, "json")
	noPin := parseBoolFlagVal(f, "no-pin")
	repin := parseBoolFlagVal(f, "repin")
	if f.has("pin-file") && noPin {
		fmt.Fprintf(stderr, "kb verify-log: cannot combine --pin-file with --no-pin\n")
		return 2
	}
	if repin && noPin {
		fmt.Fprintf(stderr, "kb verify-log: cannot combine --repin with --no-pin\n")
		return 2
	}
	explicitPinFile := ""
	if f.has("pin-file") {
		explicitPinFile = strings.TrimSpace(f.get("pin-file"))
		if explicitPinFile == "" {
			fmt.Fprintf(stderr, "kb verify-log: --pin-file requires a path\n")
			return 2
		}
		expanded, err := config.ExpandHome(explicitPinFile, os.Getenv)
		if err != nil {
			fmt.Fprintf(stderr, "kb verify-log: --pin-file: %v\n", err)
			return 2
		}
		explicitPinFile = expanded
	}

	var (
		rows    []refmon.MerkleLogRow
		head    *refmon.MerkleLogHead
		pinPath string
		pinKey  string
	)
	if f.has("file") {
		path := strings.TrimSpace(f.get("file"))
		if path == "" {
			fmt.Fprintf(stderr, "kb verify-log: --file requires a path\n")
			return 2
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintf(stderr, "kb verify-log: %v\n", err)
			return 1
		}
		rows, head, err = client.ParseMerkleLogJSON(raw)
		if err != nil {
			fmt.Fprintf(stderr, "kb verify-log: %v\n", err)
			return 1
		}
		// Offline mode only pins when --pin-file is explicitly provided.
		if explicitPinFile != "" && !noPin {
			pinPath = explicitPinFile
			absPath, err := filepath.Abs(path)
			if err != nil {
				absPath = filepath.Clean(path)
			}
			pinKey = "file:" + absPath
		}
	} else {
		var embeddedHead *refmon.MerkleLogHead
		rows, embeddedHead, err = client.RefmonMerkleLog(cfg, send)
		if err != nil {
			return handleCommandError("kb verify-log: fetch log", err, asJSON, stdout, stderr)
		}
		head, err = client.RefmonMerkleHead(cfg, send)
		if err != nil {
			return handleCommandError("kb verify-log: fetch head", err, asJSON, stdout, stderr)
		}
		if head == nil {
			head = embeddedHead
		}
		if head == nil {
			fmt.Fprintf(stderr, "kb verify-log: server returned no merkle head\n")
			return 1
		}
		if !noPin {
			if explicitPinFile != "" {
				pinPath = explicitPinFile
			} else if cfgDir := config.DefaultConfigDir(os.Getenv); cfgDir != "" {
				pinPath = filepath.Join(cfgDir, "merkle-pins.json")
			} else {
				fmt.Fprintf(stderr, "kb verify-log: cannot resolve pin file directory (HOME/XDG_CONFIG_HOME unset); pass --pin-file or --no-pin\n")
				return 1
			}
			pinKey = merklePinKey(cfg.BaseURL, resolveWorkspacePinID(cfg, head, send))
		}
	}

	var (
		res       *refmon.MerkleVerifyResult
		verifyErr error
	)
	if pinPath != "" && pinKey != "" {
		lockErr := withMerklePinLock(pinPath, func() error {
			pins, err := loadMerklePins(pinPath)
			if err != nil {
				return err
			}
			var pinArg *refmon.MerklePin
			existing, hasExisting := pins[pinKey]
			if repin || !hasExisting {
				pinArg = &refmon.MerklePin{}
			} else {
				p := existing
				pinArg = &p
			}
			res, verifyErr = refmon.VerifyMerkleLogWithPin(rows, head, pinArg)
			if verifyErr != nil {
				return nil
			}
			lastRowHash := ""
			if len(rows) > 0 {
				lastRowHash = strings.ToLower(strings.TrimSpace(rows[len(rows)-1].RowHash))
			}
			newPin := refmon.MerklePin{
				TreeSize:    int64(res.RowsVerified),
				MerkleRoot:  res.ComputedRoot,
				LastRowHash: lastRowHash,
				VerifiedAt:  time.Now().Unix(),
			}
			// Never regress TreeSize unless --repin was explicitly requested.
			if !repin && hasExisting && existing.TreeSize > newPin.TreeSize {
				res.OK = false
				res.PinStatus = "mismatch"
				verifyErr = fmt.Errorf("rollback/truncation detected: log shrank from pinned size %d to %d", existing.TreeSize, newPin.TreeSize)
				res.Error = verifyErr.Error()
				return nil
			}
			if repin && hasExisting {
				res.PinStatus = "repinned"
			}
			pins[pinKey] = newPin
			return saveMerklePins(pinPath, pins)
		})
		if lockErr != nil {
			fmt.Fprintf(stderr, "kb verify-log: pin file: %v\n", lockErr)
			return 1
		}
	} else {
		res, verifyErr = refmon.VerifyMerkleLogWithPin(rows, head, nil)
	}

	if asJSON {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
		if verifyErr != nil {
			return 1
		}
		return 0
	}
	if verifyErr != nil {
		fmt.Fprintf(stderr, "FAIL: %v\n", verifyErr)
		return 1
	}
	if res.RowsVerified == 0 {
		fmt.Fprintf(stdout, "OK  verified 0 rows (empty log)\n  merkle_root: %s\n  pin_status:  %s\n", res.ComputedRoot, res.PinStatus)
		return 0
	}
	fmt.Fprintf(stdout, "OK  verified %d row(s) (seq %d..%d)\n  merkle_root: %s\n  pin_status:  %s\n",
		res.RowsVerified, res.FirstSeq, res.LastSeq, res.ComputedRoot, res.PinStatus)
	return 0
}
