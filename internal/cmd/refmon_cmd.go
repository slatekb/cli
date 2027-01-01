package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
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
	return `Usage: kb verify-log [--file <path>] [--json]
  Independently recompute every row_hash (slatekb.merkle_log.v3) and verify the
  RFC 6962 Merkle head locally. Exits 1 if any row was tampered with or deleted.

Options:
  --file <path>          verify a local exported JSON Merkle log (offline)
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
		[]string{"net", "tainted", "json"},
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
		fmt.Fprintf(stderr, "kb fork: %v\n", err)
		return 1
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
	faults, raw, err := client.RefmonFaults(cfg, since, send)
	if err != nil {
		fmt.Fprintf(stderr, "kb faults: %v\n", err)
		return 1
	}
	if parseBoolFlagVal(f, "json") {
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
	rep, raw, err := client.RefmonRevoke(cfg, req, send)
	if err != nil {
		fmt.Fprintf(stderr, "kb revoke: %v\n", err)
		return 1
	}
	if parseBoolFlagVal(f, "json") {
		fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	fmt.Fprint(stdout, FormatRevokeReport(rep))
	return 0
}

func runVerifyLog(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, VerifyLogUsage())
		return 0
	}
	f, err := parseStrictFlags("verify-log", args, []string{"file"}, []string{"json"})
	if err != nil {
		fmt.Fprintf(stderr, "kb verify-log: %v\n", err)
		return 2
	}
	asJSON := parseBoolFlagVal(f, "json")

	var (
		rows []refmon.MerkleLogRow
		head *refmon.MerkleLogHead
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
	} else {
		var embeddedHead *refmon.MerkleLogHead
		rows, embeddedHead, err = client.RefmonMerkleLog(cfg, send)
		if err != nil {
			fmt.Fprintf(stderr, "kb verify-log: fetch log: %v\n", err)
			return 1
		}
		head, err = client.RefmonMerkleHead(cfg, send)
		if err != nil {
			fmt.Fprintf(stderr, "kb verify-log: fetch head: %v\n", err)
			return 1
		}
		if head == nil {
			head = embeddedHead
		}
	}

	res, verifyErr := refmon.VerifyMerkleLog(rows, head)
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
		fmt.Fprintf(stdout, "OK  verified 0 rows (empty log)\n  merkle_root: %s\n", res.ComputedRoot)
		return 0
	}
	fmt.Fprintf(stdout, "OK  verified %d row(s) (seq %d..%d)\n  merkle_root: %s\n",
		res.RowsVerified, res.FirstSeq, res.LastSeq, res.ComputedRoot)
	return 0
}
