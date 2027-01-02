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

// PolicyUsage returns usage help for `kb policy`.
func PolicyUsage() string {
	return `Usage:
  kb policy [get] [--json]
  kb policy set [options] [--json]

  Inspect or update workspace OWASP ASI06 memory-governance policy
  (default TTLs by provenance tier and per-holder-tree anomaly alert thresholds).

Options (for set):
  --tainted-ttl <dur|0>      retention TTL for tainted entries (e.g. 7d, 24h, 30m, or 0 to disable)
  --screened-ttl <dur|0>     retention TTL for screened entries (e.g. 14d, 24h, or 0 to disable)
  --clean-ttl <dur|0>        retention TTL for clean entries (e.g. 30d, or 0 to disable)
  --write-threshold <n>      write burst anomaly alert threshold (alias: --write-limit; 0 disables)
  --supersede-threshold <n>  supersede storm anomaly alert threshold (alias: --supersede-limit; 0 disables)
  --json                     output raw JSON response
  --help, -h                 show this help
`
}

// SnapshotUsage returns usage help for `kb snapshot`.
func SnapshotUsage() string {
	return `Usage:
  kb snapshot [list] [--json]
  kb snapshot create <name> [--note <text>] [--json]

  List or create named point-in-time Merkle audit snapshots for memory rollback.

Options:
  --note <text>            optional description for snapshot create
  --json                   output raw JSON response
  --help, -h               show this help
`
}

// RollbackUsage returns usage help for `kb rollback`.
func RollbackUsage() string {
	return `Usage:
  kb rollback (--to-seq <n> | --snapshot <name>) --dry-run [--include-verified] [--json]
  kb rollback (--to-seq <n> | --snapshot <name>) --yes [--plan-hash <hex>] [--include-verified] [--json]

  Roll back workspace memory state to a target Merkle audit sequence number
  or named snapshot, revoking post-target entries and notifying affected readers.
  Applying a rollback requires --yes (preview first with --dry-run).

Options:
  --to-seq <n>             target Merkle audit log sequence number (non-negative int; 0 allowed)
  --snapshot <name>        target named snapshot
  --dry-run                preview rollback impact and plan_hash without modifying state
  --yes                    confirm applying the rollback (required unless --dry-run)
  --plan-hash <hex>        expected plan_hash from --dry-run (aborts with 409 if state changed)
  --include-verified       also roll back verified firewall entries (endorsed directives always preserved)
  --json                   output raw JSON response
  --help, -h               show this help
`
}

// AnomaliesUsage returns usage help for `kb anomalies`.
func AnomaliesUsage() string {
	return `Usage:
  kb anomalies [--unacked] [--json]
  kb anomalies --ack <id> [--json]

  List or acknowledge detected memory-poisoning and behavioral anomalies.

Options:
  --unacked                list only unacknowledged anomalies
  --ack <id>               acknowledge anomaly by numeric ID
  --json                   output raw JSON response
  --help, -h               show this help
`
}

// SegmentSchemaUsage returns usage help for `kb segment-schema`.
func SegmentSchemaUsage() string {
	return `Usage:
  kb segment-schema set <seg-id> (--file <path> | --clear) [--json]
  kb segment-schema validate --file <schema.json> --payload <json-or-file> [--json]

  Attach, clear, or locally validate deterministic segment payload schemas.
  "validate" runs completely offline; "set" validates the schema locally before
  uploading to the server.

Options:
  --file <path>            path to JSON segment schema file
  --clear                  remove schema enforcement from the segment (set only)
  --payload <json-or-file> inline JSON payload or path to payload file (validate only)
  --json                   output JSON result
  --help, -h               show this help
`
}

// parseMixedArgs parses commands that accept positional args mixed with --flag options.
func parseMixedArgs(cmd string, args, takes, switches []string) ([]string, *flagMap, error) {
	var pos []string
	f := newFlagMap()
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "--") && len(a) > 2 {
			key := a[2:]
			val := ""
			inline := false
			if eq := strings.IndexByte(key, '='); eq >= 0 {
				val = key[eq+1:]
				key = key[:eq]
				inline = true
			}
			isSwitch := containsStr(switches, key)
			isKnown := isSwitch || containsStr(takes, key)
			if !isKnown {
				return nil, nil, fmt.Errorf("unknown flag --%s for %s", key, cmd)
			}
			if f.has(key) {
				return nil, nil, fmt.Errorf("--%s given twice", key)
			}
			if isSwitch {
				if !inline {
					val = "true"
				}
			} else if !inline {
				if i+1 >= len(args) {
					return nil, nil, fmt.Errorf("missing value for --%s", key)
				}
				i++
				val = args[i]
			}
			f.set(key, val)
		} else if strings.HasPrefix(a, "-") && len(a) > 1 {
			return nil, nil, fmt.Errorf("unknown flag %s for %s", a, cmd)
		} else {
			pos = append(pos, a)
		}
	}
	return pos, f, nil
}

// parsePolicyTTLSeconds parses human durations (e.g. 7d, 14d, 24h, 30m) or 0 (disable).
func parsePolicyTTLSeconds(raw, flagName string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("%s cannot be empty", flagName)
	}
	if s == "0" || s == "0s" || s == "0m" || s == "0h" || s == "0d" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") && len(s) > 1 {
		days, err := strconv.ParseInt(s[:len(s)-1], 10, 64)
		if err != nil || days <= 0 || days > 36500 {
			return 0, fmt.Errorf("%s: invalid duration %q (use e.g. 30m, 24h, 7d, 14d, or 0)", flagName, raw)
		}
		return days * 86400, nil
	}
	d, err := client.ParseRefmonDuration(s)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", flagName, err)
	}
	secs := int64(d / time.Second)
	if secs <= 0 {
		return 0, fmt.Errorf("%s must be 0 or at least 1s", flagName)
	}
	return secs, nil
}

func parseNonNegativeInt(raw, flagName string) (int, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n < 0 || n > math.MaxInt32 {
		return 0, fmt.Errorf("%s must be a non-negative integer", flagName)
	}
	return int(n), nil
}

func formatPolicyTTL(secs int64) string {
	if secs <= 0 {
		return "0 (disabled)"
	}
	if secs%86400 == 0 {
		return fmt.Sprintf("%dd (%ds)", secs/86400, secs)
	}
	return fmt.Sprintf("%s (%ds)", (time.Duration(secs) * time.Second).String(), secs)
}

// FormatPolicy renders a human-readable summary of workspace memory policy.
func FormatPolicy(p *client.RefmonPolicy) string {
	var out strings.Builder
	fmt.Fprintf(&out, "tainted_ttl:     %s\n", formatPolicyTTL(p.TaintedTTLSeconds))
	fmt.Fprintf(&out, "screened_ttl:    %s\n", formatPolicyTTL(p.ScreenedTTLSeconds))
	fmt.Fprintf(&out, "clean_ttl:       %s\n", formatPolicyTTL(p.CleanTTLSeconds))
	fmt.Fprintf(&out, "write_limit:     %d\n", p.WriteLimit)
	fmt.Fprintf(&out, "supersede_limit: %d\n", p.SupersedeLimit)
	if p.UpdatedBy != "" {
		fmt.Fprintf(&out, "updated_by:      %s\n", p.UpdatedBy)
	}
	if ts := p.EffectiveUpdatedTime(); ts != "" {
		fmt.Fprintf(&out, "updated_at:      %s\n", ts)
	}
	return out.String()
}

func runPolicy(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, PolicyUsage())
		return 0
	}

	sub := "get"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if wantsHelp(rest) {
		fmt.Fprint(stderr, PolicyUsage())
		return 0
	}

	switch sub {
	case "get":
		f, err := parseStrictFlags("policy get", rest, nil, []string{"json"})
		if err != nil {
			fmt.Fprintf(stderr, "kb policy: %v\n", err)
			return 2
		}
		asJSON := parseBoolFlagVal(f, "json")
		pol, raw, err := client.RefmonGetPolicy(cfg, send)
		if err != nil {
			return handleCommandError("kb policy", err, asJSON, stdout, stderr)
		}
		if asJSON {
			fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
			return 0
		}
		fmt.Fprint(stdout, FormatPolicy(pol))
		return 0

	case "set":
		f, err := parseStrictFlags(
			"policy set",
			rest,
			[]string{"tainted-ttl", "screened-ttl", "clean-ttl", "write-threshold", "supersede-threshold", "write-limit", "supersede-limit"},
			[]string{"json"},
		)
		if err != nil {
			fmt.Fprintf(stderr, "kb policy set: %v\n", err)
			return 2
		}
		asJSON := parseBoolFlagVal(f, "json")
		var req client.RefmonPolicyUpdate
		changed := false

		if f.has("tainted-ttl") {
			secs, err := parsePolicyTTLSeconds(f.get("tainted-ttl"), "--tainted-ttl")
			if err != nil {
				fmt.Fprintf(stderr, "kb policy set: %v\n", err)
				return 2
			}
			req.TaintedTTLSeconds = &secs
			changed = true
		}
		if f.has("screened-ttl") {
			secs, err := parsePolicyTTLSeconds(f.get("screened-ttl"), "--screened-ttl")
			if err != nil {
				fmt.Fprintf(stderr, "kb policy set: %v\n", err)
				return 2
			}
			req.ScreenedTTLSeconds = &secs
			changed = true
		}
		if f.has("clean-ttl") {
			secs, err := parsePolicyTTLSeconds(f.get("clean-ttl"), "--clean-ttl")
			if err != nil {
				fmt.Fprintf(stderr, "kb policy set: %v\n", err)
				return 2
			}
			req.CleanTTLSeconds = &secs
			changed = true
		}
		if f.has("write-threshold") && f.has("write-limit") {
			fmt.Fprintf(stderr, "kb policy set: specify either --write-threshold or --write-limit, not both\n")
			return 2
		}
		if f.has("write-threshold") {
			n, err := parseNonNegativeInt(f.get("write-threshold"), "--write-threshold")
			if err != nil {
				fmt.Fprintf(stderr, "kb policy set: %v\n", err)
				return 2
			}
			req.WriteLimit = &n
			changed = true
		} else if f.has("write-limit") {
			n, err := parseNonNegativeInt(f.get("write-limit"), "--write-limit")
			if err != nil {
				fmt.Fprintf(stderr, "kb policy set: %v\n", err)
				return 2
			}
			req.WriteLimit = &n
			changed = true
		}
		if f.has("supersede-threshold") && f.has("supersede-limit") {
			fmt.Fprintf(stderr, "kb policy set: specify either --supersede-threshold or --supersede-limit, not both\n")
			return 2
		}
		if f.has("supersede-threshold") {
			n, err := parseNonNegativeInt(f.get("supersede-threshold"), "--supersede-threshold")
			if err != nil {
				fmt.Fprintf(stderr, "kb policy set: %v\n", err)
				return 2
			}
			req.SupersedeLimit = &n
			changed = true
		} else if f.has("supersede-limit") {
			n, err := parseNonNegativeInt(f.get("supersede-limit"), "--supersede-limit")
			if err != nil {
				fmt.Fprintf(stderr, "kb policy set: %v\n", err)
				return 2
			}
			req.SupersedeLimit = &n
			changed = true
		}
		if !changed {
			fmt.Fprintf(stderr, "kb policy set: specify at least one policy option (--tainted-ttl, --screened-ttl, --clean-ttl, --write-threshold, --supersede-threshold)\n")
			return 2
		}

		pol, raw, err := client.RefmonSetPolicy(cfg, req, send)
		if err != nil {
			return handleCommandError("kb policy set", err, asJSON, stdout, stderr)
		}
		if asJSON {
			fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
			return 0
		}
		fmt.Fprint(stdout, FormatPolicy(pol))
		return 0

	default:
		fmt.Fprintf(stderr, "kb policy: unknown subcommand %q (expected 'get' or 'set')\n", sub)
		return 2
	}
}

func isValidSnapshotName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.'
		if !ok {
			return false
		}
	}
	return true
}

func shortHash(h string) string {
	s := strings.TrimSpace(h)
	if s == "" {
		return "-"
	}
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

// FormatSnapshotsTable renders an aligned table of named Merkle snapshots.
func FormatSnapshotsTable(snaps []client.RefmonSnapshot) string {
	if len(snaps) == 0 {
		return "(no snapshots)\n"
	}
	nameW := len("NAME")
	seqW := len("SEQ")
	rootW := len("MERKLE_ROOT")
	timeW := len("CREATED")

	rows := make([][5]string, len(snaps))
	for i, s := range snaps {
		seqS := strconv.FormatInt(s.MerkleSeq, 10)
		rootS := shortHash(s.MerkleRoot)
		timeS := s.EffectiveTime()
		noteS := strings.TrimSpace(s.Note)
		if noteS == "" {
			noteS = "-"
		}
		rows[i] = [5]string{s.Name, seqS, rootS, timeS, noteS}
		if len(s.Name) > nameW {
			nameW = len(s.Name)
		}
		if len(seqS) > seqW {
			seqW = len(seqS)
		}
		if len(rootS) > rootW {
			rootW = len(rootS)
		}
		if len(timeS) > timeW {
			timeW = len(timeS)
		}
	}

	var out strings.Builder
	writeRow := func(r [5]string) {
		padRight(&out, r[0], nameW+2)
		padRight(&out, r[1], seqW+2)
		padRight(&out, r[2], rootW+2)
		padRight(&out, r[3], timeW+2)
		out.WriteString(r[4])
		out.WriteByte('\n')
	}
	writeRow([5]string{"NAME", "SEQ", "MERKLE_ROOT", "CREATED", "NOTE"})
	for _, r := range rows {
		writeRow(r)
	}
	return out.String()
}

func runSnapshot(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, SnapshotUsage())
		return 0
	}

	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		rest = args[1:]
	}
	if wantsHelp(rest) {
		fmt.Fprint(stderr, SnapshotUsage())
		return 0
	}

	switch sub {
	case "list":
		f, err := parseStrictFlags("snapshot list", rest, nil, []string{"json"})
		if err != nil {
			fmt.Fprintf(stderr, "kb snapshot: %v\n", err)
			return 2
		}
		asJSON := parseBoolFlagVal(f, "json")
		snaps, raw, err := client.RefmonListSnapshots(cfg, send)
		if err != nil {
			return handleCommandError("kb snapshot", err, asJSON, stdout, stderr)
		}
		if asJSON {
			fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
			return 0
		}
		fmt.Fprint(stdout, FormatSnapshotsTable(snaps))
		return 0

	case "create":
		pos, f, err := parseMixedArgs("snapshot create", rest, []string{"note"}, []string{"json"})
		if err != nil {
			fmt.Fprintf(stderr, "kb snapshot create: %v\n", err)
			return 2
		}
		if len(pos) != 1 {
			fmt.Fprintf(stderr, "kb snapshot create: requires exactly one snapshot <name>\n")
			return 2
		}
		name := strings.TrimSpace(pos[0])
		if !isValidSnapshotName(name) {
			fmt.Fprintf(stderr, "kb snapshot create: invalid snapshot name %q (must match ^[a-zA-Z0-9_.-]{1,64}$)\n", name)
			return 2
		}
		note := f.get("note")
		asJSON := parseBoolFlagVal(f, "json")
		snap, raw, err := client.RefmonCreateSnapshot(cfg, name, note, send)
		if err != nil {
			return handleCommandError("kb snapshot create", err, asJSON, stdout, stderr)
		}
		if asJSON {
			fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
			return 0
		}
		fmt.Fprintf(stdout, "created snapshot %s seq=%d merkle_root=%s\n", snap.Name, snap.MerkleSeq, shortHash(snap.MerkleRoot))
		return 0

	default:
		fmt.Fprintf(stderr, "kb snapshot: unknown subcommand %q (expected 'list' or 'create')\n", sub)
		return 2
	}
}

// FormatRollbackReport renders the rollback preview or applied result.
func FormatRollbackReport(rep *client.RefmonRollbackReport, dryRun bool) string {
	var out strings.Builder
	if rep.DryRun || dryRun {
		out.WriteString("DRY RUN (preview only; no changes applied)\n")
	}
	if rep.Snapshot != "" {
		fmt.Fprintf(&out, "snapshot:            %s\n", rep.Snapshot)
	}
	fmt.Fprintf(&out, "target_seq:          %d\n", rep.TargetSeq)
	if rep.PlanHash != "" {
		fmt.Fprintf(&out, "plan_hash:           %s\n", rep.PlanHash)
	}
	fmt.Fprintf(&out, "revoked_entries:     %s\n", formatInt64List(rep.RevokedEntries))
	fmt.Fprintf(&out, "restored_entries:    %s\n", formatInt64List(rep.RestoredEntries))
	if len(rep.SkippedRestores) > 0 {
		fmt.Fprintf(&out, "skipped_restores:    %s\n", formatInt64List(rep.SkippedRestores))
	}
	if len(rep.UnloggedEntries) > 0 {
		fmt.Fprintf(&out, "unlogged_entries:    %s\n", formatInt64List(rep.UnloggedEntries))
	}
	fmt.Fprintf(&out, "notified_readers:    %s\n", formatInt64List(rep.NotifiedReaders))
	fmt.Fprintf(&out, "preserved_firewalls: %s\n", formatInt64List(rep.PreservedFirewalls))
	return out.String()
}

func parseNonNegativeInt64(raw, flagName string) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", flagName)
	}
	return n, nil
}

func runRollback(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, RollbackUsage())
		return 0
	}
	f, err := parseStrictFlags(
		"rollback",
		args,
		[]string{"to-seq", "snapshot", "plan-hash"},
		[]string{"dry-run", "yes", "include-verified", "json"},
	)
	if err != nil {
		fmt.Fprintf(stderr, "kb rollback: %v\n", err)
		return 2
	}
	hasSeq := f.has("to-seq")
	hasSnap := f.has("snapshot")
	if !hasSeq && !hasSnap {
		fmt.Fprintf(stderr, "kb rollback: specify --to-seq <n> or --snapshot <name>\n")
		return 2
	}
	if hasSeq && hasSnap {
		fmt.Fprintf(stderr, "kb rollback: specify either --to-seq or --snapshot, not both\n")
		return 2
	}

	dryRun := parseBoolFlagVal(f, "dry-run")
	confirmed := parseBoolFlagVal(f, "yes")
	if !dryRun && !confirmed {
		fmt.Fprintf(stderr, "kb rollback: applying rollback requires --yes (run with --dry-run first to preview)\n")
		return 2
	}

	req := client.RefmonRollbackRequest{
		DryRun:          dryRun,
		IncludeVerified: parseBoolFlagVal(f, "include-verified"),
		PlanHash:        strings.ToLower(strings.TrimSpace(f.get("plan-hash"))),
	}
	if hasSeq {
		seq, err := parseNonNegativeInt64(f.get("to-seq"), "--to-seq")
		if err != nil {
			fmt.Fprintf(stderr, "kb rollback: %v\n", err)
			return 2
		}
		req.ToSeq = &seq
	} else {
		snap := strings.TrimSpace(f.get("snapshot"))
		if !isValidSnapshotName(snap) {
			fmt.Fprintf(stderr, "kb rollback: invalid --snapshot %q\n", snap)
			return 2
		}
		req.Snapshot = snap
	}

	asJSON := parseBoolFlagVal(f, "json")
	rep, raw, err := client.RefmonRollback(cfg, req, send)
	if err != nil {
		return handleCommandError("kb rollback", err, asJSON, stdout, stderr)
	}
	if asJSON {
		fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	fmt.Fprint(stdout, FormatRollbackReport(rep, req.DryRun))
	return 0
}

// FormatAnomaliesTable renders an aligned table of detected anomalies.
func FormatAnomaliesTable(anomalies []client.RefmonAnomaly) string {
	if len(anomalies) == 0 {
		return "(no anomalies)\n"
	}
	idW := len("ID")
	kindW := len("KIND")
	sevW := len("SEVERITY")
	prinW := len("PRINCIPAL")
	countW := len("COUNT")
	entryW := len("ENTRY_ID")
	ackedW := len("ACKED")
	timeW := len("TIME")

	rows := make([][9]string, len(anomalies))
	for i, a := range anomalies {
		idS := strconv.FormatInt(a.ID, 10)
		kindS := a.Kind
		if kindS == "" {
			kindS = "-"
		}
		sevS := a.Severity
		if sevS == "" {
			sevS = "-"
		}
		prinS := strings.TrimSpace(a.Principal)
		if prinS == "" {
			if a.CapID > 0 {
				prinS = fmt.Sprintf("cap:%d", a.CapID)
			} else {
				prinS = "-"
			}
		}
		countS := "-"
		if a.Count > 0 {
			countS = strconv.Itoa(a.Count)
		}
		entryS := "-"
		if a.EntryID > 0 {
			entryS = strconv.FormatInt(a.EntryID, 10)
		}
		ackedS := strconv.FormatBool(a.Acked)
		timeS := a.EffectiveTime()
		summaryS := strings.TrimSpace(a.Summary)
		if summaryS == "" {
			summaryS = "-"
		}
		rows[i] = [9]string{idS, kindS, sevS, prinS, countS, entryS, ackedS, timeS, summaryS}

		if len(idS) > idW {
			idW = len(idS)
		}
		if len(kindS) > kindW {
			kindW = len(kindS)
		}
		if len(sevS) > sevW {
			sevW = len(sevS)
		}
		if len(prinS) > prinW {
			prinW = len(prinS)
		}
		if len(countS) > countW {
			countW = len(countS)
		}
		if len(entryS) > entryW {
			entryW = len(entryS)
		}
		if len(ackedS) > ackedW {
			ackedW = len(ackedS)
		}
		if len(timeS) > timeW {
			timeW = len(timeS)
		}
	}

	var out strings.Builder
	writeRow := func(r [9]string) {
		padRight(&out, r[0], idW+2)
		padRight(&out, r[1], kindW+2)
		padRight(&out, r[2], sevW+2)
		padRight(&out, r[3], prinW+2)
		padRight(&out, r[4], countW+2)
		padRight(&out, r[5], entryW+2)
		padRight(&out, r[6], ackedW+2)
		padRight(&out, r[7], timeW+2)
		out.WriteString(r[8])
		out.WriteByte('\n')
	}
	writeRow([9]string{"ID", "KIND", "SEVERITY", "PRINCIPAL", "COUNT", "ENTRY_ID", "ACKED", "TIME", "SUMMARY"})
	for _, r := range rows {
		writeRow(r)
	}
	return out.String()
}

func runAnomalies(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, AnomaliesUsage())
		return 0
	}
	f, err := parseStrictFlags("anomalies", args, []string{"ack"}, []string{"unacked", "json"})
	if err != nil {
		fmt.Fprintf(stderr, "kb anomalies: %v\n", err)
		return 2
	}
	asJSON := parseBoolFlagVal(f, "json")
	unacked := parseBoolFlagVal(f, "unacked")
	if f.has("ack") && unacked {
		fmt.Fprintf(stderr, "kb anomalies: cannot combine --ack with --unacked\n")
		return 2
	}

	if f.has("ack") {
		id, err := parsePositiveInt64(f.get("ack"), "--ack")
		if err != nil {
			fmt.Fprintf(stderr, "kb anomalies: %v\n", err)
			return 2
		}
		ack, raw, err := client.RefmonAckAnomaly(cfg, id, send)
		if err != nil {
			return handleCommandError("kb anomalies", err, asJSON, stdout, stderr)
		}
		if asJSON {
			fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
			return 0
		}
		fmt.Fprintf(stdout, "acknowledged anomaly #%d\n", ack.ID)
		return 0
	}

	list, raw, err := client.RefmonListAnomalies(cfg, unacked, send)
	if err != nil {
		return handleCommandError("kb anomalies", err, asJSON, stdout, stderr)
	}
	if asJSON {
		fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
		return 0
	}
	fmt.Fprint(stdout, FormatAnomaliesTable(list))
	return 0
}

func loadPayloadArg(raw string) (string, error) {
	if strings.HasPrefix(raw, "@") {
		path := strings.TrimSpace(raw[1:])
		if path == "" {
			return "", fmt.Errorf("--payload file path is empty")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "{") {
		return raw, nil
	}
	if info, err := os.Stat(raw); err == nil && !info.IsDir() {
		b, err := os.ReadFile(raw)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	return raw, nil
}

func runSegmentSchema(cfg *config.Config, args []string, stdout, stderr io.Writer, send client.SendFunc) int {
	if wantsHelp(args) {
		fmt.Fprint(stderr, SegmentSchemaUsage())
		return 0
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, SegmentSchemaUsage())
		return 2
	}
	sub := args[0]
	rest := args[1:]
	if wantsHelp(rest) {
		fmt.Fprint(stderr, SegmentSchemaUsage())
		return 0
	}

	switch sub {
	case "validate":
		f, err := parseStrictFlags("segment-schema validate", rest, []string{"file", "payload"}, []string{"json"})
		if err != nil {
			fmt.Fprintf(stderr, "kb segment-schema validate: %v\n", err)
			return 2
		}
		asJSON := parseBoolFlagVal(f, "json")
		if !f.has("file") || !f.has("payload") {
			fmt.Fprintf(stderr, "kb segment-schema validate: requires --file <schema.json> and --payload <json-or-file>\n")
			return 2
		}
		schemaBytes, err := os.ReadFile(strings.TrimSpace(f.get("file")))
		if err != nil {
			fmt.Fprintf(stderr, "kb segment-schema validate: read schema: %v\n", err)
			return 1
		}
		schema, err := refmon.ParseSegmentSchema(string(schemaBytes))
		if err != nil {
			if asJSON {
				b, _ := json.MarshalIndent(map[string]any{"valid": false, "error": err.Error()}, "", "  ")
				fmt.Fprintln(stdout, string(b))
			} else {
				fmt.Fprintf(stderr, "FAIL: %v\n", err)
			}
			return 1
		}
		payload, err := loadPayloadArg(f.get("payload"))
		if err != nil {
			fmt.Fprintf(stderr, "kb segment-schema validate: read payload: %v\n", err)
			return 1
		}
		if err := refmon.ValidatePayloadAgainstSchema(schema, payload); err != nil {
			if asJSON {
				b, _ := json.MarshalIndent(map[string]any{
					"valid":  false,
					"schema": schema.Name,
					"error":  err.Error(),
				}, "", "  ")
				fmt.Fprintln(stdout, string(b))
			} else {
				fmt.Fprintf(stderr, "FAIL: %v\n", err)
			}
			return 1
		}
		if asJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"valid":  true,
				"schema": schema.Name,
			}, "", "  ")
			fmt.Fprintln(stdout, string(b))
		} else {
			fmt.Fprintf(stdout, "OK payload matches schema %q\n", schema.Name)
		}
		return 0

	case "set":
		pos, f, err := parseMixedArgs("segment-schema set", rest, []string{"file"}, []string{"clear", "json"})
		if err != nil {
			fmt.Fprintf(stderr, "kb segment-schema set: %v\n", err)
			return 2
		}
		if len(pos) != 1 {
			fmt.Fprintf(stderr, "kb segment-schema set: requires <seg-id>\n")
			return 2
		}
		segID, err := parsePositiveInt64(pos[0], "<seg-id>")
		if err != nil {
			fmt.Fprintf(stderr, "kb segment-schema set: %v\n", err)
			return 2
		}
		hasFile := f.has("file")
		clearSchema := parseBoolFlagVal(f, "clear")
		if hasFile == clearSchema {
			fmt.Fprintf(stderr, "kb segment-schema set: specify either --file <path> or --clear\n")
			return 2
		}
		asJSON := parseBoolFlagVal(f, "json")

		var schemaRaw string
		var parsedName string
		if hasFile {
			b, err := os.ReadFile(strings.TrimSpace(f.get("file")))
			if err != nil {
				fmt.Fprintf(stderr, "kb segment-schema set: read schema: %v\n", err)
				return 1
			}
			parsed, err := refmon.ParseSegmentSchema(string(b))
			if err != nil {
				fmt.Fprintf(stderr, "kb segment-schema set: invalid schema: %v\n", err)
				return 2
			}
			schemaRaw = string(b)
			parsedName = parsed.Name
		}

		res, raw, err := client.RefmonSetSegmentSchema(cfg, segID, schemaRaw, send)
		if err != nil {
			return handleCommandError("kb segment-schema set", err, asJSON, stdout, stderr)
		}
		if asJSON {
			fmt.Fprintln(stdout, strings.TrimSpace(string(raw)))
			return 0
		}
		if clearSchema || res.Cleared {
			fmt.Fprintf(stdout, "cleared schema for segment %d\n", res.SegmentID)
			return 0
		}
		name := res.SchemaName
		if name == "" {
			name = parsedName
		}
		fmt.Fprintf(stdout, "set schema %q on segment %d\n", name, res.SegmentID)
		return 0

	default:
		fmt.Fprintf(stderr, "kb segment-schema: unknown subcommand %q (expected 'set' or 'validate')\n", sub)
		return 2
	}
}
