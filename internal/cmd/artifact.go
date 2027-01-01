package cmd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
)

const (
	artifactTTLMax  int64 = 10 * 365 * 24 * 60 * 60
	artifactTimeout       = 10 * time.Minute
)

// ArtifactCli holds a parsed `kb artifact` command.
type ArtifactCli struct {
	Sub     string
	JSON    bool
	Out     string
	MetaOut string
	Have    string
	Want    string
	Req     *client.Request
}

// ArtifactUsage returns usage help for `kb artifact`.
func ArtifactUsage() string {
	return `Usage: kb artifact <subcommand> [arguments]
  put <file> --name <name> [--ttl 7d|24h|30m|3600|pin] [--project P] [--version V]
      [--sig S | --sig-file PATH] [--content-type MIME] [--json]
       store a file, in place of what the name had. Kept for 7 days unless --ttl says
       otherwise; --ttl pin (or 0) keeps it until it is removed
  list [--project P] [--prefix PFX] [--json]
  info <name> [--json]
  get <name> [-o <path>] [--if-none-match <sha256>] [--verify-sha256 <sha256>] [--meta-out <path>]
       download to <path> (default: the last part of the name). Prints "not modified" and
       writes nothing when it still is the --if-none-match one. --meta-out writes name,
       hash, version, signature and updated_at as JSON
  rm <name>
Names: A-Z a-z 0-9 . _ - in parts separated by /, such as releases/app.tar.gz.
Keys need artifacts:read (list/info/get) or artifacts:write (put/rm); read and write cover them.
`
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ParseArtifactTTL converts "7d", "24h", "30m", "90s", "3600", "0", or "pin" to seconds.
func ParseArtifactTTL(raw string) (int64, error) {
	t := strings.TrimSpace(raw)
	if t == "pin" {
		return 0, nil
	}
	unit := int64(1)
	digits := t
	if len(t) > 1 {
		last := t[len(t)-1]
		switch last {
		case 'd':
			unit = 86400
			digits = t[:len(t)-1]
		case 'h':
			unit = 3600
			digits = t[:len(t)-1]
		case 'm':
			unit = 60
			digits = t[:len(t)-1]
		case 's':
			digits = t[:len(t)-1]
		}
	}
	if len(digits) == 0 || len(digits) > 12 {
		return 0, fmt.Errorf("invalid --ttl '%s' (7d, 24h, 30m, seconds, or pin to keep it)", raw)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("invalid --ttl '%s' (7d, 24h, 30m, seconds, or pin to keep it)", raw)
		}
	}
	n, err := strconv.ParseInt(digits, 10, 64)
	if err != nil || n*unit > artifactTTLMax {
		return 0, fmt.Errorf("--ttl must be at most 10 years (3650d); pin keeps an artifact until it is removed")
	}
	return n * unit, nil
}

func parseSHAFlag(f *flagMap, key string) (string, error) {
	if !f.has(key) {
		return "", nil
	}
	s := strings.ToLower(strings.TrimSpace(f.get(key)))
	if len(s) > 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	if !client.IsSHA256Hex(s) {
		return "", fmt.Errorf("--%s takes a SHA-256: 64 hex digits", key)
	}
	return s, nil
}

func setArtifactHeader(req *client.Request, flag, name, value string) error {
	if value == "" {
		return nil
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] == 0x7f {
			return fmt.Errorf("%s must be one line of text", flag)
		}
	}
	if req.Headers == nil {
		req.Headers = make(map[string]string)
	}
	req.Headers[name] = value
	return nil
}

func artifactFlagOK(sub, key string) bool {
	switch sub {
	case "put":
		return containsStr([]string{"name", "ttl", "project", "version", "sig", "sig-file", "content-type", "json"}, key)
	case "list":
		return containsStr([]string{"project", "prefix", "json"}, key)
	case "info":
		return key == "json"
	case "get":
		return containsStr([]string{"output", "if-none-match", "verify-sha256", "meta-out"}, key)
	default:
		return false
	}
}

// ArtifactCLIRequest parses `kb artifact` arguments into an ArtifactCli.
func ArtifactCLIRequest(cfg *config.Config, args []string) (*ArtifactCli, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("artifact requires a subcommand (put, list, info, get, rm)")
	}
	sub := args[0]
	if sub == "ls" {
		sub = "list"
	}
	if sub == "delete" {
		sub = "rm"
	}
	if !containsStr([]string{"put", "list", "info", "get", "rm"}, sub) {
		return nil, fmt.Errorf("unknown artifact subcommand '%s' (put, list, info, get, rm)", sub)
	}

	f := newFlagMap()
	var pos []string
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || len(a) < 2 {
			pos = append(pos, a)
			continue
		}
		key := ""
		if a == "-o" {
			key = "output"
		} else if strings.HasPrefix(a, "--") {
			key = a[2:]
		}
		val := ""
		eq := strings.IndexByte(key, '=')
		if eq >= 0 {
			val = key[eq+1:]
			key = key[:eq]
		}
		if !artifactFlagOK(sub, key) {
			return nil, fmt.Errorf("unknown flag %s for artifact %s", a, sub)
		}
		if key == "json" {
			val = "true"
		} else if eq < 0 {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("missing value for %s", a)
			}
			i++
			val = args[i]
		}
		f.set(key, val)
	}

	c := &ArtifactCli{
		Sub:  sub,
		JSON: f.has("json"),
		Req: &client.Request{
			Method:  "GET",
			Headers: make(map[string]string),
			Timeout: artifactTimeout,
		},
	}

	if sub == "list" {
		if len(pos) > 0 {
			return nil, fmt.Errorf("artifact list takes no positional arguments (--prefix narrows it)")
		}
		var qs strings.Builder
		proj := cfg.Project
		if f.has("project") {
			proj = f.get("project")
		}
		client.AddQueryParam(&qs, "project", proj)
		client.AddQueryParam(&qs, "prefix", f.get("prefix"))
		c.Req.Path = "/v1/artifacts" + qs.String()
		return c, nil
	}

	if len(pos) != 1 {
		if sub == "put" {
			return nil, fmt.Errorf("artifact put requires one file")
		}
		return nil, fmt.Errorf("one artifact name is required")
	}
	name := pos[0]
	if sub == "put" {
		name = f.get("name")
		if name == "" {
			return nil, fmt.Errorf("artifact put requires --name")
		}
	}
	if !client.IsArtifactNameOK(name) {
		return nil, fmt.Errorf("invalid artifact name '%s' (1-160 of A-Z a-z 0-9 . _ - and /, no empty, . or .. parts, not ending in download)", name)
	}
	c.Req.Path = "/v1/artifacts/" + name

	switch sub {
	case "rm":
		c.Req.Method = "DELETE"
	case "get":
		c.Req.Path = "/v1/artifacts/" + name + "/download"
		outPath := f.get("output")
		if outPath == "" {
			if slash := strings.LastIndexByte(name, '/'); slash >= 0 {
				outPath = name[slash+1:]
			} else {
				outPath = name
			}
		}
		c.Out = outPath
		c.MetaOut = f.get("meta-out")
		have, err := parseSHAFlag(f, "if-none-match")
		if err != nil {
			return nil, err
		}
		want, err := parseSHAFlag(f, "verify-sha256")
		if err != nil {
			return nil, err
		}
		c.Have = have
		c.Want = want
		if c.Have != "" {
			c.Req.Headers["If-None-Match"] = `"` + c.Have + `"`
		}
	case "put":
		c.Req.Method = "PUT"
		if f.has("sig") && f.has("sig-file") {
			return nil, fmt.Errorf("use either --sig or --sig-file, not both")
		}
		if f.has("ttl") {
			secs, err := ParseArtifactTTL(f.get("ttl"))
			if err != nil {
				return nil, err
			}
			c.Req.Headers["X-Artifact-TTL"] = strconv.FormatInt(secs, 10)
		}
		proj := cfg.Project
		if f.has("project") {
			proj = f.get("project")
		}
		if err := setArtifactHeader(c.Req, "--project", "X-Artifact-Project", proj); err != nil {
			return nil, err
		}
		if err := setArtifactHeader(c.Req, "--version", "X-Artifact-Version", strings.TrimSpace(f.get("version"))); err != nil {
			return nil, err
		}
		sig := f.get("sig")
		if f.has("sig-file") {
			rawSig, err := os.ReadFile(f.get("sig-file"))
			if err != nil {
				return nil, err
			}
			sig = strings.TrimSpace(string(rawSig))
			if sig == "" {
				return nil, fmt.Errorf("the --sig-file is empty")
			}
		}
		if err := setArtifactHeader(c.Req, "the signature", "X-Artifact-Signature", strings.TrimSpace(sig)); err != nil {
			return nil, err
		}
		ct := strings.TrimSpace(f.get("content-type"))
		for i := 0; i < len(ct); i++ {
			if ct[i] < 0x20 || ct[i] == 0x7f {
				return nil, fmt.Errorf("--content-type must be one line of text")
			}
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
		c.Req.ContentType = ct
		body, err := os.ReadFile(pos[0])
		if err != nil {
			return nil, err
		}
		if len(body) == 0 {
			return nil, fmt.Errorf("%s is empty", pos[0])
		}
		c.Req.Body = body
	}
	return c, nil
}

func artifactSize(n int64) string {
	if n >= 1024*1024 {
		return fmt.Sprintf("%.1f MiB", float64(n)/1048576.0)
	}
	if n >= 1024 {
		return fmt.Sprintf("%.1f KiB", float64(n)/1024.0)
	}
	return fmt.Sprintf("%d B", n)
}

func artifactLeft(expiresAt, nowMS int64) string {
	if expiresAt <= 0 {
		return "pinned"
	}
	diff := expiresAt - nowMS
	if diff < 0 {
		diff = 0
	}
	s := diff / 1000
	if s >= 2*86400 {
		return fmt.Sprintf("in %dd", s/86400)
	}
	if s >= 2*3600 {
		return fmt.Sprintf("in %dh", s/3600)
	}
	if s >= 60 {
		return fmt.Sprintf("in %dm", s/60)
	}
	return fmt.Sprintf("in %ds", s)
}

func artifactAgo(ms, nowMS int64) string {
	if ms <= 0 {
		return "never"
	}
	d := (nowMS - ms) / 1000
	if d < 60 {
		return "just now"
	}
	if d < 3600 {
		return fmt.Sprintf("%dm ago", d/60)
	}
	if d < 86400 {
		return fmt.Sprintf("%dh ago", d/3600)
	}
	return fmt.Sprintf("%dd ago", d/86400)
}

func artifactShortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func writeArtifactRow(out *strings.Builder, name, size, ver, left, sha string, nameW, verW int) {
	padRight(out, name, nameW+2)
	padRight(out, size, 12)
	padRight(out, ver, verW+2)
	padRight(out, left, 10)
	out.WriteString(sha)
	out.WriteByte('\n')
}

func formatArtifactList(items []any, nowMS int64) string {
	if len(items) == 0 {
		return "(no artifacts)\n"
	}
	nameW := 4
	verW := 7
	for _, raw := range items {
		a, _ := raw.(map[string]any)
		if l := len(mapStr(a, "name")); l > nameW {
			nameW = l
		}
		if l := len(mapStr(a, "version")); l > verW {
			verW = l
		}
	}
	var out strings.Builder
	writeArtifactRow(&out, "NAME", "SIZE", "VERSION", "EXPIRES", "SHA256", nameW, verW)
	for _, raw := range items {
		a, _ := raw.(map[string]any)
		ver := mapStr(a, "version")
		if ver == "" {
			ver = "-"
		}
		writeArtifactRow(
			&out,
			mapStr(a, "name"),
			artifactSize(mapInt(a, "size")),
			ver,
			artifactLeft(mapInt(a, "expires_at"), nowMS),
			artifactShortHash(mapStr(a, "hash")),
			nameW,
			verW,
		)
	}
	return out.String()
}

func formatArtifactInfo(a map[string]any, nowMS int64) string {
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n", mapStr(a, "name"))
	fmt.Fprintf(&out, "  sha256:    %s\n  size:      %d bytes\n  type:      %s\n",
		mapStr(a, "hash"), mapInt(a, "size"), mapStr(a, "mime"))
	for _, kv := range [][2]string{
		{"project", "  project:   "},
		{"version", "  version:   "},
		{"signature", "  signature: "},
	} {
		if v := mapStr(a, kv[0]); v != "" {
			fmt.Fprintf(&out, "%s%s\n", kv[1], v)
		}
	}
	left := artifactLeft(mapInt(a, "expires_at"), nowMS)
	if left == "pinned" {
		left = "never (pinned)"
	}
	fmt.Fprintf(&out, "  updated:   %s\n  expires:   %s\n", artifactAgo(mapInt(a, "updated_at"), nowMS), left)
	return out.String()
}

func artifactMetaJSON(name, hash string, resp *client.Response) ([]byte, error) {
	updatedStr := resp.Headers.Get("X-Artifact-Updated-At")
	updated, err := strconv.ParseInt(updatedStr, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("the server did not say when the artifact was updated")
	}
	b, err := json.Marshal(struct {
		Name      string `json:"name"`
		Hash      string `json:"hash"`
		Version   string `json:"version"`
		Signature string `json:"signature"`
		UpdatedAt int64  `json:"updated_at"`
	}{
		Name:      name,
		Hash:      hash,
		Version:   resp.Headers.Get("X-Artifact-Version"),
		Signature: resp.Headers.Get("X-Artifact-Signature"),
		UpdatedAt: updated,
	})
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func artifactSave(c *ArtifactCli, resp *client.Response) (string, error) {
	if resp.Status == 304 {
		if c.Have == "" {
			return "", fmt.Errorf("the server answered 304 to a request without --if-none-match")
		}
		if c.Want != "" && c.Want != c.Have {
			return "", fmt.Errorf("the artifact is still the --if-none-match one, which is not the --verify-sha256 one")
		}
		return "not modified\n", nil
	}
	if resp.Status != 200 {
		return "", client.HTTPError(resp)
	}
	got := sha256Hex(resp.Body)
	said := strings.ToLower(strings.TrimSpace(resp.Headers.Get("X-Artifact-SHA256")))
	if said == "" {
		return "", fmt.Errorf("the server did not send X-Artifact-SHA256; nothing was written")
	}
	if said != got {
		return "", fmt.Errorf("SHA-256 mismatch: received %s, the server says %s; nothing was written", got, said)
	}
	if c.Want != "" && c.Want != got {
		return "", fmt.Errorf("SHA-256 mismatch: received %s, --verify-sha256 is %s; nothing was written", got, c.Want)
	}
	name := strings.TrimSuffix(strings.TrimPrefix(c.Req.Path, "/v1/artifacts/"), "/download")
	var meta []byte
	if c.MetaOut != "" {
		var err error
		meta, err = artifactMetaJSON(name, got, resp)
		if err != nil {
			return "", err
		}
	}
	if err := config.WriteFileAtomic(c.Out, resp.Body, 0o644); err != nil {
		return "", err
	}
	if c.MetaOut != "" {
		if err := config.WriteFileAtomic(c.MetaOut, meta, 0o644); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s  %s  sha256 %s\n", c.Out, artifactSize(int64(len(resp.Body))), got), nil
}

// ArtifactExecute executes a parsed ArtifactCli request with SHA-256 verification.
func ArtifactExecute(cfg *config.Config, c *ArtifactCli, nowMS int64, send client.SendFunc) (string, error) {
	resp, err := send(cfg, c.Req)
	if err != nil {
		return "", err
	}
	if c.Sub == "get" {
		return artifactSave(c, resp)
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return "", client.HTTPError(resp)
	}
	var doc map[string]any
	if err := json.Unmarshal(resp.Body, &doc); err != nil {
		return "", err
	}
	if c.Sub == "put" {
		sent := sha256Hex(c.Req.Body)
		stored := mapStr(doc, "hash")
		if stored != sent {
			return "", fmt.Errorf("SHA-256 mismatch: sent %s, the server stored %s", sent, stored)
		}
	}
	if c.JSON {
		return string(resp.Body) + "\n", nil
	}
	switch c.Sub {
	case "list":
		items, _ := doc["artifacts"].([]any)
		return formatArtifactList(items, nowMS), nil
	case "info":
		return formatArtifactInfo(doc, nowMS), nil
	case "put":
		size := artifactSize(mapInt(doc, "size"))
		left := artifactLeft(mapInt(doc, "expires_at"), nowMS)
		prefix := "expires "
		if left == "pinned" {
			prefix = ""
		}
		return fmt.Sprintf("stored %s  %s  %s%s  sha256 %s\n", mapStr(doc, "name"), size, prefix, left, mapStr(doc, "hash")), nil
	default:
		return fmt.Sprintf("deleted=%v %s\n", mapBool(doc, "deleted"), mapStr(doc, "name")), nil
	}
}

func runArtifact(cfg *config.Config, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stderr, strings.TrimSpace(ArtifactUsage()))
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	c, err := ArtifactCLIRequest(cfg, args)
	if err != nil {
		fmt.Fprintf(stderr, "kb: %v\n", err)
		return 2
	}
	text, err := ArtifactExecute(cfg, c, time.Now().UnixMilli(), client.Send)
	if err != nil {
		return handleCommandError("kb", err, c.JSON, stdout, stderr)
	}
	fmt.Fprint(stdout, text)
	return 0
}
