package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/slatekb/cli/internal/client"
	"github.com/slatekb/cli/internal/config"
)

const dashboardSubcommands = "list, get, put, state, patch, promote, delete, dag"

// DashboardCli holds a parsed `kb dashboard` / `kb app` command.
type DashboardCli struct {
	Sub  string
	JSON bool
	Req  *client.Request
}

// DashboardUsage returns help text for `kb dashboard`.
func DashboardUsage() string {
	return `Usage: kb dashboard <subcommand> [arguments] [--json]
  list [--kind metrics|gallery|interactive] [--status disposable|permanent|archived|all]
       [--tag T] [--project P]          every dashboard, permanent first
  get <slug>                              kind, lifetime, dataset, state, recent submissions
  put <slug> [--title T] [--kind K] [--description D] [--dataset DS]
       [--panels JSON | --spec JSON | --dag JSON] [--file F|-] [--state JSON]
       [--ttl-ms N] [--permanent] [--tags a,b] [--project P]
       create or update in one call. --panels (or a dataset) charts live metrics;
       --spec '{"components":[...]}' makes an interactive or gallery dashboard. --file
       holds the whole request object, a spec, a dag, or a bare panels array; flags win
       over the file
  dag <slug> (--dag JSON | --file F|-) [--title T] [the other flags of put]
       a workflow graph: '{"nodes":[{"id":"a","label":"Build","status":"done"}],
       "edges":[{"from":"a","to":"b"}]}'
  state <slug> [--since ID]               the state and what people answered
  patch <slug> --state JSON [--replace]   change the state
  promote <slug>                          make permanent (admin)
  delete <slug>                           delete with its submissions / dataset (admin)
Panels: stat, gauge, kv, table, bar, timeseries, timeline, dag, markdown
`
}

func dashFlagIsSwitch(k string) bool {
	return k == "json" || k == "permanent" || k == "replace"
}

func dashFlagKnown(k string) bool {
	if dashFlagIsSwitch(k) {
		return true
	}
	return containsStr([]string{
		"kind", "status", "tag", "tags", "project", "title", "description", "dataset",
		"panels", "dag", "spec", "state", "file", "ttl-ms", "since",
	}, k)
}

func dashKindShown(kind string) string {
	if kind == "dashboard" {
		return "metrics"
	}
	return kind
}

func dashKindKnown(kind string) bool {
	return kind == "dashboard" || kind == "gallery" || kind == "interactive"
}

func needSlug(pos []string, sub string) (string, error) {
	if len(pos) != 1 {
		return "", fmt.Errorf("dashboard %s requires one dashboard slug", sub)
	}
	if !client.IsValidSlug(pos[0]) {
		return "", fmt.Errorf("invalid dashboard slug '%s' (lowercase letters, digits and dashes)", pos[0])
	}
	return pos[0], nil
}

func parseJSONFlag(f *flagMap, key, what string) (any, error) {
	var v any
	if err := json.Unmarshal([]byte(f.get(key)), &v); err != nil {
		return nil, fmt.Errorf("--%s must be %s", key, what)
	}
	return v, nil
}

func isDAGObj(v any) bool {
	m, ok := v.(map[string]any)
	if !ok {
		return false
	}
	_, isArr := m["nodes"].([]any)
	return isArr
}

func isDAGFile(m map[string]any) bool {
	for _, k := range []string{"spec", "spec_json", "components", "panels"} {
		if _, has := m[k]; has {
			return false
		}
	}
	return isDAGObj(m)
}

func buildDAGSpec(dag map[string]any, key string) map[string]any {
	node := make(map[string]any, len(dag)+1)
	node["type"] = "dag"
	for k, v := range dag {
		if k == "type" {
			continue
		}
		node[k] = v
	}
	return map[string]any{key: []any{node}}
}

func dashboardPutBody(cfg *config.Config, f *flagMap, slug string, stdin io.Reader) ([]byte, error) {
	ownSpec := f.has("spec") || f.has("panels") || f.has("dag")
	if f.has("dag") && (f.has("spec") || f.has("panels")) {
		return nil, fmt.Errorf("--dag cannot be combined with --spec or --panels")
	}
	dagKey := "components"
	if f.get("kind") == "dashboard" || (f.has("dataset") && !f.has("kind")) {
		dagKey = "panels"
	}

	payload := map[string]any{"slug": slug}
	fileHasProject := false
	fileHasTitle := false

	if f.has("file") {
		fileArg := f.get("file")
		var raw []byte
		var err error
		src := fileArg
		if fileArg == "" || fileArg == "-" {
			src = "stdin"
			if stdin == nil {
				return nil, fmt.Errorf("dashboard file stdin is unavailable")
			}
			raw, err = io.ReadAll(stdin)
		} else {
			raw, err = os.ReadFile(fileArg)
		}
		if err != nil {
			return nil, err
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, fmt.Errorf("dashboard file %s is not valid JSON", src)
		}
		switch r := doc.(type) {
		case []any:
			if !ownSpec {
				k := f.get("kind")
				key := "panels"
				if k == "interactive" || k == "gallery" {
					key = "components"
				}
				payload[key] = r
			}
		case map[string]any:
			_, hasPanels := r["panels"]
			_, hasComps := r["components"]
			_, hasTitle := r["title"]
			_, hasSpec := r["spec"]
			bareSpec := (hasPanels || hasComps) && !hasTitle && !hasSpec
			if isDAGFile(r) {
				if !ownSpec {
					payload["spec"] = buildDAGSpec(r, dagKey)
					if t, _ := r["title"].(string); strings.TrimSpace(t) != "" && !f.has("title") {
						payload["title"] = strings.TrimSpace(t)
						fileHasTitle = true
					}
				}
			} else if bareSpec && !ownSpec {
				payload["spec"] = r
			} else if !bareSpec {
				for k, v := range r {
					if k == "slug" {
						continue
					}
					if ownSpec && (k == "spec" || k == "panels" || k == "components" || k == "spec_json") {
						continue
					}
					if k == "project" {
						fileHasProject = true
					}
					if k == "title" {
						fileHasTitle = true
					}
					payload[k] = v
				}
			}
		default:
			return nil, fmt.Errorf("dashboard file %s must hold a JSON object or array", src)
		}
	}

	for _, k := range []string{"title", "description", "kind", "dataset"} {
		if f.has(k) {
			payload[k] = f.get(k)
		}
	}
	if f.has("kind") && !dashKindKnown(f.get("kind")) {
		return nil, fmt.Errorf("--kind must be metrics, gallery or interactive")
	}
	if f.has("tags") {
		payload["tags"] = splitCSV(f.get("tags"))
	}
	proj := ""
	if f.has("project") {
		proj = f.get("project")
	} else if !fileHasProject {
		proj = cfg.Project
	}
	if proj != "" {
		payload["project"] = proj
	}
	if f.has("panels") {
		pv, err := parseJSONFlag(f, "panels", "a JSON array of panels")
		if err != nil {
			return nil, err
		}
		if _, ok := pv.([]any); !ok {
			return nil, fmt.Errorf("--panels must be a JSON array of panels")
		}
		payload["panels"] = pv
	}
	if f.has("spec") {
		sv, err := parseJSONFlag(f, "spec", "a JSON object")
		if err != nil {
			return nil, err
		}
		_, isObj := sv.(map[string]any)
		_, isArr := sv.([]any)
		if !isObj && !isArr {
			return nil, fmt.Errorf("--spec must be a JSON object")
		}
		payload["spec"] = sv
	}
	if f.has("dag") {
		dv, err := parseJSONFlag(f, "dag", "a JSON object")
		if err != nil {
			return nil, err
		}
		if !isDAGObj(dv) {
			return nil, fmt.Errorf("--dag must be a JSON object with a nodes array")
		}
		dm := dv.(map[string]any)
		payload["spec"] = buildDAGSpec(dm, dagKey)
		if !fileHasTitle && !f.has("title") {
			if t, _ := dm["title"].(string); strings.TrimSpace(t) != "" {
				payload["title"] = strings.TrimSpace(t)
			}
		}
	}
	if f.has("state") {
		sv, err := parseJSONFlag(f, "state", "a JSON object")
		if err != nil {
			return nil, err
		}
		if _, ok := sv.(map[string]any); !ok {
			return nil, fmt.Errorf("--state must be a JSON object")
		}
		payload["state"] = sv
	}
	if f.has("ttl-ms") {
		n, err := strconv.ParseInt(f.get("ttl-ms"), 10, 64)
		if err != nil || n <= 0 {
			return nil, fmt.Errorf("--ttl-ms must be a positive integer")
		}
		payload["ttl_ms"] = n
	}
	if f.has("permanent") {
		payload["permanent"] = true
	}

	return json.Marshal(payload)
}

func bodyHoldsDAG(body []byte) bool {
	var r map[string]any
	if err := json.Unmarshal(body, &r); err != nil {
		return false
	}
	targets := []map[string]any{r}
	if spec, ok := r["spec"].(map[string]any); ok {
		targets = append(targets, spec)
	}
	for _, at := range targets {
		for _, key := range []string{"components", "panels"} {
			if arr, ok := at[key].([]any); ok && len(arr) > 0 {
				if first, ok := arr[0].(map[string]any); ok {
					if t, _ := first["type"].(string); t == "dag" {
						return true
					}
				}
			}
		}
	}
	return false
}

// DashboardCLIRequest builds the HTTP request for `kb dashboard` (area="dashboards") or `kb app` (area="apps").
func DashboardCLIRequest(cfg *config.Config, area string, args []string, stdin io.Reader) (*DashboardCli, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("dashboard requires a subcommand (%s)", dashboardSubcommands)
	}
	sub := args[0]
	f := newFlagMap()
	var pos []string
	for i := 1; i < len(args); i++ {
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
			if !dashFlagKnown(key) {
				return nil, fmt.Errorf("unknown flag --%s for dashboard %s", key, sub)
			}
			if !dashFlagIsSwitch(key) && !inline {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("missing value for --%s", key)
				}
				i++
				val = args[i]
			}
			if dashFlagIsSwitch(key) && !inline {
				val = "true"
			}
			if key == "kind" && val == "metrics" {
				val = "dashboard"
			}
			f.set(key, val)
		} else {
			pos = append(pos, a)
		}
	}

	c := &DashboardCli{
		Sub:  sub,
		JSON: f.has("json"),
		Req:  &client.Request{Method: "GET"},
	}

	switch sub {
	case "list", "ls":
		if len(pos) > 0 {
			return nil, fmt.Errorf("dashboard list takes no positional arguments")
		}
		kind := f.get("kind")
		if kind != "" && !dashKindKnown(kind) {
			return nil, fmt.Errorf("--kind must be metrics, gallery or interactive")
		}
		c.Sub = "list"
		var qs strings.Builder
		client.AddQueryParam(&qs, "kind", kind)
		client.AddQueryParam(&qs, "status", f.get("status"))
		client.AddQueryParam(&qs, "tag", f.get("tag"))
		client.AddQueryParam(&qs, "project", f.get("project"))
		c.Req.Path = "/v1/" + area + qs.String()

	case "show", "get":
		slug, err := needSlug(pos, sub)
		if err != nil {
			return nil, err
		}
		c.Sub = "show"
		c.Req.Path = "/v1/" + area + "/" + slug

	case "put", "create", "dag":
		slug, err := needSlug(pos, sub)
		if err != nil {
			return nil, err
		}
		body, err := dashboardPutBody(cfg, f, slug, stdin)
		if err != nil {
			return nil, err
		}
		if sub == "dag" && !bodyHoldsDAG(body) {
			return nil, fmt.Errorf("dashboard dag needs a graph with a nodes array, in --dag or --file")
		}
		c.Sub = "put"
		c.Req.Method = "POST"
		c.Req.Path = "/v1/" + area
		c.Req.Body = body

	case "state", "patch":
		slug, err := needSlug(pos, sub)
		if err != nil {
			return nil, err
		}
		c.Req.Path = "/v1/" + area + "/" + slug + "/state"
		if sub == "patch" && !f.has("state") {
			return nil, fmt.Errorf("dashboard patch requires --state JSON")
		}
		if f.has("state") {
			sv, err := parseJSONFlag(f, "state", "a JSON object")
			if err != nil {
				return nil, err
			}
			if _, ok := sv.(map[string]any); !ok {
				return nil, fmt.Errorf("--state must be a JSON object")
			}
			b, _ := json.Marshal(map[string]any{
				"state":   sv,
				"replace": f.has("replace"),
			})
			c.Req.Method = "POST"
			c.Req.Body = b
		} else {
			var qs strings.Builder
			client.AddQueryParam(&qs, "since", f.get("since"))
			c.Req.Path += qs.String()
		}

	case "promote":
		slug, err := needSlug(pos, sub)
		if err != nil {
			return nil, err
		}
		c.Req.Method = "POST"
		c.Req.Path = "/v1/" + area + "/" + slug + "/promote"

	case "delete", "rm":
		slug, err := needSlug(pos, sub)
		if err != nil {
			return nil, err
		}
		c.Sub = "delete"
		c.Req.Method = "DELETE"
		c.Req.Path = "/v1/" + area + "/" + slug

	default:
		return nil, fmt.Errorf("unknown dashboard subcommand '%s' (%s)", sub, dashboardSubcommands)
	}
	return c, nil
}

func padRight(out *strings.Builder, s string, width int) {
	out.WriteString(s)
	for n := len(s); n < width; n++ {
		out.WriteByte(' ')
	}
}

func mapStr(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func mapInt(m map[string]any, key string) int64 {
	if f, ok := m[key].(float64); ok {
		return int64(f)
	}
	return 0
}

func mapBool(m map[string]any, key string) bool {
	v, _ := m[key].(bool)
	return v
}

// FormatDashboardReply formats a dashboard API response for human reading.
func FormatDashboardReply(sub string, r map[string]any) string {
	var out strings.Builder
	switch sub {
	case "list":
		var items []any
		if arr, ok := r["dashboards"].([]any); ok {
			items = arr
		} else if arr, ok := r["apps"].([]any); ok {
			items = arr
		}
		if len(items) == 0 {
			return "(no dashboards)\n"
		}
		what := "dashboards"
		if len(items) == 1 {
			what = "dashboard"
		}
		fmt.Fprintf(&out, "%d %s (kind, status, slug, title):\n", len(items), what)
		for _, raw := range items {
			a, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			out.WriteString("  ")
			padRight(&out, dashKindShown(mapStr(a, "kind")), 12)
			padRight(&out, mapStr(a, "status"), 11)
			fmt.Fprintf(&out, "%s  %s", mapStr(a, "slug"), mapStr(a, "title"))
			if ds := mapStr(a, "dataset"); ds != "" {
				fmt.Fprintf(&out, "  [dataset %s]", ds)
			}
			if mapStr(a, "kind") != "dashboard" {
				if n := mapInt(a, "submission_count"); n > 0 {
					fmt.Fprintf(&out, "  (%d submissions)", n)
				}
			}
			out.WriteByte('\n')
		}
	case "show":
		fmt.Fprintf(&out, "%s: %s\n", mapStr(r, "slug"), mapStr(r, "title"))
		fmt.Fprintf(&out, "  kind %s · %s", dashKindShown(mapStr(r, "kind")), mapStr(r, "status"))
		if ds := mapStr(r, "dataset"); ds != "" {
			fmt.Fprintf(&out, " · dataset %s", ds)
		}
		out.WriteByte('\n')
		if desc := mapStr(r, "description"); desc != "" {
			fmt.Fprintf(&out, "  %s\n", desc)
		}
		fmt.Fprintf(&out, "  %s\n", mapStr(r, "url"))
		spec, _ := r["spec"].(map[string]any)
		if mapStr(r, "kind") == "dashboard" {
			panels, _ := spec["panels"].([]any)
			fmt.Fprintf(&out, "  %d panels\n", len(panels))
		} else {
			comps, _ := spec["components"].([]any)
			fmt.Fprintf(&out, "  %d components · %d submissions\n", len(comps), mapInt(r, "submission_count"))
		}
	case "put":
		verb := "updated"
		if mapBool(r, "created") {
			verb = "created"
		}
		fmt.Fprintf(&out, "%s %s dashboard %s [%s]", verb, dashKindShown(mapStr(r, "kind")), mapStr(r, "slug"), mapStr(r, "status"))
		if ds := mapStr(r, "dataset"); ds != "" {
			fmt.Fprintf(&out, " dataset %s", ds)
		}
		fmt.Fprintf(&out, "  %s\n", mapStr(r, "url"))
	case "promote":
		fmt.Fprintf(&out, "promoted=%v %s\n", mapBool(r, "promoted"), mapStr(r, "slug"))
	case "delete":
		fmt.Fprintf(&out, "deleted=%v %s\n", mapBool(r, "deleted"), mapStr(r, "slug"))
	default:
		b, _ := json.MarshalIndent(r, "", "  ")
		out.Write(b)
		out.WriteByte('\n')
	}
	return out.String()
}

// DashboardExecute executes a parsed DashboardCli request.
func DashboardExecute(cfg *config.Config, c *DashboardCli, send client.SendFunc) (string, error) {
	resp, err := client.SendDashboards(cfg, c.Req, send)
	if err != nil {
		return "", err
	}
	if resp.Status < 200 || resp.Status >= 300 {
		return "", client.HTTPError(resp)
	}
	if c.JSON {
		return string(resp.Body), nil
	}
	var doc map[string]any
	if err := json.Unmarshal(resp.Body, &doc); err != nil {
		return "", err
	}
	return FormatDashboardReply(c.Sub, doc), nil
}

func runDashboard(cfg *config.Config, area string, args []string, stdout, stderr io.Writer, stdin io.Reader) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stderr, strings.TrimSpace(DashboardUsage()))
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	c, err := DashboardCLIRequest(cfg, area, args, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "kb: %v\n", err)
		return 2
	}
	text, err := DashboardExecute(cfg, c, client.Send)
	if err != nil {
		return handleCommandError("kb", err, c.JSON, stdout, stderr)
	}
	fmt.Fprint(stdout, text)
	if c.JSON {
		fmt.Fprintln(stdout)
	}
	return 0
}
