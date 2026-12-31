package client

import (
	"fmt"
	"strings"
)

// FormatEntryCompact formats a single knowledge entry for human reading.
func FormatEntryCompact(e map[string]any, fullBody bool) string {
	var out strings.Builder
	id, _ := intArg(e, "id")
	verdict := strArg(e, "verdict")
	if verdict == "" {
		verdict = strArg(e, "status")
	}
	proj := strArg(e, "project")
	title := strArg(e, "title")
	body := strArg(e, "body")
	commit := strArg(e, "commit")
	supBy, _ := intArg(e, "superseded_by")

	fmt.Fprintf(&out, "#%d [%s", id, verdict)
	if supBy > 0 {
		fmt.Fprintf(&out, " -> #%d", supBy)
	}
	fmt.Fprintf(&out, "] %s", title)

	if tags, ok := e["tags"].([]any); ok && len(tags) > 0 {
		out.WriteString(" (tags=")
		for i, t := range tags {
			if i > 0 {
				out.WriteByte(',')
			}
			ts, _ := t.(string)
			out.WriteString(ts)
		}
		out.WriteByte(')')
	}
	out.WriteByte('\n')

	if proj != "" {
		fmt.Fprintf(&out, "  Project: %s\n", proj)
	}
	if paths, ok := e["paths"].([]any); ok && len(paths) > 0 {
		out.WriteString("  Paths: ")
		for i, p := range paths {
			if i > 0 {
				out.WriteString(", ")
			}
			ps, _ := p.(string)
			out.WriteString(ps)
		}
		out.WriteByte('\n')
	}
	if commit != "" {
		fmt.Fprintf(&out, "  Commit: %s\n", commit)
	}
	if cb, ok := e["content_bytes"]; ok && cb != nil {
		n, _ := intArg(e, "content_bytes")
		fmt.Fprintf(&out, "  Blob: %d bytes (%s)\n", n, strArg(e, "mime"))
	}
	if body != "" {
		if fullBody || len(body) <= 400 {
			out.WriteString("  ")
			out.WriteString(strings.ReplaceAll(body, "\n", "\n  "))
			out.WriteByte('\n')
		} else {
			out.WriteString("  ")
			out.WriteString(strings.ReplaceAll(body[:400], "\n", "\n  "))
			out.WriteString("...\n")
		}
	}
	return out.String()
}

// FormatEntries formats a list of knowledge entries.
func FormatEntries(root map[string]any) string {
	entries := ResponseEntries(root)
	if len(entries) == 0 {
		return "(no results)\n"
	}
	var out strings.Builder
	for i, item := range entries {
		if i > 0 {
			out.WriteByte('\n')
		}
		if em, ok := item.(map[string]any); ok {
			out.WriteString(FormatEntryCompact(em, false))
		}
	}
	return out.String()
}

// DashboardCount returns the dashboard count from /v1/stats (falling back to "apps").
func DashboardCount(r map[string]any) int64 {
	if _, has := r["dashboards"]; has {
		n, _ := intArg(r, "dashboards")
		return n
	}
	n, _ := intArg(r, "apps")
	return n
}

// FormatStats formats /v1/stats for human reading.
func FormatStats(r map[string]any) string {
	entries, _ := intArg(r, "entries")
	valid, _ := intArg(r, "valid_entries")
	leases, _ := intArg(r, "active_leases")
	pdfs, _ := intArg(r, "pdfs")
	actions, _ := intArg(r, "queued_actions")
	return fmt.Sprintf(
		"tenant: %s\nentries: %d (valid=%d)\nactive leases: %d\ndashboards: %d | pdfs: %d | queued actions: %d\n",
		strArg(r, "tenant"),
		entries,
		valid,
		leases,
		DashboardCount(r),
		pdfs,
		actions,
	)
}
