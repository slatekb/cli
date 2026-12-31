package cmd

import (
	"fmt"
	"strings"
)

type flagMap struct {
	order []string
	vals  map[string]string
}

func newFlagMap() *flagMap {
	return &flagMap{vals: make(map[string]string)}
}

func (f *flagMap) set(k, v string) {
	if _, exists := f.vals[k]; !exists {
		f.order = append(f.order, k)
	}
	f.vals[k] = v
}

func (f *flagMap) has(k string) bool {
	_, ok := f.vals[k]
	return ok
}

func (f *flagMap) get(k string) string {
	return f.vals[k]
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// parseStrictFlags parses a flags-only command (--flag value and --flag=value).
func parseStrictFlags(cmd string, args, takes, switches []string) (*flagMap, error) {
	f := newFlagMap()
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "--") || len(a) <= 2 {
			return nil, fmt.Errorf("%s takes flags only (unexpected '%s'); see kb %s --help", cmd, a, cmd)
		}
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
			return nil, fmt.Errorf("unknown flag --%s for %s", key, cmd)
		}
		if f.has(key) {
			return nil, fmt.Errorf("--%s given twice", key)
		}
		if isSwitch {
			if !inline {
				val = "true"
			}
		} else if !inline {
			if i+1 >= len(args) {
				return nil, fmt.Errorf("missing value for --%s", key)
			}
			i++
			val = args[i]
		}
		f.set(key, val)
	}
	return f, nil
}

func splitCSV(raw string) []string {
	out := make([]string, 0)
	for _, part := range strings.Split(raw, ",") {
		t := strings.TrimSpace(part)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}
