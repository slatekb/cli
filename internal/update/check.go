package update

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/slatekb/cli/internal/config"
	"github.com/slatekb/cli/internal/version"
)

const (
	CheckEveryMS = 24 * 3600 * 1000
	CheckRetryMS = 3600 * 1000
	CheckTimeout = 2 * time.Second
	CheckCmd     = "__update-check"
)

// Cache stores the last background update check result.
type Cache struct {
	CheckedMS int64  `json:"checked_ms"`
	Latest    string `json:"latest"`
}

func versionOK(v string) bool {
	if len(v) == 0 || len(v) > 48 || v[0] < '0' || v[0] > '9' {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '.' || c == '-' || c == '+'
		if !ok {
			return false
		}
	}
	return true
}

func versionParts(v string) ([3]int64, string, bool) {
	var nums [3]int64
	if !versionOK(v) {
		return nums, "", false
	}
	s := v
	if plus := strings.IndexByte(s, '+'); plus >= 0 {
		s = s[:plus]
	}
	s = strings.TrimSuffix(s, "-slatekb")
	pre := ""
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		pre = s[dash+1:]
		s = s[:dash]
		if pre == "" {
			return nums, "", false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nums, "", false
	}
	for i, part := range parts {
		if len(part) == 0 || len(part) > 9 {
			return nums, "", false
		}
		n, err := strconv.ParseInt(part, 10, 64)
		if err != nil || n < 0 {
			return nums, "", false
		}
		nums[i] = n
	}
	return nums, pre, true
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func cmpPre(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as); i++ {
		if i >= len(bs) {
			return 1
		}
		if as[i] == bs[i] {
			continue
		}
		xi, xerr := strconv.ParseInt(as[i], 10, 64)
		yi, yerr := strconv.ParseInt(bs[i], 10, 64)
		if xerr == nil && yerr == nil {
			if xi != yi {
				return cmpInt64(xi, yi)
			}
		} else if (xerr == nil) != (yerr == nil) {
			if xerr == nil {
				return -1
			}
			return 1
		}
		if as[i] < bs[i] {
			return -1
		}
		return 1
	}
	if len(as) < len(bs) {
		return -1
	}
	return 0
}

// VersionCmp returns -1, 0, or 1 comparing semver strings a and b, or false if invalid.
func VersionCmp(a, b string) (int, bool) {
	na, pa, oka := versionParts(a)
	nb, pb, okb := versionParts(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if c := cmpInt64(na[i], nb[i]); c != 0 {
			return c, true
		}
	}
	return cmpPre(pa, pb), true
}

// IsNewer reports whether latest is strictly newer than current.
func IsNewer(latest, current string) bool {
	c, ok := VersionCmp(latest, current)
	return ok && c > 0
}

// CachePath returns the default update-check.json path.
func CachePath(env config.EnvFunc) string {
	if xdg := env("XDG_CACHE_HOME"); xdg != "" {
		return filepath.Join(xdg, "slatekb", "update-check.json")
	}
	if home := env("HOME"); home != "" {
		return filepath.Join(home, ".cache", "slatekb", "update-check.json")
	}
	if home := env("USERPROFILE"); home != "" {
		return filepath.Join(home, ".cache", "slatekb", "update-check.json")
	}
	return ""
}

// ParseCache parses update-check.json safely, returning an empty Cache on invalid input.
func ParseCache(text string) Cache {
	if len(text) > 4096 {
		return Cache{}
	}
	var c Cache
	if err := json.Unmarshal([]byte(text), &c); err != nil {
		return Cache{}
	}
	if c.CheckedMS < 0 {
		c.CheckedMS = 0
	}
	if !versionOK(c.Latest) {
		c.Latest = ""
	}
	return c
}

// ReadCache reads the cache file, returning an empty Cache if missing or corrupt.
func ReadCache(path string) Cache {
	if path == "" {
		return Cache{}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Cache{}
	}
	return ParseCache(string(raw))
}

// WriteCache atomically writes the cache file.
func WriteCache(path string, checkedMS int64, latest string) bool {
	dir := filepath.Dir(path)
	if dir == "" || dir == "." {
		return false
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return false
	}
	b, err := json.Marshal(Cache{CheckedMS: checkedMS, Latest: latest})
	if err != nil {
		return false
	}
	b = append(b, '\n')
	return config.WriteFileAtomic(path, b, 0o644) == nil
}

// CacheIsStale reports whether a new background check should be triggered.
func CacheIsStale(c Cache, nowMS int64) bool {
	return c.CheckedMS > nowMS || nowMS-c.CheckedMS > CheckEveryMS
}

// NoticeWanted reports whether an update notice should be printed to stderr.
func NoticeWanted(args []string, tty bool, optOut string) bool {
	if !tty || optOut != "" || len(args) < 2 {
		return false
	}
	cmd := args[1]
	switch cmd {
	case "mcp", "version", "--version", "update", CheckCmd:
		return false
	}
	for _, a := range args[2:] {
		if a == "--json" || strings.HasPrefix(a, "--json=") {
			return false
		}
	}
	return true
}

// Notice returns the one-line update notice or empty string if up to date.
func Notice(c Cache, current string) string {
	if !IsNewer(c.Latest, current) {
		return ""
	}
	return fmt.Sprintf("Update available: kb %s -> %s - run 'kb update'", current, c.Latest)
}

func stderrIsTTY() bool {
	fi, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// MaybeNotice prints a cached update notice if appropriate and spawns a detached refresh if stale.
func MaybeNotice(args []string) {
	if !NoticeWanted(args, stderrIsTTY(), os.Getenv("SLATEKB_NO_UPDATE_CHECK")) {
		return
	}
	path := CachePath(os.Getenv)
	if path == "" {
		return
	}
	c := ReadCache(path)
	if line := Notice(c, version.Version); line != "" {
		fmt.Fprintln(os.Stderr, line)
	}
	if CacheIsStale(c, time.Now().UnixMilli()) {
		spawnCheck()
	}
}

// RefreshCache updates the cache file once, failing open with a 1-hour retry backoff.
func RefreshCache(fetch FetchFunc, base, goos, goarch, path string, nowMS int64) {
	if path == "" {
		return
	}
	if v, err := FetchLatestVersion(fetch, base, goos, goarch, CheckTimeout); err == nil {
		_ = WriteCache(path, nowMS, v)
		return
	}
	was := ReadCache(path)
	_ = WriteCache(path, nowMS-CheckEveryMS+CheckRetryMS, was.Latest)
}

// RunBackgroundCheck executes `kb __update-check`.
func RunBackgroundCheck() int {
	RefreshCache(HTTPFetch, ReleasesURL(os.Getenv), runtime.GOOS, runtime.GOARCH, CachePath(os.Getenv), time.Now().UnixMilli())
	return 0
}
