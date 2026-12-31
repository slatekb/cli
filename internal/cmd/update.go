package cmd

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/slatekb/cli/internal/update"
	"github.com/slatekb/cli/internal/version"
)

func updateUsage() string {
	return fmt.Sprintf(`Usage: kb update [--check] [--force]
  Replaces this kb with the latest release, after checking its SHA-256.
  --check   say whether there is a newer release; change nothing
  --force   install the latest release even if it is not newer
Env: SLATEKB_RELEASES_URL (default %s)
     SLATEKB_NO_UPDATE_CHECK=1 turns off the daily 'Update available' line
`, update.DefaultReleasesURL)
}

func runUpdate(args []string, stdout, stderr io.Writer) int {
	var o update.Opts
	for _, a := range args {
		switch a {
		case "--check":
			o.Check = true
		case "--force":
			o.Force = true
		case "--help", "-h", "help":
			fmt.Fprint(stderr, updateUsage())
			return 0
		default:
			fmt.Fprintf(stderr, "kb: update does not take '%s'\n", a)
			fmt.Fprint(stderr, updateUsage())
			return 2
		}
	}
	exe, _ := os.Executable()
	at := update.Place{
		Base:   update.ReleasesURL(os.Getenv),
		GOOS:   runtime.GOOS,
		GOARCH: runtime.GOARCH,
		Exe:    exe,
		Cache:  update.CachePath(os.Getenv),
	}
	said, err := update.Run(o, at, update.HTTPFetch, version.Version, time.Now().UnixMilli())
	if err != nil {
		fmt.Fprintf(stderr, "kb: update: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, said)
	return 0
}
