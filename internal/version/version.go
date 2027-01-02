package version

// Version and Commit are overridden at build time via -ldflags.
var (
	Version = "0.10.0"
	Commit  = "dev"
)

// Line returns "<prog> <version> (<commit>)".
func Line(prog string) string {
	return prog + " " + Version + " (" + Commit + ")"
}
