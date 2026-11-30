// Package version exposes build metadata injected at link time.
package version

// These variables are overridden with -ldflags "-X ...".
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a human readable version string.
func String() string {
	return Version + " (commit " + Commit + ", built " + Date + ")"
}
