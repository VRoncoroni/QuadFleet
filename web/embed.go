// Package web embeds the QuadFleet web UI.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:static
var files embed.FS

// Static returns the web UI file system.
func Static() fs.FS {
	sub, err := fs.Sub(files, "static")
	if err != nil {
		panic(err)
	}
	return sub
}
