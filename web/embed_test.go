package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestStaticFiles(t *testing.T) {
	fsys := Static()
	for _, name := range []string{"index.html", "favicon.svg", "css/app.css", "js/app.js", "js/util.js", "js/views/unit.js"} {
		if _, err := fs.Stat(fsys, name); err != nil {
			t.Errorf("%s missing from the embedded UI: %v", name, err)
		}
	}
	index, _ := fs.ReadFile(fsys, "index.html")
	if strings.Contains(string(index), "<script>") || strings.Contains(string(index), "style=") {
		t.Error("index.html must not contain inline scripts or styles (CSP)")
	}
}
