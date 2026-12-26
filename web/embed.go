// Package web serves the built single-page UI.
//
// The bundle is embedded in the binary so a deployment is one artefact with no web
// server, no asset path configuration and no CDN — which is what makes an air-gapped
// install the same install as any other (research/03-GAPS-AND-STRATEGY.md Gap 5).
package web

import (
	"embed"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// Handler returns an http.Handler serving the UI.
//
// When root is non-empty the bundle is served from that directory instead, which is
// how the UI is iterated on during development without rebuilding the binary.
func Handler(root string) http.Handler {
	if root != "" {
		return spaHandler{fs: http.Dir(root), open: func(name string) (fs.File, error) {
			return os.Open(path.Join(root, name))
		}}
	}
	sub, err := fs.Sub(distFS, "dist")
	if err != nil {
		return http.NotFoundHandler()
	}
	return spaHandler{fs: http.FS(sub), open: func(name string) (fs.File, error) {
		return sub.Open(strings.TrimPrefix(name, "/"))
	}}
}

// Built reports whether a real UI bundle is embedded, so the server can warn when it
// is running with the placeholder.
func Built() bool {
	entries, err := fs.ReadDir(distFS, "dist")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Name() == "assets" {
			return true
		}
	}
	return false
}

// spaHandler serves static files, falling back to index.html so that client-side
// routes survive a hard refresh or a pasted deep link.
type spaHandler struct {
	fs   http.FileSystem
	open func(string) (fs.File, error)
}

func (h spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	upath := path.Clean("/" + r.URL.Path)

	if upath != "/" {
		if f, err := h.open(strings.TrimPrefix(upath, "/")); err == nil {
			if st, err := f.Stat(); err == nil && !st.IsDir() {
				_ = f.Close()
				// Hashed asset filenames are immutable, so they can be cached hard.
				if strings.HasPrefix(upath, "/assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				http.FileServer(h.fs).ServeHTTP(w, r)
				return
			}
			_ = f.Close()
		}
	}

	// Anything unresolved is a client-side route: hand back the app shell.
	f, err := h.open("index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	rs, ok := f.(interface {
		Read([]byte) (int, error)
		Seek(int64, int) (int64, error)
	})
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.ServeContent(w, r, "index.html", st.ModTime(), rs)
}
