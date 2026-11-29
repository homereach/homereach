package conform

import (
	"io"
	"net/http"
)

// Routes is a reference implementation of the test routes (docs/conformance.md), to serve as the target
// of a Go device under test.
func Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /big", func(w http.ResponseWriter, _ *http.Request) { w.Write(bigBody) })
	mux.HandleFunc("POST /mirror", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		w.Write(b)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "conformance target\n") })
	return mux
}
