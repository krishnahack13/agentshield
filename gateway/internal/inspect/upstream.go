package inspect

import (
	"context"
	"io"
	"net/http"
	"strings"
)

type upstreamWriter struct {
	*bufferedResponse
	stream   *io.PipeWriter
	start    func() *io.PipeWriter
	rejected bool
}

func (u *upstreamWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 || u.status != 0 {
		return
	}
	u.bufferedResponse.WriteHeader(code)
	typ, _, _ := strings.Cut(u.header.Get("Content-Type"), ";")
	if code/100 != 2 || !strings.EqualFold(strings.TrimSpace(typ), "text/event-stream") {
		return
	}
	if enc := u.header.Get("Content-Encoding"); enc != "" && enc != "identity" {
		u.rejected = true
		return
	}
	u.stream = u.start()
}

func (u *upstreamWriter) Write(p []byte) (int, error) {
	if u.status == 0 {
		u.WriteHeader(http.StatusOK)
	}
	if u.rejected {
		return len(p), nil
	}
	if u.stream != nil {
		return u.stream.Write(p)
	}
	return u.bufferedResponse.Write(p)
}

// Select inspection from the actual upstream response, even when the
// provider ignores the requested stream mode. The pipe keeps backpressure
// on the proxy while the relay owns all writes to the client.
func (m Middleware) serveResponse(w http.ResponseWriter, r *http.Request, next http.Handler) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	u := &upstreamWriter{bufferedResponse: newBufferedResponse()}
	finished := make(chan struct{})
	u.start = func() *io.PipeWriter {
		for k, v := range u.header.Clone() {
			w.Header()[k] = v
		}
		w.Header().Del("Content-Length")
		w.Header().Del("ETag")
		w.WriteHeader(u.status)
		reader, writer := io.Pipe()
		go func() {
			defer close(finished)
			defer cancel()
			defer reader.Close()
			s := streamState{m: m, path: r.URL.Path}
			_ = s.relay(w, reader)
		}()
		return writer
	}
	defer func() {
		if u.stream != nil {
			u.stream.Close()
			<-finished
			// ReverseProxy aborts when the relay closes an upstream body early.
			if p := recover(); p != nil && p != http.ErrAbortHandler {
				panic(p)
			}
		}
	}()
	next.ServeHTTP(u, r.WithContext(ctx))
	if u.rejected {
		writeError(w, http.StatusBadGateway, "unsupported stream encoding")
		return
	}
	if u.stream == nil {
		m.inspectResponse(w, r, u.bufferedResponse)
	}
}
