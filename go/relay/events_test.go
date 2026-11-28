package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/homereach/homereach/go/mux"
)

type recorder struct {
	mu      sync.Mutex
	online  []DeviceInfo
	offline []string
	streams []StreamStats
}

func (e *recorder) Online(d DeviceInfo) { e.mu.Lock(); e.online = append(e.online, d); e.mu.Unlock() }
func (e *recorder) Offline(id string, _ error) {
	e.mu.Lock()
	e.offline = append(e.offline, id)
	e.mu.Unlock()
}
func (e *recorder) StreamEnded(_ string, s StreamStats) {
	e.mu.Lock()
	e.streams = append(e.streams, s)
	e.mu.Unlock()
}
func (e *recorder) CertIssued(string) {}

// Events see a device come online, a browser stream end with its byte counts, and Unpair
// disconnect the device at once rather than at the next store recheck.
func TestEventsAndUnpair(t *testing.T) {
	cert, leaf := selfSigned(t, "connect.test.local")
	store := NewFileStore(t.TempDir())
	r := New("test.local", store, cert)
	ev := &recorder{}
	r.Events = ev
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go r.Serve(ln)
	addr := ln.Addr().String()

	tok, _ := store.NewToken()
	ident, identLeaf := selfSigned(t, "")
	id := DeviceID(identLeaf)
	local := mux.Hello{Window: 8192, MaxStreams: 4, MaxFrame: 8192, Pair: tok, SW: "test-fw"}
	c, peer, err := dialDevice(addr, pool(leaf), ident, local)
	if err != nil {
		t.Fatal(err)
	}
	s := mux.NewSession(c, local, peer, true, nil)
	defer s.Close()
	serveCert, serveLeaf := selfSigned(t, id+".test.local")
	go (&http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("hello")) })}).
		Serve(tls.NewListener(s, &tls.Config{Certificates: []tls.Certificate{serveCert}}))
	for i := 0; !r.online(id); i++ {
		if i > 200 {
			t.Fatal("never online")
		}
		time.Sleep(10 * time.Millisecond)
	}

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig: &tls.Config{RootCAs: pool(serveLeaf)},
	}}
	resp, err := client.Get("https://" + id + ".test.local/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if err := r.Unpair(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.Done():
	case <-time.After(2 * time.Second): // the store recheck is a minute: this must be immediate
		t.Fatal("Unpair did not disconnect the device")
	}
	var ga mux.GoAwayError
	if !errors.As(s.Err(), &ga) || ga.Code != mux.GoUnauthorized {
		t.Fatalf("session ended with %v, want GOAWAY unauthorized", s.Err())
	}
	if known, _ := store.Known(context.Background(), id); known {
		t.Fatal("device still in store")
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		ev.mu.Lock()
		done := len(ev.offline) == 1 && len(ev.streams) == 1
		ev.mu.Unlock()
		if done || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ev.mu.Lock()
	defer ev.mu.Unlock()
	if len(ev.online) != 1 || ev.online[0].ID != id || ev.online[0].Software != "test-fw" || ev.online[0].MaxStreams != 4 ||
		!strings.HasPrefix(ev.online[0].Remote, "127.0.0.1:") {
		t.Fatalf("online events %+v", ev.online)
	}
	if len(ev.streams) != 1 || ev.streams[0].In == 0 || ev.streams[0].Out == 0 || ev.streams[0].Duration <= 0 {
		t.Fatalf("stream events %+v", ev.streams)
	}
	if len(ev.offline) != 1 || ev.offline[0] != id {
		t.Fatalf("offline events %v", ev.offline)
	}
}
