package main

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// tunnelCmd checks every byte both ways through a real relay: GET /big must return the 1 MiB i%251
// pattern, POST /mirror the random body it was sent. Each request is a new TLS connection, so a full
// handshake on the device.
func tunnelCmd(args []string) {
	fs := flag.NewFlagSet("tunnel", flag.ExitOnError)
	url := fs.String("url", "", "tunnel URL, e.g. https://<id>.d.homereach.app")
	auth := fs.String("auth", "", "user:pass for the device")
	n := fs.Int("n", 200, "requests")
	conc := fs.Int("c", 6, "concurrent requests")
	rps := fs.Float64("rps", 6, "new connections per second (the hosted relay allows 100 per IP per 10 s)")
	maxUp := fs.Int("max", 512<<10, "largest /mirror body")
	insecure := fs.Bool("k", false, "skip certificate verification (self-signed device)")
	fs.Parse(args)
	if *url == "" {
		fs.Usage()
		os.Exit(2)
	}
	user, pass, _ := strings.Cut(*auth, ":")
	big := make([]byte, 1<<20)
	for i := range big {
		big[i] = byte(i % 251)
	}
	cl := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: *insecure},
	}}

	var mu sync.Mutex
	errs := map[string]int{}
	ok, corrupt := 0, 0
	tick := time.NewTicker(time.Duration(float64(time.Second) / *rps))
	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	start := time.Now()
	for i := range *n {
		<-tick.C
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			var want []byte
			var req *http.Request
			if i%2 == 0 {
				want = big
				req, _ = http.NewRequest("GET", *url+"/big", nil)
			} else {
				want = make([]byte, mrand.IntN(*maxUp+1))
				rand.Read(want)
				req, _ = http.NewRequest("POST", *url+"/mirror", bytes.NewReader(want))
			}
			if *auth != "" {
				req.SetBasicAuth(user, pass)
			}
			got, err := fetch(cl, req)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				errs[req.URL.Path+": "+err.Error()]++
			case !bytes.Equal(got, want):
				corrupt++
				at := 0
				for at < min(len(got), len(want)) && got[at] == want[at] {
					at++
				}
				fmt.Printf("CORRUPT %s #%d: got %d bytes, want %d, first difference at %d\n", req.URL.Path, i, len(got), len(want), at)
			default:
				ok++
			}
		})
	}
	wg.Wait()
	fmt.Printf("%d requests in %s: %d ok, %d corrupt, %d errors\n", *n, time.Since(start).Round(time.Millisecond), ok, corrupt, *n-ok-corrupt)
	keys := make([]string, 0, len(errs))
	for k := range errs {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		fmt.Printf("  %4d × %s\n", errs[k], k)
	}
	if ok < *n {
		os.Exit(1)
	}
}

func fetch(cl *http.Client, req *http.Request) ([]byte, error) {
	resp, err := cl.Do(req)
	if err != nil {
		s := err.Error()
		if i := strings.LastIndex(s, "\": "); i >= 0 { // drop the method and URL so identical failures group
			s = s[i+3:]
		}
		return nil, errors.New(s)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("body: %w", err)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return b, nil
}
