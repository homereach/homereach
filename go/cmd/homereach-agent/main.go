// homereach-agent exposes a local HTTP server through a Homereach relay.
//
//	HOMEREACH_AUTH=me:secret homereach-agent -target 127.0.0.1:8123 -pair https://connect.example.com/pair/<token>   # first run
//	HOMEREACH_AUTH=me:secret homereach-agent -target 127.0.0.1:8123                                                   # afterwards
package main

import (
	"context"
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/homereach/homereach/go/agent"
)

func main() {
	confDir, _ := os.UserConfigDir()
	cfg := agent.Config{}
	flag.StringVar(&cfg.Target, "target", "", "local HTTP server to expose, host:port")
	flag.StringVar(&cfg.PairURL, "pair", "", "pairing URL from the relay (first run only)")
	flag.StringVar(&cfg.Auth, "auth", os.Getenv("HOMEREACH_AUTH"), "basic auth user:pass (prefer the HOMEREACH_AUTH env var)")
	flag.BoolVar(&cfg.NoAuth, "no-auth", false, "expose the target without authentication")
	flag.StringVar(&cfg.StateDir, "state", filepath.Join(confDir, "homereach"), "state directory (keys, relay host)")
	flag.StringVar(&cfg.Dial, "dial", "", "relay address override, host:port (testing)")
	caFile := flag.String("relay-ca", "", "PEM file trusted for the relay instead of system roots (testing)")
	flag.Parse()
	if cfg.Target == "" {
		flag.Usage()
		os.Exit(2)
	}
	if *caFile != "" {
		b, err := os.ReadFile(*caFile)
		if err != nil {
			log.Fatal(err)
		}
		cfg.RelayCAs = x509.NewCertPool()
		if !cfg.RelayCAs.AppendCertsFromPEM(b) {
			log.Fatalf("%s: no certificates", *caFile)
		}
	}
	cfg.OnOnline = func(host string) { fmt.Printf("online: https://%s\n", host) }

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := agent.Run(ctx, cfg); err != nil {
		log.Fatal(err)
	}
}
