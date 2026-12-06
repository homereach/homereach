// Command homereach-conform checks a device implementation against SPEC.md (docs/conformance.md).
//
//	homereach-conform relay -auth user:pass   # play the relay; the device under test connects to it
//	homereach-conform tunnel -url https://<id>.d.homereach.app -auth user:pass   # end-to-end, through a real relay
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/carlmjohnson/versioninfo"
	"github.com/homereach/homereach/conform"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "version", "-version", "--version":
		fmt.Println(versioninfo.Version)
	case "relay":
		relayCmd(os.Args[2:])
	case "tunnel":
		tunnelCmd(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: homereach-conform relay|tunnel|version [flags]; -h for flags")
	os.Exit(2)
}

func relayCmd(args []string) {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8443", "address the device connects to")
	domain := fs.String("domain", "test.local", "relay domain D; the device connects to connect.D")
	state := fs.String("state", "conform-state", "keeps the test CA between runs")
	auth := fs.String("auth", "", "user:pass the device requires from browsers")
	noAuth := fs.Bool("no-auth", false, "the device was explicitly started without auth")
	wait := fs.Duration("wait", 5*time.Minute, "how long to wait for the device to connect")
	verbose := fs.Bool("v", false, "log relay events")
	fs.Parse(args)

	opt := conform.Options{Listen: *listen, Domain: *domain, StateDir: *state, Auth: *auth, NoAuth: *noAuth}
	if *verbose {
		opt.Logf = log.Printf
	}
	r, err := conform.New(opt)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf(`Conformance relay listening on %s. Start the device under test with fresh state and:
  pairing link  %s
  dial          %s   (instead of connect.%s:443)
  trust         %s   (CA of the relay certificate)
  test routes   GET /big, POST /mirror behind the device's auth (docs/conformance.md)
Waiting up to %s for the device...

`, r.Addr(), r.PairURL(), r.Addr(), *domain, filepath.Join(*state, "ca.pem"), *wait)

	counts := map[conform.Status]int{}
	r.Run(*wait, func(res conform.Result) {
		counts[res.Status]++
		fmt.Printf("%s  %-8s  %-18s %-5s %s (%s)\n", res.Status, res.Profile, res.Case, res.Spec, res.Detail, res.Took.Round(time.Millisecond))
	})
	fmt.Printf("\n%d passed, %d failed, %d warnings, %d skipped\n", counts[conform.Pass], counts[conform.Fail], counts[conform.Warn], counts[conform.Skip])
	if counts[conform.Fail] > 0 || counts[conform.Pass] == 0 {
		os.Exit(1)
	}
}
