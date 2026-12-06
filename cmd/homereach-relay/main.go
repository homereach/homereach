// homereach-relay serves the Homereach relay.
//
//	homereach-relay -domain example.com -email you@example.com              # serve :443, Let's Encrypt cert for connect.example.com
//	homereach-relay -domain example.com -cert connect.pem -key connect.key   # serve :443 with your own cert
//	homereach-relay pair -domain example.com                                 # print a pairing URL
//	homereach-relay unpair <device-id>                                       # remove a device, disconnect it, revoke its certificate
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/carlmjohnson/versioninfo"
	"github.com/homereach/homereach/relay"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "unpair" {
		fs := flag.NewFlagSet("unpair", flag.ExitOnError)
		data := fs.String("data", "data", "state directory")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			log.Fatal("usage: homereach-relay unpair -data DIR <device-id or hostname>")
		}
		id, _, _ := strings.Cut(strings.ToLower(fs.Arg(0)), ".") // accept the full hostname too
		if err := relay.NewFileStore(*data).RemoveDevice(context.Background(), id); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("unpaired %s; a running relay disconnects it and revokes its certificate within a minute\n", id)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "pair" {
		fs := flag.NewFlagSet("pair", flag.ExitOnError)
		domain := fs.String("domain", "", "relay domain D")
		data := fs.String("data", "data", "state directory")
		fs.Parse(os.Args[2:])
		if *domain == "" {
			log.Fatal("-domain is required")
		}
		tok, err := relay.NewFileStore(*data).NewToken()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("https://connect.%s/pair/%s\n", *domain, tok)
		return
	}

	domain := flag.String("domain", "", "relay domain D (devices are <id>.D, control is connect.D)")
	listen := flag.String("listen", ":443", "listen address")
	certFile := flag.String("cert", "", "TLS certificate for connect.D (default: get one from Let's Encrypt)")
	keyFile := flag.String("key", "", "TLS key for connect.D")
	email := flag.String("email", "", "contact for Let's Encrypt expiry and policy notices")
	data := flag.String("data", "data", "state directory")
	abuse := flag.String("abuse", "", "abuse contact email shown on the connect.D page")
	deviceCerts := flag.Bool("device-certs", true, "get Let's Encrypt certificates for devices (SPEC §6)")
	versioninfo.AddFlag(nil)
	flag.Parse()
	if *domain == "" || (*certFile == "") != (*keyFile == "") {
		flag.Usage()
		os.Exit(2)
	}
	var cert tls.Certificate
	if *certFile != "" {
		var err error
		if cert, err = tls.LoadX509KeyPair(*certFile, *keyFile); err != nil {
			log.Fatal(err)
		}
	}
	r := relay.New(*domain, relay.NewFileStore(*data), cert)
	r.Abuse = *abuse
	if *certFile == "" {
		r.UseLetsEncrypt(*data, *email)
	}
	if *deviceCerts {
		ca, err := relay.LetsEncryptAccount(filepath.Join(*data, "acme", "devices-account.key"), *email)
		if err != nil {
			log.Fatal(err)
		}
		r.IssueDeviceCerts(ca)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("relay for %s on %s", *domain, *listen)
	log.Fatal(r.Serve(ln))
}
