// homereach-relay serves the Homereach relay.
//
//	homereach-relay -domain example.com -email you@example.com              # serve :443, Let's Encrypt cert for connect.example.com
//	homereach-relay -domain example.com -cert connect.pem -key connect.key   # serve :443 with your own cert
//	homereach-relay pair -domain example.com                                 # print a pairing URL
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/crypto/acme/autocert"

	"github.com/homereach/homereach/go/relay"
)

func main() {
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
	flag.Parse()
	if *domain == "" || (*certFile == "") != (*keyFile == "") {
		flag.Usage()
		os.Exit(2)
	}
	var cert tls.Certificate
	var m *autocert.Manager
	if *certFile != "" {
		var err error
		if cert, err = tls.LoadX509KeyPair(*certFile, *keyFile); err != nil {
			log.Fatal(err)
		}
	} else {
		m = &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			Cache:      autocert.DirCache(filepath.Join(*data, "acme")),
			HostPolicy: autocert.HostWhitelist("connect." + *domain),
			Email:      *email,
		}
	}
	r := relay.New(*domain, relay.NewFileStore(*data), cert)
	if m != nil {
		r.UseACME(m)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	if m != nil {
		// Get the cert now rather than on the first device's handshake, and surface DNS/firewall problems at startup.
		go func() {
			hello := &tls.ClientHelloInfo{
				ServerName:       "connect." + *domain,
				CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256},
				SupportedCurves:  []tls.CurveID{tls.CurveP256},
				SignatureSchemes: []tls.SignatureScheme{tls.ECDSAWithP256AndSHA256},
			}
			if _, err := m.GetCertificate(hello); err != nil {
				log.Printf("acme: %v", err)
			} else {
				log.Printf("acme: certificate ready for connect.%s", *domain)
			}
		}()
	}
	log.Printf("relay for %s on %s", *domain, *listen)
	log.Fatal(r.Serve(ln))
}
