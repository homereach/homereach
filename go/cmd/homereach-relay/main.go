// homereach-relay serves the Homereach relay.
//
//	homereach-relay -domain example.com -email you@example.com              # serve :443, Let's Encrypt cert for connect.example.com
//	homereach-relay -domain example.com -cert connect.pem -key connect.key   # serve :443 with your own cert
//	homereach-relay pair -domain example.com                                 # print a pairing URL
//	homereach-relay unpair <device-id>                                       # remove a device, disconnect it
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/homereach/homereach/go/relay"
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
		if err := relay.NewFileStore(*data).RemoveDevice(id); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("unpaired %s; a running relay disconnects it within a minute\n", id)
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
	r.Abuse = *abuse
	if m != nil {
		r.UseACME(m)
	}
	if *deviceCerts {
		ca, err := deviceCA(filepath.Join(*data, "acme", "devices-account.key"), *email)
		if err != nil {
			log.Fatal(err)
		}
		r.IssueDeviceCerts(ca)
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

// deviceCA returns a Let's Encrypt client for device certificates, with its own account key kept in path.
// Registration runs in the background so a CA outage never stops the relay from starting.
func deviceCA(path, email string) (*acme.Client, error) {
	var key *ecdsa.PrivateKey
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: no PEM", path)
		}
		if key, err = x509.ParseECPrivateKey(blk.Bytes); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	} else {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
		der, _ := x509.MarshalECPrivateKey(key)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return nil, err
		}
	}
	c := &acme.Client{Key: key, DirectoryURL: acme.LetsEncryptURL, UserAgent: "homereach-relay"}
	go func() {
		acct := &acme.Account{}
		if email != "" {
			acct.Contact = []string{"mailto:" + email}
		}
		for wait := time.Minute; ; wait = min(2*wait, time.Hour) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			_, err := c.Register(ctx, acct, acme.AcceptTOS)
			cancel()
			if err == nil || err == acme.ErrAccountAlreadyExists {
				return
			}
			log.Printf("acme devices: register: %v (retrying in %s)", err, wait)
			time.Sleep(wait)
		}
	}()
	return c, nil
}
