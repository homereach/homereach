// homereach-relay serves the Homereach relay.
//
//	homereach-relay -domain example.com -cert connect.pem -key connect.key   # serve :443
//	homereach-relay pair -domain example.com                                 # print a pairing URL
package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"os"

	"homereach/relay"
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
		tok, err := relay.New(*domain, *data, tls.Certificate{}).NewToken()
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("https://connect.%s/pair/%s\n", *domain, tok)
		return
	}

	domain := flag.String("domain", "", "relay domain D (devices are <id>.D, control is connect.D)")
	listen := flag.String("listen", ":443", "listen address")
	certFile := flag.String("cert", "", "TLS certificate for connect.D")
	keyFile := flag.String("key", "", "TLS key for connect.D")
	data := flag.String("data", "data", "state directory")
	flag.Parse()
	if *domain == "" || *certFile == "" || *keyFile == "" {
		flag.Usage()
		os.Exit(2)
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("relay for %s on %s", *domain, *listen)
	log.Fatal(relay.New(*domain, *data, cert).Serve(ln))
}
