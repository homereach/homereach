// homereach exposes a local HTTP server through a Homereach relay.
//
//	homereach 8080                                                   # first run: approve a code in the dashboard, then the URL and a password
//	homereach 8080 -pair https://connect.example.com/pair/<token>   # first run on a self-hosted relay
//	homereach 8080                                                   # afterwards
//	homereach 3000 -name blog                                        # a second tunnel, its own identity and URL
//	homereach 8123 -no-auth -allow 192.0.2.0/24                    # Home Assistant, reachable only from one network
//	homereach password [-name blog]                                  # show a tunnel's generated password again
package main

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base32"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/carlmjohnson/versioninfo"
	"github.com/homereach/homereach/device"
)

func main() {
	confDir, _ := os.UserConfigDir()
	fs := flag.NewFlagSet("homereach", flag.ExitOnError)
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `usage: homereach [flags] <port | host:port>
       homereach password [-name NAME]

`)
		fs.PrintDefaults()
	}
	cfg := device.Config{}
	target := fs.String("target", "", "local HTTP server to expose, host:port (or give it as the argument)")
	name := fs.String("name", "", "tunnel name: each name has its own identity, URL and password")
	fs.StringVar(&cfg.PairURL, "pair", "", "pairing URL from the relay (first run of a tunnel only)")
	fs.StringVar(&cfg.Auth, "auth", os.Getenv("HOMEREACH_AUTH"), "basic auth user:pass instead of the generated password (or HOMEREACH_AUTH)")
	fs.BoolVar(&cfg.NoAuth, "no-auth", false, "expose the target without authentication")
	base := fs.String("state", filepath.Join(confDir, "homereach"), "state directory (keys, relay host, password)")
	fs.StringVar(&cfg.Dial, "dial", "", "relay address override, host:port (testing)")
	fs.Func("allow", "only admit browsers from these addresses: comma-separated IPs or CIDRs (repeatable)", prefixes(&cfg.Allow))
	fs.Func("block", "refuse browsers from these addresses: comma-separated IPs or CIDRs (repeatable)", prefixes(&cfg.Block))
	service := fs.String("service", "https://app.homereach.dev", "hosted service that pairs new tunnels by login, when no -pair link is given")
	caFile := fs.String("relay-ca", "", "PEM file trusted for the relay instead of system roots (testing)")
	versioninfo.AddFlag(fs)

	args := os.Args[1:]
	if len(args) > 0 && args[0] == "login" {
		fmt.Println("There is no separate login: run `homereach <port>` (add -name NAME for another tunnel). An unpaired\ntunnel shows a code to approve at https://app.homereach.dev/activate, then goes online.")
		return
	}
	showPassword := len(args) > 0 && args[0] == "password"
	if showPassword {
		args = args[1:]
	}
	pos, err := parseInterspersed(fs, args)
	if err != nil {
		log.Fatal(err)
	}
	dir, err := stateDir(*base, *name)
	if err != nil {
		log.Fatal(err)
	}
	if showPassword {
		b, err := os.ReadFile(filepath.Join(dir, "auth"))
		if err != nil {
			log.Fatalf("no generated password for this tunnel (%s)", dir)
		}
		user, pass, _ := strings.Cut(strings.TrimSpace(string(b)), ":")
		fmt.Printf("user: %s\npassword: %s\n", user, pass)
		return
	}

	switch {
	case len(pos) > 1 || len(pos) == 1 && *target != "":
		fs.Usage()
		os.Exit(2)
	case len(pos) == 1:
		*target = pos[0]
	}
	if cfg.Target, err = parseTarget(*target); err != nil {
		fs.Usage()
		log.Fatal(err)
	}
	cfg.StateDir = dir
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if _, err := os.Stat(filepath.Join(dir, "relay")); errors.Is(err, os.ErrNotExist) && cfg.PairURL == "" {
		if cfg.PairURL, err = login(ctx, strings.TrimSuffix(*service, "/")); err != nil {
			log.Fatal(err)
		}
	}
	if cfg.Auth == "" && !cfg.NoAuth {
		auth, created, err := generatedAuth(dir)
		if err != nil {
			log.Fatal(err)
		}
		cfg.Auth = auth
		user, pass, _ := strings.Cut(auth, ":")
		if created {
			fmt.Printf("user: %s\npassword: %s   (generated; `homereach password%s` shows it again)\n", user, pass, nameFlag(*name))
		} else {
			fmt.Printf("user: %s, password: `homereach password%s`\n", user, nameFlag(*name))
		}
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
	b := &banner{target: cfg.Target}
	cfg.OnOnline, cfg.OnPublic = b.online, b.public

	if err := device.Run(ctx, cfg); err != nil {
		log.Fatal(err)
	}
}

// prefixes parses "10.0.0.0/8,203.0.113.5" into dst; a bare IP is a single-address prefix.
func prefixes(dst *[]netip.Prefix) func(string) error {
	return func(v string) error {
		for _, f := range strings.Split(v, ",") {
			f = strings.TrimSpace(f)
			p, err := netip.ParsePrefix(f)
			if err != nil {
				ip, err2 := netip.ParseAddr(f)
				if err2 != nil {
					return err
				}
				p = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())
			}
			*dst = append(*dst, p.Masked())
		}
		return nil
	}
}

// parseInterspersed parses flags wherever they appear, so `homereach 8080 -name blog` works:
// the flag package alone stops at the first positional argument.
func parseInterspersed(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// parseTarget turns "8080" into "localhost:8080" and checks "host:port".
func parseTarget(s string) (string, error) {
	if s == "" {
		return "", errors.New("give the local port to expose, e.g. homereach 8080")
	}
	if !strings.Contains(s, ":") {
		s = "localhost:" + s
	}
	i := strings.LastIndex(s, ":")
	host, port := s[:i], s[i+1:]
	if host == "" {
		host = "localhost"
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "", fmt.Errorf("bad target %q: write IPv6 addresses as [addr]:port", s)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("bad port %q", port)
	}
	return host + ":" + port, nil
}

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// stateDir: the unnamed tunnel keeps the base directory (identities from before names stay valid);
// named tunnels live in tunnels/<name>.
func stateDir(base, name string) (string, error) {
	if name == "" {
		return base, nil
	}
	if !nameRe.MatchString(name) {
		return "", fmt.Errorf("bad tunnel name %q: use 1–32 of a-z, 0-9 and -", name)
	}
	return filepath.Join(base, "tunnels", name), nil
}

func nameFlag(name string) string {
	if name == "" {
		return ""
	}
	return " -name " + name
}

// generatedAuth returns the tunnel's stored "me:<password>", creating it (mode 600) on first use.
func generatedAuth(dir string) (auth string, created bool, err error) {
	path := filepath.Join(dir, "auth")
	if b, err := os.ReadFile(path); err == nil {
		auth := strings.TrimSpace(string(b))
		if user, pass, ok := strings.Cut(auth, ":"); !ok || user == "" || pass == "" {
			return "", false, fmt.Errorf("%s: want user:password", path)
		}
		return auth, false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", false, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false, err
	}
	var b [15]byte // 120 bits, 24 characters
	rand.Read(b[:])
	auth = "me:" + strings.ToLower(base32.StdEncoding.EncodeToString(b[:]))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", false, err
	}
	defer f.Close()
	if _, err := f.WriteString(auth + "\n"); err != nil {
		return "", false, err
	}
	return auth, true, nil
}
