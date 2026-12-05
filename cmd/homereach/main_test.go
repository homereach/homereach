package main

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"rsc.io/qr"
)

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"8080":           "localhost:8080",
		":3000":          "localhost:3000",
		"127.0.0.1:8123": "127.0.0.1:8123",
		"[::1]:8080":     "[::1]:8080",
		"nas.lan:5000":   "nas.lan:5000",
	} {
		if got, err := parseTarget(in); err != nil || got != want {
			t.Errorf("parseTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0", "70000", "http", "localhost:x", "::1:80"} {
		if got, err := parseTarget(bad); err == nil {
			t.Errorf("parseTarget(%q) = %q, want an error", bad, got)
		}
	}
}

func TestInterspersedFlags(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	name := fs.String("name", "", "")
	pos, err := parseInterspersed(fs, []string{"8080", "-name", "blog"})
	if err != nil || *name != "blog" || !slices.Equal(pos, []string{"8080"}) {
		t.Fatalf("got %v %q %v", pos, *name, err)
	}
}

func TestStateDir(t *testing.T) {
	if d, _ := stateDir("/s", ""); d != "/s" {
		t.Errorf("unnamed tunnel moved: %s", d)
	}
	if d, _ := stateDir("/s", "blog"); d != filepath.Join("/s", "tunnels", "blog") {
		t.Errorf("named: %s", d)
	}
	for _, bad := range []string{"../x", "Blog", "-a", "a/b", "abcdefghijabcdefghijabcdefghijabc"} {
		if _, err := stateDir("/s", bad); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
}

func TestGeneratedAuth(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tunnels", "blog")
	a, created, err := generatedAuth(dir)
	if err != nil || !created || len(a) != len("me:")+24 {
		t.Fatalf("first: %q %v %v", a, created, err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "auth")); fi.Mode().Perm() != 0o600 {
		t.Errorf("auth file mode %v, want 600", fi.Mode().Perm())
	}
	b, created, err := generatedAuth(dir)
	if err != nil || created || b != a {
		t.Fatalf("second run must reuse the password: %q %v %v", b, created, err)
	}
}

func TestQRText(t *testing.T) {
	code, err := qr.Encode("https://aaaaaaaaaaaaaaaaaaaaaaaaaa.d.homereach.app", qr.L)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(qrText(code), "\n"), "\n")
	if want := (code.Size + 4 + 1) / 2; len(lines) != want {
		t.Fatalf("%d lines, want %d", len(lines), want)
	}
	for _, l := range lines {
		if n := utf8.RuneCountInString(l); n != code.Size+4+len("\x1b[30;47m")+len("\x1b[0m") {
			t.Fatalf("line of %d runes, want %d modules plus colour codes", n, code.Size+4)
		}
	}
}
