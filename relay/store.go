package relay

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Store keeps the relay's durable state: paired devices and pending pairing tokens.
// FileStore is the default; hosted deployments plug in their own (e.g. a database).
// Errors mean "can't tell right now"; the relay then asks the device to retry rather than refusing it.
type Store interface {
	// Known reports whether the device has been paired.
	Known(ctx context.Context, deviceID string) (bool, error)
	// Pair uses up a pairing token and records the device as paired, reporting whether the token existed and
	// had not expired. One call, so a store can tie the device to whoever issued the token (e.g. an account).
	// token is untrusted device input.
	Pair(ctx context.Context, deviceID, token string) (bool, error)
	// RemoveDevice unpairs a device; an error if it was not paired. It keeps the device's certificate.
	RemoveDevice(ctx context.Context, deviceID string) error

	// SaveCert records the leaf (DER) of the certificate last issued to a device, replacing any earlier one,
	// so the relay can revoke it once the device is unpaired (SPEC §4).
	SaveCert(ctx context.Context, deviceID string, der []byte) error
	// Cert returns a device's saved certificate, nil if there is none. The relay's issuance cap reads it.
	Cert(ctx context.Context, deviceID string) ([]byte, error)
	// UnpairedCerts returns the saved certificates of devices that are no longer paired, by device ID.
	UnpairedCerts(ctx context.Context) (map[string][]byte, error)
	// DropCert forgets a device's saved certificate once it has been revoked or no longer needs to be.
	DropCert(ctx context.Context, deviceID string) error
}

const tokenTTL = 15 * time.Minute

var tokenRe = regexp.MustCompile(`^[a-z2-7]{26}$`)

// FileStore is plain files so the `pair` CLI and the server can share it without locking:
// <dir>/tokens/<token> (mtime = issue time), <dir>/devices/<id> and <dir>/certs/<id> (leaf DER).
type FileStore struct{ Dir string }

func NewFileStore(dir string) *FileStore { return &FileStore{Dir: dir} }

// NewToken issues a single-use pairing token.
func (s *FileStore) NewToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := strings.ToLower(b32.EncodeToString(b[:]))
	dir := filepath.Join(s.Dir, "tokens")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return tok, os.WriteFile(filepath.Join(dir, tok), nil, 0o600)
}

func (s *FileStore) Pair(ctx context.Context, id, tok string) (bool, error) {
	ok, err := s.ConsumeToken(ctx, tok)
	if !ok || err != nil {
		return false, err
	}
	return true, s.AddDevice(ctx, id)
}

// ConsumeToken uses up a pairing token, reporting whether it existed and had not expired.
func (s *FileStore) ConsumeToken(_ context.Context, tok string) (bool, error) {
	if !tokenRe.MatchString(tok) { // untrusted input becomes a path
		return false, nil
	}
	p := filepath.Join(s.Dir, "tokens", tok)
	fi, err := os.Stat(p)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := os.Remove(p); errors.Is(err, fs.ErrNotExist) { // someone else consumed it first
		return false, nil
	} else if err != nil {
		return false, err
	}
	return time.Since(fi.ModTime()) < tokenTTL, nil
}

func (s *FileStore) Known(_ context.Context, id string) (bool, error) {
	if !idRe.MatchString(id) { // ids become paths; the relay only passes computed ones, but this is exported
		return false, nil
	}
	_, err := os.Stat(filepath.Join(s.Dir, "devices", id))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// RemoveDevice unpairs a device. Prefer Relay.Unpair in-process: it also ends the live session at once;
// otherwise the relay notices within its recheck interval.
func (s *FileStore) RemoveDevice(_ context.Context, id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid device id %q", id)
	}
	err := os.Remove(filepath.Join(s.Dir, "devices", id))
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("device %s is not paired", id)
	}
	return err
}

// AddDevice records a device as paired, without a token.
func (s *FileStore) AddDevice(_ context.Context, id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid device id %q", id)
	}
	dir := filepath.Join(s.Dir, "devices")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, id), nil, 0o600)
}

func (s *FileStore) SaveCert(_ context.Context, id string, der []byte) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid device id %q", id)
	}
	dir := filepath.Join(s.Dir, "certs")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+id) // rename, so a crash never leaves half a certificate
	if err := os.WriteFile(tmp, der, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, id))
}

func (s *FileStore) Cert(_ context.Context, id string) ([]byte, error) {
	if !idRe.MatchString(id) {
		return nil, fmt.Errorf("invalid device id %q", id)
	}
	der, err := os.ReadFile(filepath.Join(s.Dir, "certs", id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return der, err
}

func (s *FileStore) UnpairedCerts(ctx context.Context) (map[string][]byte, error) {
	dir := filepath.Join(s.Dir, "certs")
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range ents {
		id := e.Name()
		if !idRe.MatchString(id) {
			continue
		}
		if known, err := s.Known(ctx, id); err != nil || known {
			if err != nil {
				return nil, err
			}
			continue
		}
		der, err := os.ReadFile(filepath.Join(dir, id))
		if errors.Is(err, fs.ErrNotExist) { // dropped meanwhile
			continue
		}
		if err != nil {
			return nil, err
		}
		out[id] = der
	}
	return out, nil
}

func (s *FileStore) DropCert(_ context.Context, id string) error {
	if !idRe.MatchString(id) {
		return fmt.Errorf("invalid device id %q", id)
	}
	err := os.Remove(filepath.Join(s.Dir, "certs", id))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
