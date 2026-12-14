// Package keys reads and writes the moderation team's two private keys, which live
// only on the team's own machine (docs/moderation.md):
//
//   - the inbox key (X25519), whose public half the report service seals reports to;
//   - the ban-list key (Ed25519), which signs the ban list; the app is built with its
//     public half.
//
// A key file is one header line naming what it is, then the key in base64.
package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/curve25519"
)

const (
	inboxHeader   = "achatroom inbox key v1"
	banListHeader = "achatroom banlist key v1"
)

// Inbox is the X25519 key pair reports are sealed to.
type Inbox struct {
	Public, Private [32]byte
}

// NewInbox makes a fresh inbox key pair.
func NewInbox() (Inbox, error) {
	var k Inbox
	if _, err := rand.Read(k.Private[:]); err != nil {
		return k, err
	}
	pub, err := curve25519.X25519(k.Private[:], curve25519.Basepoint)
	if err != nil {
		return k, err
	}
	copy(k.Public[:], pub)
	return k, nil
}

// PublicBase64 is what REPORT_PUBLIC_KEY is set to.
func (k Inbox) PublicBase64() string { return base64.StdEncoding.EncodeToString(k.Public[:]) }

// NewBanList makes a fresh Ed25519 signing key.
func NewBanList() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// BanListPublicBase64 is what the app's ACR_BANLIST_KEY is set to.
func BanListPublicBase64(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
}

// WriteInbox writes the key to a new file readable only by its owner; it refuses to
// overwrite one.
func WriteInbox(path string, k Inbox) error {
	return write(path, inboxHeader, k.Private[:])
}

// WriteBanList writes the signing key's seed to a new file readable only by its owner.
func WriteBanList(path string, priv ed25519.PrivateKey) error {
	return write(path, banListHeader, priv.Seed())
}

// ReadInbox reads an inbox key file.
func ReadInbox(path string) (Inbox, error) {
	var k Inbox
	raw, err := read(path, inboxHeader, 32)
	if err != nil {
		return k, err
	}
	copy(k.Private[:], raw)
	pub, err := curve25519.X25519(k.Private[:], curve25519.Basepoint)
	if err != nil {
		return k, err
	}
	copy(k.Public[:], pub)
	return k, nil
}

// ReadBanList reads a ban-list key file.
func ReadBanList(path string) (ed25519.PrivateKey, error) {
	raw, err := read(path, banListHeader, ed25519.SeedSize)
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// ParsePublic reads a base64 public key of 32 bytes (either kind).
func ParsePublic(s string) ([32]byte, error) {
	var k [32]byte
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(raw) != 32 {
		return k, errors.New("not a base64 32-byte public key")
	}
	copy(k[:], raw)
	return k, nil
}

func write(path, header string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s\n%s\n", header, base64.StdEncoding.EncodeToString(key))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func read(path, header string, size int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 || strings.TrimSpace(lines[0]) != header {
		return nil, fmt.Errorf("%s: not an %q file", path, header)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(raw) != size {
		return nil, fmt.Errorf("%s: damaged key", path)
	}
	return raw, nil
}
