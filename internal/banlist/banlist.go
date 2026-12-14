// Package banlist is the signed list of banned identity keys: the moderation team signs
// it offline with an Ed25519 key, the report service serves the file as it is, and the
// app checks the signature with the public key it is built with before it believes a
// word of it.
//
// The file is JSON with two fields:
//
//	{"payload": "<base64 of the payload bytes>", "signature": "<base64 Ed25519 signature>"}
//
// The signature covers Context followed by the payload bytes, exactly as they are, so
// no one ever has to re-encode JSON the same way to check it. The payload is JSON:
//
//	{"version": 1, "issued": <Unix seconds>, "keys": ["<base64 of a 32-byte key>", ...]}
//
// The app keeps the newest issued time it has accepted and refuses an older list, so a
// replayed old list cannot unban anyone while the app runs.
package banlist

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Context is prefixed to the payload before signing, so a ban-list signature can never
// be mistaken for a signature over anything else.
const Context = "achatroom banlist v1\n"

// KeySize is the size of an identity (X25519 static) public key.
const KeySize = 32

// MaxKeys bounds the list, and with it the file the app downloads (about 4.6 MB).
const MaxKeys = 100_000

// MaxFileSize is the largest file a client should read.
const MaxFileSize = 6 << 20

// List is what a ban list says.
type List struct {
	Issued time.Time
	// Keys are sorted and unique.
	Keys [][KeySize]byte
}

type payload struct {
	Version int      `json:"version"`
	Issued  int64    `json:"issued"`
	Keys    []string `json:"keys"`
}

type file struct {
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// Errors from Open.
var (
	ErrFormat    = errors.New("banlist: not a ban list file")
	ErrSignature = errors.New("banlist: signature does not verify")
	ErrVersion   = errors.New("banlist: unsupported version")
)

// Sign makes the file for keys, issued at issued (second precision). Duplicate keys are
// listed once; the order is sorted, so the same keys always give the same payload.
func Sign(priv ed25519.PrivateKey, issued time.Time, keys [][KeySize]byte) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("banlist: bad signing key")
	}
	unique := dedupe(keys)
	if len(unique) > MaxKeys {
		return nil, fmt.Errorf("banlist: %d keys, more than %d", len(unique), MaxKeys)
	}
	p := payload{Version: 1, Issued: issued.Unix(), Keys: make([]string, len(unique))}
	for i, k := range unique {
		p.Keys[i] = base64.StdEncoding.EncodeToString(k[:])
	}
	body, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, signed(body))
	out, err := json.MarshalIndent(file{
		Payload:   base64.StdEncoding.EncodeToString(body),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// Open checks the file's signature with pub and returns the list.
func Open(pub ed25519.PublicKey, data []byte) (List, error) {
	if len(pub) != ed25519.PublicKeySize {
		return List{}, errors.New("banlist: bad public key")
	}
	if len(data) > MaxFileSize {
		return List{}, ErrFormat
	}
	var f file
	if err := json.Unmarshal(data, &f); err != nil {
		return List{}, ErrFormat
	}
	body, err1 := base64.StdEncoding.DecodeString(f.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(f.Signature)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return List{}, ErrFormat
	}
	if !ed25519.Verify(pub, signed(body), sig) {
		return List{}, ErrSignature
	}
	var p payload
	if err := json.Unmarshal(body, &p); err != nil {
		return List{}, ErrFormat
	}
	if p.Version != 1 {
		return List{}, ErrVersion
	}
	if len(p.Keys) > MaxKeys {
		return List{}, ErrFormat
	}
	list := List{Issued: time.Unix(p.Issued, 0).UTC(), Keys: make([][KeySize]byte, 0, len(p.Keys))}
	for _, s := range p.Keys {
		k, err := ParseKey(s)
		if err != nil {
			return List{}, ErrFormat
		}
		list.Keys = append(list.Keys, k)
	}
	list.Keys = dedupe(list.Keys)
	return list, nil
}

// ParseKey reads a base64 identity key, as reports carry it (reported_key).
func ParseKey(s string) ([KeySize]byte, error) {
	var k [KeySize]byte
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != KeySize {
		return k, fmt.Errorf("banlist: %q is not a base64 32-byte key", s)
	}
	copy(k[:], raw)
	return k, nil
}

func signed(body []byte) []byte {
	return append([]byte(Context), body...)
}

func dedupe(keys [][KeySize]byte) [][KeySize]byte {
	out := append([][KeySize]byte(nil), keys...)
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	n := 0
	for i := range out {
		if n == 0 || out[i] != out[n-1] {
			out[n] = out[i]
			n++
		}
	}
	return out[:n]
}
