package banlist

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/banlist-vector.json")

func key(b byte) (k [KeySize]byte) {
	for i := range k {
		k[i] = b
	}
	return k
}

func signer(seed byte) ed25519.PrivateKey {
	s := make([]byte, ed25519.SeedSize)
	for i := range s {
		s[i] = seed
	}
	return ed25519.NewKeyFromSeed(s)
}

func TestRoundTrip(t *testing.T) {
	priv := signer(7)
	issued := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	data, err := Sign(priv, issued, [][KeySize]byte{key(3), key(1), key(3)})
	if err != nil {
		t.Fatal(err)
	}
	list, err := Open(priv.Public().(ed25519.PublicKey), data)
	if err != nil {
		t.Fatal(err)
	}
	if !list.Issued.Equal(issued) {
		t.Errorf("issued %v, want %v", list.Issued, issued)
	}
	if len(list.Keys) != 2 || list.Keys[0] != key(1) || list.Keys[1] != key(3) {
		t.Errorf("keys %x, want 01… and 03…, sorted and once each", list.Keys)
	}
}

func TestEmptyList(t *testing.T) {
	priv := signer(7)
	data, err := Sign(priv, time.Unix(1, 0), nil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := Open(priv.Public().(ed25519.PublicKey), data)
	if err != nil || len(list.Keys) != 0 {
		t.Fatalf("empty list: %v, %d keys", err, len(list.Keys))
	}
}

func TestRefusals(t *testing.T) {
	priv := signer(7)
	pub := priv.Public().(ed25519.PublicKey)
	good, err := Sign(priv, time.Unix(1_800_000_000, 0), [][KeySize]byte{key(1)})
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(good, &f); err != nil {
		t.Fatal(err)
	}
	body, _ := base64.StdEncoding.DecodeString(f.Payload)
	sig, _ := base64.StdEncoding.DecodeString(f.Signature)

	remake := func(body, sig []byte) []byte {
		out, _ := json.Marshal(file{base64.StdEncoding.EncodeToString(body), base64.StdEncoding.EncodeToString(sig)})
		return out
	}
	signRaw := func(body []byte) []byte { return remake(body, ed25519.Sign(priv, signed(body))) }
	tampered := bytes.Replace(body, []byte(`"issued":1800000000`), []byte(`"issued":1800000001`), 1)
	noContext := remake(body, ed25519.Sign(priv, body))

	cases := []struct {
		name string
		pub  ed25519.PublicKey
		data []byte
		want error
	}{
		{"another signer", signer(8).Public().(ed25519.PublicKey), good, ErrSignature},
		{"payload changed", pub, remake(tampered, sig), ErrSignature},
		{"signed without the context", pub, noContext, ErrSignature},
		{"not JSON", pub, []byte("nope"), ErrFormat},
		{"short signature", pub, remake(body, sig[:10]), ErrFormat},
		{"version 2", pub, signRaw([]byte(`{"version":2,"issued":1,"keys":[]}`)), ErrVersion},
		{"short key", pub, signRaw([]byte(`{"version":1,"issued":1,"keys":["AQID"]}`)), ErrFormat},
		{"payload not JSON", pub, signRaw([]byte(`nope`)), ErrFormat},
		{"too large", pub, append(good, bytes.Repeat([]byte(" "), MaxFileSize)...), ErrFormat},
	}
	for _, c := range cases {
		if _, err := Open(c.pub, c.data); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestTooManyKeys(t *testing.T) {
	keys := make([][KeySize]byte, MaxKeys+1)
	for i := range keys {
		keys[i][0], keys[i][1], keys[i][2] = byte(i), byte(i>>8), byte(i>>16)
	}
	if _, err := Sign(signer(7), time.Unix(1, 0), keys); err == nil {
		t.Error("signed more than MaxKeys keys")
	}
}

func TestParseKey(t *testing.T) {
	k := key(9)
	got, err := ParseKey(base64.StdEncoding.EncodeToString(k[:]))
	if err != nil || got != k {
		t.Fatalf("ParseKey: %v", err)
	}
	for _, bad := range []string{"", "AQID", strings.Repeat("A", 44), "not base64!"} {
		if _, err := ParseKey(bad); err == nil {
			t.Errorf("ParseKey(%q) accepted", bad)
		}
	}
}

// vector is testdata/banlist-vector.json: a list signed with a fixed key, which the iOS
// app's tests check with their own (CryptoKit) code. Ed25519 signing is deterministic,
// so the file only changes when the format does; run with -update to rewrite it.
type vector struct {
	Comment   string   `json:"comment"`
	PublicKey string   `json:"public_key"`
	OtherKey  string   `json:"other_public_key"`
	File      string   `json:"file"`
	Issued    int64    `json:"issued"`
	Keys      []string `json:"keys"`
	Tampered  string   `json:"tampered_file"`
}

func TestVector(t *testing.T) {
	priv := signer(0x42)
	issued := time.Unix(1_765_454_400, 0)
	keys := [][KeySize]byte{key(0xaa), key(0x11)}
	data, err := Sign(priv, issued, keys)
	if err != nil {
		t.Fatal(err)
	}
	var f file
	_ = json.Unmarshal(data, &f)
	body, _ := base64.StdEncoding.DecodeString(f.Payload)
	tampered := bytes.Replace(body, []byte(`"issued":1765454400`), []byte(`"issued":1765454401`), 1)
	tamperedFile, _ := json.Marshal(file{base64.StdEncoding.EncodeToString(tampered), f.Signature})
	want := vector{
		Comment:   "Ban list test vector (achatroom-safety internal/banlist). file opens with public_key; it does not open with other_public_key; tampered_file does not open.",
		PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
		OtherKey:  base64.StdEncoding.EncodeToString(signer(0x43).Public().(ed25519.PublicKey)),
		File:      string(data),
		Issued:    issued.Unix(),
		Keys:      []string{base64.StdEncoding.EncodeToString(keys[1][:]), base64.StdEncoding.EncodeToString(keys[0][:])},
		Tampered:  string(tamperedFile),
	}
	encoded, _ := json.MarshalIndent(want, "", "  ")
	encoded = append(encoded, '\n')
	const path = "../../testdata/banlist-vector.json"
	if *update {
		if err := os.WriteFile(path, encoded, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	have, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/banlist -update)", err)
	}
	if !bytes.Equal(have, encoded) {
		t.Fatal("testdata/banlist-vector.json is out of date (run go test ./internal/banlist -update, then copy it to the iOS repo)")
	}
}
