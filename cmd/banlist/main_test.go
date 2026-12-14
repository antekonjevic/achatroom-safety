package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestKeygenSignVerify(t *testing.T) {
	dir := t.TempDir()
	key, in, out := filepath.Join(dir, "banlist.key"), filepath.Join(dir, "banned.txt"), filepath.Join(dir, "banlist.json")
	now := func() time.Time { return time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC) }

	var stdout bytes.Buffer
	if err := run([]string{"keygen", "-out", key}, &stdout, now); err != nil {
		t.Fatal(err)
	}
	pub := regexp.MustCompile(`ACR_BANLIST_KEY = (\S+)`).FindStringSubmatch(stdout.String())
	if pub == nil {
		t.Fatalf("no public key printed:\n%s", stdout.String())
	}
	if err := run([]string{"keygen", "-out", key}, &stdout, now); err == nil {
		t.Error("keygen overwrote the key")
	}

	a, b := strings.Repeat("A", 43)+"=", strings.Repeat("B", 43)+"="
	_ = os.WriteFile(in, []byte("# banned keys\n"+a+"  # threats, report 20261211-ab\n\n"+b+"\n"+a+"\n"), 0o600)
	if err := run([]string{"sign", "-key", key, "-in", in, "-out", out}, &stdout, now); err != nil {
		t.Fatal(err)
	}
	signed, _ := os.ReadFile(out)
	if bytes.Contains(signed, []byte("threats")) {
		t.Error("the signed file carries the team's notes")
	}
	stdout.Reset()
	if err := run([]string{"verify", "-pub", pub[1], out}, &stdout, now); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "valid: 2 keys, issued 2026-12-11T09:00:00Z") {
		t.Errorf("verify said %q", stdout.String())
	}

	other := filepath.Join(dir, "other.key")
	stdout.Reset()
	_ = run([]string{"keygen", "-out", other}, &stdout, now)
	otherPub := regexp.MustCompile(`ACR_BANLIST_KEY = (\S+)`).FindStringSubmatch(stdout.String())[1]
	if err := run([]string{"verify", "-pub", otherPub, out}, &stdout, now); err == nil {
		t.Error("verified with another key")
	}

	_ = os.WriteFile(in, []byte("not-a-key\n"), 0o600)
	if err := run([]string{"sign", "-key", key, "-in", in, "-out", out}, &stdout, now); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("a bad line: %v", err)
	}
}
