package keys

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestInboxKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inbox.key")
	k, err := NewInbox()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteInbox(path, k); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}
	if err := WriteInbox(path, k); err == nil {
		t.Error("overwrote an existing key file")
	}
	back, err := ReadInbox(path)
	if err != nil || back != k {
		t.Fatalf("read back: %v", err)
	}
	pub, err := ParsePublic(k.PublicBase64())
	if err != nil || pub != k.Public {
		t.Fatalf("public key: %v", err)
	}
	if _, err := ReadBanList(path); err == nil {
		t.Error("an inbox key read as a ban-list key")
	}
}

func TestBanListKeyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "banlist.key")
	priv, err := NewBanList()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteBanList(path, priv); err != nil {
		t.Fatal(err)
	}
	back, err := ReadBanList(path)
	if err != nil || !bytes.Equal(back, priv) {
		t.Fatalf("read back: %v", err)
	}
	if _, err := ParsePublic(BanListPublicBase64(priv)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadInbox(path); err == nil {
		t.Error("a ban-list key read as an inbox key")
	}
	_ = os.WriteFile(path+"2", []byte("achatroom banlist key v1\nAAAA\n"), 0o600)
	if _, err := ReadBanList(path + "2"); err == nil {
		t.Error("a short key was accepted")
	}
}
