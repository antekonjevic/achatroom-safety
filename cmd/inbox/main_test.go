package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/antekonjevic/achatroom-safety/internal/keys"
	"github.com/antekonjevic/achatroom-safety/internal/reports"
)

func TestKeygenAndOpen(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "inbox.key")
	var out bytes.Buffer
	if err := run([]string{"keygen", "-out", keyPath}, &out); err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`REPORT_PUBLIC_KEY=(\S+)`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no public key printed:\n%s", out.String())
	}
	pub, err := keys.ParsePublic(m[1])
	if err != nil {
		t.Fatal(err)
	}

	// The server's store, sealing to the printed key.
	store, _ := reports.NewStore(filepath.Join(dir, "reports"), &pub)
	report := reports.Report{Version: 1, AppVersion: "0.1 (2)", ReportedKey: strings.Repeat("A", 43) + "=",
		Messages: []string{"line one\nline two", "second"}, Note: "please look"}
	if err := store.Save(report, time.Date(2026, 12, 11, 8, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "reports", "20261210-junk.sealed"), []byte("junk"), 0o600)

	out.Reset()
	err = run([]string{"open", "-key", keyPath, filepath.Join(dir, "reports")}, &out)
	if err == nil || !strings.Contains(err.Error(), "1 of 2") {
		t.Errorf("a damaged file should be reported: %v", err)
	}
	text := out.String()
	for _, want := range []string{"received:     2026-12-11", "note:         please look", "  1. line one\n     line two", "  2. second"} {
		if !strings.Contains(text, want) {
			t.Errorf("output lacks %q:\n%s", want, text)
		}
	}

	out.Reset()
	files, _ := filepath.Glob(filepath.Join(dir, "reports", "20261211-*"))
	if err := run([]string{"open", "-key", keyPath, "-json", files[0]}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"note":"please look"`) {
		t.Errorf("json: %s", out.String())
	}
}

func TestVisibleShowsHiddenCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"plain text":            "plain text",
		"two\nlines\tand a tab": "two\nlines\tand a tab",
		"\x1b[2J\x1b[Hcleared":  `\u{001B}[2J\u{001B}[Hcleared`,
		"abc‮dcba":              `abc\u{202E}dcba`,
		"zero​width":            `zero\u{200B}width`,
		"csi\u009b31m":          `csi\u{009B}31m`,
		"line separator":        `line\u{2028}separator`,
		"family 👨‍👩‍👧":          "family 👨‍👩‍👧",
		"bell\a and del\x7f":    `bell\u{0007} and del\u{007F}`,
	} {
		if got := visible(in); got != want {
			t.Errorf("visible(%q) = %q, want %q", in, got, want)
		}
	}
	report := reports.Sealed{Received: "2026-12-13", Report: reports.Report{
		AppVersion: "1.0 (5)", ReportedKey: "k", Note: "abc\u202edcba \U000e0041", Messages: []string{"csi\u009b31m 👨\u200d👩"}}}
	var line bytes.Buffer
	print(&line, "f.sealed", report, true)
	if want := `"note":"abc\u202edcba \udb40\udc41"`; !strings.Contains(line.String(), want) {
		t.Errorf("json lacks %s: %s", want, line.String())
	}
	// The zero width joiner stays, as in visible.
	if want := `"messages":["csi\u009b31m 👨` + "\u200d" + `👩"]`; !strings.Contains(line.String(), want) {
		t.Errorf("json lacks %s: %s", want, line.String())
	}
	var back struct{ reports.Sealed }
	if err := json.Unmarshal(line.Bytes(), &back); err != nil || back.Note != report.Note || back.Messages[0] != report.Messages[0] {
		t.Errorf("json does not read back the same: %v %+v", err, back)
	}

	var out bytes.Buffer
	print(&out, "f.sealed", reports.Sealed{Received: "2026-12-13", Report: reports.Report{
		AppVersion: "1.0 (5)", ReportedKey: "k", Note: "\x1b]0;title\x07", Messages: []string{"a\x1b[31mred"}}}, false)
	if strings.ContainsRune(out.String(), 0x1b) || strings.ContainsRune(out.String(), 0x07) {
		t.Errorf("an escape reached the terminal: %q", out.String())
	}
}
