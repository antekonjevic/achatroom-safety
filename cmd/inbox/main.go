// Command inbox is the moderation team's report reader. It runs only on the team's own
// machine, where the inbox private key lives; the report service never has it.
//
//	inbox keygen -out inbox.key        make the key pair; prints REPORT_PUBLIC_KEY
//	inbox open -key inbox.key PATH...  open sealed reports (files, or folders of them)
//
// docs/moderation.md describes fetching the sealed files from the server and what to do
// with a report.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/antekonjevic/achatroom-safety/internal/keys"
	"github.com/antekonjevic/achatroom-safety/internal/reports"
)

const usage = `usage:
  inbox keygen -out inbox.key
  inbox open -key inbox.key [-json] PATH...
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "inbox:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
		path := fs.String("out", "inbox.key", "where to write the private key (must not exist)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		k, err := keys.NewInbox()
		if err != nil {
			return err
		}
		if err := keys.WriteInbox(*path, k); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s; keep it on this machine and back it up offline.\n", *path)
		fmt.Fprintf(out, "REPORT_PUBLIC_KEY=%s\n", k.PublicBase64())
		return nil
	case "open":
		fs := flag.NewFlagSet("open", flag.ContinueOnError)
		keyPath := fs.String("key", "inbox.key", "the inbox private key")
		asJSON := fs.Bool("json", false, "print each report as one line of JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			return errors.New("name the sealed report files or folders to open")
		}
		k, err := keys.ReadInbox(*keyPath)
		if err != nil {
			return err
		}
		files, err := collect(fs.Args())
		if err != nil {
			return err
		}
		failed := 0
		for _, f := range files {
			sealed, err := os.ReadFile(f)
			if err == nil {
				var r reports.Sealed
				if r, err = reports.Open(sealed, &k.Public, &k.Private); err == nil {
					print(out, filepath.Base(f), r, *asJSON)
					continue
				}
			}
			failed++
			fmt.Fprintf(os.Stderr, "%s: %v\n", f, err)
		}
		if failed > 0 {
			return fmt.Errorf("%d of %d could not be opened", failed, len(files))
		}
		return nil
	default:
		return errors.New(usage)
	}
}

// collect lists the .sealed files named, or inside the folders named, oldest first.
func collect(paths []string) ([]string, error) {
	var files []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			files = append(files, p)
			continue
		}
		found, err := filepath.Glob(filepath.Join(p, "*"+reports.Suffix))
		if err != nil {
			return nil, err
		}
		files = append(files, found...)
	}
	sort.Slice(files, func(i, j int) bool { return filepath.Base(files[i]) < filepath.Base(files[j]) })
	return files, nil
}

func print(out io.Writer, name string, r reports.Sealed, asJSON bool) {
	if asJSON {
		line, _ := json.Marshal(struct {
			File string `json:"file"`
			reports.Sealed
		}{name, r})
		fmt.Fprintf(out, "%s\n", escapeHidden(line))
		return
	}
	fmt.Fprintf(out, "=== %s\n", visible(name))
	fmt.Fprintf(out, "received:     %s\n", visible(r.Received))
	fmt.Fprintf(out, "reported key: %s\n", visible(r.ReportedKey))
	fmt.Fprintf(out, "app version:  %s\n", visible(r.AppVersion))
	if r.Note != "" {
		fmt.Fprintf(out, "note:         %s\n", indent(r.Note))
	}
	fmt.Fprintf(out, "messages:\n")
	for i, m := range r.Messages {
		fmt.Fprintf(out, "  %d. %s\n", i+1, indent(m))
	}
	fmt.Fprintln(out)
}

func indent(s string) string {
	return strings.ReplaceAll(visible(s), "\n", "\n     ")
}

// escapeHidden writes, in a line of JSON, every character visible would show as
// \u{XXXX} as a JSON escape instead. encoding/json escapes only the C0 controls and
// the two separators, so the C1 controls and the bidirectional and other invisible
// formatting characters would otherwise reach the terminal as they are. The JSON stays
// valid and means the same.
func escapeHidden(line []byte) []byte {
	var b bytes.Buffer
	for _, c := range string(line) {
		if c != '\u200d' && (unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) || c == utf8.RuneError) {
			if r1, r2 := utf16.EncodeRune(c); r1 != utf8.RuneError {
				fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
			} else {
				fmt.Fprintf(&b, `\u%04x`, c)
			}
			continue
		}
		b.WriteRune(c)
	}
	return b.Bytes()
}

// visible writes every control and invisible formatting character except the line
// break and the tab as \u{XXXX}. Report text comes from anyone who can reach the
// service: printed as it is, an escape sequence could rewrite what the terminal shows
// or hide part of a report, and a bidirectional override could reorder it. The zero
// width joiner stays, because emoji are built with it.
func visible(s string) string {
	var b strings.Builder
	for _, c := range s {
		switch {
		case c == '\n' || c == '\t' || c == '\u200d':
			b.WriteRune(c)
		case unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) || c == utf8.RuneError:
			fmt.Fprintf(&b, "\\u{%04X}", c)
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}
