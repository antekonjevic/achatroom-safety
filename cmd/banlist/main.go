// Command banlist makes the signed ban list. It runs only on the team's own machine,
// where the signing key lives.
//
//	banlist keygen -out banlist.key                        make the signing key; prints ACR_BANLIST_KEY
//	banlist sign -key banlist.key -in banned.txt -out banlist.json
//	banlist verify -pub <ACR_BANLIST_KEY> banlist.json     check a file as the app does
//
// banned.txt is the team's own record: one reported key (base64, as a report shows it)
// a line, optionally followed by "# a note"; blank lines and lines starting with # are
// ignored. Only the keys go into the signed file, never the notes.
package main

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/antekonjevic/achatroom-safety/internal/banlist"
	"github.com/antekonjevic/achatroom-safety/internal/keys"
)

const usage = `usage:
  banlist keygen -out banlist.key
  banlist sign -key banlist.key -in banned.txt -out banlist.json
  banlist verify -pub <public key> banlist.json
`

func main() {
	if err := run(os.Args[1:], os.Stdout, time.Now); err != nil {
		fmt.Fprintln(os.Stderr, "banlist:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer, now func() time.Time) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "keygen":
		path := fs.String("out", "banlist.key", "where to write the signing key (must not exist)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		priv, err := keys.NewBanList()
		if err != nil {
			return err
		}
		if err := keys.WriteBanList(*path, priv); err != nil {
			return err
		}
		fmt.Fprintf(out, "wrote %s; keep it on this machine and back it up offline.\n", *path)
		fmt.Fprintf(out, "ACR_BANLIST_KEY = %s\n", keys.BanListPublicBase64(priv))
		return nil
	case "sign":
		keyPath := fs.String("key", "banlist.key", "the signing key")
		in := fs.String("in", "banned.txt", "the list of banned keys")
		outPath := fs.String("out", "banlist.json", "the signed file to write")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		priv, err := keys.ReadBanList(*keyPath)
		if err != nil {
			return err
		}
		list, err := readList(*in)
		if err != nil {
			return err
		}
		data, err := banlist.Sign(priv, now(), list)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*outPath, data, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "signed %d keys into %s; upload it to the report service (docs/moderation.md).\n", len(list), *outPath)
		return nil
	case "verify":
		pubText := fs.String("pub", "", "the public key the app is built with (ACR_BANLIST_KEY)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("name one ban list file")
		}
		pub, err := keys.ParsePublic(*pubText)
		if err != nil {
			return fmt.Errorf("-pub: %w", err)
		}
		data, err := os.ReadFile(fs.Arg(0))
		if err != nil {
			return err
		}
		list, err := banlist.Open(ed25519.PublicKey(pub[:]), data)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "valid: %d keys, issued %s\n", len(list.Keys), list.Issued.Format(time.RFC3339))
		return nil
	default:
		return errors.New(usage)
	}
}

func readList(path string) ([][banlist.KeySize]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var list [][banlist.KeySize]byte
	scanner := bufio.NewScanner(f)
	for n := 1; scanner.Scan(); n++ {
		line := scanner.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, err := banlist.ParseKey(line)
		if err != nil {
			return nil, fmt.Errorf("%s line %d: %w", path, n, err)
		}
		list = append(list, k)
	}
	return list, scanner.Err()
}
