// Package reports is the report service's core: it checks a report from the app, seals
// it to the moderation team's public key, stores it, and deletes it after the retention
// time. It never sees, stores or logs where a report came from.
package reports

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/antekonjevic/achatroom-safety/internal/banlist"
)

// Limits on what a report may hold. The app allows 4,000 characters a message and a
// 500-character note; the note limit here counts Unicode scalars, which can be more than
// the characters the app counts, so it is looser.
const (
	MaxBody        = 1 << 20
	MaxMessages    = 100
	MaxMessageText = 4000
	MaxNote        = 2000
	MaxAppVersion  = 40
)

// Report is what the app sends: the selected messages, decrypted by the reporter, an
// optional note, the app version and the reported contact's public key. Nothing about
// the reporter.
type Report struct {
	Version     int      `json:"version"`
	AppVersion  string   `json:"app_version"`
	ReportedKey string   `json:"reported_key"`
	Messages    []string `json:"messages"`
	Note        string   `json:"note"`
}

// Sealed is what goes into the sealed box: the report and the day it arrived (a day,
// not a time, so the stored report says as little as it can about when it was sent).
type Sealed struct {
	Received string `json:"received"`
	Report
}

// ErrInvalid wraps every reason Parse refuses a report; ErrTooLarge is one of them.
var (
	ErrInvalid  = errors.New("invalid report")
	ErrTooLarge = errors.New("larger than the limit")
)

// Parse reads and checks a report. Unknown fields are refused: a newer app that adds
// one also raises version.
func Parse(r io.Reader) (Report, error) {
	var rep Report
	data, err := io.ReadAll(io.LimitReader(r, MaxBody+1))
	if err != nil {
		return rep, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if len(data) > MaxBody {
		return rep, fmt.Errorf("%w: %w", ErrInvalid, ErrTooLarge)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return rep, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if dec.More() {
		return rep, fmt.Errorf("%w: data after the report", ErrInvalid)
	}
	return rep, rep.check()
}

func (r Report) check() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
	}
	if r.Version != 1 {
		return bad("version %d", r.Version)
	}
	if n := utf8.RuneCountInString(r.AppVersion); n == 0 || n > MaxAppVersion || !printable(r.AppVersion) {
		return bad("app_version")
	}
	if _, err := banlist.ParseKey(r.ReportedKey); err != nil {
		return bad("reported_key")
	}
	if len(r.Messages) == 0 || len(r.Messages) > MaxMessages {
		return bad("%d messages", len(r.Messages))
	}
	for i, m := range r.Messages {
		if !utf8.ValidString(m) || strings.TrimSpace(m) == "" || utf8.RuneCountInString(m) > MaxMessageText {
			return bad("message %d", i)
		}
	}
	if !utf8.ValidString(r.Note) || utf8.RuneCountInString(r.Note) > MaxNote {
		return bad("note")
	}
	return nil
}

func printable(s string) bool {
	for _, c := range s {
		if !unicode.IsPrint(c) {
			return false
		}
	}
	return true
}

// Day is the date a report is filed under, in UTC.
func Day(t time.Time) string {
	return t.UTC().Format("2006-01-02")
}
