package reports

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/nacl/box"
)

var reportedKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

func valid() Report {
	return Report{Version: 1, AppVersion: "0.1 (2)", ReportedKey: reportedKey,
		Messages: []string{"first", "second ✨"}, Note: "they threatened me"}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The body the app sends parses.
func TestParseTheAppsBody(t *testing.T) {
	body := `{"app_version":"0.1 (1)","messages":["hi","you there?"],"note":"","reported_key":"` + reportedKey + `","version":1}`
	r, err := Parse(strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Messages) != 2 || r.Note != "" {
		t.Fatalf("parsed %+v", r)
	}
}

func TestParseRefuses(t *testing.T) {
	edit := func(f func(*Report)) []byte {
		r := valid()
		f(&r)
		return encode(t, r)
	}
	cases := map[string][]byte{
		"version 2":           edit(func(r *Report) { r.Version = 2 }),
		"no app version":      edit(func(r *Report) { r.AppVersion = "" }),
		"long app version":    edit(func(r *Report) { r.AppVersion = strings.Repeat("1", MaxAppVersion+1) }),
		"control in version":  edit(func(r *Report) { r.AppVersion = "0.1\n" }),
		"short key":           edit(func(r *Report) { r.ReportedKey = "AQID" }),
		"no messages":         edit(func(r *Report) { r.Messages = nil }),
		"too many messages":   edit(func(r *Report) { r.Messages = make([]string, MaxMessages+1); fill(r.Messages) }),
		"blank message":       edit(func(r *Report) { r.Messages = []string{"  "} }),
		"long message":        edit(func(r *Report) { r.Messages = []string{strings.Repeat("é", MaxMessageText+1)} }),
		"long note":           edit(func(r *Report) { r.Note = strings.Repeat("a", MaxNote+1) }),
		"unknown field":       []byte(`{"version":1,"app_version":"1","reported_key":"` + reportedKey + `","messages":["a"],"note":"","device":"x"}`),
		"two objects":         append(encode(t, valid()), encode(t, valid())...),
		"not JSON":            []byte("hello"),
		"larger than the cap": append(encode(t, valid()), bytes.Repeat([]byte(" "), MaxBody)...),
	}
	for name, body := range cases {
		if _, err := Parse(bytes.NewReader(body)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	long := valid()
	long.Messages = []string{strings.Repeat("é", MaxMessageText)}
	if _, err := Parse(bytes.NewReader(encode(t, long))); err != nil {
		t.Errorf("a message of exactly %d characters: %v", MaxMessageText, err)
	}
}

func fill(s []string) {
	for i := range s {
		s[i] = "x"
	}
}

func newStore(t *testing.T) (*Store, *[32]byte, *[32]byte) {
	t.Helper()
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(filepath.Join(t.TempDir(), "reports"), pub)
	if err != nil {
		t.Fatal(err)
	}
	return s, pub, priv
}

func TestSaveSealsAndOpens(t *testing.T) {
	s, pub, priv := newStore(t)
	now := time.Date(2026, 12, 11, 23, 59, 0, 0, time.UTC)
	if err := s.Save(valid(), now); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(s.Dir)
	if len(entries) != 1 {
		t.Fatalf("%d files, want 1", len(entries))
	}
	name := entries[0].Name()
	if !strings.HasPrefix(name, "20261211-") || !strings.HasSuffix(name, Suffix) {
		t.Errorf("file name %q", name)
	}
	info, _ := entries[0].Info()
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	sealed, _ := os.ReadFile(filepath.Join(s.Dir, name))
	for _, plain := range []string{"they threatened me", "first", reportedKey} {
		if bytes.Contains(sealed, []byte(plain)) {
			t.Errorf("stored file contains %q in the clear", plain)
		}
	}
	got, err := Open(sealed, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	if got.Received != "2026-12-11" || got.Note != "they threatened me" || len(got.Messages) != 2 || got.Messages[1] != "second ✨" {
		t.Errorf("opened %+v", got)
	}
	otherPub, otherPriv, _ := box.GenerateKey(rand.Reader)
	if _, err := Open(sealed, otherPub, otherPriv); err == nil {
		t.Error("another key opened the report")
	}
}

func TestStoreLimits(t *testing.T) {
	s, _, _ := newStore(t)
	s.MaxFiles = 2
	now := time.Now()
	for i := 0; i < 2; i++ {
		if err := s.Save(valid(), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Save(valid(), now); !errors.Is(err, ErrFull) {
		t.Errorf("third report: %v, want ErrFull", err)
	}
	s.MaxFiles = 100
	s.MaxBytes = 1
	if err := s.Save(valid(), now); !errors.Is(err, ErrFull) {
		t.Errorf("over MaxBytes: %v, want ErrFull", err)
	}
}

func TestSweepDeletesAfterNinetyDays(t *testing.T) {
	s, _, _ := newStore(t)
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }
	if err := s.Save(valid(), day(2026, 9, 12)); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(valid(), day(2026, 9, 13)); err != nil {
		t.Fatal(err)
	}
	// A crashed write's leftover, two hours old.
	tmp := filepath.Join(s.Dir, ".tmp-123")
	_ = os.WriteFile(tmp, []byte("x"), 0o600)
	_ = os.Chtimes(tmp, day(2026, 12, 11).Add(-2*time.Hour), day(2026, 12, 11).Add(-2*time.Hour))
	// Something under legal hold sits elsewhere and is not touched.
	hold := filepath.Join(filepath.Dir(s.Dir), "hold")
	_ = os.MkdirAll(hold, 0o700)
	_ = os.WriteFile(filepath.Join(hold, "20200101-aa.sealed"), []byte("x"), 0o600)

	// 2026-12-11 minus 90 days is 2026-09-12: that day is still kept.
	n, err := s.Sweep(day(2026, 12, 11))
	if err != nil || n != 0 {
		t.Fatalf("day 90: deleted %d, %v", n, err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Error("stale temporary file kept")
	}
	n, err = s.Sweep(day(2026, 12, 12))
	if err != nil || n != 1 {
		t.Fatalf("day 91: deleted %d, %v; want 1", n, err)
	}
	entries, _ := os.ReadDir(s.Dir)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Name(), "20260913-") {
		t.Errorf("left %v", entries)
	}
	if _, err := os.Stat(filepath.Join(hold, "20200101-aa.sealed")); err != nil {
		t.Error("held report deleted")
	}
}

func newHandler(t *testing.T) (*Handler, *[32]byte, *[32]byte) {
	s, pub, priv := newStore(t)
	return &Handler{Store: s, Now: time.Now, Limit: NewBucket(100, 100)}, pub, priv
}

func post(h http.Handler, contentType string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/report", bytes.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHandlerReport(t *testing.T) {
	h, pub, priv := newHandler(t)
	rec := post(h, "application/json; charset=utf-8", encode(t, valid()))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	entries, _ := os.ReadDir(h.Store.Dir)
	if len(entries) != 1 {
		t.Fatalf("%d stored, want 1", len(entries))
	}
	sealed, _ := os.ReadFile(filepath.Join(h.Store.Dir, entries[0].Name()))
	if _, err := Open(sealed, pub, priv); err != nil {
		t.Fatal(err)
	}
	if h.Accepted.Load() != 1 {
		t.Error("not counted")
	}

	if rec := post(h, "text/plain", encode(t, valid())); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain: %d", rec.Code)
	}
	if rec := post(h, "application/json", []byte("{}")); rec.Code != http.StatusBadRequest {
		t.Errorf("empty report: %d", rec.Code)
	}
	if rec := post(h, "application/json", bytes.Repeat([]byte("a"), MaxBody+10)); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too large: %d", rec.Code)
	}
	if rec := post(h, "application/json", []byte(`{"version":1,"note":"secret words"}`)); strings.Contains(rec.Body.String(), "secret") {
		t.Error("the reply echoes the report")
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/report", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /v1/report: %d", rec.Code)
	}
}

func TestHandlerLimitsAndFull(t *testing.T) {
	h, _, _ := newHandler(t)
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	h.Now = func() time.Time { return now }
	h.Limit = NewBucket(2, 1)
	for i := 0; i < 2; i++ {
		if rec := post(h, "application/json", encode(t, valid())); rec.Code != http.StatusAccepted {
			t.Fatalf("report %d: %d", i, rec.Code)
		}
	}
	rec := post(h, "application/json", encode(t, valid()))
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("over the limit: %d", rec.Code)
	}
	now = now.Add(time.Minute)
	h.Store.MaxFiles = 2
	if rec := post(h, "application/json", encode(t, valid())); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("store full: %d", rec.Code)
	}
	if h.Limited.Load() != 1 || h.Full.Load() != 1 {
		t.Errorf("counters limited=%d full=%d", h.Limited.Load(), h.Full.Load())
	}
}

func TestHandlerBanList(t *testing.T) {
	h, _, _ := newHandler(t)
	get := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/banlist", nil))
		return rec
	}
	if rec := get(); rec.Code != http.StatusNotFound {
		t.Errorf("no list configured: %d", rec.Code)
	}
	h.BanList = filepath.Join(t.TempDir(), "banlist.json")
	if rec := get(); rec.Code != http.StatusNotFound {
		t.Errorf("list file missing: %d", rec.Code)
	}
	_ = os.WriteFile(h.BanList, []byte(`{"payload":"","signature":""}`), 0o644)
	rec := get()
	if rec.Code != http.StatusOK || rec.Body.String() != `{"payload":"","signature":""}` {
		t.Errorf("served %d %q", rec.Code, rec.Body)
	}
	if rec.Header().Get("Content-Type") != "application/json" || !strings.Contains(rec.Header().Get("Cache-Control"), "max-age") {
		t.Errorf("headers %v", rec.Header())
	}
}

func TestHandlerOtherPaths(t *testing.T) {
	h, _, _ := newHandler(t)
	for path, want := range map[string]int{"/v1": 200, "/": 404, "/v1/reports": 404, "/v1/report/x": 404} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", path, rec.Code, want)
		}
	}
}

func TestBucket(t *testing.T) {
	b := NewBucket(2, 60) // one a second
	now := time.Unix(1000, 0)
	if !b.Take(now) || !b.Take(now) || b.Take(now) {
		t.Fatal("capacity 2")
	}
	if !b.Take(now.Add(time.Second)) || b.Take(now.Add(time.Second)) {
		t.Fatal("refill of one a second")
	}
	if b.Take(now) {
		t.Fatal("a clock going back refilled the bucket")
	}
}
