package reports

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSendersLimitsEachNetwork(t *testing.T) {
	s := NewSenders(2)
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	for i := 0; i < 2; i++ {
		if !s.Allow("203.0.113.7:4000", now) {
			t.Fatalf("report %d refused", i)
		}
	}
	if s.Allow("203.0.113.7:5000", now) {
		t.Error("a third report from the same address (another port) was allowed")
	}
	if s.Allow("[::ffff:203.0.113.7]:1", now) {
		t.Error("the same IPv4 address written as IPv6 was counted apart")
	}
	if !s.Allow("203.0.113.8:4000", now) {
		t.Error("another address was refused")
	}

	// IPv6: one /64 is one sender; another /64 is another.
	for i := 0; i < 2; i++ {
		s.Allow("[2001:db8:1:2::1]:443", now)
	}
	if s.Allow("[2001:db8:1:2:ffff::9]:443", now) {
		t.Error("another address in the same /64 was counted apart")
	}
	if !s.Allow("[2001:db8:1:3::1]:443", now) {
		t.Error("another /64 was refused")
	}

	// A new window forgets every count and replaces the key.
	key := s.key
	later := now.Add(time.Hour)
	if !s.Allow("203.0.113.7:4000", later) {
		t.Error("still refused in the next window")
	}
	if s.key == key {
		t.Error("the key was not replaced")
	}
	if s.Len() != 1 {
		t.Errorf("%d senders counted after the reset, want 1", s.Len())
	}
	// A clock that steps back also starts a new window.
	if !s.Allow("203.0.113.7:4000", now) || s.Len() != 1 {
		t.Error("a clock stepping back did not reset the window")
	}
}

func TestSendersKeepNoAddress(t *testing.T) {
	s := NewSenders(5)
	now := time.Now()
	s.Allow("198.51.100.23:1234", now)
	for id := range s.counts {
		for _, part := range [][]byte{{198, 51, 100, 23}, []byte("198.51.100.23")} {
			if bytes.Contains(id[:], part) {
				t.Errorf("the address is readable in the count's key %x", id)
			}
		}
	}
}

func TestSendersFullTableLetsNewSendersThrough(t *testing.T) {
	s := NewSenders(1)
	s.MaxEntries = 2
	now := time.Now()
	s.Allow("192.0.2.1:1", now)
	s.Allow("192.0.2.2:1", now)
	for i := 0; i < 3; i++ {
		if !s.Allow("192.0.2.3:1", now) {
			t.Fatal("a sender past a full table was refused; the service-wide limit should decide")
		}
	}
	if s.Allow("192.0.2.1:1", now) {
		t.Error("a counted sender past its limit was allowed")
	}
}

func TestHandlerSenderLimitComesFirst(t *testing.T) {
	h, _, _ := newHandler(t)
	h.Senders = NewSenders(1)
	h.Limit = NewBucket(2, 1)
	send := func(addr string) int {
		req := httptest.NewRequest(http.MethodPost, "/v1/report", bytes.NewReader(encode(t, valid())))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := send("203.0.113.1:1"); code != http.StatusAccepted {
		t.Fatalf("first report: %d", code)
	}
	// The flooding sender is refused without spending the shared limit...
	for i := 0; i < 5; i++ {
		if code := send("203.0.113.1:1"); code != http.StatusTooManyRequests {
			t.Fatalf("flood report %d: %d", i, code)
		}
	}
	// ...so another sender still gets through.
	if code := send("203.0.113.2:1"); code != http.StatusAccepted {
		t.Errorf("another sender after the flood: %d", code)
	}
	if h.SenderLimited.Load() != 5 || h.Limited.Load() != 0 {
		t.Errorf("counters sender_limited=%d rate_limited=%d", h.SenderLimited.Load(), h.Limited.Load())
	}
}

func TestStoredFileCarriesTheDayOnly(t *testing.T) {
	s, _, _ := newStore(t)
	at := time.Date(2026, 12, 13, 17, 42, 9, 0, time.UTC)
	if err := s.Save(valid(), at); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(s.Dir, "*"+Suffix))
	if len(files) != 1 {
		t.Fatalf("%d files", len(files))
	}
	info, err := os.Stat(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC); !info.ModTime().Equal(want) {
		t.Errorf("modified %v, want %v", info.ModTime().UTC(), want)
	}
	if n, size, err := s.Usage(); err != nil || n != 1 || size != info.Size() {
		t.Errorf("usage %d files, %d bytes, %v", n, size, err)
	}
}
