package reports

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/antekonjevic/achatroom-safety/internal/banlist"
)

// Handler serves the report service's endpoints:
//
//	POST /v1/report   a report as JSON; 202 when stored
//	GET  /v1/banlist  the signed ban list file, as the team uploaded it
//	GET  /v1          a one-line description
//
// It reads nothing about the client beyond Content-Type and, for Senders, the address
// the connection comes from, which it never keeps (see Senders). It writes no log line
// about a request.
type Handler struct {
	Store *Store
	// BanList is the path of the signed ban list file; empty when there is none.
	BanList string
	Now     func() time.Time
	// Senders limits reports per sender address; Limit is the limit for the whole
	// service. Either may be nil.
	Senders *Senders
	Limit   *Bucket

	Accepted, Refused, SenderLimited, Limited, Full, BanListServed atomic.Int64
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	switch r.URL.Path {
	case "/v1/report":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			reply(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		h.report(w, r)
	case "/v1/banlist":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			reply(w, http.StatusMethodNotAllowed, "GET only")
			return
		}
		h.banList(w, r)
	case "/v1":
		reply(w, http.StatusOK, "A Chat Room report service")
	default:
		reply(w, http.StatusNotFound, "not found")
	}
}

func (h *Handler) report(w http.ResponseWriter, r *http.Request) {
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		h.Refused.Add(1)
		reply(w, http.StatusUnsupportedMediaType, "send application/json")
		return
	}
	// The sender's own limit comes first, so that a sender past it does not use up the
	// service-wide limit that everyone else shares.
	if h.Senders != nil && !h.Senders.Allow(r.RemoteAddr, h.Now()) {
		h.SenderLimited.Add(1)
		w.Header().Set("Retry-After", "3600")
		reply(w, http.StatusTooManyRequests, "too many reports from this network; try again later")
		return
	}
	if h.Limit != nil && !h.Limit.Take(h.Now()) {
		h.Limited.Add(1)
		w.Header().Set("Retry-After", "60")
		reply(w, http.StatusTooManyRequests, "too many reports right now; try again in a minute")
		return
	}
	rep, err := Parse(http.MaxBytesReader(w, r.Body, MaxBody+1))
	if err != nil {
		h.Refused.Add(1)
		var tooLarge *http.MaxBytesError
		if errors.Is(err, ErrTooLarge) || errors.As(err, &tooLarge) {
			reply(w, http.StatusRequestEntityTooLarge, "report too large")
			return
		}
		reply(w, http.StatusBadRequest, "not a valid report")
		return
	}
	switch err := h.Store.Save(rep, h.Now()); {
	case errors.Is(err, ErrFull):
		h.Full.Add(1)
		reply(w, http.StatusServiceUnavailable, "cannot take reports right now")
	case err != nil:
		reply(w, http.StatusInternalServerError, "cannot take reports right now")
	default:
		h.Accepted.Add(1)
		reply(w, http.StatusAccepted, "received")
	}
}

func (h *Handler) banList(w http.ResponseWriter, r *http.Request) {
	if h.BanList == "" {
		reply(w, http.StatusNotFound, "no ban list")
		return
	}
	f, err := os.Open(h.BanList)
	if err != nil {
		reply(w, http.StatusNotFound, "no ban list")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, banlist.MaxFileSize+1))
	if err != nil || len(data) > banlist.MaxFileSize {
		reply(w, http.StatusInternalServerError, "ban list unavailable")
		return
	}
	h.BanListServed.Add(1)
	w.Header().Set("Content-Type", "application/json")
	// The file is public and signed; caches may keep it for an hour.
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}

func reply(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text+"\n")
}

// Bucket is a token bucket for the whole service, the backstop behind Senders: it
// bounds the total however many addresses a flood comes from.
type Bucket struct {
	Capacity float64
	PerSec   float64

	mu     sync.Mutex
	tokens float64
	last   time.Time
}

// NewBucket starts full.
func NewBucket(capacity int, perMinute int) *Bucket {
	return &Bucket{Capacity: float64(capacity), PerSec: float64(perMinute) / 60, tokens: float64(capacity)}
}

// Take spends one token if there is one.
func (b *Bucket) Take(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.last.IsZero() && now.After(b.last) {
		b.tokens = min(b.Capacity, b.tokens+now.Sub(b.last).Seconds()*b.PerSec)
	}
	if now.After(b.last) {
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
