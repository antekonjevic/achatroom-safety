package reports

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Senders limits how many reports one sender address may send in a window, so that one
// script cannot use up the service's shared limit or fill the store for everyone.
//
// It keeps no address. Each address is reduced to its network (the IPv4 address, or the
// /64 of an IPv6 address, which one subscriber usually holds whole) and replaced by an
// HMAC under a random key. When the window ends, the key and every count are thrown
// away together, so nothing outlives the window and nothing is written anywhere: a
// count cannot be tied back to an address, even by someone who reads the process's
// memory after the window.
type Senders struct {
	PerWindow  int
	Window     time.Duration
	MaxEntries int // past this many senders in one window, new ones are not counted

	mu     sync.Mutex
	key    [32]byte
	start  time.Time
	counts map[[16]byte]int
}

// NewSenders allows perHour reports from one sender an hour.
func NewSenders(perHour int) *Senders {
	return &Senders{PerWindow: perHour, Window: time.Hour, MaxEntries: 100_000}
}

// Allow counts one report from remoteAddr (as net/http gives it, host:port) and says
// whether it is within the limit.
func (s *Senders) Allow(remoteAddr string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.counts == nil || now.Sub(s.start) >= s.Window || now.Before(s.start) {
		s.reset(now)
	}
	id := s.id(remoteAddr)
	n, seen := s.counts[id]
	if !seen && len(s.counts) >= s.MaxEntries {
		// So many senders in one window is a distributed flood; the service-wide limit
		// still applies to them. Refusing every new sender instead would let that flood
		// lock out everyone else.
		return true
	}
	if n >= s.PerWindow {
		return false
	}
	s.counts[id] = n + 1
	return true
}

// Len is the number of senders counted in the current window (for tests).
func (s *Senders) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.counts)
}

func (s *Senders) reset(now time.Time) {
	clear(s.counts)
	s.counts = make(map[[16]byte]int)
	rand.Read(s.key[:]) // never fails (crypto/rand.Read crashes the program instead)
	s.start = now
}

// id is the HMAC of the sender's network under the window's key, cut to 16 bytes.
func (s *Senders) id(remoteAddr string) [16]byte {
	var network []byte
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.Is4() {
			b := addr.As4()
			network = b[:]
		} else {
			b := addr.As16()
			network = b[:8] // the /64
		}
	}
	// An address that does not parse (never from net/http) shares one count with every
	// other such address.
	mac := hmac.New(sha256.New, s.key[:])
	mac.Write(network)
	var id [16]byte
	copy(id[:], mac.Sum(nil))
	return id
}
