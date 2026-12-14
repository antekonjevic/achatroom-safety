package reports

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/nacl/box"
)

// Retention is how long a report is kept, as the privacy policy says.
const Retention = 90 * 24 * time.Hour

// Suffix ends every stored report's file name.
const Suffix = ".sealed"

// ErrFull is returned when storing one more report would pass the store's limits.
var ErrFull = errors.New("report store is full")

// Store keeps sealed reports as files in Dir, one file a report, named
// YYYYMMDD-<random>.sealed after the day it arrived. Only the holder of the private key
// that matches Recipient can open one; the service itself cannot.
//
// A report under legal hold is moved out of Dir by hand (docs/moderation.md); the
// store never looks anywhere else.
type Store struct {
	Dir       string
	Recipient *[32]byte
	// MaxFiles and MaxBytes bound the store, so a flood of reports cannot fill the disk.
	MaxFiles int
	MaxBytes int64
	Rand     io.Reader

	mu sync.Mutex
}

// NewStore makes Dir if it is missing.
func NewStore(dir string, recipient *[32]byte) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{Dir: dir, Recipient: recipient, MaxFiles: 20_000, MaxBytes: 8 << 30, Rand: rand.Reader}, nil
}

// Save seals the report, with the day it arrived, and writes it.
func (s *Store) Save(r Report, now time.Time) error {
	plain, err := json.Marshal(Sealed{Received: Day(now), Report: r})
	if err != nil {
		return err
	}
	sealed, err := box.SealAnonymous(nil, plain, s.Recipient, s.Rand)
	clear(plain)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	files, size, err := s.usage()
	if err != nil {
		return err
	}
	if files+1 > s.MaxFiles || size+int64(len(sealed)) > s.MaxBytes {
		return ErrFull
	}
	var id [8]byte
	if _, err := io.ReadFull(s.Rand, id[:]); err != nil {
		return err
	}
	name := now.UTC().Format("20060102") + "-" + hex.EncodeToString(id[:]) + Suffix
	path := filepath.Join(s.Dir, name)
	if err := writeFile(path, sealed); err != nil {
		return err
	}
	// The file's times say the day, not the moment, like its name and its contents, so
	// that a copy (rsync -a keeps them) does not carry the moment either. The inode's
	// change time on the server cannot be set and still holds the moment.
	day, _ := time.Parse("20060102", name[:8])
	return os.Chtimes(path, day, day)
}

// Usage is the number of files in the store and their total size.
func (s *Store) Usage() (files int, size int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.usage()
}

// writeFile writes atomically: a temporary file, synced, then renamed into place.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (s *Store) usage() (files int, size int64, err error) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return 0, 0, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		files++
		if info, err := e.Info(); err == nil {
			size += info.Size()
		}
	}
	return files, size, nil
}

// Sweep deletes every report that arrived more than Retention before now, and
// temporary files a crash left behind. It returns how many reports it deleted.
func (s *Store) Sweep(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return 0, err
	}
	// A report from day D is kept through D + 90 days, so the cutoff is on day
	// boundaries: nothing is deleted early because it arrived late in its day.
	cutoff := now.UTC().Add(-Retention).Format("20060102")
	deleted := 0
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() {
			continue
		}
		switch {
		case strings.HasPrefix(name, ".tmp-"):
			if info, err := e.Info(); err == nil && now.Sub(info.ModTime()) > time.Hour {
				errs = append(errs, os.Remove(filepath.Join(s.Dir, name)))
			}
		case strings.HasSuffix(name, Suffix) && len(name) > 8:
			if name[:8] < cutoff {
				if err := os.Remove(filepath.Join(s.Dir, name)); err != nil {
					errs = append(errs, err)
				} else {
					deleted++
				}
			}
		}
	}
	return deleted, errors.Join(errs...)
}

// Open opens one sealed report with the team's key pair (the inbox tool, on the team's
// own machine).
func Open(sealed []byte, pub, priv *[32]byte) (Sealed, error) {
	plain, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok {
		return Sealed{}, errors.New("cannot open: not sealed to this key, or damaged")
	}
	defer clear(plain)
	var r Sealed
	if err := json.Unmarshal(plain, &r); err != nil {
		return Sealed{}, fmt.Errorf("opened, but not a report: %w", err)
	}
	return r, nil
}
