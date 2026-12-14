// Command report is the A Chat Room report service: it accepts reports from the app,
// seals each one to the moderation team's public key, stores it, deletes it after 90
// days, and serves the signed ban list. It keeps no IP addresses and logs nothing about
// a request. It runs separately from the relay.
//
// Configuration, from the environment:
//
//	REPORT_DOMAIN        public host name; serves https://<domain>/v1/... with a Let's
//	                     Encrypt certificate (TLS 1.3 only, tls-alpn-01: only port 443)
//	REPORT_LISTEN        TLS listen address (default :443)
//	REPORT_PUBLIC_KEY    the team's inbox public key, base64 (inbox keygen prints it)
//	REPORT_DATA_DIR      where sealed reports and the TLS certificate are kept
//	                     (default /var/lib/achatroom-report)
//	REPORT_BANLIST_FILE  the signed ban list to serve at /v1/banlist (optional)
//	REPORT_ACME_EMAIL    optional contact address for Let's Encrypt
//	REPORT_HEALTH_LISTEN local-only health endpoint (default 127.0.0.1:8082)
//	REPORT_PER_ADDRESS   reports accepted from one sender address an hour (default 10);
//	                     the address is held in memory only, as a keyed hash, for up to
//	                     an hour (internal/reports.Senders)
//	REPORT_PER_MINUTE    reports accepted a minute, for the whole service (default 30)
//	REPORT_BURST         reports accepted at once before that rate applies (default 60)
//	REPORT_DEV_LISTEN    development only: plain http:// on this address, without TLS;
//	                     refused when REPORT_DOMAIN is set
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/netutil"

	"github.com/antekonjevic/achatroom-safety/internal/keys"
	"github.com/antekonjevic/achatroom-safety/internal/reports"
)

// maxConnections bounds the connections served at once; more wait in the kernel's queue
// until one closes. The app opens one connection a report or ban-list download, so this
// only binds in a flood, and it keeps a flood within the container's memory.
const maxConnections = 1000

// version is set at build time with -ldflags "-X main.version=vX.Y.Z".
var version = "dev"

func main() {
	logger := log.New(os.Stderr, "report ", log.LstdFlags|log.LUTC)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Getenv, logger, nil); err != nil {
		logger.Printf("stopped: %v", err)
		os.Exit(1)
	}
	logger.Print("stopped")
}

// run serves until ctx ends. ready, when not nil, receives the public address once the
// service listens (for tests).
func run(ctx context.Context, getenv func(string) string, logger *log.Logger, ready chan<- string) error {
	env := func(key, fallback string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return fallback
	}
	domain, dev := getenv("REPORT_DOMAIN"), getenv("REPORT_DEV_LISTEN")
	if domain == "" && dev == "" {
		return errors.New("set REPORT_DOMAIN (or REPORT_DEV_LISTEN for local development)")
	}
	if domain != "" && dev != "" {
		return errors.New("REPORT_DEV_LISTEN is for development only and cannot be combined with REPORT_DOMAIN")
	}
	if getenv("REPORT_PUBLIC_KEY") == "" {
		return errors.New("set REPORT_PUBLIC_KEY to the team's inbox public key (inbox keygen prints it)")
	}
	recipient, err := keys.ParsePublic(getenv("REPORT_PUBLIC_KEY"))
	if err != nil {
		return fmt.Errorf("REPORT_PUBLIC_KEY: %w", err)
	}
	perAddress, err0 := positive(env("REPORT_PER_ADDRESS", "10"))
	perMinute, err1 := positive(env("REPORT_PER_MINUTE", "30"))
	burst, err2 := positive(env("REPORT_BURST", "60"))
	if err := errors.Join(err0, err1, err2); err != nil {
		return fmt.Errorf("REPORT_PER_ADDRESS / REPORT_PER_MINUTE / REPORT_BURST: %w", err)
	}

	dataDir := env("REPORT_DATA_DIR", "/var/lib/achatroom-report")
	store, err := reports.NewStore(filepath.Join(dataDir, "reports"), &recipient)
	if err != nil {
		return err
	}
	banList := getenv("REPORT_BANLIST_FILE")
	handler := &reports.Handler{Store: store, BanList: banList, Now: time.Now,
		Senders: reports.NewSenders(perAddress), Limit: reports.NewBucket(burst, perMinute)}
	srv := newServer(handler)

	var ln net.Listener
	if domain != "" {
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(domain),
			Cache:      autocert.DirCache(filepath.Join(dataDir, "certs")),
			Email:      getenv("REPORT_ACME_EMAIL"),
		}
		if ln, err = net.Listen("tcp", env("REPORT_LISTEN", ":443")); err != nil {
			return err
		}
		ln = tls.NewListener(netutil.LimitListener(ln, maxConnections), tlsConfig(m))
		logger.Printf("version %s, serving https://%s/v1", version, domain)
	} else {
		if ln, err = net.Listen("tcp", dev); err != nil {
			return err
		}
		ln = netutil.LimitListener(ln, maxConnections)
		logger.Printf("version %s, DEVELOPMENT MODE without TLS: http://%s/v1", version, ln.Addr())
	}
	if banList == "" {
		logger.Print("no ban list configured (REPORT_BANLIST_FILE)")
	} else if _, err := os.Stat(banList); err != nil {
		logger.Print("ban list file not there yet; /v1/banlist answers 404 until it is")
	}

	health := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/health" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprint(w, "ok")
		}),
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	healthLn, err := net.Listen("tcp", env("REPORT_HEALTH_LISTEN", "127.0.0.1:8082"))
	if err != nil {
		ln.Close()
		return err
	}

	errs := make(chan error, 2)
	go func() { errs <- srv.Serve(ln) }()
	go func() { errs <- health.Serve(healthLn) }()
	sweepCtx, stopSweep := context.WithCancel(ctx)
	swept := make(chan struct{})
	go func() {
		defer close(swept)
		sweep(sweepCtx, store, handler, logger)
	}()
	if ready != nil {
		ready <- ln.Addr().String()
	}

	select {
	case <-ctx.Done():
	case err = <-errs:
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	_ = health.Shutdown(shutdown)
	stopSweep()
	<-swept
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// newServer is the public server. net/http logs TLS handshake and connection errors
// with the client's IP address, so its error log is discarded.
func newServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
}

// tlsConfig is autocert's configuration restricted to TLS 1.3, offering HTTP/1.1 and the
// tls-alpn-01 challenge protocol.
func tlsConfig(m *autocert.Manager) *tls.Config {
	c := m.TLSConfig()
	c.MinVersion = tls.VersionTLS13
	c.NextProtos = []string{"http/1.1", acme.ALPNProto}
	return c
}

func positive(s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%q is not a positive whole number", s)
	}
	return n, nil
}

// sweep deletes reports past their 90 days, at start and every hour, and logs one line
// of counters each time: totals since start, never anything about a report or a client.
func sweep(ctx context.Context, store *reports.Store, h *reports.Handler, logger *log.Logger) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	deleted := 0
	for {
		n, err := store.Sweep(time.Now())
		deleted += n
		if err != nil {
			logger.Printf("deleting old reports: %v", err)
		}
		files, size, err := store.Usage()
		if err != nil {
			logger.Printf("reading the store: %v", err)
		}
		logger.Printf("reports_accepted=%d refused=%d sender_limited=%d rate_limited=%d store_full=%d deleted_after_90_days=%d banlist_served=%d stored=%d stored_bytes=%d",
			h.Accepted.Load(), h.Refused.Load(), h.SenderLimited.Load(), h.Limited.Load(), h.Full.Load(), deleted, h.BanListServed.Load(), files, size)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
