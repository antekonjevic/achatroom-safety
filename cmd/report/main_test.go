package main

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/antekonjevic/achatroom-safety/internal/keys"
	"github.com/antekonjevic/achatroom-safety/internal/reports"
)

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestConfigurationErrors(t *testing.T) {
	inbox, _ := keys.NewInbox()
	cases := map[string]map[string]string{
		"nothing":        {},
		"both modes":     {"REPORT_DOMAIN": "report.example.org", "REPORT_DEV_LISTEN": "127.0.0.1:0", "REPORT_PUBLIC_KEY": inbox.PublicBase64()},
		"no public key":  {"REPORT_DEV_LISTEN": "127.0.0.1:0"},
		"bad public key": {"REPORT_DEV_LISTEN": "127.0.0.1:0", "REPORT_PUBLIC_KEY": "AQID"},
		"bad rate":       {"REPORT_DEV_LISTEN": "127.0.0.1:0", "REPORT_PUBLIC_KEY": inbox.PublicBase64(), "REPORT_PER_MINUTE": "0"},
		"bad burst":      {"REPORT_DEV_LISTEN": "127.0.0.1:0", "REPORT_PUBLIC_KEY": inbox.PublicBase64(), "REPORT_BURST": "x"},
	}
	for name, env := range cases {
		if err := run(context.Background(), envOf(env), log.New(io.Discard, "", 0), nil); err == nil {
			t.Errorf("%s: started", name)
		}
	}
}

// The service in development mode takes a report the app would send, stores it sealed
// to the inbox key, serves the ban list, and logs nothing about the request.
func TestServesReportsAndTheBanList(t *testing.T) {
	inbox, _ := keys.NewInbox()
	dir := t.TempDir()
	banList := filepath.Join(dir, "banlist.json")
	_ = os.WriteFile(banList, []byte(`{"payload":"e30=","signature":""}`), 0o644)
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, envOf(map[string]string{
			"REPORT_DEV_LISTEN":    "127.0.0.1:0",
			"REPORT_HEALTH_LISTEN": "127.0.0.1:0",
			"REPORT_PUBLIC_KEY":    inbox.PublicBase64(),
			"REPORT_DATA_DIR":      dir,
			"REPORT_BANLIST_FILE":  banList,
		}), log.New(&logs, "", 0), ready)
	}()
	addr := <-ready
	key := strings.Repeat("A", 43) + "="
	body := `{"app_version":"0.1 (2)","messages":["you will regret this"],"note":"threat","reported_key":"` + key + `","version":1}`
	resp, err := http.Post("http://"+addr+"/v1/report", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("POST: %d", resp.StatusCode)
	}
	resp, err = http.Get("http://" + addr + "/v1/banlist")
	if err != nil {
		t.Fatal(err)
	}
	list, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(list), "e30=") {
		t.Fatalf("banlist: %d %s", resp.StatusCode, list)
	}

	stored, _ := filepath.Glob(filepath.Join(dir, "reports", "*"+reports.Suffix))
	if len(stored) != 1 {
		t.Fatalf("%d reports stored", len(stored))
	}
	sealed, _ := os.ReadFile(stored[0])
	r, err := reports.Open(sealed, &inbox.Public, &inbox.Private)
	if err != nil || r.Messages[0] != "you will regret this" {
		t.Fatalf("opened %+v, %v", r, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("did not stop")
	}
	for _, secret := range []string{"127.0.0.1:" /* a client address */, "regret", "threat", key} {
		if strings.Contains(strings.ReplaceAll(logs.String(), "http://"+addr, ""), secret) {
			t.Errorf("log contains %q:\n%s", secret, logs.String())
		}
	}
}

// net/http's error log names client addresses; the public server must discard it.
func TestServerErrorLogDiscarded(t *testing.T) {
	srv := newServer(http.NotFoundHandler())
	if srv.ErrorLog == nil || srv.ErrorLog.Writer() != io.Discard {
		t.Fatal("the public server's error log is kept")
	}
	if srv.ReadHeaderTimeout == 0 || srv.MaxHeaderBytes == 0 {
		t.Fatal("no limits on requests")
	}
}
