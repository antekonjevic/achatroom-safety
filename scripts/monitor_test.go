package scripts

// Tests for monitor.sh: the script runs as it would on the server, with a fake docker
// command, a fake /health and a fake heartbeat monitor that records each ping.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type ping struct{ method, path, body string }

type fixture struct {
	t        *testing.T
	dir      string
	env      []string
	mu       sync.Mutex
	health   string
	hbStatus int
	pings    []ping
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	for _, tool := range []string{"bash", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("needs " + tool)
		}
	}
	f := &fixture{t: t, dir: t.TempDir(), health: "ok", hbStatus: 200}

	health := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		answer := f.health
		f.mu.Unlock()
		io.WriteString(w, answer)
	}))
	t.Cleanup(health.Close)
	monitor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.pings = append(f.pings, ping{r.Method, r.URL.Path, string(body)})
		status := f.hbStatus
		f.mu.Unlock()
		w.WriteHeader(status)
		io.WriteString(w, "ok")
	}))
	t.Cleanup(monitor.Close)

	bin := filepath.Join(f.dir, "bin")
	must(t, os.Mkdir(bin, 0o755))
	must(t, os.WriteFile(filepath.Join(bin, "docker"), []byte(`#!/bin/sh
case "$1" in
inspect) cat "$FAKE_DOCKER/running" ;;
logs) cat "$FAKE_DOCKER/logs" ;;
esac
`), 0o755))
	f.write("running", "true\n")
	f.write("logs", "")
	f.write("env", "REPORT_DOMAIN=report.example.org\n"+
		"HEARTBEAT_URL="+monitor.URL+"/ping/SERVER\n"+
		"MODERATION_URL="+monitor.URL+"/ping/QUEUE\n")
	must(t, os.MkdirAll(filepath.Join(f.dir, "data", "reports"), 0o700))
	f.write("conntrack_count", "12\n")
	f.write("conntrack_max", "65536\n")

	f.env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"FAKE_DOCKER="+f.dir,
		"MONITOR_ENV_FILE="+filepath.Join(f.dir, "env"),
		"MONITOR_HEALTH_URL="+health.URL+"/health",
		"MONITOR_DATA_DIR="+filepath.Join(f.dir, "data"),
		"MONITOR_DISK_PATHS="+filepath.Join(f.dir, "data"),
		"MONITOR_DISK_LIMIT=100",
		"MONITOR_REBOOT_FILE="+filepath.Join(f.dir, "reboot-required"),
		// Stand-ins for the kernel's files, so that no test reads this machine's own.
		"MONITOR_CONNTRACK_COUNT="+filepath.Join(f.dir, "conntrack_count"),
		"MONITOR_CONNTRACK_MAX="+filepath.Join(f.dir, "conntrack_max"),
	)
	return f
}

func (f *fixture) write(name, content string) {
	must(f.t, os.WriteFile(filepath.Join(f.dir, name), []byte(content), 0o644))
}

func (f *fixture) set(health string, hbStatus int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.health, f.hbStatus = health, hbStatus
}

func (f *fixture) pinged() []ping {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ping(nil), f.pings...)
}

func (f *fixture) logs(lines ...string) {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString("report 2026/12/13 10:00:00 " + l + "\n")
	}
	f.write("logs", b.String())
}

func (f *fixture) report(name string) string {
	path := filepath.Join(f.dir, "data", "reports", name)
	must(f.t, os.WriteFile(path, []byte("sealed"), 0o600))
	return path
}

func (f *fixture) run(args ...string) (string, int) {
	f.t.Helper()
	cmd := exec.Command("bash", append([]string{"monitor.sh"}, args...)...)
	cmd.Env = f.env
	out, err := cmd.CombinedOutput()
	code := 0
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		f.t.Fatal(err)
	}
	return strings.TrimSpace(string(out)), code
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func line(accepted, senderLimited, rateLimited, full, stored, bytes int) string {
	return strings.Join([]string{
		"reports_accepted=" + itoa(accepted), "refused=0",
		"sender_limited=" + itoa(senderLimited), "rate_limited=" + itoa(rateLimited),
		"store_full=" + itoa(full), "deleted_after_90_days=0", "banlist_served=7",
		"stored=" + itoa(stored), "stored_bytes=" + itoa(bytes),
	}, " ")
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestAllWellPingsBothURLs(t *testing.T) {
	f := newFixture(t)
	f.logs(line(3, 0, 0, 0, 3, 3000), line(5, 0, 0, 0, 5, 5000))
	out, code := f.run()
	if code != 0 || out != "report server: ok\nreports: ok" {
		t.Fatalf("exit %d, output %q", code, out)
	}
	pings := f.pinged()
	if len(pings) != 2 || pings[0].method != http.MethodGet || pings[0].path != "/ping/SERVER" ||
		pings[1].method != http.MethodGet || pings[1].path != "/ping/QUEUE" {
		t.Errorf("pings %v, want GET /ping/SERVER and GET /ping/QUEUE", pings)
	}
}

func TestServerFailure(t *testing.T) {
	f := newFixture(t)
	f.write("running", "false\n")
	f.set("starting", http.StatusOK)
	out, code := f.run()
	if code != 0 {
		t.Fatalf("exit %d (a delivered failure ping is not an error): %s", code, out)
	}
	p := f.pinged()[0]
	if p.method != http.MethodPost || p.path != "/ping/SERVER/fail" {
		t.Fatalf("ping %+v, want POST /ping/SERVER/fail", p)
	}
	for _, want := range []string{"report server: ", "container not running", "/health does not answer ok", "no counter line"} {
		if !strings.Contains(p.body, want) {
			t.Errorf("reason %q lacks %q", p.body, want)
		}
	}
}

func TestCounterThresholds(t *testing.T) {
	gb := 1024 * 1024 * 1024
	for _, tc := range []struct {
		name  string
		lines []string
		want  string // "" = ok
	}{
		{"one line after a start", []string{line(2, 0, 0, 0, 2, 100)}, ""},
		{"one line after a start counts from the start", []string{line(2, 0, 3, 0, 2, 100)}, "3 reports refused by the service-wide limit"},
		{"refused for the whole service", []string{line(10, 0, 4, 0, 10, 100), line(12, 0, 9, 0, 12, 100)}, "5 reports refused by the service-wide limit"},
		{"store full", []string{line(10, 0, 0, 0, 10, 100), line(10, 0, 0, 2, 10, 100)}, "2 reports refused because the store is full"},
		{"a flood from one sender", []string{line(1, 5, 0, 0, 1, 100), line(1, 40, 0, 0, 1, 100)}, "35 reports refused by the per-address limit"},
		{"a few over the per-address limit", []string{line(1, 5, 0, 0, 1, 100), line(1, 10, 0, 0, 1, 100)}, ""},
		{"many reports stored", []string{line(17000, 0, 0, 0, 17000, 100)}, "store holds 17000 reports, 85 %"},
		{"many bytes stored", []string{line(5, 0, 0, 0, 5, 7*gb)}, "store at 87 % of 8 GB"},
		{"a restart counts from zero", []string{line(900, 0, 300, 0, 9, 100), line(2, 0, 0, 0, 9, 100)}, ""},
		{"a sweep error", []string{"deleting old reports: permission denied", line(1, 0, 0, 0, 1, 100)}, "cannot read or clean its store"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.logs(tc.lines...)
			out, _ := f.run("--check")
			server := strings.SplitN(out, "\n", 2)[0]
			if tc.want == "" && server != "report server: ok" {
				t.Errorf("got %q, want ok", server)
			}
			if tc.want != "" && !strings.Contains(server, tc.want) {
				t.Errorf("got %q, want it to contain %q", server, tc.want)
			}
		})
	}
}

func TestConnectionTable(t *testing.T) {
	for _, tc := range []struct {
		name       string
		count, max string // "" = the file is missing
		want       string // "" = ok
	}{
		{"just below 80 %", "6143", "7680", ""},
		{"exactly 80 %", "6144", "7680", "connection table at 80 % of 7680"},
		{"full", "65536", "65536", "connection table at 100 % of 65536"},
		{"a host that tracks no connections", "", "", ""},
		{"only one of the two files", "6144", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.logs(line(1, 0, 0, 0, 1, 100))
			for name, content := range map[string]string{"conntrack_count": tc.count, "conntrack_max": tc.max} {
				if content == "" {
					must(t, os.Remove(filepath.Join(f.dir, name)))
				} else {
					f.write(name, content+"\n")
				}
			}
			out, _ := f.run("--check")
			out = strings.SplitN(out, "\n", 2)[0] // the server's line
			if tc.want == "" && out != "report server: ok" {
				t.Errorf("got %q, want ok", out)
			}
			if tc.want != "" && !strings.Contains(out, tc.want) {
				t.Errorf("got %q, want it to contain %q", out, tc.want)
			}
		})
	}
}

func TestReportsWaiting(t *testing.T) {
	f := newFixture(t)
	f.logs(line(2, 0, 0, 0, 2, 100))
	f.report("20261213-aa.sealed")
	f.report("20261213-bb.sealed")

	// Two reports, never pulled, older than the limit (0 minutes here).
	f.env = append(f.env, "MONITOR_WAIT_MINUTES=0")
	out, code := f.run()
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	pings := f.pinged()
	if len(pings) != 2 || pings[0].path != "/ping/SERVER" || pings[1].path != "/ping/QUEUE/fail" ||
		!strings.Contains(pings[1].body, "reports: 2 waiting since the last pull") {
		t.Fatalf("pings %v: want the server ok and the queue failing with 2 waiting", pings)
	}

	// A pull after they arrived clears them.
	marker := filepath.Join(f.dir, "data", "pulled")
	f.write("data/pulled", "")
	later := time.Now().Add(time.Minute)
	must(t, os.Chtimes(marker, later, later))
	if out, _ := f.run("--check"); !strings.HasSuffix(out, "reports: ok") {
		t.Errorf("after a pull: %q", out)
	}

	// Within the limit nothing is waiting too long.
	f = newFixture(t)
	f.logs(line(1, 0, 0, 0, 1, 100))
	f.report("20261213-cc.sealed")
	if out, _ := f.run("--check"); !strings.HasSuffix(out, "reports: ok") {
		t.Errorf("a new report was reported as waiting: %q", out)
	}
}

func TestReasonsCarryNoReportContent(t *testing.T) {
	f := newFixture(t)
	f.logs(line(1, 0, 0, 0, 1, 100))
	path := f.report("20261213-dd.sealed")
	must(t, os.WriteFile(path, []byte("SECRET MESSAGE TEXT"), 0o600))
	f.env = append(f.env, "MONITOR_WAIT_MINUTES=0")
	f.run()
	for _, p := range f.pinged() {
		if strings.Contains(p.body, "SECRET") || strings.Contains(p.body, "dd.sealed") {
			t.Errorf("a ping carries a report's content or name: %q", p.body)
		}
	}
}

func TestWithoutModerationURL(t *testing.T) {
	f := newFixture(t)
	f.logs(line(1, 0, 0, 0, 1, 100))
	var kept []string
	for _, l := range strings.Split(mustRead(t, filepath.Join(f.dir, "env")), "\n") {
		if !strings.HasPrefix(l, "MODERATION_URL=") {
			kept = append(kept, l)
		}
	}
	f.write("env", strings.Join(kept, "\n"))
	if out, code := f.run(); code != 0 || out != "report server: ok" {
		t.Fatalf("exit %d, output %q", code, out)
	}
	if n := len(f.pinged()); n != 1 {
		t.Errorf("%d pings, want only the server's", n)
	}
}

func TestMissingURLAndUnreachableMonitor(t *testing.T) {
	f := newFixture(t)
	f.logs(line(1, 0, 0, 0, 1, 100))
	f.write("env", "REPORT_DOMAIN=report.example.org\n")
	if out, code := f.run(); code != 2 || !strings.Contains(out, "no HEARTBEAT_URL") {
		t.Errorf("without a URL: exit %d, %q", code, out)
	}

	f = newFixture(t)
	f.logs(line(1, 0, 0, 0, 1, 100))
	f.set("ok", http.StatusNotFound)
	if out, code := f.run(); code != 1 || !strings.Contains(out, "ping failed") {
		t.Errorf("monitor refusing the ping: exit %d, %q", code, out)
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return string(b)
}
