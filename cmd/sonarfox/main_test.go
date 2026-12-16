package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/betulaydurmuss/sonarfox/internal/demo"
)

func call(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func demoFile(t *testing.T) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "demo.pcap")
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := demo.WritePcap(f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestUsage(t *testing.T) {
	if code, _, stderr := call(); code != 2 || !strings.Contains(stderr, "scan") || !strings.Contains(stderr, "never sends a packet") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, out, _ := call("version"); code != 0 || out != "sonarfox dev\n" {
		t.Fatal(out)
	}
	if code, _, _ := call("nope"); code != 2 {
		t.Fatal("unknown command")
	}
	for _, args := range [][]string{{"scan"}, {"fp"}, {"explain"}, {"host", "x.pcap"}} {
		if code, _, _ := call(args...); code != 2 {
			t.Errorf("%v: %d", args, code)
		}
	}
}

func TestScan(t *testing.T) {
	file := demoFile(t)
	code, out, _ := call("scan", file)
	if code != 0 || !strings.Contains(out, "203.0.113.50") || !strings.Contains(out, "35 hosts") {
		t.Fatalf("%d\n%s", code, out)
	}
	code, out, _ = call("scan", "-format", "json", "-family", "apple", "-sort", "hops", file)
	var v struct{ Hosts []struct{ Family string } }
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil || len(v.Hosts) != 4 || v.Hosts[0].Family != "apple" {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, _ := call("scan", "-fail-on", "bad", file); code != 1 {
		t.Fatal("the scanner should fail -fail-on bad")
	}
	for _, args := range [][]string{{"-fail-on", "info"}, {"-family", "martian"}, {"-sort", "size"}, {"-format", "xml"}} {
		if code, _, stderr := call(append(append([]string{"scan"}, args...), file)...); code != 1 || stderr == "" {
			t.Errorf("%v: %d %s", args, code, stderr)
		}
	}
	code, out, _ = call("scan", "-format", "markdown", file, filepath.Join(filepath.Dir(file), "*.pcap"))
	if code != 0 || !strings.Contains(out, "# 2 captures") {
		t.Fatalf("two files: %d\n%s", code, out)
	}
}

func TestScanStdin(t *testing.T) {
	data, _ := os.ReadFile(demoFile(t))
	f, err := os.CreateTemp(t.TempDir(), "in")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write(data)
	_, _ = f.Seek(0, 0)
	old := os.Stdin
	os.Stdin = f
	defer func() { os.Stdin = old; f.Close() }()
	if code, out, _ := call("scan", "-limit", "2", "-"); code != 0 || !strings.Contains(out, "192.0.2.10") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestBadFiles(t *testing.T) {
	dir := t.TempDir()
	text := filepath.Join(dir, "notes.txt")
	_ = os.WriteFile(text, []byte("these are not packets"), 0o600)
	if code, _, stderr := call("scan", text); code != 1 || !strings.Contains(stderr, "not a pcap") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("scan", filepath.Join(dir, "*.nothing")); code != 1 || !strings.Contains(stderr, "no files match") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("scan", filepath.Join(dir, "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	data, _ := os.ReadFile(demoFile(t))
	cut := filepath.Join(dir, "cut.pcap")
	_ = os.WriteFile(cut, data[:len(data)/3], 0o600)
	code, out, stderr := call("scan", cut)
	if code != 0 || !strings.Contains(stderr, "stopped early") || !strings.Contains(out, "HOST") {
		t.Fatalf("%d %s", code, stderr)
	}
	if code, _, stderr := call("scan", "-sigs", filepath.Join(dir, "none.sigs"), cut); code != 1 || stderr == "" {
		t.Fatal("missing signature file")
	}
}

func TestHost(t *testing.T) {
	file := demoFile(t)
	code, out, _ := call("host", "-ip", "203.0.113.50", file)
	if code != 0 || !strings.Contains(out, "3 systems") || !strings.Contains(out, "FIELD") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, out, _ := call("host", "-ip", "192.0.2.70", "-format", "json", file); code != 0 || !json.Valid([]byte(out)) {
		t.Fatal("json")
	}
	if code, _, stderr := call("host", "-ip", "192.0.2.254", file); code != 1 || !strings.Contains(stderr, "run scan") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("host", "-ip", "nope", file); code != 1 || !strings.Contains(stderr, "not an address") {
		t.Fatal(stderr)
	}
}

func TestFingerprintsAndSigs(t *testing.T) {
	file := demoFile(t)
	code, out, _ := call("fp", "-unmatched", file)
	if code != 0 || !strings.Contains(out, "ttl=255") || strings.Contains(out, "(100)") {
		t.Fatalf("%d\n%s", code, out)
	}
	// Teach it the lab device and scan again.
	code, out, _ = call("explain", "syn v4 ttl=255 mss=1460 win=32768 ws=0 opts=M,N,W,N,N,T,S,E quirks=df,id+")
	if code != 0 || !strings.Contains(out, "Unknown system") || !strings.Contains(out, "os New system") {
		t.Fatalf("%d\n%s", code, out)
	}
	sigs := filepath.Join(t.TempDir(), "lab.sigs")
	_, suggested, _ := strings.Cut(out, "os New system")
	learned := "os Lab sensor" + suggested
	_ = os.WriteFile(sigs, []byte(learned), 0o600)
	if code, out, stderr := call("sigs", "-check", sigs); code != 0 || !strings.Contains(out, "Lab sensor") {
		t.Fatalf("%d %s %s", code, out, stderr)
	}
	if code, out, _ := call("scan", "-sigs", sigs, "-verdict", "match", "-family", "other", file); code != 0 || !strings.Contains(out, "192.0.2.90") {
		t.Fatalf("%d\n%s", code, out)
	}
	if code, out, _ := call("explain", "-format", "json", "syn", "v4", "ttl=128", "mss=1460", "win=8192", "ws=2", "opts=M,N,W,N,N,S", "quirks=df,id+"); code != 0 || !strings.Contains(out, "Windows 7") {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, stderr := call("explain", "syn v9"); code != 1 || stderr == "" {
		t.Fatal("bad fingerprint")
	}
	if code, out, _ := call("sigs"); code != 0 || !strings.Contains(out, "OpenBSD") || !strings.Contains(out, "built-in") {
		t.Fatal(out)
	}
	bad := filepath.Join(t.TempDir(), "bad.sigs")
	_ = os.WriteFile(bad, []byte("os X\nsyn ttl=zzz\n"), 0o600)
	if code, _, stderr := call("sigs", "-check", bad); code != 1 || !strings.Contains(stderr, "bad.sigs:2") {
		t.Fatal(stderr)
	}
}

func TestDemo(t *testing.T) {
	out := filepath.Join(t.TempDir(), "d.pcap")
	code, stdout, _ := call("demo", "-o", out)
	if code != 0 || !strings.Contains(stdout, "packets to") {
		t.Fatal(stdout)
	}
	if st, err := os.Stat(out); err != nil || st.Size() < 50_000 {
		t.Fatal(err)
	}
}

func TestServeChecks(t *testing.T) {
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0"); code != 1 || !strings.Contains(stderr, "loopback") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-addr", "0.0.0.0:0", "-listen-any"); code != 1 || !strings.Contains(stderr, "-token") {
		t.Fatal(stderr)
	}
	if code, _, stderr := call("serve", "-follow"); code != 1 || !strings.Contains(stderr, "-follow needs") {
		t.Fatal(stderr)
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", filepath.Join(t.TempDir(), "missing.pcap")); code != 1 {
		t.Fatal("missing file")
	}
	if code, _, _ := call("serve", "-addr", "127.0.0.1:0", "-sigs", filepath.Join(t.TempDir(), "missing.sigs")); code != 1 {
		t.Fatal("missing signatures")
	}
}

func TestCheckListenAndURL(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:1", "[::1]:1", "localhost:1"} {
		if err := checkListen(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	if checkListen("nonsense", true) == nil {
		t.Fatal("bad address accepted")
	}
	if got := panelURL("127.0.0.1:8761", "a b"); got != "http://127.0.0.1:8761/?token=a+b" {
		t.Fatal(got)
	}
}
