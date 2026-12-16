package report

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/sonarfox/internal/capture"
	"github.com/betulaydurmuss/sonarfox/internal/demo"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

func demoCapture(t *testing.T) *capture.Capture {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	c := capture.New("1", "demo.pcap", "demo.pcap", sigdb.Default(), 0)
	if err := c.ReadFrom(context.Background(), &buf); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCaptureTable(t *testing.T) {
	c := demoCapture(t)
	var out bytes.Buffer
	if err := Capture(&out, c.View(), Options{}); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"HOST", "192.0.2.10", "Windows 10, 11", "203.0.113.50", "shared", "probing", "WireGuard", "server 22,80,443", "distinct fingerprints"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
}

func TestFiltersAndSort(t *testing.T) {
	v := demoCapture(t).View()
	hosts := Pick(v, Options{Family: "linux", Sort: "hops", Limit: 3})
	if len(hosts) != 3 || hosts[0].Guess.Hops > hosts[2].Guess.Hops {
		t.Fatalf("%+v", hosts)
	}
	for _, h := range hosts {
		if h.Guess.Family != "linux" {
			t.Fatal(h.Guess)
		}
	}
	if u := Pick(v, Options{Verdict: sigdb.Unknown}); len(u) != 1 || u[0].Addr.String() != "192.0.2.90" {
		t.Fatalf("%+v", u)
	}
	for _, s := range []string{"family", "score", "first", "addr"} {
		if len(Pick(v, Options{Sort: s})) != len(v.Hosts) {
			t.Fatal(s)
		}
	}
	if f := Pick(v, Options{Sort: "first"}); f[0].First.After(f[1].First) {
		t.Fatal("first order")
	}
	if f := Pick(v, Options{Sort: "family"}); f[0].Guess.Family != "windows" || f[len(f)-1].Guess.Family != "unknown" {
		t.Fatal("family order")
	}
	for _, o := range []Options{{Format: "xml"}, {Sort: "size"}, {Verdict: "maybe"}, {Family: "martian"}} {
		if err := Capture(&bytes.Buffer{}, v, o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

func TestCaptureJSONAndMarkdown(t *testing.T) {
	v := demoCapture(t).View()
	var out bytes.Buffer
	if err := Capture(&out, v, Options{Format: JSON}); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Hosts []struct {
			Addr   string `json:"addr"`
			Family string `json:"family"`
		} `json:"hosts"`
		Summary struct {
			Hosts int `json:"hosts"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil || len(doc.Hosts) != doc.Summary.Hosts || doc.Hosts[0].Family == "" {
		t.Fatalf("%v %+v", err, doc)
	}
	out.Reset()
	if err := Capture(&out, v, Options{Format: Markdown}); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	for _, want := range []string{"# demo.pcap", "| Family | Hosts |", "## Hosts", "## Worth a look", "**warn** `203.0.113.50`"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in\n%s", want, s)
		}
	}
}

func TestHost(t *testing.T) {
	c := demoCapture(t)
	h, _ := c.Host(netip.MustParseAddr("203.0.113.130"))
	for _, f := range []string{Table, Markdown, JSON} {
		var out bytes.Buffer
		if err := Host(&out, h, f); err != nil {
			t.Fatal(err)
		}
		s := out.String()
		want := []string{"Linux 3.x", "fuzzy, 79 of 100", "13 hops", "TTL starts at 128", "Timestamp clock 1000 Hz"}
		if f == JSON {
			want = []string{`"addr": "203.0.113.130"`, `"verdict": "fuzzy"`}
		}
		if f == Table {
			want = append(want, "FIELD", "no 64")
		}
		if f == Markdown {
			want = append(want, "| ttl | `128` |", "## Why")
		}
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: missing %q in\n%s", f, w, s)
			}
		}
	}
	web, _ := c.Host(netip.MustParseAddr("192.0.2.70"))
	var out bytes.Buffer
	_ = Host(&out, web, Table)
	if !strings.Contains(out.String(), "Answered on 22 (") {
		t.Fatal(out.String())
	}
	if err := Host(&out, web, "xml"); err == nil {
		t.Fatal("bad format accepted")
	}
}

func TestFingerprints(t *testing.T) {
	fps := demoCapture(t).Fingerprints()
	var out bytes.Buffer
	if err := Fingerprints(&out, fps, Table, true); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "none") || !strings.Contains(s, "?") || strings.Contains(s, "(100)") {
		t.Fatalf("unmatched only:\n%s", s)
	}
	out.Reset()
	_ = Fingerprints(&out, fps, Markdown, false)
	if !strings.Contains(out.String(), "(100)") || !strings.Contains(out.String(), "| Fingerprint |") {
		t.Fatal(out.String())
	}
	out.Reset()
	_ = Fingerprints(&out, nil, JSON, true)
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatal(out.String())
	}
	if err := Fingerprints(&out, fps, "xml", false); err == nil {
		t.Fatal("bad format accepted")
	}
}

func TestSignatures(t *testing.T) {
	db := sigdb.Default()
	for _, f := range []string{Table, Markdown, JSON} {
		var out bytes.Buffer
		if err := Signatures(&out, db, f); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "OpenBSD") {
			t.Fatalf("%s:\n%s", f, out.String())
		}
	}
	if err := Signatures(&bytes.Buffer{}, db, "xml"); err == nil {
		t.Fatal("bad format accepted")
	}
}

func TestDur(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0 s", 250 * time.Millisecond: "250 ms", 1500 * time.Millisecond: "1.5 s",
		75 * time.Second: "1 min 15 s", 3*time.Hour + 5*time.Minute: "3 h 5 min", 50 * time.Hour: "2 d 2 h",
	} {
		if got := Dur(d); got != want {
			t.Errorf("%v: %q", d, got)
		}
	}
}
