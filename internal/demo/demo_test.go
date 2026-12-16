package demo

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/betulaydurmuss/sonarfox/internal/inventory"
	"github.com/betulaydurmuss/sonarfox/internal/packet"
	"github.com/betulaydurmuss/sonarfox/internal/pcap"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

func track(t *testing.T) *inventory.Tracker {
	t.Helper()
	tr := inventory.New(sigdb.Default(), 0)
	for _, f := range Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		tr.Feed(Start.Add(f.At), p)
	}
	return tr
}

func hasNote(h inventory.Host, code string) bool {
	for _, n := range h.Notes {
		if n.Code == code {
			return true
		}
	}
	return false
}

func TestHostsShowWhatTheyShould(t *testing.T) {
	tr := track(t)
	cases := []struct {
		addr, family, verdict string
		note                  string
	}{
		{"192.0.2.1", "network", sigdb.Match, "link"},
		{"192.0.2.10", "windows", sigdb.Match, ""},
		{"192.0.2.13", "windows", sigdb.Match, ""},
		{"192.0.2.21", "apple", sigdb.Match, "clock"},
		{"192.0.2.31", "linux", sigdb.Match, "clock"},
		{"192.0.2.40", "bsd", sigdb.Match, ""},
		{"192.0.2.50", "embedded", sigdb.Match, ""},
		{"192.0.2.60", "bsd", sigdb.Match, ""},
		{"192.0.2.90", "unknown", sigdb.Unknown, "unknown"},
		{"203.0.113.11", "linux", sigdb.Match, "clock"},
		{"203.0.113.50", "windows", sigdb.Match, "shared"},
		{"198.51.100.77", "linux", sigdb.Match, "link"},
		{"198.51.100.140", "apple", sigdb.Match, "link"},
		{"203.0.113.99", "scanner", sigdb.Match, "probing"},
		{"203.0.113.120", "scanner", sigdb.Match, "crafted"},
		{"203.0.113.130", "linux", sigdb.Fuzzy, "ttl"},
		{"2001:db8:0:1::10", "windows", sigdb.Match, ""},
		{"2001:db8:5::9", "linux", sigdb.Match, "link"},
	}
	for _, c := range cases {
		h, ok := tr.Host(netip.MustParseAddr(c.addr))
		if !ok {
			t.Errorf("%s: missing", c.addr)
			continue
		}
		if h.Guess.Family != c.family || h.Guess.Verdict != c.verdict || (c.note != "" && !hasNote(h, c.note)) {
			t.Errorf("%s: %s %s %q, notes %+v", c.addr, h.Guess.Family, h.Guess.Verdict, h.Guess.Name, h.Notes)
		}
	}
	h, _ := tr.Host(netip.MustParseAddr("203.0.113.11"))
	if h.Clock.Hz != 250 || h.Guess.Hops != 19 {
		t.Errorf("old server %+v", h)
	}
	st := tr.Stats()
	if st.Hosts < 30 || st.SYN < 100 || st.Frames < 1000 || st.Broken != 0 || st.Last.Sub(Start) > Length {
		t.Errorf("%+v", st)
	}
}

func TestFramesAreOrderedAndStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) {
		t.Fatal("frame count changes between runs")
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("frame %d differs between runs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatalf("frame %d out of order", i)
		}
	}
}

func TestWritePcap(t *testing.T) {
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil || n != len(Frames()) {
		t.Fatal(n, err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	p, err := r.Next()
	if err != nil || p.Time.Before(Start) || p.Link != pcap.LinkEthernet {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	got := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		Replay(ctx, 1, func(pcap.Packet) {
			select {
			case got <- struct{}{}:
			default:
			}
		})
		close(done)
	}()
	select {
	case <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("no packet replayed")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("replay did not stop")
	}
}
