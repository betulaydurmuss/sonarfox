package inventory

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/sonarfox/internal/packet"
	"github.com/betulaydurmuss/sonarfox/internal/pcap"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

var t0 = time.Date(2026, 11, 3, 9, 30, 0, 0, time.UTC)

type stack struct {
	ttl    uint8
	df     bool
	win    uint16
	layout string
	mss    uint16
	ws     uint8
}

var (
	linux   = stack{64, true, 64240, "M,S,T,N,W", 1460, 7}
	windows = stack{128, true, 64240, "M,N,W,N,N,S", 1460, 8}
	apple   = stack{64, true, 65535, "M,N,W,N,N,T,S,E", 1460, 6}
	scanner = stack{64, false, 1024, "M", 1460, 0}
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func feed(t *testing.T, tr *Tracker, at time.Duration, src, dst string, st stack, hops uint8, flags packet.Flags, tsval uint32) {
	t.Helper()
	o, err := packet.Options(st.layout, packet.OptValues{MSS: st.mss, WScale: st.ws, TSval: tsval})
	if err != nil {
		t.Fatal(err)
	}
	if flags&packet.SYN == 0 {
		o, _ = packet.Options("N,N,T", packet.OptValues{TSval: tsval})
	}
	frame := packet.Build(packet.Segment{Src: ap(src), Dst: ap(dst), TTL: st.ttl - hops, DF: st.df, ID: 7, Seq: 1, Ack: 1,
		Flags: flags, Window: st.win, Opts: o})
	p, err := packet.Decode(pcap.LinkEthernet, frame)
	if err != nil {
		t.Fatal(err)
	}
	tr.Feed(t0.Add(at), p)
}

func TestHostsFromOpenings(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	feed(t, tr, 0, "192.0.2.10:50000", "198.51.100.20:443", windows, 0, packet.SYN, 0)
	feed(t, tr, time.Millisecond, "198.51.100.20:443", "192.0.2.10:50000", linux, 11, packet.SYN|packet.ACK, 5)
	feed(t, tr, 2*time.Millisecond, "192.0.2.10:50000", "198.51.100.20:443", windows, 0, packet.ACK, 0)
	feed(t, tr, time.Second, "192.0.2.10:50001", "198.51.100.20:443", windows, 0, packet.SYN, 0)

	st := tr.Stats()
	if st.Frames != 4 || st.SYN != 2 || st.SYNACK != 1 || st.Hosts != 2 || !st.First.Equal(t0) || !st.Last.Equal(t0.Add(time.Second)) {
		t.Fatalf("%+v", st)
	}
	hosts := tr.Hosts()
	if len(hosts) != 2 || hosts[0].Addr.String() != "192.0.2.10" {
		t.Fatalf("%+v", hosts)
	}
	c := hosts[0]
	if c.Guess.Family != "windows" || c.Guess.Verdict != sigdb.Match || c.Guess.Hops != 0 || c.SYNs != 2 || c.Packets != 3 || c.Targets != 1 {
		t.Fatalf("client %+v", c)
	}
	if len(c.Sightings) != 1 || c.Sightings[0].Count != 2 || c.Sightings[0].Peer != "198.51.100.20:443" {
		t.Fatalf("sightings %+v", c.Sightings[0])
	}
	s, ok := tr.Host(netip.MustParseAddr("198.51.100.20"))
	if !ok || s.Guess.Family != "linux" || s.Guess.From != "synack" || s.Guess.Hops != 11 || len(s.Listening) != 1 || s.Listening[0].Port != 443 {
		t.Fatalf("server %+v", s)
	}
	if s.Guess.Link.Name != "Ethernet or Wi-Fi" {
		t.Fatalf("link %+v", s.Guess.Link)
	}
	if _, ok := tr.Host(netip.MustParseAddr("203.0.113.1")); ok {
		t.Fatal("unknown host found")
	}
}

func TestSharedAddress(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	nat := "203.0.113.50:"
	feed(t, tr, 0, nat+"40000", "192.0.2.20:443", windows, 14, packet.SYN, 0)
	feed(t, tr, time.Second, nat+"40001", "192.0.2.20:443", linux, 15, packet.SYN, 1)
	feed(t, tr, 2*time.Second, nat+"40002", "192.0.2.20:443", apple, 15, packet.SYN, 1)
	// The same Linux box again, one hop further: not a fourth system.
	feed(t, tr, 3*time.Second, nat+"40003", "192.0.2.20:443", linux, 16, packet.SYN, 1)
	h := tr.Hosts()[0]
	if n := note(h, "shared"); n == nil || !strings.HasPrefix(n.Text, "3 systems") || n.Level != Warn {
		t.Fatalf("%+v", h.Notes)
	}
	if len(h.Sightings) != 4 {
		t.Fatalf("%d sightings", len(h.Sightings))
	}
}

func note(h Host, code string) *Note {
	for i := range h.Notes {
		if h.Notes[i].Code == code {
			return &h.Notes[i]
		}
	}
	return nil
}

func TestScanner(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	for i := range 20 {
		feed(t, tr, time.Duration(i)*time.Millisecond, "203.0.113.99:61000", "192.0.2.20:"+strconv.Itoa(1000+i), scanner, 20, packet.SYN, 0)
	}
	h := tr.Hosts()[0]
	if h.Guess.Family != "scanner" || note(h, "crafted") == nil || note(h, "probing") == nil || h.Targets != 20 {
		t.Fatalf("%+v", h)
	}
}

func TestUnknownFuzzyAndLink(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	odd := stack{255, true, 32768, "M,N,W,N,N,T,S", 1460, 0}
	feed(t, tr, 0, "192.0.2.30:1", "192.0.2.1:22", odd, 0, packet.SYN, 1)
	proxied := linux
	proxied.ttl = 128
	proxied.mss = 1380
	proxied.win = 1380 * 44
	feed(t, tr, 0, "192.0.2.31:1", "192.0.2.1:22", proxied, 3, packet.SYN, 1)
	hosts := tr.Hosts()
	u, f := hosts[0], hosts[1]
	if u.Guess.Family != "unknown" || u.Guess.Name != "Unknown system" || note(u, "unknown") == nil {
		t.Fatalf("unknown %+v", u.Guess)
	}
	if f.Guess.Verdict != sigdb.Fuzzy || f.Guess.Family != "linux" || note(f, "ttl") == nil {
		t.Fatalf("fuzzy %+v %+v", f.Guess, f.Notes)
	}
	if n := note(f, "link"); n == nil || !strings.Contains(n.Text, "WireGuard") || !strings.Contains(n.Text, "MSS of 1380") {
		t.Fatalf("link %+v", f.Notes)
	}
}

func TestClock(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	feed(t, tr, 0, "192.0.2.10:50000", "198.51.100.20:443", linux, 0, packet.SYN, 1_000_000)
	// One flow over four seconds at 1000 Hz, another at a random offset.
	for i := 1; i <= 4; i++ {
		feed(t, tr, time.Duration(i)*time.Second, "192.0.2.10:50000", "198.51.100.20:443", linux, 0, packet.ACK, 1_000_000+uint32(i)*1000)
	}
	feed(t, tr, 5*time.Second, "192.0.2.10:50001", "198.51.100.20:443", linux, 0, packet.SYN, 4_000_000_000)
	feed(t, tr, 7*time.Second, "192.0.2.10:50001", "198.51.100.20:443", linux, 0, packet.ACK, 4_000_002_002)
	h := tr.Hosts()[0]
	if h.Clock.Hz != 1000 || h.Clock.Flows != 2 || note(h, "clock") == nil {
		t.Fatalf("%+v", h.Clock)
	}
	if h.Clock.Uptime != 4_000_002_002*time.Millisecond {
		t.Fatalf("uptime %v", h.Clock.Uptime)
	}
	// Packets from hosts that never opened anything do not make hosts.
	feed(t, tr, 8*time.Second, "198.51.100.99:80", "192.0.2.10:50000", linux, 0, packet.ACK, 1)
	if len(tr.Hosts()) != 1 {
		t.Fatal("mid-stream host created")
	}
}

func TestIrregularClock(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	feed(t, tr, 0, "192.0.2.10:50000", "198.51.100.20:443", linux, 0, packet.SYN, 0)
	feed(t, tr, 2*time.Second, "192.0.2.10:50000", "198.51.100.20:443", linux, 0, packet.ACK, 1000)
	h := tr.Hosts()[0]
	if h.Clock.Hz != 0 || h.Clock.Rate != 500 || note(h, "clock") != nil {
		t.Fatalf("%+v", h.Clock)
	}
}

func TestLimitsAndSkips(t *testing.T) {
	tr := New(sigdb.Default(), 2)
	for i, a := range []string{"192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1"} {
		feed(t, tr, time.Duration(i), a, "198.51.100.1:80", linux, 0, packet.SYN, 1)
	}
	tr.Skip(t0, packet.ErrNotTCP)
	tr.Skip(t0, errors.New("cut"))
	st := tr.Stats()
	if st.Hosts != 2 || st.Dropped != 1 || st.NotTCP != 1 || st.Broken != 1 || st.Frames != 5 {
		t.Fatalf("%+v", st)
	}
}

func TestSnapshotIsIndependent(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	feed(t, tr, 0, "192.0.2.10:50000", "198.51.100.20:443", linux, 0, packet.SYN, 1)
	h := tr.Hosts()[0]
	h.Sightings[0].Count = 99
	if tr.Hosts()[0].Sightings[0].Count != 1 {
		t.Fatal("snapshot shares sightings")
	}
}

func TestSummaryAndFingerprints(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	feed(t, tr, 0, "192.0.2.10:1", "198.51.100.20:443", windows, 0, packet.SYN, 0)
	feed(t, tr, 0, "192.0.2.11:1", "198.51.100.20:443", windows, 0, packet.SYN, 0)
	feed(t, tr, 0, "198.51.100.20:443", "192.0.2.10:1", linux, 12, packet.SYN|packet.ACK, 1)
	odd := stack{255, true, 32768, "M,N,W,N,N,T,S", 1460, 0}
	feed(t, tr, 0, "192.0.2.30:1", "192.0.2.1:22", odd, 0, packet.SYN, 1)
	hosts := tr.Hosts()
	s := Summarize(hosts)
	if s.Hosts != 4 || s.Fingerprints != 3 {
		t.Fatalf("%+v", s)
	}
	count := func(cs []Count, id string) int {
		for _, c := range cs {
			if c.ID == id {
				return c.Count
			}
		}
		return -1
	}
	if count(s.Families, "windows") != 2 || count(s.Families, "linux") != 1 || count(s.Families, "unknown") != 1 {
		t.Fatalf("families %+v", s.Families)
	}
	if count(s.Hops, "0") != 3 || count(s.Hops, "10-19") != 1 || count(s.Verdicts, sigdb.Match) != 3 || count(s.Links, "Ethernet or Wi-Fi") != 4 {
		t.Fatalf("%+v", s)
	}
	fps := Fingerprints(hosts)
	if len(fps) != 3 || fps[0].Result.Verdict != sigdb.Unknown || fps[1].Count != 2 || len(fps[1].Hosts) != 2 {
		t.Fatalf("%+v", fps)
	}
	if !strings.HasPrefix(fps[0].Suggest, "os New system\n") {
		t.Fatal(fps[0].Suggest)
	}
}

func TestRowOf(t *testing.T) {
	tr := New(sigdb.Default(), 0)
	feed(t, tr, 0, "192.0.2.10:50000", "198.51.100.20:443", windows, 0, packet.SYN, 0)
	feed(t, tr, 0, "198.51.100.20:443", "192.0.2.10:50000", linux, 11, packet.SYN|packet.ACK, 5)
	feed(t, tr, 0, "198.51.100.20:22", "192.0.2.10:50001", linux, 11, packet.SYN|packet.ACK, 5)
	for i := range 20 {
		feed(t, tr, 0, "203.0.113.99:61000", "192.0.2.20:"+strconv.Itoa(1000+i), scanner, 20, packet.SYN, 0)
	}
	hosts := tr.Hosts()
	c, s, x := RowOf(hosts[0]), RowOf(hosts[1]), RowOf(hosts[2])
	if c.Role != "client" || c.Worst != "" || len(c.Ports) != 0 || c.Name == "" {
		t.Fatalf("%+v", c)
	}
	if s.Role != "server" || len(s.Ports) != 2 || s.Ports[0] != 22 || s.Hops != 11 || s.MTU != 1500 {
		t.Fatalf("%+v", s)
	}
	if x.Worst != Bad || x.Notes != 2 {
		t.Fatalf("%+v", x)
	}
}
