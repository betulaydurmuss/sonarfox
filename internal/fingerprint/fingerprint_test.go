package fingerprint

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/betulaydurmuss/sonarfox/internal/packet"
	"github.com/betulaydurmuss/sonarfox/internal/pcap"
)

var (
	client = netip.MustParseAddrPort("192.0.2.10:51000")
	server = netip.MustParseAddrPort("198.51.100.20:443")
)

func decode(t *testing.T, s packet.Segment, layout string, v packet.OptValues) packet.Packet {
	t.Helper()
	o, err := packet.Options(layout, v)
	if err != nil {
		t.Fatal(err)
	}
	s.Opts = o
	p, err := packet.Decode(pcap.LinkEthernet, packet.Build(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLinuxSYN(t *testing.T) {
	p := decode(t, packet.Segment{Src: client, Dst: server, TTL: 62, DF: true, ID: 4242, Seq: 9, Flags: packet.SYN, Window: 64240},
		"M,S,T,N,W", packet.OptValues{MSS: 1460, WScale: 7, TSval: 12345})
	f, err := From(p)
	if err != nil {
		t.Fatal(err)
	}
	if f.Kind != SYN || f.InitTTL != 64 || f.Hops != 2 || f.WinRule != "mss*44" || f.Layout != "M,S,T,N,W" {
		t.Fatalf("%+v", f)
	}
	want := "syn v4 ttl=64 hops=2 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+"
	if f.String() != want {
		t.Fatalf("got  %s\nwant %s", f, want)
	}
	back, err := Parse(want)
	if err != nil {
		t.Fatal(err)
	}
	if back.String() != want || back.Window != 64240 || back.TTL != 62 {
		t.Fatalf("round trip %+v", back)
	}
}

func TestSYNACKAndQuirks(t *testing.T) {
	p := decode(t, packet.Segment{Src: server, Dst: client, TTL: 250, Flags: packet.SYN | packet.ACK | packet.ECE | packet.PSH,
		Window: 4128, Urgent: 3, Reserved: 2, PayloadLen: 5},
		"M,E", packet.OptValues{MSS: 536})
	f, err := From(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"id-", "ecn", "0+", "seq-", "ack-", "uptr+", "pushf+", "data"}
	if !slices.Equal(f.Quirks, want) {
		t.Fatalf("quirks %v", f.Quirks)
	}
	if f.Kind != SYNACK || f.InitTTL != 255 || f.Hops != 5 || f.WinRule != "4128" || f.Layout != "M,E" {
		t.Fatalf("%+v", f)
	}
}

func TestSYNTimestampQuirks(t *testing.T) {
	p := decode(t, packet.Segment{Src: client, Dst: server, TTL: 128, DF: true, Seq: 1, Ack: 5, Flags: packet.SYN | packet.ECE | packet.CWR, Window: 8192},
		"M,N,W,N,N,T,S", packet.OptValues{MSS: 1460, WScale: 15, TSval: 0, TSecr: 9})
	f, _ := From(p)
	want := []string{"df", "ecn", "ack+", "ts1-", "ts2+", "exws"}
	if !slices.Equal(f.Quirks, want) {
		t.Fatalf("quirks %v", f.Quirks)
	}
}

func TestIPv6AndMTURule(t *testing.T) {
	c := netip.MustParseAddrPort("[2001:db8::10]:40000")
	s := netip.MustParseAddrPort("[2001:db8:1::20]:80")
	// 1440 + 60 = 1500; a window of 3 MTUs.
	p := decode(t, packet.Segment{Src: c, Dst: s, TTL: 60, FlowLabel: 7, Flags: packet.SYN, Seq: 3, Window: 4500},
		"M,N,W", packet.OptValues{MSS: 1440, WScale: 2})
	f, _ := From(p)
	if f.Version != 6 || f.WinRule != "mtu*3" || !slices.Equal(f.Quirks, []string{"flow"}) {
		t.Fatalf("%+v", f)
	}
	back, err := Parse(f.String())
	if err != nil || back.Window != 4500 || back.String() != f.String() {
		t.Fatalf("%+v %v", back, err)
	}
}

func TestNotOpening(t *testing.T) {
	for _, fl := range []packet.Flags{packet.ACK, packet.SYN | packet.RST, packet.FIN | packet.ACK} {
		p := decode(t, packet.Segment{Src: client, Dst: server, TTL: 64, Flags: fl}, "", packet.OptValues{})
		if _, err := From(p); !errors.Is(err, ErrNotOpening) {
			t.Fatalf("%s: %v", fl, err)
		}
	}
}

func TestNoOptionsAndUnknownKinds(t *testing.T) {
	p := decode(t, packet.Segment{Src: client, Dst: server, TTL: 40, ID: 1, Seq: 1, Flags: packet.SYN, Window: 1024}, "", packet.OptValues{})
	f, _ := From(p)
	if f.String() != "syn v4 ttl=64 hops=24 mss=- win=1024 ws=- opts=- quirks=-" {
		t.Fatal(f.String())
	}
	p.TCP.Layout = []uint8{30, packet.OptNOP}
	p.TCP.BadOpts = true
	p.TCP.AfterEOL = 2
	f, _ = From(p)
	if f.Layout != "?30,N" || !slices.Equal(f.Quirks, []string{"opt+", "bad"}) {
		t.Fatalf("%+v", f)
	}
	if _, err := Parse(f.String()); err != nil {
		t.Fatal(err)
	}
}

func TestParseErrors(t *testing.T) {
	for _, s := range []string{
		"",
		"syn",
		"ack v4 ttl=64 win=1",
		"syn v5 ttl=64 win=1",
		"syn v4 win=1",
		"syn v4 ttl=64",
		"syn v4 ttl=64 win=1 win=2",
		"syn v4 ttl=300 win=1",
		"syn v4 ttl=64 win=mss*44",
		"syn v4 ttl=64 mss=1460 win=mss*100",
		"syn v4 ttl=64 win=1 opts=M,X",
		"syn v4 ttl=64 win=1 quirks=weird",
		"syn v4 ttl=64 win=1 color=red",
		"syn v4 ttl=64 win=1 nokey",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%q parsed", s)
		}
	}
}

func TestParseNormalises(t *testing.T) {
	f, err := Parse("synack v4 ttl=60 mss=1460 win=64240 ws=8 opts=M,N,W,N,N,S quirks=id+,df")
	if err != nil {
		t.Fatal(err)
	}
	if f.InitTTL != 64 || f.Hops != 0 || f.WinRule != "mss*44" || !slices.Equal(f.Quirks, []string{"df", "id+"}) {
		t.Fatalf("%+v", f)
	}
}

func TestInitialTTL(t *testing.T) {
	for in, want := range map[int]int{1: 32, 32: 32, 33: 64, 64: 64, 100: 128, 128: 128, 129: 255, 255: 255} {
		if got := InitialTTL(in); got != want {
			t.Errorf("%d: %d", in, got)
		}
	}
}

func TestLinkFor(t *testing.T) {
	cases := []struct {
		mss, v int
		name   string
	}{
		{1460, 4, "Ethernet or Wi-Fi"},
		{1440, 6, "Ethernet or Wi-Fi"},
		{1452, 4, "PPPoE (DSL)"},
		{1380, 4, "WireGuard"},
		{1220, 6, "IPv6 minimum, likely a tunnel"},
		{1000, 4, "unusual MTU"},
	}
	for _, c := range cases {
		if l := LinkFor(c.mss, c.v); l.Name != c.name {
			t.Errorf("%d v%d: %+v", c.mss, c.v, l)
		}
	}
	if LinkFor(-1, 4) != (Link{}) {
		t.Fatal("absent MSS should give no link")
	}
}
