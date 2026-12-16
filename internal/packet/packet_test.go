package packet

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"github.com/betulaydurmuss/sonarfox/internal/pcap"
)

var (
	client = netip.MustParseAddrPort("192.0.2.10:51000")
	server = netip.MustParseAddrPort("198.51.100.20:443")
)

func mustOpts(t *testing.T, layout string, v OptValues) []byte {
	t.Helper()
	b, err := Options(layout, v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIPv4SYNFields(t *testing.T) {
	seg := Segment{
		Src: client, Dst: server, TTL: 128, TOS: 2, ID: 0x1234, DF: true,
		Seq: 1000, Flags: SYN, Window: 64240,
		Opts: mustOpts(t, "M,N,W,N,N,S", OptValues{MSS: 1460, WScale: 8}),
	}
	p, err := Decode(pcap.LinkEthernet, Build(seg))
	if err != nil {
		t.Fatal(err)
	}
	ip := p.IP
	if ip.Version != 4 || ip.Src != client.Addr() || ip.TTL != 128 || ip.TOS != 2 || ip.ID != 0x1234 || !ip.DF || ip.MF || ip.OptLen != 0 {
		t.Fatalf("ip %+v", ip)
	}
	tcp := p.TCP
	want := []uint8{OptMSS, OptNOP, OptWScale, OptNOP, OptNOP, OptSACKOK}
	if !slices.Equal(tcp.Layout, want) {
		t.Fatalf("layout %v", tcp.Layout)
	}
	if tcp.MSS != 1460 || tcp.WScale != 8 || !tcp.SACKOK || tcp.HasTS || tcp.Window != 64240 || tcp.Flags != SYN {
		t.Fatalf("tcp %+v", tcp)
	}
}

func TestTimestampsAndEOL(t *testing.T) {
	seg := Segment{
		Src: client, Dst: server, TTL: 64, DF: true, Flags: SYN, Window: 65535,
		Opts: mustOpts(t, "M,N,W,N,N,T,S,E", OptValues{MSS: 1460, WScale: 6, TSval: 99, TSecr: 0}),
	}
	frame := Build(seg)
	p, err := Decode(pcap.LinkEthernet, frame)
	if err != nil {
		t.Fatal(err)
	}
	if !p.TCP.HasTS || p.TCP.TSval != 99 || p.TCP.Layout[len(p.TCP.Layout)-1] != OptEOL || p.TCP.AfterEOL != 0 {
		t.Fatalf("%+v", p.TCP)
	}
	// Junk after the end of the list is a quirk worth keeping.
	frame[len(frame)-1] = 7
	p, _ = Decode(pcap.LinkEthernet, frame)
	if p.TCP.AfterEOL != 1 {
		t.Fatalf("after eol %d", p.TCP.AfterEOL)
	}
}

func TestOddBits(t *testing.T) {
	seg := Segment{
		Src: client, Dst: server, TTL: 255, Flags: SYN | ECE | CWR, Ack: 77, Reserved: 1, Urgent: 5,
		IPOpts: []byte{1, 1, 1, 1},
	}
	p, err := Decode(pcap.LinkEthernet, Build(seg))
	if err != nil {
		t.Fatal(err)
	}
	if p.TCP.Reserved != 1 || p.TCP.Urgent != 5 || p.TCP.Ack != 77 || p.IP.OptLen != 4 || p.IP.DF || len(p.TCP.Layout) != 0 {
		t.Fatalf("%+v", p)
	}
	if p.TCP.MSS != -1 || p.TCP.WScale != -1 {
		t.Fatal("absent options should read -1")
	}
	if p.TCP.Flags.String() != "SYN|ECE|CWR" || Flags(0).String() != "none" {
		t.Fatal(p.TCP.Flags.String())
	}
}

func TestIPv6FlowLabelAndExtensions(t *testing.T) {
	c := netip.MustParseAddrPort("[2001:db8::10]:40000")
	s := netip.MustParseAddrPort("[2001:db8:1::20]:80")
	frame := Build(Segment{Src: c, Dst: s, TTL: 64, TOS: 0x01, FlowLabel: 0xabcde, Flags: SYN, Window: 64800,
		Opts: mustOpts(t, "M,S,T,N,W", OptValues{MSS: 1440, WScale: 7, TSval: 1})})
	p, err := Decode(pcap.LinkEthernet, frame)
	if err != nil {
		t.Fatal(err)
	}
	if p.IP.Version != 6 || p.IP.FlowLabel != 0xabcde || p.IP.TOS != 1 || p.IP.TTL != 64 || p.TCP.MSS != 1440 {
		t.Fatalf("%+v", p)
	}
	// Put a destination options header in front of TCP.
	ip := frame[14:]
	ext := []byte{6, 0, 1, 4, 0, 0, 0, 0}
	out := append([]byte{}, ip[:40]...)
	out[6] = 60
	binary.BigEndian.PutUint16(out[4:], binary.BigEndian.Uint16(ip[4:])+8)
	out = append(out, ext...)
	out = append(out, ip[40:]...)
	p, err = Decode(pcap.LinkRaw, out)
	if err != nil || p.IP.OptLen != 8 || p.TCP.MSS != 1440 {
		t.Fatalf("%+v %v", p, err)
	}
}
