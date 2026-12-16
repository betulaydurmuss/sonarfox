// Package demo writes a made-up capture for trying sonarfox without a
// capture of one's own. It is three minutes of traffic at the edge of a
// small office network: laptops, phones, a printer and a NAS on
// 192.0.2.0/24, servers out on 198.51.100.0/24 and 203.0.113.0/24, a few
// IPv6 hosts in 2001:db8::/32, three systems behind one home router, a
// remote worker on WireGuard, a DSL user, a port scanner and a stack no
// signature knows. Every address is from the documentation ranges.
package demo

import (
	"context"
	"io"
	"math/rand/v2"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/sonarfox/internal/packet"
	"github.com/betulaydurmuss/sonarfox/internal/pcap"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 3, 14, 0, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 180 * time.Second

// Frame is one captured frame, At after Start.
type Frame struct {
	At   time.Duration
	Data []byte
}

// profile is how a stack opens connections.
type profile struct {
	ttl    uint8
	df     bool
	idZero bool
	win    func(mss uint16) uint16
	ws     uint8
	layout string
	// ackWin and ackLayout replace win and layout in SYN+ACKs when set.
	ackWin    func(mss uint16) uint16
	ackLayout string
	ecn       bool
	ackIDZero bool // SYN+ACKs carry an IP ID of zero
	hz        int  // timestamp clock, when the layout sends timestamps
	offset    bool // timestamps start at a random value per connection
}

func fixed(w uint16) func(uint16) uint16 { return func(uint16) uint16 { return w } }
func times(n uint16) func(uint16) uint16 {
	return func(mss uint16) uint16 { return mss * n }
}

var (
	win11 = profile{ttl: 128, df: true, win: fixed(64240), ws: 8, layout: "M,N,W,N,N,S", ackWin: fixed(65535)}
	win7  = profile{ttl: 128, df: true, win: fixed(8192), ws: 2, layout: "M,N,W,N,N,S"}
	linux = profile{ttl: 64, df: true, win: times(44), ws: 7, layout: "M,S,T,N,W", ackWin: fixed(65160), ackIDZero: true, hz: 1000, offset: true}
	old   = profile{ttl: 64, df: true, win: fixed(5840), ws: 2, layout: "M,S,T,N,W", ackWin: fixed(5792), ackIDZero: true, hz: 250}
	apple = profile{ttl: 64, df: true, win: fixed(65535), ws: 6, layout: "M,N,W,N,N,T,S,E", ecn: true, ackIDZero: true, hz: 1000, offset: true}
	fbsd  = profile{ttl: 64, df: true, win: fixed(65535), ws: 6, layout: "M,N,W,S,T", hz: 1000}
	obsd  = profile{ttl: 64, df: true, win: fixed(16384), ws: 6, layout: "M,N,N,S,N,W,N,N,T", hz: 100, offset: true}
	gear  = profile{ttl: 255, win: fixed(4128), layout: "M"}
	lwip  = profile{ttl: 255, win: times(4), layout: "M"}
	scan  = profile{ttl: 64, win: fixed(1024), layout: "M"}
	bare  = profile{ttl: 64, win: fixed(512)}
	// A lab device no signature describes.
	oddity = profile{ttl: 255, df: true, win: fixed(32768), ws: 0, layout: "M,N,W,N,N,T,S", hz: 10}
	// Linux behind something that rewrites the TTL.
	proxied = profile{ttl: 128, df: true, win: times(44), ws: 7, layout: "M,S,T,N,W", hz: 1000, offset: true}
)

type host struct {
	addr netip.Addr
	p    profile
	hops uint8
	mss  uint16
	id   uint16
	boot uint32 // timestamp counter at the start of the capture
}

func h(addr string, p profile, hops uint8, mss uint16) *host {
	return &host{addr: netip.MustParseAddr(addr), p: p, hops: hops, mss: mss}
}

type gen struct {
	rng    *rand.Rand
	frames []Frame
	port   map[netip.Addr]uint16
}

func (g *gen) emit(at time.Duration, s packet.Segment) {
	g.frames = append(g.frames, Frame{At: at, Data: packet.Build(s)})
}

func (g *gen) nextPort(c *host) uint16 {
	p := g.port[c.addr]
	if p == 0 {
		p = 49152 + uint16(g.rng.IntN(8000)) //nolint:gosec // bounded
	}
	g.port[c.addr] = p + 1 + uint16(g.rng.IntN(5)) //nolint:gosec // bounded
	return p
}

// seg fills in what the sending host decides about every packet.
func (g *gen) seg(from *host, src, dst netip.AddrPort, fl packet.Flags) packet.Segment {
	s := packet.Segment{Src: src, Dst: dst, TTL: from.p.ttl - from.hops, DF: from.p.df, Flags: fl}
	if !from.p.idZero && (!from.p.ackIDZero || !fl.Has(packet.SYN|packet.ACK)) {
		from.id += 1 + uint16(g.rng.IntN(3)) //nolint:gosec // bounded
		s.ID = from.id
	}
	return s
}

func opts(layout string, v packet.OptValues) []byte {
	b, err := packet.Options(layout, v)
	if err != nil {
		panic(err)
	}
	return b
}

// clockAt is the timestamp a host sends at a point in the capture.
type clock struct {
	h      *host
	offset uint32
}

func (c clock) at(t time.Duration) uint32 {
	if c.h.p.hz == 0 {
		return 0
	}
	return c.h.boot + c.offset + uint32(int64(t)*int64(c.h.p.hz)/int64(time.Second)) //nolint:gosec // wraps like the real counter
}

func (g *gen) clockFor(x *host) clock {
	c := clock{h: x}
	if x.p.offset {
		c.offset = g.rng.Uint32()
	}
	return c
}

// conn writes a whole connection: handshake, a few exchanges spread over
// dur, and a close. Closed ports answer with a reset instead.
func (g *gen) conn(at time.Duration, c, s *host, port uint16, dur time.Duration, exchanges int, closed bool) {
	cp := netip.AddrPortFrom(c.addr, g.nextPort(c))
	sp := netip.AddrPortFrom(s.addr, port)
	cc, sc := g.clockFor(c), g.clockFor(s)
	mss := min(c.mss, s.mss)
	rtt := time.Duration(2+int(c.hops)+int(s.hops)) * 2 * time.Millisecond
	ts := strings.Contains(c.p.layout, "T") && strings.Contains(s.layout(), "T")

	syn := g.seg(c, cp, sp, packet.SYN)
	syn.Seq = g.rng.Uint32()
	syn.Window = c.p.win(c.mss)
	if c.p.ecn {
		syn.Flags |= packet.ECE | packet.CWR
	}
	syn.Opts = opts(c.p.layout, packet.OptValues{MSS: c.mss, WScale: c.p.ws, TSval: cc.at(at)})
	g.emit(at, syn)
	if closed {
		rst := g.seg(s, sp, cp, packet.RST|packet.ACK)
		rst.Ack = syn.Seq + 1
		g.emit(at+rtt/2, rst)
		return
	}

	t := at + rtt/2
	sa := g.seg(s, sp, cp, packet.SYN|packet.ACK)
	sa.Seq, sa.Ack = g.rng.Uint32(), syn.Seq+1
	sa.Window = s.ackWin(s.mss)
	layout := s.layout()
	if !strings.Contains(c.p.layout, "T") {
		// A server only echoes timestamps the client offered.
		layout = withoutTS(layout)
	}
	sa.Opts = opts(layout, packet.OptValues{MSS: s.mss, WScale: s.p.ws, TSval: sc.at(t), TSecr: cc.at(at)})
	g.emit(t, sa)

	cseq, sseq := syn.Seq+1, sa.Seq+1
	ack := func(from *host, fc, peer clock, src, dst netip.AddrPort, seq, ackn uint32, at time.Duration, fl packet.Flags, n int) {
		x := g.seg(from, src, dst, fl)
		x.Seq, x.Ack, x.PayloadLen = seq, ackn, n
		x.Window = 2000
		if ts {
			x.Opts = opts("N,N,T", packet.OptValues{TSval: fc.at(at), TSecr: peer.at(at - rtt/2)})
		}
		g.emit(at, x)
	}
	t += rtt / 2
	ack(c, cc, sc, cp, sp, cseq, sseq, t, packet.ACK, 0)
	step := dur / time.Duration(max(exchanges, 1))
	for i := range exchanges {
		t = at + rtt + time.Duration(i)*step + time.Duration(g.rng.Int64N(int64(step)/4+1))
		n := 200 + g.rng.IntN(600)
		ack(c, cc, sc, cp, sp, cseq, sseq, t, packet.ACK|packet.PSH, n)
		cseq += uint32(n) //nolint:gosec // bounded
		m := 300 + g.rng.IntN(int(mss))
		ack(s, sc, cc, sp, cp, sseq, cseq, t+rtt/2, packet.ACK|packet.PSH, m)
		sseq += uint32(m) //nolint:gosec // bounded
		ack(c, cc, sc, cp, sp, cseq, sseq, t+rtt, packet.ACK, 0)
	}
	t += rtt + step/2
	ack(c, cc, sc, cp, sp, cseq, sseq, t, packet.FIN|packet.ACK, 0)
	ack(s, sc, cc, sp, cp, sseq, cseq+1, t+rtt/2, packet.FIN|packet.ACK, 0)
	ack(c, cc, sc, cp, sp, cseq+1, sseq+1, t+rtt, packet.ACK, 0)
}

// withoutTS is the layout a stack uses when the peer did not offer
// timestamps. Linux moves SACK permitted behind two no-ops; the others
// just leave the option out.
func withoutTS(layout string) string {
	if layout == "M,S,T,N,W" {
		return "M,N,N,S,N,W"
	}
	var out []string
	for _, k := range strings.Split(layout, ",") {
		if k != "T" {
			out = append(out, k)
		}
	}
	return strings.Join(out, ",")
}

func (x *host) layout() string {
	if x.p.ackLayout != "" {
		return x.p.ackLayout
	}
	return x.p.layout
}

func (x *host) ackWin(mss uint16) uint16 {
	if x.p.ackWin != nil {
		return x.p.ackWin(mss)
	}
	return x.p.win(mss)
}

// probe sends a scanner's SYN; open ports answer and get reset.
func (g *gen) probe(at time.Duration, c, s *host, port uint16, open bool) {
	cp := netip.AddrPortFrom(c.addr, 40000+uint16(g.rng.IntN(20000))) //nolint:gosec // bounded
	sp := netip.AddrPortFrom(s.addr, port)
	syn := g.seg(c, cp, sp, packet.SYN)
	syn.Seq = g.rng.Uint32()
	syn.Window = c.p.win(c.mss)
	syn.Opts = opts(c.p.layout, packet.OptValues{MSS: c.mss})
	g.emit(at, syn)
	rtt := time.Duration(2+int(c.hops)) * 2 * time.Millisecond
	if !open {
		rst := g.seg(s, sp, cp, packet.RST|packet.ACK)
		rst.Ack = syn.Seq + 1
		g.emit(at+rtt/2, rst)
		return
	}
	sa := g.seg(s, sp, cp, packet.SYN|packet.ACK)
	sa.Seq, sa.Ack = g.rng.Uint32(), syn.Seq+1
	sa.Window = s.ackWin(s.mss)
	sc := g.clockFor(s)
	sa.Opts = opts(withoutTS(s.layout()), packet.OptValues{MSS: s.mss, WScale: s.p.ws, TSval: sc.at(at)})
	g.emit(at+rtt/2, sa)
	rst := g.seg(c, cp, sp, packet.RST)
	rst.Seq = syn.Seq + 1
	g.emit(at+rtt, rst)
}

// Frames builds the demo capture and returns its frames in time order.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(7, 2026)), port: map[netip.Addr]uint16{}} //nolint:gosec // a fixed demo, not secrets
	office := []*host{
		h("192.0.2.10", win11, 0, 1460), h("192.0.2.11", win11, 0, 1460), h("192.0.2.12", win11, 0, 1460),
		h("192.0.2.13", win7, 0, 1460), h("192.0.2.14", win11, 0, 1460),
		h("192.0.2.21", apple, 0, 1460), h("192.0.2.22", apple, 0, 1460), h("192.0.2.23", apple, 0, 1460),
		h("192.0.2.31", linux, 0, 1460), h("192.0.2.32", linux, 0, 1460), h("192.0.2.33", linux, 0, 1460),
	}
	router := h("192.0.2.1", gear, 0, 536)
	firewall := h("192.0.2.40", obsd, 0, 1460)
	printer := h("192.0.2.50", lwip, 0, 1460)
	nas := h("192.0.2.60", fbsd, 0, 1460)
	web := h("192.0.2.70", linux, 0, 1460)
	rdp := h("192.0.2.71", win11, 0, 1460)
	lab := h("192.0.2.90", oddity, 0, 1460)
	remote := []*host{
		h("198.51.100.20", linux, 11, 1460), h("198.51.100.21", linux, 9, 1460),
		h("198.51.100.30", win11, 14, 1460), h("198.51.100.40", fbsd, 12, 1460),
		h("203.0.113.10", linux, 17, 1460), h("203.0.113.11", old, 19, 1460),
	}
	cloudPrint := h("198.51.100.200", linux, 10, 1460)
	natWin, natLinux, natMac := h("203.0.113.50", win11, 14, 1460), h("203.0.113.50", linux, 15, 1460), h("203.0.113.50", apple, 15, 1460)
	dsl := h("198.51.100.77", linux, 10, 1452)
	vpn := h("198.51.100.140", apple, 6, 1380)
	scanner := h("203.0.113.99", scan, 20, 1460)
	crafted := h("203.0.113.120", bare, 18, 0)
	tuned := h("203.0.113.130", proxied, 13, 1460)
	v6desk := h("2001:db8:0:1::10", win11, 0, 1440)
	v6web := h("2001:db8:0:1::70", linux, 0, 1440)
	v6far := h("2001:db8:ff::20", linux, 12, 1440)
	v6tun := h("2001:db8:5::9", linux, 16, 1220)
	for _, x := range append(append(office, remote...), router, firewall, printer, nas, web, rdp, lab, cloudPrint, natWin, natLinux, natMac, dsl, vpn, scanner, crafted, tuned, v6desk, v6web, v6far, v6tun) {
		x.id = uint16(g.rng.IntN(60000)) //nolint:gosec // bounded
		x.boot = g.rng.Uint32() / 4
	}
	sec := func(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }
	rnd := func(lo, hi float64) time.Duration { return sec(lo + g.rng.Float64()*(hi-lo)) }

	// Office machines browsing out.
	for _, c := range office {
		for range 3 + g.rng.IntN(4) {
			s := remote[g.rng.IntN(len(remote))]
			g.conn(rnd(0, 170), c, s, 443, rnd(1, 6), 2+g.rng.IntN(5), false)
		}
	}
	// Office services.
	for range 4 {
		g.conn(rnd(5, 170), office[g.rng.IntN(5)], printer, 9100, rnd(1, 3), 2, false)
		g.conn(rnd(5, 170), office[g.rng.IntN(len(office))], nas, 445, rnd(2, 8), 4, false)
	}
	g.conn(rnd(10, 60), office[8], router, 22, rnd(3, 6), 4, false)
	g.conn(rnd(60, 120), office[8], router, 23, 0, 0, true)
	g.conn(rnd(20, 40), printer, cloudPrint, 443, rnd(1, 3), 2, false)
	g.conn(rnd(100, 140), printer, cloudPrint, 443, rnd(1, 3), 2, false)
	for range 3 {
		g.conn(rnd(0, 170), firewall, remote[g.rng.IntN(len(remote))], 443, rnd(2, 5), 3, false)
		g.conn(rnd(0, 170), lab, remote[0], 8883, rnd(2, 6), 3, false)
	}
	// The internet coming in.
	for _, c := range []*host{natWin, natLinux, natMac, natWin, natLinux, dsl, dsl, tuned} {
		g.conn(rnd(0, 170), c, web, 443, rnd(1, 5), 2+g.rng.IntN(4), false)
	}
	g.conn(rnd(10, 80), vpn, rdp, 3389, rnd(10, 30), 10, false)
	g.conn(rnd(90, 150), vpn, rdp, 3389, rnd(5, 15), 6, false)
	g.conn(rnd(30, 50), dsl, web, 22, rnd(4, 8), 5, false)
	// IPv6.
	for range 3 {
		g.conn(rnd(0, 170), v6desk, v6far, 443, rnd(1, 4), 3, false)
		g.conn(rnd(0, 170), v6tun, v6web, 443, rnd(1, 4), 3, false)
	}
	// A port scan of the web server, and a few crafted probes.
	open := map[uint16]bool{22: true, 80: true, 443: true}
	ports := []uint16{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1723, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9000, 9200, 11211, 27017, 50000}
	begin := rnd(60, 70)
	for i, p := range ports {
		g.probe(begin+time.Duration(i)*137*time.Millisecond, scanner, web, p, open[p])
	}
	for i, p := range []uint16{80, 443, 8080, 22, 3389} {
		g.probe(sec(120)+time.Duration(i)*900*time.Millisecond, crafted, web, p, open[p])
	}

	sort.SliceStable(g.frames, func(i, j int) bool { return g.frames[i].At < g.frames[j].At })
	return g.frames
}

// WritePcap writes the demo capture as a classic pcap file and returns the
// number of frames.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkEthernet)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.Write(Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a clock running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet})
	}
}
