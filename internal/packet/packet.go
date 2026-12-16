// Package packet decodes the IP and TCP header fields that tell operating
// systems apart: TTL, the don't-fragment bit and IP ID, IP options, the
// TCP window, the exact order of TCP options and the odd bits some stacks
// leave set. Frames that do not carry TCP over IPv4 or IPv6 are reported
// as ErrNotTCP and skipped.
package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/betulaydurmuss/sonarfox/internal/pcap"
)

// Errors callers count rather than fail on.
var (
	// ErrNotTCP marks a frame that carries something other than TCP, or a
	// later IP fragment.
	ErrNotTCP = errors.New("not a TCP segment")
	// ErrShort marks a frame cut off before the end of the TCP header.
	ErrShort = errors.New("frame too short")
	// ErrLink marks a link type this package does not decode.
	ErrLink = errors.New("unsupported link type")
)

// Flags are the TCP control bits.
type Flags uint8

// TCP flags.
const (
	FIN Flags = 1 << iota
	SYN
	RST
	PSH
	ACK
	URG
	ECE
	CWR
)

// Has reports whether every bit of f2 is set.
func (f Flags) Has(f2 Flags) bool { return f&f2 == f2 }

func (f Flags) String() string {
	names := []string{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"}
	var parts []string
	for i, n := range names {
		if f&(1<<i) != 0 {
			parts = append(parts, n)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

// TCP option kinds.
const (
	OptEOL       = 0
	OptNOP       = 1
	OptMSS       = 2
	OptWScale    = 3
	OptSACKOK    = 4
	OptSACK      = 5
	OptTimestamp = 8
)

// IP holds the network layer fields.
type IP struct {
	Version  int
	Src, Dst netip.Addr
	// TTL is the IPv4 time to live or the IPv6 hop limit.
	TTL uint8
	// TOS is the IPv4 type of service or the IPv6 traffic class; its low
	// two bits are the ECN field.
	TOS uint8
	// ID, DF and MF exist only for IPv4.
	ID     uint16
	DF, MF bool
	// OptLen is the length of IPv4 options or of IPv6 extension headers.
	OptLen    int
	FlowLabel uint32
}

// TCP holds the transport layer fields.
type TCP struct {
	SrcPort, DstPort uint16
	Seq, Ack         uint32
	Flags            Flags
	// Reserved holds the four bits between the data offset and the flags.
	Reserved uint8
	Window   uint16
	Urgent   uint16
	// Layout is every option kind in the order it appeared, NOP and EOL
	// included.
	Layout []uint8
	MSS    int // -1 when absent
	WScale int // -1 when absent
	SACKOK bool
	HasTS  bool
	TSval  uint32
	TSecr  uint32
	// AfterEOL counts non-zero bytes after the end-of-list option.
	AfterEOL int
	// BadOpts is set when an option runs past the header.
	BadOpts bool
	// OptsCut is set when the capture kept the header but not its options.
	OptsCut bool
}

// Packet is one decoded TCP segment.
type Packet struct {
	IP  IP
	TCP TCP
	// PayloadLen is the TCP payload size the IP header implies, which is
	// right even when the capture kept only the first bytes of the frame.
	PayloadLen int
}

// Decode reads one frame of the given link type.
func Decode(link pcap.LinkType, b []byte) (Packet, error) {
	var ip []byte
	switch link {
	case pcap.LinkEthernet:
		if len(b) < 14 {
			return Packet{}, ErrShort
		}
		et := binary.BigEndian.Uint16(b[12:14])
		b = b[14:]
		// 802.1Q, 802.1ad and the old QinQ tag type may be stacked.
		for et == 0x8100 || et == 0x88a8 || et == 0x9100 {
			if len(b) < 4 {
				return Packet{}, ErrShort
			}
			et = binary.BigEndian.Uint16(b[2:4])
			b = b[4:]
		}
		if et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b
	case pcap.LinkNull, pcap.LinkLoop:
		// A 4-byte address family in host (null) or network (loop) order;
		// the IP version nibble says the same thing more reliably.
		if len(b) < 4 {
			return Packet{}, ErrShort
		}
		ip = b[4:]
	case pcap.LinkRaw, pcap.LinkIPv4, pcap.LinkIPv6:
		ip = b
	case pcap.LinkLinuxSLL:
		if len(b) < 16 {
			return Packet{}, ErrShort
		}
		if et := binary.BigEndian.Uint16(b[14:16]); et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b[16:]
	case pcap.LinkSLL2:
		if len(b) < 20 {
			return Packet{}, ErrShort
		}
		if et := binary.BigEndian.Uint16(b[0:2]); et != 0x0800 && et != 0x86dd {
			return Packet{}, ErrNotTCP
		}
		ip = b[20:]
	default:
		return Packet{}, fmt.Errorf("%w: %s", ErrLink, link)
	}
	if len(ip) < 1 {
		return Packet{}, ErrShort
	}
	switch ip[0] >> 4 {
	case 4:
		return decodeIPv4(ip)
	case 6:
		return decodeIPv6(ip)
	}
	return Packet{}, ErrNotTCP
}

func decodeIPv4(b []byte) (Packet, error) {
	if len(b) < 20 {
		return Packet{}, ErrShort
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return Packet{}, ErrShort
	}
	if b[9] != 6 {
		return Packet{}, ErrNotTCP
	}
	frag := binary.BigEndian.Uint16(b[6:8])
	if frag&0x1fff != 0 {
		return Packet{}, ErrNotTCP
	}
	var p Packet
	p.IP = IP{
		Version: 4,
		Src:     netip.AddrFrom4([4]byte(b[12:16])),
		Dst:     netip.AddrFrom4([4]byte(b[16:20])),
		TTL:     b[8],
		TOS:     b[1],
		ID:      binary.BigEndian.Uint16(b[4:6]),
		DF:      frag&0x4000 != 0,
		MF:      frag&0x2000 != 0,
		OptLen:  ihl - 20,
	}
	total := int(binary.BigEndian.Uint16(b[2:4]))
	// TSO captures report a total length of zero; fall back to the frame.
	if total == 0 {
		total = len(b)
	}
	if total < ihl {
		return Packet{}, ErrShort
	}
	return p, decodeTCP(&p, b[ihl:], total-ihl)
}

func decodeIPv6(b []byte) (Packet, error) {
	if len(b) < 40 {
		return Packet{}, ErrShort
	}
	var p Packet
	head := binary.BigEndian.Uint32(b[0:4])
	p.IP = IP{
		Version:   6,
		Src:       netip.AddrFrom16([16]byte(b[8:24])),
		Dst:       netip.AddrFrom16([16]byte(b[24:40])),
		TTL:       b[7],
		TOS:       uint8(head >> 20), //nolint:gosec // eight bits of traffic class
		FlowLabel: head & 0xfffff,
	}
	payload := int(binary.BigEndian.Uint16(b[4:6]))
	next := b[6]
	rest := b[40:]
	if payload == 0 {
		// Jumbograms and TSO captures; use what was captured.
		payload = len(rest)
	}
	for {
		switch next {
		case 6:
			return p, decodeTCP(&p, rest, payload)
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(rest) < 8 {
				return Packet{}, ErrShort
			}
			n := (int(rest[1]) + 1) * 8
			if len(rest) < n || payload < n {
				return Packet{}, ErrShort
			}
			p.IP.OptLen += n
			next, rest, payload = rest[0], rest[n:], payload-n
		case 44: // fragment
			if len(rest) < 8 {
				return Packet{}, ErrShort
			}
			if binary.BigEndian.Uint16(rest[2:4])&0xfff8 != 0 {
				return Packet{}, ErrNotTCP
			}
			p.IP.OptLen += 8
			next, rest, payload = rest[0], rest[8:], payload-8
		default:
			return Packet{}, ErrNotTCP
		}
	}
}

// decodeTCP fills p.TCP from b; segLen is the TCP header plus payload size
// the IP layer reports.
func decodeTCP(p *Packet, b []byte, segLen int) error {
	if len(b) < 20 {
		return ErrShort
	}
	t := &p.TCP
	t.SrcPort = binary.BigEndian.Uint16(b[0:2])
	t.DstPort = binary.BigEndian.Uint16(b[2:4])
	t.Seq = binary.BigEndian.Uint32(b[4:8])
	t.Ack = binary.BigEndian.Uint32(b[8:12])
	off := int(b[12]>>4) * 4
	t.Reserved = b[12] & 0x0f
	t.Flags = Flags(b[13])
	t.Window = binary.BigEndian.Uint16(b[14:16])
	t.Urgent = binary.BigEndian.Uint16(b[18:20])
	t.MSS, t.WScale = -1, -1
	if off < 20 {
		return fmt.Errorf("%w: data offset %d", ErrShort, off)
	}
	if len(b) < off {
		// The snap length cut the options; the fixed header still counts.
		t.OptsCut = off > 20
		p.PayloadLen = max(segLen-off, 0)
		return nil
	}
	parseOptions(t, b[20:off])
	p.PayloadLen = max(segLen-off, 0)
	return nil
}

func parseOptions(t *TCP, b []byte) {
	for len(b) > 0 {
		kind := b[0]
		t.Layout = append(t.Layout, kind)
		switch kind {
		case OptEOL:
			for _, c := range b[1:] {
				if c != 0 {
					t.AfterEOL++
				}
			}
			return
		case OptNOP:
			b = b[1:]
			continue
		}
		if len(b) < 2 {
			t.BadOpts = true
			return
		}
		l := int(b[1])
		if l < 2 || l > len(b) {
			t.BadOpts = true
			return
		}
		v := b[2:l]
		switch {
		case kind == OptMSS && len(v) == 2:
			t.MSS = int(binary.BigEndian.Uint16(v))
		case kind == OptWScale && len(v) == 1:
			t.WScale = int(v[0])
		case kind == OptSACKOK:
			t.SACKOK = true
		case kind == OptTimestamp && len(v) == 8:
			t.HasTS = true
			t.TSval = binary.BigEndian.Uint32(v[0:4])
			t.TSecr = binary.BigEndian.Uint32(v[4:8])
		}
		b = b[l:]
	}
}
