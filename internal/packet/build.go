package packet

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

// Segment describes a TCP segment to build, for tests and the demo capture.
type Segment struct {
	Src, Dst netip.AddrPort
	TTL      uint8
	TOS      uint8
	ID       uint16
	DF       bool
	// IPOpts are raw IPv4 options, padded to four bytes by Build.
	IPOpts    []byte
	FlowLabel uint32
	Seq, Ack  uint32
	Flags     Flags
	Reserved  uint8
	Window    uint16
	Urgent    uint16
	// Opts are the encoded TCP options; see Options.
	Opts       []byte
	PayloadLen int
}

// OptValues fills the options named in a layout.
type OptValues struct {
	MSS          uint16
	WScale       uint8
	TSval, TSecr uint32
}

// Options encodes a layout such as "M,N,W,N,N,S,T,E" with the given
// values: M is MSS, N is no-op, W window scale, S SACK permitted, T
// timestamps and E end of list. The result is padded with zeros to a
// multiple of four bytes.
func Options(layout string, v OptValues) ([]byte, error) {
	var b []byte
	if layout != "" {
		for _, k := range strings.Split(layout, ",") {
			switch k {
			case "M":
				b = append(b, OptMSS, 4, byte(v.MSS>>8), byte(v.MSS))
			case "N":
				b = append(b, OptNOP)
			case "W":
				b = append(b, OptWScale, 3, v.WScale)
			case "S":
				b = append(b, OptSACKOK, 2)
			case "T":
				b = append(b, OptTimestamp, 10)
				b = binary.BigEndian.AppendUint32(b, v.TSval)
				b = binary.BigEndian.AppendUint32(b, v.TSecr)
			case "E":
				b = append(b, OptEOL)
			default:
				return nil, fmt.Errorf("unknown option %q in layout %q", k, layout)
			}
		}
	}
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	if len(b) > 40 {
		return nil, fmt.Errorf("layout %q needs %d bytes, more than 40", layout, len(b))
	}
	return b, nil
}

// Build returns an Ethernet frame carrying s over IPv4 or IPv6, with valid
// checksums and a zero-filled payload.
func Build(s Segment) []byte {
	opts := s.Opts
	for len(opts)%4 != 0 {
		opts = append(opts, 0)
	}
	tcpLen := 20 + len(opts)
	v6 := s.Src.Addr().Is6() && !s.Src.Addr().Is4In6()
	ipOpts := s.IPOpts
	for len(ipOpts)%4 != 0 {
		ipOpts = append(ipOpts, 0)
	}
	ipLen := 20 + len(ipOpts)
	etherType := uint16(0x0800)
	if v6 {
		ipLen, etherType = 40, 0x86dd
	}
	frame := make([]byte, 14+ipLen+tcpLen+s.PayloadLen)
	// Locally administered MACs.
	copy(frame[0:6], []byte{0x02, 0, 0, 0, 0, 0x02})
	copy(frame[6:12], []byte{0x02, 0, 0, 0, 0, 0x01})
	binary.BigEndian.PutUint16(frame[12:], etherType)
	ip := frame[14:]
	tcp := ip[ipLen:]
	binary.BigEndian.PutUint16(tcp[0:], s.Src.Port())
	binary.BigEndian.PutUint16(tcp[2:], s.Dst.Port())
	binary.BigEndian.PutUint32(tcp[4:], s.Seq)
	binary.BigEndian.PutUint32(tcp[8:], s.Ack)
	tcp[12] = byte(tcpLen/4)<<4 | s.Reserved&0x0f
	tcp[13] = byte(s.Flags)
	binary.BigEndian.PutUint16(tcp[14:], s.Window)
	binary.BigEndian.PutUint16(tcp[18:], s.Urgent)
	copy(tcp[20:], opts)
	segLen := tcpLen + s.PayloadLen
	src, dst := s.Src.Addr().AsSlice(), s.Dst.Addr().AsSlice()
	if v6 {
		binary.BigEndian.PutUint32(ip[0:], 6<<28|uint32(s.TOS)<<20|s.FlowLabel&0xfffff)
		binary.BigEndian.PutUint16(ip[4:], uint16(segLen)) //nolint:gosec // small segments
		ip[6] = 6
		ip[7] = s.TTL
		copy(ip[8:24], src)
		copy(ip[24:40], dst)
	} else {
		ip[0] = 0x40 | byte(ipLen/4)
		ip[1] = s.TOS
		binary.BigEndian.PutUint16(ip[2:], uint16(ipLen+segLen)) //nolint:gosec // small segments
		binary.BigEndian.PutUint16(ip[4:], s.ID)
		if s.DF {
			binary.BigEndian.PutUint16(ip[6:], 0x4000)
		}
		ip[8] = s.TTL
		ip[9] = 6
		copy(ip[12:16], src)
		copy(ip[16:20], dst)
		copy(ip[20:], ipOpts)
		binary.BigEndian.PutUint16(ip[10:], checksum(0, ip[:ipLen]))
	}
	sum := pseudo(src, dst, segLen)
	binary.BigEndian.PutUint16(tcp[16:], checksum(sum, tcp[:tcpLen]))
	return frame
}

func pseudo(src, dst []byte, segLen int) uint32 {
	var sum uint32
	for _, a := range [][]byte{src, dst} {
		for i := 0; i+1 < len(a); i += 2 {
			sum += uint32(a[i])<<8 | uint32(a[i+1])
		}
	}
	sum += 6
	sum += uint32(segLen) //nolint:gosec // small segments
	return sum
}

// checksum is the Internet checksum of b, starting from a partial sum.
func checksum(sum uint32, b []byte) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum) //nolint:gosec // folded to 16 bits above
}
