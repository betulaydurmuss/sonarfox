// Package fingerprint turns the opening packets of a TCP connection into a
// short, readable description of the stack that sent them.
//
// Only two packets carry a stack's defaults untouched by the application:
// the SYN that opens a connection and the SYN+ACK that answers it. From
// either one this package takes the initial TTL (and so the distance in
// hops), the maximum segment size, the window and how it relates to the
// MSS, the window scale, the exact order of TCP options and a set of
// quirks such as the don't-fragment bit or a non-zero IP ID.
//
// A fingerprint prints as one line, for example
//
//	syn v4 ttl=64 hops=2 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+
//
// and Parse reads that line back.
package fingerprint

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/sonarfox/internal/packet"
)

// Kind says which opening packet a fingerprint came from.
type Kind string

// Kinds of fingerprints.
const (
	SYN    Kind = "syn"
	SYNACK Kind = "synack"
)

// ErrNotOpening marks a packet that is neither a SYN nor a SYN+ACK.
var ErrNotOpening = errors.New("not a SYN or SYN+ACK")

// Fingerprint describes one opening packet.
type Fingerprint struct {
	Kind    Kind `json:"kind"`
	Version int  `json:"version"`
	// TTL is what the packet carried; InitTTL is the default it most
	// likely started from and Hops the difference.
	TTL     int `json:"ttl"`
	InitTTL int `json:"initTTL"`
	Hops    int `json:"hops"`
	IPOpts  int `json:"ipOpts"`
	MSS     int `json:"mss"` // -1 when absent
	Window  int `json:"window"`
	// WinRule is the window written as a multiple of the MSS or of the
	// MTU when it is one, and as a plain number otherwise.
	WinRule string `json:"winRule"`
	WScale  int    `json:"wscale"` // -1 when absent
	// Layout is the option order, such as "M,N,W,N,N,S"; see Letters.
	Layout string   `json:"layout"`
	Quirks []string `json:"quirks"`
}

// Letters name TCP options in a layout. Other kinds print as their
// number, such as "?30".
var Letters = map[uint8]string{
	packet.OptEOL:       "E",
	packet.OptNOP:       "N",
	packet.OptMSS:       "M",
	packet.OptWScale:    "W",
	packet.OptSACKOK:    "S",
	packet.OptSACK:      "K",
	packet.OptTimestamp: "T",
}

// QuirkOrder is every quirk in the order fingerprints list them, with what
// each one means.
var QuirkOrder = []struct{ Name, Meaning string }{
	{"df", "the don't-fragment bit is set"},
	{"id+", "the IP ID is not zero although don't-fragment is set"},
	{"id-", "the IP ID is zero although don't-fragment is not set"},
	{"ecn", "explicit congestion notification is offered"},
	{"0+", "a reserved TCP header bit is set"},
	{"flow", "the IPv6 flow label is set"},
	{"seq-", "the sequence number is zero"},
	{"ack+", "a SYN carries an acknowledgement number"},
	{"ack-", "a SYN+ACK acknowledges zero"},
	{"uptr+", "an urgent pointer without the URG flag"},
	{"urgf+", "the URG flag is set"},
	{"pushf+", "the PSH flag is set"},
	{"ts1-", "the own timestamp is zero"},
	{"ts2+", "a SYN echoes a timestamp it cannot have seen"},
	{"opt+", "bytes after the end-of-options marker"},
	{"exws", "a window scale above 14"},
	{"bad", "the options are malformed"},
	{"data", "the packet carries data"},
}

var quirkRank = func() map[string]int {
	m := map[string]int{}
	for i, q := range QuirkOrder {
		m[q.Name] = i
	}
	return m
}()

// InitialTTL returns the common default a host most likely started from
// when ttl arrives.
func InitialTTL(ttl int) int {
	for _, d := range []int{32, 64, 128} {
		if ttl <= d {
			return d
		}
	}
	return 255
}

// From returns the fingerprint of a SYN or SYN+ACK.
func From(p packet.Packet) (Fingerprint, error) {
	t := p.TCP
	var f Fingerprint
	switch {
	case t.Flags.Has(packet.SYN|packet.ACK) && !t.Flags.Has(packet.RST):
		f.Kind = SYNACK
	case t.Flags.Has(packet.SYN) && !t.Flags.Has(packet.RST):
		f.Kind = SYN
	default:
		return Fingerprint{}, ErrNotOpening
	}
	f.Version = p.IP.Version
	f.TTL = int(p.IP.TTL)
	f.InitTTL = InitialTTL(f.TTL)
	f.Hops = f.InitTTL - f.TTL
	f.IPOpts = p.IP.OptLen
	f.MSS = t.MSS
	f.Window = int(t.Window)
	f.WinRule = winRule(f.Window, f.MSS, f.Version)
	f.WScale = t.WScale
	letters := make([]string, len(t.Layout))
	for i, k := range t.Layout {
		letters[i] = letter(k)
	}
	f.Layout = strings.Join(letters, ",")
	f.Quirks = quirks(p, f.Kind)
	return f, nil
}

func letter(k uint8) string {
	if l, ok := Letters[k]; ok {
		return l
	}
	return "?" + strconv.Itoa(int(k))
}

// winRule writes a window as mss*N or mtu*N when it is an exact multiple.
func winRule(win, mss, version int) string {
	if win > 0 && mss > 0 {
		if win%mss == 0 {
			return "mss*" + strconv.Itoa(win/mss)
		}
		hdr := 40
		if version == 6 {
			hdr = 60
		}
		if mtu := mss + hdr; win%mtu == 0 {
			return "mtu*" + strconv.Itoa(win/mtu)
		}
	}
	return strconv.Itoa(win)
}

func quirks(p packet.Packet, kind Kind) []string {
	ip, t := p.IP, p.TCP
	var q []string
	add := func(name string, on bool) {
		if on {
			q = append(q, name)
		}
	}
	if ip.Version == 4 {
		add("df", ip.DF)
		add("id+", ip.DF && ip.ID != 0)
		add("id-", !ip.DF && ip.ID == 0)
	}
	ecn := ip.TOS&0x03 != 0
	if kind == SYN {
		ecn = ecn || t.Flags.Has(packet.ECE|packet.CWR)
	} else {
		ecn = ecn || t.Flags.Has(packet.ECE)
	}
	add("ecn", ecn)
	add("0+", t.Reserved != 0)
	add("flow", ip.Version == 6 && ip.FlowLabel != 0)
	add("seq-", t.Seq == 0)
	add("ack+", kind == SYN && t.Ack != 0)
	add("ack-", kind == SYNACK && t.Ack == 0)
	add("uptr+", t.Urgent != 0 && !t.Flags.Has(packet.URG))
	add("urgf+", t.Flags.Has(packet.URG))
	add("pushf+", t.Flags.Has(packet.PSH))
	add("ts1-", t.HasTS && t.TSval == 0)
	add("ts2+", kind == SYN && t.HasTS && t.TSecr != 0)
	add("opt+", t.AfterEOL > 0)
	add("exws", t.WScale > 14)
	add("bad", t.BadOpts)
	add("data", p.PayloadLen > 0)
	return q
}

// String prints the fingerprint as one line; Parse reads it back.
func (f Fingerprint) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s v%d ttl=%d", f.Kind, f.Version, f.InitTTL)
	if f.Hops > 0 {
		fmt.Fprintf(&b, " hops=%d", f.Hops)
	}
	if f.IPOpts > 0 {
		fmt.Fprintf(&b, " ipopt=%d", f.IPOpts)
	}
	b.WriteString(" mss=")
	b.WriteString(optInt(f.MSS))
	fmt.Fprintf(&b, " win=%s ws=%s opts=%s quirks=%s", f.WinRule, optInt(f.WScale), dash(f.Layout), dash(strings.Join(f.Quirks, ",")))
	return b.String()
}

func optInt(n int) string {
	if n < 0 {
		return "-"
	}
	return strconv.Itoa(n)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// Parse reads a fingerprint written by String. The window may be given
// as a rule or a number; a rule is turned back into a number through the
// MSS when it can be.
func Parse(s string) (Fingerprint, error) {
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return Fingerprint{}, fmt.Errorf("fingerprint %q: want a kind, a version and key=value fields", s)
	}
	var f Fingerprint
	switch Kind(fields[0]) {
	case SYN, SYNACK:
		f.Kind = Kind(fields[0])
	default:
		return Fingerprint{}, fmt.Errorf("fingerprint %q: kind must be syn or synack", s)
	}
	switch fields[1] {
	case "v4":
		f.Version = 4
	case "v6":
		f.Version = 6
	default:
		return Fingerprint{}, fmt.Errorf("fingerprint %q: version must be v4 or v6", s)
	}
	f.MSS, f.WScale, f.InitTTL = -1, -1, -1
	seen := map[string]bool{}
	for _, kv := range fields[2:] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || seen[k] {
			return Fingerprint{}, fmt.Errorf("fingerprint %q: bad or repeated field %q", s, kv)
		}
		seen[k] = true
		var err error
		switch k {
		case "ttl":
			f.InitTTL, err = number(v, 1, 255)
		case "hops":
			f.Hops, err = number(v, 0, 254)
		case "ipopt":
			f.IPOpts, err = number(v, 0, 40)
		case "mss":
			f.MSS, err = optNumber(v, 65535)
		case "win":
			f.WinRule = v
		case "ws":
			f.WScale, err = optNumber(v, 255)
		case "opts":
			f.Layout, err = layout(v)
		case "quirks":
			f.Quirks, err = quirkList(v)
		default:
			err = fmt.Errorf("unknown field %q", k)
		}
		if err != nil {
			return Fingerprint{}, fmt.Errorf("fingerprint %q: %s: %w", s, k, err)
		}
	}
	if f.InitTTL < 0 || f.WinRule == "" {
		return Fingerprint{}, fmt.Errorf("fingerprint %q: ttl and win are required", s)
	}
	f.InitTTL = InitialTTL(f.InitTTL)
	f.TTL = max(f.InitTTL-f.Hops, 1)
	f.Hops = f.InitTTL - f.TTL
	w, err := windowFromRule(f.WinRule, f.MSS, f.Version)
	if err != nil {
		return Fingerprint{}, fmt.Errorf("fingerprint %q: win: %w", s, err)
	}
	f.Window = w
	f.WinRule = winRule(w, f.MSS, f.Version)
	return f, nil
}

func number(v string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%q is not a number from %d to %d", v, lo, hi)
	}
	return n, nil
}

func optNumber(v string, hi int) (int, error) {
	if v == "-" {
		return -1, nil
	}
	return number(v, 0, hi)
}

// windowFromRule turns "mss*44", "mtu*4" or "64240" into a window size.
func windowFromRule(rule string, mss, version int) (int, error) {
	base := 0
	n := rule
	switch {
	case strings.HasPrefix(rule, "mss*"):
		base, n = mss, rule[4:]
	case strings.HasPrefix(rule, "mtu*"):
		base, n = mss+40, rule[4:]
		if version == 6 {
			base = mss + 60
		}
	}
	v, err := number(n, 0, 65535)
	if err != nil {
		return 0, err
	}
	if n != rule && mss <= 0 {
		return 0, errors.New("a window rule needs an mss")
	}
	if base > 0 {
		v *= base
	}
	if v > 65535 {
		return 0, fmt.Errorf("%s is %d, more than 65535", rule, v)
	}
	return v, nil
}

// ParseLayout checks a layout such as "M,N,W" and returns it unchanged;
// "-" and "" mean no options.
func ParseLayout(v string) (string, error) { return layout(v) }

func layout(v string) (string, error) {
	if v == "-" || v == "" {
		return "", nil
	}
	known := map[string]bool{}
	for _, l := range Letters {
		known[l] = true
	}
	for _, p := range strings.Split(v, ",") {
		if known[p] {
			continue
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(p, "?")); err == nil && strings.HasPrefix(p, "?") && n >= 0 && n < 256 {
			continue
		}
		return "", fmt.Errorf("unknown option %q", p)
	}
	return v, nil
}

// ParseQuirks reads a comma-separated quirk list into the canonical
// order; "-" and "" mean none.
func ParseQuirks(v string) ([]string, error) { return quirkList(v) }

func quirkList(v string) ([]string, error) {
	if v == "-" || v == "" {
		return nil, nil
	}
	parts := strings.Split(v, ",")
	for _, p := range parts {
		if _, ok := quirkRank[p]; !ok {
			return nil, fmt.Errorf("unknown quirk %q", p)
		}
	}
	slices.SortFunc(parts, func(a, b string) int { return quirkRank[a] - quirkRank[b] })
	return slices.Compact(parts), nil
}

// Link is a guess at the path a host sits behind, from its MSS.
type Link struct {
	MTU  int    `json:"mtu"`
	Name string `json:"name"`
}

var links = []struct {
	mtu  int
	name string
}{
	{65535, "loopback"},
	{65536, "loopback"},
	{16436, "loopback"},
	{9000, "jumbo frames"},
	{1500, "Ethernet or Wi-Fi"},
	{1492, "PPPoE (DSL)"},
	{1480, "IP-in-IP or 6in4 tunnel"},
	{1476, "GRE tunnel"},
	{1450, "VXLAN overlay"},
	{1440, "IPsec or L2TP"},
	{1420, "WireGuard"},
	{1400, "VPN or tunnel"},
	{1280, "IPv6 minimum, likely a tunnel"},
	{576, "minimum-size path"},
}

// LinkFor guesses the link from an MSS. It returns the zero Link when the
// MSS is absent.
func LinkFor(mss, version int) Link {
	if mss <= 0 {
		return Link{}
	}
	hdr := 40
	if version == 6 {
		hdr = 60
	}
	mtu := mss + hdr
	for _, l := range links {
		if l.mtu == mtu {
			return Link{MTU: mtu, Name: l.name}
		}
	}
	return Link{MTU: mtu, Name: "unusual MTU"}
}
