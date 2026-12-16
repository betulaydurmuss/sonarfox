// Package inventory keeps what a capture says about each host: the
// fingerprints of the opening packets it sent, what the signatures make of
// them, how far away it is, what link it sits behind, how fast its TCP
// timestamp clock ticks and anything odd, such as several systems sharing
// one address or a host probing ports.
package inventory

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/sonarfox/internal/fingerprint"
	"github.com/betulaydurmuss/sonarfox/internal/packet"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

// Limits that keep memory bounded on large or hostile captures.
const (
	DefaultMaxHosts = 50000
	maxSightings    = 32
	maxClockFlows   = 64
	maxTargets      = 1024
	maxPorts        = 64
)

// Stats count what went into a tracker.
type Stats struct {
	Frames     int       `json:"frames"`
	TCP        int       `json:"tcp"`
	SYN        int       `json:"syn"`
	SYNACK     int       `json:"synack"`
	NotTCP     int       `json:"notTCP"`
	Broken     int       `json:"broken"`
	Hosts      int       `json:"hosts"`
	Dropped    int       `json:"droppedHosts"`
	First      time.Time `json:"first"`
	Last       time.Time `json:"last"`
	Signatures int       `json:"signatures"`
}

// Sighting is one distinct fingerprint a host sent, with how often.
type Sighting struct {
	Key    string                  `json:"key"`
	FP     fingerprint.Fingerprint `json:"fp"`
	Count  int                     `json:"count"`
	First  time.Time               `json:"first"`
	Last   time.Time               `json:"last"`
	Peer   string                  `json:"peer"`
	Port   uint16                  `json:"port"`
	Result sigdb.Result            `json:"result"`
}

// Guess is the tracker's best answer for a host.
type Guess struct {
	Name    string           `json:"name"`
	Family  string           `json:"family"`
	Verdict string           `json:"verdict"`
	Score   int              `json:"score"`
	From    fingerprint.Kind `json:"from"`
	Hops    int              `json:"hops"`
	Version int              `json:"version"`
	Link    fingerprint.Link `json:"link"`
}

// Clock is what the TCP timestamps of a host say about its timer.
type Clock struct {
	// Rate is the measured ticks per second, Hz the common rate it is
	// close to, or 0 when it is near none of them.
	Rate  float64 `json:"rate"`
	Hz    int     `json:"hz"`
	Flows int     `json:"flows"`
	// Uptime is the last timestamp divided by Hz. It is only the time since
	// boot when the stack does not offset timestamps per connection.
	Uptime time.Duration `json:"uptime"`
}

// Note levels.
const (
	Info = "info"
	Warn = "warn"
	Bad  = "bad"
)

// Note is something worth pointing out about a host.
type Note struct {
	Level string `json:"level"`
	Code  string `json:"code"`
	Text  string `json:"text"`
}

// PortCount is a port and how often it was used.
type PortCount struct {
	Port  uint16 `json:"port"`
	Count int    `json:"count"`
}

// Host is everything known about one address.
type Host struct {
	Addr      netip.Addr  `json:"addr"`
	First     time.Time   `json:"first"`
	Last      time.Time   `json:"last"`
	Packets   int         `json:"packets"`
	SYNs      int         `json:"syns"`
	SYNACKs   int         `json:"synacks"`
	Targets   int         `json:"targets"`
	Listening []PortCount `json:"listening"`
	Sightings []*Sighting `json:"sightings"`
	Guess     Guess       `json:"guess"`
	Clock     Clock       `json:"clock"`
	Notes     []Note      `json:"notes"`

	targets map[netip.AddrPort]struct{}
	listen  map[uint16]int
	clocks  map[[2]netip.AddrPort]*clockFlow
	lastTS  uint32
}

type clockFlow struct {
	t0, t1   time.Time
	ts0, ts1 uint32
}

// Tracker builds the inventory packet by packet. It is not safe for
// concurrent use.
type Tracker struct {
	db       *sigdb.DB
	maxHosts int
	hosts    map[netip.Addr]*Host
	results  map[string]sigdb.Result
	stats    Stats
}

// New returns a tracker matching against db. maxHosts of zero means
// DefaultMaxHosts.
func New(db *sigdb.DB, maxHosts int) *Tracker {
	if maxHosts <= 0 {
		maxHosts = DefaultMaxHosts
	}
	_, sigs := db.Count()
	return &Tracker{
		db: db, maxHosts: maxHosts,
		hosts:   map[netip.Addr]*Host{},
		results: map[string]sigdb.Result{},
		stats:   Stats{Signatures: sigs},
	}
}

// Skip counts a frame that did not decode.
func (t *Tracker) Skip(at time.Time, err error) {
	t.stats.Frames++
	t.seen(at)
	if errors.Is(err, packet.ErrNotTCP) || errors.Is(err, packet.ErrLink) {
		t.stats.NotTCP++
	} else {
		t.stats.Broken++
	}
}

func (t *Tracker) seen(at time.Time) {
	if t.stats.First.IsZero() || at.Before(t.stats.First) {
		t.stats.First = at
	}
	if at.After(t.stats.Last) {
		t.stats.Last = at
	}
}

// Feed adds one decoded packet seen at the given time.
func (t *Tracker) Feed(at time.Time, p packet.Packet) {
	t.stats.Frames++
	t.stats.TCP++
	t.seen(at)
	src := netip.AddrPortFrom(p.IP.Src, p.TCP.SrcPort)
	dst := netip.AddrPortFrom(p.IP.Dst, p.TCP.DstPort)
	f, err := fingerprint.From(p)
	h := t.hosts[p.IP.Src]
	if err != nil {
		// Later packets only feed the clock of hosts already known.
		if h != nil {
			h.touch(at)
			h.clock(at, p, src, dst)
		}
		return
	}
	if f.Kind == fingerprint.SYN {
		t.stats.SYN++
	} else {
		t.stats.SYNACK++
	}
	if h == nil {
		if len(t.hosts) >= t.maxHosts {
			t.stats.Dropped++
			return
		}
		h = &Host{Addr: p.IP.Src, First: at,
			targets: map[netip.AddrPort]struct{}{}, listen: map[uint16]int{}, clocks: map[[2]netip.AddrPort]*clockFlow{}}
		t.hosts[p.IP.Src] = h
		t.stats.Hosts = len(t.hosts)
	}
	h.touch(at)
	h.clock(at, p, src, dst)
	if f.Kind == fingerprint.SYN {
		h.SYNs++
		if len(h.targets) < maxTargets {
			h.targets[dst] = struct{}{}
		}
	} else {
		h.SYNACKs++
		if _, ok := h.listen[src.Port()]; ok || len(h.listen) < maxPorts {
			h.listen[src.Port()]++
		}
	}
	key := f.String()
	for _, s := range h.Sightings {
		if s.Key == key {
			s.Count++
			s.Last = at
			return
		}
	}
	if len(h.Sightings) >= maxSightings {
		return
	}
	res, ok := t.results[key]
	if !ok {
		res = t.db.Match(f)
		t.results[key] = res
	}
	h.Sightings = append(h.Sightings, &Sighting{Key: key, FP: f, Count: 1, First: at, Last: at, Peer: dst.String(), Port: src.Port(), Result: res})
}

func (h *Host) touch(at time.Time) {
	h.Packets++
	if at.Before(h.First) {
		h.First = at
	}
	if at.After(h.Last) {
		h.Last = at
	}
}

func (h *Host) clock(at time.Time, p packet.Packet, src, dst netip.AddrPort) {
	if !p.TCP.HasTS {
		return
	}
	k := [2]netip.AddrPort{src, dst}
	c := h.clocks[k]
	if c == nil {
		if len(h.clocks) >= maxClockFlows {
			return
		}
		c = &clockFlow{t0: at, ts0: p.TCP.TSval}
		h.clocks[k] = c
	}
	c.t1, c.ts1 = at, p.TCP.TSval
	h.lastTS = p.TCP.TSval
}

// Common timestamp clock rates.
var rates = []int{1, 10, 100, 250, 300, 1000}

func (h *Host) measureClock() Clock {
	var flows []float64
	for _, c := range h.clocks {
		dt := c.t1.Sub(c.t0).Seconds()
		if dt < 1 {
			continue
		}
		ticks := float64(c.ts1 - c.ts0) // wraps correctly in uint32
		if ticks <= 0 {
			continue
		}
		flows = append(flows, ticks/dt)
	}
	if len(flows) == 0 {
		return Clock{}
	}
	sort.Float64s(flows)
	rate := flows[len(flows)/2]
	c := Clock{Rate: rate, Flows: len(flows)}
	for _, r := range rates {
		if rate > float64(r)*0.9 && rate < float64(r)*1.1 {
			c.Hz = r
			c.Uptime = time.Duration(float64(h.lastTS) / float64(r) * float64(time.Second))
		}
	}
	return c
}

// Stats returns the counters.
func (t *Tracker) Stats() Stats { return t.stats }

// Hosts returns a copy of every host with its guess, clock and notes
// worked out, sorted by address.
func (t *Tracker) Hosts() []Host {
	out := make([]Host, 0, len(t.hosts))
	for _, h := range t.hosts {
		out = append(out, h.snapshot())
	}
	slices.SortFunc(out, func(a, b Host) int { return a.Addr.Compare(b.Addr) })
	return out
}

// Host returns one host.
func (t *Tracker) Host(addr netip.Addr) (Host, bool) {
	h, ok := t.hosts[addr]
	if !ok {
		return Host{}, false
	}
	return h.snapshot(), true
}

func (h *Host) snapshot() Host {
	c := *h
	c.targets, c.listen, c.clocks = nil, nil, nil
	c.Sightings = make([]*Sighting, len(h.Sightings))
	for i, s := range h.Sightings {
		cp := *s
		c.Sightings[i] = &cp
	}
	slices.SortStableFunc(c.Sightings, func(a, b *Sighting) int { return a.First.Compare(b.First) })
	c.Targets = len(h.targets)
	// Empty lists stay lists in JSON.
	c.Listening = []PortCount{}
	for p, n := range h.listen {
		c.Listening = append(c.Listening, PortCount{p, n})
	}
	slices.SortFunc(c.Listening, func(a, b PortCount) int { return cmp.Compare(a.Port, b.Port) })
	c.Guess = guess(c.Sightings)
	c.Clock = h.measureClock()
	c.Notes = notes(&c)
	return c
}

// guess picks the sighting the database is surest about; on a tie a SYN
// wins, then the one seen more often.
func guess(ss []*Sighting) Guess {
	var best *Sighting
	for _, s := range ss {
		if best == nil {
			best = s
			continue
		}
		a, b := s.Result.Best().Score, best.Result.Best().Score
		switch {
		case a != b:
			if a > b {
				best = s
			}
		case s.FP.Kind != best.FP.Kind:
			if s.FP.Kind == fingerprint.SYN {
				best = s
			}
		case s.Count > best.Count:
			best = s
		}
	}
	if best == nil {
		return Guess{Family: "unknown", Verdict: sigdb.Unknown}
	}
	g := Guess{
		Verdict: best.Result.Verdict, Score: best.Result.Best().Score, From: best.FP.Kind,
		Hops: best.FP.Hops, Version: best.FP.Version, Link: fingerprint.LinkFor(best.FP.MSS, best.FP.Version),
		Name: "Unknown system", Family: "unknown",
	}
	if g.Verdict != sigdb.Unknown {
		g.Name, g.Family = best.Result.Best().Name, best.Result.Best().Family
	}
	return g
}

func notes(h *Host) []Note {
	out := []Note{}
	add := func(level, code, format string, a ...any) {
		out = append(out, Note{level, code, fmt.Sprintf(format, a...)})
	}
	// Several stacks behind one address.
	type sys struct {
		family string
		hops   int
	}
	var systems []sys
	for _, s := range h.Sightings {
		if s.FP.Kind != fingerprint.SYN || s.Result.Verdict == sigdb.Unknown {
			continue
		}
		x := sys{s.Result.Best().Family, s.FP.Hops}
		if !slices.ContainsFunc(systems, func(y sys) bool {
			return y.family == x.family && y.hops-x.hops <= 1 && x.hops-y.hops <= 1
		}) {
			systems = append(systems, x)
		}
	}
	if len(systems) > 1 {
		parts := make([]string, len(systems))
		for i, s := range systems {
			parts[i] = fmt.Sprintf("%s at %d hops", sigdb.FamilyLabel(s.family), s.hops)
		}
		add(Warn, "shared", "%d systems seem to share this address, which points at NAT or a proxy: %s.", len(systems), strings.Join(parts, ", "))
	}
	if h.Guess.Family == "scanner" {
		add(Bad, "crafted", "The opening packets look hand-made rather than sent by an operating system: %s.", strings.ToLower(h.Guess.Name))
	}
	if h.Targets >= 16 && h.SYNACKs == 0 {
		add(Bad, "probing", "Sent SYNs to %d different host and port pairs.", h.Targets)
	}
	switch h.Guess.Verdict {
	case sigdb.Unknown:
		add(Info, "unknown", "No signature fits. The fingerprint can be turned into one on the Fingerprints page.")
	case sigdb.Fuzzy:
		for _, s := range h.Sightings {
			b := s.Result.Best()
			if s.Result.Verdict != sigdb.Fuzzy || b.Name != h.Guess.Name {
				continue
			}
			for _, c := range b.Checks {
				if c.Field == "ttl" && !c.OK {
					add(Warn, "ttl", "The options look like %s but the TTL starts at %s instead of %s: a proxy, a VM's NAT or a tuned stack.", b.Name, c.Got, c.Want)
				}
			}
			break
		}
	}
	if l := h.Guess.Link; l.MTU > 0 && l.MTU < 1500 {
		add(Info, "link", "An MSS of %d means a path MTU of %d: %s.", l.MTU-hdr(h.Guess.Version), l.MTU, l.Name)
	}
	if h.Clock.Hz > 0 {
		add(Info, "clock", "Its TCP timestamps tick at %d Hz.", h.Clock.Hz)
	}
	return out
}

func hdr(version int) int {
	if version == 6 {
		return 60
	}
	return 40
}
