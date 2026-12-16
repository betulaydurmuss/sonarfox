// Package capture ties the pieces together: it reads a capture file or a
// live feed of packets, decodes them, feeds the host inventory and answers
// questions about the result. A Capture is safe for concurrent use; a Set
// holds several and tells listeners when any of them changes.
package capture

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"time"

	"net/netip"

	"github.com/betulaydurmuss/sonarfox/internal/inventory"
	"github.com/betulaydurmuss/sonarfox/internal/packet"
	"github.com/betulaydurmuss/sonarfox/internal/pcap"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

// Info describes a capture.
type Info struct {
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Source  string          `json:"source"`
	Format  string          `json:"format"`
	Link    string          `json:"link"`
	Live    bool            `json:"live"`
	Error   string          `json:"error,omitempty"`
	Version uint64          `json:"version"`
	Stats   inventory.Stats `json:"stats"`
	// Skipped counts frames that were not TCP, by reason.
	Skipped map[string]int `json:"skipped"`
	Loaded  time.Time      `json:"loaded"`
}

// View is everything the radar and the host list need.
type View struct {
	Info    Info              `json:"info"`
	Summary inventory.Summary `json:"summary"`
	Rows    []inventory.Row   `json:"rows"`
	// Hosts hold every host in full, for reports and fingerprints.
	Hosts []inventory.Host `json:"-"`
}

// Capture is one source of packets and what was learned from it.
type Capture struct {
	mu      sync.Mutex
	info    Info
	inv     *inventory.Tracker
	view    *View
	viewVer uint64
	changed func()
}

// New returns an empty capture matching against db; maxHosts of zero
// means inventory.DefaultMaxHosts.
func New(id, name, source string, db *sigdb.DB, maxHosts int) *Capture {
	return &Capture{
		info: Info{ID: id, Name: name, Source: source, Skipped: map[string]int{}, Loaded: time.Now().UTC()},
		inv:  inventory.New(db, maxHosts),
	}
}

// Add decodes and feeds one packet.
func (c *Capture) Add(p pcap.Packet) {
	c.mu.Lock()
	c.add(p)
	c.mu.Unlock()
	c.notify()
}

func (c *Capture) add(p pcap.Packet) {
	c.info.Version++
	if c.info.Link == "" {
		c.info.Link = p.Link.String()
	}
	d, err := packet.Decode(p.Link, p.Data)
	if err != nil {
		reason := "other"
		switch {
		case errors.Is(err, packet.ErrNotTCP):
			reason = "not-tcp"
		case errors.Is(err, packet.ErrShort):
			reason = "truncated"
		case errors.Is(err, packet.ErrLink):
			reason = "link-type"
		}
		c.info.Skipped[reason]++
		c.inv.Skip(p.Time, err)
		return
	}
	c.inv.Feed(p.Time, d)
}

func (c *Capture) notify() {
	c.mu.Lock()
	fn := c.changed
	c.mu.Unlock()
	if fn != nil {
		fn()
	}
}

// SetLive marks whether packets are still arriving.
func (c *Capture) SetLive(live bool) {
	c.mu.Lock()
	c.info.Live = live
	c.info.Version++
	c.mu.Unlock()
	c.notify()
}

// SetError records why reading stopped.
func (c *Capture) SetError(err error) {
	c.mu.Lock()
	c.info.Error = err.Error()
	c.info.Version++
	c.mu.Unlock()
	c.notify()
}

// batch is how many packets ReadFrom feeds under one lock.
const batch = 256

// ReadFrom reads a whole capture from r. With a follow reader it keeps
// going until ctx is done. Packets already read stay in the capture when
// it fails part way.
func (c *Capture) ReadFrom(ctx context.Context, r io.Reader) error {
	pr, err := pcap.NewReader(r)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.info.Format = string(pr.Format())
	c.mu.Unlock()
	for {
		c.mu.Lock()
		var rerr error
		for range batch {
			p, err := pr.Next()
			if err != nil {
				rerr = err
				break
			}
			c.add(p)
		}
		c.mu.Unlock()
		c.notify()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
		if err := ctx.Err(); err != nil {
			return nil
		}
	}
}

// Info returns the capture's description.
func (c *Capture) Info() Info {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.infoLocked()
}

func (c *Capture) infoLocked() Info {
	in := c.info
	in.Stats = c.inv.Stats()
	in.Skipped = make(map[string]int, len(c.info.Skipped))
	for k, v := range c.info.Skipped {
		in.Skipped[k] = v
	}
	return in
}

// View returns the overview of the capture. It is computed again only
// when packets arrived since the last call.
func (c *Capture) View() View {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.view != nil && c.viewVer == c.info.Version {
		return *c.view
	}
	hosts := c.inv.Hosts()
	rows := make([]inventory.Row, len(hosts))
	for i, h := range hosts {
		rows[i] = inventory.RowOf(h)
	}
	v := &View{Info: c.infoLocked(), Summary: inventory.Summarize(hosts), Rows: rows, Hosts: hosts}
	c.view, c.viewVer = v, c.info.Version
	return *v
}

// Host returns one host in full.
func (c *Capture) Host(addr netip.Addr) (inventory.Host, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.inv.Host(addr)
}

// Fingerprints lists every distinct fingerprint in the capture.
func (c *Capture) Fingerprints() []inventory.FPStat {
	fps := inventory.Fingerprints(c.View().Hosts)
	if fps == nil {
		fps = []inventory.FPStat{}
	}
	return fps
}

// Set is the captures a server knows about.
type Set struct {
	db       *sigdb.DB
	maxHosts int
	mu       sync.Mutex
	list     []*Capture
	subs     map[chan struct{}]struct{}
	newID    int
}

// NewSet returns an empty set whose captures match against db.
func NewSet(db *sigdb.DB, maxHosts int) *Set {
	return &Set{db: db, maxHosts: maxHosts, subs: map[chan struct{}]struct{}{}}
}

// DB returns the signatures the set matches against.
func (s *Set) DB() *sigdb.DB { return s.db }

// Add creates a capture in the set.
func (s *Set) Add(name, source string) *Capture {
	s.mu.Lock()
	s.newID++
	c := New(fmt.Sprint(s.newID), name, source, s.db, s.maxHosts)
	c.changed = s.broadcast
	s.list = append(s.list, c)
	s.mu.Unlock()
	s.broadcast()
	return c
}

// Get returns the capture with the given id.
func (s *Set) Get(id string) *Capture {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.list {
		if c.info.ID == id {
			return c
		}
	}
	return nil
}

// Infos describes every capture, oldest first.
func (s *Set) Infos() []Info {
	s.mu.Lock()
	list := append([]*Capture(nil), s.list...)
	s.mu.Unlock()
	out := make([]Info, 0, len(list))
	for _, c := range list {
		out = append(out, c.Info())
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Loaded.Before(out[j].Loaded) })
	return out
}

// Subscribe returns a channel that receives a value, coalesced, whenever
// a capture changes, and a function to stop.
func (s *Set) Subscribe() (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subs, ch)
		s.mu.Unlock()
	}
}

func (s *Set) broadcast() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}
