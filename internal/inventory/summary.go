package inventory

import (
	"cmp"
	"slices"
	"time"

	"github.com/betulaydurmuss/sonarfox/internal/fingerprint"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

// Count is a label and how many hosts carry it.
type Count struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

// Summary describes a whole inventory.
type Summary struct {
	Hosts    int     `json:"hosts"`
	Families []Count `json:"families"`
	Verdicts []Count `json:"verdicts"`
	Links    []Count `json:"links"`
	// Hops counts hosts by distance: 0, 1-4, 5-9, 10-19, 20 and more.
	Hops         []Count `json:"hops"`
	Notes        []Count `json:"notes"`
	Fingerprints int     `json:"fingerprints"`
}

var hopBuckets = []struct {
	id    string
	label string
	max   int
}{
	{"0", "same link", 0},
	{"1-4", "1 to 4 hops", 4},
	{"5-9", "5 to 9 hops", 9},
	{"10-19", "10 to 19 hops", 19},
	{"20+", "20 hops or more", 1 << 30},
}

// Summarize counts hosts by family, verdict, link, distance and notes.
func Summarize(hosts []Host) Summary {
	s := Summary{Hosts: len(hosts)}
	fam := map[string]int{}
	ver := map[string]int{}
	link := map[string]int{}
	hops := make([]int, len(hopBuckets))
	notes := map[string]int{}
	keys := map[string]bool{}
	for _, h := range hosts {
		fam[h.Guess.Family]++
		ver[h.Guess.Verdict]++
		if h.Guess.Link.Name != "" {
			link[h.Guess.Link.Name]++
		}
		for i, b := range hopBuckets {
			if h.Guess.Hops <= b.max {
				hops[i]++
				break
			}
		}
		for _, n := range h.Notes {
			notes[n.Level]++
		}
		for _, x := range h.Sightings {
			keys[x.Key] = true
		}
	}
	for _, f := range sigdb.Families {
		s.Families = append(s.Families, Count{f.ID, f.Label, fam[f.ID]})
	}
	for _, v := range []string{sigdb.Match, sigdb.Fuzzy, sigdb.Unknown} {
		s.Verdicts = append(s.Verdicts, Count{v, v, ver[v]})
	}
	for name, n := range link {
		s.Links = append(s.Links, Count{name, name, n})
	}
	slices.SortFunc(s.Links, func(a, b Count) int {
		return cmp.Or(b.Count-a.Count, cmp.Compare(a.ID, b.ID))
	})
	for i, b := range hopBuckets {
		s.Hops = append(s.Hops, Count{b.id, b.label, hops[i]})
	}
	for _, l := range []string{Bad, Warn, Info} {
		s.Notes = append(s.Notes, Count{l, l, notes[l]})
	}
	s.Fingerprints = len(keys)
	return s
}

// FPStat is one distinct fingerprint across all hosts.
type FPStat struct {
	Key     string                  `json:"key"`
	FP      fingerprint.Fingerprint `json:"fp"`
	Count   int                     `json:"count"`
	Hosts   []string                `json:"hosts"`
	More    int                     `json:"more"`
	Result  sigdb.Result            `json:"result"`
	Suggest string                  `json:"suggest"`
}

// Fingerprints lists every distinct fingerprint, the least known first,
// then the most common. Hosts are named up to twenty per fingerprint.
func Fingerprints(hosts []Host) []FPStat {
	idx := map[string]int{}
	var out []FPStat
	for _, h := range hosts {
		for _, s := range h.Sightings {
			i, ok := idx[s.Key]
			if !ok {
				i = len(out)
				idx[s.Key] = i
				out = append(out, FPStat{Key: s.Key, FP: s.FP, Result: s.Result, Suggest: sigdb.Suggest(s.FP)})
			}
			f := &out[i]
			f.Count += s.Count
			if len(f.Hosts) < 20 {
				f.Hosts = append(f.Hosts, h.Addr.String())
			} else {
				f.More++
			}
		}
	}
	slices.SortStableFunc(out, func(a, b FPStat) int {
		return cmp.Or(a.Result.Best().Score-b.Result.Best().Score, b.Count-a.Count, cmp.Compare(a.Key, b.Key))
	})
	return out
}

// Row is a host reduced to what a listing shows.
type Row struct {
	Addr    string    `json:"addr"`
	Name    string    `json:"name"`
	Family  string    `json:"family"`
	Verdict string    `json:"verdict"`
	Score   int       `json:"score"`
	Hops    int       `json:"hops"`
	Version int       `json:"version"`
	Link    string    `json:"link"`
	MTU     int       `json:"mtu"`
	Role    string    `json:"role"`
	Ports   []uint16  `json:"ports"`
	Packets int       `json:"packets"`
	Hz      int       `json:"hz"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	// Worst is the most serious note level, or "" without notes.
	Worst string `json:"worst"`
	Notes int    `json:"notes"`
}

// RowOf reduces a host to a row.
func RowOf(h Host) Row {
	r := Row{
		Addr: h.Addr.String(), Name: h.Guess.Name, Family: h.Guess.Family, Verdict: h.Guess.Verdict,
		Score: h.Guess.Score, Hops: h.Guess.Hops, Version: h.Guess.Version,
		Link: h.Guess.Link.Name, MTU: h.Guess.Link.MTU, Packets: h.Packets, Hz: h.Clock.Hz,
		First: h.First, Last: h.Last, Notes: len(h.Notes), Ports: []uint16{},
	}
	switch {
	case h.SYNs > 0 && h.SYNACKs > 0:
		r.Role = "both"
	case h.SYNACKs > 0:
		r.Role = "server"
	default:
		r.Role = "client"
	}
	for _, p := range h.Listening {
		r.Ports = append(r.Ports, p.Port)
	}
	rank := map[string]int{Info: 1, Warn: 2, Bad: 3}
	for _, n := range h.Notes {
		if rank[n.Level] > rank[r.Worst] {
			r.Worst = n.Level
		}
	}
	return r
}
