// Package sigdb holds the signatures sonarfox compares fingerprints
// against, reads them from its plain text format and scores a fingerprint
// against every signature field by field, so a result can say not only
// what a host probably runs but also why.
package sigdb

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/sonarfox/internal/fingerprint"
)

//go:embed default.sigs
var defaultSigs string

// Family groups operating systems for summaries and the radar.
type Family struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Families in the order summaries list them. Unknown is not a family a
// signature can name; it is what an unmatched host belongs to.
var Families = []Family{
	{"windows", "Windows"},
	{"linux", "Linux and Android"},
	{"apple", "macOS and iOS"},
	{"bsd", "BSD"},
	{"network", "Network devices"},
	{"embedded", "Embedded"},
	{"scanner", "Scanners"},
	{"other", "Other"},
	{"unknown", "Unknown"},
}

// FamilyLabel returns the label of a family id.
func FamilyLabel(id string) string {
	for _, f := range Families {
		if f.ID == id {
			return f.Label
		}
	}
	return id
}

// OS is one record of the database.
type OS struct {
	Name   string `json:"name"`
	Family string `json:"family"`
	Note   string `json:"note,omitempty"`
	Source string `json:"source"`
	Line   int    `json:"line"`
	Sigs   []*Sig `json:"sigs"`
}

// Sig is one syn or synack line. Empty lists match anything.
type Sig struct {
	OS      *OS              `json:"-"`
	Kind    fingerprint.Kind `json:"kind"`
	Line    int              `json:"line"`
	Text    string           `json:"text"`
	Version []int            `json:"-"`
	TTL     []int            `json:"-"`
	MSS     []int            `json:"-"`
	Win     []string         `json:"-"`
	WScale  []int            `json:"-"`
	Opts    []string         `json:"-"`
	// Quirks lists acceptable quirk sets, each in canonical order.
	Quirks [][]string `json:"-"`
	any    map[string]bool
}

// DB is a set of signatures.
type DB struct {
	OS      []*OS    `json:"os"`
	Sources []string `json:"sources"`
}

// Default returns the built-in signatures.
func Default() *DB {
	db, err := Load(strings.NewReader(defaultSigs), "built-in")
	if err != nil {
		panic(err)
	}
	return db
}

// Load reads signatures in the text format; source names them in errors
// and results.
func Load(r io.Reader, source string) (*DB, error) {
	db := &DB{Sources: []string{source}}
	var cur *OS
	var errs []string
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		word, rest, _ := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		fail := func(format string, a ...any) {
			errs = append(errs, fmt.Sprintf("%s:%d: %s", source, n, fmt.Sprintf(format, a...)))
		}
		switch word {
		case "os":
			if rest == "" {
				fail("os needs a name")
				continue
			}
			cur = &OS{Name: rest, Family: "other", Source: source, Line: n}
			db.OS = append(db.OS, cur)
		case "family", "note", "syn", "synack":
			if cur == nil {
				fail("%s before the first os line", word)
				continue
			}
			switch word {
			case "family":
				if rest == "unknown" || FamilyLabel(rest) == rest {
					fail("unknown family %q", rest)
					continue
				}
				cur.Family = rest
			case "note":
				cur.Note = rest
			default:
				s, err := parseSig(fingerprint.Kind(word), rest)
				if err != nil {
					fail("%v", err)
					continue
				}
				s.OS, s.Line = cur, n
				cur.Sigs = append(cur.Sigs, s)
			}
		default:
			fail("unknown keyword %q", word)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	for _, o := range db.OS {
		if len(o.Sigs) == 0 {
			errs = append(errs, fmt.Sprintf("%s:%d: os %q has no syn or synack line", source, o.Line, o.Name))
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "\n"))
	}
	return db, nil
}

func parseSig(kind fingerprint.Kind, rest string) (*Sig, error) {
	s := &Sig{Kind: kind, any: map[string]bool{}}
	var parts []string
	seen := map[string]bool{}
	for _, kv := range strings.Fields(rest) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || v == "" {
			return nil, fmt.Errorf("%q is not key=value", kv)
		}
		if seen[k] {
			return nil, fmt.Errorf("%s given twice", k)
		}
		seen[k] = true
		if v == "*" {
			s.any[k] = true
			parts = append(parts, kv)
			continue
		}
		var err error
		switch k {
		case "v":
			s.Version, err = ints(v, 4, 6, false)
			for _, x := range s.Version {
				if x != 4 && x != 6 {
					err = fmt.Errorf("v must be 4 or 6")
				}
			}
		case "ttl":
			s.TTL, err = ints(v, 1, 255, false)
			for i, x := range s.TTL {
				s.TTL[i] = fingerprint.InitialTTL(x)
			}
		case "mss":
			s.MSS, err = ints(v, 0, 65535, true)
		case "ws":
			s.WScale, err = ints(v, 0, 255, true)
		case "win":
			s.Win = strings.Split(v, ",")
			for _, w := range s.Win {
				if e := checkWin(w); e != nil {
					err = e
				}
			}
		case "opts":
			for _, alt := range strings.Split(v, "|") {
				l, e := fingerprint.ParseLayout(alt)
				if e != nil {
					err = e
				}
				s.Opts = append(s.Opts, l)
			}
		case "quirks":
			for _, alt := range strings.Split(v, "|") {
				q, e := fingerprint.ParseQuirks(alt)
				if e != nil {
					err = e
				}
				s.Quirks = append(s.Quirks, q)
			}
		default:
			err = fmt.Errorf("unknown field")
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", k, err)
		}
		parts = append(parts, kv)
	}
	if len(s.Version)+len(s.TTL)+len(s.MSS)+len(s.Win)+len(s.WScale)+len(s.Opts)+len(s.Quirks) == 0 {
		return nil, fmt.Errorf("%s names no field to compare", kind)
	}
	s.Text = string(kind) + " " + strings.Join(parts, " ")
	return s, nil
}

func ints(v string, lo, hi int, dash bool) ([]int, error) {
	var out []int
	for _, p := range strings.Split(v, ",") {
		if dash && p == "-" {
			out = append(out, -1)
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < lo || n > hi {
			return nil, fmt.Errorf("%q is not a number from %d to %d", p, lo, hi)
		}
		out = append(out, n)
	}
	return out, nil
}

func checkWin(w string) error {
	n := w
	if strings.HasPrefix(w, "mss*") || strings.HasPrefix(w, "mtu*") {
		n = w[4:]
	}
	if x, err := strconv.Atoi(n); err != nil || x < 0 || x > 65535 {
		return fmt.Errorf("%q is not a number, mss*N or mtu*N", w)
	}
	return nil
}

// Merge adds the records of other after those of db.
func (db *DB) Merge(other *DB) {
	db.OS = append(db.OS, other.OS...)
	db.Sources = append(db.Sources, other.Sources...)
}

// Count returns the number of records and of signature lines.
func (db *DB) Count() (records, sigs int) {
	for _, o := range db.OS {
		sigs += len(o.Sigs)
	}
	return len(db.OS), sigs
}

// Field weights. They add up to 100; a field a signature leaves open
// counts for nothing either way, and the score is the share of the
// weight it does name.
var weights = []struct {
	Field  string
	Weight int
}{
	{"opts", 30},
	{"ttl", 20},
	{"win", 20},
	{"quirks", 15},
	{"ws", 10},
	{"mss", 5},
}

// ignored quirks depend on configuration rather than on the stack.
var ignored = map[string]bool{"ecn": true, "flow": true}

// v4only quirks come from IPv4 header fields.
var v4only = map[string]bool{"df": true, "id+": true, "id-": true}

// Check is one field of a comparison.
type Check struct {
	Field  string `json:"field"`
	Want   string `json:"want"`
	Got    string `json:"got"`
	OK     bool   `json:"ok"`
	Points int    `json:"points"`
	Weight int    `json:"weight"`
}

// Candidate is a signature scored against a fingerprint.
type Candidate struct {
	Name   string  `json:"name"`
	Family string  `json:"family"`
	Sig    string  `json:"sig"`
	Source string  `json:"source"`
	Line   int     `json:"line"`
	Score  int     `json:"score"` // 0 to 100
	Checks []Check `json:"checks"`
}

// Verdicts.
const (
	Match   = "match"
	Fuzzy   = "fuzzy"
	Unknown = "unknown"
)

// Result is what the database says about one fingerprint.
type Result struct {
	Verdict string `json:"verdict"`
	// Candidates are the best signature of each record, best first; at
	// most three.
	Candidates []Candidate `json:"candidates"`
}

// Best returns the top candidate, or the zero value.
func (r Result) Best() Candidate {
	if len(r.Candidates) == 0 {
		return Candidate{}
	}
	return r.Candidates[0]
}

// VerdictFor turns a score into a verdict.
func VerdictFor(score int) string {
	switch {
	case score >= 85:
		return Match
	case score >= 60:
		return Fuzzy
	}
	return Unknown
}

// Match scores f against every signature of the same kind and IP version.
func (db *DB) Match(f fingerprint.Fingerprint) Result {
	best := map[*OS]Candidate{}
	var order []*OS
	for _, o := range db.OS {
		for _, s := range o.Sigs {
			if s.Kind != f.Kind || (len(s.Version) > 0 && !slices.Contains(s.Version, f.Version)) {
				continue
			}
			c := s.score(f)
			prev, ok := best[o]
			if !ok {
				order = append(order, o)
			}
			if !ok || c.Score > prev.Score {
				best[o] = c
			}
		}
	}
	cands := make([]Candidate, 0, len(order))
	for _, o := range order {
		cands = append(cands, best[o])
	}
	slices.SortStableFunc(cands, func(a, b Candidate) int { return b.Score - a.Score })
	if len(cands) > 3 {
		cands = cands[:3]
	}
	r := Result{Verdict: Unknown, Candidates: cands}
	if len(cands) > 0 {
		r.Verdict = VerdictFor(cands[0].Score)
	}
	return r
}

func (s *Sig) score(f fingerprint.Fingerprint) Candidate {
	c := Candidate{Name: s.OS.Name, Family: s.OS.Family, Sig: s.Text, Source: s.OS.Source, Line: s.Line}
	points, total := 0, 0
	for _, w := range weights {
		ch := Check{Field: w.Field, Weight: w.Weight}
		var ok bool
		var half bool
		switch w.Field {
		case "opts":
			ch.Got = orDash(f.Layout)
			ch.Want = strings.Join(dashAll(s.Opts), " | ")
			ok = len(s.Opts) == 0 || slices.Contains(s.Opts, f.Layout)
			// The same options in another order point at a relative.
			half = !ok && sameSet(s.Opts, f.Layout)
		case "ttl":
			ch.Got = strconv.Itoa(f.InitTTL)
			ch.Want = joinInts(s.TTL)
			ok = len(s.TTL) == 0 || slices.Contains(s.TTL, f.InitTTL)
		case "win":
			ch.Got = f.WinRule
			if f.WinRule != strconv.Itoa(f.Window) {
				ch.Got += " (" + strconv.Itoa(f.Window) + ")"
			}
			ch.Want = strings.Join(s.Win, ",")
			ok = len(s.Win) == 0 || slices.ContainsFunc(s.Win, func(w string) bool { return winMatches(w, f) })
		case "quirks":
			got := relevant(f.Quirks, f.Version)
			ch.Got = orDash(strings.Join(f.Quirks, ","))
			var alts []string
			for _, q := range s.Quirks {
				alts = append(alts, orDash(strings.Join(q, ",")))
			}
			ch.Want = strings.Join(alts, " | ")
			ok = len(s.Quirks) == 0
			off := 99
			for _, q := range s.Quirks {
				d := diff(relevant(q, f.Version), got)
				ok = ok || d == 0
				off = min(off, d)
			}
			half = !ok && off == 1
		case "ws":
			ch.Got = numOrDash(f.WScale)
			ch.Want = joinInts(s.WScale)
			ok = len(s.WScale) == 0 || slices.Contains(s.WScale, f.WScale)
		case "mss":
			ch.Got = numOrDash(f.MSS)
			ch.Want = joinInts(s.MSS)
			ok = len(s.MSS) == 0 || slices.Contains(s.MSS, f.MSS)
		}
		ch.OK = ok
		switch {
		case ch.Want == "":
			ch.Want, ch.Weight = "*", 0
		case ok:
			ch.Points = w.Weight
		case half:
			ch.Points = w.Weight / 2
		}
		points += ch.Points
		total += ch.Weight
		c.Checks = append(c.Checks, ch)
	}
	if total > 0 {
		c.Score = (points*100 + total/2) / total
	}
	return c
}

func winMatches(w string, f fingerprint.Fingerprint) bool {
	switch {
	case strings.HasPrefix(w, "mss*"):
		n, _ := strconv.Atoi(w[4:])
		return f.MSS > 0 && f.Window == n*f.MSS
	case strings.HasPrefix(w, "mtu*"):
		n, _ := strconv.Atoi(w[4:])
		hdr := 40
		if f.Version == 6 {
			hdr = 60
		}
		return f.MSS > 0 && f.Window == n*(f.MSS+hdr)
	}
	n, _ := strconv.Atoi(w)
	return f.Window == n
}

// relevant drops the quirks that never count, and for IPv6 those that
// only IPv4 can show.
func relevant(q []string, version int) []string {
	var out []string
	for _, x := range q {
		if !ignored[x] && (version == 4 || !v4only[x]) {
			out = append(out, x)
		}
	}
	return out
}

// diff counts the quirks in one set but not the other.
func diff(a, b []string) int {
	n := 0
	for _, x := range a {
		if !slices.Contains(b, x) {
			n++
		}
	}
	for _, x := range b {
		if !slices.Contains(a, x) {
			n++
		}
	}
	return n
}

func sameSet(alts []string, layout string) bool {
	norm := func(l string) string {
		p := strings.Split(l, ",")
		slices.Sort(p)
		return strings.Join(p, ",")
	}
	for _, a := range alts {
		if norm(a) == norm(layout) {
			return true
		}
	}
	return false
}

func joinInts(v []int) string {
	p := make([]string, len(v))
	for i, x := range v {
		p[i] = numOrDash(x)
	}
	return strings.Join(p, ",")
}

func numOrDash(n int) string {
	if n < 0 {
		return "-"
	}
	return strconv.Itoa(n)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func dashAll(v []string) []string {
	out := make([]string, len(v))
	for i, s := range v {
		out[i] = orDash(s)
	}
	return out
}

// Suggest writes a signature record that matches f exactly, for a user
// to name and add to a file of their own.
func Suggest(f fingerprint.Fingerprint) string {
	var b strings.Builder
	b.WriteString("os New system\nfamily other\n")
	// The MSS depends on the path, not the stack, so it is left open.
	fmt.Fprintf(&b, "%s v=%d ttl=%d win=%s ws=%s opts=%s quirks=%s\n",
		f.Kind, f.Version, f.InitTTL, f.WinRule, numOrDash(f.WScale), orDash(f.Layout), orDash(strings.Join(f.Quirks, ",")))
	return b.String()
}
