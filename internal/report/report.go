// Package report prints what sonarfox learned as a table for a terminal,
// as JSON for other programs, or as Markdown for a ticket or a wiki page.
package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/sonarfox/internal/capture"
	"github.com/betulaydurmuss/sonarfox/internal/inventory"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown, "":
		return nil
	}
	return fmt.Errorf("format %q: want table, json or markdown", f)
}

// Options select which hosts to print.
type Options struct {
	Format string
	// Family keeps only hosts of this family, such as linux or unknown.
	Family string
	// Verdict keeps only hosts with this verdict: match, fuzzy or unknown.
	Verdict string
	// Sort is addr (the default), family, hops, score or first.
	Sort string
	// Limit caps the number of hosts listed; 0 lists all.
	Limit int
}

// Check reports options that cannot work.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Sort {
	case "", "addr", "family", "hops", "score", "first":
	default:
		return fmt.Errorf("sort %q: want addr, family, hops, score or first", o.Sort)
	}
	switch o.Verdict {
	case "", sigdb.Match, sigdb.Fuzzy, sigdb.Unknown:
	default:
		return fmt.Errorf("verdict %q: want match, fuzzy or unknown", o.Verdict)
	}
	if o.Family != "" && sigdb.FamilyLabel(o.Family) == o.Family {
		ids := make([]string, len(sigdb.Families))
		for i, f := range sigdb.Families {
			ids[i] = f.ID
		}
		return fmt.Errorf("family %q: want one of %s", o.Family, strings.Join(ids, ", "))
	}
	return nil
}

// Pick returns the hosts to show, in order.
func Pick(v capture.View, o Options) []inventory.Host {
	var out []inventory.Host
	for _, h := range v.Hosts {
		if (o.Family != "" && h.Guess.Family != o.Family) || (o.Verdict != "" && h.Guess.Verdict != o.Verdict) {
			continue
		}
		out = append(out, h)
	}
	by := func(a, b inventory.Host) int { return a.Addr.Compare(b.Addr) }
	switch o.Sort {
	case "family":
		by = func(a, b inventory.Host) int {
			return cmp.Or(famRank(a.Guess.Family)-famRank(b.Guess.Family), cmp.Compare(a.Guess.Name, b.Guess.Name), a.Addr.Compare(b.Addr))
		}
	case "hops":
		by = func(a, b inventory.Host) int { return cmp.Or(a.Guess.Hops-b.Guess.Hops, a.Addr.Compare(b.Addr)) }
	case "score":
		by = func(a, b inventory.Host) int { return cmp.Or(a.Guess.Score-b.Guess.Score, a.Addr.Compare(b.Addr)) }
	case "first":
		by = func(a, b inventory.Host) int { return cmp.Or(a.First.Compare(b.First), a.Addr.Compare(b.Addr)) }
	}
	slices.SortStableFunc(out, by)
	if o.Limit > 0 && len(out) > o.Limit {
		out = out[:o.Limit]
	}
	return out
}

func famRank(id string) int {
	for i, f := range sigdb.Families {
		if f.ID == id {
			return i
		}
	}
	return len(sigdb.Families)
}

// Capture writes the hosts of a whole capture.
func Capture(w io.Writer, v capture.View, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	hosts := Pick(v, o)
	switch o.Format {
	case JSON:
		rows := make([]inventory.Row, len(hosts))
		for i, h := range hosts {
			rows[i] = inventory.RowOf(h)
		}
		return writeJSON(w, map[string]any{"capture": v.Info, "summary": v.Summary, "hosts": rows})
	case Markdown:
		return captureMarkdown(w, v, hosts)
	}
	return captureTable(w, v, hosts)
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func captureTable(w io.Writer, v capture.View, hosts []inventory.Host) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tSYSTEM\tFAMILY\tSCORE\tHOPS\tLINK\tROLE\tNOTES")
	for _, h := range hosts {
		r := inventory.RowOf(h)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s\n", r.Addr, r.Name, r.Family, score(r), r.Hops, orDash(r.Link), role(r), noteCodes(h))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n%s\n", line(v))
	return err
}

func line(v capture.View) string {
	s := v.Summary
	st := v.Info.Stats
	var fam []string
	for _, f := range s.Families {
		if f.Count > 0 {
			fam = append(fam, fmt.Sprintf("%d %s", f.Count, f.ID))
		}
	}
	return fmt.Sprintf("%d hosts (%s) from %d SYN and %d SYN+ACK in %d frames over %s; %d distinct fingerprints.",
		s.Hosts, strings.Join(fam, ", "), st.SYN, st.SYNACK, st.Frames, Dur(st.Last.Sub(st.First)), s.Fingerprints)
}

func score(r inventory.Row) string {
	if r.Verdict == sigdb.Unknown {
		return "-"
	}
	s := strconv.Itoa(r.Score)
	if r.Verdict == sigdb.Fuzzy {
		s += "?"
	}
	return s
}

func role(r inventory.Row) string {
	if len(r.Ports) == 0 {
		return r.Role
	}
	ps := make([]string, 0, 4)
	for i, p := range r.Ports {
		if i == 3 {
			ps = append(ps, "...")
			break
		}
		ps = append(ps, strconv.Itoa(int(p)))
	}
	return r.Role + " " + strings.Join(ps, ",")
}

func noteCodes(h inventory.Host) string {
	var c []string
	for _, n := range h.Notes {
		if n.Level != inventory.Info {
			c = append(c, n.Code)
		}
	}
	return orDash(strings.Join(c, ","))
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func captureMarkdown(w io.Writer, v capture.View, hosts []inventory.Host) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n%s\n\n", mdEscape(v.Info.Name), line(v))
	b.WriteString("| Family | Hosts |\n|---|---:|\n")
	for _, f := range v.Summary.Families {
		if f.Count > 0 {
			fmt.Fprintf(&b, "| %s | %d |\n", f.Label, f.Count)
		}
	}
	b.WriteString("\n## Hosts\n\n| Host | System | Score | Hops | Link | Role |\n|---|---|---:|---:|---|---|\n")
	for _, h := range hosts {
		r := inventory.RowOf(h)
		fmt.Fprintf(&b, "| `%s` | %s | %s | %d | %s | %s |\n", r.Addr, mdEscape(r.Name), score(r), r.Hops, orDash(r.Link), role(r))
	}
	var noted []inventory.Host
	for _, h := range hosts {
		if noteCodes(h) != "-" {
			noted = append(noted, h)
		}
	}
	if len(noted) > 0 {
		b.WriteString("\n## Worth a look\n\n")
		for _, h := range noted {
			for _, n := range h.Notes {
				if n.Level != inventory.Info {
					fmt.Fprintf(&b, "- **%s** `%s`: %s\n", n.Level, h.Addr, mdEscape(n.Text))
				}
			}
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", `\|`, "*", `\*`, "_", `\_`, "`", "'", "<", "&lt;").Replace(s)
}

// Host writes everything known about one host.
func Host(w io.Writer, h inventory.Host, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	if format == JSON {
		return writeJSON(w, h)
	}
	var b strings.Builder
	md := format == Markdown
	head := func(s string) {
		if md {
			fmt.Fprintf(&b, "\n## %s\n\n", s)
		} else {
			fmt.Fprintf(&b, "\n%s\n", strings.ToUpper(s))
		}
	}
	g := h.Guess
	if md {
		fmt.Fprintf(&b, "# %s\n\n", h.Addr)
	} else {
		fmt.Fprintf(&b, "%s\n", h.Addr)
	}
	verdict := g.Verdict
	if g.Verdict != sigdb.Unknown {
		verdict = fmt.Sprintf("%s, %d of 100", g.Verdict, g.Score)
	}
	fmt.Fprintf(&b, "%s (%s)\n", g.Name, verdict)
	fmt.Fprintf(&b, "%d hops away", g.Hops)
	if g.Link.MTU > 0 {
		fmt.Fprintf(&b, ", MTU %d: %s", g.Link.MTU, g.Link.Name)
	}
	if h.Packets > 0 {
		fmt.Fprintf(&b, "; seen %s to %s, %d packets, %d SYN, %d SYN+ACK",
			h.First.UTC().Format(time.TimeOnly), h.Last.UTC().Format(time.TimeOnly), h.Packets, h.SYNs, h.SYNACKs)
	}
	b.WriteString("\n")
	if len(h.Listening) > 0 {
		ps := make([]string, len(h.Listening))
		for i, p := range h.Listening {
			ps[i] = fmt.Sprintf("%d (%d)", p.Port, p.Count)
		}
		fmt.Fprintf(&b, "Answered on %s\n", strings.Join(ps, ", "))
	}
	if h.Clock.Rate > 0 {
		if h.Clock.Hz > 0 {
			fmt.Fprintf(&b, "Timestamp clock %d Hz over %d connections; the counter alone implies %s up\n", h.Clock.Hz, h.Clock.Flows, Dur(h.Clock.Uptime))
		} else {
			fmt.Fprintf(&b, "Timestamp clock %.1f ticks a second over %d connections, near no common rate\n", h.Clock.Rate, h.Clock.Flows)
		}
	}
	if len(h.Notes) > 0 {
		head("Notes")
		for _, n := range h.Notes {
			fmt.Fprintf(&b, "- %s: %s\n", n.Level, n.Text)
		}
	}
	head("Fingerprints")
	for _, s := range h.Sightings {
		best := s.Result.Best()
		name := "no signature"
		if best.Name != "" {
			name = fmt.Sprintf("%s %d", best.Name, best.Score)
		}
		if md {
			fmt.Fprintf(&b, "- `%s` x%d, %s\n", s.Key, s.Count, mdEscape(name))
		} else {
			fmt.Fprintf(&b, "%4dx  %s\n       %s\n", s.Count, s.Key, name)
		}
	}
	if len(h.Sightings) > 0 {
		head("Why")
		if err := checks(&b, bestSighting(h), md); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func bestSighting(h inventory.Host) *inventory.Sighting {
	best := h.Sightings[0]
	for _, s := range h.Sightings {
		if s.Result.Best().Score > best.Result.Best().Score {
			best = s
		}
	}
	return best
}

func checks(b *strings.Builder, s *inventory.Sighting, md bool) error {
	cands := s.Result.Candidates
	if len(cands) == 0 {
		b.WriteString("No signature of this kind.\n")
		return nil
	}
	if md {
		b.WriteString("| Field | Seen |")
		for _, c := range cands {
			fmt.Fprintf(b, " %s (%d) |", mdEscape(c.Name), c.Score)
		}
		b.WriteString("\n|---|---|" + strings.Repeat("---|", len(cands)) + "\n")
		for i, ch := range cands[0].Checks {
			fmt.Fprintf(b, "| %s | `%s` |", ch.Field, ch.Got)
			for _, c := range cands {
				x := c.Checks[i]
				fmt.Fprintf(b, " %s `%s` |", mark(x), mdEscape(x.Want))
			}
			b.WriteString("\n")
		}
		return nil
	}
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	fmt.Fprint(tw, "FIELD\tSEEN")
	for _, c := range cands {
		fmt.Fprintf(tw, "\t%s (%d)", c.Name, c.Score)
	}
	fmt.Fprintln(tw)
	for i, ch := range cands[0].Checks {
		fmt.Fprintf(tw, "%s\t%s", ch.Field, ch.Got)
		for _, c := range cands {
			x := c.Checks[i]
			fmt.Fprintf(tw, "\t%s %s", mark(x), x.Want)
		}
		fmt.Fprintln(tw)
	}
	return tw.Flush()
}

func mark(c sigdb.Check) string {
	switch {
	case c.Weight == 0:
		return "·"
	case c.OK:
		return "ok"
	case c.Points > 0:
		return "~"
	}
	return "no"
}

// Fingerprints writes the distinct fingerprints of a capture.
func Fingerprints(w io.Writer, fps []inventory.FPStat, format string, unmatched bool) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	var keep []inventory.FPStat
	for _, f := range fps {
		if !unmatched || f.Result.Verdict != sigdb.Match {
			keep = append(keep, f)
		}
	}
	if keep == nil {
		keep = []inventory.FPStat{}
	}
	switch format {
	case JSON:
		return writeJSON(w, keep)
	case Markdown:
		var b strings.Builder
		b.WriteString("| Fingerprint | Seen | Hosts | Best signature |\n|---|---:|---:|---|\n")
		for _, f := range keep {
			fmt.Fprintf(&b, "| `%s` | %d | %d | %s |\n", f.Key, f.Count, len(f.Hosts)+f.More, mdEscape(bestName(f.Result)))
		}
		_, err := io.WriteString(w, b.String())
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SEEN\tHOSTS\tBEST\tFINGERPRINT")
	for _, f := range keep {
		fmt.Fprintf(tw, "%d\t%d\t%s\t%s\n", f.Count, len(f.Hosts)+f.More, bestName(f.Result), f.Key)
	}
	return tw.Flush()
}

func bestName(r sigdb.Result) string {
	b := r.Best()
	if b.Name == "" || r.Verdict == sigdb.Unknown {
		return "none"
	}
	if r.Verdict == sigdb.Fuzzy {
		return fmt.Sprintf("%s? (%d)", b.Name, b.Score)
	}
	return fmt.Sprintf("%s (%d)", b.Name, b.Score)
}

// Signatures writes the signature database.
func Signatures(w io.Writer, db *sigdb.DB, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, db)
	case Markdown:
		var b strings.Builder
		b.WriteString("| System | Family | Signatures | Source |\n|---|---|---:|---|\n")
		for _, o := range db.OS {
			fmt.Fprintf(&b, "| %s | %s | %d | %s:%d |\n", mdEscape(o.Name), o.Family, len(o.Sigs), mdEscape(o.Source), o.Line)
		}
		_, err := io.WriteString(w, b.String())
		return err
	}
	for _, o := range db.OS {
		fmt.Fprintf(w, "%s  [%s]  %s:%d\n", o.Name, o.Family, o.Source, o.Line)
		for _, s := range o.Sigs {
			fmt.Fprintf(w, "    %s\n", s.Text)
		}
	}
	records, sigs := db.Count()
	_, err := fmt.Fprintf(w, "\n%s, %s from %s.\n", count(records, "system"), count(sigs, "signature"), strings.Join(db.Sources, ", "))
	return err
}

// Dur prints a duration the way people say it.
func Dur(d time.Duration) string {
	switch {
	case d <= 0:
		return "0 s"
	case d < time.Second:
		return fmt.Sprintf("%d ms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1f s", d.Seconds())
	case d < time.Hour:
		return fmt.Sprintf("%d min %d s", int(d.Minutes()), int(d.Seconds())%60)
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d d %d h", int(d.Hours())/24, int(d.Hours())%24)
}

// count writes n with the noun, adding an s unless n is one.
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
