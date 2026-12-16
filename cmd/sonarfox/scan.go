package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/betulaydurmuss/sonarfox/internal/capture"
	"github.com/betulaydurmuss/sonarfox/internal/fingerprint"
	"github.com/betulaydurmuss/sonarfox/internal/inventory"
	"github.com/betulaydurmuss/sonarfox/internal/report"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

func init() {
	register(command{"scan", "list the hosts in captures and what they run", scanCmd})
	register(command{"host", "show everything known about one host", hostCmd})
	register(command{"fp", "list the distinct fingerprints in captures", fpCmd})
	register(command{"explain", "score one fingerprint line against the signatures", explainCmd})
	register(command{"sigs", "list the signatures or check a signature file", sigsCmd})
}

// loadDB returns the built-in signatures plus those in extra, if named.
func loadDB(extra string) (*sigdb.DB, error) {
	db := sigdb.Default()
	if extra == "" {
		return db, nil
	}
	f, err := os.Open(extra) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	more, err := sigdb.Load(f, filepath.Base(extra))
	if err != nil {
		return nil, err
	}
	db.Merge(more)
	return db, nil
}

// load reads capture files into one capture, "-" meaning standard input.
func load(ctx context.Context, names []string, db *sigdb.DB, stdin io.Reader) (*capture.Capture, error) {
	label := "stdin"
	if len(names) == 1 && names[0] != "-" {
		label = filepath.Base(names[0])
	} else if len(names) > 1 {
		label = fmt.Sprintf("%d captures", len(names))
	}
	c := capture.New("1", label, strings.Join(names, ", "), db, 0)
	for _, name := range names {
		if err := readOne(ctx, c, name, stdin); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readOne adds one file to c. A file that breaks off part way keeps what
// was read and only warns.
func readOne(ctx context.Context, c *capture.Capture, name string, stdin io.Reader) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	before := c.Info().Stats.Frames
	if err := c.ReadFrom(ctx, r); err != nil {
		if c.Info().Stats.Frames == before {
			return fmt.Errorf("%s: %w", name, err)
		}
		c.SetError(fmt.Errorf("%s: %w", name, err))
	}
	return nil
}

// captureFlags are the flags every command that reads captures takes.
type captureFlags struct {
	sigs *string
}

func addCaptureFlags(fs interface {
	String(name, value, usage string) *string
}) captureFlags {
	return captureFlags{sigs: fs.String("sigs", "", "extra signature file to match against as well")}
}

func (cf captureFlags) open(args []string) (*capture.Capture, error) {
	db, err := loadDB(*cf.sigs)
	if err != nil {
		return nil, err
	}
	names, err := expand(args)
	if err != nil {
		return nil, err
	}
	return load(context.Background(), names, db, os.Stdin)
}

func scanCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("scan", stderr, "capture.pcap[ng]... (- for stdin)")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	family := fs.String("family", "", "list only this family: windows, linux, apple, bsd, network, embedded, scanner, other or unknown")
	verdict := fs.String("verdict", "", "list only hosts with this verdict: match, fuzzy or unknown")
	sortBy := fs.String("sort", "addr", "order: addr, family, hops, score or first")
	limit := fs.Int("limit", 0, "list at most this many hosts (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when any host has a note of this level or worse: warn or bad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	o := report.Options{Format: *format, Family: *family, Verdict: *verdict, Sort: *sortBy, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	rank := map[string]int{"": 0, inventory.Warn: 1, inventory.Bad: 2}
	limitRank, ok := rank[*failOn]
	if !ok {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	c, err := cf.open(fs.Args())
	if err != nil {
		return err
	}
	v := c.View()
	if v.Info.Error != "" {
		fmt.Fprintf(stderr, "sonarfox: stopped early: %s\n", v.Info.Error)
	}
	if err := report.Capture(stdout, v, o); err != nil {
		return err
	}
	if *failOn != "" {
		for _, r := range v.Rows {
			if rank[r.Worst] >= limitRank {
				return errFailed
			}
		}
	}
	return nil
}

func hostCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("host", stderr, "-ip address capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	ip := fs.String("ip", "", "address of the host, as scan lists it")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 || *ip == "" {
		fs.Usage()
		return errUsage
	}
	addr, err := netip.ParseAddr(*ip)
	if err != nil {
		return fmt.Errorf("-ip %q is not an address", *ip)
	}
	c, err := cf.open(fs.Args())
	if err != nil {
		return err
	}
	h, ok := c.Host(addr)
	if !ok {
		return errors.New("that address opened no connection in the capture; run scan to list hosts")
	}
	return report.Host(stdout, h, *format)
}

func fpCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("fp", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	unmatched := fs.Bool("unmatched", false, "list only fingerprints without a confident match")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	c, err := cf.open(fs.Args())
	if err != nil {
		return err
	}
	return report.Fingerprints(stdout, c.Fingerprints(), *format, *unmatched)
}

func explainCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("explain", stderr, `"syn v4 ttl=64 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+"`)
	sigs := fs.String("sigs", "", "extra signature file to match against as well")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	f, err := fingerprint.Parse(strings.Join(fs.Args(), " "))
	if err != nil {
		return err
	}
	db, err := loadDB(*sigs)
	if err != nil {
		return err
	}
	// Explain as a host seen once, which is what report.Host prints.
	h := inventory.Host{
		Sightings: []*inventory.Sighting{{Key: f.String(), FP: f, Count: 1, Result: db.Match(f)}},
	}
	res := h.Sightings[0].Result
	h.Guess = inventory.Guess{Name: res.Best().Name, Family: res.Best().Family, Verdict: res.Verdict, Score: res.Best().Score,
		From: f.Kind, Hops: f.Hops, Version: f.Version, Link: fingerprint.LinkFor(f.MSS, f.Version)}
	if res.Verdict == sigdb.Unknown {
		h.Guess.Name, h.Guess.Family = "Unknown system", "unknown"
	}
	if *format == report.JSON {
		return report.Host(stdout, h, *format)
	}
	var b strings.Builder
	if err := report.Host(&b, h, *format); err != nil {
		return err
	}
	// The host header has no address here; start at the system line.
	out := b.String()
	if i := strings.Index(out, "\n"); i >= 0 {
		out = strings.TrimLeft(out[i+1:], "\n")
	}
	if _, err := io.WriteString(stdout, out); err != nil {
		return err
	}
	if res.Verdict != sigdb.Match {
		_, err = fmt.Fprintf(stdout, "\nTo teach sonarfox this stack, name it and add to a -sigs file:\n\n%s", sigdb.Suggest(f))
	}
	return err
}

func sigsCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("sigs", stderr, "")
	check := fs.String("check", "", "check a signature file and list what it adds")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *check != "" {
		f, err := os.Open(*check) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		db, err := sigdb.Load(f, filepath.Base(*check))
		if err != nil {
			return err
		}
		return report.Signatures(stdout, db, *format)
	}
	return report.Signatures(stdout, sigdb.Default(), *format)
}
