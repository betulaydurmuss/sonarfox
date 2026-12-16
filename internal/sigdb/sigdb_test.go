package sigdb

import (
	"strings"
	"testing"

	"github.com/betulaydurmuss/sonarfox/internal/fingerprint"
)

func fp(t *testing.T, s string) fingerprint.Fingerprint {
	t.Helper()
	f, err := fingerprint.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestDefaultLoads(t *testing.T) {
	db := Default()
	records, sigs := db.Count()
	if records < 10 || sigs < 20 {
		t.Fatalf("%d records, %d signatures", records, sigs)
	}
	for _, o := range db.OS {
		if FamilyLabel(o.Family) == o.Family {
			t.Errorf("%s: family %q has no label", o.Name, o.Family)
		}
	}
}

func TestKnownStacks(t *testing.T) {
	db := Default()
	cases := []struct {
		fp, family string
		verdict    string
	}{
		{"syn v4 ttl=128 mss=1460 win=64240 ws=8 opts=M,N,W,N,N,S quirks=df,id+", "windows", Match},
		{"syn v4 ttl=64 hops=3 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+", "linux", Match},
		{"synack v4 ttl=64 hops=12 mss=1460 win=65160 ws=7 opts=M,S,T,N,W quirks=df", "linux", Match},
		{"syn v4 ttl=64 mss=1460 win=65535 ws=6 opts=M,N,W,N,N,T,S,E quirks=df,id+,ecn", "apple", Match},
		{"syn v6 ttl=64 mss=1440 win=65535 ws=6 opts=M,N,W,N,N,T,S,E quirks=flow", "apple", Match},
		{"syn v4 ttl=64 mss=1460 win=16384 ws=6 opts=M,N,N,S,N,W,N,N,T quirks=df,id+", "bsd", Match},
		{"synack v4 ttl=255 hops=9 mss=536 win=4128 ws=- opts=M quirks=-", "network", Match},
		{"syn v4 ttl=64 hops=20 mss=1460 win=1024 ws=- opts=M quirks=-", "scanner", Match},
		{"syn v4 ttl=64 hops=1 mss=- win=512 ws=- opts=- quirks=-", "scanner", Match},
		{"syn v4 ttl=255 mss=1460 win=2920 ws=- opts=M quirks=-", "embedded", Match},
	}
	for _, c := range cases {
		r := db.Match(fp(t, c.fp))
		if r.Best().Family != c.family || r.Verdict != c.verdict {
			t.Errorf("%s\n  got %s %q (%d)", c.fp, r.Verdict, r.Best().Name, r.Best().Score)
		}
	}
}

func TestChecksExplainTheScore(t *testing.T) {
	db := Default()
	// Linux options with a Windows TTL: a proxy or a tuned stack.
	r := db.Match(fp(t, "syn v4 ttl=128 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+"))
	best := r.Best()
	// opts, win, quirks and ws hold; ttl fails; mss is left open: 75 of 95.
	if best.Family != "linux" || best.Score != 79 || r.Verdict != Fuzzy {
		t.Fatalf("%+v", best)
	}
	points, total := 0, 0
	for _, c := range best.Checks {
		points += c.Points
		total += c.Weight
		if c.Field == "ttl" && (c.OK || c.Want != "64" || c.Got != "128") {
			t.Fatalf("ttl check %+v", c)
		}
	}
	if (points*100+total/2)/total != best.Score || total != 95 || len(best.Checks) != 6 {
		t.Fatalf("checks %+v", best.Checks)
	}
	if len(r.Candidates) < 2 || r.Candidates[0].Score < r.Candidates[1].Score {
		t.Fatalf("candidates out of order %+v", r.Candidates)
	}
}

func TestPartialCredit(t *testing.T) {
	db, err := Load(strings.NewReader("os A\nfamily linux\nsyn ttl=64 opts=M,S,T,N,W quirks=df,id+\n"), "t")
	if err != nil {
		t.Fatal(err)
	}
	// Same options in another order, one quirk off.
	r := db.Match(fp(t, "syn v4 ttl=64 mss=1460 win=1 ws=7 opts=M,N,W,S,T quirks=df"))
	// opts 15 of 30, ttl 20 of 20, quirks 7 of 15: 42 of 65.
	if r.Best().Score != 65 {
		t.Fatalf("%d %+v", r.Best().Score, r.Best().Checks)
	}
}

func TestUnknown(t *testing.T) {
	r := Default().Match(fp(t, "syn v4 ttl=255 mss=1460 win=32768 ws=0 opts=M,N,W,N,N,T,S quirks=df"))
	if r.Verdict != Unknown {
		t.Fatalf("%s %+v", r.Verdict, r.Best())
	}
	if r := (&DB{}).Match(fp(t, "syn v4 ttl=64 win=1")); r.Verdict != Unknown || len(r.Candidates) != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestVersionAndKindFilter(t *testing.T) {
	db, _ := Load(strings.NewReader("os Six\nfamily other\nsyn v=6 ttl=64\nos Ack\nfamily other\nsynack ttl=64\n"), "t")
	if r := db.Match(fp(t, "syn v4 ttl=64 win=1")); len(r.Candidates) != 0 {
		t.Fatalf("%+v", r)
	}
	if r := db.Match(fp(t, "syn v6 ttl=64 win=1")); r.Best().Name != "Six" || r.Best().Score != 100 {
		t.Fatalf("%+v", r)
	}
}

func TestLoadErrors(t *testing.T) {
	src := `family linux
os
os A
family martian
syn ttl=abc
syn ttl=64 ttl=64
syn bogus=1
syn win=mss*x
syn opts=M,Q
syn quirks=odd
syn v=5
syn mss
syn ttl=*
weird line
os Empty
`
	_, err := Load(strings.NewReader(src), "mine.sigs")
	if err == nil {
		t.Fatal("bad file loaded")
	}
	for _, want := range []string{"mine.sigs:1:", "mine.sigs:2:", ":4: unknown family", ":5: ttl", ":6: ttl given twice", ":7: bogus", ":8: win", ":9: opts", ":10: quirks", ":11: v", ":12:", ":13: syn names no field", ":14: unknown keyword", `"Empty" has no syn`, `"A" has no syn`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in\n%v", want, err)
		}
	}
}

func TestWildcardsAndComments(t *testing.T) {
	db, err := Load(strings.NewReader("# header\nos Any # trailing\nnote anything goes\nsyn ttl=* win=* opts=M\n"), "t")
	if err != nil {
		t.Fatal(err)
	}
	if db.OS[0].Note != "anything goes" || db.OS[0].Family != "other" {
		t.Fatalf("%+v", db.OS[0])
	}
	r := db.Match(fp(t, "syn v4 ttl=32 win=7 opts=M quirks=bad"))
	if r.Best().Score != 100 {
		t.Fatalf("%+v", r.Best())
	}
}

func TestSuggestAndMerge(t *testing.T) {
	f := fp(t, "synack v6 ttl=255 hops=4 mss=1220 win=mss*8 ws=3 opts=M,N,W,T quirks=flow,data")
	text := Suggest(f)
	extra, err := Load(strings.NewReader(text), "extra.sigs")
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	db := Default()
	before, _ := db.Count()
	db.Merge(extra)
	after, _ := db.Count()
	if after != before+1 || len(db.Sources) != 2 {
		t.Fatalf("%d → %d, %v", before, after, db.Sources)
	}
	r := db.Match(f)
	if r.Best().Name != "New system" || r.Best().Score != 100 || r.Best().Source != "extra.sigs" {
		t.Fatalf("%+v", r.Best())
	}
}

func TestVerdictFor(t *testing.T) {
	for score, want := range map[int]string{100: Match, 85: Match, 84: Fuzzy, 60: Fuzzy, 59: Unknown, 0: Unknown} {
		if got := VerdictFor(score); got != want {
			t.Errorf("%d: %s", score, got)
		}
	}
	if FamilyLabel("nope") != "nope" || FamilyLabel("bsd") != "BSD" {
		t.Fatal("labels")
	}
}
