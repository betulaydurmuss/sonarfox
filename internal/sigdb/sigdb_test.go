package sigdb

import (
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
