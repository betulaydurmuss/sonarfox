package capture

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/betulaydurmuss/sonarfox/internal/demo"
	"github.com/betulaydurmuss/sonarfox/internal/packet"
	"github.com/betulaydurmuss/sonarfox/internal/pcap"
	"github.com/betulaydurmuss/sonarfox/internal/sigdb"
)

func demoFile(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func TestReadFromAndView(t *testing.T) {
	s := NewSet(sigdb.Default(), 0)
	c := s.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), demoFile(t)); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	if v.Info.Format != "pcap" || v.Info.Link != "ethernet" || v.Info.Stats.Hosts == 0 || len(v.Rows) != v.Info.Stats.Hosts || len(v.Hosts) != len(v.Rows) {
		t.Fatalf("info %+v rows %d", v.Info, len(v.Rows))
	}
	if v.Summary.Hosts != len(v.Rows) || v.Summary.Fingerprints == 0 {
		t.Fatalf("summary %+v", v.Summary)
	}
	again := c.View()
	if again.Info.Version != v.Info.Version || &again.Rows[0] != &v.Rows[0] {
		t.Fatal("view not cached between calls")
	}
	h, ok := c.Host(netip.MustParseAddr(v.Rows[0].Addr))
	if !ok || h.Addr.String() != v.Rows[0].Addr || len(h.Sightings) == 0 {
		t.Fatalf("host %+v", h)
	}
	if _, ok := c.Host(netip.MustParseAddr("192.0.2.254")); ok {
		t.Fatal("host that never appeared")
	}
	fps := c.Fingerprints()
	if len(fps) != v.Summary.Fingerprints || fps[0].Result.Verdict != sigdb.Unknown {
		t.Fatalf("%d fingerprints, first %+v", len(fps), fps[0].Result)
	}
	if s.Get(c.Info().ID) != c || s.Get("nope") != nil || len(s.Infos()) != 1 || s.DB() == nil {
		t.Fatal("set lookup")
	}
}

func TestEmptyFingerprints(t *testing.T) {
	c := New("1", "x", "x", sigdb.Default(), 0)
	if fps := c.Fingerprints(); fps == nil || len(fps) != 0 {
		t.Fatal(fps)
	}
}

func TestSkippedFramesAreCounted(t *testing.T) {
	c := New("1", "x", "x", sigdb.Default(), 0)
	frame := packet.Build(packet.Segment{
		Src: netip.MustParseAddrPort("192.0.2.1:1000"), Dst: netip.MustParseAddrPort("192.0.2.2:80"),
		TTL: 64, Flags: packet.SYN,
	})
	udp := append([]byte{}, frame...)
	udp[14+9] = 17
	c.Add(pcap.Packet{Time: time.Unix(1, 0), Data: frame, Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(2, 0), Data: udp, Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(3, 0), Data: frame[:20], Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(4, 0), Data: frame, Link: pcap.LinkType(999)})
	in := c.Info()
	if in.Stats.Hosts != 1 || in.Skipped["not-tcp"] != 1 || in.Skipped["truncated"] != 1 || in.Skipped["link-type"] != 1 || in.Stats.Frames != 4 {
		t.Fatalf("%+v", in)
	}
}

func TestReadFromBadInput(t *testing.T) {
	c := New("1", "x", "x", sigdb.Default(), 0)
	if err := c.ReadFrom(context.Background(), bytes.NewReader([]byte("not a capture at all, sorry"))); err == nil {
		t.Fatal("want an error")
	}
	// A cut-off file keeps what was read and reports the cut.
	full := demoFile(t).Bytes()
	c = New("2", "x", "x", sigdb.Default(), 0)
	if err := c.ReadFrom(context.Background(), bytes.NewReader(full[:len(full)/2])); err == nil {
		t.Fatal("want a truncation error")
	}
	if c.Info().Stats.Frames == 0 {
		t.Fatal("packets before the cut were lost")
	}
	c.SetError(context.Canceled)
	c.SetLive(true)
	if in := c.Info(); in.Error == "" || !in.Live {
		t.Fatalf("%+v", in)
	}
}

func TestSubscribeCoalesces(t *testing.T) {
	s := NewSet(sigdb.Default(), 0)
	ch, stop := s.Subscribe()
	defer stop()
	c := s.Add("a", "a")
	for range 10 {
		c.SetLive(true)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no change signal")
	}
	select {
	case <-ch:
		t.Fatal("signals were not coalesced")
	default:
	}
	stop()
	c.SetLive(false)
	select {
	case <-ch:
		t.Fatal("signal after stop")
	default:
	}
}

func TestConcurrentReaders(t *testing.T) {
	s := NewSet(sigdb.Default(), 0)
	c := s.Add("live", "demo")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		demo.Replay(ctx, 200, c.Add)
	}()
	deadline := time.After(3 * time.Second)
	for {
		v := c.View()
		if len(v.Rows) > 0 {
			c.Host(netip.MustParseAddr(v.Rows[0].Addr))
			c.Fingerprints()
		}
		_ = s.Infos()
		select {
		case <-deadline:
			cancel()
			<-done
			return
		case <-done:
			return
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
}
