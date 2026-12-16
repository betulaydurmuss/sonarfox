<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
  <img alt="sonarfox" src="docs/assets/wordmark-light.svg" width="440">
</picture>

Passive OS fingerprinting: reads packet captures and tells which systems are on the network from the packets that open TCP connections.

[![ci](https://github.com/betulaydurmuss/sonarfox/actions/workflows/ci.yml/badge.svg)](https://github.com/betulaydurmuss/sonarfox/actions/workflows/ci.yml)
[![codeql](https://github.com/betulaydurmuss/sonarfox/actions/workflows/codeql.yml/badge.svg)](https://github.com/betulaydurmuss/sonarfox/actions/workflows/codeql.yml)
![Go 1.25](https://img.shields.io/badge/go-1.25-ea580c)
[![MIT](https://img.shields.io/badge/license-MIT-78716c)](LICENSE)

## What it does

Every TCP stack opens a connection a little differently. The initial TTL,
the maximum segment size, the window it offers and how that window relates
to the MSS, the window scale, the order of the TCP options and a handful of
small oddities (a set don't-fragment bit with a non-zero IP ID, a reserved
bit, an urgent pointer without the flag) together say a lot about the
system that sent the packet.

sonarfox reads a pcap or pcapng file, takes the SYN of every host that
opened a connection and the SYN+ACK of every host that answered one, turns
each into a one-line **fingerprint**, and scores it against a database of
**signatures**. For each host it reports:

- the most likely system and family, with a score out of 100 and a verdict:
  match, fuzzy or unknown;
- why: every field against the three closest signatures, with the points
  each one earned;
- how far away it is, from the TTL it started with;
- the link it sits behind, from the MSS: Ethernet or Wi-Fi, PPPoE,
  WireGuard, an IPv6 tunnel and more;
- the rate of its TCP timestamp clock, and the uptime that counter implies;
- notes worth a look: several systems behind one address (NAT or a proxy),
  scanner-like stacks, a host probing many targets without being answered,
  a stack whose options say one system and whose TTL says another.

sonarfox only reads files. It never opens a capture device and never sends
a packet, so it can run anywhere a capture can be copied. It has no
dependencies beyond the Go standard library.

## Architecture

```mermaid
flowchart LR
    F[pcap / pcapng<br/>file, upload, growing file] --> R[pcap reader]
    D[demo network] --> C
    R --> C[capture]
    C --> X[packet<br/>link, IP, TCP options]
    X --> P[fingerprint<br/>SYN, SYN+ACK]
    P --> M[sigdb<br/>score, verdict]
    M --> I[inventory<br/>hosts, clocks, notes]
    I --> O[report<br/>table, json, markdown]
    I --> S[panel<br/>API + SSE]
```

The fingerprint format, the scoring and every note are described in
[docs/architecture.md](docs/architecture.md).

## Screenshots

The radar: every host placed by family around the circle and by distance
from the centre, with the families, the hosts worth a look and the newest
ones beside it.

![Radar](docs/screenshots/radar.png)

One host. Three systems share 203.0.113.50, so it is behind NAT; the tabs
switch between them, and the table shows each field of the fingerprint
against the closest signatures with the points it earned.

![A host behind NAT](docs/screenshots/host-shared.png)

A host whose options look like Linux but whose TTL starts at 128: a close
answer, not a match, and a note that says why.

![A close answer](docs/screenshots/host-close.png)

<details>
<summary>Hosts, fingerprints, signatures and the dark theme</summary>

![Hosts](docs/screenshots/hosts.png)
![Fingerprints](docs/screenshots/fingerprints.png)
![Signatures](docs/screenshots/signatures.png)
![Dark theme](docs/screenshots/dark.png)

</details>

## Install

```sh
go install github.com/betulaydurmuss/sonarfox/cmd/sonarfox@latest
```

Or download a binary from the [releases](https://github.com/betulaydurmuss/sonarfox/releases).

## Usage

```sh
# Every host and what it runs
sonarfox scan capture.pcapng

# Only the ones without a confident answer, worst first, as Markdown
sonarfox scan -verdict fuzzy -sort score -format markdown capture.pcap > hosts.md

# Fail a CI step when any host has a warning (NAT, scanner, odd TTL...)
sonarfox scan -fail-on warn capture.pcap

# One host in full: notes, clock, every fingerprint and why
sonarfox host -ip 203.0.113.50 capture.pcap

# The distinct fingerprints, and only the unknown ones
sonarfox fp capture.pcap
sonarfox fp -unmatched capture.pcap

# Score a fingerprint line by hand, and get a signature to start from
sonarfox explain "syn v4 ttl=128 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+"

# The signatures, with your own file added; check a file before using it
sonarfox sigs -sigs mine.sigs
sonarfox sigs -check mine.sigs

# The panel, on files, on a file tcpdump is still writing, or on the demo
sonarfox serve capture.pcap other.pcapng
sonarfox serve -follow /tmp/live.pcap      # with: tcpdump -i eth0 -w /tmp/live.pcap 'tcp[tcpflags] & tcp-syn != 0'
sonarfox serve -demo                       # http://127.0.0.1:8761/

# Write the demo capture to look at in other tools
sonarfox demo -o demo.pcap
```

```
$ sonarfox scan -sort score -limit 4 demo.pcap
HOST           SYSTEM                                   FAMILY   SCORE  HOPS  LINK               ROLE       NOTES
192.0.2.90     Unknown system                           unknown  -      0     Ethernet or Wi-Fi  client     -
203.0.113.130  Linux 3.x and later, Android             linux    79?    13    Ethernet or Wi-Fi  client     ttl
192.0.2.1      Router or switch management plane        network  100    0     minimum-size path  server 22  -
192.0.2.10     Windows 10, 11 or Server 2016 and later  windows  100    0     Ethernet or Wi-Fi  client     -

35 hosts (9 windows, 14 linux, 4 apple, 3 bsd, 1 network, 1 embedded, 2 scanner, 1 unknown) from 117 SYN and 87 SYN+ACK in 1512 frames over 2 min 48 s; 37 distinct fingerprints.
```

```
$ sonarfox explain "syn v4 ttl=128 hops=13 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+"
Linux 3.x and later, Android (fuzzy, 79 of 100)
13 hops away, MTU 1500: Ethernet or Wi-Fi
...
WHY
FIELD   SEEN            Linux 3.x and later, Android (79)   Windows 10, 11 or Server 2016 and later (74)   ...
opts    M,S,T,N,W       ok M,S,T,N,W                        ~ M,N,W,S,T
ttl     128             no 64                               ok 128
win     mss*44 (64240)  ok mss*44,mss*45,...                ok 64240,65535,mss*44
quirks  df,id+          ok df,id+                           ok df,id+
ws      7               ok 7,6,8,9,10                       no 8
```

### Fingerprints

```
syn v4 ttl=64 hops=2 mss=1460 win=mss*44 ws=7 opts=M,S,T,N,W quirks=df,id+
```

| Field | Meaning |
|---|---|
| `syn` / `synack` | which packet: a host opening a connection, or answering one |
| `v4` / `v6` | IP version |
| `ttl` | the initial TTL the stack starts with (32, 64, 128 or 255), read up from the TTL seen |
| `hops` | how far below that the TTL arrived |
| `mss` | maximum segment size |
| `win` | the window, as a multiple of the MSS (`mss*44`), of the MTU (`mtu*4`), or a plain number |
| `ws` | window scale, `-` when the option is absent |
| `opts` | the TCP options in order: `M` MSS, `N` no-op, `W` window scale, `S` SACK permitted, `K` SACK block, `T` timestamps, `E` end of list, `?n` any other kind |
| `quirks` | oddities: `df`, `id+`, `id-`, `ecn`, `0+`, `flow`, `seq-`, `ack+`, `ack-`, `uptr+`, `urgf+`, `pushf+`, `ts1-`, `ts2+`, `opt+`, `exws`, `bad`, `data` |

### Signatures

The built-in database covers Windows, Linux and Android, macOS and iOS,
FreeBSD, OpenBSD, network gear, small embedded stacks and two kinds of
scanner. Add your own with `-sigs`; they are matched alongside it.

```
os Lab camera firmware
family embedded
note Seen on the cameras in building B.
syn ttl=64 mss=1460 win=5840 ws=- opts=M quirks=df
synack ttl=64 win=5840,2920 opts=M quirks=df|-
```

A field may list alternatives (`,` for values, `|` for whole option layouts
and quirk sets). A missing field or `*` matches anything and does not
count; `-` means none. Fields are weighted: options 30, TTL 20, window 20,
quirks 15, window scale 10, MSS 5. The score is the share of the named
fields' weight a fingerprint earns, with half credit for the right options
in another order or for one quirk off. 85 and above is a match, 60 and
above is fuzzy, anything lower is unknown.

### Formats and links

Classic pcap (microsecond and nanosecond, both byte orders) and pcapng with
several interfaces and timestamp resolutions. Ethernet (with VLAN tags),
BSD loopback, raw IP, Linux cooked captures v1 and v2. IPv4 and IPv6. Only
the opening packets of a connection need to be in the capture; a filter
such as `tcp[tcpflags] & tcp-syn != 0` keeps files small, though the clock
estimate needs later packets too.

### Container

```sh
docker build -t sonarfox .
docker run --rm -p 127.0.0.1:8761:8761 -e SONARFOX_TOKEN=change-me sonarfox
```

The image runs the demo. [deploy/docker-compose.yml](deploy/docker-compose.yml)
serves the captures in a folder instead, read-only, with uploads off.

## Limits

A fingerprint describes a TCP stack, not a product. Tuning, a firewall
that rewrites options, a proxy or a VPN all change what the packets say,
and two systems with the same stack look alike. sonarfox says how sure it
is and why, and the notes point at the cases where an answer should not be
taken at face value.

## Security note

sonarfox reads untrusted files: every length in a capture is checked before
use, and the number of hosts and what is kept per host are bounded. The
panel listens on loopback by default; any other address needs `-listen-any`
and a token. Uploads are size-limited and can be turned off with
`-max-upload 0`. The demo uses only documentation addresses (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32). See
[SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Betülay Durmuş. See [LICENSE](LICENSE).
