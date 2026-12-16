# Architecture

sonarfox is one binary with no dependencies outside the Go standard
library. A capture moves through six stages; the CLI and the panel share
all of them.

```mermaid
flowchart LR
    F[pcap / pcapng file<br/>upload, or growing file] --> R[pcap<br/>reader, follow]
    D[demo<br/>hand-built network] --> C
    R --> C[capture<br/>decode + feed]
    C --> X[packet<br/>link, IP, TCP options]
    X --> P[fingerprint<br/>one line per opening packet]
    P --> M[sigdb<br/>score, verdict]
    M --> I[inventory<br/>hosts, clocks, notes]
    I --> O[report<br/>table, json, markdown]
    I --> S[server<br/>API, SSE, panel]
```

## Packages

| Package | Job |
|---|---|
| `internal/pcap` | Reads classic pcap (micro- and nanosecond, either byte order) and pcapng (section, interface, enhanced, simple and obsolete packet blocks; `if_tsresol` and `if_tsoffset`). Writes classic pcap. `Follow` turns a file still being written into a reader that waits at its end. |
| `internal/packet` | Ethernet with VLAN tags, BSD null and loop, raw IP, Linux cooked v1 and v2; IPv4 and IPv6. Keeps what a fingerprint needs: TTL, IP ID, the don't-fragment bit, IP options, the flow label, the TCP flags and reserved bits, and every TCP option in order, including what follows an end-of-list marker and options that are cut or malformed. `Build` makes frames for tests and the demo. |
| `internal/fingerprint` | Turns a SYN or SYN+ACK into a `Fingerprint`, prints it as one line and parses the line back. Works out the initial TTL and hops, the window rule, the option layout and the quirks, and guesses the link from the MSS. |
| `internal/sigdb` | The signature format, the built-in database (`default.sigs`, embedded), loading and merging extra files, and the scoring. |
| `internal/inventory` | One `Host` per address: its distinct fingerprints and their results, the best guess, the timestamp clock, the hosts and ports it talked to, and notes. Bounded in hosts and in what each keeps. `Summarize` counts families, verdicts, links, distances and notes. |
| `internal/capture` | Decodes packets into the inventory under a lock, caches the view by version, and tells subscribers when anything changed. |
| `internal/report` | Table, JSON and Markdown output for `scan`, `host`, `fp`, `explain` and `sigs`. |
| `internal/demo` | A small network built packet by packet: an office, servers on the internet, NAT, PPPoE and WireGuard links, IPv6, a scanner, crafted packets, a tuned stack and an unknown device. Each host has its own stack profile and timestamp clock. |
| `internal/server` | JSON API, server-sent events, upload, report download, the fingerprint explainer and the embedded panel. |

## From packet to fingerprint

Only two packets are looked at: a SYN (a host opening a connection) and a
SYN+ACK (a host answering one). Everything else feeds at most the clock of
a host that is already known.

- **TTL.** The initial TTL is the next of 32, 64, 128 and 255 at or above
  the TTL seen; hops are the difference. IPv6 uses the hop limit the same
  way.
- **Window.** If the window is an exact multiple of the MSS it is written
  `mss*N`, else of the MTU (`mtu*N`), else as a number. Stacks size their
  first window in segments, so the rule survives a different MSS.
- **Options.** The layout is the order of option kinds, one letter each:
  `M,N,W,N,N,T,S,E`. The values that vary (MSS, window scale) are kept in
  their own fields; timestamps and SACK blocks only by presence.
- **Quirks** are the oddities a stack shows or a crafted packet gives away:

| Quirk | Meaning |
|---|---|
| `df` | the don't-fragment bit is set |
| `id+` | the IP ID is not zero although don't-fragment is set |
| `id-` | the IP ID is zero although don't-fragment is not set |
| `ecn` | explicit congestion notification is offered |
| `0+` | a reserved TCP header bit is set |
| `flow` | the IPv6 flow label is set |
| `seq-` | the sequence number is zero |
| `ack+` | a SYN carries an acknowledgement number |
| `ack-` | a SYN+ACK acknowledges zero |
| `uptr+` | an urgent pointer without the URG flag |
| `urgf+` | the URG flag is set |
| `pushf+` | the PSH flag is set |
| `ts1-` | the own timestamp is zero |
| `ts2+` | a SYN echoes a timestamp it cannot have seen |
| `opt+` | bytes after the end-of-options marker |
| `exws` | a window scale above 14 |
| `bad` | the options are malformed |
| `data` | the packet carries data |

- **Link.** The MTU is the MSS plus 40 (IPv4) or 60 (IPv6), looked up in a
  table of the usual sizes: 1500 Ethernet or Wi-Fi, 1492 PPPoE, 1480 an
  IP-in-IP or 6in4 tunnel, 1476 GRE, 1450 VXLAN, 1440 IPsec or L2TP, 1420
  WireGuard, 1400 another VPN, 1280 the IPv6 minimum, and more; loopback
  and jumbo frames above, minimum-size paths below.

## Scoring

A signature names some of the fields `ttl`, `win`, `ws`, `mss`, `opts`,
`quirks` (and `v` to limit it to one IP version). Each named field has a
weight:

| Field | Weight |
|---|---|
| opts | 30 |
| ttl | 20 |
| win | 20 |
| quirks | 15 |
| ws | 10 |
| mss | 5 |

The score is `round(100 × earned / weight of the named fields)`, so a
signature that leaves the MSS open is judged on the rest alone. A field
earns its full weight when the fingerprint's value is one of the
alternatives. Two things earn half: the same options in another order, and
quirks that differ by one. `ecn` and `flow` are left out of the comparison,
because they follow settings and paths rather than the stack; for IPv6,
`df`, `id+` and `id-` are left out as well. A signature that names no field
at all is refused when the file is loaded.

Each record (one `os` block) is scored by its best signature of the same
kind, and the three best records are kept. The verdict comes from the top
score: **match** at 85 or more, **fuzzy** at 60 or more, **unknown** below.

A host's guess is the best result among its SYN fingerprints, or its SYN+ACK
fingerprints if it never opened a connection.

## The timestamp clock

For each connection a host keeps the first and last timestamp value it sent
and when. A connection that lasts at least a second gives a rate in ticks
per second. The median over connections is taken, and if it lies within 10%
of a common rate (1, 10, 100, 250, 300 or 1000 Hz) it is snapped to it. The
last timestamp divided by that rate is the time since the counter started:
the uptime, unless the stack adds a random offset, as Linux does per
connection.

## Notes

| Code | Level | When |
|---|---|---|
| `shared` | warn | more than one stack opens connections from the address: different families, or the same family more than a hop apart |
| `crafted` | bad | the best match is a scanner or crafted-packet signature |
| `probing` | bad | SYNs to 16 or more host and port pairs and not one SYN+ACK sent |
| `ttl` | warn | a fuzzy answer whose only real miss is the TTL: a proxy, a VM's NAT or a tuned stack |
| `unknown` | info | no signature fits |
| `link` | info | the MTU is below 1500 |
| `clock` | info | the timestamp clock was measured at a common rate |

## The panel

The panel is plain HTML, CSS and JavaScript embedded in the binary, served
under a content security policy that allows nothing inline and nothing from
other hosts. It reads the API and redraws when the server sends an event:

| Route | Returns |
|---|---|
| `GET /api/meta` | version, whether uploads are on, and the captures |
| `GET /api/captures`, `POST /api/captures` | the captures, and upload of a new one |
| `GET /api/captures/{id}` | info, summary and one row per host |
| `GET /api/captures/{id}/hosts/{addr}` | one host in full |
| `GET /api/captures/{id}/fingerprints` | the distinct fingerprints |
| `GET /api/captures/{id}/report?format=` | the scan as a file |
| `GET /api/signatures` | the database |
| `POST /api/explain` | a fingerprint line scored, with a signature to start from |
| `GET /api/stream` | server-sent events when a capture changes |
