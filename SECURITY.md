# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisories](https://github.com/betulaydurmuss/sonarfox/security/advisories/new)
rather than a public issue.

## What sonarfox touches

- It is passive. It only reads capture files: the ones named on the command
  line, standard input for `scan -`, and files uploaded through the panel.
  It never opens a socket to capture, probe or send packets, and it writes
  nothing except the file `sonarfox demo -o` is asked to create.
- Capture files are untrusted input. Every length in them is checked before
  it is used: a record larger than 256 KiB, a block that claims more bytes
  than it holds, or a TCP option that runs past its header stops that read
  or is marked as a quirk, never a large allocation or a panic. The
  decoders are covered by tests with cut and malformed frames.
- Memory is bounded per capture: at most 50 000 hosts (`-max-hosts`), and
  per host 32 distinct fingerprints, 64 connections for the timestamp
  clock, 1 024 probe targets and 64 listening ports.
- Signature files given with `-sigs` are parsed strictly; a bad line is
  reported with its file and line number and nothing is loaded.

## The panel

- A capture says which systems run where. The panel listens on
  `127.0.0.1:8761`. An address outside loopback needs `-listen-any`, and
  then also a token (`-token` or `$SONARFOX_TOKEN`).
- With a token set, every API request must carry it as a bearer header or a
  `token` query parameter, compared in constant time. `/healthz` and the
  static page are the only open routes; the page asks for the token.
- Uploads are limited by `-max-upload` (256 MiB by default) and can be
  turned off with `-max-upload 0`. An upload that is not a capture is
  refused before anything is kept. Uploaded names are reduced to letters,
  digits, dot, dash and underscore. The fingerprint box takes at most 4 KiB.
- Addresses and names are shown as text, never as HTML, and the pages are
  served under a strict content security policy: scripts and styles come
  from the binary itself, nothing inline, no third-party hosts.
