# Contributing

Issues and pull requests are welcome.

- Keep to the standard library; sonarfox has no dependencies and should
  stay that way.
- Run `go test -race ./...` and `golangci-lint run` before opening a pull
  request.
- New or better signatures are the most useful contribution. Run
  `sonarfox fp -unmatched capture.pcap` on a capture of a system you know,
  turn its line into a record with `sonarfox explain "<line>"`, check the
  file with `sonarfox sigs -check`, and add it to
  `internal/sigdb/default.sigs` with a case in `sigdb_test.go`. Say where
  the values come from: the system's version and whether it was tuned.
- A host judged wrongly is the next most useful report. The `host` command
  prints every field against the closest signatures; paste that, or a small
  capture with anything private replaced.
- The demo capture is built by hand in `internal/demo`; a new kind of host
  belongs there with an expectation in `demo_test.go`.
- The panel is plain HTML, CSS and JavaScript under `internal/server/ui`.
  The content security policy forbids inline scripts and styles, including
  `style` attributes in markup.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).
