# Changelog

## v0.3.0 — 2026-12-17

- Added `siftlog ctf` to find flags in plain text, URL escapes, Base64, and hex. Matches include the source file, line number, and encoding.
- Added attack indicators, suspicious IP rankings, and printable payload extraction to the text and JSON reports.
- Extended CI smoke tests to cover a Base64 flag in an HTTP request.

## v0.2.0 — 2026-12-17

- Read multiple files and glob patterns in `summary`, `slice` and `bursts`. Use `slice -H` to show the source of each line.
- Compare two logs with `diff`. Review new, spiking and resolved templates alongside severity and HTTP deltas, or gate a deployment with `--fail-on-new`.
- Highlight levels and headings in terminals. Control color with `--color` or `NO_COLOR`.

## v0.1.0 — 2026-12-17

Initial release.

- Summarize text, JSONL, logfmt, and gzip streams with error timelines and exact template counts.
- Slice by timestamp, severity, and message while retaining stack traces.
- Detect spikes against a median or mean baseline.
- Follow log files through truncation and rotation on Linux, macOS, and Windows.
- Export text or versioned JSON with atomic file replacement.
