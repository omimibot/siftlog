# Changelog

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
