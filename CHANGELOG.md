# Changelog

## v0.1.0 — 2026-12-17

Initial release.

- Summarize text, JSONL, logfmt, and gzip streams with error timelines and exact template counts.
- Slice by timestamp, severity, and message while retaining stack traces.
- Detect spikes against a median or mean baseline.
- Follow log files through truncation and rotation on Linux, macOS, and Windows.
- Export text or versioned JSON with atomic file replacement.
