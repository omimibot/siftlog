# siftlog v0.3.0

[![CI](https://github.com/omimibot/siftlog/actions/workflows/ci.yml/badge.svg)](https://github.com/omimibot/siftlog/actions/workflows/ci.yml)
[![Release](https://github.com/omimibot/siftlog/actions/workflows/release.yml/badge.svg)](https://github.com/omimibot/siftlog/actions/workflows/release.yml)

Find recurring failures in a log, narrow the search to a time window, then follow the file while you reproduce the issue. siftlog runs on Linux, Windows, and macOS. It uses only the Go standard library.

## Install

Download a binary and verify it against `SHA256SUMS.txt` from the [releases page](https://github.com/omimibot/siftlog/releases), or build from the repository with Go 1.22 or later.

```sh
go build -trimpath -ldflags="-s -w" ./cmd/siftlog
./siftlog version
```

On Windows, run `.\siftlog.exe version` after building.

## Linux and macOS

```sh
./siftlog summary --top 5 api.log.gz
cat api.log.gz | ./siftlog summary --json > report.json
./siftlog slice --since -30m --level error,fatal --contains timeout -i api.log
./siftlog bursts --bucket 1m --threshold 2.5 --min-count 3 api.log.gz
./siftlog tail -n 50 -f --level warn,error,fatal api.log
```

## Windows PowerShell

```powershell
.\siftlog.exe summary --json --output report.json .\api.log.gz
.\siftlog.exe slice --since "2026-12-17 10:15:00" --until "2026-12-17 10:45:00" --fields .\api.log
.\siftlog.exe bursts --bucket 5m --baseline mean .\api.log.gz
.\siftlog.exe tail -f --poll 500ms --exit-after 2m --contains timeout .\api.log
```

## Input and output

Pass one or more paths to `summary`, `slice`, `ctf`, or `bursts`. Omit the paths or use `-` for stdin. siftlog reads files in argument order and expands each glob in lexical order, including in Windows cmd.exe and PowerShell. An unmatched pattern is an error. Use explicit paths when rotation order matters.

```sh
siftlog summary app.log.2.gz app.log.1.gz app.log
siftlog slice -H --level error "logs/*.log*"
siftlog bursts "logs/*.log*"
```

`slice -H` (or `--with-filename`) prefixes each matching log line with `<file>:`, including stack frames. In JSON it adds a `filename` field to each entry.

A `.gz` suffix or gzip header triggers decompression, including on pipes. Plain text, JSONL, and logfmt can share a stream. For structured logs, typical fields are `time`, `ts`, `timestamp`, `level`, `severity`, `msg`, `message`, `status`, and `status_code`.

Timestamps can use RFC3339 with fractional seconds, space-separated ISO dates and times, Go's slash-separated dates, comma milliseconds, syslog, or Apache/Nginx access log syntax. Missing zones default to UTC. Syslog dates use the year of the reference clock. CRLF and LF input produce LF output.

Use `--json` or `--format json` for a document with `"schema_version":"1.0"`. Slice and tail stream an `entries` array that closes when the command finishes. Missing timestamps appear as the Go zero time in JSON. Text is the default. With `--output PATH`, siftlog writes a temporary file in the destination directory and renames it after success. It refuses existing symlinks. For live output, use stdout.

Text output uses `--color auto` by default. Use `--color always` to keep colors through a pipe or `--color never` to disable them. A nonempty `NO_COLOR`, JSON output, or `--output` disables coloring even with `always`.

Run `siftlog COMMAND --help` for the flags. Success, including an empty match set, exits with 0. Invalid usage and I/O errors exit with 2.

## Hunting flags and investigating requests

```sh
siftlog ctf "access.log*" auth.log
siftlog ctf --prefix 'TEAM{' --since -1h --format json --output findings.json app.log.gz
echo 'GET /?q=ZmxhZ3tzbW9rZX0= HTTP/1.1' | siftlog ctf -
```

The last example finds `flag{smoke}` on line 1 of stdin. The default search recognizes `flag`, `ctf`, `picoCTF`, `HTB`, `THM`, `DUCTF`, and `SECCON` before a brace-delimited value, ignoring case. Use `--prefix` with a literal, case-sensitive opening string to replace that list.

The JSON report contains four arrays.

- `flags` records the file (`-` for stdin), physical line starting at 1, encoding, and recovered value. The scanner checks raw text, URL escapes and plus signs, and Base64 and hex tokens, including tokens exposed by URL decoding.
- `payloads` shows printable UTF-8 decoded from Base64 or hex tokens at least 24 characters long. Reports can contain secrets.
- `attacks` lists matching lines by category. Look for SQL injection (`sqli`), traversal or local file inclusion (`lfi`), command injection or webshells (`cmdi`), cross-site scripting (`xss`), scanner names (`scanner`), and login failures (`auth`). Three 401 or 403 responses from one IP within a minute add one auth hint per IP. Three untimed denials also count.
- `top_ips` ranks up to 10 sources by the sum of category hits, 4xx responses, and 5xx responses. Ties sort by IP string. Each row includes first and last seen times and the categories triggered. Use `--top N` to change the limit.

Treat matches as leads. The scanner prefers structured source fields such as `src_ip`, `client_ip`, and `remote_addr`, then falls back to the first IP in the entry. Check the original line before attributing activity to a client.

## Reading a summary

Each entry includes its indented lines and recognized Python, Java, or Go stack frames. The report counts entries and physical lines separately. CRITICAL maps to FATAL and WARNING to WARN. HTTP codes are counted independently of severity.

The sparkline shows the fraction of ERROR and FATAL entries in each UTC interval. A dot means no errors, and `@` means every entry was an error. Intervals start at one minute and double as needed to fit 60 columns. JSON includes the start, counts, and rate of each interval. Untimed entries contribute to totals and templates only.

The top 10 error, fatal, and warning templates are ranked by count, then alphabetically. Change the limit with `--top`. For example, `connection to 10.0.0.8 failed after 42 attempts` becomes `connection to <IP> failed after <NUM> attempts`. UUIDs, hex IDs, ISO timestamps, and quoted strings also get placeholders. JSON retains the first sample and the earliest and latest observed times. Samples and raw lines can contain sensitive values.

Summary memory is bounded for fixed entry size and top limit. At 4,096 distinct templates the counter writes a sorted run to the system temporary directory. It merges runs for exact counts and removes them on return. Allow temporary disk space for high-cardinality input.

## Comparing two logs

```sh
siftlog diff baseline.log.gz canary.log
siftlog diff --spike-ratio 2 --min-delta 3 --top 20 baseline.log canary.log
siftlog diff --fail-on-new --format json --output changes.json baseline.log canary.log
```

Compare similar traffic volumes over equal time spans. Deltas are target counts minus baseline counts. The same inclusive `--since` and `--until` bounds apply to both inputs. Either input can be `-`.

The report shows FATAL, ERROR, WARN and INFO deltas plus HTTP 4xx and 5xx deltas. It groups ERROR, FATAL and WARN messages using the summary normalizer and keeps one counter per distinct template in memory.

- `new_templates` appeared only in the target.
- `spiking_templates` appeared in both logs. By default the target count must at least double and increase by at least three.
- `resolved_templates` appeared only in the baseline.

Each list shows up to `--top` results (default 10), highest count first, using baseline counts for resolved templates. JSON rows include `template`, `baseline_count`, `target_count` and `delta`. The `level_deltas` and `http_deltas` maps cover the full comparison.

With `--fail-on-new`, siftlog writes the report and exits 1 if any new template includes an ERROR or FATAL, even outside the displayed results. New warnings alone leave the exit code at 0. The JSON field `has_new_errors` records this check regardless of the flag.

## Slicing a trace

```sh
./siftlog slice --now 2026-12-17T12:00:00Z --since -1d --until -2h \
  --level error,fatal --regex 'timeout|refused' -i --exclude healthcheck api.log.gz
```

Both bounds are inclusive. Use RFC3339, `YYYY-MM-DD HH:MM:SS`, `YYYY-MM-DD` (midnight UTC), or a duration relative to the current clock or `--now`. A day is 24 hours. A time bound skips untimed entries.

All filters must match. Time and level apply to the parent. Literal `--contains`, literal `--exclude`, and Go `--regex` search the full entry, so matching a frame prints its parent and siblings too. Use `-i` or `--ignore-case` for case-insensitive searches. In text mode `--fields` appends indented JSON for extracted fields.

## Investigating bursts

By default, siftlog counts ERROR and FATAL entries per minute and takes the median across the observed time range, including empty intervals. A zero median falls back to the mean. Select `--baseline mean` to use the mean throughout. A window needs at least 3 errors and strictly more than 2.5 times the baseline by default. Each result includes its start, exclusive end, count, multiplier, and most frequent template. Burst analysis stores template counts per populated error bucket.

## Following a file

Tail starts with the last 20 physical lines of an uncompressed file. Use `-n 0 -f` to see only new lines. Follow mode polls every 200ms, resumes at byte zero after visible truncation or replacement, and waits through gaps during rotation. A truncate and regrowth beyond the previous offset between polls can go undetected. Stack grouping in follow mode applies within each poll batch. Incomplete lines wait for a newline or shutdown. Stop with Ctrl+C or set `--exit-after 30s`.
