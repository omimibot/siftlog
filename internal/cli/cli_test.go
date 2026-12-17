package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invoke(t *testing.T, input string, code int, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	if got := Run(args, strings.NewReader(input), &out, &stderr); got != code || code != 0 && stderr.Len() == 0 {
		t.Fatalf("%v: got %d %s %s", args, got, stderr.String(), out.String())
	}
	return out.String()
}

func TestCLI(t *testing.T) {
	const log = "2026-12-17 12:00:00 INFO ok\n2026-12-17 12:03:00 ERROR fail\n  stack\n2026-12-17 12:03:01 ERROR fail\n2026-12-17 12:03:02 ERROR fail\n"
	p := filepath.Join(t.TempDir(), "file.log")
	if err := os.WriteFile(p, []byte(log), 0600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write([]byte(log))
	z.Close()
	for _, cmd := range []string{"summary", "bursts", "slice"} {
		s := invoke(t, buf.String(), 0, cmd, "--format", "json", "-")
		if !json.Valid([]byte(s)) || !strings.Contains(s, `"schema_version":"1.0"`) || !strings.Contains(s, "fail") {
			t.Fatal(s)
		}
	}
	if s := invoke(t, "", 0, "slice", p, "--since", "-1m", "--now", "2026-12-17T12:04:00Z", "--level", "error", "-i", "--contains", "STACK"); s != "2026-12-17 12:03:00 ERROR fail\n  stack\n" {
		t.Fatal(s)
	}
	if s := invoke(t, "", 0, "tail", "-f", "--exit-after", "20ms", "--poll", "5ms", "-n", "1", p); !strings.Contains(s, "12:03:02") {
		t.Fatal(s)
	}
	for _, v := range []string{"version", "-V", "--version"} {
		if !strings.Contains(invoke(t, "", 0, v), "0.3.0") {
			t.Fatal(v)
		}
	}
	invoke(t, "", 0, "--help")
	invoke(t, "", 0, "summary", "--help")
	for _, args := range []string{"wat", "slice --since bad", "slice --regex [", "slice --now bad", "tail", "tail -n -2 x", "bursts --bucket 0", "summary --top -1", "summary --bad", "summary --format csv", "summary a b", "summary missing", "bursts missing", "slice missing", "summary --json a b"} {
		invoke(t, "", 2, strings.Fields(args)...)
	}
	invoke(t, "", 2)
}

func fixture(t *testing.T, dir, name, data string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if strings.HasSuffix(name, ".gz") {
		var buf bytes.Buffer
		z := gzip.NewWriter(&buf)
		if _, err := z.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		data = buf.String()
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMultiple(t *testing.T) {
	dir := t.TempDir()
	const failure = "2026-12-17 10:05:00 ERROR failed\n  trace\n"
	a := fixture(t, dir, "a.log.gz", "2026-12-17 10:00:00 INFO start\n"+failure)
	b := fixture(t, dir, "b.log", failure+failure)
	glob := filepath.Join(dir, "*.log*")
	for _, args := range [][]string{{a, b}, {glob}} {
		for cmd, want := range map[string]string{"summary": `"total_entries":4`, "bursts": `"count":3`, "slice": `"entries":[`} {
			out := invoke(t, "", 0, append([]string{cmd, "--json"}, args...)...)
			if !json.Valid([]byte(out)) || !strings.Contains(out, want) {
				t.Fatal(out)
			}
		}
		for _, flag := range []string{"--with-filename", "-H"} {
			out := invoke(t, "", 0, append([]string{"slice", flag, "--level", "ERROR"}, args...)...)
			prefixed := func(path string) string { return path + ":2026-12-17 10:05:00 ERROR failed\n" + path + ":  trace\n" }
			if out != prefixed(a)+prefixed(b)+prefixed(b) {
				t.Fatal(out)
			}
		}
	}
	if out := invoke(t, "INFO stdin\n", 0, "slice", b, "-", "-H"); !strings.HasSuffix(out, "-:INFO stdin\n") {
		t.Fatal(out)
	}
	for _, pattern := range []string{"[", filepath.Join(dir, "missing*")} {
		invoke(t, "", 2, "summary", pattern)
	}
	invoke(t, "", 2, "tail", a, b)
}

func TestDiff(t *testing.T) {
	dir := t.TempDir()
	a := fixture(t, dir, "base.gz", "level=error msg=\"retry 1\" status=404\nWARN gone\nINFO ok\n")
	b := fixture(t, dir, "target.gz", strings.Repeat(`{"level":"ERROR","msg":"retry 2","status":503}`+"\n", 4)+"FATAL dead\nWARN slow\nWARN slow\n")
	out := invoke(t, "", 1, "diff", a, b, "--fail-on-new", "--format", "json")
	var report struct {
		Schema string `json:"schema_version"`
		New    []struct {
			Template string
			Count    int `json:"target_count"`
		} `json:"new_templates"`
		Spikes   []struct{ Delta int }       `json:"spiking_templates"`
		Resolved []struct{ Template string } `json:"resolved_templates"`
		Levels   map[string]int              `json:"level_deltas"`
		HTTP     map[string]int              `json:"http_deltas"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil || report.Schema != "1.0" || len(report.New) != 2 || report.New[0].Count != 2 || report.New[0].Template != "WARN slow" || len(report.Spikes) != 1 || report.Spikes[0].Delta != 3 || len(report.Resolved) != 1 || report.Resolved[0].Template != "WARN gone" || report.Levels["FATAL"] != 1 || report.Levels["INFO"] != -1 || report.Levels["ERROR"] != 3 || report.Levels["WARN"] != 1 || report.HTTP["4xx"] != -1 || report.HTTP["5xx"] != 4 {
		t.Fatal(out, err)
	}
	dest := filepath.Join(dir, "report")
	invoke(t, "", 1, "diff", "--top", "1", "--fail-on-new", "--output", dest, a, b)
	data, err := os.ReadFile(dest)
	if err != nil || strings.Contains(string(data), "dead") || !strings.Contains(string(data), "WARN slow") {
		t.Fatal(string(data), err)
	}
	invoke(t, "WARN only", 0, "diff", "--fail-on-new", a, "-")
	invoke(t, "ERROR new", 1, "diff", "--fail-on-new", a, "-")
	invoke(t, "", 0, "diff", "--fail-on-new", b, b)
	invoke(t, "2026-12-17 00:00:00 ERROR new", 0, "diff", "--fail-on-new", "--since", "2026-12-18", "--until", "2026-12-19", a, "-")
	for _, args := range [][]string{{"--spike-ratio", "5"}, {"--min-delta", "4"}} {
		if out := invoke(t, "", 0, "diff", a, b, args[0], args[1]); strings.Contains(out, "retry") {
			t.Fatal(out)
		}
	}
	for _, args := range []string{"diff", "diff - -", "diff --spike-ratio NaN a b", "diff --min-delta -1 a b", "diff missing -", "slice --color bad"} {
		invoke(t, "", 2, strings.Fields(args)...)
	}
}

func TestColor(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	dir := t.TempDir()
	a := fixture(t, dir, "log", "INFO ok\nERROR fail\n")
	for _, cmd := range []string{"summary", "slice", "bursts", "diff", "tail"} {
		args := []string{cmd, "--color", "always", a}
		if cmd == "diff" {
			args = append(args, a)
		}
		if out := invoke(t, "", 0, args...); !strings.Contains(out, "\x1b[") {
			t.Fatal(cmd, out)
		}
	}
	for _, args := range [][]string{{}, {"--color", "never"}, {"--color", "always", "--json"}} {
		if out := invoke(t, "ERROR fail", 0, append([]string{"slice"}, args...)...); strings.Contains(out, "\x1b") || strings.Contains(out, `\u001b`) {
			t.Fatal(out)
		}
	}
	dest := filepath.Join(dir, "out")
	invoke(t, "ERROR fail", 0, "slice", "--output", dest, "--color", "always")
	if data, err := os.ReadFile(dest); err != nil || string(data) != "ERROR fail\n" {
		t.Fatal(err, string(data))
	}
	t.Setenv("NO_COLOR", "1")
	if out := invoke(t, "WARN bad", 0, "slice", "--color", "always"); out != "WARN bad\n" {
		t.Fatal(out)
	}
}

func TestAutoColorRedirect(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	f, err := os.CreateTemp(t.TempDir(), "redirect")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if useColor("auto", f) {
		t.Fatal("color enabled on regular file")
	}
}

func TestCTF(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log.gz")
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write([]byte("2026-01-01 00:02:00 GET /?q=ZmxhZ3tzbW9rZX0="))
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{a: []byte("2026-01-01 00:00:00 flag{early}\n2026-01-01 00:01:00 ok\n  flag{trace}\n"), b: buf.Bytes()} {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dest := filepath.Join(dir, "report.json")
	if got := invoke(t, "2026-01-01 00:02:01 flag{late}", 0, "ctf", "--since", "2026-01-01T00:01:00Z", "--until", "2026-01-01T00:02:00Z", "--output", dest, "--format", "json", filepath.Join(dir, "*.log*"), "-"); got != "" {
		t.Fatal(got)
	}
	data, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	var r struct {
		Schema string `json:"schema_version"`
		Flags  []struct {
			File, Encoding, Value string
			Line                  int
		}
	}
	if err := json.Unmarshal(data, &r); err != nil || r.Schema != "1.0" || len(r.Flags) != 2 || r.Flags[0].File != a || r.Flags[0].Line != 3 || r.Flags[1].File != b || r.Flags[1].Line != 1 || r.Flags[1].Encoding != "base64" || r.Flags[1].Value != "flag{smoke}" {
		t.Fatal(string(data), err)
	}
	const line = "192.0.2.1 sqlmap FLAG{ok} CTF{skip} ?q=68656c6c6f20776f726c6421"
	for _, mode := range []string{"always", "never", "auto"} {
		t.Setenv("NO_COLOR", "")
		out := invoke(t, line, 0, "ctf", "--prefix", "FLAG{", "--color", mode)
		if strings.Contains(out, "\x1b") != (mode == "always") || !strings.Contains(out, "FLAG{ok}") || strings.Contains(out, "skip") || !strings.Contains(out, "hello world!") || !strings.Contains(out, "scanner") {
			t.Fatal(out)
		}
	}
	t.Setenv("NO_COLOR", "1")
	if strings.Contains(invoke(t, line, 0, "ctf", "--color", "always"), "\x1b") {
		t.Fatal("NO_COLOR")
	}
	invoke(t, "", 0, "ctf", "--json")
	for _, args := range []string{"ctf --top -1", "ctf --since bad", "ctf --format csv", "ctf --color bad", "ctf missing.log", "ctf --prefix"} {
		invoke(t, "", 2, strings.Fields(args)...)
	}
}
