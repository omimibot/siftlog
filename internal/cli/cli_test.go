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
		if !strings.Contains(invoke(t, "", 0, v), "0.1.0") {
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
