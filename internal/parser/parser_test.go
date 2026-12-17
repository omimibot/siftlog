package parser

import (
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 17, 10, 15, 0, 0, time.UTC)

func TestFormats(t *testing.T) {
	for _, tc := range []struct {
		s, l string
		c    int
	}{
		{`{"timestamp":"2026-12-17T10:15:00.123456789Z","level":"critical","status":503,"message":"oops"}`, "FATAL", 503},
		{`time="2026-12-17 10:15:00" level=warning msg='hello world' status=302`, "WARN", 302},
		{"Dec 17 10:15:00 host DEBUG HTTP/1.1 404", "DEBUG", 404},
		{`[17/Dec/2026:10:15:00 +0000] "GET / HTTP/1.1" 200 408`, "", 200},
		{"2026/12/17 10:15:00.000 INFO 301", "INFO", 301},
		{"2026-12-17 10:15:00,123 ERROR status: 500", "ERROR", 500},
		{"2026-12-17T11:15:00+01:00 TRACE", "TRACE", 0},
	} {
		e := Parse(tc.s, now)
		if !e.Time.Truncate(time.Second).Equal(now) || e.Level != tc.l || e.Status != tc.c {
			t.Errorf("%+v", e)
		}
	}
	if e := Parse(`level=error msg="disk full"`, now); e.Message != "disk full" || e.Fields["level"] != "error" {
		t.Fatal(e)
	}
	for _, s := range []string{"{oops", "not a date", "Dec 99 12:44:22", "status=999"} {
		if e := Parse(s, now); !e.Time.IsZero() || e.Status != 0 {
			t.Fatal(e)
		}
	}
}

func TestStreams(t *testing.T) {
	data := "ERROR a\r\nTraceback (most recent call last):\n  File x\nValueError: bad\nERROR b\nat foo\nCaused by: x\nERROR c\n\ngoroutine 1 [running]:\nmain.main()\n\tmain.go:3\nINFO " + strings.Repeat("x", 100000)
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write([]byte(data))
	z.Close()
	for _, name := range []string{"plain", "", "log.gz"} {
		r := data
		if name != "plain" {
			r = buf.String()
		}
		var got []Entry
		err := Read(strings.NewReader(r), name, now, func(e Entry) error { got = append(got, e); return nil })
		if err != nil || len(got) != 4 || got[0].Lines != 4 || got[1].Lines != 3 || got[2].Lines != 5 || !strings.Contains(got[2].Raw, "main.main()") {
			t.Fatal(err, len(got))
		}
	}
	fail := errors.New("stop")
	emit := func(Entry) error { return fail }
	if Read(strings.NewReader(data), "", now, emit) != fail || Read(strings.NewReader(data), "bad.gz", now, emit) == nil {
		t.Fatal("expected failure")
	}
}

func TestPartialLines(t *testing.T) {
	var got []Entry
	pending := ""
	for _, part := range []string{"ERR", "OR broken\r", "\n  details\nINFO next\n"} {
		err := ReadBatch(strings.NewReader(part), now, func(e Entry) error { got = append(got, e); return nil }, &pending)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 2 || got[0].Raw != "ERROR broken\n  details" || pending != "" {
		t.Fatal(got, pending)
	}
}
