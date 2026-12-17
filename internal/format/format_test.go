package format

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/omimibot/siftlog/internal/analyze"
	"github.com/omimibot/siftlog/internal/parser"
)

func TestOutput(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "out")
	write := func(w io.Writer) error { _, err := io.WriteString(w, "ok"); return err }
	if Output(p, nil, write) != nil || Output(p, nil, write) != nil || Output("-", io.Discard, write) != nil {
		t.Fatal("write")
	}
	fail := errors.New("failed")
	if Output(p, nil, func(w io.Writer) error { write(w); return fail }) != fail {
		t.Fatal("failure lost")
	}
	data, err := os.ReadFile(p)
	files, _ := os.ReadDir(dir)
	if err != nil || string(data) != "ok" || len(files) != 1 {
		t.Fatal(err, files)
	}
	if Output(dir, nil, write) == nil || Output(filepath.Join(p, "out"), nil, write) == nil {
		t.Fatal("invalid target")
	}
	if err := os.Symlink(p, p+"link"); err == nil && Output(p+"link", nil, write) == nil {
		t.Fatal("symlink")
	}
}

func TestReports(t *testing.T) {
	s := analyze.NewSummary()
	defer s.Close()
	s.Add(parser.Parse("ERROR broken", time.Now()))
	s.Finish(1)
	b := analyze.NewBursts(time.Minute)
	b.Spikes = []analyze.Window{{Top: "broken"}}
	for _, j := range []bool{false, true} {
		var buf bytes.Buffer
		for _, v := range []any{s, b} {
			buf.Reset()
			if err := Color(false).Report(&buf, v, j); err != nil || !strings.Contains(buf.String(), "broken") || j && !json.Valid(buf.Bytes()) {
				t.Fatal(err, buf.String())
			}
		}
		buf.Reset()
		err := Color(false).Entries(&buf, j, true, func(emit func(parser.Entry) error) error {
			return parser.Read(strings.NewReader("msg=broken\nINFO ok"), "", time.Now(), emit)
		})
		if err != nil || !strings.Contains(buf.String(), "broken") || j && !json.Valid(buf.Bytes()) || !j && !strings.Contains(buf.String(), `"msg": "broken"`) {
			t.Fatal(buf.String(), err)
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestWriteFailure(t *testing.T) {
	for _, v := range []any{analyze.NewSummary(), analyze.NewBursts(time.Minute)} {
		if Color(false).Report(brokenWriter{}, v, false) != io.ErrClosedPipe {
			t.Fatal("lost report error")
		}
	}
	for _, j := range []bool{true, false} {
		if Color(false).Entries(brokenWriter{}, j, false, func(emit func(parser.Entry) error) error { return emit(parser.Entry{}) }) != io.ErrClosedPipe {
			t.Fatal("lost entry error")
		}
	}
}

func TestColor(t *testing.T) {
	var buf bytes.Buffer
	c := Color(true)
	err := c.Entries(&buf, false, false, func(emit func(parser.Entry) error) error {
		return emit(parser.Entry{Filename: "app", Raw: "INFO WARN error FATAL\n  trace"})
	})
	if err != nil || buf.String() != "app:\x1b[36mINFO\x1b[0m \x1b[33mWARN\x1b[0m \x1b[31merror\x1b[0m \x1b[31mFATAL\x1b[0m\napp:  trace\n" {
		t.Fatal(buf.String(), err)
	}
	for _, j := range []bool{true, false} {
		buf.Reset()
		err := c.Report(&buf, &analyze.Diff{New: []analyze.Change{{Template: "ERROR foo", Target: 2, Delta: 2}}}, j)
		if err != nil || j && !json.Valid(buf.Bytes()) || !j && !strings.Contains(buf.String(), "\x1b[1mNew templates:\x1b[0m\n  0 -> 2 (+2)") {
			t.Fatal(buf.String(), err)
		}
	}
}
