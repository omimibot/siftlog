package analyze

import (
	"testing"
	"time"

	"github.com/omimibot/siftlog/internal/parser"
)

var now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func TestSummary(t *testing.T) {
	s := NewSummary()
	defer s.Close()
	for _, line := range []string{"2026-12-17 12:02:00 ERROR 503", "2026-12-17 12:00:00 INFO", "2026-12-17 12:00:20 FATAL", "WARN foo", "unknown"} {
		if err := s.Add(parser.Parse(line, now)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Finish(2); err != nil || s.Entries != 5 || s.Lines != 5 || s.HTTP["5xx"] != 1 || s.Levels["UNKNOWN"] != 1 || s.Sparkline != "+.@" || len(s.Top) != 2 {
		t.Fatal(s, err)
	}
	s2 := NewSummary()
	defer s2.Close()
	for _, v := range []int64{-1, 0, 86400} {
		s2.Add(parser.Entry{Time: time.Unix(v, 0)})
	}
	s2.Finish(0)
	if len(s2.Timeline) > 60 || s2.Timeline[0].Total != 1 {
		t.Fatal(s2)
	}
}

func TestFilter(t *testing.T) {
	for _, start := range []string{"-1d", "-30m", "-2h", "2026-12-17", "2026-12-17 12:00:00", "2026-12-17T12:00:00Z"} {
		f, err := NewFilter(start, "2026-12-17T12:00:00Z", "warning,error", "foo", "bar", "X[0-9]", true, now)
		e := parser.Entry{Time: now, Level: "WARN", Raw: "FOO\nx3"}
		if err != nil || !f.Match(e) {
			t.Fatal(start, err)
		}
		e.Raw += " BAR"
		if f.Match(e) {
			t.Fatal("exclude")
		}
		e.Raw = "foo x3"
		e.Time = now.Add(1)
		if f.Match(e) {
			t.Fatal("until")
		}
		e.Time = time.Time{}
		if f.Match(e) {
			t.Fatal("missing")
		}
	}
	for _, v := range [][4]string{{"oops"}, {"", "bad"}, {"", "", "bad"}, {"", "", "", "["}, {"-1h", "-2h"}} {
		if _, err := NewFilter(v[0], v[1], v[2], "", "", v[3], false, now); err == nil {
			t.Fatal(v)
		}
	}
}

func TestBursts(t *testing.T) {
	b := NewBursts(time.Minute)
	b.Finish(2, 3, false)
	b.Add(parser.Entry{})
	for i, n := range []int{1, 5, 1, 6, 1} {
		for j := 0; j < n; j++ {
			b.Add(parser.Entry{Time: now.Add(time.Minute * time.Duration(i)), Level: "ERROR", Message: "bad 42"})
		}
	}
	b.Finish(2.5, 3, false)
	if b.Baseline != 1 || len(b.Spikes) != 2 || b.Spikes[0].Factor != 5 || b.Spikes[1].Top != "bad <NUM>" {
		t.Fatal(b)
	}
	sparse := NewBursts(time.Minute)
	sparse.Add(parser.Entry{Time: now, Level: "INFO"})
	sparse.Add(parser.Entry{Time: now.Add(3 * time.Minute), Level: "FATAL"})
	sparse.Finish(2, 1, false)
	if sparse.Baseline != 0.25 || len(sparse.Spikes) != 1 {
		t.Fatal(sparse)
	}
}

func TestCompare(t *testing.T) {
	log := func(lines ...string) ReadLog {
		return func(emit func(parser.Entry) error) error {
			for _, line := range lines {
				if err := emit(parser.Parse(line, now)); err != nil {
					return err
				}
			}
			return nil
		}
	}
	base := log("WARN gone", "ERROR retry 1", "INFO status=404", "ERROR stable")
	target := log("ERROR retry 2", "ERROR retry 3", "ERROR retry 4", "ERROR retry 5", "WARN z", "WARN a", "FATAL panic status=503", "WARN z", "ERROR stable", "ERROR stable")
	d, err := Compare(base, target, Filter{}, 2, 3, 3)
	if err != nil || !d.NewFailure || len(d.New) != 3 || d.New[0].Target != 2 || d.New[1].Template != "FATAL panic status=<NUM>" || len(d.Spiking) != 1 || d.Spiking[0] != (Change{"ERROR retry <NUM>", 1, 4, 3}) || len(d.Resolved) != 1 || d.Resolved[0].Delta != -1 || d.HTTP["4xx"] != -1 || d.HTTP["5xx"] != 1 || d.Levels["INFO"] != -1 {
		t.Fatalf("%+v %v", d, err)
	}
	d, err = Compare(base, target, Filter{Since: now}, 2, 3, 1)
	if err != nil || len(d.New) != 0 || d.NewFailure {
		t.Fatal(d, err)
	}
}
