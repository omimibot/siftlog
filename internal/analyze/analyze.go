// Package analyze provides streaming filters and log statistics.
package analyze

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/omimibot/siftlog/internal/cluster"
	"github.com/omimibot/siftlog/internal/parser"
)

func Bound(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t := parser.Timestamp(s, now); !t.IsZero() {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t, nil
	}
	if strings.HasSuffix(s, "d") {
		d, err := time.ParseDuration(strings.TrimSuffix(s, "d") + "h")
		if err == nil && d >= -1<<63/24 && d <= (1<<63-1)/24 {
			return now.Add(d * 24), nil
		}
	}
	if d, err := time.ParseDuration(s); err == nil {
		return now.Add(d), nil
	}
	return time.Time{}, fmt.Errorf("invalid time %q", s)
}

type Filter struct {
	Since, Until               time.Time
	levels                     map[string]bool
	contains, exclude, pattern *regexp.Regexp
}

func NewFilter(since, until, levels, contains, exclude, pattern string, fold bool, now time.Time) (Filter, error) {
	var f Filter
	var err error
	if f.Since, err = Bound(since, now); err != nil {
		return f, err
	}
	if f.Until, err = Bound(until, now); err != nil {
		return f, err
	}
	if !f.Until.IsZero() && f.Since.After(f.Until) {
		return f, fmt.Errorf("since exceeds until")
	}
	if levels != "" {
		f.levels = map[string]bool{}
		for _, v := range strings.Split(levels, ",") {
			l := parser.Level(strings.TrimSpace(v))
			if l == "" {
				return f, fmt.Errorf("invalid level %q", v)
			}
			f.levels[l] = true
		}
	}
	prefix := ""
	if fold {
		prefix = "(?i)"
	}
	if contains != "" {
		f.contains, err = regexp.Compile(prefix + regexp.QuoteMeta(contains))
		if err != nil {
			return f, err
		}
	}
	if exclude != "" {
		f.exclude, err = regexp.Compile(prefix + regexp.QuoteMeta(exclude))
		if err != nil {
			return f, err
		}
	}
	if pattern != "" {
		f.pattern, err = regexp.Compile(prefix + pattern)
	}
	return f, err
}

func (f Filter) Match(e parser.Entry) bool {
	return (f.Since.IsZero() || !e.Time.Before(f.Since)) &&
		(f.Until.IsZero() || !e.Time.IsZero() && !e.Time.After(f.Until)) &&
		(len(f.levels) == 0 || f.levels[e.Level]) &&
		(f.contains == nil || f.contains.MatchString(e.Raw)) &&
		(f.exclude == nil || !f.exclude.MatchString(e.Raw)) &&
		(f.pattern == nil || f.pattern.MatchString(e.Raw))
}

func failure(e parser.Entry) bool { return e.Level == "ERROR" || e.Level == "FATAL" }

type Point struct {
	Start  time.Time `json:"start"`
	Errors int       `json:"errors"`
	Total  int       `json:"total"`
	Rate   float64   `json:"error_rate"`
}

type Summary struct {
	Entries   int             `json:"total_entries"`
	Lines     int             `json:"total_lines"`
	Levels    map[string]int  `json:"levels"`
	HTTP      map[string]int  `json:"http_status"`
	First     time.Time       `json:"first"`
	Last      time.Time       `json:"last"`
	Width     int64           `json:"bucket_seconds"`
	Timeline  []Point         `json:"timeline"`
	Sparkline string          `json:"sparkline"`
	Top       cluster.Ranking `json:"top_templates"`
	bins      map[int64]Point
	counts    cluster.Counter
}

func NewSummary() *Summary {
	return &Summary{Levels: map[string]int{}, HTTP: map[string]int{}, Width: 60, bins: map[int64]Point{}, Timeline: []Point{}}
}

func (s *Summary) Close() { s.counts.Close() }

func (s *Summary) Add(e parser.Entry) error {
	s.Entries++
	s.Lines += e.Lines
	l := e.Level
	if l == "" {
		l = "UNKNOWN"
	}
	s.Levels[l]++
	if e.Status != 0 {
		s.HTTP[fmt.Sprintf("%dxx", e.Status/100)]++
	}
	if !e.Time.IsZero() {
		if s.First.IsZero() || e.Time.Before(s.First) {
			s.First = e.Time
		}
		if e.Time.After(s.Last) {
			s.Last = e.Time
		}
		// Double bucket width until even sparse, out-of-order logs fit.
		for floor(s.Last.Unix(), s.Width)-floor(s.First.Unix(), s.Width) >= 60 {
			bins := map[int64]Point{}
			for k, v := range s.bins {
				i := floor(k, 2)
				p := bins[i]
				p.Total += v.Total
				p.Errors += v.Errors
				bins[i] = p
			}
			s.bins = bins
			s.Width *= 2
		}
		i := floor(e.Time.Unix(), s.Width)
		p := s.bins[i]
		p.Total++
		if failure(e) {
			p.Errors++
		}
		s.bins[i] = p
	}
	if failure(e) || l == "WARN" {
		return s.counts.Add(e.Message, e.Time)
	}
	return nil
}

func floor(x, y int64) int64 {
	q := x / y
	if x%y < 0 {
		q--
	}
	return q
}

func (s *Summary) Finish(k int) error {
	if len(s.bins) > 0 {
		for i := floor(s.First.Unix(), s.Width); i <= floor(s.Last.Unix(), s.Width); i++ {
			p := s.bins[i]
			p.Start = time.Unix(i*s.Width, 0).UTC()
			if p.Total > 0 {
				p.Rate = float64(p.Errors) / float64(p.Total)
			}
			s.Timeline = append(s.Timeline, p)
			const chars = "._-:=+*#%@"
			idx := 0
			if p.Errors > 0 {
				idx = 1 + int(p.Rate*8)
			}
			s.Sparkline += string(chars[idx])
		}
	}
	var err error
	s.Top, err = s.counts.Top(k)
	return err
}

type Window struct {
	Start  time.Time `json:"start"`
	End    time.Time `json:"end"`
	Count  int       `json:"count"`
	Factor float64   `json:"factor"`
	Top    string    `json:"top_template"`
}

type Bursts struct {
	Bucket      time.Duration `json:"bucket_ns"`
	Baseline    float64       `json:"baseline"`
	Spikes      []Window      `json:"spikes"`
	first, last time.Time
	bins        map[time.Time]cluster.Groups
}

func NewBursts(d time.Duration) *Bursts {
	return &Bursts{Bucket: d, bins: map[time.Time]cluster.Groups{}, Spikes: []Window{}}
}

func (b *Bursts) Add(e parser.Entry) error {
	if e.Time.IsZero() {
		return nil
	}
	t := e.Time.UTC().Truncate(b.Bucket)
	if b.first.IsZero() || t.Before(b.first) {
		b.first = t
	}
	if t.After(b.last) {
		b.last = t
	}
	if failure(e) {
		if b.bins[t] == nil {
			b.bins[t] = cluster.Groups{}
		}
		b.bins[t].Add(e.Message, e.Time)
	}
	return nil
}

// Finish accounts for empty intervals without allocating them.
func (b *Bursts) Finish(threshold float64, minCount int, mean bool) {
	if len(b.bins) == 0 {
		return
	}
	n := int64(b.last.Sub(b.first)/b.Bucket) + 1
	counts := map[time.Time]int{}
	sorted := []int{}
	total := 0
	for t, gs := range b.bins {
		for _, g := range gs {
			counts[t] += g.Count
		}
		total += counts[t]
		sorted = append(sorted, counts[t])
	}
	sort.Ints(sorted)
	at := func(i int64) float64 {
		i -= n - int64(len(sorted))
		if i < 0 {
			return 0
		}
		return float64(sorted[i])
	}
	b.Baseline = (at((n-1)/2) + at(n/2)) / 2
	if mean || b.Baseline == 0 {
		b.Baseline = float64(total) / float64(n)
	}
	for t, c := range counts {
		factor := float64(c) / b.Baseline
		if c >= minCount && factor > threshold {
			b.Spikes = append(b.Spikes, Window{t, t.Add(b.Bucket), c, factor, b.bins[t].Top(1)[0].Template})
		}
	}
	sort.Slice(b.Spikes, func(i, j int) bool { return b.Spikes[i].Start.Before(b.Spikes[j].Start) })
}
