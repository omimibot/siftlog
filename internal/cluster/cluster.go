// Package cluster normalizes volatile tokens and counts recurring messages.
package cluster

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

var tokens = regexp.MustCompile(`(?i)"(?:\\.|[^"\\])*"|'[^']*'|\b\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z| ?[+-]\d\d:?\d\d)?|\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b|(?:[a-f\d]{0,4}:){2,7}[a-f\d]{0,4}(?:\.\d+){0,3}|\b(?:\d+\.){3}\d+\b|\b(?:0x[a-f\d]+|[a-f\d]{8,})\b|\b\d+(?:\.\d+)?\b`)

func Normalize(s string) string {
	s = tokens.ReplaceAllStringFunc(s, func(v string) string {
		switch {
		case v[0] == '"' || v[0] == '\'':
			return "<STR>"
		case len(v) >= 19 && v[4] != ':' && (v[4] == '-' || v[4] == '/') && v[13] == ':':
			return "<TS>"
		case len(v) == 36 && v[8] == '-':
			return "<UUID>"
		case strings.ContainsAny(v, ":."):
			if _, err := netip.ParseAddr(v); err == nil {
				return "<IP>"
			}
			if strings.Contains(v, ":") {
				return v
			}
		case strings.ContainsAny(v, "xXabcdefABCDEF"):
			return "<HEX>"
		}
		return "<NUM>"
	})
	return strings.Join(strings.Fields(s), " ")
}

type Group struct {
	Template string    `json:"template"`
	Sample   string    `json:"sample"`
	Count    int       `json:"count"`
	First    time.Time `json:"first_seen"`
	Last     time.Time `json:"last_seen"`
}

func (g *Group) merge(h Group) {
	g.Count += h.Count
	if !h.First.IsZero() && (g.First.IsZero() || h.First.Before(g.First)) {
		g.First = h.First
	}
	if h.Last.After(g.Last) {
		g.Last = h.Last
	}
}

type Groups map[string]*Group

func (gs Groups) Add(msg string, t time.Time) {
	k := Normalize(msg)
	if gs[k] == nil {
		gs[k] = &Group{Template: k, Sample: msg}
	}
	gs[k].merge(Group{Count: 1, First: t, Last: t})
}

type Ranking []Group

func (r Ranking) Include(g Group, k int) Ranking {
	i := sort.Search(len(r), func(i int) bool { return r[i].Count < g.Count || r[i].Count == g.Count && r[i].Template >= g.Template })
	if i >= k {
		return r
	}
	if len(r) < k {
		r = append(r, Group{})
	}
	copy(r[i+1:], r[i:])
	r[i] = g
	return r
}

func (gs Groups) Top(k int) Ranking {
	r := Ranking{}
	for _, g := range gs {
		r = r.Include(*g, k)
	}
	return r
}
