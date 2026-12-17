package analyze

import (
	"fmt"
	"sort"

	"github.com/omimibot/siftlog/internal/cluster"
	"github.com/omimibot/siftlog/internal/parser"
)

type Change struct {
	Template string `json:"template"`
	Baseline int    `json:"baseline_count"`
	Target   int    `json:"target_count"`
	Delta    int    `json:"delta"`
}

type Diff struct {
	Levels     map[string]int `json:"level_deltas"`
	HTTP       map[string]int `json:"http_deltas"`
	New        []Change       `json:"new_templates"`
	Spiking    []Change       `json:"spiking_templates"`
	Resolved   []Change       `json:"resolved_templates"`
	NewFailure bool           `json:"has_new_errors"`
}

type counts struct {
	baseline, target int
	targetFailure    bool
}

type ReadLog func(func(parser.Entry) error) error

func Compare(base, target ReadLog, filter Filter, ratio float64, minDelta, top int) (*Diff, error) {
	d := &Diff{
		Levels: map[string]int{"FATAL": 0, "ERROR": 0, "WARN": 0, "INFO": 0},
		HTTP:   map[string]int{"4xx": 0, "5xx": 0},
		New:    []Change{}, Spiking: []Change{}, Resolved: []Change{},
	}
	templates := map[string]counts{}
	for i, read := range []ReadLog{base, target} {
		sign := -1
		if i == 1 {
			sign = 1
		}
		err := read(func(e parser.Entry) error {
			if !filter.Match(e) {
				return nil
			}
			if _, ok := d.Levels[e.Level]; ok {
				d.Levels[e.Level] += sign
			}
			if e.Status >= 400 {
				d.HTTP[fmt.Sprintf("%dxx", e.Status/100)] += sign
			}
			if failure(e) || e.Level == "WARN" {
				key := cluster.Normalize(e.Message)
				c := templates[key]
				if i == 0 {
					c.baseline++
				} else {
					c.target++
					c.targetFailure = c.targetFailure || failure(e)
				}
				templates[key] = c
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	for key, c := range templates {
		change := Change{key, c.baseline, c.target, c.target - c.baseline}
		switch {
		case c.baseline == 0:
			d.New = append(d.New, change)
			d.NewFailure = d.NewFailure || c.targetFailure
		case c.target == 0:
			d.Resolved = append(d.Resolved, change)
		case change.Delta > 0 && change.Delta >= minDelta && float64(c.target)/float64(c.baseline) >= ratio:
			d.Spiking = append(d.Spiking, change)
		}
	}
	d.New = rank(d.New, top)
	d.Spiking = rank(d.Spiking, top)
	d.Resolved = rank(d.Resolved, top)
	return d, nil
}

func rank(changes []Change, top int) []Change {
	sort.Slice(changes, func(i, j int) bool {
		a, b := changes[i], changes[j]
		// Resolved templates have only a baseline count.
		x, y := max(a.Target, a.Baseline), max(b.Target, b.Baseline)
		if x == y {
			return a.Template < b.Template
		}
		return x > y
	})
	return changes[:min(top, len(changes))]
}
