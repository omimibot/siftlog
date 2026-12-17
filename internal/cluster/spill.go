package cluster

import (
	"bufio"
	"encoding/gob"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

// Counter spills sorted runs and merges adjacent runs in input order,
// preserving the earliest sample even when timestamps arrive out of order.
type Counter struct {
	groups Groups
	dir    string
	runs   int
}

func (c *Counter) Close() {
	if c.dir != "" {
		os.RemoveAll(c.dir)
	}
}

func (c *Counter) Add(msg string, t time.Time) error {
	if c.groups == nil {
		c.groups = Groups{}
	}
	c.groups.Add(msg, t)
	if len(c.groups) >= 4096 {
		return c.spill()
	}
	return nil
}

func (c *Counter) path(i int) string { return filepath.Join(c.dir, strconv.Itoa(i)) }

func (c *Counter) write(fn func(*gob.Encoder) error) error {
	f, err := os.Create(c.path(c.runs))
	if err != nil {
		return err
	}
	c.runs++
	b := bufio.NewWriter(f)
	err = fn(gob.NewEncoder(b))
	if err == nil {
		err = b.Flush()
	}
	if x := f.Close(); err == nil {
		err = x
	}
	return err
}

func (c *Counter) spill() error {
	if c.dir == "" {
		d, err := os.MkdirTemp("", "siftlog-*")
		if err != nil {
			return err
		}
		c.dir = d
	}
	keys := make([]string, 0, len(c.groups))
	for k := range c.groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return c.write(func(enc *gob.Encoder) error {
		for _, k := range keys {
			if err := enc.Encode(c.groups[k]); err != nil {
				return err
			}
		}
		clear(c.groups)
		return nil
	})
}

func (c *Counter) merge(a, b int, emit func(Group) error) error {
	var d [2]*gob.Decoder
	var g [2]Group
	var live [2]bool
	next := func(i int) error {
		g[i] = Group{}
		err := d[i].Decode(&g[i])
		live[i] = err == nil
		if err == io.EOF {
			return nil
		}
		return err
	}
	for i, id := range []int{a, b} {
		if id < 0 {
			continue
		}
		f, err := os.Open(c.path(id))
		if err != nil {
			return err
		}
		defer f.Close()
		d[i] = gob.NewDecoder(f)
		if err = next(i); err != nil {
			return err
		}
	}
	for live[0] || live[1] {
		i := 0
		if !live[0] || live[1] && g[1].Template < g[0].Template {
			i = 1
		} else if live[1] && g[0].Template == g[1].Template {
			g[0].merge(g[1])
			if err := next(1); err != nil {
				return err
			}
		}
		if err := emit(g[i]); err != nil {
			return err
		}
		if err := next(i); err != nil {
			return err
		}
	}
	return nil
}

func (c *Counter) Top(k int) (Ranking, error) {
	if c.runs == 0 {
		return c.groups.Top(k), nil
	}
	if len(c.groups) > 0 {
		if err := c.spill(); err != nil {
			return nil, err
		}
	}
	start := 0
	for c.runs-start > 2 {
		end := c.runs
		for i := start; i < end; i += 2 {
			j := i + 1
			if j == end {
				j = -1
			}
			err := c.write(func(enc *gob.Encoder) error { return c.merge(i, j, func(g Group) error { return enc.Encode(g) }) })
			if err != nil {
				return nil, err
			}
			os.Remove(c.path(i))
			if j >= 0 {
				os.Remove(c.path(j))
			}
		}
		start = end
	}
	r := Ranking{}
	b := start + 1
	if b == c.runs {
		b = -1
	}
	err := c.merge(start, b, func(g Group) error { r = r.Include(g, k); return nil })
	return r, err
}
