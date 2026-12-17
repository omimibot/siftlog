// Package format writes reports and streams matching entries.
package format

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/omimibot/siftlog/internal/analyze"
	"github.com/omimibot/siftlog/internal/parser"
)

func Output(path string, stdout io.Writer, write func(io.Writer) error) error {
	if path == "" || path == "-" {
		return write(stdout)
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular output %s", path)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".siftlog-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = write(f)
	if x := f.Close(); err == nil {
		err = x
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func Report(w io.Writer, v any, asJSON bool) error {
	if asJSON {
		switch x := v.(type) {
		case *analyze.Summary:
			return json.NewEncoder(w).Encode(struct {
				Schema string `json:"schema_version"`
				*analyze.Summary
			}{"1.0", x})
		case *analyze.Bursts:
			return json.NewEncoder(w).Encode(struct {
				Schema string `json:"schema_version"`
				*analyze.Bursts
			}{"1.0", x})
		}
	}
	switch x := v.(type) {
	case *analyze.Summary:
		if _, err := fmt.Fprintf(w, "Entries: %d\nLines: %d\nLevels: %v\nHTTP: %v\nRange: %s to %s\nError rate (%ds): %s\nTop errors and warnings:\n", x.Entries, x.Lines, x.Levels, x.HTTP, x.First.Format(time.RFC3339Nano), x.Last.Format(time.RFC3339Nano), x.Width, x.Sparkline); err != nil {
			return err
		}
		for _, g := range x.Top {
			if _, err := fmt.Fprintf(w, "%7d  %s\n", g.Count, g.Template); err != nil {
				return err
			}
		}
	case *analyze.Bursts:
		if _, err := fmt.Fprintf(w, "Baseline: %.3f errors per %s\nSpikes: %d\n", x.Baseline, x.Bucket, len(x.Spikes)); err != nil {
			return err
		}
		for _, s := range x.Spikes {
			if _, err := fmt.Fprintf(w, "%s to %s  %d  %.2fx  %s\n", s.Start.Format(time.RFC3339Nano), s.End.Format(time.RFC3339Nano), s.Count, s.Factor, s.Top); err != nil {
				return err
			}
		}
	}
	return nil
}

func Entries(w io.Writer, asJSON, fields bool, run func(func(parser.Entry) error) error) error {
	sep := ""
	if asJSON {
		if _, err := io.WriteString(w, `{"schema_version":"1.0","entries":[`); err != nil {
			return err
		}
	}
	err := run(func(e parser.Entry) error {
		if asJSON {
			if _, err := io.WriteString(w, sep); err != nil {
				return err
			}
			sep = ","
			return json.NewEncoder(w).Encode(e)
		}
		if _, err := fmt.Fprintln(w, e.Raw); err != nil {
			return err
		}
		if fields && len(e.Fields) > 0 {
			enc := json.NewEncoder(w)
			enc.SetIndent("", "  ")
			return enc.Encode(e.Fields)
		}
		return nil
	})
	if err == nil && asJSON {
		_, err = io.WriteString(w, "]}\n")
	}
	return err
}
