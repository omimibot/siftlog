// Package format writes reports and streams matching entries.
package format

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/omimibot/siftlog/internal/analyze"
	"github.com/omimibot/siftlog/internal/ctf"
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

type Color bool

var levels = regexp.MustCompile(`(?i)\b(fatal|critical|error|warning|warn|info)\b`)

func (c Color) highlight(s string) string {
	if !c {
		return s
	}
	return levels.ReplaceAllStringFunc(s, func(level string) string {
		code := "31"
		switch parser.Level(level) {
		case "WARN":
			code = "33"
		case "INFO":
			code = "36"
		}
		return "\x1b[" + code + "m" + level + "\x1b[0m"
	})
}

func (c Color) header(s string) string {
	if c {
		return "\x1b[1m" + s + "\x1b[0m"
	}
	return s
}

func (c Color) Report(w io.Writer, v any, asJSON bool) error {
	if asJSON {
		switch x := v.(type) {
		case ctf.Report:
			return json.NewEncoder(w).Encode(x)
		case *analyze.Diff:
			return json.NewEncoder(w).Encode(struct {
				Schema string `json:"schema_version"`
				*analyze.Diff
			}{"1.0", x})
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
	case ctf.Report:
		var buf strings.Builder
		for _, section := range []struct {
			name string
			rows []ctf.Finding
		}{{"Flags", x.Flags}, {"Encoded payloads", x.Payloads}} {
			fmt.Fprintf(&buf, "%s (%d)\n", c.header(section.name), len(section.rows))
			for _, f := range section.rows {
				fmt.Fprintf(&buf, "  %q:%d  %s  %q\n", f.File, f.Line, f.Encoding, f.Value)
			}
		}
		fmt.Fprintf(&buf, "%s (%d)\n", c.header("Attack indicators"), len(x.Attacks))
		for _, a := range x.Attacks {
			fmt.Fprintf(&buf, "  %q:%d  %s  %s\n", a.File, a.Line, a.Category, a.IP)
		}
		fmt.Fprintln(&buf, c.header("Top suspicious IPs"))
		for _, ip := range x.Top {
			fmt.Fprintf(&buf, "  %s  hits=%d  4xx=%d  5xx=%d  %s to %s  %s\n", ip.IP, ip.Hits, ip.ClientErrors, ip.ServerErrors, ip.First.Format(time.RFC3339Nano), ip.Last.Format(time.RFC3339Nano), strings.Join(ip.Categories, ","))
		}
		_, err := io.WriteString(w, buf.String())
		return err
	case *analyze.Diff:
		var buf strings.Builder
		fmt.Fprintf(&buf, "%s %s\n%s %v\n", c.header("Level deltas:"), c.highlight(fmt.Sprint(x.Levels)), c.header("HTTP deltas:"), x.HTTP)
		for _, section := range []struct {
			name string
			rows []analyze.Change
		}{
			{"New templates:", x.New}, {"Spiking templates:", x.Spiking}, {"Resolved templates:", x.Resolved},
		} {
			fmt.Fprintln(&buf, c.header(section.name))
			for _, row := range section.rows {
				fmt.Fprintf(&buf, "  %d -> %d (%+d)  %s\n", row.Baseline, row.Target, row.Delta, c.highlight(row.Template))
			}
		}
		_, err := io.WriteString(w, buf.String())
		return err
	case *analyze.Summary:
		if _, err := fmt.Fprintf(w, "%s %d\n%s %d\n%s %s\n%s %v\n%s %s to %s\n%s %s\n%s\n",
			c.header("Entries:"), x.Entries,
			c.header("Lines:"), x.Lines,
			c.header("Levels:"), c.highlight(fmt.Sprint(x.Levels)),
			c.header("HTTP:"), x.HTTP,
			c.header("Range:"), x.First.Format(time.RFC3339Nano), x.Last.Format(time.RFC3339Nano),
			c.header(fmt.Sprintf("Error rate (%ds):", x.Width)), x.Sparkline,
			c.header("Top errors and warnings:"),
		); err != nil {
			return err
		}
		for _, g := range x.Top {
			if _, err := fmt.Fprintf(w, "%7d  %s\n", g.Count, c.highlight(g.Template)); err != nil {
				return err
			}
		}
	case *analyze.Bursts:
		if _, err := fmt.Fprintf(w, "%s %.3f errors per %s\n%s %d\n", c.header("Baseline:"), x.Baseline, x.Bucket, c.header("Spikes:"), len(x.Spikes)); err != nil {
			return err
		}
		for _, s := range x.Spikes {
			if _, err := fmt.Fprintf(w, "%s to %s  %d  %.2fx  %s\n", s.Start.Format(time.RFC3339Nano), s.End.Format(time.RFC3339Nano), s.Count, s.Factor, c.highlight(s.Top)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c Color) Entries(w io.Writer, asJSON, fields bool, run func(func(parser.Entry) error) error) error {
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
		line := c.highlight(e.Raw)
		if e.Filename != "" {
			prefix := e.Filename + ":"
			line = prefix + strings.ReplaceAll(line, "\n", "\n"+prefix)
		}
		if _, err := fmt.Fprintln(w, line); err != nil {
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
