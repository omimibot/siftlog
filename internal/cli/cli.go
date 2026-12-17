// Package cli implements the siftlog command line.
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/omimibot/siftlog/internal/analyze"
	"github.com/omimibot/siftlog/internal/format"
	"github.com/omimibot/siftlog/internal/parser"
	"github.com/omimibot/siftlog/internal/tail"
)

const Version = "0.1.0"
const usage = "usage: siftlog summary|slice|bursts|tail [flags] [file|-] | version"

func Run(args []string, in io.Reader, out, stderr io.Writer) int {
	if err := run(args, in, out, stderr); err != nil {
		fmt.Fprintln(stderr, "siftlog:", err)
		return 2
	}
	return 0
}

func run(args []string, in io.Reader, out, stderr io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("%s", usage)
	}
	cmd := args[0]
	switch cmd {
	case "version", "--version", "-V":
		_, err := fmt.Fprintln(out, "siftlog", Version)
		return err
	case "-h", "--help", "help":
		_, err := fmt.Fprintln(out, usage)
		return err
	case "summary", "slice", "tail", "bursts":
	default:
		return fmt.Errorf("%s", usage)
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var output, style, clock, since, until, levels, contains, exclude, pattern, baseline string
	var asJSON, fields, fold, follow bool
	var top, n, minCount int
	var poll, limit, bucket time.Duration
	var threshold float64
	fs.StringVar(&output, "output", "", "atomic output file")
	fs.StringVar(&style, "format", "text", "text or json")
	fs.BoolVar(&asJSON, "json", false, "emit JSON")
	fs.StringVar(&clock, "now", "", "reference date or timestamp")
	switch cmd {
	case "summary":
		fs.IntVar(&top, "top", 10, "maximum templates")
	case "bursts":
		fs.DurationVar(&bucket, "bucket", time.Minute, "bucket duration")
		fs.Float64Var(&threshold, "threshold", 2.5, "baseline multiplier")
		fs.IntVar(&minCount, "min-count", 3, "minimum errors")
		fs.StringVar(&baseline, "baseline", "median", "median or mean")
	case "tail", "slice":
		fs.StringVar(&levels, "level", "", "comma-separated levels")
		fs.StringVar(&contains, "contains", "", "literal substring")
		fs.BoolVar(&fields, "fields", false, "show extracted fields")
		fs.BoolVar(&fold, "i", false, "ignore case")
		fs.BoolVar(&fold, "ignore-case", false, "ignore case")
		if cmd == "tail" {
			fs.IntVar(&n, "n", 20, "initial lines")
			fs.BoolVar(&follow, "f", false, "follow file")
			fs.BoolVar(&follow, "follow", false, "follow file")
			fs.DurationVar(&poll, "poll", 200*time.Millisecond, "poll interval")
			fs.DurationVar(&limit, "exit-after", 0, "follow duration")
		} else {
			fs.StringVar(&since, "since", "", "inclusive start")
			fs.StringVar(&until, "until", "", "inclusive end")
			fs.StringVar(&pattern, "regex", "", "regular expression")
			fs.StringVar(&exclude, "exclude", "", "excluded substring")
		}
	}
	// Accept a leading filename as well as the usual trailing operand.
	rest := args[1:]
	path := "-"
	if len(rest) > 0 && (!strings.HasPrefix(rest[0], "-") || rest[0] == "-") {
		path = rest[0]
		rest = rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	if fs.NArg() > 1 || fs.NArg() == 1 && len(rest) != len(args)-1 {
		return fmt.Errorf("expected one input")
	}
	if fs.NArg() == 1 {
		path = fs.Arg(0)
	}
	if style != "text" && style != "json" {
		return fmt.Errorf("expected --format text or json")
	}
	if top < 0 {
		return fmt.Errorf("--top must be nonnegative")
	}
	if cmd == "tail" {
		if path == "-" || strings.HasSuffix(strings.ToLower(path), ".gz") {
			return fmt.Errorf("tail requires an uncompressed file")
		}
		if n < 0 || poll <= 0 || limit < 0 {
			return fmt.Errorf("invalid line count or polling duration")
		}
	}
	if cmd == "bursts" {
		if bucket <= 0 || threshold <= 0 || math.IsNaN(threshold) || math.IsInf(threshold, 0) || minCount < 1 {
			return fmt.Errorf("bucket, threshold and min-count must be positive and finite")
		}
		if baseline != "median" && baseline != "mean" {
			return fmt.Errorf("expected --baseline median or mean")
		}
	}
	asJSON = asJSON || style == "json"
	now := time.Now().UTC()
	if clock != "" {
		var err error
		now, err = analyze.Bound(clock, now)
		if err != nil {
			return err
		}
	}
	filter, err := analyze.NewFilter(since, until, levels, contains, exclude, pattern, fold, now)
	if err != nil {
		return err
	}
	read := func(emit func(parser.Entry) error) error {
		if path == "-" {
			return parser.Read(in, "", now, emit)
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		return parser.Read(f, path, now, emit)
	}
	return format.Output(output, out, func(w io.Writer) error {
		switch cmd {
		case "summary":
			s := analyze.NewSummary()
			defer s.Close()
			if err := read(s.Add); err != nil {
				return err
			}
			if err := s.Finish(top); err != nil {
				return err
			}
			return format.Report(w, s, asJSON)
		case "bursts":
			b := analyze.NewBursts(bucket)
			if err := read(b.Add); err != nil {
				return err
			}
			b.Finish(threshold, minCount, baseline == "mean")
			return format.Report(w, b, asJSON)
		default:
			return format.Entries(w, asJSON, fields, func(emit func(parser.Entry) error) error {
				match := func(e parser.Entry) error {
					if filter.Match(e) {
						return emit(e)
					}
					return nil
				}
				if cmd == "slice" {
					return read(match)
				}
				ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
				defer stop()
				if limit > 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, limit)
					defer cancel()
				}
				return tail.Run(ctx, path, tail.Options{N: n, Follow: follow, Poll: poll, Now: now}, match)
			})
		}
	})
}
