// Package cli implements the siftlog command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/omimibot/siftlog/internal/analyze"
	"github.com/omimibot/siftlog/internal/ctf"
	"github.com/omimibot/siftlog/internal/format"
	"github.com/omimibot/siftlog/internal/parser"
	"github.com/omimibot/siftlog/internal/tail"
)

const Version = "0.3.0"
const usage = "usage: siftlog summary|slice|bursts|ctf|tail [flags] [file|-]... | diff [flags] BASELINE TARGET | version"

var errNew = errors.New("new error or fatal template detected")

func Run(args []string, in io.Reader, out, stderr io.Writer) int {
	if err := run(args, in, out, stderr); err != nil {
		fmt.Fprintln(stderr, "siftlog:", err)
		if err == errNew {
			return 1
		}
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
	case "summary", "slice", "tail", "bursts", "diff", "ctf":
	default:
		return fmt.Errorf("%s", usage)
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	var output, style, clock, since, until, levels, contains, exclude, pattern, baseline string
	var asJSON, fields, fold, follow bool
	var top, n, minCount int
	var poll, limit, bucket time.Duration
	var threshold, ratio float64
	var color, prefix string
	var withFilename, failOnNew bool
	var minDelta int
	fs.StringVar(&color, "color", "auto", "auto, always or never")
	if cmd == "diff" || cmd == "slice" || cmd == "ctf" {
		fs.StringVar(&since, "since", "", "inclusive start")
		fs.StringVar(&until, "until", "", "inclusive end")
	}
	fs.StringVar(&output, "output", "", "atomic output file")
	fs.StringVar(&style, "format", "text", "text or json")
	fs.BoolVar(&asJSON, "json", false, "emit JSON")
	fs.StringVar(&clock, "now", "", "reference date or timestamp")
	switch cmd {
	case "ctf":
		fs.StringVar(&prefix, "prefix", "", "literal flag prefix including opening brace")
		fs.IntVar(&top, "top", 10, "maximum suspicious IPs")
	case "summary", "diff":
		if cmd == "diff" {
			fs.Float64Var(&ratio, "spike-ratio", 2, "minimum target to baseline ratio")
			fs.IntVar(&minDelta, "min-delta", 3, "minimum count increase")
			fs.BoolVar(&failOnNew, "fail-on-new", false, "exit 1 on new errors or fatals")
		}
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
			fs.BoolVar(&withFilename, "with-filename", false, "show input filenames")
			fs.BoolVar(&withFilename, "H", false, "show input filenames")
			fs.StringVar(&pattern, "regex", "", "regular expression")
			fs.StringVar(&exclude, "exclude", "", "excluded substring")
		}
	}
	// Accept leading filenames as well as the usual trailing operand.
	rest := args[1:]
	var paths []string
	for len(rest) > 0 && (!strings.HasPrefix(rest[0], "-") || rest[0] == "-") {
		paths = append(paths, rest[0])
		rest = rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		if err == flag.ErrHelp {
			return nil
		}
		return err
	}
	paths = append(paths, fs.Args()...)
	if color != "auto" && color != "always" && color != "never" {
		return fmt.Errorf("expected --color auto, always or never")
	}
	if cmd == "diff" {
		if len(paths) != 2 || paths[0] == "-" && paths[1] == "-" {
			return fmt.Errorf("expected baseline and target (stdin at most once)")
		}
		if ratio <= 0 || math.IsNaN(ratio) || math.IsInf(ratio, 0) || minDelta < 0 {
			return fmt.Errorf("expected positive finite --spike-ratio and nonnegative --min-delta")
		}
	} else if cmd != "tail" {
		var err error
		paths, err = expand(paths)
		if err != nil {
			return err
		}
	}
	if len(paths) == 0 {
		paths = []string{"-"}
	}
	path := paths[0]
	if style != "text" && style != "json" {
		return fmt.Errorf("expected --format text or json")
	}
	if top < 0 {
		return fmt.Errorf("--top must be nonnegative")
	}
	if cmd == "tail" {
		if len(paths) != 1 || path == "-" || strings.HasSuffix(strings.ToLower(path), ".gz") {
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
	readFile := func(path string, emit func(parser.Entry) error) error {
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
	read := func(emit func(parser.Entry) error) error {
		for _, name := range paths {
			err := readFile(name, func(e parser.Entry) error {
				if withFilename {
					e.Filename = name
				}
				return emit(e)
			})
			if err != nil {
				return err
			}
		}
		return nil
	}
	paint := format.Color(!asJSON && output == "" && useColor(color, out))
	var gate bool
	err = format.Output(output, out, func(w io.Writer) error {
		switch cmd {
		case "ctf":
			scan := ctf.New(prefix)
			for _, name := range paths {
				line := 1
				err := readFile(name, func(e parser.Entry) error {
					if filter.Match(e) {
						scan.Add(name, line, e)
					}
					line += e.Lines
					return nil
				})
				if err != nil {
					return err
				}
			}
			return paint.Report(w, scan.Report(top), asJSON)
		case "diff":
			source := func(name string) analyze.ReadLog {
				return func(emit func(parser.Entry) error) error { return readFile(name, emit) }
			}
			d, err := analyze.Compare(source(paths[0]), source(paths[1]), filter, ratio, minDelta, top)
			if err != nil {
				return err
			}
			gate = failOnNew && d.NewFailure
			return paint.Report(w, d, asJSON)
		case "summary":
			s := analyze.NewSummary()
			defer s.Close()
			if err := read(s.Add); err != nil {
				return err
			}
			if err := s.Finish(top); err != nil {
				return err
			}
			return paint.Report(w, s, asJSON)
		case "bursts":
			b := analyze.NewBursts(bucket)
			if err := read(b.Add); err != nil {
				return err
			}
			b.Finish(threshold, minCount, baseline == "mean")
			return paint.Report(w, b, asJSON)
		default:
			return paint.Entries(w, asJSON, fields, func(emit func(parser.Entry) error) error {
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
	if err == nil && gate {
		return errNew
	}
	return err
}

func expand(args []string) ([]string, error) {
	var paths []string
	for _, arg := range args {
		if !strings.ContainsAny(arg, "*?[") {
			paths = append(paths, arg)
			continue
		}
		matches, err := filepath.Glob(arg)
		if err != nil {
			return nil, err
		}
		if len(matches) == 0 {
			return nil, fmt.Errorf("no matches for %q", arg)
		}
		paths = append(paths, matches...)
	}
	return paths, nil
}

func useColor(mode string, w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || mode == "never" {
		return false
	}
	if mode == "always" {
		return true
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return isTerminal(f)
}
