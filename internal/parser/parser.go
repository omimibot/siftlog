// Package parser turns physical log lines into logical entries.
package parser

import (
	"bufio"
	"compress/gzip"
	"encoding/json"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Entry struct {
	Filename string         `json:"filename,omitempty"`
	Raw      string         `json:"raw"`
	Message  string         `json:"message"`
	Time     time.Time      `json:"time"`
	Level    string         `json:"level"`
	Status   int            `json:"status,omitempty"`
	Lines    int            `json:"lines"`
	Fields   map[string]any `json:"fields,omitempty"`
}

var (
	stamp     = regexp.MustCompile(`\b(?:\d{4}[-/]\d\d[-/]\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z| ?[+-]\d\d:?\d\d)?|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d|\d\d/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})`)
	severity  = regexp.MustCompile(`(?i)\b(fatal|critical|error|warning|warn|info|debug|trace)\b`)
	status    = regexp.MustCompile(`(?i)(?:\b(?:http(?:/\d(?:\.\d)?)?|status(?:_code)?|code)["' :=]+|["'] +)([2-5]\d\d)\b`)
	bare      = regexp.MustCompile(`(?:^|\s)([2-5]\d\d)(?:\s|$)`)
	pair      = regexp.MustCompile(`(?:^|\s)([\w.-]+)=("(?:\\.|[^"\\])*"|'[^']*'|[^\s]*)`)
	exception = regexp.MustCompile(`^(?:[\w.]*?(?:Error|Exception|Interrupt|Exit)(?::|$)|[\w.]+: |During handling of the above exception|The above exception was the direct cause)`)
)

func Timestamp(s string, now time.Time) time.Time {
	if len(s) == 0 {
		return time.Time{}
	}
	if s[0] >= 'A' {
		t, err := time.Parse("2006 Jan _2 15:04:05", strconv.Itoa(now.Year())+" "+s)
		if err == nil {
			return t
		}
		return time.Time{}
	}
	if len(s) > 2 && s[2] == '/' {
		t, _ := time.Parse("02/Jan/2006:15:04:05 -0700", s)
		return t
	}
	s = strings.ReplaceAll(strings.Replace(s, "T", " ", 1), "/", "-")
	for _, zone := range []string{"", "Z07:00", "-0700", " -0700", " -07:00"} {
		if t, err := time.Parse("2006-01-02 15:04:05"+zone, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func Level(s string) string {
	switch v := strings.ToUpper(s); v {
	case "CRITICAL":
		return "FATAL"
	case "WARNING":
		return "WARN"
	case "ERROR", "FATAL", "WARN", "DEBUG", "TRACE", "INFO":
		return v
	}
	return ""
}

func Parse(line string, now time.Time) Entry {
	e := Entry{Raw: line, Message: line, Lines: 1}
	s := strings.TrimSpace(line)
	fields := map[string]any{}
	if strings.HasPrefix(s, "{") {
		dec := json.NewDecoder(strings.NewReader(s))
		dec.UseNumber()
		if dec.Decode(&fields) != nil {
			fields = map[string]any{}
		}
	} else {
		for _, p := range pair.FindAllStringSubmatch(line, -1) {
			v := p[2]
			if q, err := strconv.Unquote(v); err == nil {
				v = q
			} else {
				v = strings.Trim(v, "'")
			}
			fields[p[1]] = v
		}
	}
	if len(fields) > 0 {
		e.Fields = fields
	}
	get := func(keys ...string) string {
		for _, k := range keys {
			switch v := fields[k].(type) {
			case string:
				return v
			case json.Number:
				return string(v)
			}
		}
		return ""
	}
	if m := get("msg", "message", "log"); m != "" {
		e.Message = m
	}
	e.Time = Timestamp(get("timestamp", "time", "ts", "@timestamp", "date"), now)
	if e.Time.IsZero() {
		e.Time = Timestamp(stamp.FindString(line), now)
	}
	e.Level = Level(get("level", "severity", "lvl", "levelname"))
	if e.Level == "" {
		if strings.HasPrefix(s, "{") && len(fields) > 0 {
			e.Level = Level(severity.FindString(e.Message))
		} else {
			e.Level = Level(severity.FindString(line))
		}
		if e.Level == "" && strings.HasPrefix(s, "panic:") {
			e.Level = "FATAL"
		}
	}
	e.Status, _ = strconv.Atoi(get("status", "status_code", "http_status", "http.status_code", "statusCode", "httpStatus", "http_status_code", "code"))
	if e.Status == 0 {
		match := status.FindStringSubmatch(line)
		if match == nil {
			match = bare.FindStringSubmatch(e.Message)
		}
		if match != nil {
			e.Status, _ = strconv.Atoi(match[1])
		}
	}
	if e.Status < 200 || e.Status >= 600 {
		e.Status = 0
	}
	return e
}

// Read buffers only the current entry, including its continuation lines.
func Read(r io.Reader, name string, now time.Time, emit func(Entry) error) error {
	b := bufio.NewReader(r)
	magic, _ := b.Peek(2)
	if string(magic) == "\x1f\x8b" || strings.HasSuffix(strings.ToLower(name), ".gz") {
		z, err := gzip.NewReader(b)
		if err != nil {
			return err
		}
		defer z.Close()
		b = bufio.NewReader(z)
	}
	return readLines(b, now, emit, nil)
}

// ReadBatch retains a partial last line for the next poll.
func ReadBatch(r io.Reader, now time.Time, emit func(Entry) error, pending *string) error {
	b := bufio.NewReader(io.MultiReader(strings.NewReader(*pending), r))
	*pending = ""
	return readLines(b, now, emit, pending)
}

func readLines(b *bufio.Reader, now time.Time, emit func(Entry) error, pending *string) error {
	var e Entry
	var raw strings.Builder
	var python, goStack bool
	flush := func() error {
		if e.Lines == 0 {
			return nil
		}
		e.Raw = raw.String()
		return emit(e)
	}
	for {
		line, err := b.ReadString('\n')
		if pending != nil && err == io.EOF {
			*pending = line
			return flush()
		}
		if len(line) > 0 {
			line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
			trace := strings.HasPrefix(line, "Traceback (")
			goroutine := strings.HasPrefix(line, "goroutine ")
			cont := line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") ||
				trace || goroutine || strings.HasPrefix(line, "at ") ||
				strings.HasPrefix(line, "Caused by:") || strings.HasPrefix(line, "created by ") ||
				python && exception.MatchString(line) ||
				goStack && strings.Contains(line, "(") && !stamp.MatchString(line) && !severity.MatchString(line)
			if e.Lines == 0 || !cont {
				if x := flush(); x != nil {
					return x
				}
				raw.Reset()
				e = Parse(line, now)
				python = false
				goStack = false
			} else {
				raw.WriteByte('\n')
				e.Lines++
			}
			raw.WriteString(line)
			python = strings.Contains(line, "Traceback (") || python && !exception.MatchString(line)
			goStack = goStack || goroutine
		}
		if err == io.EOF {
			return flush()
		}
		if err != nil {
			return err
		}
	}
}
