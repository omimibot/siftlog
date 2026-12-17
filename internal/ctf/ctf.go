// Package ctf scans log entries for flags, encoded text and attack indicators.
package ctf

import (
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/omimibot/siftlog/internal/parser"
)

type Location struct {
	File string `json:"file"`
	Line int    `json:"line"`
}
type Finding struct {
	Location
	Encoding string `json:"encoding"`
	Value    string `json:"value"`
}
type Attack struct {
	Location
	IP       string `json:"ip,omitempty"`
	Category string `json:"category"`
}
type Source struct {
	IP           string    `json:"ip"`
	Hits         int       `json:"hits"`
	ClientErrors int       `json:"4xx"`
	ServerErrors int       `json:"5xx"`
	First        time.Time `json:"first_seen"`
	Last         time.Time `json:"last_seen"`
	Categories   []string  `json:"categories"`
}
type Report struct {
	Schema   string    `json:"schema_version"`
	Flags    []Finding `json:"flags"`
	Payloads []Finding `json:"payloads"`
	Attacks  []Attack  `json:"attacks"`
	Top      []Source  `json:"top_ips"`
}

type denial struct {
	at  time.Time
	loc Location
}
type stats struct {
	Source
	denied []denial
}
type Scanner struct {
	report  Report
	flag    *regexp.Regexp
	sources map[string]*stats
}

func New(prefix string) *Scanner {
	pattern := `(?i)(?:picoctf|ductf|seccon|flag|ctf|htb|thm)\{`
	if prefix != "" {
		pattern = regexp.QuoteMeta(prefix)
	}
	return &Scanner{Report{"1.0", []Finding{}, []Finding{}, []Attack{}, []Source{}}, regexp.MustCompile(pattern + `[^{}\r\n]+\}`), map[string]*stats{}}
}

var rules = []struct {
	category string
	re       *regexp.Regexp
}{
	{"sqli", regexp.MustCompile(`(?i)\b(?:union\s+(?:all\s+)?select\b|or\s+['"]?1['"]?\s*=\s*['"]?1\b|(?:sleep|benchmark)\s*\(|information_schema\b)`)},
	{"lfi", regexp.MustCompile(`(?i)\.\.[/\\]|%2e%2e|/etc/passwd|\bwin\.ini\b`)},
	{"cmdi", regexp.MustCompile(`(?i)[;|&]\s*(?:cat|id|ls|whoami|curl|wget|bash|sh|uname)\b|\$\(|\bcmd\s*=|\b(?:eval|base64_decode)\s*\(|/bin/(?:ba)?sh\b`)},
	{"xss", regexp.MustCompile(`(?i)<script\b|\bonerror\s*=|javascript:`)},
	{"scanner", regexp.MustCompile(`(?i)\b(?:sqlmap|nikto|gobuster|ffuf|nmap|hydra|dirb(?:uster)?|wfuzz)\b`)},
	{"auth", regexp.MustCompile(`(?i)\b(?:failed password|invalid user)\b`)},
}

var (
	address = regexp.MustCompile(`[0-9a-fA-F:.]{2,}`)
	escaped = regexp.MustCompile(`(?:%[\da-fA-F]{2}|\+)+`)
	token   = regexp.MustCompile(`[a-zA-Z0-9+/_-]{8,}={0,2}`)
)

func sourceIP(e parser.Entry) string {
	for _, k := range []string{"src_ip", "client_ip", "remote_addr", "src", "ip", "remote_ip", "source_ip"} {
		if v, ok := e.Fields[k].(string); ok {
			if ip := firstIP(v); ip != "" {
				return ip
			}
		}
	}
	return firstIP(e.Raw)
}
func firstIP(s string) string {
	for _, v := range address.FindAllString(s, -1) {
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap().String()
		}
		if a, err := netip.ParseAddrPort(v); err == nil {
			return a.Addr().String()
		}
	}
	return ""
}

func (s *Scanner) Add(file string, line int, e parser.Entry) {
	ip := sourceIP(e)
	var src *stats
	if ip != "" {
		src = s.sources[ip]
		if src == nil {
			src = &stats{Source: Source{IP: ip, Categories: []string{}}}
			s.sources[ip] = src
		}
		if !e.Time.IsZero() && (src.First.IsZero() || e.Time.Before(src.First)) {
			src.First = e.Time
		}
		if e.Time.After(src.Last) {
			src.Last = e.Time
		}
		switch e.Status / 100 {
		case 4:
			src.ClientErrors++
		case 5:
			src.ServerErrors++
		}
	}
	auth := false
	for i, raw := range strings.Split(e.Raw, "\n") {
		loc := Location{file, line + i}
		for _, category := range s.inspect(loc, raw) {
			if category == "auth" {
				auth = true
			}
			s.report.Attacks = append(s.report.Attacks, Attack{loc, ip, category})
			if src != nil {
				src.hit(category)
			}
		}
	}
	if src != nil && !auth && (e.Status == 401 || e.Status == 403) {
		src.denied = append(src.denied, denial{e.Time, Location{file, line}})
	}
}

func (src *Source) hit(category string) {
	src.Hits++
	if !slices.Contains(src.Categories, category) {
		src.Categories = append(src.Categories, category)
	}
}

// Inspect each representation once per line. Keep the original Base64
// alphabet intact before applying query-string '+' handling.
func (s *Scanner) inspect(loc Location, raw string) []string {
	seen := map[string]bool{}
	var categories []string
	check := func(text, layer string) {
		for _, v := range s.flag.FindAllString(text, -1) {
			if !seen[v] {
				s.report.Flags = append(s.report.Flags, Finding{loc, layer, v})
				seen[v] = true
			}
		}
		for _, r := range rules {
			if !slices.Contains(categories, r.category) && r.re.MatchString(text) {
				categories = append(categories, r.category)
			}
		}
	}
	scan := func(text, layer string) {
		check(text, layer)
		// A slash can be a URL path separator or a Base64 digit.
		// Try the whole token as well as individual path segments.
		candidates := token.FindAllString(text, -1)
		for _, v := range candidates {
			if strings.Contains(v, "/") {
				for _, part := range strings.Split(v, "/") {
					if len(part) >= 8 {
						candidates = append(candidates, part)
					}
				}
			}
		}
		for _, v := range candidates {
			if seen[v] {
				continue
			}
			seen[v] = true
			decoded, encoding := decode(v)
			if decoded == "" {
				continue
			}
			if layer == "url" {
				encoding = "url+" + encoding
			}
			check(decoded, encoding)
			if len(v) >= 24 && printable(decoded) {
				s.report.Payloads = append(s.report.Payloads, Finding{loc, encoding, decoded})
			}
		}
	}
	scan(raw, "raw")
	if strings.ContainsAny(raw, "%+") {
		decoded := escaped.ReplaceAllStringFunc(raw, func(v string) string { d, _ := url.QueryUnescape(v); return d })
		if decoded != raw {
			scan(decoded, "url")
		}
	}
	return categories
}

func decode(v string) (string, string) {
	if b, err := hex.DecodeString(v); err == nil {
		return string(b), "hex"
	}
	enc := base64.RawStdEncoding
	if strings.ContainsAny(v, "-_") {
		enc = base64.RawURLEncoding
	}
	b, err := enc.DecodeString(strings.TrimRight(v, "="))
	if err != nil {
		return "", ""
	}
	return string(b), "base64"
}

func printable(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) && !unicode.IsSpace(r) }) < 0
}

// Report ranks sources after sorting denials across rotated files.
func (s *Scanner) Report(top int) Report {
	r := s.report
	r.Attacks = slices.Clone(r.Attacks)
	for _, st := range s.sources {
		src := st.Source
		src.Categories = slices.Clone(src.Categories)
		d := st.denied
		slices.SortStableFunc(d, func(a, b denial) int { return a.at.Compare(b.at) })
		for i := 2; i < len(d); i++ {
			if d[i].at.Sub(d[i-2].at) <= time.Minute {
				src.hit("auth")
				r.Attacks = append(r.Attacks, Attack{d[i].loc, src.IP, "auth"})
				break
			}
		}
		if src.Hits+src.ClientErrors+src.ServerErrors > 0 {
			slices.Sort(src.Categories)
			r.Top = append(r.Top, src)
		}
	}
	slices.SortFunc(r.Top, func(a, b Source) int {
		delta := (b.Hits + b.ClientErrors + b.ServerErrors) - (a.Hits + a.ClientErrors + a.ServerErrors)
		if delta != 0 {
			return delta
		}
		return strings.Compare(a.IP, b.IP)
	})
	r.Top = r.Top[:min(top, len(r.Top))]
	slices.SortStableFunc(r.Attacks, func(a, b Attack) int {
		if a.File != b.File {
			return strings.Compare(a.File, b.File)
		}
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.IP, b.IP)
	})
	return r
}
