package ctf

import (
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/omimibot/siftlog/internal/parser"
)

func TestFlags(t *testing.T) {
	for _, p := range strings.Fields("fLaG CTF picoCTF HTB THM DUCTF SECCON") {
		v := p + "{test}"
		s := New("")
		s.Add("-", 2, parser.Entry{Raw: v})
		if got := s.Report(0).Flags; len(got) != 1 || got[0].Value != v {
			t.Fatal(got)
		}
	}
	for _, tc := range []struct{ raw, layer, value string }{
		{"?q=%66%6c%61%67%7bhi+you%7D %zz", "url", "flag{hi you}"},
		{"download/ZmxhZ3tzbW9rZX0=", "base64", "flag{smoke}"},
		{"?q=ZmxhZ3tzbW9rZX0=&x=1", "base64", "flag{smoke}"},
		{"?q=%5AmxhZ3tzbW9rZX0%3D", "url+base64", "flag{smoke}"},
		{"?id=" + hex.EncodeToString([]byte("CTF{x}")), "hex", "CTF{x}"},
		{"?q=" + base64.RawURLEncoding.EncodeToString([]byte("flag{~~~}")), "base64", "flag{~~~}"},
	} {
		s := New("")
		s.Add("web", 5, parser.Entry{Raw: "header\n GET /" + tc.raw + " HTTP/1.1"})
		if got := s.Report(10).Flags; !reflect.DeepEqual(got, []Finding{{Location{"web", 6}, tc.layer, tc.value}}) {
			t.Fatalf("%s: %+v", tc.raw, got)
		}
	}
	s := New("a.b{")
	s.Add("-", 1, parser.Entry{Raw: "flag{x} axb{x} a.b{ok}"})
	if f := s.Report(1).Flags; len(f) != 1 || f[0].Value != "a.b{ok}" {
		t.Fatal(f)
	}
}

func TestIndicators(t *testing.T) {
	for category, examples := range map[string][]string{
		"sqli":    {"UNION+SELECT", "OR%201=1", "sleep(5)", "BENCHMARK(", "information_schema"},
		"lfi":     {"../", "%2E%2e", "/etc/passwd", "win.ini"},
		"cmdi":    {";cat", "|id", "$(pwd)", "cmd=", "eval(", "base64_decode(", "/bin/sh"},
		"xss":     {"%3cscript", "onerror=", "javascript:"},
		"scanner": strings.Fields("sqlmap nikto gobuster ffuf nmap hydra dirb wfuzz"),
		"auth":    {"Failed password", "Invalid user"},
	} {
		for _, raw := range examples {
			s := New("")
			s.Add("-", 1, parser.Entry{Raw: raw})
			if a := s.Report(1).Attacks; len(a) != 1 || a[0].Category != category {
				t.Errorf("%q: %+v", raw, a)
			}
		}
	}
}

func TestPayloads(t *testing.T) {
	s := New("")
	const secret = "exfiltrated secret"
	for i, v := range []string{
		base64.StdEncoding.EncodeToString([]byte(secret)),
		hex.EncodeToString([]byte("hello world!")),
		strings.Repeat("00", 12), strings.Repeat("ff", 12), hex.EncodeToString([]byte("too short")),
	} {
		s.Add("-", i+1, parser.Entry{Raw: "GET /?q=" + v})
	}
	if p := s.Report(0).Payloads; !reflect.DeepEqual(p, []Finding{{Location{"-", 1}, "base64", secret}, {Location{"-", 2}, "hex", "hello world!"}}) {
		t.Fatal(p)
	}
}

func TestRanking(t *testing.T) {
	s := New("")
	for i, line := range []string{
		"2026-01-01T00:01:00Z 10.0.0.1:80 status=403",
		"2026-01-01T00:00:00Z 10.0.0.1 status=401",
		"2026-01-01T00:00:30Z 10.0.0.1 status=401",
		"10.0.0.1 status=500 sqlmap ../",
		"10.0.0.3 Failed password",
		`{"ip":"10.0.0.2","msg":"Invalid user"}`,
		"10.0.0.4 status=200",
	} {
		s.Add("app", i+1, parser.Parse(line, time.Time{}))
	}
	r := s.Report(10)
	if len(r.Top) != 3 || r.Top[1].IP != "10.0.0.2" || len(r.Attacks) != 5 || r.Attacks[0].Line != 1 {
		t.Fatal(r)
	}
	a := r.Top[0]
	if a.IP != "10.0.0.1" || a.ClientErrors != 3 || a.ServerErrors != 1 || a.Hits != 3 || a.Last.Sub(a.First) != time.Minute || strings.Join(a.Categories, ",") != "auth,lfi,scanner" {
		t.Fatal(a)
	}
	if len(s.Report(1).Top) != 1 {
		t.Fatal("top")
	}
}
