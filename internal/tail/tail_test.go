package tail

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/omimibot/siftlog/internal/parser"
)

func TestFollow(t *testing.T) {
	p := filepath.Join(t.TempDir(), "log")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("skip\nfirst\nsecond\n")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	got := make(chan string, 20)
	done := make(chan error, 1)
	emit := func(e parser.Entry) error { got <- e.Raw; return nil }
	go func() { done <- Run(ctx, p, Options{N: 2, Poll: 10 * time.Millisecond, Follow: true}, emit) }()
	check := func(s string) {
		t.Helper()
		select {
		case v := <-got:
			if v != s {
				t.Fatalf("want %q got %q", s, v)
			}
		case <-ctx.Done():
			t.Fatal("timeout", s)
		}
	}
	check("first")
	check("second")
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("appended\npartial")
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	check("appended")
	write("new\n")
	check("new")
	// Windows can deny rename until the polling handle closes.
	for {
		err = os.Rename(p, p+".old")
		if err == nil {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)
	write("rotated file\n")
	check("rotated file")
	cancel()
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	write("a\nb")
	for _, n := range []int{0, 5} {
		if err = Run(ctx, p, Options{N: n}, emit); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != 2 || <-got != "a" || <-got != "b" || len(got) > 0 {
		t.Fatal("initial lines")
	}
	if Run(ctx, p+"missing", Options{}, emit) == nil {
		t.Fatal("missing file")
	}
}
