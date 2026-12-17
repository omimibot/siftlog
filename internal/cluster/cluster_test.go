package cluster

import (
	"fmt"
	"testing"
	"time"
)

func TestNormalize(t *testing.T) {
	s := Normalize(`2026-12-17T10:00:00.22Z 2026-12-17 10:00:00  550e8400-e29b-41d4-a716-446655440000 192.168.1.1 2001:db8::1 ::1 deadbeef 0xa "foo bar" 'abc' 23.5 123456789`)
	if s != "<TS> <TS> <UUID> <IP> <IP> <IP> <HEX> <HEX> <STR> <STR> <NUM> <NUM>" {
		t.Fatal(s)
	}
	gs := Groups{}
	for _, v := range []string{"z", "b", "a", "b"} {
		gs.Add(v, time.Time{})
	}
	if r := gs.Top(2); len(r) != 2 || r[0].Count != 2 || r[1].Template != "a" || len(gs.Top(0)) != 0 {
		t.Fatal(r)
	}
}

func TestSpill(t *testing.T) {
	var c Counter
	defer c.Close()
	now := time.Now().UTC()
	for i := 0; i < 9000; i++ {
		if err := c.Add(fmt.Sprintf("requestID%d", i), now); err != nil {
			t.Fatal(err)
		}
		if i%2000 == 0 {
			if err := c.Add(fmt.Sprintf("fail %d", i), now.Add(-time.Duration(i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	r, err := c.Top(1)
	if err != nil || len(r) != 1 || r[0].Count != 5 || r[0].Sample != "fail 0" || !r[0].Last.Equal(now) || !r[0].First.Equal(now.Add(-8000)) {
		t.Fatal(r, err)
	}
	var empty Counter
	if v, err := empty.Top(1); err != nil || len(v) != 0 {
		t.Fatal(v)
	}
}
