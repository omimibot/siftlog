package main

import (
	"os"
	"testing"
)

func TestMainVersion(t *testing.T) {
	args, orig := os.Args, exit
	defer func() { os.Args = args; exit = orig }()
	os.Args = []string{"siftlog", "-V"}
	code := -1
	exit = func(v int) { code = v }
	main()
	if code != 0 {
		t.Fatal(code)
	}
}
