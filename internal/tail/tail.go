// Package tail follows files by name using portable polling.
package tail

import (
	"context"
	"io"
	"os"
	"strings"
	"time"

	"github.com/omimibot/siftlog/internal/parser"
)

func start(f *os.File, size int64, n int) (int64, error) {
	if n == 0 {
		return size, nil
	}
	var buf [32768]byte
	for end := size; end > 0; {
		pos := max(0, end-int64(len(buf)))
		block := buf[:end-pos]
		if _, err := f.ReadAt(block, pos); err != nil {
			return 0, err
		}
		for i := len(block) - 1; i >= 0; i-- {
			if block[i] == '\n' && pos+int64(i) != size-1 {
				n--
				if n == 0 {
					return pos + int64(i) + 1, nil
				}
			}
		}
		end = pos
	}
	return 0, nil
}

type Options struct {
	N      int
	Follow bool
	Poll   time.Duration
	Now    time.Time
}

func Run(ctx context.Context, path string, o Options, emit func(parser.Entry) error) error {
	var previous os.FileInfo
	var offset int64
	var pending string
	read := func() error {
		f, err := os.Open(path)
		if err != nil {
			if previous != nil && os.IsNotExist(err) {
				return nil
			}
			return err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		size := info.Size()
		if previous == nil {
			offset, err = start(f, size, o.N)
			if err != nil {
				return err
			}
		} else if !os.SameFile(previous, info) || size < offset {
			offset = 0
			pending = ""
		}
		previous = info
		if size == offset {
			return nil
		}
		r := io.NewSectionReader(f, offset, size-offset)
		offset = size
		if !o.Follow {
			return parser.Read(r, "", o.Now, emit)
		}
		return parser.ReadBatch(r, o.Now, emit, &pending)
	}
	if err := read(); err != nil || !o.Follow {
		return err
	}
	ticker := time.NewTicker(o.Poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return parser.Read(strings.NewReader(pending), "", o.Now, emit)
		case <-ticker.C:
			if err := read(); err != nil {
				return err
			}
		}
	}
}
