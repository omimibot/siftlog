//go:build linux || darwin

package cli

import (
	"os"
	"syscall"
	"unsafe"
)

// Querying terminal dimensions distinguishes terminals from other character devices.
func isTerminal(f *os.File) bool {
	var size [4]uint16
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&size)))
	return errno == 0
}
