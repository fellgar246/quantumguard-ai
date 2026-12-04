package inventory

import (
	"os"
	"syscall"
)

func openSource(root *os.Root, name string) (*os.File, error) {
	// The caller checks the opened inode before reading from the descriptor.
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
