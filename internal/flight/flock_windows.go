//go:build windows

package flight

import (
	"os"

	"golang.org/x/sys/windows"
)

const winLockOffset = 0x7FFFFFFF

func lockFile(f *os.File) error {
	ol := &windows.Overlapped{Offset: winLockOffset}
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, ol)
}

func unlockFile(f *os.File) error {
	ol := &windows.Overlapped{Offset: winLockOffset}
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
