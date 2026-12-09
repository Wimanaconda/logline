// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

package agentd

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// shareAll lets every other program read, write, rename and delete a file
// the agent has open: the agent must never be why a log cannot rotate.
const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

func createShared(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(p, access, shareAll, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
}

// fileKey is a file's identity, the same across renames: its volume's
// serial number and its file index.
func fileKey(path string) (string, os.FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", nil, err
	}
	h, err := createShared(path, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return "", nil, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return "", nil, err
	}
	return fmt.Sprintf("%x:%x%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), fi, nil
}

// openShared opens a file to read with every sharing mode, so the
// program writing it can rename or delete it while the agent reads.
func openShared(path string) (*os.File, error) {
	h, err := createShared(path, windows.GENERIC_READ)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}
