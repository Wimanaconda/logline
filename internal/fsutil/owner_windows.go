// Copyright 2026 Carbon Hammer LLC
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fsutil

import "os"

func matchDirOwner(path, dir string) error { return nil }

func matchDirOwnerFile(f *os.File, dir os.FileInfo) error { return nil }
