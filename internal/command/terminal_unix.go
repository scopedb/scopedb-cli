// Copyright 2026 ScopeDB, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !windows

package command

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func openTerminal() (io.ReadCloser, error) {
	group, err := unix.Getpgid(0)
	if err != nil {
		return nil, err
	}
	terminal, err := os.Open("/dev/tty")
	if err != nil {
		return nil, err
	}
	foreground, err := unix.IoctlGetInt(int(terminal.Fd()), unix.TIOCGPGRP)
	if err != nil {
		_ = terminal.Close()
		return nil, err
	}
	if foreground != group {
		_ = terminal.Close()
		return nil, errors.New("command is running in the background")
	}
	return terminal, nil
}
