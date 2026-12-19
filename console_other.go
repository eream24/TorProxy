//go:build !windows

package main

import "os"

// enableConsoleVT is a no-op outside Windows: Unix terminals are ANSI-capable.
func enableConsoleVT() bool { return true }

func stdoutIsTerminal() bool {
	st, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}
