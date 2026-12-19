//go:build !windows

package main

// setupJobObject is only relevant on Windows (kill-on-close job object).
func setupJobObject(log *Logger) {}
