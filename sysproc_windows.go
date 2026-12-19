//go:build windows

package main

import "syscall"

const createNoWindow = 0x08000000

// sysProcAttr hides the console window that tor.exe would otherwise open.
func sysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}
