//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

const enableVirtualTerminalProcessingFlag = 0x0004

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	procGetStdHandle      = kernel32.NewProc("GetStdHandle")
	procGetConsoleMode    = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode    = kernel32.NewProc("SetConsoleMode")
	procGetCurrentProcess = kernel32.NewProc("GetCurrentProcess")
	procCreateJobObjectW  = kernel32.NewProc("CreateJobObjectW")
	procSetInfoJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignToJobObject = kernel32.NewProc("AssignProcessToJobObject")
)

const stdOutputHandle = uintptr(0xFFFFFFF5) // (DWORD)-11

func stdoutHandle() uintptr {
	h, _, _ := procGetStdHandle.Call(stdOutputHandle)
	return h
}

// enableConsoleVT turns on ANSI escape sequences on the Windows console
// (Windows 10+). Windows Terminal / ConEmu support VT natively; classic
// conhost needs this call.
func enableConsoleVT() bool {
	h := stdoutHandle()
	if h == 0 {
		return false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return false // not a console (redirected output)
	}
	r1, _, _ = procSetConsoleMode.Call(h, uintptr(mode|enableVirtualTerminalProcessingFlag))
	return r1 != 0
}

func stdoutIsTerminal() bool {
	h := stdoutHandle()
	if h == 0 {
		return false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(h, uintptr(unsafe.Pointer(&mode)))
	return r1 != 0
}
