//go:build !windows

package main

import "syscall"

func sysProcAttr() *syscall.SysProcAttr { return nil }
