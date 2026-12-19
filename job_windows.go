//go:build windows

package main

import "unsafe"

// Windows job object: TorProxy assigns itself to a job with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. Every child process (tor.exe) inherits
// the job, so if TorProxy is closed, crashes or is killed, tor.exe can never
// survive as an orphan process.

const (
	jobObjectExtendedLimitInformationClass = 9 // JobObjectExtendedLimitInformation
	jobObjectLimitKillOnJobClose           = 0x00002000
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type basicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type extendedLimitInformation struct {
	BasicLimitInformation basicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// setupJobObject installs the kill-on-close job object (best effort).
func setupJobObject(log *Logger) {
	h, _, _ := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		log.Debug("winjob", "CreateJobObjectW failed")
		return
	}
	var info extendedLimitInformation
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose
	r1, _, _ := procSetInfoJobObject.Call(h, jobObjectExtendedLimitInformationClass,
		uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Sizeof(info)))
	if r1 == 0 {
		log.Debug("winjob", "SetInformationJobObject failed")
		return
	}
	cur, _, _ := procGetCurrentProcess.Call()
	r1, _, _ = procAssignToJobObject.Call(h, cur)
	if r1 == 0 {
		log.Debug("winjob", "AssignProcessToJobObject failed")
		return
	}
	log.Debug("winjob", "job object active: tor.exe is terminated automatically if TorProxy exits")
}
