//go:build linux || darwin

package main

import "syscall"

func lowerPriority() error { return syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10) }
