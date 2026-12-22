package main

import "syscall"

func lowerPriority() error {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return err
	}
	r, _, err := syscall.NewLazyDLL("kernel32.dll").NewProc("SetPriorityClass").Call(uintptr(h), 0x4000)
	if r == 0 {
		return err
	}
	return nil
}
