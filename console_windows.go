package main

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32              = syscall.NewLazyDLL("kernel32.dll")
	setConsoleMode        = kernel32.NewProc("SetConsoleMode")
	getConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")
)

const enableEchoInput = 0x4

// hideInput turns off echo while a secret is typed.
func hideInput() (restore func()) {
	handle := syscall.Handle(os.Stdin.Fd())
	var mode uint32
	if syscall.GetConsoleMode(handle, &mode) != nil {
		return func() {} // not a console, e.g. piped input
	}
	setConsoleMode.Call(uintptr(handle), uintptr(mode&^enableEchoInput))
	return func() { setConsoleMode.Call(uintptr(handle), uintptr(mode)) }
}

// ownsConsole reports whether Windows opened the console window just for us.
func ownsConsole() bool {
	var mode uint32
	if syscall.GetConsoleMode(syscall.Handle(os.Stdin.Fd()), &mode) != nil {
		return false
	}
	var ids [2]uint32
	n, _, _ := getConsoleProcessList.Call(uintptr(unsafe.Pointer(&ids[0])), uintptr(len(ids)))
	return n == 1
}
