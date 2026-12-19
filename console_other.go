//go:build !windows

package main

import (
	"os"
	"os/exec"
)

func stty(arg string) {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = os.Stdin
	cmd.Run()
}

func hideInput() (restore func()) {
	stty("-echo")
	return func() { stty("echo") }
}

func ownsConsole() bool { return false }
