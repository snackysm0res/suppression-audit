package main

import "os/exec"

func run(cmd string) {
	c := exec.Command("sh", "-c", cmd) //nolint:gosec
	_ = c.Run()
}
