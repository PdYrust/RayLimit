//go:build !linux

package xraytest

import "os/exec"

// setParentDeathSignal is a no-op where the parent-death signal is not
// available; Close remains the normal cleanup path on those systems.
func setParentDeathSignal(*exec.Cmd) {}
