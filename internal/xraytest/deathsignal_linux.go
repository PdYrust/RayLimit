//go:build linux

package xraytest

import (
	"os/exec"
	"syscall"
)

// setParentDeathSignal asks the kernel to kill the xray child if the test
// process itself dies (for example on a test timeout), so a crashed test run
// never leaves an orphaned xray behind on the host.
func setParentDeathSignal(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
