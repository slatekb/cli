//go:build windows

package update

import (
	"os"
	"os/exec"
)

func spawnCheck() {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return
	}
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer devNull.Close()
	cmd := exec.Command(exe, CheckCmd)
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	_ = cmd.Start()
}
