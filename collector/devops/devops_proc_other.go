//go:build !linux

package devops

import (
	"os"

	"guardian/model"
)

func openDevOpsFile(path string) (*os.File, error) {
	return os.Open(path)
}

func devopsProcesses(model.SourceScope) []devopsProcess {
	return nil
}
