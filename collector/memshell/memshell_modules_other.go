//go:build !linux

package memshell

import (
	"guardian/model"
)

func memRuntimeModuleHits(model.SourceScope, int32) []string { return nil }
