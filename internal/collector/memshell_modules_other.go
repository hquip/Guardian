//go:build !linux

package collector

func memRuntimeModuleHits(SourceScope, int32) []string { return nil }
