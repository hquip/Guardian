package clr

import "embed"

// PublishFS 内置的 .NET 内存马检测 helper(ClrMD)。运行需宿主有 .NET 运行时。
//
//go:embed publish/*
var PublishFS embed.FS
