package jvm

import _ "embed"

// AgentJar 内置的 JVM 内存马检测 agent。
// agent 在目标 JVM 内检查框架组件的来源与关键类的字节码。
//
//go:embed agent.jar
var AgentJar []byte
