package collector

import (
	"os/exec"
	"path/filepath"
	"testing"
)

func TestJVMBytecodeParser(t *testing.T) {
	java, _ := locateJavaTools("")
	if java == "" {
		t.Skip("no JDK available for Java bytecode fixtures")
	}
	javac := "javac" + filepath.Ext(java)
	javac, err := exec.LookPath(filepath.Join(filepath.Dir(java), javac))
	if err != nil {
		t.Skipf("no JDK compiler: %v", err)
	}
	dir := t.TempDir()
	if out, err := exec.Command(javac, "-encoding", "UTF-8", "-d", dir,
		"jvmagent/GuardianClassFile.java", "jvmagent/GuardianClassFileTest.java").CombinedOutput(); err != nil {
		t.Fatalf("compile bytecode fixtures: %v\n%s", err, out)
	}
	if out, err := exec.Command(java, "-cp", dir, "GuardianClassFileTest").CombinedOutput(); err != nil {
		t.Fatalf("parse bytecode fixtures: %v\n%s", err, out)
	}
}
