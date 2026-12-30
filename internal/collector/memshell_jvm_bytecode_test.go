package collector

import (
	"archive/zip"
	"bytes"
	"os/exec"
	"path/filepath"
	"testing"

	"guardian/agents/jvm"
)

func TestJVMRegistryPackaged(t *testing.T) {
	jar, err := zip.NewReader(bytes.NewReader(jvm.AgentJar), int64(len(jvm.AgentJar)))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"GuardianMemShellAgent.class", "GuardianClassFile.class", "GuardianFrameworkRegistry.class"} {
		f, err := jar.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		err = f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestJVMBytecodeParser(t *testing.T) {
	java, _ := locateJavaTools()
	if java == "" {
		t.Skip("no JDK available for Java bytecode fixtures")
	}
	javac := "javac" + filepath.Ext(java)
	javac, err := exec.LookPath(filepath.Join(filepath.Dir(java), javac))
	if err != nil {
		t.Skipf("no JDK compiler: %v", err)
	}
	dir := t.TempDir()
	const sourceDir = "../../agents/jvm/"
	if out, err := exec.Command(javac, "-encoding", "UTF-8", "-d", dir,
		sourceDir+"GuardianClassFile.java", sourceDir+"GuardianClassFileTest.java").CombinedOutput(); err != nil {
		t.Fatalf("compile bytecode fixtures: %v\n%s", err, out)
	}
	if out, err := exec.Command(java, "-cp", dir, "GuardianClassFileTest").CombinedOutput(); err != nil {
		t.Fatalf("parse bytecode fixtures: %v\n%s", err, out)
	}
	t.Run("StrutsRegistry", func(t *testing.T) {
		if out, err := exec.Command(javac, "-encoding", "UTF-8", "-d", dir,
			sourceDir+"GuardianFrameworkRegistry.java", sourceDir+"testdata/StrutsPrepareAndExecuteFilter.java").CombinedOutput(); err != nil {
			t.Fatalf("compile registry fixtures: %v\n%s", err, out)
		}
		if out, err := exec.Command(java, "-cp", dir, "org.apache.struts2.dispatcher.filter.StrutsPrepareAndExecuteFilter").CombinedOutput(); err != nil {
			t.Fatalf("scan registry fixtures: %v\n%s", err, out)
		}
	})
	t.Run("ProxyProvenance", func(t *testing.T) {
		if out, err := exec.Command(javac, "-encoding", "UTF-8", "-d", dir,
			sourceDir+"GuardianMemShellAgent.java", sourceDir+"GuardianFrameworkRegistry.java", sourceDir+"GuardianClassFile.java",
			sourceDir+"testdata/Action.java", sourceDir+"testdata/GuardianProxyTest.java").CombinedOutput(); err != nil {
			t.Fatalf("compile proxy fixtures: %v\n%s", err, out)
		}
		if out, err := exec.Command(java, "-cp", dir, "GuardianProxyTest").CombinedOutput(); err != nil {
			t.Fatalf("scan proxy fixtures: %v\n%s", err, out)
		}
	})
	t.Run("SpringControllerOrigin", func(t *testing.T) {
		if out, err := exec.Command(javac, "-encoding", "UTF-8", "-d", dir,
			sourceDir+"GuardianFrameworkRegistry.java", sourceDir+"testdata/SpringControllerOriginTest.java",
			sourceDir+"testdata/HandlerMethod.java", sourceDir+"testdata/FactoryBean.java").CombinedOutput(); err != nil {
			t.Fatalf("compile Spring controller fixtures: %v\n%s", err, out)
		}
		if out, err := exec.Command(java, "-cp", dir, "SpringControllerOriginTest").CombinedOutput(); err != nil {
			t.Fatalf("check Spring controller origins: %v\n%s", err, out)
		}
	})
	t.Run("TransformerEvidence", func(t *testing.T) {
		if out, err := exec.Command(javac, "-encoding", "UTF-8", "-d", dir,
			sourceDir+"GuardianMemShellAgent.java", sourceDir+"GuardianFrameworkRegistry.java",
			sourceDir+"GuardianClassFile.java", sourceDir+"GuardianMemShellAgentTest.java").CombinedOutput(); err != nil {
			t.Fatalf("compile agent fixtures: %v\n%s", err, out)
		}
		if out, err := exec.Command(java, "-cp", dir, "GuardianMemShellAgentTest", t.TempDir()).CombinedOutput(); err != nil {
			t.Fatalf("check transformer evidence: %v\n%s", err, out)
		}
	})
}
