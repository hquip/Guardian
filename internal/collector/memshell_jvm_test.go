package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTestJDK(t *testing.T, home, marker string) string {
	t.Helper()
	java := filepath.Join(home, "bin", javaName())
	for _, path := range []string{java, filepath.Join(home, marker)} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return java
}

func TestLocateJavaToolsIgnoresTargetJDK(t *testing.T) {
	root := t.TempDir()
	writeTestJDK(t, filepath.Join(root, "target-jdk"), filepath.Join("lib", "tools.jar"))
	t.Setenv("JAVA_HOME", "")
	t.Setenv("PATH", filepath.Join(root, "empty"))
	if java, tools := locateJavaTools(); java != "" || tools != "" {
		t.Fatalf("unexpected JDK from outside JAVA_HOME and PATH: %q, %q", java, tools)
	}
}

func TestLocateJavaToolsFindsLegacyAndModularJDKs(t *testing.T) {
	for _, tc := range []struct {
		name, marker string
		viaPath      bool
	}{
		{"JDK8", filepath.Join("lib", "tools.jar"), false},
		{"JDK9+", filepath.Join("lib", "modules"), true},
		{"attach-jmod", filepath.Join("jmods", "jdk.attach.jmod"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			wantJava := writeTestJDK(t, home, tc.marker)
			t.Setenv("JAVA_HOME", home)
			t.Setenv("PATH", filepath.Join(home, "empty"))
			if tc.viaPath {
				t.Setenv("JAVA_HOME", "")
				t.Setenv("PATH", filepath.Dir(wantJava))
			}
			var wantTools string
			if tc.name == "JDK8" {
				wantTools = filepath.Join(home, tc.marker)
			}
			if java, tools := locateJavaTools(); java != wantJava || tools != wantTools {
				t.Fatalf("JDK = %q, %q; want %q, %q", java, tools, wantJava, wantTools)
			}
		})
	}
}
